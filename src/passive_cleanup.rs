//! Retention cleanup for passively captured GitHub Actions cache entries.

use std::collections::HashSet;
use std::num::NonZeroU32;
use std::time::{Duration, SystemTime};

use jiff::Timestamp;
use serde::Deserialize;
use tokio::time::Instant;

use crate::backend::retry::RatePacer;
use crate::backend::{BackendError, CacheClass, ErrorClass};
use crate::github::GithubRestClient;

pub const DEFAULT_PASSIVE_RETENTION_DAYS: u64 = 2;
const PASSIVE_KEY_PREFIX: &str = CacheClass::Passive.prefix();
const PAGE_SIZE: usize = 100;
const MAX_LIST_PAGES: usize = 100;
const MAX_DELETES_PER_PASS: usize = 200;
const CLEANUP_BUDGET: Duration = Duration::from_mins(5);
const MAX_PAGE_BODY: usize = PAGE_SIZE * 2048;
const SECONDS_PER_DAY: u64 = 86_400;
// GitHub asks clients to serialize mutations and space them one second apart.
const MUTATIONS_PER_MINUTE: NonZeroU32 = NonZeroU32::new(60).expect("one mutation per second");

#[derive(Debug, thiserror::Error)]
pub(crate) enum CleanupError {
    #[error("passive-retention-days is too large")]
    RetentionDays,
    #[error("invalid GitHub cache listing: {0}")]
    InvalidListing(&'static str),
    #[error("invalid last_accessed_at for GitHub cache ID {0}")]
    InvalidTimestamp(u64),
    #[error(transparent)]
    Backend(#[from] BackendError),
}

impl CleanupError {
    fn defers_pass(&self) -> bool {
        matches!(
            self,
            Self::Backend(error) if matches!(error, BackendError::Timeout(_))
                || matches!(error.class(), ErrorClass::RateLimited { .. })
        )
    }
}

pub(crate) async fn cleanup(retention_days: u64) -> Result<usize, CleanupError> {
    if retention_days == 0 {
        return Ok(0);
    }
    let api = GithubRestClient::from_env()?;
    let pacer = RatePacer::new(MUTATIONS_PER_MINUTE, NonZeroU32::MIN);
    cleanup_at(
        &api,
        retention_days,
        SystemTime::now(),
        Instant::now() + CLEANUP_BUDGET,
        &pacer,
    )
    .await
}

#[derive(Deserialize)]
struct CachePage {
    actions_caches: Vec<CacheEntry>,
}

#[derive(Deserialize)]
struct CacheEntry {
    id: u64,
    key: String,
    last_accessed_at: String,
}

async fn cleanup_at(
    api: &GithubRestClient,
    days: u64,
    now: SystemTime,
    deadline: Instant,
    pacer: &RatePacer,
) -> Result<usize, CleanupError> {
    let cutoff = days
        .checked_mul(SECONDS_PER_DAY)
        .and_then(|seconds| now.checked_sub(Duration::from_secs(seconds)))
        .ok_or(CleanupError::RetentionDays)?;
    let stale_ids = match list_stale_ids(api, cutoff, deadline).await {
        Ok(ids) => ids,
        Err(error) if error.defers_pass() => {
            tracing::info!(%error, "passive retention deferred before deletion");
            return Ok(0);
        }
        Err(error) => return Err(error),
    };
    // Collect first so deleting a page cannot shift the next page's offset.
    let mut deleted = 0;
    for id in stale_ids {
        match api
            .delete_cache(id, deadline, pacer)
            .await
            .map_err(CleanupError::from)
        {
            Ok(removed) => deleted += usize::from(removed),
            Err(error) if error.defers_pass() => {
                tracing::info!(deleted, %error, "passive retention paused");
                break;
            }
            Err(error) => return Err(error),
        }
    }
    Ok(deleted)
}

async fn list_stale_ids(
    api: &GithubRestClient,
    cutoff: SystemTime,
    deadline: Instant,
) -> Result<Vec<u64>, CleanupError> {
    let mut selected = Vec::with_capacity(MAX_DELETES_PER_PASS);
    let mut seen = HashSet::with_capacity(MAX_DELETES_PER_PASS);
    let mut previous = None;
    'pages: for page in 1..=MAX_LIST_PAGES {
        let page = list_page(api, page, deadline).await?;
        let count = page.actions_caches.len();
        if count > PAGE_SIZE {
            return Err(CleanupError::InvalidListing(
                "page exceeds the requested size",
            ));
        }
        for entry in page.actions_caches {
            if !entry.key.starts_with(PASSIVE_KEY_PREFIX) {
                return Err(CleanupError::InvalidListing(
                    "cache key is outside the passive prefix",
                ));
            }
            // Concurrent cache writes can repeat an ID at a page boundary.
            if !seen.insert(entry.id) {
                continue;
            }
            let accessed = parse_github_timestamp(&entry.last_accessed_at)
                .ok_or(CleanupError::InvalidTimestamp(entry.id))?;
            if previous.is_some_and(|time| accessed < time) {
                return Err(CleanupError::InvalidListing(
                    "entries are not ordered by last_accessed_at",
                ));
            }
            if accessed >= cutoff {
                break 'pages;
            }
            previous = Some(accessed);
            selected.push(entry.id);
            if selected.len() == MAX_DELETES_PER_PASS {
                break 'pages;
            }
        }
        if count < PAGE_SIZE {
            break;
        }
    }
    Ok(selected)
}

async fn list_page(
    api: &GithubRestClient,
    page: usize,
    deadline: Instant,
) -> Result<CachePage, CleanupError> {
    Ok(api
        .get_json(
            &["caches"],
            &[
                ("key", PASSIVE_KEY_PREFIX),
                ("sort", "last_accessed_at"),
                ("direction", "asc"),
                ("per_page", &PAGE_SIZE.to_string()),
                ("page", &page.to_string()),
            ],
            MAX_PAGE_BODY,
            deadline,
            "listing passive caches",
        )
        .await?)
}

fn parse_github_timestamp(value: &str) -> Option<SystemTime> {
    value
        .parse::<Timestamp>()
        .ok()
        .and_then(|ts| SystemTime::try_from(ts).ok())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;
    use tokio::time::timeout_at;

    #[test]
    fn timestamps_preserve_utc_order_across_fractions_and_offsets() {
        let before = parse_github_timestamp("2024-02-29T23:59:59.999999999Z").unwrap();
        let after = parse_github_timestamp("2024-03-01T01:00:00+01:00").unwrap();
        assert_eq!(
            after.duration_since(before).unwrap(),
            Duration::from_nanos(1)
        );
        assert!(parse_github_timestamp("2023-02-29T00:00:00Z").is_none());
        assert!(parse_github_timestamp("2024-02-30T00:00:00Z").is_none());
    }

    #[tokio::test]
    async fn cleanup_retries_list_and_delete_and_reports_progress_when_throttled() {
        timeout_at(Instant::now() + Duration::from_secs(3), async {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let url = format!("http://{}", listener.local_addr().unwrap());
            let api = GithubRestClient::new("test-token", "owner/repo", &url).unwrap();
            let page = r#"{"actions_caches":[{"id":11,"key":"nix/passive/v1/old","last_accessed_at":"2026-08-01T00:00:00Z"},{"id":12,"key":"nix/passive/v1/also-old","last_accessed_at":"2026-08-01T00:00:00Z"}]}"#;
            let listed = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{page}", page.len());
            let unavailable = b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
            let server = tokio::spawn(async move {
                let replies: &[&[u8]] = &[
                    unavailable, listed.as_bytes(), unavailable,
                    b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n",
                    b"HTTP/1.1 429 Too Many Requests\r\nRetry-After: 360\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                ];
                crate::backend::test_http::serve(listener, replies).await
            });
            let now = parse_github_timestamp("2026-08-11T00:00:00Z").unwrap();
            let pacer = RatePacer::new(NonZeroU32::MAX, NonZeroU32::MIN);
            let deadline = Instant::now() + Duration::from_secs(2);
            assert_eq!(cleanup_at(&api, 2, now, deadline, &pacer).await.unwrap(), 1);
            let requests = server.await.unwrap();
            assert!(requests[0].starts_with("GET /repos/owner/repo/actions/caches?"));
            assert!(requests[1].contains("key=nix%2Fpassive%2Fv1%2F"));
            assert!(requests[2].starts_with("DELETE /repos/owner/repo/actions/caches/11 "));
            assert!(requests[3].starts_with("DELETE /repos/owner/repo/actions/caches/11 "));
            assert!(requests[4].starts_with("DELETE /repos/owner/repo/actions/caches/12 "));
        }).await.unwrap();
    }

    #[tokio::test]
    async fn a_full_backlog_stops_listing_with_a_bounded_set_of_candidates() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let api = GithubRestClient::new("test-token", "owner/repo", &url).unwrap();
        let server = tokio::spawn(async move {
            let page = |first: u64| {
                let entries = (first..first + PAGE_SIZE as u64)
                    .map(|id| {
                        serde_json::json!({
                            "id": id, "key": format!("{PASSIVE_KEY_PREFIX}{id}"),
                            "last_accessed_at": "2026-08-01T00:00:00Z",
                        })
                    })
                    .collect::<Vec<_>>();
                let body = serde_json::json!({"total_count": 100_000, "actions_caches": entries});
                crate::backend::test_http::json_reply("200 OK", &body.to_string())
            };
            let first = page(1);
            let second = page(101);
            crate::backend::test_http::serve(listener, &[first.as_bytes(), second.as_bytes()]).await
        });
        let cutoff = parse_github_timestamp("2026-08-09T00:00:00Z").unwrap();
        let deadline = Instant::now() + Duration::from_secs(2);
        let selected = list_stale_ids(&api, cutoff, deadline).await.unwrap();
        assert_eq!(
            selected,
            (1..=MAX_DELETES_PER_PASS as u64).collect::<Vec<_>>()
        );
        let requests = server.await.unwrap();
        assert!(requests[1].contains("page=2"));
    }
}
