//! Retention cleanup for passively captured GitHub Actions cache entries.

use std::collections::HashSet;
use std::time::{Duration, SystemTime};

use anyhow::Context as _;
use reqwest::{Client, Response, StatusCode};
use serde::Deserialize;

use crate::github::env_value;

const PASSIVE_KEY_PREFIX: &str = "nix/passive/v1/";
const API_VERSION: &str = "2026-03-10";
const PAGE_SIZE: usize = 100;
const MAX_LIST_PAGES: usize = 100;
const MAX_DELETIONS: usize = PAGE_SIZE * MAX_LIST_PAGES;
// Kept modest: GitHub's secondary rate limits key on concurrent mutations,
// and a retention pass is deadline-free background work.
const DELETE_CONCURRENCY: usize = 4;
const REQUEST_BUDGET: Duration = Duration::from_secs(10);
// Wide enough to absorb 429 backoffs without abandoning the pass.
const CLEANUP_BUDGET: Duration = Duration::from_mins(5);
const MAX_ERROR_BODY_BYTES: usize = 2_048;

pub(crate) fn cleanup(retention_days: u64) -> anyhow::Result<usize> {
    if retention_days == 0 {
        tracing::debug!("passive cache cleanup disabled");
        return Ok(0);
    }

    run_with_budget(
        &CleanupConfig::from_env()?,
        retention_days,
        SystemTime::now(),
    )
}

/// Build the runtime and run [`cleanup_at`] under [`CLEANUP_BUDGET`]. The
/// timeout future MUST be constructed inside `block_on`: `tokio::time::timeout`
/// registers its timer with the current reactor at creation, and evaluating it
/// as the `block_on` argument panics with "there is no reactor running".
fn run_with_budget(
    config: &CleanupConfig,
    retention_days: u64,
    now: SystemTime,
) -> anyhow::Result<usize> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .context("building passive cache cleanup runtime")?;
    runtime
        .block_on(async {
            tokio::time::timeout(CLEANUP_BUDGET, cleanup_at(config, retention_days, now)).await
        })
        .context("passive cache cleanup exceeded its 60s budget")?
}

#[derive(Clone)]
struct CleanupConfig {
    client: Client,
    api_base: String,
    repository: String,
    token: String,
}

impl CleanupConfig {
    fn from_env() -> anyhow::Result<Self> {
        Self::new(
            env_value("GITHUB_TOKEN"),
            env_value("GITHUB_REPOSITORY"),
            env_value("GITHUB_API_URL"),
        )
    }

    fn new(
        token: Option<String>,
        repository: Option<String>,
        api_base: Option<String>,
    ) -> anyhow::Result<Self> {
        let token = token.context(
            "GITHUB_TOKEN is required to clean passive cache entries; grant actions: write",
        )?;
        let repository =
            repository.context("GITHUB_REPOSITORY is required to clean passive cache entries")?;
        validate_repository(&repository)?;
        let api_base = api_base.unwrap_or_else(|| "https://api.github.com".to_owned());
        let api_base = api_base.trim_end_matches('/').to_owned();
        anyhow::ensure!(!api_base.is_empty(), "GITHUB_API_URL must not be empty");
        let client = Client::builder()
            .timeout(REQUEST_BUDGET)
            .user_agent("gha-nix-cache")
            .build()
            .context("building GitHub REST client")?;
        Ok(Self {
            client,
            api_base,
            repository,
            token,
        })
    }

    fn caches_url(&self) -> String {
        format!("{}/repos/{}/actions/caches", self.api_base, self.repository)
    }
}

fn validate_repository(repository: &str) -> anyhow::Result<()> {
    let mut segments = repository.split('/');
    let owner = segments.next().unwrap_or_default();
    let repo = segments.next().unwrap_or_default();
    anyhow::ensure!(
        !owner.is_empty() && !repo.is_empty() && segments.next().is_none(),
        "GITHUB_REPOSITORY must have the form owner/repository"
    );
    anyhow::ensure!(
        owner.bytes().all(is_repository_byte) && repo.bytes().all(is_repository_byte),
        "GITHUB_REPOSITORY contains characters that are unsafe in a REST path"
    );
    Ok(())
}

const fn is_repository_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.')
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
    config: &CleanupConfig,
    retention_days: u64,
    now: SystemTime,
) -> anyhow::Result<usize> {
    if retention_days == 0 {
        return Ok(0);
    }

    let cutoff = cutoff_timestamp(now, retention_days)?;
    // The listed IDs are deleted unconditionally: the REST cache API offers
    // no precondition (no If-Match / If-Unmodified-Since) and no GET-by-ID,
    // so a re-list-and-confirm before each DELETE would still be a TOCTOU
    // race while doubling the request budget. A restore landing in the
    // seconds between listing and deletion evicts an entry that was already
    // idle for the full retention window; the cost is one miss on a
    // short-TTL locality copy that repopulates passively on next use --
    // the same race GitHub's own 7-day eviction has.
    let stale_ids = list_stale_ids(config, cutoff).await?;
    let stale_count = stale_ids.len();
    let mut deleted_count = 0usize;
    for ids in stale_ids.chunks(DELETE_CONCURRENCY) {
        let mut deletions = tokio::task::JoinSet::new();
        for &id in ids {
            let config = config.clone();
            deletions.spawn(async move { delete_cache(&config, id).await });
        }
        while let Some(result) = deletions.join_next().await {
            deleted_count += usize::from(result.context("passive cache deletion task failed")??);
        }
    }
    tracing::info!(
        stale = stale_count,
        deleted = deleted_count,
        "passive cache retention cleanup complete"
    );
    Ok(deleted_count)
}

async fn list_stale_ids(
    config: &CleanupConfig,
    cutoff: GithubTimestamp,
) -> anyhow::Result<Vec<u64>> {
    let mut stale_ids = Vec::new();
    let mut seen_ids = HashSet::new();
    let mut previous_access = None;
    let mut complete = false;

    for page_number in 1..=MAX_LIST_PAGES {
        let page = list_page(config, page_number).await?;
        anyhow::ensure!(
            page.actions_caches.len() <= PAGE_SIZE,
            "GitHub returned more than {PAGE_SIZE} cache entries on one page"
        );
        let page_len = page.actions_caches.len();

        for cache in page.actions_caches {
            anyhow::ensure!(
                cache.key.starts_with(PASSIVE_KEY_PREFIX),
                "GitHub returned cache key {:?} outside passive prefix {PASSIVE_KEY_PREFIX:?}",
                cache.key
            );
            // Offset pagination over a mutable, last_accessed_at-sorted list:
            // an insertion by a concurrent job pushes the tail of one page to
            // the head of the next, so a repeated ID is expected, not corrupt.
            if !seen_ids.insert(cache.id) {
                tracing::debug!(
                    id = cache.id,
                    "cache ID repeated across pages; already processed"
                );
                continue;
            }
            let accessed = parse_github_timestamp(&cache.last_accessed_at).with_context(|| {
                format!("parsing last_accessed_at for GitHub cache ID {}", cache.id)
            })?;
            if let Some(previous) = previous_access {
                anyhow::ensure!(
                    accessed >= previous,
                    "GitHub cache listing was not ordered by last_accessed_at ascending"
                );
            }
            previous_access = Some(accessed);

            if accessed >= cutoff {
                complete = true;
                break;
            }
            anyhow::ensure!(
                stale_ids.len() < MAX_DELETIONS,
                "passive cache cleanup exceeds the {MAX_DELETIONS}-entry deletion bound"
            );
            stale_ids.push(cache.id);
        }

        // A short page is the end of the listing. The reported total_count is
        // deliberately NOT a terminator: it changes while scanning, and a
        // boundary entry repeated across pages would inflate a raw running
        // count past it, ending the scan with unread pages of stale entries.
        if complete || page_len < PAGE_SIZE {
            complete = true;
            break;
        }
    }

    anyhow::ensure!(
        complete,
        "passive cache scan exceeds the {MAX_LIST_PAGES}-page listing bound"
    );
    Ok(stale_ids)
}

async fn list_page(config: &CleanupConfig, page: usize) -> anyhow::Result<CachePage> {
    let mut url = reqwest::Url::parse(&config.caches_url())
        .context("building passive GitHub cache list URL")?;
    url.query_pairs_mut()
        .append_pair("key", PASSIVE_KEY_PREFIX)
        .append_pair("sort", "last_accessed_at")
        .append_pair("direction", "asc")
        .append_pair("per_page", &PAGE_SIZE.to_string())
        .append_pair("page", &page.to_string());
    let response = config
        .client
        .get(url)
        .bearer_auth(&config.token)
        .header("Accept", "application/vnd.github+json")
        .header("X-GitHub-Api-Version", API_VERSION)
        .send()
        .await
        .with_context(|| format!("listing passive GitHub caches (page {page})"))?;
    let response = expect_status(response, StatusCode::OK, "listing passive caches").await?;
    let body = response
        .bytes()
        .await
        .context("reading passive cache list response")?;
    serde_json::from_slice(&body).context("decoding passive cache list response")
}

async fn delete_cache(config: &CleanupConfig, id: u64) -> anyhow::Result<bool> {
    // GitHub's secondary rate limits throttle bursts of mutations; a 429 on
    // a best-effort eviction is never worth failing over, so back off per
    // retry-after and, if the limit persists, leave the entry for the next
    // retention pass.
    const RATE_LIMIT_ATTEMPTS: u32 = 3;
    const MAX_BACKOFF: Duration = Duration::from_secs(30);
    for attempt in 1..=RATE_LIMIT_ATTEMPTS {
        let response = config
            .client
            .delete(format!("{}/{id}", config.caches_url()))
            .bearer_auth(&config.token)
            .header("Accept", "application/vnd.github+json")
            .header("X-GitHub-Api-Version", API_VERSION)
            .send()
            .await
            .with_context(|| format!("deleting passive GitHub cache ID {id}"))?;
        if response.status() == StatusCode::NOT_FOUND {
            tracing::debug!(id, "passive cache already deleted by another job");
            return Ok(false);
        }
        if response.status() == StatusCode::TOO_MANY_REQUESTS {
            if attempt == RATE_LIMIT_ATTEMPTS {
                tracing::warn!(
                    id,
                    attempts = RATE_LIMIT_ATTEMPTS,
                    "passive cache deletion rate-limited; leaving the entry for the next retention pass"
                );
                return Ok(false);
            }
            let backoff = header_value(&response, "retry-after")
                .and_then(|value| value.trim().parse().ok())
                .map_or(Duration::from_secs(2 << attempt), Duration::from_secs)
                .min(MAX_BACKOFF);
            tracing::debug!(
                id,
                attempt,
                backoff_s = backoff.as_secs(),
                "429 on passive cache deletion; backing off"
            );
            tokio::time::sleep(backoff).await;
            continue;
        }
        expect_status(
            response,
            StatusCode::NO_CONTENT,
            &format!("deleting passive cache ID {id}"),
        )
        .await?;
        return Ok(true);
    }
    unreachable!("every rate-limit attempt either returns or continues")
}

async fn expect_status(
    response: Response,
    expected: StatusCode,
    operation: &str,
) -> anyhow::Result<Response> {
    let status = response.status();
    if status == expected {
        return Ok(response);
    }

    let retry_after = header_value(&response, "retry-after");
    let rate_remaining = header_value(&response, "x-ratelimit-remaining");
    let rate_reset = header_value(&response, "x-ratelimit-reset");
    let content_length = response.content_length();
    let body = if content_length.is_some_and(|length| length > MAX_ERROR_BODY_BYTES as u64) {
        format!("<response body exceeds {MAX_ERROR_BODY_BYTES} bytes>")
    } else {
        let bytes = response.bytes().await.unwrap_or_default();
        let bytes = &bytes[..bytes.len().min(MAX_ERROR_BODY_BYTES)];
        String::from_utf8_lossy(bytes).replace(['\r', '\n'], " ")
    };
    let rate = format!(
        "retry-after={}, rate-remaining={}, rate-reset={}",
        retry_after.as_deref().unwrap_or("unknown"),
        rate_remaining.as_deref().unwrap_or("unknown"),
        rate_reset.as_deref().unwrap_or("unknown")
    );
    anyhow::bail!("{operation}: GitHub REST returned {status} ({rate}): {body}")
}

fn header_value(response: &Response, name: &str) -> Option<String> {
    response
        .headers()
        .get(name)
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned)
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
struct GithubTimestamp {
    seconds: u64,
    nanos: u32,
}

fn cutoff_timestamp(now: SystemTime, retention_days: u64) -> anyhow::Result<GithubTimestamp> {
    let seconds = retention_days
        .checked_mul(24 * 60 * 60)
        .context("passive-retention-days is too large")?;
    let cutoff = now
        .checked_sub(Duration::from_secs(seconds))
        .context("passive-retention-days reaches before the Unix epoch")?;
    let since_epoch = cutoff
        .duration_since(SystemTime::UNIX_EPOCH)
        .context("passive cache cutoff predates the Unix epoch")?;
    Ok(GithubTimestamp {
        seconds: since_epoch.as_secs(),
        nanos: since_epoch.subsec_nanos(),
    })
}

fn parse_github_timestamp(value: &str) -> anyhow::Result<GithubTimestamp> {
    let value = value
        .strip_suffix('Z')
        .context("timestamp must use the UTC Z suffix")?;
    let (date, time) = value.split_once('T').context("timestamp must contain T")?;
    let mut date_parts = date.split('-');
    let year = parse_component(date_parts.next(), 4, "year")?;
    let month = parse_component(date_parts.next(), 2, "month")?;
    let day = parse_component(date_parts.next(), 2, "day")?;
    anyhow::ensure!(
        date_parts.next().is_none(),
        "timestamp date has extra fields"
    );

    let (clock, fraction) = time
        .split_once('.')
        .map_or((time, None), |(clock, fraction)| (clock, Some(fraction)));
    let mut clock_parts = clock.split(':');
    let hour = parse_component(clock_parts.next(), 2, "hour")?;
    let minute = parse_component(clock_parts.next(), 2, "minute")?;
    let second = parse_component(clock_parts.next(), 2, "second")?;
    anyhow::ensure!(
        clock_parts.next().is_none(),
        "timestamp time has extra fields"
    );
    anyhow::ensure!(
        hour < 24 && minute < 60 && second < 60,
        "timestamp time is out of range"
    );

    let nanos = parse_fraction(fraction)?;
    let days = days_since_unix_epoch(year, month, day)?;
    let seconds = days
        .checked_mul(24 * 60 * 60)
        .and_then(|value| value.checked_add(u64::from(hour) * 60 * 60))
        .and_then(|value| value.checked_add(u64::from(minute) * 60))
        .and_then(|value| value.checked_add(u64::from(second)))
        .context("timestamp is too large")?;
    Ok(GithubTimestamp { seconds, nanos })
}

fn parse_component(value: Option<&str>, width: usize, name: &str) -> anyhow::Result<u32> {
    let value = value.with_context(|| format!("timestamp is missing {name}"))?;
    anyhow::ensure!(
        value.len() == width && value.bytes().all(|byte| byte.is_ascii_digit()),
        "timestamp {name} is invalid"
    );
    value
        .parse()
        .with_context(|| format!("timestamp {name} is invalid"))
}

fn parse_fraction(value: Option<&str>) -> anyhow::Result<u32> {
    let Some(value) = value else {
        return Ok(0);
    };
    anyhow::ensure!(
        !value.is_empty() && value.len() <= 9 && value.bytes().all(|byte| byte.is_ascii_digit()),
        "timestamp fractional seconds are invalid"
    );
    let parsed: u32 = value
        .parse()
        .context("timestamp fractional seconds are invalid")?;
    Ok(parsed * 10_u32.pow(u32::try_from(9 - value.len()).unwrap_or_default()))
}

fn days_since_unix_epoch(year: u32, month: u32, day: u32) -> anyhow::Result<u64> {
    anyhow::ensure!(year >= 1970, "timestamp predates the Unix epoch");
    anyhow::ensure!((1..=12).contains(&month), "timestamp month is out of range");
    let month_days = [
        31,
        28 + u32::from(is_leap_year(year)),
        31,
        30,
        31,
        30,
        31,
        31,
        30,
        31,
        30,
        31,
    ];
    anyhow::ensure!(
        (1..=month_days[usize::try_from(month - 1).unwrap_or_default()]).contains(&day),
        "timestamp day is out of range"
    );

    let prior_year = u64::from(year - 1);
    let leap_days =
        prior_year / 4 - prior_year / 100 + prior_year / 400 - (1969 / 4 - 1969 / 100 + 1969 / 400);
    let whole_years = u64::from(year - 1970)
        .checked_mul(365)
        .context("timestamp year is too large")?;
    let prior_month_days: u64 = month_days[..usize::try_from(month - 1).unwrap_or_default()]
        .iter()
        .map(|days| u64::from(*days))
        .sum();
    whole_years
        .checked_add(leap_days)
        .and_then(|value| value.checked_add(prior_month_days))
        .and_then(|value| value.checked_add(u64::from(day - 1)))
        .context("timestamp date is too large")
}

const fn is_leap_year(year: u32) -> bool {
    year.is_multiple_of(4) && (!year.is_multiple_of(100) || year.is_multiple_of(400))
}

#[cfg(test)]
mod tests {
    use std::fmt::Write as _;
    use std::io::{Read as _, Write as _};
    use std::net::TcpListener;
    use std::thread;

    use super::*;

    const NOW: &str = "2026-08-11T00:00:00Z";

    fn now() -> SystemTime {
        let timestamp = parse_github_timestamp(NOW).unwrap();
        SystemTime::UNIX_EPOCH + Duration::new(timestamp.seconds, timestamp.nanos)
    }

    fn response(status: &str, body: &str, headers: &[(&str, &str)]) -> String {
        let mut response = format!(
            "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n",
            body.len()
        );
        for (name, value) in headers {
            write!(response, "{name}: {value}\r\n").unwrap();
        }
        response.push_str("\r\n");
        response.push_str(body);
        response
    }

    fn start_mock(responses: Vec<String>) -> (String, thread::JoinHandle<Vec<String>>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let handle = thread::spawn(move || {
            responses
                .into_iter()
                .map(|response| {
                    let (mut stream, _) = listener.accept().unwrap();
                    stream
                        .set_read_timeout(Some(Duration::from_secs(2)))
                        .unwrap();
                    let mut request = Vec::new();
                    let mut buffer = [0_u8; 1024];
                    while !request.windows(4).any(|window| window == b"\r\n\r\n") {
                        let read = stream.read(&mut buffer).unwrap();
                        if read == 0 {
                            break;
                        }
                        request.extend_from_slice(&buffer[..read]);
                    }
                    stream.write_all(response.as_bytes()).unwrap();
                    String::from_utf8(request).unwrap()
                })
                .collect()
        });
        (format!("http://{address}"), handle)
    }

    fn config(api_base: String) -> CleanupConfig {
        CleanupConfig::new(
            Some("test-token".to_owned()),
            Some("owner/repo".to_owned()),
            Some(api_base),
        )
        .unwrap()
    }

    /// Every test runs the PRODUCTION runtime + budget wrapper, so a timer
    /// constructed outside the reactor (the verify-published panic) fails
    /// here instead of in the post step of every consumer.
    fn run_cleanup(config: &CleanupConfig, days: u64) -> anyhow::Result<usize> {
        run_with_budget(config, days, now())
    }

    #[test]
    fn zero_days_short_circuits_without_http() {
        let config = config("not a URL".to_owned());
        assert_eq!(run_cleanup(&config, 0).unwrap(), 0);
    }

    #[test]
    fn deletes_only_strictly_stale_passive_entries_by_id() {
        let page = serde_json::json!({
            "total_count": 3,
            "actions_caches": [
                {"id": 11, "key": "nix/passive/v1/a", "last_accessed_at": "2026-08-08T23:59:59Z"},
                {"id": 12, "key": "nix/passive/v1/b", "last_accessed_at": "2026-08-08T23:59:59.5Z"},
                {"id": 13, "key": "nix/passive/v1/c", "last_accessed_at": "2026-08-09T00:00:00Z"}
            ]
        })
        .to_string();
        let (base, server) = start_mock(vec![
            response("200 OK", &page, &[]),
            response("204 No Content", "", &[]),
            response("204 No Content", "", &[]),
        ]);

        assert_eq!(run_cleanup(&config(base), 2).unwrap(), 2);
        let requests = server.join().unwrap();
        assert!(requests[0].starts_with("GET /repos/owner/repo/actions/caches?"));
        assert!(requests[0].contains("key=nix%2Fpassive%2Fv1%2F"));
        assert!(requests[0].contains("sort=last_accessed_at"));
        assert!(requests[0].contains("direction=asc"));
        assert!(requests[0].contains("per_page=100"));
        assert!(requests[0].contains("page=1"));
        assert!(
            requests[0]
                .to_ascii_lowercase()
                .contains("authorization: bearer test-token")
        );
        assert!(
            requests[0]
                .to_ascii_lowercase()
                .contains("x-github-api-version: 2026-03-10")
        );
        assert!(requests[1].starts_with("DELETE /repos/owner/repo/actions/caches/11 "));
        assert!(requests[2].starts_with("DELETE /repos/owner/repo/actions/caches/12 "));
    }

    #[test]
    fn already_deleted_cache_is_an_idempotent_race() {
        let page = serde_json::json!({
            "total_count": 1,
            "actions_caches": [
                {"id": 14, "key": "nix/passive/v1/race", "last_accessed_at": "2026-08-01T00:00:00Z"}
            ]
        })
        .to_string();
        let (base, server) = start_mock(vec![
            response("200 OK", &page, &[]),
            response("404 Not Found", r#"{"message":"Not Found"}"#, &[]),
        ]);

        assert_eq!(run_cleanup(&config(base), 2).unwrap(), 0);
        assert_eq!(server.join().unwrap().len(), 2);
    }

    #[test]
    fn repeated_id_across_page_boundary_is_skipped_not_fatal() {
        // A concurrent job inserting a passive entry mid-scan shifts the
        // offset pages, so the tail of page 1 reappears as the head of page 2.
        let stale = |id: u64| {
            serde_json::json!({
                "id": id,
                "key": format!("nix/passive/v1/{id}"),
                "last_accessed_at": "2026-08-01T00:00:00Z"
            })
        };
        let page_one = serde_json::json!({
            "total_count": 101,
            "actions_caches": (1..=100).map(stale).collect::<Vec<_>>()
        })
        .to_string();
        let page_two = serde_json::json!({
            "total_count": 101,
            "actions_caches": [
                stale(100),
                {"id": 101, "key": "nix/passive/v1/fresh", "last_accessed_at": "2026-08-10T00:00:00Z"}
            ]
        })
        .to_string();
        let mut responses = vec![
            response("200 OK", &page_one, &[]),
            response("200 OK", &page_two, &[]),
        ];
        responses.extend((0..100).map(|_| response("204 No Content", "", &[])));
        let (base, server) = start_mock(responses);

        assert_eq!(run_cleanup(&config(base), 2).unwrap(), 100);
        let requests = server.join().unwrap();
        assert_eq!(requests.len(), 102);
        let deletions = requests[2..]
            .iter()
            .filter(|request| request.starts_with("DELETE /repos/owner/repo/actions/caches/"))
            .count();
        assert_eq!(deletions, 100);
    }

    #[test]
    fn duplicate_inflated_count_does_not_end_the_scan_early() {
        // total_count is 200 and a boundary duplicate makes two full pages
        // carry 200 raw but only 199 unique entries; a raw-count terminator
        // would stop here and strand ID 200 on the unread third page.
        let stale = |id: u64| {
            serde_json::json!({
                "id": id,
                "key": format!("nix/passive/v1/{id}"),
                "last_accessed_at": "2026-08-01T00:00:00Z"
            })
        };
        let page_one = serde_json::json!({
            "total_count": 200,
            "actions_caches": (1..=100).map(stale).collect::<Vec<_>>()
        })
        .to_string();
        let page_two = serde_json::json!({
            "total_count": 200,
            "actions_caches": std::iter::once(stale(100))
                .chain((101..=199).map(stale))
                .collect::<Vec<_>>()
        })
        .to_string();
        let page_three = serde_json::json!({
            "total_count": 200,
            "actions_caches": [stale(200)]
        })
        .to_string();
        let mut responses = vec![
            response("200 OK", &page_one, &[]),
            response("200 OK", &page_two, &[]),
            response("200 OK", &page_three, &[]),
        ];
        responses.extend((0..200).map(|_| response("204 No Content", "", &[])));
        let (base, server) = start_mock(responses);

        assert_eq!(run_cleanup(&config(base), 2).unwrap(), 200);
        assert_eq!(server.join().unwrap().len(), 203);
    }

    #[test]
    fn out_of_order_listing_is_rejected_before_any_deletion() {
        let page = serde_json::json!({
            "total_count": 2,
            "actions_caches": [
                {"id": 31, "key": "nix/passive/v1/late", "last_accessed_at": "2026-08-05T00:00:00Z"},
                {"id": 32, "key": "nix/passive/v1/early", "last_accessed_at": "2026-08-01T00:00:00Z"}
            ]
        })
        .to_string();
        let (base, server) = start_mock(vec![response("200 OK", &page, &[])]);

        let error = run_cleanup(&config(base), 2).unwrap_err();
        assert!(
            error
                .to_string()
                .contains("not ordered by last_accessed_at")
        );
        assert_eq!(server.join().unwrap().len(), 1);
    }

    #[test]
    fn rejects_a_durable_key_without_deleting_it() {
        let page = serde_json::json!({
            "total_count": 1,
            "actions_caches": [
                {"id": 21, "key": "nix/v1/durable", "last_accessed_at": "2026-08-01T00:00:00Z"}
            ]
        })
        .to_string();
        let (base, server) = start_mock(vec![response("200 OK", &page, &[])]);

        let error = run_cleanup(&config(base), 2).unwrap_err();
        assert!(error.to_string().contains("outside passive prefix"));
        let requests = server.join().unwrap();
        assert_eq!(requests.len(), 1);
    }

    #[test]
    fn missing_auth_and_denied_auth_are_explicit() {
        let missing = CleanupConfig::new(
            None,
            Some("owner/repo".to_owned()),
            Some("https://api.github.com".to_owned()),
        )
        .err()
        .unwrap();
        assert!(missing.to_string().contains("GITHUB_TOKEN"));
        assert!(missing.to_string().contains("actions: write"));

        let denied_body = r#"{"message":"Resource not accessible by integration"}"#;
        let (base, server) = start_mock(vec![response(
            "403 Forbidden",
            denied_body,
            &[
                ("X-RateLimit-Remaining", "0"),
                ("X-RateLimit-Reset", "12345"),
            ],
        )]);
        let denied = run_cleanup(&config(base), 2).unwrap_err().to_string();
        assert!(denied.contains("403 Forbidden"));
        assert!(denied.contains("rate-remaining=0"));
        assert!(denied.contains("Resource not accessible"));
        assert_eq!(server.join().unwrap().len(), 1);
    }

    #[test]
    fn timestamp_parser_handles_fractional_seconds_and_calendar_boundaries() {
        let before = parse_github_timestamp("2024-02-29T23:59:59.999999999Z").unwrap();
        let after = parse_github_timestamp("2024-03-01T00:00:00Z").unwrap();
        assert!(before < after);
        assert!(parse_github_timestamp("2023-02-29T00:00:00Z").is_err());
    }
}
