//! GitHub Actions REST requests, workflow files, and safe log output.

use std::fs::OpenOptions;
use std::io::{self, Write as _};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use anyhow::Context as _;
use reqwest::header::{ACCEPT, AUTHORIZATION, HeaderValue, LOCATION, USER_AGENT};
use reqwest::{Client, Method, Response, StatusCode};
use serde::de::DeserializeOwned;
use tokio::time::Instant;
use tracing_subscriber::EnvFilter;
use url::{Host, Url};

use crate::backend::retry::{RatePacer, RetryPolicy, parse_github_rate_limit, parse_retry_after};
use crate::backend::{
    BackendError, ErrorClass, http_client, parse_http_base_url, read_body_prefix, retry_http,
};

pub(crate) const PRODUCT_USER_AGENT: &str = concat!("gha-nix-cache/", env!("CARGO_PKG_VERSION"));
const API_VERSION: &str = "2026-03-10";
const REQUEST_BUDGET: Duration = Duration::from_secs(10);
const MAX_ERROR_BODY: usize = 4 * 1024;

pub(crate) struct GithubRestClient {
    client: Client,
    log_blob_client: Client,
    actions: Url,
    authorization: HeaderValue,
}

impl GithubRestClient {
    pub(crate) fn from_env() -> Result<Self, BackendError> {
        let token = env_value("GITHUB_TOKEN").ok_or(BackendError::Config(
            "GITHUB_TOKEN is required for the Actions API",
        ))?;
        let repository = env_value("GITHUB_REPOSITORY").ok_or(BackendError::Config(
            "GITHUB_REPOSITORY is required for the Actions API",
        ))?;
        let api_url = env_value("GITHUB_API_URL");
        Self::new(
            &token,
            &repository,
            api_url.as_deref().unwrap_or("https://api.github.com"),
        )
    }

    pub(crate) fn new(token: &str, repository: &str, api_url: &str) -> Result<Self, BackendError> {
        let (owner, repo) = repository
            .split_once('/')
            .filter(|(owner, repo)| {
                valid_repository_segment(owner) && valid_repository_segment(repo)
            })
            .ok_or(BackendError::Config(
                "GITHUB_REPOSITORY must have the form owner/repository",
            ))?;
        let mut actions = parse_http_base_url(api_url, true).map_err(|_| {
            BackendError::Config(
                "GITHUB_API_URL must use HTTPS or loopback HTTP without credentials, query or fragment",
            )
        })?;
        actions
            .path_segments_mut()
            .expect("an HTTP base URL has path segments")
            .pop_if_empty()
            .extend(["repos", owner, repo, "actions"]);
        let mut authorization = HeaderValue::try_from(format!("Bearer {token}"))
            .map_err(|_| BackendError::Config("GITHUB_TOKEN is not a valid HTTP header value"))?;
        authorization.set_sensitive(true);
        Ok(Self {
            client: http_client()?,
            log_blob_client: http_client()?,
            actions,
            authorization,
        })
    }

    pub(crate) async fn get_json<T: DeserializeOwned>(
        &self,
        path: &[&str],
        query: &[(&str, &str)],
        limit: usize,
        deadline: Instant,
        operation: &'static str,
    ) -> Result<T, BackendError> {
        let mut url = self.url(path);
        if !query.is_empty() {
            url.query_pairs_mut().extend_pairs(query.iter().copied());
        }
        retry_rest(deadline, operation, || async {
            let mut response = self.request(Method::GET, &url).await?;
            if response.status() != StatusCode::OK {
                return Err(rest_error(response, operation).await);
            }
            let body = read_body_prefix(&mut response, limit + 1).await?;
            if body.len() > limit {
                return Err(BackendError::PayloadTooLarge {
                    operation,
                    limit: limit as u64,
                });
            }
            serde_json::from_slice(&body).map_err(|_| BackendError::Decode(operation))
        })
        .await
    }

    pub(crate) async fn get_job_logs(
        &self,
        job_id: u64,
        limit: usize,
        deadline: Instant,
    ) -> Result<Option<Vec<u8>>, BackendError> {
        const OPERATION: &str = "reading GitHub job logs";
        let url = self.url(&["jobs", &job_id.to_string(), "logs"]);
        retry_rest(deadline, OPERATION, || async {
            let response = self.request(Method::GET, &url).await?;
            match response.status() {
                StatusCode::OK => read_log_body(response, limit).await.map(Some),
                StatusCode::NOT_FOUND | StatusCode::GONE => Ok(None),
                StatusCode::MOVED_PERMANENTLY
                | StatusCode::FOUND
                | StatusCode::SEE_OTHER
                | StatusCode::TEMPORARY_REDIRECT
                | StatusCode::PERMANENT_REDIRECT => {
                    let url = log_blob_url(&response, self.actions.scheme() == "http")?;
                    drop(response);
                    self.read_log_blob(url, limit, deadline).await
                }
                _ => Err(rest_error(response, OPERATION).await),
            }
        })
        .await
    }

    async fn read_log_blob(
        &self,
        url: Url,
        limit: usize,
        deadline: Instant,
    ) -> Result<Option<Vec<u8>>, BackendError> {
        const OPERATION: &str = "downloading GitHub job logs";
        let budget = deadline.saturating_duration_since(Instant::now());
        if budget.is_zero() {
            return Err(BackendError::Timeout(OPERATION));
        }
        // A fresh request carries no API headers. The client also refuses any further redirect.
        let response = self
            .log_blob_client
            .get(url)
            .timeout(budget.min(REQUEST_BUDGET))
            .send()
            .await?;
        match response.status() {
            StatusCode::OK => read_log_body(response, limit).await.map(Some),
            StatusCode::NOT_FOUND | StatusCode::GONE => Ok(None),
            status => Err(BackendError::HttpStatus {
                operation: OPERATION,
                status,
                retry_after: parse_retry_after(response.headers(), SystemTime::now()),
            }),
        }
    }

    pub(crate) async fn delete_cache(
        &self,
        id: u64,
        deadline: Instant,
        pacer: &RatePacer,
    ) -> Result<bool, BackendError> {
        const OPERATION: &str = "deleting passive cache";
        let url = self.url(&["caches", &id.to_string()]);
        retry_rest(deadline, OPERATION, || async {
            if !pacer.acquire(deadline).await {
                return Err(BackendError::Timeout(OPERATION));
            }
            let response = self.request(Method::DELETE, &url).await?;
            match response.status() {
                StatusCode::NO_CONTENT => Ok(true),
                StatusCode::NOT_FOUND => Ok(false),
                _ => Err(rest_error(response, OPERATION).await),
            }
        })
        .await
    }

    fn url(&self, path: &[&str]) -> Url {
        let mut url = self.actions.clone();
        url.path_segments_mut()
            .expect("an HTTP base URL has path segments")
            .extend(path.iter().copied());
        url
    }

    async fn request(&self, method: Method, url: &Url) -> Result<Response, BackendError> {
        Ok(self
            .client
            .request(method, url.clone())
            .timeout(REQUEST_BUDGET)
            .header(AUTHORIZATION, self.authorization.clone())
            .header(ACCEPT, "application/vnd.github+json")
            .header(USER_AGENT, PRODUCT_USER_AGENT)
            .header("x-github-api-version", API_VERSION)
            .send()
            .await?)
    }
}

fn log_blob_url(response: &Response, allow_loopback_http: bool) -> Result<Url, BackendError> {
    let invalid = BackendError::InvalidHeader("Location");
    let Some(url) = response
        .headers()
        .get(LOCATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| Url::parse(value).ok())
    else {
        return Err(invalid);
    };
    let trusted_transport = match (url.scheme(), url.host()) {
        ("https", Some(_)) => true,
        ("http", Some(Host::Ipv4(addr))) => allow_loopback_http && addr.is_loopback(),
        ("http", Some(Host::Ipv6(addr))) => allow_loopback_http && addr.is_loopback(),
        _ => false,
    };
    if trusted_transport
        && url.username().is_empty()
        && url.password().is_none()
        && url.fragment().is_none()
    {
        Ok(url)
    } else {
        Err(invalid)
    }
}

async fn read_log_body(mut response: Response, limit: usize) -> Result<Vec<u8>, BackendError> {
    let capacity = response
        .content_length()
        .and_then(|length| usize::try_from(length).ok())
        .unwrap_or_default()
        .min(limit);
    let mut body = Vec::with_capacity(capacity);
    while let Some(chunk) = response.chunk().await? {
        let remaining = limit - body.len();
        let take = remaining.min(chunk.len());
        let needed = body.len() + take;
        if needed > body.capacity() {
            let capacity = body.capacity().saturating_mul(2).max(needed).min(limit);
            body.reserve_exact(capacity - body.len());
        }
        body.extend_from_slice(&chunk[..take]);
        if take < chunk.len() {
            let last_line = body.iter().rposition(|byte| *byte == b'\n');
            body.truncate(last_line.map_or(0, |index| index + 1));
            break;
        }
    }
    Ok(body)
}

fn valid_repository_segment(value: &str) -> bool {
    !matches!(value, "" | "." | "..")
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
}

async fn retry_rest<T, F, Fut>(
    deadline: Instant,
    operation: &'static str,
    op: F,
) -> Result<T, BackendError>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = Result<T, BackendError>>,
{
    let policy = RetryPolicy {
        operation_budget: deadline.saturating_duration_since(Instant::now()),
        ..RetryPolicy::default_read()
    };
    retry_http(
        policy,
        deadline,
        operation,
        |error| match error {
            BackendError::Timeout(_) => ErrorClass::Fatal,
            _ => error.class(),
        },
        op,
    )
    .await
    .map(|outcome| outcome.value)
    .map_err(|failure| failure.error)
}

async fn rest_error(mut response: Response, operation: &'static str) -> BackendError {
    let status = response.status();
    let now = SystemTime::now();
    let mut limit = parse_github_rate_limit(status, response.headers(), "", now);
    if status == StatusCode::FORBIDDEN && limit.is_none() {
        let body = match read_body_prefix(&mut response, MAX_ERROR_BODY).await {
            Ok(body) => body,
            Err(error) => return error,
        };
        limit = parse_github_rate_limit(
            status,
            response.headers(),
            &String::from_utf8_lossy(&body),
            now,
        );
    }
    if let Some(retry_after) = limit {
        return BackendError::RateLimited {
            retry_after: Some(retry_after),
            scope: "GitHub REST",
        };
    }
    BackendError::HttpStatus {
        operation,
        status,
        retry_after: parse_retry_after(response.headers(), now),
    }
}

pub fn env_value(name: &str) -> Option<String> {
    std::env::var(name)
        .ok()
        .filter(|value| !value.trim().is_empty())
}

#[must_use]
pub fn runner_temp() -> PathBuf {
    std::env::var_os("RUNNER_TEMP")
        .filter(|path| !path.is_empty())
        .map_or_else(std::env::temp_dir, PathBuf::from)
}

#[must_use]
pub fn resolve_log_filter(explicit: Option<&str>) -> String {
    resolve_filter(explicit, env_value)
}

fn resolve_filter(explicit: Option<&str>, get: impl Fn(&str) -> Option<String>) -> String {
    if let Some(spec) = explicit.map(str::trim).filter(|spec| !spec.is_empty()) {
        return spec.to_owned();
    }
    if let Some(mut spec) = get("RUST_LOG") {
        spec.truncate(spec.trim_end().len());
        spec.replace_range(..spec.len() - spec.trim_start().len(), "");
        if !spec.is_empty() {
            return spec;
        }
    }
    let debug = get("RUNNER_DEBUG").is_some_and(|value| value.trim() == "1");
    if debug { "debug" } else { "info" }.to_owned()
}

pub fn init_tracing(explicit: Option<&str>) {
    let filter =
        EnvFilter::try_new(resolve_log_filter(explicit)).unwrap_or_else(|_| EnvFilter::new("info"));
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(io::stdout)
        .without_time()
        .with_ansi(!in_actions())
        .try_init();
}

fn in_actions() -> bool {
    std::env::var_os("GITHUB_ACTIONS").is_some()
}

/// Closes its workflow group when the caller leaves scope, including on error.
#[must_use]
pub struct Group<W: io::Write = io::Stdout> {
    out: W,
    opened: bool,
}

impl Group {
    pub fn new(title: &str) -> Self {
        Self::start(io::stdout(), title, in_actions())
    }
}

impl<W: io::Write> Group<W> {
    fn start(mut out: W, title: &str, actions: bool) -> Self {
        let mut sanitized = String::with_capacity(title.len());
        for (index, part) in title.split("##[").enumerate() {
            if index != 0 {
                // The runner recognizes legacy commands anywhere on the line.
                sanitized.push_str("## [");
            }
            for ch in part.chars() {
                match ch {
                    '%' if actions => sanitized.push_str("%25"),
                    ch if ch.is_control() => sanitized.push(' '),
                    ch => sanitized.push(ch),
                }
            }
        }
        let opened = if actions {
            writeln!(out, "::group::{sanitized}").is_ok()
        } else {
            let _ = writeln!(out, "-- {sanitized}");
            false
        };
        Self { out, opened }
    }
}

impl<W: io::Write> Drop for Group<W> {
    fn drop(&mut self) {
        if self.opened {
            let _ = writeln!(self.out, "::endgroup::");
        }
    }
}

/// Print captured output without allowing it to issue workflow commands.
///
/// # Errors
///
/// Returns the first write failure, including a failure to restore commands.
pub fn write_sanitized_block(out: &mut impl io::Write, lines: &[&str]) -> io::Result<()> {
    let token = data_encoding::HEXLOWER.encode(&rand::random::<[u8; 16]>());
    writeln!(out, "::stop-commands::{token}")?;
    let body = lines.iter().try_for_each(|line| writeln!(out, "{line}"));
    body.and(writeln!(out, "::{token}::"))
}

/// Append workflow records, including values already framed by a heredoc delimiter.
///
/// # Errors
///
/// Fails when the named environment variable is absent or its file cannot be written.
pub fn append_workflow_file(var: &str, lines: &[impl AsRef<str>]) -> anyhow::Result<()> {
    let path = std::env::var_os(var).with_context(|| format!("{var} is not set"))?;
    append_workflow_path(Path::new(&path), lines).with_context(|| format!("appending to {var}"))
}

fn append_workflow_path(path: &Path, lines: &[impl AsRef<str>]) -> io::Result<()> {
    let mut file = OpenOptions::new().create(true).append(true).open(path)?;
    lines
        .iter()
        .try_for_each(|line| writeln!(file, "{}", line.as_ref()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn log_filter_precedence() {
        let env = |name: &str| match name {
            "RUST_LOG" => Some(" warn ".to_owned()),
            "RUNNER_DEBUG" => Some("1".to_owned()),
            _ => None,
        };
        assert_eq!(resolve_filter(Some("trace"), env), "trace");
        assert_eq!(resolve_filter(Some("  "), env), "warn");
        assert_eq!(
            resolve_filter(None, |name| env(name).filter(|_| name == "RUNNER_DEBUG")),
            "debug"
        );
        assert_eq!(resolve_filter(None, |_| None), "info");
    }

    #[test]
    fn group_title_cannot_inject_a_command_and_drop_closes_it() {
        let mut out = Vec::new();
        {
            let _group = Group::start(&mut out, "title%\r\n##[group]", true);
        }
        assert_eq!(
            out.as_slice(),
            b"::group::title%25  ## [group]\n::endgroup::\n".as_slice()
        );
    }

    #[test]
    fn block_uses_one_unrelated_resume_token() {
        let mut out = Vec::new();
        write_sanitized_block(&mut out, &["::group::forged", "##[group]forged"]).unwrap();
        let decoded = String::from_utf8(out).unwrap();
        let mut lines = decoded.lines();
        let token = lines
            .next()
            .unwrap()
            .strip_prefix("::stop-commands::")
            .unwrap();
        assert_eq!(
            data_encoding::HEXLOWER
                .decode(token.as_bytes())
                .unwrap()
                .len(),
            16
        );
        assert_eq!(lines.next(), Some("::group::forged"));
        assert_eq!(lines.next(), Some("##[group]forged"));
        assert_eq!(lines.next(), Some(format!("::{token}::").as_str()));
        assert_eq!(lines.next(), None);
    }

    #[test]
    fn appends_workflow_files_without_breaking_multiline_values() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("env");
        append_workflow_path(&path, &["first=one"]).unwrap();
        append_workflow_path(&path, &["config<<EOF", "two\nthree", "EOF"]).unwrap();
        assert_eq!(
            std::fs::read_to_string(path).unwrap(),
            "first=one\nconfig<<EOF\ntwo\nthree\nEOF\n"
        );
    }

    #[tokio::test]
    async fn retries_a_secondary_limit_on_the_enterprise_api_path() {
        use crate::backend::test_http::{json_reply, serve};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}/api/v3", listener.local_addr().unwrap());
        let api = GithubRestClient::new("test-token", "owner/repo", &base).unwrap();
        let server = tokio::spawn(async move {
            let limited = b"HTTP/1.1 403 Forbidden\r\nRetry-After: 0\r\n\
                Content-Length: 0\r\nConnection: close\r\n\r\n";
            let success = json_reply("200 OK", "42");
            serve(listener, &[limited, success.as_bytes()]).await
        });
        let number: u64 = api
            .get_json(
                &["jobs", "7"],
                &[],
                16,
                Instant::now() + Duration::from_secs(2),
                "job metadata",
            )
            .await
            .unwrap();
        assert_eq!(number, 42);
        for request in server.await.unwrap() {
            assert!(request.starts_with("GET /api/v3/repos/owner/repo/actions/jobs/7 "));
            assert!(request.contains("authorization: Bearer test-token"));
            assert!(request.contains(&format!("user-agent: {PRODUCT_USER_AGENT}")));
        }
    }

    #[tokio::test]
    async fn job_logs_retry_without_truncating_a_body_at_the_exact_limit() {
        use crate::backend::test_http::{json_reply, serve};
        use tokio::net::TcpListener;
        use tokio::time::timeout;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let api = GithubRestClient::new("test-token", "owner/repo", &base).unwrap();
        let logs = "first\nlast";
        let server = tokio::spawn(async move {
            let limited = b"HTTP/1.1 429 Too Many Requests\r\nRetry-After: 0\r\n\
                Content-Length: 0\r\nConnection: close\r\n\r\n";
            let success = json_reply("200 OK", logs);
            let missing = json_reply("404 Not Found", "");
            serve(listener, &[limited, success.as_bytes(), missing.as_bytes()]).await
        });
        let budget = Duration::from_secs(2);
        let deadline = Instant::now() + budget;
        let body = api.get_job_logs(7, logs.len(), deadline).await.unwrap();
        assert_eq!(body.as_deref(), Some(logs.as_bytes()));
        assert_eq!(
            api.get_job_logs(8, logs.len(), deadline).await.unwrap(),
            None
        );
        let requests = timeout(budget, server).await.unwrap().unwrap();
        for (job, request) in [7, 7, 8].into_iter().zip(requests) {
            assert!(
                request.starts_with(&format!("GET /repos/owner/repo/actions/jobs/{job}/logs "))
            );
            assert!(request.contains("authorization: Bearer test-token"));
        }
    }
}
