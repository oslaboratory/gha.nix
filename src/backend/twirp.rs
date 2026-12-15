//! The three JSON RPCs in the GitHub Actions `CacheService` v2 protocol.

use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime};

use bytes::Bytes;
use reqwest::header::{AUTHORIZATION, CONTENT_TYPE, HeaderValue, USER_AGENT};
use reqwest::{Client, StatusCode};
use serde::{Deserialize, Serialize};
use tokio::time::Instant;
use url::Url;

use crate::github::PRODUCT_USER_AGENT;

use super::error::is_http_url;
use super::retry::{
    RatePacer, RetryFailure, RetryOutcome, RetryPolicy, parse_retry_after,
    transient_with_retry_after,
};
use super::{BackendEnv, BackendError, ErrorClass, TwirpCode, read_body_prefix, retry_http};

const SERVICE: &str = "github.actions.results.api.v1.CacheService";
const MAX_RPC_BODY: usize = 64 * 1024;
pub(super) const PACER_SCOPE: &str = "cache upload pacer";
const PACER_WAIT: Duration = Duration::from_secs(5);

#[derive(Clone, Copy, PartialEq, Eq)]
enum Rpc {
    Create,
    Finalize,
    Lookup,
}

impl Rpc {
    fn method(self) -> &'static str {
        match self {
            Self::Create => "CreateCacheEntry",
            Self::Finalize => "FinalizeCacheEntryUpload",
            Self::Lookup => "GetCacheEntryDownloadURL",
        }
    }

    fn classify(self, error: &BackendError) -> ErrorClass {
        match (self, error.class()) {
            (Self::Lookup, ErrorClass::UncertainCommit) => {
                transient_with_retry_after(error.retry_after())
            }
            (Self::Create | Self::Finalize, ErrorClass::RateLimited { .. }) => ErrorClass::Fatal,
            (_, class) => class,
        }
    }
}

#[derive(Serialize)]
struct KeyVersionRequest<'a> {
    key: &'a str,
    version: &'a str,
}

#[derive(Serialize)]
struct FinalizeRequest<'a> {
    key: &'a str,
    size_bytes: String,
    version: &'a str,
}

#[derive(Deserialize)]
struct CreateReply {
    ok: bool,
    #[serde(default)]
    signed_upload_url: String,
    #[serde(default)]
    message: String,
}

#[derive(Deserialize)]
struct FinalizeReply {
    ok: bool,
}

#[derive(Deserialize)]
struct LookupReply {
    ok: bool,
    #[serde(default)]
    signed_download_url: String,
    #[serde(default)]
    matched_key: String,
    #[serde(default)]
    message: String,
}

#[derive(Deserialize)]
struct WireError {
    #[serde(default)]
    code: String,
    #[serde(default)]
    msg: String,
}

pub(super) enum CreateResult {
    Reserved { signed_upload_url: Url },
    Taken,
    WriteDenied,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum FinalizeResult {
    Committed,
    Unconfirmed,
}

/// Cumulative Twirp counters, sampled independently as requests progress.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BackendServiceMetrics {
    pub twirp_calls: u64,
    pub twirp_retries: u64,
    pub twirp_rate_limited: u64,
}

#[derive(Default)]
struct TwirpCounters {
    calls: AtomicU64,
    retries: AtomicU64,
    rate_limited: AtomicU64,
}

pub(super) struct TwirpClient {
    http: Client,
    base: Url,
    authorization: HeaderValue,
    counters: TwirpCounters,
}

impl fmt::Debug for TwirpClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TwirpClient")
            .field("base", &BackendError::redact_url(self.base.as_str()))
            .finish_non_exhaustive()
    }
}

impl TwirpClient {
    pub(super) fn new(env: &BackendEnv, http: Client) -> Self {
        Self {
            http,
            base: env.results_url().clone(),
            authorization: env.authorization(),
            counters: TwirpCounters::default(),
        }
    }

    pub(super) fn service_metrics(&self) -> BackendServiceMetrics {
        BackendServiceMetrics {
            twirp_calls: self.counters.calls.load(Ordering::Relaxed),
            twirp_retries: self.counters.retries.load(Ordering::Relaxed),
            twirp_rate_limited: self.counters.rate_limited.load(Ordering::Relaxed),
        }
    }

    fn record_response_error(&self, error: BackendError) -> BackendError {
        if matches!(error.class(), ErrorClass::RateLimited { .. }) {
            self.counters.rate_limited.fetch_add(1, Ordering::Relaxed);
        }
        error
    }

    pub(super) async fn create_cache_entry(
        &self,
        key: &str,
        version: &str,
        pacer: Option<&RatePacer>,
    ) -> Result<RetryOutcome<CreateResult>, RetryFailure<BackendError>> {
        match self
            .call(
                Rpc::Create,
                &KeyVersionRequest { key, version },
                pacer,
                decode_create,
            )
            .await
        {
            Err(failure) => match failure.error {
                BackendError::Twirp {
                    code: TwirpCode::AlreadyExists,
                    ..
                } => Ok(RetryOutcome {
                    value: CreateResult::Taken,
                    attempts: failure.attempts,
                    retries: failure.retries,
                }),
                BackendError::WriteDenied => Ok(RetryOutcome {
                    value: CreateResult::WriteDenied,
                    attempts: failure.attempts,
                    retries: failure.retries,
                }),
                _ => Err(failure),
            },
            success => success,
        }
    }

    pub(super) async fn finalize_cache_entry_upload(
        &self,
        key: &str,
        version: &str,
        size: u64,
    ) -> Result<RetryOutcome<FinalizeResult>, RetryFailure<BackendError>> {
        self.call(
            Rpc::Finalize,
            &FinalizeRequest {
                key,
                size_bytes: size.to_string(),
                version,
            },
            None,
            |bytes| {
                let reply: FinalizeReply = serde_json::from_slice(bytes)
                    .map_err(|_| BackendError::Decode(Rpc::Finalize.method()))?;
                Ok(if reply.ok {
                    FinalizeResult::Committed
                } else {
                    FinalizeResult::Unconfirmed
                })
            },
        )
        .await
    }

    pub(super) async fn get_cache_entry_download_url(
        &self,
        key: &str,
        version: &str,
    ) -> Result<RetryOutcome<Option<Url>>, RetryFailure<BackendError>> {
        match self
            .call(
                Rpc::Lookup,
                &KeyVersionRequest { key, version },
                None,
                |bytes| decode_lookup(bytes, key),
            )
            .await
        {
            Err(failure)
                if matches!(
                    failure.error,
                    BackendError::Twirp {
                        code: TwirpCode::NotFound,
                        ..
                    }
                ) =>
            {
                Ok(RetryOutcome {
                    value: None,
                    attempts: failure.attempts,
                    retries: failure.retries,
                })
            }
            other => other,
        }
    }

    async fn call<T>(
        &self,
        rpc: Rpc,
        request: &impl Serialize,
        pacer: Option<&RatePacer>,
        decode: impl Fn(&[u8]) -> Result<T, BackendError>,
    ) -> Result<RetryOutcome<T>, RetryFailure<BackendError>> {
        let method = rpc.method();
        let mut url = self.base.clone();
        url.path_segments_mut()
            .expect("the configured HTTP URL has path segments")
            .pop_if_empty()
            .extend(["twirp", SERVICE, method]);
        let body = Bytes::from(serde_json::to_vec(request).map_err(|_| RetryFailure {
            error: BackendError::Encode(method),
            attempts: 0,
            retries: 0,
        })?);
        let policy = if rpc == Rpc::Lookup {
            RetryPolicy::default_read()
        } else {
            RetryPolicy::default_write()
        };
        let deadline = Instant::now() + policy.operation_budget;
        let mut tried = false;
        let result = retry_http(
            policy,
            deadline,
            method,
            |error| rpc.classify(error),
            || {
                let is_retry = std::mem::replace(&mut tried, true);
                self.attempt(rpc, &url, &body, pacer, &decode, is_retry)
            },
        )
        .await;
        result.map_err(|mut failure| {
            if rpc != Rpc::Lookup && matches!(failure.error.class(), ErrorClass::Transient) {
                failure.error = failure.error.uncertain(method);
            }
            failure
        })
    }

    async fn attempt<T>(
        &self,
        rpc: Rpc,
        url: &Url,
        body: &Bytes,
        pacer: Option<&RatePacer>,
        decode: &impl Fn(&[u8]) -> Result<T, BackendError>,
        is_retry: bool,
    ) -> Result<T, BackendError> {
        if let Some(pacer) = pacer
            && !pacer.acquire(Instant::now() + PACER_WAIT).await
        {
            return Err(BackendError::RateLimited {
                retry_after: Some(pacer.interval()),
                scope: PACER_SCOPE,
            });
        }
        let method = rpc.method();
        let request = self
            .http
            .post(url.clone())
            .header(AUTHORIZATION, self.authorization.clone())
            .header(CONTENT_TYPE, "application/json")
            .header(USER_AGENT, PRODUCT_USER_AGENT)
            .body(body.clone())
            .build()?;
        self.counters.calls.fetch_add(1, Ordering::Relaxed);
        if is_retry {
            self.counters.retries.fetch_add(1, Ordering::Relaxed);
        }
        let mut response = self.http.execute(request).await.map_err(|error| {
            let after_connect = !error.is_connect() && !error.is_builder() && !error.is_redirect();
            let error = BackendError::from(error);
            if rpc == Rpc::Finalize && after_connect {
                error.uncertain(method)
            } else {
                error
            }
        })?;
        let status = response.status();
        let retry_after = parse_retry_after(response.headers(), SystemTime::now());
        if status == StatusCode::TOO_MANY_REQUESTS {
            return Err(self.record_response_error(BackendError::RateLimited {
                retry_after,
                scope: "cache service",
            }));
        }
        let decoded = match read_body_prefix(&mut response, MAX_RPC_BODY + 1).await {
            Ok(bytes) if bytes.len() > MAX_RPC_BODY => Err(BackendError::PayloadTooLarge {
                operation: method,
                limit: MAX_RPC_BODY as u64,
            }),
            Ok(bytes) if status.is_success() => decode(&bytes),
            Ok(bytes) => {
                return Err(self.record_response_error(decode_failure(
                    rpc,
                    status,
                    retry_after,
                    &bytes,
                )));
            }
            Err(error) => Err(error),
        };
        decoded.map_err(|error| {
            let uncertain = rpc == Rpc::Finalize && status.is_server_error()
                || rpc != Rpc::Lookup
                    && status.is_success()
                    && (rpc == Rpc::Finalize || error.class() == ErrorClass::Fatal);
            if uncertain {
                error.uncertain(method)
            } else {
                error
            }
        })
    }
}

fn decode_create(bytes: &[u8]) -> Result<CreateResult, BackendError> {
    let reply: CreateReply =
        serde_json::from_slice(bytes).map_err(|_| BackendError::Decode(Rpc::Create.method()))?;
    if reply.ok {
        return Ok(CreateResult::Reserved {
            signed_upload_url: blob_url(&reply.signed_upload_url)?,
        });
    }
    if reply.message.starts_with("cache write denied:") {
        Ok(CreateResult::WriteDenied)
    } else {
        Ok(CreateResult::Taken)
    }
}

fn decode_lookup(bytes: &[u8], key: &str) -> Result<Option<Url>, BackendError> {
    let reply: LookupReply =
        serde_json::from_slice(bytes).map_err(|_| BackendError::Decode(Rpc::Lookup.method()))?;
    if !reply.ok {
        if reply.message.contains("cache read denied:") {
            return Err(BackendError::Twirp {
                operation: Rpc::Lookup.method(),
                code: TwirpCode::PermissionDenied,
                status: StatusCode::OK,
                retry_after: None,
            });
        }
        return Ok(None);
    }
    if reply.matched_key != key {
        return Err(BackendError::InvalidResponse(
            "lookup did not match the requested cache key",
        ));
    }
    blob_url(&reply.signed_download_url).map(Some)
}

fn blob_url(raw: &str) -> Result<Url, BackendError> {
    let invalid =
        || BackendError::InvalidResponse("cache service returned an invalid signed blob URL");
    let url = Url::parse(raw).map_err(|_| invalid())?;
    if !is_http_url(&url)
        || !url.username().is_empty()
        || url.password().is_some()
        || url.fragment().is_some()
    {
        return Err(invalid());
    }
    Ok(url)
}

fn decode_failure(
    rpc: Rpc,
    status: StatusCode,
    retry_after: Option<Duration>,
    bytes: &[u8],
) -> BackendError {
    let operation = rpc.method();
    if let Ok(wire) = serde_json::from_slice::<WireError>(bytes) {
        if rpc != Rpc::Lookup && wire.msg.starts_with("cache write denied:") {
            return BackendError::WriteDenied;
        }
        if rpc == Rpc::Lookup && wire.msg.contains("cache read denied:") {
            return BackendError::Twirp {
                operation,
                code: TwirpCode::PermissionDenied,
                status,
                retry_after,
            };
        }
        if !wire.code.is_empty() {
            let code = TwirpCode::from_wire(&wire.code);
            if rpc != Rpc::Lookup && code == TwirpCode::PermissionDenied {
                return BackendError::WriteDenied;
            }
            return BackendError::Twirp {
                operation,
                code,
                status,
                retry_after,
            };
        }
    }
    if rpc != Rpc::Lookup && status == StatusCode::FORBIDDEN {
        return BackendError::WriteDenied;
    }
    BackendError::HttpStatus {
        operation,
        status,
        retry_after,
    }
}

#[cfg(test)]
mod tests {
    use super::super::test_http::{json_reply, serve};
    use super::*;
    use tokio::net::TcpListener;

    #[test]
    fn finalization_keeps_the_int64_size_as_a_json_string() {
        let wire = serde_json::to_string(&FinalizeRequest {
            key: "k",
            size_bytes: "123".to_owned(),
            version: "v",
        })
        .unwrap();
        assert_eq!(wire, r#"{"key":"k","size_bytes":"123","version":"v"}"#);
    }

    #[test]
    fn malformed_hits_and_bad_routes_are_not_misses() {
        assert!(matches!(
            decode_lookup(b"{}", "wanted"),
            Err(BackendError::Decode("GetCacheEntryDownloadURL"))
        ));
        for body in [
            br#"{"ok":true,"matched_key":"wanted"}"#.as_slice(),
            br#"{"ok":true,"matched_key":"another","signed_download_url":"https://example.com/body"}"#,
        ] {
            assert!(matches!(
                decode_lookup(body, "wanted"),
                Err(BackendError::InvalidResponse(_))
            ));
        }
        let bad_route = decode_failure(
            Rpc::Lookup,
            StatusCode::NOT_FOUND,
            None,
            br#"{"code":"bad_route","msg":"SECRET"}"#,
        );
        assert!(matches!(
            bad_route,
            BackendError::Twirp {
                code: TwirpCode::BadRoute,
                ..
            }
        ));
        assert!(!format!("{bad_route} {bad_route:?}").contains("SECRET"));
        assert!(matches!(
            decode_lookup(
                br#"{"ok":false,"message":"cache read denied: scope"}"#,
                "wanted"
            ),
            Err(BackendError::Twirp {
                code: TwirpCode::PermissionDenied,
                ..
            })
        ));
    }

    #[test]
    fn only_the_conflict_code_or_explicit_rejection_means_taken() {
        let rejected = decode_create(br#"{"ok":false}"#).unwrap();
        assert!(matches!(rejected, CreateResult::Taken));
        let aborted = decode_failure(
            Rpc::Create,
            StatusCode::CONFLICT,
            None,
            br#"{"code":"aborted","msg":"conflict"}"#,
        );
        assert!(matches!(
            aborted,
            BackendError::Twirp {
                code: TwirpCode::Aborted,
                ..
            }
        ));
        assert!(matches!(
            decode_failure(
                Rpc::Create,
                StatusCode::FORBIDDEN,
                None,
                br#"{"code":"permission_denied","msg":"forbidden"}"#,
            ),
            BackendError::WriteDenied
        ));
        assert!(matches!(
            decode_failure(
                Rpc::Finalize,
                StatusCode::FORBIDDEN,
                None,
                br#"{"code":"permission_denied","msg":"scope is read-only"}"#,
            ),
            BackendError::WriteDenied
        ));
        assert!(matches!(
            decode_failure(Rpc::Create, StatusCode::FORBIDDEN, None, b"Forbidden"),
            BackendError::WriteDenied
        ));
        assert!(matches!(
            decode_failure(
                Rpc::Create,
                StatusCode::UNAUTHORIZED,
                None,
                br#"{"code":"unauthenticated","msg":"token expired"}"#,
            ),
            BackendError::Twirp {
                code: TwirpCode::Other,
                status: StatusCode::UNAUTHORIZED,
                ..
            }
        ));
        assert!(matches!(
            decode_failure(Rpc::Create, StatusCode::UNAUTHORIZED, None, b"Unauthorized"),
            BackendError::HttpStatus {
                status: StatusCode::UNAUTHORIZED,
                ..
            }
        ));
        assert!(matches!(
            decode_failure(
                Rpc::Lookup,
                StatusCode::FORBIDDEN,
                None,
                br#"{"code":"permission_denied","msg":"forbidden"}"#,
            ),
            BackendError::Twirp {
                code: TwirpCode::PermissionDenied,
                ..
            }
        ));
    }

    #[tokio::test]
    async fn lookup_retries_a_post_whose_response_body_was_interrupted() {
        tokio::time::timeout(Duration::from_secs(2), async {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let base = format!("http://{}/runner/", listener.local_addr().unwrap());
            let env = BackendEnv::new(&base, "test-bearer".to_owned()).unwrap();
            let client = TwirpClient::new(&env, super::super::http_client().unwrap());
            let server = tokio::spawn(async move {
                let miss = json_reply("200 OK", r#"{"ok":false}"#);
                serve(listener, &[
                    b"HTTP/1.1 200 OK\r\nContent-Length: 13\r\nConnection: close\r\n\r\n{\"ok\":",
                    miss.as_bytes(),
                ]).await
            });
            let outcome = client.get_cache_entry_download_url("key", "version").await.unwrap();
            assert!(outcome.value.is_none());
            assert_eq!((outcome.attempts, outcome.retries), (2, 1));
            assert_eq!(
                client.service_metrics(),
                BackendServiceMetrics { twirp_calls: 2, twirp_retries: 1, twirp_rate_limited: 0 },
            );
            let requests = server.await.unwrap();
            for request in requests {
                assert!(request.starts_with("POST /runner/twirp/github.actions.results.api.v1.CacheService/GetCacheEntryDownloadURL "));
                assert!(request.ends_with(r#"{"key":"key","version":"version"}"#));
            }
        }).await.unwrap();
    }
}
