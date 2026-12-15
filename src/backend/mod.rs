//! GitHub Actions cache v2 RPCs and packed NAR transfer.

mod blob;
mod entry;
mod env;
mod error;
pub mod retry;
mod twirp;

use std::time::Duration;

use bytes::{Bytes, BytesMut};
use reqwest::{Client, Response};
use tokio::time::Instant;

pub use entry::{
    CacheClass, GhaBackend, LookupHit, MAGIC, MAX_NARINFO_LEN, NarStream, PackedError,
    PackedHeader, UploadOutcome, UploadPayload, UploadRequest, parse_packed_header,
    write_packed_header,
};
pub(crate) use env::parse_http_base_url;
pub use env::{BackendEnv, ENV_RESULTS_URL, ENV_RUNTIME_TOKEN};
pub use error::{BackendError, BlobCode, ErrorClass, TwirpCode};
pub use twirp::BackendServiceMetrics;

use retry::{RetryFailure, RetryOutcome, RetryPolicy, retry_async};

pub(crate) fn http_client() -> Result<Client, BackendError> {
    Client::builder()
        .connect_timeout(Duration::from_secs(10))
        .read_timeout(Duration::from_secs(30))
        .tcp_nodelay(true)
        .pool_max_idle_per_host(32)
        .http2_adaptive_window(true)
        .redirect(reqwest::redirect::Policy::none())
        .retry(reqwest::retry::never())
        .build()
        .map_err(BackendError::from)
}

/// HTTP/1.1-only client for Azure Blob / proxy transfers so parallel 8 MiB
/// `PutBlock` uploads use independent TCP streams instead of multiplexing over
/// one HTTP/2 connection.
pub(crate) fn blob_http_client() -> Result<Client, BackendError> {
    Client::builder()
        .connect_timeout(Duration::from_secs(10))
        .read_timeout(Duration::from_secs(30))
        .tcp_nodelay(true)
        .pool_max_idle_per_host(32)
        .http1_only()
        .redirect(reqwest::redirect::Policy::none())
        .retry(reqwest::retry::never())
        .build()
        .map_err(BackendError::from)
}

/// Read at most `limit` bytes. A caller requiring a complete body reads one
/// extra byte to distinguish a limit violation from an exact-length response.
pub(crate) async fn read_body_prefix(
    response: &mut Response,
    limit: usize,
) -> Result<Bytes, BackendError> {
    let Some(first) = response.chunk().await? else {
        return Ok(Bytes::new());
    };
    if first.len() >= limit {
        return Ok(first.slice(..limit));
    }
    let Some(second) = response.chunk().await? else {
        return Ok(first);
    };
    let mut bytes = BytesMut::with_capacity(limit.min(first.len().saturating_add(second.len())));
    bytes.extend_from_slice(&first);
    bytes.extend_from_slice(&second[..second.len().min(limit - bytes.len())]);
    while bytes.len() < limit {
        let Some(chunk) = response.chunk().await? else {
            break;
        };
        bytes.extend_from_slice(&chunk[..chunk.len().min(limit - bytes.len())]);
    }
    Ok(bytes.freeze())
}

/// Limit attempts, their bodies, and retry waits under one absolute deadline.
pub(crate) async fn retry_http<T, F, Fut>(
    policy: RetryPolicy,
    deadline: Instant,
    operation: &'static str,
    classify: impl Fn(&BackendError) -> ErrorClass,
    mut op: F,
) -> Result<RetryOutcome<T>, RetryFailure<BackendError>>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = Result<T, BackendError>>,
{
    let now = Instant::now();
    let operation_budget = policy
        .operation_budget
        .min(deadline.saturating_duration_since(now));
    let policy = RetryPolicy {
        operation_budget,
        ..policy
    };
    let mut attempts = 0_u64;
    if !operation_budget.is_zero()
        && let Ok(result) = tokio::time::timeout_at(
            now + operation_budget,
            retry_async(&policy, classify, || {
                attempts += 1;
                op()
            }),
        )
        .await
    {
        return result;
    }
    Err(RetryFailure {
        error: BackendError::Timeout(operation),
        attempts,
        retries: attempts.saturating_sub(1),
    })
}

#[cfg(test)]
pub(crate) mod test_http {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    use tokio::net::TcpListener;

    pub(crate) fn json_reply(status: &str, body: &str) -> String {
        format!(
            "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
    }

    pub(crate) async fn serve(listener: TcpListener, replies: &[&[u8]]) -> Vec<String> {
        let mut requests = Vec::with_capacity(replies.len());
        for reply in replies {
            let (mut conn, _) = listener.accept().await.unwrap();
            let mut request = Vec::new();
            let head_end = loop {
                if let Some(end) = request.windows(4).position(|bytes| bytes == b"\r\n\r\n") {
                    break end + 4;
                }
                assert!(conn.read_buf(&mut request).await.unwrap() > 0);
            };
            let head = std::str::from_utf8(&request[..head_end]).unwrap();
            let body_len = head
                .lines()
                .find_map(|line| {
                    let (name, value) = line.split_once(':')?;
                    name.eq_ignore_ascii_case("content-length")
                        .then(|| value.trim().parse::<usize>().unwrap())
                })
                .unwrap_or_default();
            while request.len() < head_end + body_len {
                assert!(conn.read_buf(&mut request).await.unwrap() > 0);
            }
            requests.push(String::from_utf8_lossy(&request).into_owned());
            conn.write_all(reply).await.unwrap();
            conn.shutdown().await.unwrap();
        }
        requests
    }
}
