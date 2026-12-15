//! HTTP/1.1 transport for the Nix cache and daemon control endpoints.

mod cache;
mod control;

use std::convert::Infallible;
use std::io;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use http_body_util::{BodyExt as _, Full, LengthLimitError, Limited, combinators::UnsyncBoxBody};
use hyper::body::Incoming;
use hyper::header::{
    CONTENT_ENCODING, CONTENT_LENGTH, CONTENT_TYPE, HOST, HeaderMap, HeaderValue, RETRY_AFTER,
};
use hyper::service::service_fn;
use hyper::{Method, Request, StatusCode};
use hyper_util::rt::{TokioIo, TokioTimer};
use serde::Serialize;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;
use tokio::task::JoinSet;
use tokio::time::{Instant, sleep_until, timeout};

use crate::otel::exporter::{BODY_LIMIT as OTLP_BODY_LIMIT, Signal as OtelSignal};

use super::{Daemon, stopping};

pub(super) use cache::Cache;

pub(super) const MAX_CONNECTIONS: usize = 256;
const MIN_ACCEPT_BACKOFF: Duration = Duration::from_millis(10);
const MAX_ACCEPT_BACKOFF: Duration = Duration::from_millis(500);
const HEADER_TIMEOUT: Duration = Duration::from_secs(5);
const BODY_READ_TIMEOUT: Duration = Duration::from_secs(5);
const CONNECTION_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(5);
const CONNECTION_BUFFER_LIMIT: usize = 64 * 1024;
const PLAIN_TEXT: &str = "text/plain; charset=utf-8";

pub(super) type Body = UnsyncBoxBody<Bytes, io::Error>;

// This alias keeps the body type identical across streamed and buffered routes.
type Response = hyper::Response<Body>;

pub(super) async fn serve(daemon: &Arc<Daemon>, listener: TcpListener) -> io::Result<()> {
    let port = listener.local_addr()?.port();
    let mut shutdown = daemon.shutdown.subscribe();
    let slots = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    let mut connections = JoinSet::<()>::new();
    let mut retry_at = None;
    let mut backoff = MIN_ACCEPT_BACKOFF;
    let result = loop {
        let accept = async {
            if let Some(at) = retry_at {
                sleep_until(at).await;
            }
            let slot = Arc::clone(&slots)
                .acquire_owned()
                .await
                .map_err(io::Error::other)?;
            let (stream, _) = listener.accept().await?;
            Ok::<_, io::Error>((stream, slot))
        };
        let accepted = tokio::select! {
            biased;
            () = stopping(&mut shutdown) => break Ok(()),
            done = connections.join_next(), if !connections.is_empty() => {
                if let Some(Err(error)) = done {
                    tracing::warn!(%error, "HTTP connection task failed");
                }
                continue;
            }
            accepted = accept => accepted,
        };
        match accepted {
            Ok((stream, slot)) => {
                retry_at = None;
                backoff = MIN_ACCEPT_BACKOFF;
                let daemon = Arc::clone(daemon);
                connections.spawn(async move {
                    let _slot = slot;
                    connection(daemon, stream, port).await;
                });
            }
            Err(error) if retry_accept(&error) => {
                retry_at = Some(Instant::now() + backoff);
                backoff = (backoff * 2).min(MAX_ACCEPT_BACKOFF);
                tracing::warn!(%error, "delaying HTTP accept after transient error");
            }
            Err(error) => break Err(error),
        }
    };
    drop(listener);
    daemon.request_shutdown();
    while let Some(done) = connections.join_next().await {
        if let Err(error) = done {
            tracing::warn!(%error, "HTTP connection task failed during shutdown");
        }
    }
    result
}

fn retry_accept(error: &io::Error) -> bool {
    // Linux and macOS use 23 and 24 for ENFILE and EMFILE, respectively.
    matches!(error.raw_os_error(), Some(23 | 24))
        || matches!(
            error.kind(),
            io::ErrorKind::Interrupted
                | io::ErrorKind::ConnectionAborted
                | io::ErrorKind::WouldBlock
        )
}

async fn connection(daemon: Arc<Daemon>, stream: TcpStream, port: u16) {
    let _ = stream.set_nodelay(true);
    let mut shutdown = daemon.shutdown.subscribe();
    let service = service_fn(move |req| {
        let daemon = Arc::clone(&daemon);
        async move { Ok::<_, Infallible>(route(&daemon, req, port).await) }
    });
    let conn = hyper::server::conn::http1::Builder::new()
        .timer(TokioTimer::new())
        .header_read_timeout(HEADER_TIMEOUT)
        .max_buf_size(CONNECTION_BUFFER_LIMIT)
        .serve_connection(TokioIo::new(stream), service);
    tokio::pin!(conn);
    let result = tokio::select! {
        result = &mut conn => result,
        () = stopping(&mut shutdown) => {
            conn.as_mut().graceful_shutdown();
            let Ok(result) = timeout(CONNECTION_SHUTDOWN_TIMEOUT, conn).await else {
                tracing::debug!("HTTP connection exceeded shutdown grace period");
                return;
            };
            result
        }
    };
    if let Err(error) = result {
        tracing::debug!(%error, "HTTP connection ended with an error");
    }
}

async fn route(daemon: &Daemon, request: Request<Incoming>, port: u16) -> Response {
    if let Err(status) = validate_host(request.headers(), port) {
        return empty(status);
    }
    let path = request.uri().path();
    if path == "/api" || path.starts_with("/api/") {
        return control::route(daemon, request).await;
    }
    if request.method() == Method::PUT
        && !control::authorized(request.headers(), daemon.token.as_bytes())
    {
        return empty(StatusCode::UNAUTHORIZED);
    }
    if request.method() == Method::POST
        && let Some(signal) = OtelSignal::from_path(path)
    {
        return otlp(daemon, signal, request).await;
    }
    cache::route(daemon, request).await
}

fn validate_host(headers: &HeaderMap, port: u16) -> Result<(), StatusCode> {
    let hosts = headers.get_all(HOST);
    let mut hosts = hosts.iter();
    let host = hosts.next().ok_or(StatusCode::BAD_REQUEST)?;
    if hosts.next().is_some() {
        return Err(StatusCode::BAD_REQUEST);
    }
    let allowed = host
        .to_str()
        .ok()
        .and_then(|host| host.split_once(':'))
        .is_some_and(|(name, requested_port)| {
            matches!(name, "127.0.0.1" | "localhost")
                && !requested_port.starts_with(['+', '0'])
                && requested_port.parse::<u16>() == Ok(port)
        });
    if allowed {
        Ok(())
    } else {
        Err(StatusCode::FORBIDDEN)
    }
}

async fn otlp(daemon: &Daemon, signal: OtelSignal, request: Request<Incoming>) -> Response {
    if !daemon.otel.enabled() {
        return empty(StatusCode::NOT_FOUND);
    }
    if let Some(content_type) = request.headers().get(CONTENT_TYPE)
        && !content_type
            .to_str()
            .ok()
            .and_then(|value| value.split(';').next())
            .is_some_and(|value| value.trim().eq_ignore_ascii_case("application/json"))
    {
        return empty(StatusCode::UNSUPPORTED_MEDIA_TYPE);
    }
    let gzip = match request
        .headers()
        .get(CONTENT_ENCODING)
        .map(HeaderValue::as_bytes)
    {
        None => false,
        Some(encoding) if encoding.eq_ignore_ascii_case(b"identity") => false,
        Some(encoding) if encoding.eq_ignore_ascii_case(b"gzip") => true,
        Some(_) => return empty(StatusCode::UNSUPPORTED_MEDIA_TYPE),
    };
    let Some(_slot) = daemon.otel.body_slot() else {
        return otlp_busy();
    };
    let body = match read_body(request.into_body(), OTLP_BODY_LIMIT).await {
        Ok(body) => body,
        Err(error) => return error.response(),
    };
    if daemon.otel.forward(signal, body, gzip) {
        buffered(
            StatusCode::OK,
            "application/json",
            Bytes::from_static(b"{}"),
        )
    } else {
        otlp_busy()
    }
}

fn otlp_busy() -> Response {
    let mut reply = empty(StatusCode::SERVICE_UNAVAILABLE);
    reply
        .headers_mut()
        .insert(RETRY_AFTER, HeaderValue::from_static("2"));
    reply
}

#[derive(Clone, Copy)]
enum BodyReadError {
    Oversized,
    Deadline,
    Interrupted,
}

impl BodyReadError {
    fn response(self) -> Response {
        let (status, message) = match self {
            Self::Oversized => (
                StatusCode::PAYLOAD_TOO_LARGE,
                "request body exceeds its size limit\n",
            ),
            Self::Deadline => (StatusCode::REQUEST_TIMEOUT, "request body timed out\n"),
            Self::Interrupted => (StatusCode::BAD_REQUEST, "request body interrupted\n"),
        };
        text(status, message)
    }
}

async fn read_body(body: Incoming, limit: usize) -> Result<Bytes, BodyReadError> {
    timeout(BODY_READ_TIMEOUT, Limited::new(body, limit).collect())
        .await
        .map_err(|_| BodyReadError::Deadline)?
        .map(http_body_util::Collected::to_bytes)
        .map_err(|error| {
            if error.is::<LengthLimitError>() {
                BodyReadError::Oversized
            } else {
                BodyReadError::Interrupted
            }
        })
}

fn full(bytes: Bytes) -> Body {
    Full::new(bytes)
        .map_err(|never| match never {})
        .boxed_unsync()
}

fn response(
    status: StatusCode,
    content_type: &'static str,
    content_length: Option<u64>,
    body: Body,
) -> Response {
    let mut response = Response::new(body);
    *response.status_mut() = status;
    response
        .headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static(content_type));
    if let Some(bytes) = content_length {
        response
            .headers_mut()
            .insert(CONTENT_LENGTH, HeaderValue::from(bytes));
    }
    response
}

fn buffered(status: StatusCode, content_type: &'static str, bytes: Bytes) -> Response {
    // Hyper suppresses the body for HEAD and preserves Content-Length.
    response(status, content_type, Some(bytes.len() as u64), full(bytes))
}

fn text(status: StatusCode, message: &'static str) -> Response {
    buffered(status, PLAIN_TEXT, Bytes::from_static(message.as_bytes()))
}

fn json(status: StatusCode, value: &impl Serialize) -> Response {
    match serde_json::to_vec(value) {
        Ok(bytes) => buffered(status, "application/json", Bytes::from(bytes)),
        Err(error) => {
            tracing::error!(%error, "could not serialize daemon response");
            text(
                StatusCode::INTERNAL_SERVER_ERROR,
                "cannot encode response\n",
            )
        }
    }
}

fn empty(status: StatusCode) -> Response {
    let mut response = Response::new(full(Bytes::new()));
    *response.status_mut() = status;
    response
}

#[cfg(test)]
mod tests {
    use hyper::StatusCode;
    use hyper::header::{HOST, HeaderMap, HeaderValue};

    use super::{io, retry_accept, validate_host};

    #[test]
    fn accepts_again_after_fd_exhaustion_but_not_permission_denial() {
        assert!(retry_accept(&io::Error::from_raw_os_error(23)));
        assert!(retry_accept(&io::Error::from_raw_os_error(24)));
        assert!(!retry_accept(&io::Error::new(
            io::ErrorKind::PermissionDenied,
            "denied"
        )));
    }

    #[test]
    fn host_must_name_the_bound_loopback_port_once() {
        let mut headers = HeaderMap::new();
        assert_eq!(validate_host(&headers, 4321), Err(StatusCode::BAD_REQUEST));
        for host in [
            "example.com:4321",
            "localhost:4320",
            "127.0.0.1",
            "localhost:04321",
        ] {
            headers.insert(HOST, HeaderValue::from_static(host));
            assert_eq!(validate_host(&headers, 4321), Err(StatusCode::FORBIDDEN));
        }
        for host in ["localhost:4321", "127.0.0.1:4321"] {
            headers.insert(HOST, HeaderValue::from_static(host));
            assert_eq!(validate_host(&headers, 4321), Ok(()));
        }
        headers.append(HOST, HeaderValue::from_static("example.com:4321"));
        assert_eq!(validate_host(&headers, 4321), Err(StatusCode::BAD_REQUEST));
    }
}
