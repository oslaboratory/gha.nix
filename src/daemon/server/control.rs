//! The bearer-authorized control routes.

use std::time::Duration;

use hyper::body::Incoming;
use hyper::header::{AUTHORIZATION, HeaderMap};
use hyper::{Method, Request, StatusCode};
use subtle::ConstantTimeEq as _;
use tokio::time::{Instant, timeout};

use crate::daemon::Daemon;
use crate::daemon::control::{CONTROL_BODY_LIMIT, DrainRequest, EnqueueRequest, EnqueueResponse};
use crate::nar::StorePath;
use crate::otel::TraceContext;

use super::{Response, empty, json, read_body, text};

const ENQUEUE_BUDGET: Duration = Duration::from_millis(400);

pub(super) async fn route(daemon: &Daemon, request: Request<Incoming>) -> Response {
    if !authorized(request.headers(), daemon.token.as_bytes()) {
        return empty(StatusCode::UNAUTHORIZED);
    }
    match (request.method(), request.uri().path()) {
        (&Method::GET, "/api/status") => report(daemon).await,
        (&Method::POST, "/api/enqueue") => {
            let started = Instant::now();
            let parent = daemon.otel.request_context(request.headers());
            let response = enqueue(daemon, request.into_body(), parent).await;
            daemon.metrics.hook_call(started.elapsed());
            response
        }
        (&Method::POST, "/api/drain") => drain(daemon, request.into_body()).await,
        (&Method::POST, "/api/shutdown") => {
            daemon.request_shutdown();
            empty(StatusCode::ACCEPTED)
        }
        _ => empty(StatusCode::NOT_FOUND),
    }
}

pub(super) fn authorized(headers: &HeaderMap, expected: &[u8]) -> bool {
    let mut values = headers.get_all(AUTHORIZATION).into_iter();
    let Some(bearer) = values
        .next()
        .and_then(|value| value.as_bytes().strip_prefix(b"Bearer "))
    else {
        return false;
    };
    // The daemon always generates a fixed-length token, so length is public.
    values.next().is_none() && bool::from(bearer.ct_eq(expected))
}

async fn enqueue(daemon: &Daemon, body: Incoming, parent: Option<TraceContext>) -> Response {
    let body = match read_body(body, CONTROL_BODY_LIMIT).await {
        Ok(body) => body,
        Err(error) => return error.response(),
    };
    let Ok(request) = serde_json::from_slice::<EnqueueRequest<Vec<String>>>(&body) else {
        return text(StatusCode::BAD_REQUEST, "invalid enqueue request\n");
    };
    let paths = request
        .out_paths
        .iter()
        .map(|raw| StorePath::parse(raw))
        .collect::<Result<Vec<_>, _>>();
    let Ok(paths) = paths else {
        return text(StatusCode::BAD_REQUEST, "invalid store path\n");
    };
    match timeout(ENQUEUE_BUDGET, daemon.uploads.enqueue_paths(paths, parent)).await {
        Ok(Ok(queued)) => json(StatusCode::ACCEPTED, &EnqueueResponse { queued }),
        Ok(Err(error)) => {
            tracing::warn!(%error, "hook enqueue refused");
            text(
                StatusCode::SERVICE_UNAVAILABLE,
                "upload queue unavailable\n",
            )
        }
        Err(_) => text(StatusCode::SERVICE_UNAVAILABLE, "upload queue busy\n"),
    }
}

async fn drain(daemon: &Daemon, body: Incoming) -> Response {
    let body = match read_body(body, CONTROL_BODY_LIMIT).await {
        Ok(body) => body,
        Err(error) => return error.response(),
    };
    let Some(duration) = serde_json::from_slice::<DrainRequest>(&body)
        .ok()
        .and_then(|request| request.timeout())
    else {
        return text(StatusCode::BAD_REQUEST, "invalid drain request\n");
    };
    daemon.uploads.drain(Instant::now() + duration).await;
    report(daemon).await
}

async fn report(daemon: &Daemon) -> Response {
    match daemon.report().await {
        Ok(report) => json(StatusCode::OK, &report),
        Err(error) => {
            tracing::warn!(%error, "could not read hook failure log");
            text(
                StatusCode::INTERNAL_SERVER_ERROR,
                "cannot read hook failure log\n",
            )
        }
    }
}

#[cfg(test)]
mod tests {
    use hyper::header::{AUTHORIZATION, HeaderMap, HeaderValue};

    use super::authorized;

    #[test]
    fn rejects_duplicate_authorization_and_mismatched_tokens() {
        let mut headers = HeaderMap::new();
        headers.insert(AUTHORIZATION, HeaderValue::from_static("Bearer token"));
        assert!(authorized(&headers, b"token"));
        assert!(!authorized(&headers, b"tokeN"));
        headers.append(AUTHORIZATION, HeaderValue::from_static("Bearer token"));
        assert!(!authorized(&headers, b"token"));
    }
}
