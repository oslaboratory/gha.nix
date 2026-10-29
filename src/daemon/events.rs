//! Built-path event sources.
//!
//! Preferred: determinate-nixd's documented SSE stream on
//! `/nix/var/determinate/determinate-nixd.socket` (`GET /events`,
//! `BuiltPathResponseEventV1 { drv, outputs }`; unknown events must be
//! ignored). Fallback: the stock-nix
//! post-build-hook installed by the action, which POSTs `/api/enqueue`;
//! that path needs nothing from this module.

use std::path::{Path, PathBuf};

use http_body_util::{BodyExt, Empty};
use hyper::body::Bytes;
use hyper_util::rt::TokioIo;
use tokio::net::UnixStream;

use crate::nar::StorePath;

/// Default determinate-nixd unix socket location.
pub const DETERMINATE_SOCKET: &str = "/nix/var/determinate/determinate-nixd.socket";

/// The event discriminant carrying freshly built outputs.
const BUILT_PATH_EVENT: &str = "BuiltPathResponseEventV1";

/// Which JIT source feeds the queue this run.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EventSource {
    /// Subscribed to determinate-nixd SSE; no hook required.
    DeterminateEvents(PathBuf),
    /// Stock nix: the action installs a post-build-hook that enqueues.
    Hook,
}

impl std::fmt::Display for EventSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::DeterminateEvents(_) => f.write_str("determinate-events"),
            Self::Hook => f.write_str("hook"),
        }
    }
}

/// Pick the event source: determinate SSE when its socket exists.
#[must_use]
pub fn detect() -> EventSource {
    let socket = Path::new(DETERMINATE_SOCKET);
    if socket.exists() {
        EventSource::DeterminateEvents(socket.to_path_buf())
    } else {
        EventSource::Hook
    }
}

/// Subscribe to the SSE stream and enqueue every built output.
///
/// On ANY failure this warns once and returns -- the daemon keeps serving
/// and the hook path remains available; an event-source hiccup must never
/// kill the daemon or fail the build.
pub async fn run_sse(socket: PathBuf, daemon: std::sync::Arc<crate::daemon::Daemon>) {
    if let Err(e) = sse_loop(&socket, &daemon).await {
        tracing::warn!(
            socket = %socket.display(),
            error = %e,
            "determinate-nixd event stream failed; relying on hook enqueues"
        );
    }
}

async fn sse_loop(
    socket: &Path,
    daemon: &crate::daemon::Daemon,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let stream = UnixStream::connect(socket).await?;
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream)).await?;
    tokio::spawn(async move {
        if let Err(e) = conn.await {
            tracing::debug!(error = %e, "determinate-nixd connection closed");
        }
    });
    let req = hyper::Request::get("http://localhost/events")
        .header("Accept", "text/event-stream")
        .body(Empty::<Bytes>::new())?;
    let resp = sender.send_request(req).await?;
    if !resp.status().is_success() {
        return Err(format!("GET /events returned {}", resp.status()).into());
    }
    tracing::info!("subscribed to determinate-nixd /events");

    let mut body = resp.into_body();
    let mut buffer: Vec<u8> = Vec::new();
    while let Some(frame) = body.frame().await {
        let frame = frame?;
        let Some(data) = frame.data_ref() else {
            continue;
        };
        buffer.extend_from_slice(data);
        while let Some(pos) = buffer.iter().position(|&b| b == b'\n') {
            let line: Vec<u8> = buffer.drain(..=pos).collect();
            let line = String::from_utf8_lossy(&line);
            let line = line.trim_end_matches(['\n', '\r']);
            if let Some(payload) = line.strip_prefix("data:") {
                handle_event(payload.trim_start(), daemon).await;
            }
        }
    }
    Err("event stream ended".into())
}

async fn handle_event(payload: &str, daemon: &crate::daemon::Daemon) {
    let Some(outputs) = extract_built_outputs(payload) else {
        tracing::trace!(%payload, "ignoring unknown event shape");
        return;
    };
    let mut paths = Vec::with_capacity(outputs.len());
    for raw in outputs {
        match StorePath::parse(&raw) {
            Ok(p) => paths.push(p),
            Err(e) => tracing::warn!(path = %raw, error = %e, "event output is not a store path"),
        }
    }
    // The post-build hook is not installed on this route, so the subscriber
    // records what the explicit Cachix push in `action-stop` must upload.
    if let Err(e) = crate::daemon::state::record_cachix_paths(&daemon.config.state_file, &paths) {
        tracing::warn!(error = %e, "recording built paths for the Cachix push");
    }
    daemon.enqueue_paths(paths).await;
}

/// Pull `outputs` out of a `BuiltPathResponseEventV1` event, parsing
/// defensively: the discriminant may appear as the documented `c` field, a
/// `type` field, or an envelope object keyed by the event name. Anything
/// else is "not our event".
#[must_use]
pub fn extract_built_outputs(payload: &str) -> Option<Vec<String>> {
    let value: serde_json::Value = serde_json::from_str(payload).ok()?;
    let object = value.as_object()?;
    let event = if is_built_path_marker(object.get("c")) || is_built_path_marker(object.get("type"))
    {
        object
    } else {
        object.get(BUILT_PATH_EVENT)?.as_object()?
    };
    let outputs = event.get("outputs")?.as_array()?;
    Some(
        outputs
            .iter()
            .filter_map(|v| v.as_str().map(str::to_owned))
            .collect(),
    )
}

fn is_built_path_marker(value: Option<&serde_json::Value>) -> bool {
    value.and_then(serde_json::Value::as_str) == Some(BUILT_PATH_EVENT)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn documented_event_shape_yields_outputs() {
        let payload = r#"{"v":"1","c":"BuiltPathResponseEventV1","drv":"/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-x.drv","outputs":["/nix/store/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb-x"]}"#;
        assert_eq!(
            extract_built_outputs(payload).unwrap(),
            vec!["/nix/store/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb-x".to_owned()]
        );
    }

    #[test]
    fn type_field_and_envelope_variants_are_accepted() {
        let typed = r#"{"type":"BuiltPathResponseEventV1","outputs":["/nix/store/cccccccccccccccccccccccccccccccc-y"]}"#;
        assert!(extract_built_outputs(typed).is_some());
        let envelope = r#"{"BuiltPathResponseEventV1":{"outputs":["/nix/store/dddddddddddddddddddddddddddddddd-z"]}}"#;
        assert!(extract_built_outputs(envelope).is_some());
    }

    #[test]
    fn unknown_events_and_garbage_are_skipped() {
        assert_eq!(
            extract_built_outputs(r#"{"c":"BuildFailureResponseEventV1"}"#),
            None
        );
        assert_eq!(extract_built_outputs("not json"), None);
        assert_eq!(extract_built_outputs("[1,2,3]"), None);
        assert_eq!(
            extract_built_outputs(r#"{"c":"BuiltPathResponseEventV1"}"#),
            None
        );
    }
}
