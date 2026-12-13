//! Built outputs arrive over Determinate's local SSE socket or the Nix hook.

use std::convert::Infallible;
use std::fmt;
use std::io;
use std::os::unix::fs::FileTypeExt as _;
use std::path::{Path, PathBuf};
use std::time::Duration;

use bytes::Bytes;
use http_body_util::{BodyExt as _, Empty};
use hyper::body::Incoming;
use hyper::header::{ACCEPT, CONTENT_TYPE, HOST, HeaderValue};
use hyper::{Request, StatusCode, Uri};
use hyper_util::rt::TokioIo;
use serde::{Deserialize, Serialize};
use tokio::net::UnixStream;
use tokio::sync::watch;
use tokio::time::{Instant, sleep, timeout_at};

use crate::nar::StorePath;

use super::{stopping, upload::UploadQueue};

pub const DETERMINATE_SOCKET: &str = "/nix/var/determinate/determinate-nixd.socket";
const MIN_BACKOFF: Duration = Duration::from_millis(250);
const MAX_BACKOFF: Duration = Duration::from_secs(10);
const CONNECT_BUDGET: Duration = Duration::from_secs(5);
const FRAME_LIMIT: usize = 64 * 1024;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EventSource {
    DeterminateSse(PathBuf),
    Hook,
    Disabled,
}

impl EventSource {
    pub(super) fn kind(&self) -> EventSourceKind {
        match self {
            Self::DeterminateSse(_) => EventSourceKind::DeterminateSse,
            Self::Hook => EventSourceKind::Hook,
            Self::Disabled => EventSourceKind::Disabled,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum EventSourceKind {
    #[serde(rename = "determinate-nixd-sse")]
    DeterminateSse,
    #[default]
    #[serde(rename = "post-build-hook")]
    Hook,
    #[serde(rename = "disabled")]
    Disabled,
}

impl fmt::Display for EventSourceKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DeterminateSse => f.write_str("determinate-nixd-sse"),
            Self::Hook => f.write_str("post-build-hook"),
            Self::Disabled => f.write_str("disabled"),
        }
    }
}

#[must_use]
pub fn detect(socket: &Path) -> EventSource {
    if std::fs::metadata(socket).is_ok_and(|meta| meta.file_type().is_socket()) {
        EventSource::DeterminateSse(socket.to_owned())
    } else {
        EventSource::Hook
    }
}

#[derive(Deserialize)]
struct BuiltPathResponseEvent {
    v: String,
    c: String,
    outputs: Vec<String>,
}

#[must_use]
fn parse_built_outputs(payload: &str) -> Option<Vec<String>> {
    let event: BuiltPathResponseEvent = serde_json::from_str(payload).ok()?;
    (event.v == "1" && event.c == "BuiltPathResponseEventV1").then_some(event.outputs)
}

#[derive(Debug, thiserror::Error)]
enum StreamError {
    #[error("connecting to determinate-nixd: {0}")]
    Connect(#[from] io::Error),
    #[error("determinate-nixd HTTP stream: {0}")]
    Http(#[from] hyper::Error),
    #[error("determinate-nixd did not open an event stream before the deadline")]
    Deadline,
    #[error("GET /events answered HTTP {0}")]
    Status(StatusCode),
    #[error("GET /events did not return text/event-stream")]
    ContentType,
    #[error("SSE line or event exceeded 64 KiB")]
    Oversized,
    #[error("SSE stream contains invalid UTF-8")]
    Utf8(#[from] std::str::Utf8Error),
    #[error("SSE stream reached EOF")]
    Eof,
}

pub(super) async fn run(
    source: EventSource,
    uploads: &UploadQueue,
    mut shutdown: watch::Receiver<bool>,
) {
    let EventSource::DeterminateSse(socket) = source else {
        return;
    };
    let mut backoff = MIN_BACKOFF;
    loop {
        let start = Instant::now();
        let error = tokio::select! {
            biased;
            () = stopping(&mut shutdown) => return,
            result = subscribe(&socket, uploads) => match result {
                Err(error) => error,
                Ok(never) => match never {},
            },
        };
        tracing::warn!(%error, "determinate-nixd event stream interrupted; reconnecting");
        if start.elapsed() >= MAX_BACKOFF {
            backoff = MIN_BACKOFF;
        }
        let jitter_limit = MAX_BACKOFF.saturating_sub(backoff).min(backoff / 4);
        let jitter_ms = u64::try_from(jitter_limit.as_millis()).unwrap_or_default();
        let jitter = Duration::from_millis(rand::random::<u64>() % (jitter_ms + 1));
        tokio::select! {
            biased;
            () = stopping(&mut shutdown) => return,
            () = sleep(backoff + jitter) => {}
        }
        backoff = (backoff * 2).min(MAX_BACKOFF);
    }
}

async fn subscribe(socket: &Path, uploads: &UploadQueue) -> Result<Infallible, StreamError> {
    let deadline = Instant::now() + CONNECT_BUDGET;
    let (mut sender, connection) = timeout_at(deadline, async {
        let stream = UnixStream::connect(socket).await?;
        Ok::<_, StreamError>(hyper::client::conn::http1::handshake(TokioIo::new(stream)).await?)
    })
    .await
    .map_err(|_| StreamError::Deadline)??;
    let mut request = Request::new(Empty::<Bytes>::new());
    *request.uri_mut() = Uri::from_static("/events");
    request
        .headers_mut()
        .insert(HOST, HeaderValue::from_static("localhost"));
    request
        .headers_mut()
        .insert(ACCEPT, HeaderValue::from_static("text/event-stream"));
    let read = async {
        let response = timeout_at(deadline, sender.send_request(request))
            .await
            .map_err(|_| StreamError::Deadline)??;
        if response.status() != StatusCode::OK {
            return Err(StreamError::Status(response.status()));
        }
        let event_stream = response
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.split(';').next())
            .is_some_and(|value| value.trim().eq_ignore_ascii_case("text/event-stream"));
        if !event_stream {
            return Err(StreamError::ContentType);
        }
        read_events(response.into_body(), uploads).await
    };
    tokio::pin!(read);
    tokio::select! {
        biased;
        result = &mut read => result,
        result = connection => {
            result?;
            read.await
        }
    }
}

async fn read_events(mut body: Incoming, uploads: &UploadQueue) -> Result<Infallible, StreamError> {
    let mut frames = Frames::default();
    while let Some(frame) = body.frame().await {
        let Ok(data) = frame?.into_data() else {
            continue;
        };
        let mut rest = data.as_ref();
        while !rest.is_empty() {
            if let Some(outputs) = frames.next(&mut rest)? {
                let mut paths = Vec::with_capacity(outputs.len());
                for output in outputs {
                    match StorePath::parse(&output) {
                        Ok(path) => paths.push(path),
                        Err(error) => {
                            tracing::warn!(%error, "invalid store path in Determinate event");
                        }
                    }
                }
                if let Err(error) = uploads.enqueue_paths(paths, None).await {
                    tracing::warn!(%error, "determinate-nixd outputs could not enter the upload queue");
                }
            }
        }
    }
    Err(StreamError::Eof)
}

#[derive(Default)]
struct Frames {
    line: Vec<u8>,
    data: Vec<u8>,
    skip_lf: bool,
    seen_line: bool,
}

impl Frames {
    fn next(&mut self, chunk: &mut &[u8]) -> Result<Option<Vec<String>>, StreamError> {
        while !chunk.is_empty() {
            if self.skip_lf {
                self.skip_lf = false;
                if let Some(lf) = chunk.strip_prefix(b"\n") {
                    *chunk = lf;
                    continue;
                }
            }
            let Some(end) = chunk.iter().position(|byte| matches!(byte, b'\r' | b'\n')) else {
                extend(&mut self.line, chunk)?;
                *chunk = &[];
                break;
            };
            let (line, rest) = chunk.split_at(end);
            self.skip_lf = rest[0] == b'\r';
            *chunk = &rest[1..];
            let first = !std::mem::replace(&mut self.seen_line, true);
            let event = if self.line.is_empty() {
                handle_line(line, &mut self.data, first)?
            } else {
                extend(&mut self.line, line)?;
                let event = handle_line(&self.line, &mut self.data, first)?;
                self.line.clear();
                event
            };
            if event.is_some() {
                return Ok(event);
            }
        }
        Ok(None)
    }
}

fn handle_line(
    line: &[u8],
    data: &mut Vec<u8>,
    first: bool,
) -> Result<Option<Vec<String>>, StreamError> {
    if line.len() > FRAME_LIMIT {
        return Err(StreamError::Oversized);
    }
    let line = std::str::from_utf8(line)?;
    let line = if first {
        line.strip_prefix('\u{feff}').unwrap_or(line)
    } else {
        line
    };
    if line.is_empty() {
        let outputs = parse_built_outputs(std::str::from_utf8(
            data.strip_suffix(b"\n").unwrap_or(data),
        )?);
        data.clear();
        return Ok(outputs);
    }
    let (field, value) = line.split_once(':').unwrap_or((line, ""));
    if field == "data" {
        extend(data, value.strip_prefix(' ').unwrap_or(value).as_bytes())?;
        extend(data, b"\n")?;
    }
    Ok(None)
}

fn extend(buffer: &mut Vec<u8>, bytes: &[u8]) -> Result<(), StreamError> {
    if bytes.len() > FRAME_LIMIT - buffer.len() {
        return Err(StreamError::Oversized);
    }
    buffer.extend_from_slice(bytes);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{FRAME_LIMIT, Frames, StreamError, parse_built_outputs};

    #[test]
    fn only_documented_version_and_discriminant_admit_outputs() {
        assert_eq!(
            parse_built_outputs(r#"{"v":"1","c":"BuiltPathResponseEventV1","outputs":["output"]}"#),
            Some(vec!["output".to_owned()])
        );
        assert_eq!(
            parse_built_outputs(r#"{"v":"\u0031","c":"BuiltPathResponseEventV1","outputs":[]}"#),
            Some(Vec::new())
        );
        for payload in [
            r#"{"v":1,"c":"BuiltPathResponseEventV1","outputs":[]}"#,
            r#"{"v":"2","c":"BuiltPathResponseEventV1","outputs":[]}"#,
            r#"{"v":"1","type":"BuiltPathResponseEventV1","outputs":[]}"#,
        ] {
            assert_eq!(parse_built_outputs(payload), None);
        }
    }

    #[test]
    fn joins_split_lines_and_dispatches_at_the_sse_frame_boundary() {
        let mut frames = Frames::default();
        let mut first = b"data: {\"v\":\"1\",\"c\":\"BuiltPathResponseEventV1\",\r".as_slice();
        let mut second = b"\ndata: \"outp".as_slice();
        let mut third = b"uts\":[\"output\"]}\r\n\r\n".as_slice();
        assert!(frames.next(&mut first).unwrap().is_none());
        assert!(frames.next(&mut second).unwrap().is_none());
        assert_eq!(frames.next(&mut third).unwrap().unwrap(), ["output"]);
    }

    #[test]
    fn bounds_an_unterminated_line_before_another_network_frame_arrives() {
        let mut frames = Frames::default();
        let input = vec![b'x'; FRAME_LIMIT + 1];
        assert!(matches!(
            frames.next(&mut input.as_slice()),
            Err(StreamError::Oversized)
        ));
    }
}
