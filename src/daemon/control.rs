//! Plain HTTP/1.1 client for the daemon's local control plane.

use std::error::Error as _;
use std::fmt;
use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::time::Duration;

use bytes::Bytes;
use http_body_util::{BodyExt as _, Full, Limited};
use hyper::header::{AUTHORIZATION, CONNECTION, CONTENT_TYPE, HOST, HeaderValue};
use hyper::{Method, Request, StatusCode};
use hyper_util::rt::TokioIo;
use serde::{Deserialize, Serialize};
use tokio::net::TcpStream;
use tokio::time::{sleep, timeout};

use super::report::DaemonReport;

pub(super) const MAX_DRAIN_TIMEOUT: Duration = Duration::from_mins(15);
pub(super) const CONTROL_BODY_LIMIT: usize = 128 * 1024;
const GET_RETRY_DELAY: Duration = Duration::from_millis(25);
const DRAIN_HEADROOM: Duration = Duration::from_secs(2);

#[derive(Debug, thiserror::Error)]
pub enum ControlError {
    #[error("invalid daemon bearer token")]
    InvalidBearer,
    #[error("invalid daemon Host header")]
    InvalidHost,
    #[error("invalid daemon traceparent header")]
    InvalidTraceparent,
    #[error("daemon request exceeded its time budget")]
    Deadline,
    #[error("daemon connection: {0}")]
    Connect(#[from] io::Error),
    #[error("daemon HTTP exchange: {0}")]
    Http(#[from] hyper::Error),
    #[error("daemon answered HTTP {0}")]
    Status(StatusCode),
    #[error("daemon control body exceeds its size limit")]
    BodyLimit,
    #[error("invalid daemon control JSON at line {line}, column {column}")]
    Json { line: usize, column: usize },
}

impl From<serde_json::Error> for ControlError {
    fn from(error: serde_json::Error) -> Self {
        Self::Json {
            line: error.line(),
            column: error.column(),
        }
    }
}

impl ControlError {
    fn transient(&self) -> bool {
        match self {
            Self::Connect(error) => transient_io(error),
            Self::Http(error) => {
                if error.is_closed() || error.is_incomplete_message() {
                    return true;
                }
                let mut cause = error.source();
                while let Some(source) = cause {
                    if source.downcast_ref::<io::Error>().is_some_and(transient_io) {
                        return true;
                    }
                    cause = source.source();
                }
                false
            }
            Self::Status(status) => matches!(
                *status,
                StatusCode::REQUEST_TIMEOUT
                    | StatusCode::BAD_GATEWAY
                    | StatusCode::SERVICE_UNAVAILABLE
                    | StatusCode::GATEWAY_TIMEOUT
            ),
            _ => false,
        }
    }
}

fn transient_io(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::ConnectionRefused
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::TimedOut
            | io::ErrorKind::Interrupted
            | io::ErrorKind::UnexpectedEof
            | io::ErrorKind::BrokenPipe
    )
}

#[derive(Clone)]
pub struct Control {
    port: u16,
    authorization: Option<HeaderValue>,
    timeout: Duration,
}

impl fmt::Debug for Control {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Control")
            .field("port", &self.port)
            .field("authorization", &"<redacted>")
            .field("timeout", &self.timeout)
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Deserialize, Serialize)]
pub(super) struct EnqueueRequest<P> {
    pub(super) out_paths: P,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
pub struct EnqueueResponse {
    pub queued: usize,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct DrainRequest {
    pub(super) deadline_secs: f64,
}

impl DrainRequest {
    pub(super) fn timeout(&self) -> Option<Duration> {
        if !self.deadline_secs.is_finite() || self.deadline_secs < 0.0 {
            return None;
        }
        Duration::try_from_secs_f64(self.deadline_secs.min(MAX_DRAIN_TIMEOUT.as_secs_f64())).ok()
    }
}

impl Control {
    #[must_use]
    pub fn new(port: u16, mut token: String, timeout: Duration) -> Self {
        let authorization = if token.is_empty() {
            None
        } else {
            token.insert_str(0, "Bearer ");
            HeaderValue::from_maybe_shared(Bytes::from(token))
                .ok()
                .map(|mut value| {
                    value.set_sensitive(true);
                    value
                })
        };
        Self {
            port,
            authorization,
            timeout,
        }
    }

    pub(crate) async fn post_traces(&self, body: Vec<u8>) -> Result<(), ControlError> {
        self.post(
            "/v1/traces",
            Bytes::from(body),
            StatusCode::OK,
            self.timeout,
            None,
        )
        .await
        .map(drop)
    }

    /// # Errors
    ///
    /// Returns an error if the daemon does not return HTTP 200 before the deadline.
    pub async fn health(&self) -> Result<(), ControlError> {
        self.get("/healthz").await.map(drop)
    }

    /// # Errors
    ///
    /// Returns an error if the request is oversized, rejected, or fails in transit.
    pub async fn enqueue(
        &self,
        paths: &[&str],
        traceparent: Option<&str>,
    ) -> Result<EnqueueResponse, ControlError> {
        let traceparent = traceparent
            .map(HeaderValue::from_str)
            .transpose()
            .map_err(|_| ControlError::InvalidTraceparent)?;
        let body = encode(&EnqueueRequest { out_paths: paths })?;
        let reply = self
            .post(
                "/api/enqueue",
                body,
                StatusCode::ACCEPTED,
                self.timeout,
                traceparent,
            )
            .await?;
        Ok(serde_json::from_slice(&reply)?)
    }

    /// # Errors
    ///
    /// Returns an error if the request fails or the report is invalid.
    pub async fn drain(&self, timeout: Duration) -> Result<DaemonReport, ControlError> {
        let timeout = timeout.min(MAX_DRAIN_TIMEOUT);
        let body = encode(&DrainRequest {
            deadline_secs: timeout.as_secs_f64(),
        })?;
        let reply = self
            .post(
                "/api/drain",
                body,
                StatusCode::OK,
                self.timeout.max(timeout + DRAIN_HEADROOM),
                None,
            )
            .await?;
        Ok(serde_json::from_slice(&reply)?)
    }

    /// # Errors
    ///
    /// Returns an error if the request fails or the report is invalid.
    pub async fn status(&self) -> Result<DaemonReport, ControlError> {
        Ok(serde_json::from_slice(&self.get("/api/status").await?)?)
    }

    /// Request shutdown. A successful response acknowledges the request, not process exit.
    ///
    /// # Errors
    ///
    /// Returns an error if the request fails or the daemon rejects it.
    pub async fn shutdown(&self) -> Result<(), ControlError> {
        self.post(
            "/api/shutdown",
            Bytes::new(),
            StatusCode::ACCEPTED,
            self.timeout,
            None,
        )
        .await
        .map(drop)
    }

    async fn get(&self, path: &'static str) -> Result<Bytes, ControlError> {
        timeout(self.timeout, async {
            let result = self
                .exchange(Method::GET, path, Bytes::new(), StatusCode::OK, None)
                .await;
            match result {
                Err(error) if error.transient() => {
                    sleep(GET_RETRY_DELAY).await;
                    self.exchange(Method::GET, path, Bytes::new(), StatusCode::OK, None)
                        .await
                }
                result => result,
            }
        })
        .await
        .map_err(|_| ControlError::Deadline)?
    }

    async fn post(
        &self,
        path: &'static str,
        body: Bytes,
        expected: StatusCode,
        budget: Duration,
        traceparent: Option<HeaderValue>,
    ) -> Result<Bytes, ControlError> {
        timeout(
            budget,
            self.exchange(Method::POST, path, body, expected, traceparent),
        )
        .await
        .map_err(|_| ControlError::Deadline)?
    }

    async fn exchange(
        &self,
        method: Method,
        path: &'static str,
        body: Bytes,
        expected: StatusCode,
        traceparent: Option<HeaderValue>,
    ) -> Result<Bytes, ControlError> {
        let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, self.port));
        let has_body = !body.is_empty();
        let mut request = Request::new(Full::new(body));
        *request.method_mut() = method;
        *request.uri_mut() = hyper::Uri::from_static(path);
        let headers = request.headers_mut();
        headers.insert(
            HOST,
            HeaderValue::from_str(&addr.to_string()).map_err(|_| ControlError::InvalidHost)?,
        );
        headers.insert(CONNECTION, HeaderValue::from_static("close"));
        if has_body {
            headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        }
        if path.starts_with("/api/") {
            headers.insert(
                AUTHORIZATION,
                self.authorization
                    .clone()
                    .ok_or(ControlError::InvalidBearer)?,
            );
        }
        if let Some(traceparent) = traceparent {
            headers.insert("traceparent", traceparent);
        }

        let stream = TcpStream::connect(addr).await?;
        let (mut sender, connection) =
            hyper::client::conn::http1::handshake(TokioIo::new(stream)).await?;
        let receive = async {
            let response = sender.send_request(request).await?;
            if response.status() != expected {
                return Err(ControlError::Status(response.status()));
            }
            Limited::new(response.into_body(), CONTROL_BODY_LIMIT)
                .collect()
                .await
                .map(http_body_util::Collected::to_bytes)
                .map_err(|error| match error.downcast::<hyper::Error>() {
                    Ok(error) => ControlError::Http(*error),
                    Err(_) => ControlError::BodyLimit,
                })
        };
        tokio::pin!(receive);
        tokio::select! {
            biased;
            result = &mut receive => result,
            result = connection => {
                result?;
                receive.await
            }
        }
    }
}

fn encode(value: &impl Serialize) -> Result<Bytes, ControlError> {
    let json = serde_json::to_vec(value)?;
    if json.len() > CONTROL_BODY_LIMIT {
        return Err(ControlError::BodyLimit);
    }
    Ok(Bytes::from(json))
}

#[cfg(test)]
mod tests {
    use super::{Control, ControlError, Duration, MAX_DRAIN_TIMEOUT, StatusCode};
    use crate::backend::test_http::{json_reply, serve};
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn retries_safe_get_but_not_enqueue() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let control = Control::new(
            listener.local_addr().unwrap().port(),
            "private-token".to_owned(),
            Duration::from_secs(1),
        );
        let server = tokio::spawn(async move {
            let busy = json_reply("503 Service Unavailable", "busy");
            let ok = json_reply("200 OK", "ok");
            serve(listener, &[busy.as_bytes(), ok.as_bytes(), busy.as_bytes()]).await
        });
        control.health().await.unwrap();
        let result = control
            .enqueue(
                &["/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-output"],
                None,
            )
            .await;
        assert!(matches!(
            result,
            Err(ControlError::Status(StatusCode::SERVICE_UNAVAILABLE))
        ));
        let requests = server.await.unwrap();
        assert!(
            requests[..2]
                .iter()
                .all(|request| request.starts_with("GET /healthz HTTP/1.1\r\n"))
        );
        assert!(requests[2].contains("authorization: Bearer private-token\r\n"));
        assert!(!format!("{control:?}").contains("private-token"));
    }

    #[test]
    fn drain_timeout_is_bounded_and_rejects_negative_seconds() {
        let mut request = super::DrainRequest {
            deadline_secs: 90_000.0,
        };
        assert_eq!(request.timeout(), Some(MAX_DRAIN_TIMEOUT));
        request.deadline_secs = -1.0;
        assert_eq!(request.timeout(), None);
    }
}
