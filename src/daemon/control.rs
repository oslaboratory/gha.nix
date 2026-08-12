//! Loopback control-plane client for the daemon's `/api/*` endpoints.
//!
//! One shared implementation for everything that talks to a running
//! daemon: the post-build hook (`gha-nix-cache hook`), the status printer
//! (`gha-nix-cache status`), and the action lifecycle commands
//! (`action-start`, `action-stop`). Requests go over plain HTTP/1.1 to
//! `127.0.0.1:<port>` with the state-file bearer token.

use std::fmt;
use std::time::Duration;

use serde::{Deserialize, Serialize};

/// Extra per-request headroom a drain call gets on top of the daemon-side
/// deadline, so the HTTP timeout never races the drain loop it is waiting
/// on.
const DRAIN_HEADROOM: Duration = Duration::from_secs(30);

/// One cache class's upload outcomes in a drain report.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutcomeReport {
    pub uploaded: u64,
    pub already_present: u64,
    pub failed: u64,
    pub pending: u64,
    pub write_denied: u64,
}

/// Report returned by `POST /api/drain`. Top-level outcomes are durable;
/// passive best-effort outcomes are reported separately.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DrainReport {
    pub uploaded: u64,
    pub already_present: u64,
    pub failed: u64,
    pub pending: u64,
    pub write_denied: u64,
    pub passive: OutcomeReport,
    /// Failed hook POSTs counted from the failure file.
    pub hook_failures: u64,
}

impl DrainReport {
    /// True when durable work settled without a terminal failure. Passive
    /// best-effort outcomes and hook failures are orthogonal.
    #[must_use]
    pub fn clean(&self) -> bool {
        self.failed == 0 && self.pending == 0
    }
}

/// Control-plane failure: transport-level or an unexpected daemon answer.
#[derive(Debug)]
pub enum ControlError {
    /// Connection, timeout, or protocol error from the HTTP client.
    Transport(reqwest::Error),
    /// The daemon answered, but not with the expected status code.
    Status {
        /// HTTP status code received.
        status: u16,
        /// Response body (trimmed) for the error message.
        body: String,
    },
    /// The daemon answered 2xx but the body did not parse.
    Body(serde_json::Error),
}

impl fmt::Display for ControlError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Transport(e) => write!(f, "request failed: {e}"),
            Self::Status { status, body } => {
                write!(f, "daemon answered {status}: {}", body.trim())
            }
            Self::Body(e) => write!(f, "unparsable daemon response: {e}"),
        }
    }
}

impl std::error::Error for ControlError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Transport(e) => Some(e),
            Self::Status { .. } => None,
            Self::Body(e) => Some(e),
        }
    }
}

impl From<reqwest::Error> for ControlError {
    fn from(e: reqwest::Error) -> Self {
        Self::Transport(e)
    }
}

/// Client bound to one daemon instance on the loopback interface.
#[derive(Clone, Debug)]
pub struct Control {
    base: String,
    token: String,
    http: reqwest::Client,
}

impl Control {
    /// Build a client with `timeout` as the default per-request budget.
    ///
    /// # Errors
    ///
    /// [`ControlError::Transport`] when the HTTP client cannot be
    /// constructed (backend initialization failure).
    pub fn new(
        port: u16,
        token: impl Into<String>,
        timeout: Duration,
    ) -> Result<Self, ControlError> {
        let http = reqwest::Client::builder().timeout(timeout).build()?;
        Ok(Self {
            base: format!("http://127.0.0.1:{port}"),
            token: token.into(),
            http,
        })
    }

    /// `GET /healthz` -- true iff the daemon answers 200 within the budget.
    pub async fn healthy(&self) -> bool {
        (self.http.get(format!("{}/healthz", self.base)).send().await)
            .is_ok_and(|resp| resp.status().is_success())
    }

    /// `POST /api/enqueue` -- returns the number of paths the daemon queued.
    ///
    /// # Errors
    ///
    /// [`ControlError`] on transport failure or a non-202 answer.
    pub async fn enqueue(
        &self,
        out_paths: &[&str],
        drv_path: Option<&str>,
    ) -> Result<u64, ControlError> {
        let body = serde_json::json!({
            "out_paths": out_paths,
            "drv_path": drv_path.unwrap_or(""),
        });
        let value = self
            .post_json("/api/enqueue", body.to_string(), None, 202)
            .await?;
        Ok(value
            .get("queued")
            .and_then(serde_json::Value::as_u64)
            .unwrap_or(0))
    }

    /// `GET /api/status` -- the daemon's counter snapshot as JSON.
    ///
    /// # Errors
    ///
    /// [`ControlError`] on transport failure or a non-200 answer.
    pub async fn status(&self) -> Result<serde_json::Value, ControlError> {
        let resp = self
            .http
            .get(format!("{}/api/status", self.base))
            .bearer_auth(&self.token)
            .send()
            .await?;
        Self::parse(resp, 200).await
    }

    /// `GET /api/metrics` -- the daemon's frozen metrics report as JSON
    /// (contract owned by `gha_nix_cache_daemon::metrics`; the CLI renders it
    /// verbatim at drain time).
    ///
    /// # Errors
    ///
    /// [`ControlError`] on transport failure or a non-200 answer.
    pub async fn fetch_metrics(&self) -> Result<serde_json::Value, ControlError> {
        let resp = self
            .http
            .get(format!("{}/api/metrics", self.base))
            .bearer_auth(&self.token)
            .send()
            .await?;
        Self::parse(resp, 200).await
    }

    /// `POST /api/drain` with a daemon-side deadline of `deadline`.
    ///
    /// The request timeout is `deadline` plus headroom so the client never
    /// gives up on a drain the daemon is still honoring.
    ///
    /// # Errors
    ///
    /// [`ControlError`] on transport failure, a non-200 answer, or an
    /// unparsable report.
    pub async fn drain(&self, deadline: Duration) -> Result<DrainReport, ControlError> {
        let body = serde_json::json!({ "deadline_secs": deadline.as_secs() });
        let value = self
            .post_json(
                "/api/drain",
                body.to_string(),
                Some(deadline + DRAIN_HEADROOM),
                200,
            )
            .await?;
        serde_json::from_value(value).map_err(ControlError::Body)
    }

    async fn post_json(
        &self,
        path: &str,
        body: String,
        timeout: Option<Duration>,
        expect: u16,
    ) -> Result<serde_json::Value, ControlError> {
        let mut request = self
            .http
            .post(format!("{}{path}", self.base))
            .bearer_auth(&self.token)
            .header("Content-Type", "application/json")
            .body(body);
        if let Some(timeout) = timeout {
            request = request.timeout(timeout);
        }
        Self::parse(request.send().await?, expect).await
    }

    async fn parse(
        resp: reqwest::Response,
        expect: u16,
    ) -> Result<serde_json::Value, ControlError> {
        let status = resp.status().as_u16();
        let text = resp.text().await?;
        if status != expect {
            return Err(ControlError::Status { status, body: text });
        }
        serde_json::from_str(&text).map_err(ControlError::Body)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    use tokio::net::TcpListener;

    /// One-shot test server: accept a single connection, read the full
    /// request (headers + Content-Length body), answer `response`, return
    /// the raw request text.
    async fn one_shot(listener: TcpListener, response: &'static str) -> String {
        let (mut stream, _) = listener.accept().await.expect("accept");
        let mut raw = Vec::new();
        let mut buf = [0_u8; 4096];
        loop {
            let n = stream.read(&mut buf).await.expect("read");
            if n == 0 {
                break;
            }
            raw.extend_from_slice(&buf[..n]);
            if request_complete(&raw) {
                break;
            }
        }
        stream.write_all(response.as_bytes()).await.expect("write");
        stream.shutdown().await.expect("shutdown");
        String::from_utf8_lossy(&raw).into_owned()
    }

    /// Headers fully received and, when Content-Length is present, the
    /// body too.
    fn request_complete(raw: &[u8]) -> bool {
        let Some(header_end) = raw.windows(4).position(|w| w == b"\r\n\r\n") else {
            return false;
        };
        let headers = String::from_utf8_lossy(&raw[..header_end]);
        let content_length = headers
            .lines()
            .find_map(|l| {
                l.to_ascii_lowercase()
                    .strip_prefix("content-length:")
                    .map(str::trim)
                    .map(str::to_owned)
            })
            .and_then(|v| v.parse::<usize>().ok())
            .unwrap_or(0);
        raw.len() >= header_end + 4 + content_length
    }

    #[tokio::test]
    async fn drain_parses_report_and_sends_bearer() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let report = r#"{"uploaded":3,"already_present":1,"failed":0,"pending":0,"write_denied":0,"passive":{"uploaded":0,"already_present":0,"failed":0,"pending":0,"write_denied":0},"hook_failures":0}"#;
        let server = tokio::spawn(one_shot(
            listener,
            "HTTP/1.1 200 OK\r\nContent-Length: 177\r\nConnection: close\r\n\r\n{\"uploaded\":3,\"already_present\":1,\"failed\":0,\"pending\":0,\"write_denied\":0,\"passive\":{\"uploaded\":0,\"already_present\":0,\"failed\":0,\"pending\":0,\"write_denied\":0},\"hook_failures\":0}",
        ));
        assert_eq!(
            report.len(),
            177,
            "fixture length must match Content-Length"
        );

        let control = Control::new(port, "tok", Duration::from_secs(5)).unwrap();
        let parsed = control.drain(Duration::from_secs(1)).await.unwrap();
        assert_eq!(
            parsed,
            DrainReport {
                uploaded: 3,
                already_present: 1,
                failed: 0,
                pending: 0,
                write_denied: 0,
                passive: OutcomeReport::default(),
                hook_failures: 0,
            }
        );
        assert!(parsed.clean());

        let request = server.await.unwrap().to_ascii_lowercase();
        assert!(
            request.starts_with("post /api/drain http/1.1\r\n"),
            "{request}"
        );
        assert!(request.contains("authorization: bearer tok"));
        assert!(request.contains(r#""deadline_secs":1"#));
    }

    #[tokio::test]
    async fn enqueue_rejects_unexpected_status() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(one_shot(
            listener,
            "HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        ));

        let control = Control::new(port, "wrong", Duration::from_secs(5)).unwrap();
        let err = control
            .enqueue(&["/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-x"], None)
            .await
            .unwrap_err();
        assert!(
            matches!(err, ControlError::Status { status: 401, .. }),
            "{err}"
        );
        server.await.unwrap();
    }

    #[tokio::test]
    async fn refused_connection_is_a_transport_error() {
        // Bind then drop for a dead port.
        let port = {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            listener.local_addr().unwrap().port()
        };
        let control = Control::new(port, "tok", Duration::from_millis(500)).unwrap();
        assert!(!control.healthy().await);
        let err = control.status().await.unwrap_err();
        assert!(matches!(err, ControlError::Transport(_)), "{err}");
    }

    #[test]
    fn clean_requires_no_failed_and_no_pending() {
        let base = DrainReport {
            uploaded: 1,
            already_present: 0,
            failed: 0,
            pending: 0,
            write_denied: 0,
            passive: OutcomeReport {
                failed: 4,
                pending: 9,
                ..OutcomeReport::default()
            },
            hook_failures: 5,
        };
        assert!(
            base.clean(),
            "passive leftovers are best-effort and nonfatal"
        );
        assert!(!DrainReport { failed: 1, ..base }.clean());
        assert!(!DrainReport { pending: 2, ..base }.clean());
    }
}
