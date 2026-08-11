//! Hand-rolled twirp JSON client for the three `CacheService` RPCs.
//!
//! Wire shape per : `POST
//! {results_url}twirp/github.actions.results.api.v1.CacheService/{Method}`,
//! `snake_case` field names, defaults omitted on requests, `int64` carried as
//! JSON strings, errors as a `{code, msg}` envelope. No protobuf/twirp
//! framework dependency: three RPCs do not earn one (and keeping the wire client isolated in one module).

use std::fmt;

use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::retry::RetryPolicy;
use crate::{BackendError, RunnerEnv};

/// Twirp service prefix appended to `ACTIONS_RESULTS_URL`.
const SERVICE: &str = "twirp/github.actions.results.api.v1.CacheService/";

/// User-Agent for twirp calls; telemetry-only server side, but it names us
/// in service logs.
const USER_AGENT: &str = concat!("gha-cache/", env!("CARGO_PKG_VERSION"));

/// `CreateCacheEntry` request. `metadata` is intentionally absent: the
/// toolkit never sends it and scope is derived server-side from the token.
#[derive(Debug, Serialize)]
pub struct CreateCacheEntryRequest<'a> {
    /// Cache key (`nix/v1/<hash-part>`).
    pub key: &'a str,
    /// Opaque exact-match discriminator; see the key-derived cache version.
    pub version: &'a str,
}

/// `CreateCacheEntry` response.
#[derive(Debug, Default, serde::Deserialize)]
pub struct CreateCacheEntryResponse {
    /// Whether the entry was reserved for us.
    #[serde(default)]
    pub ok: bool,
    /// Azure SAS URL to upload the blob to.
    #[serde(default)]
    pub signed_upload_url: String,
    /// Human-readable failure detail when `!ok`.
    #[serde(default)]
    pub message: String,
}

/// `FinalizeCacheEntryUpload` request.
#[derive(Debug, Serialize)]
pub struct FinalizeCacheEntryUploadRequest<'a> {
    /// Cache key the upload was created under.
    pub key: &'a str,
    /// Exact uploaded byte count; proto3 JSON carries int64 as a string.
    pub size_bytes: String,
    /// Same version as the create call.
    pub version: &'a str,
}

/// `FinalizeCacheEntryUpload` response.
#[derive(Debug, Default, serde::Deserialize)]
pub struct FinalizeCacheEntryUploadResponse {
    /// Whether the entry was sealed.
    #[serde(default)]
    pub ok: bool,
    /// Server-assigned entry id (int64 as string).
    #[serde(default)]
    pub entry_id: String,
    /// Human-readable failure detail when `!ok`.
    #[serde(default)]
    pub message: String,
}

/// `GetCacheEntryDownloadURL` request.
#[derive(Debug, Serialize)]
pub struct GetCacheEntryDownloadURLRequest<'a> {
    /// Cache key to look up.
    pub key: &'a str,
    /// Same version namespace as uploads.
    pub version: &'a str,
}

/// `GetCacheEntryDownloadURL` response. `ok: false` is a MISS, not an error.
#[derive(Debug, Default, serde::Deserialize)]
pub struct GetCacheEntryDownloadURLResponse {
    /// Whether an entry matched.
    #[serde(default)]
    pub ok: bool,
    /// Azure SAS URL to download the blob from.
    #[serde(default)]
    pub signed_download_url: String,
    /// The key that matched (exact or restore-key prefix).
    #[serde(default)]
    pub matched_key: String,
}

/// Twirp error code, mapped from the envelope's `code` string.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TwirpCode {
    /// Entry already exists for (key, version); success for our immutable
    /// entries.
    AlreadyExists,
    /// Any other code, kept verbatim.
    Other(String),
}

impl TwirpCode {
    fn from_wire(code: &str) -> Self {
        match code {
            "already_exists" => Self::AlreadyExists,
            other => Self::Other(other.to_owned()),
        }
    }
}

impl fmt::Display for TwirpCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AlreadyExists => f.write_str("already_exists"),
            Self::Other(code) => f.write_str(code),
        }
    }
}

/// Parsed twirp error envelope plus the HTTP status it rode in on.
#[derive(Clone, Debug)]
pub struct TwirpError {
    /// Mapped `code` field.
    pub code: TwirpCode,
    /// Verbatim `msg` field.
    pub msg: String,
    /// HTTP status of the error response.
    pub http_status: u16,
}

impl TwirpError {
    /// Policy outcome, not an error: the token lacks read access to this
    /// scope. Treat as a cache miss.
    #[must_use]
    pub fn is_read_denied(&self) -> bool {
        self.msg.contains("cache read denied:")
    }

    /// Policy outcome, not an error: the token lacks write access. Treat as
    /// skip-save.
    #[must_use]
    pub fn is_write_denied(&self) -> bool {
        self.msg.starts_with("cache write denied:")
    }

    /// The (key, version) entry already exists; success for immutable
    /// content-addressed entries.
    #[must_use]
    pub fn is_already_exists(&self) -> bool {
        self.code == TwirpCode::AlreadyExists
    }
}

impl fmt::Display for TwirpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "twirp error {} (http {}): {}",
            self.code, self.http_status, self.msg
        )
    }
}

impl std::error::Error for TwirpError {}

/// Envelope shape of twirp error bodies.
#[derive(Debug, Default, serde::Deserialize)]
struct WireError {
    #[serde(default)]
    code: String,
    #[serde(default)]
    msg: String,
}

/// Authenticated twirp client for the cache service.
///
/// Owns the ONLY reqwest client that ever carries `ACTIONS_RUNTIME_TOKEN`;
/// Blob traffic uses a separate token-free client.
#[derive(Clone, Debug)]
pub struct TwirpClient {
    http: reqwest::Client,
    base: String,
    token: String,
    /// Retry policy applied to every RPC.
    policy: RetryPolicy,
}

impl TwirpClient {
    /// Build the client from runner credentials.
    ///
    /// # Errors
    ///
    /// [`BackendError::Transport`] when the TLS backend fails to initialize.
    pub fn new(env: &RunnerEnv) -> Result<Self, BackendError> {
        let http = reqwest::Client::builder()
            .connect_timeout(std::time::Duration::from_secs(10))
            .build()?;
        Ok(Self {
            http,
            base: env.results_url.clone(),
            token: env.token.clone(),
            policy: RetryPolicy,
        })
    }

    /// `CreateCacheEntry`: reserve (key, version) and get an upload SAS URL.
    ///
    /// # Errors
    ///
    /// [`BackendError::Twirp`] on an error envelope (callers map
    /// `already_exists` / write-denied to outcomes), plus the transport and
    /// retry errors of the retry policy.
    pub async fn create_cache_entry(
        &self,
        key: &str,
        version: &str,
    ) -> Result<CreateCacheEntryResponse, BackendError> {
        self.call(
            "CreateCacheEntry",
            &CreateCacheEntryRequest { key, version },
        )
        .await
    }

    /// `FinalizeCacheEntryUpload`: seal the uploaded blob at its exact size.
    ///
    /// # Errors
    ///
    /// Same classes as [`TwirpClient::create_cache_entry`].
    pub async fn finalize_cache_entry_upload(
        &self,
        key: &str,
        version: &str,
        size_bytes: u64,
    ) -> Result<FinalizeCacheEntryUploadResponse, BackendError> {
        self.call(
            "FinalizeCacheEntryUpload",
            &FinalizeCacheEntryUploadRequest {
                key,
                size_bytes: size_bytes.to_string(),
                version,
            },
        )
        .await
    }

    /// `GetCacheEntryDownloadURL`: exact-key lookup returning a download SAS
    /// URL on hit.
    ///
    /// # Errors
    ///
    /// Same classes as [`TwirpClient::create_cache_entry`]; read-denied
    /// envelopes are returned as [`BackendError::Twirp`] for the caller to
    /// map to a miss.
    pub async fn get_cache_entry_download_url(
        &self,
        key: &str,
        version: &str,
    ) -> Result<GetCacheEntryDownloadURLResponse, BackendError> {
        self.call(
            "GetCacheEntryDownloadURL",
            &GetCacheEntryDownloadURLRequest { key, version },
        )
        .await
    }

    async fn call<Req, Resp>(&self, method: &str, req: &Req) -> Result<Resp, BackendError>
    where
        Req: Serialize,
        Resp: DeserializeOwned,
    {
        let url = format!("{}{SERVICE}{method}", self.base);
        let body = serde_json::to_vec(req)
            .map_err(|e| BackendError::InvalidResponse(format!("request encoding: {e}")))?;
        tracing::debug!(rpc = method, "twirp call");
        let resp = self
            .policy
            .run(method, || {
                self.http
                    .post(&url)
                    .bearer_auth(&self.token)
                    .header("Content-Type", "application/json")
                    .header("User-Agent", USER_AGENT)
                    .body(body.clone())
                    .send()
            })
            .await?;
        let status = resp.status().as_u16();
        let bytes = resp.bytes().await?;
        if (200..300).contains(&status) {
            return serde_json::from_slice(&bytes).map_err(|e| {
                BackendError::InvalidResponse(format!("{method} response decoding: {e}"))
            });
        }
        // Twirp errors are JSON {code, msg} regardless of HTTP status; a
        // non-JSON body still yields a usable error with empty code/msg.
        let wire: WireError = serde_json::from_slice(&bytes).unwrap_or_default();
        let err = TwirpError {
            code: TwirpCode::from_wire(&wire.code),
            msg: wire.msg,
            http_status: status,
        };
        tracing::debug!(rpc = method, status, code = %err.code, "twirp error envelope");
        Err(BackendError::Twirp(err))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn requests_serialize_wire_fields() {
        let json = serde_json::to_string(&CreateCacheEntryRequest {
            key: "nix/v1/abc",
            version: "deadbeef",
        })
        .unwrap();
        assert_eq!(json, r#"{"key":"nix/v1/abc","version":"deadbeef"}"#);

        let json = serde_json::to_string(&FinalizeCacheEntryUploadRequest {
            key: "k",
            size_bytes: 123u64.to_string(),
            version: "v",
        })
        .unwrap();
        assert!(
            json.contains(r#""size_bytes":"123""#),
            "int64 must be a JSON string: {json}"
        );
    }

    #[test]
    fn responses_tolerate_missing_fields() {
        let r: GetCacheEntryDownloadURLResponse = serde_json::from_str("{}").unwrap();
        assert!(!r.ok);
        assert!(r.signed_download_url.is_empty());
        let r: CreateCacheEntryResponse =
            serde_json::from_str(r#"{"ok":true,"signed_upload_url":"u"}"#).unwrap();
        assert!(r.ok);
        assert_eq!(r.signed_upload_url, "u");
    }

    #[test]
    fn code_mapping_and_policy_outcomes() {
        assert_eq!(
            TwirpCode::from_wire("already_exists"),
            TwirpCode::AlreadyExists
        );
        assert_eq!(
            TwirpCode::from_wire("permission_denied"),
            TwirpCode::Other("permission_denied".to_owned())
        );
        assert_eq!(
            TwirpCode::from_wire("deadline_exceeded"),
            TwirpCode::Other("deadline_exceeded".to_owned())
        );

        let read = TwirpError {
            code: TwirpCode::Other("permission_denied".to_owned()),
            msg: "some prefix: cache read denied: scope".to_owned(),
            http_status: 403,
        };
        assert!(read.is_read_denied());
        assert!(!read.is_write_denied());

        let write = TwirpError {
            code: TwirpCode::Other("permission_denied".to_owned()),
            msg: "cache write denied: scope".to_owned(),
            http_status: 403,
        };
        assert!(write.is_write_denied());

        let exists = TwirpError {
            code: TwirpCode::AlreadyExists,
            msg: String::new(),
            http_status: 409,
        };
        assert!(exists.is_already_exists());
    }
}
