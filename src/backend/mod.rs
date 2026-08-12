//! GitHub Actions cache service v2 client: twirp RPCs, Block Blob transfer,
//! packed entry format. Wire contract: ; the
//! Block Blob subset whitelist is ; the compatibility envelope is enforced here.

pub mod blob;
pub mod entry;
pub mod env;
pub mod retry;
pub mod twirp;

pub use blob::{BlobReader, BlobWriter, ByteStream};
pub use entry::{
    CacheClass, CacheEntryClient, FoundEntry, PackedError, PackedHeader, UploadOutcome,
    parse_packed_header, write_packed_header,
};
pub use env::{EnvError, RunnerEnv};
pub use retry::WriteGate;
pub use twirp::{TwirpClient, TwirpCode, TwirpError};

use std::fmt;
use std::time::Duration;

/// Strip the query string from a URL so SAS credentials never reach logs.
///
/// GitHub-issued blob URLs carry the entire authorization in query parameters
/// (`sig`, `sv`, `se`, ...;  "SAS auth is entirely
/// in the query string"). Every trace call that mentions a signed URL MUST go
/// through this helper (: "never log SAS
/// query strings").
#[must_use]
pub(crate) fn redact_sas(url: &str) -> &str {
    url.split('?').next().unwrap_or(url)
}

/// Unified error type for all backend operations.
#[derive(Debug)]
pub enum BackendError {
    /// Required runner environment variables were missing or malformed.
    Env(EnvError),
    /// The HTTP transport failed (connect, TLS, body I/O).
    Transport(reqwest::Error),
    /// The cache service answered with a twirp error envelope.
    Twirp(TwirpError),
    /// The service rate-limited us (HTTP 429). Writes are gated for
    /// `retry_after` (: 429 is never auto-retried;
    /// : degrade writes independently of
    /// reads).
    RateLimited {
        /// Parsed `Retry-After` header (seconds), when the service sent one.
        retry_after: Option<Duration>,
    },
    /// A retryable HTTP status persisted through every retry attempt.
    RetriesExhausted {
        /// Last observed HTTP status code.
        status: u16,
        /// Number of attempts made.
        attempts: u32,
    },
    /// A blob endpoint returned an unexpected status.
    Blob {
        /// HTTP status code returned by the blob endpoint.
        status: u16,
        /// Which blob operation failed.
        context: &'static str,
    },
    /// The packed entry header was malformed.
    Packed(PackedError),
    /// Reading the caller-supplied NAR stream failed.
    Io(std::io::Error),
    /// The service response violated the documented schema.
    InvalidResponse(String),
}

impl fmt::Display for BackendError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Env(e) => write!(f, "runner environment: {e}"),
            Self::Transport(e) => write!(f, "http transport: {e}"),
            Self::Twirp(e) => write!(f, "cache service: {e}"),
            Self::RateLimited { retry_after } => match retry_after {
                Some(d) => write!(f, "rate limited (retry after {}s)", d.as_secs()),
                None => write!(f, "rate limited (no Retry-After header)"),
            },
            Self::RetriesExhausted { status, attempts } => {
                write!(
                    f,
                    "gave up after {attempts} attempts (last status {status})"
                )
            }
            Self::Blob { status, context } => {
                write!(f, "blob {context} failed with status {status}")
            }
            Self::Packed(e) => write!(f, "packed entry: {e}"),
            Self::Io(e) => write!(f, "nar stream read: {e}"),
            Self::InvalidResponse(msg) => write!(f, "invalid service response: {msg}"),
        }
    }
}

impl std::error::Error for BackendError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Env(e) => Some(e),
            Self::Transport(e) => Some(e),
            Self::Twirp(e) => Some(e),
            Self::Packed(e) => Some(e),
            Self::Io(e) => Some(e),
            _ => None,
        }
    }
}

impl From<EnvError> for BackendError {
    fn from(e: EnvError) -> Self {
        Self::Env(e)
    }
}

impl From<reqwest::Error> for BackendError {
    fn from(e: reqwest::Error) -> Self {
        Self::Transport(e)
    }
}

impl From<TwirpError> for BackendError {
    fn from(e: TwirpError) -> Self {
        Self::Twirp(e)
    }
}

impl From<PackedError> for BackendError {
    fn from(e: PackedError) -> Self {
        Self::Packed(e)
    }
}

impl From<std::io::Error> for BackendError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}

#[cfg(test)]
mod tests {
    use super::redact_sas;

    #[test]
    fn redact_sas_strips_query() {
        assert_eq!(
            redact_sas("https://host/container/blob?sig=SECRET&sv=1"),
            "https://host/container/blob"
        );
        assert_eq!(redact_sas("https://host/plain"), "https://host/plain");
        assert_eq!(redact_sas(""), "");
    }
}
