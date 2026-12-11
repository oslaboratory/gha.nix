//! Errors carry classification and protocol context without credential-bearing inputs.

use std::io;
use std::time::Duration;

use reqwest::StatusCode;
use url::{Position, Url};

use super::retry::{http_status_class, transient_with_retry_after};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ErrorClass {
    Transient,
    RateLimited { retry_after: Option<Duration> },
    UncertainCommit,
    Fatal,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TwirpCode {
    AlreadyExists,
    Aborted,
    BadRoute,
    NotFound,
    PermissionDenied,
    Unavailable,
    Internal,
    ResourceExhausted,
    DeadlineExceeded,
    Other,
}

impl TwirpCode {
    pub(super) fn from_wire(code: &str) -> Self {
        match code {
            "already_exists" => Self::AlreadyExists,
            "aborted" => Self::Aborted,
            "bad_route" => Self::BadRoute,
            "not_found" => Self::NotFound,
            "permission_denied" => Self::PermissionDenied,
            "unavailable" => Self::Unavailable,
            "internal" => Self::Internal,
            "resource_exhausted" => Self::ResourceExhausted,
            "deadline_exceeded" => Self::DeadlineExceeded,
            _ => Self::Other,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BlobCode {
    ServerBusy,
    OperationTimedOut,
    InternalError,
    Other,
}

#[derive(Debug, thiserror::Error)]
pub enum BackendError {
    #[error("cache configuration: {0}")]
    Config(&'static str),
    #[error("HTTP transport: {context}")]
    Transport {
        context: &'static str,
        class: ErrorClass,
    },
    #[error("{0} timed out")]
    Timeout(&'static str),
    #[error("{operation}: HTTP {status}")]
    HttpStatus {
        operation: &'static str,
        status: StatusCode,
        retry_after: Option<Duration>,
    },
    #[error("{operation}: Twirp {code:?} (HTTP {status})")]
    Twirp {
        operation: &'static str,
        code: TwirpCode,
        status: StatusCode,
        retry_after: Option<Duration>,
    },
    #[error("{operation}: Azure Blob {code:?} (HTTP {status})")]
    BlobService {
        operation: &'static str,
        code: BlobCode,
        status: StatusCode,
        retry_after: Option<Duration>,
    },
    #[error("invalid blob range: {0}")]
    InvalidRange(&'static str),
    #[error("{operation}: payload exceeds {limit} bytes")]
    PayloadTooLarge { operation: &'static str, limit: u64 },
    #[error("missing, invalid, or changed HTTP header {0}")]
    InvalidHeader(&'static str),
    #[error("invalid cache response: {0}")]
    InvalidResponse(&'static str),
    #[error("{0}: could not encode request")]
    Encode(&'static str),
    #[error("{0}: could not decode response")]
    Decode(&'static str),
    #[error("invalid packed narinfo: {0}")]
    InvalidNarInfo(&'static str),
    #[error("cache key is not available after the service declined the write")]
    CommitUnconfirmed,
    #[error("{scope} rate limited (retry after {retry_after:?})")]
    RateLimited {
        retry_after: Option<Duration>,
        scope: &'static str,
    },
    #[error("cache scope denied write access")]
    WriteDenied,
    #[error("cache I/O: {0}")]
    Io(#[from] io::Error),
    #[error("{0} canceled")]
    Cancelled(&'static str),
    #[error("{0} task panicked")]
    TaskPanicked(&'static str),
    #[error("{operation} may have committed: {cause}")]
    UncertainCommit {
        operation: &'static str,
        #[source]
        cause: Box<BackendError>,
    },
}

impl BackendError {
    #[must_use]
    pub fn class(&self) -> ErrorClass {
        match *self {
            Self::Transport { class, .. } => class,
            Self::Timeout(_) => ErrorClass::Transient,
            Self::HttpStatus {
                status,
                retry_after,
                ..
            } => http_status_class(status, retry_after),
            Self::Twirp {
                code, retry_after, ..
            } => match code {
                TwirpCode::Unavailable | TwirpCode::Internal => {
                    transient_with_retry_after(retry_after)
                }
                TwirpCode::ResourceExhausted => ErrorClass::RateLimited { retry_after },
                TwirpCode::DeadlineExceeded => ErrorClass::UncertainCommit,
                TwirpCode::AlreadyExists
                | TwirpCode::Aborted
                | TwirpCode::BadRoute
                | TwirpCode::NotFound
                | TwirpCode::PermissionDenied
                | TwirpCode::Other => ErrorClass::Fatal,
            },
            Self::BlobService {
                code,
                status,
                retry_after,
                ..
            } => match code {
                BlobCode::ServerBusy | BlobCode::InternalError => {
                    transient_with_retry_after(retry_after)
                }
                BlobCode::OperationTimedOut => ErrorClass::UncertainCommit,
                BlobCode::Other => http_status_class(status, retry_after),
            },
            Self::RateLimited { retry_after, .. } => ErrorClass::RateLimited { retry_after },
            Self::UncertainCommit { .. } => ErrorClass::UncertainCommit,
            Self::Config(_)
            | Self::InvalidRange(_)
            | Self::PayloadTooLarge { .. }
            | Self::InvalidHeader(_)
            | Self::InvalidResponse(_)
            | Self::Encode(_)
            | Self::Decode(_)
            | Self::InvalidNarInfo(_)
            | Self::CommitUnconfirmed
            | Self::TaskPanicked(_)
            | Self::WriteDenied
            | Self::Io(_)
            | Self::Cancelled(_) => ErrorClass::Fatal,
        }
    }

    /// Remove userinfo, query credentials, and fragments before displaying a URL.
    #[must_use]
    pub fn redact_url(raw: &str) -> String {
        match Url::parse(raw) {
            Ok(url) if is_http_url(&url) => format!(
                "{}{}",
                &url[..Position::BeforeUsername],
                &url[Position::BeforeHost..Position::AfterPath]
            ),
            _ => "<invalid URL>".to_owned(),
        }
    }

    pub(super) fn uncertain(self, operation: &'static str) -> Self {
        Self::UncertainCommit {
            operation,
            cause: Box::new(self),
        }
    }

    pub(super) fn retry_after(&self) -> Option<Duration> {
        match *self {
            Self::HttpStatus { retry_after, .. }
            | Self::Twirp { retry_after, .. }
            | Self::BlobService { retry_after, .. }
            | Self::RateLimited { retry_after, .. } => retry_after,
            _ => None,
        }
    }
}

impl From<reqwest::Error> for BackendError {
    fn from(error: reqwest::Error) -> Self {
        let class = super::retry::classify_reqwest_error(&error);
        let context = if error.is_builder() {
            "invalid request or client configuration"
        } else if error.is_redirect() {
            "redirect refused"
        } else if error.is_timeout() {
            "connection or response timed out"
        } else if error.is_connect() {
            "connection failed"
        } else if error.is_body() || error.is_decode() {
            "HTTP body interrupted"
        } else {
            "request failed"
        };
        // Even without_url() can expose credentials through a nested error.
        Self::Transport { context, class }
    }
}

pub(super) fn is_http_url(url: &Url) -> bool {
    matches!(url.scheme(), "http" | "https") && url.has_host()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn url_redaction_excludes_all_credential_components() {
        assert_eq!(
            BackendError::redact_url("https://user:secret@host/blob?sig=SECRET#hidden"),
            "https://host/blob"
        );
        assert_eq!(
            BackendError::redact_url("Bearer some-secret"),
            "<invalid URL>"
        );
    }

    #[test]
    fn permanent_twirp_code_overrides_http_retry_status() {
        let error = BackendError::Twirp {
            operation: "create",
            code: TwirpCode::PermissionDenied,
            status: StatusCode::SERVICE_UNAVAILABLE,
            retry_after: Some(Duration::from_secs(3)),
        };
        assert_eq!(error.class(), ErrorClass::Fatal);
    }
}
