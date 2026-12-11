//! Cache service credentials injected into GitHub Actions node and Docker steps.

use std::fmt;

use reqwest::header::HeaderValue;
use url::{Host, Url};

use super::BackendError;
use super::error::is_http_url;
use crate::github::env_value;

pub const ENV_RUNTIME_TOKEN: &str = "ACTIONS_RUNTIME_TOKEN";
pub const ENV_RESULTS_URL: &str = "ACTIONS_RESULTS_URL";

const BEARER_PREFIX: &str = "Bearer ";

#[derive(Clone)]
pub struct BackendEnv {
    authorization: HeaderValue,
    results_url: Url,
}

impl BackendEnv {
    /// # Errors
    ///
    /// Returns [`BackendError::Config`] when the endpoint or token is invalid.
    pub fn new(results_url: &str, mut runtime_token: String) -> Result<Self, BackendError> {
        if runtime_token.trim().is_empty() {
            return Err(BackendError::Config(
                "ACTIONS_RUNTIME_TOKEN must not be empty",
            ));
        }
        // Runner-injected cache proxies (for example Depot's host-bridge cache)
        // may use cleartext HTTP on non-loopback runner addresses.
        let mut results_url =
            parse_http_base_url(results_url, false).map_err(|_| INVALID_RESULTS_URL)?;
        if !results_url.path().ends_with('/') || results_url.path().ends_with("//") {
            let directory = format!("{}/", results_url.path().trim_end_matches('/'));
            results_url.set_path(&directory);
        }
        runtime_token.insert_str(0, BEARER_PREFIX);
        let mut authorization = HeaderValue::try_from(runtime_token).map_err(|_| {
            BackendError::Config("ACTIONS_RUNTIME_TOKEN is not a valid HTTP header value")
        })?;
        authorization.set_sensitive(true);
        Ok(Self {
            authorization,
            results_url,
        })
    }

    /// # Errors
    ///
    /// Returns [`BackendError::Config`] when the runner variables are absent or invalid.
    pub fn from_env() -> Result<Self, BackendError> {
        Self::from_lookup(env_value)
    }

    fn from_lookup(get: impl Fn(&str) -> Option<String>) -> Result<Self, BackendError> {
        let runtime_token = get(ENV_RUNTIME_TOKEN)
            .filter(|token| !token.trim().is_empty())
            .ok_or(BackendError::Config(
                "ACTIONS_RUNTIME_TOKEN is required; launch from the gha.nix setup action",
            ))?;
        let raw = get(ENV_RESULTS_URL).ok_or(BackendError::Config(
            "ACTIONS_RESULTS_URL is required; launch from the gha.nix setup action",
        ))?;
        Self::new(&raw, runtime_token)
    }

    /// # Panics
    ///
    /// Only if the internal UTF-8 invariant is broken. Construction accepts a `String`.
    #[must_use]
    pub fn runtime_token(&self) -> &str {
        std::str::from_utf8(&self.authorization.as_bytes()[BEARER_PREFIX.len()..])
            .expect("the bearer token came from a UTF-8 string")
    }

    #[must_use]
    pub fn results_url(&self) -> &Url {
        &self.results_url
    }

    pub(super) fn authorization(&self) -> HeaderValue {
        self.authorization.clone()
    }
}

const INVALID_RESULTS_URL: BackendError = BackendError::Config(
    "ACTIONS_RESULTS_URL must be an HTTP(S) base URL without credentials, query or fragment",
);

#[derive(Debug, thiserror::Error)]
pub(crate) enum UrlError {
    #[error("expected an HTTP(S) base URL without credentials, query or fragment")]
    InvalidBase,
    #[error("credentials require HTTPS or a loopback IP address")]
    InsecureTransport,
}

pub(crate) fn parse_http_base_url(
    raw: &str,
    require_https_unless_loopback: bool,
) -> Result<Url, UrlError> {
    let url = Url::parse(raw).map_err(|_| UrlError::InvalidBase)?;
    if !is_http_url(&url)
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return Err(UrlError::InvalidBase);
    }
    if require_https_unless_loopback && url.scheme() == "http" {
        match url.host() {
            Some(Host::Ipv4(addr)) if addr.is_loopback() => {}
            Some(Host::Ipv6(addr)) if addr.is_loopback() => {}
            _ => return Err(UrlError::InsecureTransport),
        }
    }
    Ok(url)
}

impl fmt::Debug for BackendEnv {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BackendEnv")
            .field(
                "results_url",
                &BackendError::redact_url(self.results_url.as_str()),
            )
            .field("runtime_token", &"<redacted>")
            .field("authorization", &"<redacted>")
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_preserves_a_base_path_and_redacts_the_token() {
        let env = BackendEnv::from_lookup(|name| match name {
            ENV_RUNTIME_TOKEN => Some("test-private-token".to_owned()),
            ENV_RESULTS_URL => Some("https://results.example/cache///".to_owned()),
            _ => None,
        })
        .unwrap();
        assert_eq!(env.results_url().as_str(), "https://results.example/cache/");
        assert_eq!(env.runtime_token(), "test-private-token");
        assert!(!format!("{env:?}").contains("test-private-token"));
    }

    #[test]
    fn invalid_endpoint_does_not_echo_the_supplied_url() {
        let error = BackendEnv::from_lookup(|name| match name {
            ENV_RUNTIME_TOKEN => Some("token".to_owned()),
            ENV_RESULTS_URL => Some("https://results.example/?sig=test-private-sas".to_owned()),
            _ => None,
        })
        .unwrap_err();
        assert!(matches!(error, BackendError::Config(_)));
        assert!(!format!("{error:?} {error}").contains("test-private-sas"));
    }

    #[test]
    fn runner_results_url_accepts_http_proxies_while_external_credentials_require_loopback() {
        for endpoint in [
            "http://127.0.0.2/cache",
            "http://[::1]/cache",
            "http://localhost:8080/cache",
            "http://10.0.0.2:8080/cache",
        ] {
            assert!(BackendEnv::new(endpoint, "token".to_owned()).is_ok());
        }
        for endpoint in ["http://example.com/cache", "http://[::2]/cache"] {
            assert!(matches!(
                parse_http_base_url(endpoint, true),
                Err(UrlError::InsecureTransport)
            ));
            assert!(parse_http_base_url(endpoint, false).is_ok());
        }
        assert!(BackendEnv::new("https://example.com", "one\ntwo".to_owned()).is_err());
    }
}
