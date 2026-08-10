//! Runner-injected environment contract: only node/docker action steps receive the cache service
//! credentials; `run:` steps never see them.

use std::fmt;

/// Credentials and endpoint for the cache service v2, read from the job
/// environment of a node/docker action step.
#[derive(Clone, Debug)]
pub struct RunnerEnv {
    /// `ACTIONS_RUNTIME_TOKEN`: bearer token for twirp calls. NEVER attached
    /// to SAS blob requests.
    pub token: String,
    /// `ACTIONS_RESULTS_URL`, normalized to end with exactly one `/` so
    /// `{results_url}twirp/...` concatenation is well-formed.
    pub results_url: String,
}

const TOKEN_VAR: &str = "ACTIONS_RUNTIME_TOKEN";
const RESULTS_URL_VAR: &str = "ACTIONS_RESULTS_URL";
const V2_VAR: &str = "ACTIONS_CACHE_SERVICE_V2";

impl RunnerEnv {
    /// Read the cache service credentials from the process environment.
    ///
    /// # Errors
    ///
    /// Returns [`EnvError`] when `ACTIONS_RUNTIME_TOKEN` or
    /// `ACTIONS_RESULTS_URL` is missing or empty. The error text explains the
    /// runner-side injection rule so the failure is self-diagnosing.
    pub fn from_env() -> Result<Self, EnvError> {
        Self::from_lookup(|name| std::env::var(name).ok())
    }

    /// [`RunnerEnv::from_env`] with an injectable variable source. Exists so
    /// tests never mutate process-global environment (`std::env::set_var` is
    /// `unsafe` in edition 2024).
    ///
    /// # Errors
    ///
    /// Same contract as [`RunnerEnv::from_env`].
    fn from_lookup(get: impl Fn(&'static str) -> Option<String>) -> Result<Self, EnvError> {
        let read = |name: &'static str| match get(name) {
            Some(v) if !v.is_empty() => Ok(v),
            _ => Err(EnvError { missing: name }),
        };
        let token = read(TOKEN_VAR)?;
        let raw_url = read(RESULTS_URL_VAR)?;
        // v2 presence is informational: on GitHub-hosted and Depot runners the
        // variable is set; its absence is worth a warning but the twirp
        // endpoint is still the only dialect this client speaks.
        if get(V2_VAR).is_none() {
            tracing::warn!(
                var = V2_VAR,
                "cache service v2 marker absent; proceeding with twirp anyway"
            );
        }
        let results_url = format!("{}/", raw_url.trim_end_matches('/'));
        Ok(Self { token, results_url })
    }
}

/// A required runner environment variable was missing or empty.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EnvError {
    /// The variable that was absent.
    pub missing: &'static str,
}

impl fmt::Display for EnvError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} is not set: the GitHub runner injects it only into node/docker \
                action steps (never `run:` steps); launch this process from the \
                gha.nix setup action (oslaboratory/gha.nix/actions/nix-setup), \
                which captures and forwards the cache service credentials",
            self.missing
        )
    }
}

impl std::error::Error for EnvError {}

#[cfg(test)]
mod tests {
    use super::*;

    fn lookup(vars: &[(&'static str, &str)]) -> impl Fn(&'static str) -> Option<String> {
        let owned: Vec<(&'static str, String)> =
            vars.iter().map(|(k, v)| (*k, (*v).to_owned())).collect();
        move |name| {
            owned
                .iter()
                .find(|(k, _)| *k == name)
                .map(|(_, v)| v.clone())
        }
    }

    #[test]
    fn missing_token_names_var_and_setup_action() {
        let err = RunnerEnv::from_lookup(lookup(&[])).unwrap_err();
        assert_eq!(err.missing, TOKEN_VAR);
        assert!(err.to_string().contains("node/docker"));
        assert!(err.to_string().contains("nix-setup"));
    }

    #[test]
    fn missing_results_url_reported_after_token() {
        let err = RunnerEnv::from_lookup(lookup(&[(TOKEN_VAR, "tok")])).unwrap_err();
        assert_eq!(err.missing, RESULTS_URL_VAR);
    }

    #[test]
    fn empty_value_counts_as_missing() {
        let err =
            RunnerEnv::from_lookup(lookup(&[(TOKEN_VAR, ""), (RESULTS_URL_VAR, "u")])).unwrap_err();
        assert_eq!(err.missing, TOKEN_VAR);
    }

    #[test]
    fn results_url_normalized_to_single_trailing_slash() {
        for raw in [
            "https://results.local/path",
            "https://results.local/path/",
            "https://results.local/path///",
        ] {
            let env = RunnerEnv::from_lookup(lookup(&[(TOKEN_VAR, "tok"), (RESULTS_URL_VAR, raw)]))
                .unwrap();
            assert_eq!(env.results_url, "https://results.local/path/");
        }
    }
}
