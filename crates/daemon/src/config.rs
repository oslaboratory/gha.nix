//! Daemon configuration: flag defaults and environment overrides.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;

/// Runtime configuration of the cache daemon; every field maps 1:1 to a CLI
/// flag (`crates/cli`) with a `GHA_CACHE_*` environment override.
#[derive(Clone, Debug)]
pub struct DaemonConfig {
    /// Listen address; port 0 lets the kernel pick (the bound port is
    /// published through the state file, never assumed).
    pub listen: SocketAddr,
    /// Path of the JSON state file (`{"port", "token", "pid"}`); the parent
    /// directory must already exist (the action creates it).
    pub state_file: PathBuf,
    /// Spool directory for in-flight NAR blobs; `None` resolves to
    /// `$RUNNER_TEMP/gha-cache-spool`, else the OS temp dir.
    pub spool_dir: Option<PathBuf>,
    /// Upstream binary cache consulted for the cutoff check: paths already
    /// present upstream are served as 404 so `nix copy` never ingests the
    /// nixpkgs closure.
    pub upstream: String,
    /// zstd compression level for NAR payloads.
    pub zstd_level: i32,
    /// Bound on concurrently in-flight uploads.
    pub upload_jobs: usize,
    /// Optional `nix-store --generate-binary-cache-key` secret key file
    /// (`name:base64(64 bytes)`); when set, served narinfos carry a `Sig`.
    pub sign_key: Option<PathBuf>,
    /// `Priority` advertised in `/nix-cache-info`.
    pub priority: u32,
    /// `io_uring` override from `GHA_CACHE_URING`: `Some(false)` forces the
    /// blocking fallback, `Some(true)` demands a probe attempt, `None`
    /// probes by default.
    pub uring_override: Option<bool>,
}

impl Default for DaemonConfig {
    fn default() -> Self {
        Self {
            listen: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            state_file: PathBuf::from(crate::state::DEFAULT_PATH),
            spool_dir: None,
            upstream: "https://cache.nixos.org".to_owned(),
            zstd_level: 3,
            upload_jobs: 8,
            sign_key: None,
            priority: 10,
            uring_override: None,
        }
    }
}

impl DaemonConfig {
    /// The effective spool directory (see [`DaemonConfig::spool_dir`]).
    #[must_use]
    pub fn resolved_spool_dir(&self) -> PathBuf {
        self.spool_dir.clone().unwrap_or_else(|| {
            std::env::var_os("RUNNER_TEMP")
                .map_or_else(std::env::temp_dir, PathBuf::from)
                .join("gha-cache-spool")
        })
    }
}

/// Parse the `GHA_CACHE_URING` value: `"0"` disables, `"1"` requests the
/// probe, anything else (including absence) means "no override".
#[must_use]
pub fn uring_override_from_env(value: Option<&str>) -> Option<bool> {
    match value?.trim() {
        "0" => Some(false),
        "1" => Some(true),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uring_override_parses_only_zero_and_one() {
        assert_eq!(uring_override_from_env(None), None);
        assert_eq!(uring_override_from_env(Some("0")), Some(false));
        assert_eq!(uring_override_from_env(Some("1")), Some(true));
        assert_eq!(uring_override_from_env(Some(" 1 ")), Some(true));
        assert_eq!(uring_override_from_env(Some("yes")), None);
        assert_eq!(uring_override_from_env(Some("")), None);
    }

    #[test]
    fn defaults_match_the_documented_contract() {
        let config = DaemonConfig::default();
        assert_eq!(config.listen.port(), 0);
        assert!(config.listen.ip().is_loopback());
        assert_eq!(config.upstream, "https://cache.nixos.org");
        assert_eq!(config.zstd_level, 3);
        assert_eq!(config.upload_jobs, 8);
        assert_eq!(config.priority, 10);
    }
}
