//! Daemon configuration: flag defaults and environment overrides.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;

/// Default upstream cache for the cutoff check; shared with the CLI flag
/// default (`crates/cli`).
pub const DEFAULT_UPSTREAM: &str = "https://cache.nixos.org";
/// Default zstd compression level for NAR payloads; shared with the CLI.
pub const DEFAULT_ZSTD_LEVEL: i32 = 3;
/// Default bound on concurrently in-flight uploads; shared with the CLI.
pub const DEFAULT_UPLOAD_JOBS: usize = 8;
/// Default `Priority` advertised in `/nix-cache-info`; shared with the CLI.
pub const DEFAULT_PRIORITY: u32 = 10;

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
    /// Capture store paths that appear during the job into the passive tier.
    pub passive_cache: bool,
    /// Optional `nix-store --generate-binary-cache-key` secret key file
    /// (`name:base64(64 bytes)`); when set, served narinfos carry a `Sig`.
    pub sign_key: Option<PathBuf>,
    /// `Priority` advertised in `/nix-cache-info`.
    pub priority: u32,
    /// `io_uring` override from `GHA_CACHE_URING`: `Some(false)` forces the
    /// blocking fallback, `Some(true)` demands a probe attempt, `None`
    /// probes by default.
    pub uring_override: Option<bool>,
    /// Explicit log verbosity from `--log-level` / `GHA_CACHE_LOG_LEVEL`.
    /// `None` falls back to `RUST_LOG`, then `RUNNER_DEBUG=1` -> `debug`,
    /// then `info` (full precedence at `crate::init_tracing`).
    pub log_level: Option<LogLevel>,
}

impl Default for DaemonConfig {
    fn default() -> Self {
        Self {
            listen: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            state_file: PathBuf::from(crate::state::DEFAULT_PATH),
            spool_dir: None,
            upstream: DEFAULT_UPSTREAM.to_owned(),
            zstd_level: DEFAULT_ZSTD_LEVEL,
            upload_jobs: DEFAULT_UPLOAD_JOBS,
            passive_cache: false,
            sign_key: None,
            priority: DEFAULT_PRIORITY,
            uring_override: None,
            log_level: None,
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

/// Log verbosity accepted by the `--log-level` flag.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LogLevel {
    Error,
    Warn,
    Info,
    Debug,
    Trace,
}

impl LogLevel {
    /// The `tracing_subscriber::EnvFilter` directive for this level.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Error => "error",
            Self::Warn => "warn",
            Self::Info => "info",
            Self::Debug => "debug",
            Self::Trace => "trace",
        }
    }
}

impl std::fmt::Display for LogLevel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A `--log-level` value outside `error|warn|info|debug|trace`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParseLogLevelError(String);

impl std::fmt::Display for ParseLogLevelError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "invalid log level '{}' (expected error|warn|info|debug|trace)",
            self.0
        )
    }
}

impl std::error::Error for ParseLogLevelError {}

impl std::str::FromStr for LogLevel {
    type Err = ParseLogLevelError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "error" => Ok(Self::Error),
            "warn" => Ok(Self::Warn),
            "info" => Ok(Self::Info),
            "debug" => Ok(Self::Debug),
            "trace" => Ok(Self::Trace),
            other => Err(ParseLogLevelError(other.to_owned())),
        }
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
        assert!(!config.passive_cache);
        assert_eq!(config.priority, 10);
    }

    #[test]
    fn log_level_parses_case_insensitively_and_rejects_junk() {
        assert_eq!("DEBUG".parse::<LogLevel>(), Ok(LogLevel::Debug));
        assert_eq!(" info ".parse::<LogLevel>(), Ok(LogLevel::Info));
        assert_eq!(LogLevel::Warn.as_str(), "warn");
        assert!("verbose".parse::<LogLevel>().is_err());
    }
}
