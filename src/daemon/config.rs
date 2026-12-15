//! Local cache daemon settings.

use std::fmt;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

use crate::github::runner_temp;
use crate::nar::STORE_DIR;
use crate::otel::OtelConfig;

use super::{events, state};

/// Effective access granted to the GitHub Actions cache service.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CacheMode {
    #[default]
    ReadWrite,
    Read,
    WriteOnly,
    None,
}

impl CacheMode {
    #[must_use]
    pub const fn allows_read(self) -> bool {
        matches!(self, Self::ReadWrite | Self::Read)
    }

    #[must_use]
    pub const fn allows_write(self) -> bool {
        matches!(self, Self::ReadWrite | Self::WriteOnly)
    }

    /// Return the mode whose capabilities are allowed by both operands.
    #[must_use]
    pub const fn intersect(self, other: Self) -> Self {
        match (
            self.allows_read() && other.allows_read(),
            self.allows_write() && other.allows_write(),
        ) {
            (true, true) => Self::ReadWrite,
            (true, false) => Self::Read,
            (false, true) => Self::WriteOnly,
            (false, false) => Self::None,
        }
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ReadWrite => "read-write",
            Self::Read => "read",
            Self::WriteOnly => "write-only",
            Self::None => "none",
        }
    }

    /// Parse the runner's `ACTIONS_CACHE_MODE` value (`write`, `read`, `write-only`, `none`).
    /// Returns `None` for unrecognized values so unknown future modes remain permissive.
    #[must_use]
    pub fn parse_runner_env(raw: &str) -> Option<Self> {
        raw.parse().ok()
    }
}

impl fmt::Display for CacheMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("cache-mode must be read-write, write, read, write-only, or none")]
pub struct ParseCacheModeError;

impl FromStr for CacheMode {
    type Err = ParseCacheModeError;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        let trimmed = raw.trim();
        if trimmed.eq_ignore_ascii_case("read-write") || trimmed.eq_ignore_ascii_case("write") {
            Ok(Self::ReadWrite)
        } else if trimmed.eq_ignore_ascii_case("read") {
            Ok(Self::Read)
        } else if trimmed.eq_ignore_ascii_case("write-only") {
            Ok(Self::WriteOnly)
        } else if trimmed.eq_ignore_ascii_case("none") {
            Ok(Self::None)
        } else {
            Err(ParseCacheModeError)
        }
    }
}

#[derive(Clone, Debug)]
pub struct DaemonConfig {
    pub bind_addr: SocketAddr,
    pub state_file: PathBuf,
    pub store_root: PathBuf,
    pub spool_dir: PathBuf,
    pub sign_key_path: Option<PathBuf>,
    pub priority: u32,
    pub upload_jobs: usize,
    pub encode_jobs: usize,
    pub queue_capacity: usize,
    pub passive_capture: bool,
    pub cache_mode: CacheMode,
    pub determinate_socket: PathBuf,
    pub otel: Option<OtelConfig>,
}

fn default_encode_jobs() -> usize {
    std::thread::available_parallelism().map_or(4, |cores| cores.get().clamp(2, 16))
}

fn default_upload_jobs() -> usize {
    std::thread::available_parallelism().map_or(8, |cores| (cores.get() * 2).clamp(8, 32))
}

impl Default for DaemonConfig {
    fn default() -> Self {
        Self {
            bind_addr: SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
            state_file: PathBuf::from(state::DEFAULT_PATH),
            store_root: PathBuf::from(STORE_DIR),
            spool_dir: runner_temp().join("gha-nix-cache-spool"),
            sign_key_path: None,
            priority: 30,
            upload_jobs: default_upload_jobs(),
            encode_jobs: default_encode_jobs(),
            queue_capacity: 2048,
            passive_capture: true,
            cache_mode: CacheMode::ReadWrite,
            determinate_socket: PathBuf::from(events::DETERMINATE_SOCKET),
            otel: None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::CacheMode;

    #[test]
    fn parses_github_and_explicit_cache_modes() {
        assert_eq!("read-write".parse(), Ok(CacheMode::ReadWrite));
        assert_eq!("write".parse(), Ok(CacheMode::ReadWrite));
        assert_eq!(" READ ".parse(), Ok(CacheMode::Read));
        assert_eq!("write-only".parse(), Ok(CacheMode::WriteOnly));
        assert_eq!("none".parse(), Ok(CacheMode::None));
        assert!("invalid".parse::<CacheMode>().is_err());
        assert_eq!(CacheMode::parse_runner_env("future-mode"), None);
    }

    #[test]
    fn intersects_cache_mode_capabilities_as_a_lattice() {
        assert_eq!(
            CacheMode::ReadWrite.intersect(CacheMode::Read),
            CacheMode::Read
        );
        assert_eq!(
            CacheMode::Read.intersect(CacheMode::ReadWrite),
            CacheMode::Read
        );
        assert_eq!(
            CacheMode::Read.intersect(CacheMode::WriteOnly),
            CacheMode::None
        );
        assert_eq!(
            CacheMode::WriteOnly.intersect(CacheMode::ReadWrite),
            CacheMode::WriteOnly
        );
        assert_eq!(
            CacheMode::ReadWrite.intersect(CacheMode::None),
            CacheMode::None
        );
    }
}
