//! Daemon discovery state and the post-build hook's failure log.

use std::fmt;
use std::fs::{self, File, OpenOptions, Permissions};
use std::io::{self, Read as _, Write as _};
use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio::io::AsyncReadExt as _;

use super::events::EventSourceKind;

pub const DEFAULT_PATH: &str = "/etc/nix/gha-nix-cache/state.json";
const STATE_LIMIT: u64 = 16 * 1024;
const STATE_MODE: u32 = 0o600;
const FAILURE_LOG_READ_BUDGET: Duration = Duration::from_secs(1);

// O_NOFOLLOW and O_NONBLOCK in the platform fcntl.h. Opening the log
// must neither follow a symlink nor block on a substituted FIFO.
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub(crate) const FAILURE_LOG_OPEN_FLAGS: i32 = (1 << 17) | (1 << 11);
#[cfg(all(target_os = "linux", target_arch = "aarch64"))]
pub(crate) const FAILURE_LOG_OPEN_FLAGS: i32 = (1 << 15) | (1 << 11);
#[cfg(target_os = "macos")]
pub(crate) const FAILURE_LOG_OPEN_FLAGS: i32 = 0x0100 | 0x0004;

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StateFile {
    pub port: u16,
    pub token: String,
    pub pid: u32,
    pub event_source: EventSourceKind,
}

impl fmt::Debug for StateFile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StateFile")
            .field("port", &self.port)
            .field("token", &"<redacted>")
            .field("pid", &self.pid)
            .field("event_source", &self.event_source)
            .finish()
    }
}

#[derive(Debug, thiserror::Error)]
pub enum StateError {
    #[error("daemon state I/O: {0}")]
    Io(#[from] io::Error),
    #[error("invalid daemon state JSON at line {line}, column {column}")]
    Json { line: usize, column: usize },
    #[error("daemon state exceeds 16 KiB")]
    TooLarge,
    #[error("daemon state must be a regular file")]
    NotRegular,
}

impl From<serde_json::Error> for StateError {
    fn from(error: serde_json::Error) -> Self {
        Self::Json {
            line: error.line(),
            column: error.column(),
        }
    }
}

/// Publish the owner-only bearer token in one rename.
///
/// # Errors
///
/// Returns an error if the parent is absent, the state exceeds its size limit,
/// or the temporary file cannot be written or renamed.
pub fn write_atomic(path: &Path, state: &StateFile) -> Result<(), StateError> {
    let json = serde_json::to_vec(state)?;
    if json.len() as u64 > STATE_LIMIT {
        return Err(StateError::TooLarge);
    }
    let tmp = append_suffix(path, &format!(".{:032x}.tmp", rand::random::<u128>()));
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(STATE_MODE)
        .open(&tmp)?;
    let written = file
        .write_all(&json)
        .and_then(|()| file.set_permissions(Permissions::from_mode(STATE_MODE)))
        .and_then(|()| fs::rename(&tmp, path));
    if let Err(error) = written {
        let _ = fs::remove_file(&tmp);
        return Err(error.into());
    }
    Ok(())
}

/// # Errors
///
/// Returns an error if the file is inaccessible, oversized, or malformed.
pub fn read(path: &Path) -> Result<StateFile, StateError> {
    if !fs::metadata(path)?.is_file() {
        return Err(StateError::NotRegular);
    }
    let mut raw = Vec::new();
    File::open(path)?
        .take(STATE_LIMIT + 1)
        .read_to_end(&mut raw)?;
    if raw.len() as u64 > STATE_LIMIT {
        return Err(StateError::TooLarge);
    }
    Ok(serde_json::from_slice(&raw)?)
}

pub(super) fn remove_owned(path: &Path, token: &str) -> Result<(), StateError> {
    match read(path) {
        Ok(state) if state.token == token => {
            let reset = reset_hook_failures(path);
            fs::remove_file(path)?;
            reset.map_err(StateError::from)
        }
        Ok(_) => Ok(()),
        Err(StateError::Io(error)) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
    }
}

#[must_use]
pub fn hook_failures_path(state_file: &Path) -> PathBuf {
    append_suffix(state_file, ".hook-failures")
}

pub(super) fn reset_hook_failures(state_file: &Path) -> io::Result<()> {
    match fs::remove_file(hook_failures_path(state_file)) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        result => result,
    }
}

pub(super) async fn count_hook_failures(state_file: &Path) -> io::Result<u64> {
    tokio::time::timeout(
        FAILURE_LOG_READ_BUDGET,
        count_lines(&hook_failures_path(state_file)),
    )
    .await
    .map_err(io::Error::other)?
}

async fn count_lines(path: &Path) -> io::Result<u64> {
    let mut file = match tokio::fs::OpenOptions::new()
        .read(true)
        .custom_flags(FAILURE_LOG_OPEN_FLAGS)
        .open(path)
        .await
    {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(0),
        Err(error) => return Err(error),
    };
    let metadata = file.metadata().await?;
    if !metadata.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "hook failure log is not a regular file",
        ));
    }
    let mut remaining = metadata.len();
    let mut buf = [0_u8; 8192];
    let mut lines = 0;
    let mut last = b'\n';
    // Read only the snapshot length; hooks may append while this report runs.
    while remaining != 0 {
        let capacity = usize::try_from(remaining)
            .unwrap_or(usize::MAX)
            .min(buf.len());
        let read = file.read(&mut buf[..capacity]).await?;
        if read == 0 {
            break;
        }
        for &byte in &buf[..read] {
            if byte == b'\n' {
                lines += 1;
            }
        }
        remaining -= read as u64;
        last = buf[read - 1];
    }
    Ok(lines + u64::from(last != b'\n'))
}

fn append_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut file = path.as_os_str().to_owned();
    file.push(suffix);
    PathBuf::from(file)
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt as _;

    use super::{
        EventSourceKind, StateFile, fs, hook_failures_path, read, remove_owned, write_atomic,
    };

    #[test]
    fn replacement_keeps_the_bearer_private_and_cleanup_respects_ownership() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state.json");
        let state = StateFile {
            port: 8080,
            token: "private-bearer".to_owned(),
            pid: 1,
            event_source: EventSourceKind::Hook,
        };
        fs::write(&path, "stale").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        write_atomic(&path, &state).unwrap();
        assert_eq!(read(&path).unwrap(), state);
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert!(!format!("{state:?}").contains(&state.token));
        let failures = hook_failures_path(&path);
        fs::write(&failures, "failed\n").unwrap();
        remove_owned(&path, "old-bearer").unwrap();
        assert!(path.exists());
        assert!(failures.exists());
        remove_owned(&path, &state.token).unwrap();
        assert!(!path.exists());
        assert!(!failures.exists());
    }
}
