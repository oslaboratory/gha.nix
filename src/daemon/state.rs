//! State file (`{"port", "token", "pid"}`) and the hook failure counter.

use std::fs;
use std::io;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

/// Default daemon state path shared by every writer and reader.
pub const DEFAULT_PATH: &str = "/etc/nix/gha-nix-cache/state.json";

/// Contents of the daemon state file the action and the hook read.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct StateFile {
    /// Bound listen port.
    pub port: u16,
    /// Bearer token for `/api/*` (32 hex chars).
    pub token: String,
    /// Daemon process id.
    pub pid: u32,
}

/// Write the state file atomically (tmp + rename) with explicit 0644 mode.
///
/// The daemon usually runs as root while the hook and action read the file
/// as the runner user; the box is a single-tenant runner VM and the daemon
/// is loopback-only, so world-readability of the token is accepted by
/// design (see the plan, step 4).
///
/// # Errors
///
/// I/O errors from writing, chmod, or rename; notably `NotFound` when the
/// parent directory does not exist (the action must create it).
///
/// # Panics
///
/// Never in practice: [`StateFile`] serialization is infallible.
pub fn write_atomic(path: &Path, state: &StateFile) -> io::Result<()> {
    let json = serde_json::to_string(state).expect("StateFile serializes infallibly");
    let tmp = tmp_sibling(path);
    fs::write(&tmp, json)?;
    fs::set_permissions(&tmp, fs::Permissions::from_mode(0o644))?;
    fs::rename(&tmp, path)
}

/// Parse a state file.
///
/// # Errors
///
/// I/O errors reading `path`; `InvalidData` when the JSON does not match
/// [`StateFile`].
pub fn read(path: &Path) -> io::Result<StateFile> {
    let raw = fs::read_to_string(path)?;
    serde_json::from_str(&raw).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}

/// `<state_file>.hook-failures`: one line appended per failed hook POST.
/// Shared between the daemon (reader) and the CLI hook (writer).
#[must_use]
pub fn hook_failures_path(state_file: &Path) -> PathBuf {
    append_to_file_name(state_file, ".hook-failures")
}

/// `<state_file>.cachix-paths`: one store path appended per `OUT_PATHS` the
/// post-build hook processed. `action-stop` reads it to push the job's new
/// store paths to Cachix explicitly, before the Cachix daemon's bounded
/// drain window. Shared between the hook (writer) and `action-stop` (reader).
#[must_use]
pub fn cachix_paths_path(state_file: &Path) -> PathBuf {
    append_to_file_name(state_file, ".cachix-paths")
}

/// Number of recorded hook failures (0 when the counter file is absent).
#[must_use]
pub fn count_hook_failures(state_file: &Path) -> u64 {
    fs::read_to_string(hook_failures_path(state_file)).map_or(0, |raw| raw.lines().map(|_| 1).sum())
}

/// Random 32-hex-char bearer token.
#[must_use]
pub fn generate_token() -> String {
    format!("{:032x}", rand::random::<u128>())
}

fn tmp_sibling(path: &Path) -> PathBuf {
    append_to_file_name(path, &format!(".tmp.{}", std::process::id()))
}

/// Append `suffix` to the final path component.
fn append_to_file_name(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path
        .file_name()
        .map_or_else(|| "state.json".into(), std::ffi::OsStr::to_os_string);
    name.push(suffix);
    path.with_file_name(name)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_path(label: &str) -> PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock after epoch")
            .as_nanos();
        std::env::temp_dir().join(format!(
            "gha-nix-cache-state-{label}-{}-{nanos}",
            std::process::id()
        ))
    }

    #[test]
    fn write_then_read_roundtrips() {
        let path = temp_path("roundtrip");
        let state = StateFile {
            port: 8080,
            token: generate_token(),
            pid: std::process::id(),
        };
        write_atomic(&path, &state).unwrap();
        assert_eq!(read(&path).unwrap(), state);
        let mode = fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o644);
        fs::remove_file(&path).unwrap();
    }

    #[test]
    fn token_is_32_lowercase_hex() {
        let token = generate_token();
        assert_eq!(token.len(), 32);
        assert!(
            token
                .chars()
                .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
        );
    }

    #[test]
    fn hook_failures_counts_lines() {
        let state = temp_path("hookfail");
        assert_eq!(count_hook_failures(&state), 0);
        let counter = hook_failures_path(&state);
        assert!(counter.to_string_lossy().ends_with(".hook-failures"));
        fs::write(&counter, "1 connect refused\n2 timeout\n").unwrap();
        assert_eq!(count_hook_failures(&state), 2);
        fs::remove_file(&counter).unwrap();
    }

    #[test]
    fn cachix_paths_path_derives_sibling_suffix() {
        let state = temp_path("cachixpaths");
        let path = cachix_paths_path(&state);
        assert!(path.to_string_lossy().ends_with(".cachix-paths"));
    }
}
