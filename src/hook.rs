//! The `gha-nix-cache hook` post-build-hook body.
//!
//! Binding contract: a post-build hook blocks every `nix build` and its
//! failure fails the build, so this MUST always exit 0 -- but never mask
//! silently: every failed enqueue appends a line to
//! `<state_file>.hook-failures`, which the daemon reports as
//! `hook_failures` in the drain report.

use std::fs::OpenOptions;
use std::io::Write as _;
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::daemon::control::Control;
use crate::daemon::state;

/// Total budget for the enqueue POST; builds must never wait longer.
const HOOK_BUDGET: Duration = Duration::from_millis(500);

/// What the hook run amounted to. The process exit code is 0 either way.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HookOutcome {
    /// Paths were accepted by the daemon.
    Enqueued,
    /// Nothing to send (`OUT_PATHS` empty or unset).
    Nothing,
    /// The POST failed; a line was appended to the failure counter file.
    Failed(String),
}

/// Enqueue `out_paths` (space-separated, from the `OUT_PATHS` hook
/// environment) with the daemon named by `state_file`.
///
/// Never panics, never returns an error: failures become
/// [`HookOutcome::Failed`] plus a counter-file line.
#[must_use]
pub fn run_hook(state_file: &Path, out_paths: &str, drv_path: Option<&str>) -> HookOutcome {
    let paths: Vec<&str> = out_paths.split_whitespace().collect();
    if paths.is_empty() {
        return HookOutcome::Nothing;
    }
    // Record the paths for the explicit Cachix push regardless of enqueue
    // outcome: the Cachix tier is the durable copy a downstream consumer
    // pulls, so every built path must reach it even when the gha.nix daemon
    // enqueue fails.
    record_cachix_paths(state_file, &paths);
    match try_enqueue(state_file, &paths, drv_path) {
        Ok(()) => HookOutcome::Enqueued,
        Err(reason) => {
            record_failure(state_file, &reason);
            HookOutcome::Failed(reason)
        }
    }
}

fn try_enqueue(state_file: &Path, paths: &[&str], drv_path: Option<&str>) -> Result<(), String> {
    let state = state::read(state_file)
        .map_err(|e| format!("reading state file {}: {e}", state_file.display()))?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| format!("building tokio runtime: {e}"))?;
    let control = Control::new(state.port, state.token, HOOK_BUDGET)
        .map_err(|e| format!("building HTTP client: {e}"))?;
    runtime
        .block_on(control.enqueue(paths, drv_path))
        .map(drop)
        .map_err(|e| format!("POST /api/enqueue: {e}"))
}

/// Append one line per store path to `<state_file>.cachix-paths` so
/// `action-stop` can push the job's new store paths to Cachix explicitly.
/// Best-effort, like [`record_failure`]: a lost record only shrinks the
/// explicit push set, never blocks the build.
fn record_cachix_paths(state_file: &Path, paths: &[&str]) {
    let path = state::cachix_paths_path(state_file);
    if let Ok(mut file) = OpenOptions::new().create(true).append(true).open(&path) {
        for p in paths {
            let _ = writeln!(file, "{p}");
        }
    }
}

/// Append one line to `<state_file>.hook-failures`; the daemon counts
/// lines. Best-effort by necessity -- there is nothing left to report to
/// when even this write fails.
fn record_failure(state_file: &Path, reason: &str) {
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let path = state::hook_failures_path(state_file);
    if let Ok(mut file) = OpenOptions::new().create(true).append(true).open(&path) {
        let _ = writeln!(file, "{ts} {reason}");
    }
}
