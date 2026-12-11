//! The post-build hook keeps Nix builds independent of daemon availability.

use std::io;
use std::path::Path;
use std::time::{Duration, SystemTime};

use tokio::io::AsyncWriteExt as _;
use tokio::time::{Instant, timeout_at};

use crate::daemon::control::{Control, ControlError};
use crate::daemon::state::{self, StateError};
use crate::otel::TraceContext;

const HOOK_BUDGET: Duration = Duration::from_millis(500);
const FAILURE_WRITE_BUDGET: Duration = Duration::from_millis(50);

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HookOutcome {
    Enqueued,
    Nothing,
    Failed(String),
}

#[derive(Debug, thiserror::Error)]
enum HookError {
    #[error("hook enqueue exceeded its time budget")]
    Deadline,
    #[error("daemon discovery: {0}")]
    State(#[from] StateError),
    #[error("daemon discovery task: {0}")]
    ReadTask(#[from] tokio::task::JoinError),
    #[error("hook enqueue: {0}")]
    Control(#[from] ControlError),
}

/// Submit `OUT_PATHS` or record a failure, within one 500 ms budget.
/// The executable exits successfully for each outcome so Nix can finish the build.
pub async fn run_hook(state_file: &Path, out_paths: &str) -> HookOutcome {
    let start = Instant::now();
    let deadline = start + HOOK_BUDGET;
    let enqueue_budget = HOOK_BUDGET.saturating_sub(FAILURE_WRITE_BUDGET);
    let result = timeout_at(start + enqueue_budget, async {
        let paths: Vec<&str> = out_paths.split_whitespace().collect();
        if paths.is_empty() {
            return Ok(HookOutcome::Nothing);
        }
        let path = state_file.to_owned();
        let state = tokio::task::spawn_blocking(move || state::read(&path)).await??;
        let traceparent = TraceContext::from_env().map(TraceContext::to_traceparent);
        Control::new(state.port, state.token, enqueue_budget)
            .enqueue(&paths, traceparent.as_deref())
            .await?;
        Ok(HookOutcome::Enqueued)
    })
    .await
    .unwrap_or(Err(HookError::Deadline));

    match result {
        Ok(outcome) => outcome,
        Err(error) => {
            let reason = error.to_string();
            let _ = timeout_at(deadline, record_failure(state_file, &reason)).await;
            HookOutcome::Failed(reason)
        }
    }
}

async fn record_failure(state_file: &Path, reason: &str) -> io::Result<()> {
    let path = state::hook_failures_path(state_file);
    match tokio::fs::symlink_metadata(&path).await {
        Ok(metadata) if metadata.is_file() => {}
        Ok(_) => return Err(invalid_failure_log()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    let time = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap_or_default();
    let line = format!("{} {reason}\n", time.as_secs());
    let mut file = tokio::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o644)
        .custom_flags(state::FAILURE_LOG_OPEN_FLAGS)
        .open(path)
        .await?;
    if !file.metadata().await?.is_file() {
        return Err(invalid_failure_log());
    }
    file.write_all(line.as_bytes()).await?;
    file.flush().await
}

fn invalid_failure_log() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "hook failure log is not a regular file",
    )
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::symlink;

    use super::{HookOutcome, record_failure, run_hook, state};

    #[tokio::test]
    async fn missing_daemon_records_one_failure_but_empty_paths_do_not() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state.json");
        let failure_log = state::hook_failures_path(&path);
        assert_eq!(run_hook(&path, " \t\n").await, HookOutcome::Nothing);
        assert!(!failure_log.exists());
        let outcome = run_hook(&path, "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-test").await;
        assert!(matches!(outcome, HookOutcome::Failed(_)));
        let log = tokio::fs::read_to_string(failure_log).await.unwrap();
        assert_eq!(log.lines().count(), 1);
        assert!(log.contains("daemon discovery"));
    }

    #[tokio::test]
    async fn failure_log_refuses_to_append_through_a_symlink() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state.json");
        let target = dir.path().join("target");
        tokio::fs::write(&target, "untouched\n").await.unwrap();
        symlink(&target, state::hook_failures_path(&path)).unwrap();

        let error = record_failure(&path, "failed").await.unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
        assert_eq!(
            tokio::fs::read_to_string(&target).await.unwrap(),
            "untouched\n"
        );
    }
}
