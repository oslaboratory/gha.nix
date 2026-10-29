//! Explicit, synchronous Cachix push in the `action-stop` post phase.
//!
//! The Cachix daemon's own post step (cachix-action) stops the daemon and
//! waits a hard-coded 60-second drain window before failing the pushes that
//! remain. Store paths uploaded just-in-time by the post-build hook can miss
//! that window when a single push takes 32-66s (large closures). Composite
//! action post steps run in reverse order of their main steps, and
//! `cache-daemon`'s main step runs after `cachix-action`'s main step, so
//! `cache-daemon`'s post runs FIRST -- before cachix-action tears down its
//! daemon and applies the drain limit. This module pushes the job's new
//! store paths explicitly and synchronously with `cachix push` (no drain
//! limit), so the durable Cachix tier is complete before the cachix daemon's
//! bounded drain window even begins.
//!
//! The job's new store paths are exactly the `OUT_PATHS` the post-build hook
//! processed during the job; the hook records each into a per-job log (the
//! `<state_file>.cachix-paths` file, mirroring the existing `.hook-failures`
//! counter). This module reads that log and pushes its paths. It is a no-op
//! when `cachix-skip-push` is true, when `cachix-name` is empty, or when no
//! push credentials are configured. A push failure is returned as an error so
//! the caller exits non-zero: a downstream consumer that pulls these closures
//! from Cachix must see the failure rather than silently proceed.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

use anyhow::{Context, Result};

use crate::daemon::state;
use crate::github::env_value;

/// Resolve the Cachix push target: `Some(cache_name)` when pushing is
/// enabled, `None` when the push must be a no-op. The composite computes the
/// gate once in `GHA_NIX_CACHE_CACHIX_PUSH` (not `cachix-skip-push`, a named
/// cache, and at least one of an auth token or a signing key) and forwards it
/// as a plain env var, since the parent's cachix `INPUT_*` names do not cross
/// the nested cache-daemon action boundary.
fn push_target() -> Option<String> {
    if env_value("GHA_NIX_CACHE_CACHIX_PUSH").is_none_or(|v| v.trim() != "true") {
        return None;
    }
    env_value("GHA_NIX_CACHE_CACHIX_NAME")
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
}

/// Resolve the Cachix binary: `GHA_NIX_CACHE_CACHIX_BIN` when set, otherwise
/// whatever `cachix` is on `PATH`.
fn resolve_cachix_bin() -> Result<PathBuf> {
    if let Some(bin) = env_value("GHA_NIX_CACHE_CACHIX_BIN")
        .map(PathBuf::from)
        .filter(|p| !p.as_os_str().is_empty())
    {
        return Ok(bin);
    }
    let out = Command::new("sh")
        .args(["-c", "command -v cachix"])
        .output()
        .context("resolving cachix on PATH")?;
    anyhow::ensure!(
        out.status.success(),
        "cachix not found (cachix-bin is empty and cachix is not on PATH)"
    );
    let path = String::from_utf8_lossy(&out.stdout).trim().to_owned();
    anyhow::ensure!(!path.is_empty(), "cachix resolved to an empty path");
    Ok(PathBuf::from(path))
}

/// Read the recorded job store paths (deduplicated, order preserved).
fn job_store_paths(state_file: &Path) -> Vec<String> {
    let Ok(raw) = std::fs::read_to_string(state::cachix_paths_path(state_file)) else {
        return Vec::new();
    };
    let mut seen = std::collections::HashSet::new();
    raw.lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && seen.insert((*line).to_owned()))
        .map(str::to_owned)
        .collect()
}

/// Explicit synchronous Cachix push of the job's new store paths. Runs in
/// the `action-stop` post phase, before cachix-action's own post step
/// (reverse-order nesting guarantees this ordering).
///
/// Returns `Ok(())` on success or when the push is a no-op (push disabled,
/// or no recorded paths). Returns `Err` when the push is required but fails,
/// so the caller exits non-zero.
///
/// # Errors
///
/// Spawn failure of `cachix`, or a non-zero exit from `cachix push`.
pub fn push_new_paths(state_file: &Path) -> Result<()> {
    let Some(name) = push_target() else {
        tracing::debug!(
            "Cachix push disabled (skip-push, no cache name, or no credentials); skipping explicit push"
        );
        return Ok(());
    };
    let paths = job_store_paths(state_file);
    if paths.is_empty() {
        tracing::debug!("no store paths recorded this job; nothing to push to Cachix");
        return Ok(());
    }
    let cachix_bin = resolve_cachix_bin()?;

    tracing::info!(
        count = paths.len(),
        cache = %name,
        "pushing job store paths to Cachix explicitly (no drain limit)"
    );
    // Batch the push so a job with many new store paths cannot exceed the
    // per-process argument limit. cachix deduplicates already-present paths
    // server-side, so re-invoking across batches is idempotent.
    for batch in paths.chunks(PUSH_BATCH) {
        push_batch(&cachix_bin, &name, batch, PUSH_BUDGET)?;
    }
    Ok(())
}

/// Upper bound on store paths passed to one `cachix push` invocation. Keeps
/// the argv well under the platform `ARG_MAX` even for long store names.
const PUSH_BATCH: usize = 512;

/// Wall-clock bound for one `cachix push` invocation. The slowest single
/// push seen in platform's CI took 66s, and the 23 paths one run left behind
/// fit in a few of those with cachix's own parallelism; ten minutes covers a
/// full batch of slow uploads with wide margin while a hung push still fails
/// the job long before the runner's six-hour limit holds it.
const PUSH_BUDGET: Duration = Duration::from_mins(10);

/// How often a running push is checked against its budget.
const PUSH_POLL: Duration = Duration::from_millis(500);

/// Run one `cachix push <name> <batch>` invocation to completion within
/// `budget`.
///
/// # Errors
///
/// Spawn failure of `cachix`, a non-zero exit from `cachix push`, or the push
/// outliving `budget` (the child is killed and reaped first).
fn push_batch(cachix_bin: &Path, name: &str, batch: &[String], budget: Duration) -> Result<()> {
    // cachix reads its credentials from the environment. Forward the values
    // the composite passed in, so the push authenticates regardless of what
    // the inherited step environment happens to carry.
    let mut cmd = Command::new(cachix_bin);
    cmd.arg("push").arg(name).args(batch);
    if let Some(token) = env_value("GHA_NIX_CACHE_CACHIX_AUTH_TOKEN").filter(|s| !s.is_empty()) {
        cmd.env("CACHIX_AUTH_TOKEN", token);
    }
    if let Some(key) = env_value("GHA_NIX_CACHE_CACHIX_SIGNING_KEY").filter(|s| !s.is_empty()) {
        cmd.env("CACHIX_SIGNING_KEY", key);
    }
    let mut child = cmd
        .spawn()
        .with_context(|| format!("spawning {} push {name}", cachix_bin.display()))?;
    let deadline = Instant::now() + budget;
    let status = loop {
        if let Some(status) = child.try_wait().context("waiting for cachix push")? {
            break status;
        }
        if Instant::now() >= deadline {
            // Killed and reaped so no orphaned upload outlives the step.
            let _ = child.kill();
            let _ = child.wait();
            anyhow::bail!(
                "cachix push {name} did not finish within {}s ({} store paths)",
                budget.as_secs_f64(),
                batch.len()
            );
        }
        std::thread::sleep(PUSH_POLL);
    };
    anyhow::ensure!(
        status.success(),
        "cachix push {name} exited with {status} ({} store paths)",
        batch.len()
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_state(label: &str) -> PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock after epoch")
            .as_nanos();
        std::env::temp_dir().join(format!(
            "gha-nix-cache-cachix-{label}-{}-{nanos}",
            std::process::id()
        ))
    }

    #[test]
    fn job_store_paths_dedups_and_skips_blanks() {
        let state = temp_state("paths");
        let file = state::cachix_paths_path(&state);
        std::fs::write(
            &file,
            "/nix/store/aaa-pkg\n\n/nix/store/bbb-dep\n/nix/store/aaa-pkg\n",
        )
        .unwrap();
        assert_eq!(
            job_store_paths(&state),
            vec![
                "/nix/store/aaa-pkg".to_owned(),
                "/nix/store/bbb-dep".to_owned()
            ]
        );
        std::fs::remove_file(&file).unwrap();
    }

    /// A fake `cachix` that runs `body` as a shell script.
    fn fake_cachix(label: &str, body: &str) -> PathBuf {
        use std::os::unix::fs::PermissionsExt;
        let bin = temp_state(label);
        std::fs::write(&bin, format!("#!/bin/sh\n{body}\n")).unwrap();
        std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();
        bin
    }

    #[test]
    fn push_batch_kills_a_push_that_outlives_its_budget() {
        let bin = fake_cachix("hang", "exec sleep 30");
        let started = Instant::now();
        let err = push_batch(
            &bin,
            "c",
            &["/nix/store/aaa-x".to_owned()],
            Duration::from_secs(1),
        )
        .expect_err("a hung push must fail");
        assert!(
            err.to_string().contains("did not finish within 1s"),
            "{err}"
        );
        assert!(
            started.elapsed() < Duration::from_secs(10),
            "child was not killed"
        );
        std::fs::remove_file(&bin).unwrap();
    }

    #[test]
    fn push_batch_fails_on_nonzero_exit_and_passes_on_success() {
        let failing = fake_cachix("exit3", "exit 3");
        let err = push_batch(
            &failing,
            "c",
            &["/nix/store/aaa-x".to_owned()],
            Duration::from_secs(10),
        )
        .expect_err("a failed push must fail");
        assert!(err.to_string().contains("exited with"), "{err}");
        let ok = fake_cachix("ok", "exit 0");
        push_batch(
            &ok,
            "c",
            &["/nix/store/aaa-x".to_owned()],
            Duration::from_secs(10),
        )
        .unwrap();
        std::fs::remove_file(&failing).unwrap();
        std::fs::remove_file(&ok).unwrap();
    }

    #[test]
    fn job_store_paths_is_empty_when_no_record() {
        let state = temp_state("norecord");
        assert_eq!(job_store_paths(&state), Vec::<String>::new());
    }
}
