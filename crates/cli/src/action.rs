//! `action-start` / `action-stop`: the lifecycle bodies behind the node
//! shim in `actions/cache-daemon`.
//!
//! The shim only satisfies GitHub's node-action ABI (only node/docker
//! handlers receive `ACTIONS_RUNTIME_TOKEN`/`ACTIONS_RESULTS_URL`); every
//! decision lives here: spawning and terminating the daemon, waiting for
//! health, `GITHUB_STATE`/`GITHUB_STEP_SUMMARY` writes, nix.conf
//! registration, and post-build-hook installation.
//!
//! Action inputs arrive as `INPUT_<NAME>` environment variables (GitHub
//! uppercases input names and keeps dashes); an unset input is an empty
//! string, which counts as absent. Explicit CLI flags win over inputs.

use std::fs::OpenOptions;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant, SystemTime};

use anyhow::Context as _;
use gha_cache_daemon::control::{Control, DrainReport};
use gha_cache_daemon::state::{self, StateFile};

use crate::{ActionStartArgs, ActionStopArgs};

/// Where the stock-nix post-build hook script is installed (root-owned).
const HOOK_SCRIPT: &str = "/etc/nix/gha-cache-hook";

/// How long `action-start` waits for the daemon to write its state file
/// and answer `/healthz`. Independent of the reported bring-up budget:
/// a daemon that never comes healthy fails the step regardless.
const START_BUDGET: Duration = Duration::from_secs(10);

/// Readiness poll interval: the state file and `/healthz` are checked on
/// a tight cadence against a hard deadline instead of coarse sleeps.
const READY_POLL: Duration = Duration::from_millis(20);

/// Default bring-up budget when the `startup-budget-ms` input is absent.
const DEFAULT_BUDGET_MS: u64 = 10_000;

/// Daemon-side deadline passed to `/api/drain` by `action-stop`.
const DRAIN_DEADLINE: Duration = Duration::from_mins(1);

/// Daemon log file name under `$RUNNER_TEMP`.
const LOG_NAME: &str = "gha-cache.log";

/// Log lines `action-stop` echoes into the job log.
const LOG_TAIL: usize = 100;

/// Action input / saved-state lookup: unset and empty are both absent.
fn env_value(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|v| !v.trim().is_empty())
}

/// `$RUNNER_TEMP`, falling back to the system temp dir outside a runner.
fn runner_temp() -> PathBuf {
    std::env::var_os("RUNNER_TEMP").map_or_else(std::env::temp_dir, PathBuf::from)
}

/// Milliseconds since the Unix epoch. The composite setup step records
/// its phase marks with the same clock (`perl Time::HiRes`), so phase
/// arithmetic across the two processes is valid.
fn epoch_ms() -> u64 {
    u64::try_from(
        SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis(),
    )
    .unwrap_or(u64::MAX)
}

/// Composite-recorded phase mark `GHA_CACHE_T_<NAME>` (epoch ms).
fn mark(name: &str) -> Option<u64> {
    env_value(&format!("GHA_CACHE_T_{name}")).and_then(|v| v.parse().ok())
}

/// Assemble the bring-up phase table from the composite's `GHA_CACHE_T_*`
/// marks plus this process's own spawn/ready/config measurements. A phase
/// whose marks were never recorded (flake mode has no resolve/verify/
/// download; standalone node-action runs have no composite marks at all)
/// reports `None`. Resolve/verify/download overlap the installer by
/// design, so phase sums may exceed the wall total.
fn bring_up_phases(
    t_entry: u64,
    t_spawned: u64,
    t_ready: u64,
    t_done: u64,
) -> ([(&'static str, Option<u64>); 8], Option<u64>) {
    let sub = |end: Option<u64>, start: Option<u64>| match (end, start) {
        (Some(e), Some(s)) if e >= s => Some(e - s),
        _ => None,
    };
    let start = mark("START");
    let phases = [
        ("installer", sub(mark("INSTALLER_DONE"), start)),
        ("resolve", sub(mark("RESOLVE_DONE"), mark("FETCH_START"))),
        ("verify", sub(mark("VERIFY_DONE"), mark("RESOLVE_DONE"))),
        ("download", sub(mark("DOWNLOAD_DONE"), mark("VERIFY_DONE"))),
        ("import", sub(mark("IMPORT_DONE"), mark("IMPORT_START"))),
        ("spawn", Some(t_spawned.saturating_sub(t_entry))),
        ("ready", Some(t_ready.saturating_sub(t_spawned))),
        ("config", Some(t_done.saturating_sub(t_ready))),
    ];
    // Wall total from the composite's t0 (set before the Nix installer);
    // without it, fall back to this process's own span so standalone runs
    // still report a number, just a partial one.
    let total = sub(Some(t_done), start).or(Some(t_done.saturating_sub(t_entry)));
    (phases, total)
}

/// `123ms`, or `n/a` for a phase that was not measured.
fn fmt_ms(v: Option<u64>) -> String {
    v.map_or_else(|| "n/a".to_owned(), |ms| format!("{ms}ms"))
}

/// Append `lines` to the workflow file named by the `name` environment
/// variable (`GITHUB_STATE`, `GITHUB_STEP_SUMMARY`).
fn append_workflow_file(name: &str, lines: &[String]) -> anyhow::Result<()> {
    let path = std::env::var_os(name)
        .map(PathBuf::from)
        .with_context(|| format!("{name} is not set: not running inside a GitHub action step"))?;
    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(&path)
        .with_context(|| format!("opening {name} file {}", path.display()))?;
    for line in lines {
        writeln!(file, "{line}").with_context(|| format!("writing {name}"))?;
    }
    Ok(())
}

/// Run `sudo <args>`; errors carry the full command line.
fn sudo(args: &[&str]) -> anyhow::Result<()> {
    let status = Command::new("sudo")
        .args(args)
        .status()
        .with_context(|| format!("running sudo {}", args.join(" ")))?;
    anyhow::ensure!(
        status.success(),
        "sudo {} exited with {status}",
        args.join(" ")
    );
    Ok(())
}

/// Write `content` to root-owned `path` via `sudo tee`.
fn sudo_write(path: &str, content: &str, append: bool) -> anyhow::Result<()> {
    let mut cmd = Command::new("sudo");
    cmd.arg("tee");
    if append {
        cmd.arg("-a");
    }
    let mut child = cmd
        .arg(path)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .spawn()
        .with_context(|| format!("spawning sudo tee {path}"))?;
    child
        .stdin
        .take()
        .context("sudo tee stdin unavailable")?
        .write_all(content.as_bytes())
        .with_context(|| format!("writing to sudo tee {path}"))?;
    let status = child
        .wait()
        .with_context(|| format!("waiting for sudo tee {path}"))?;
    anyhow::ensure!(status.success(), "sudo tee {path} exited with {status}");
    Ok(())
}

/// The `action-start` body. Every failure propagates: a daemon that did
/// not come up must fail the setup step, not linger half-configured.
///
/// # Errors
///
/// Missing runtime credentials, spawn failures, startup timeout, and any
/// workflow-file or nix.conf write failure.
pub fn start(args: &ActionStartArgs) -> anyhow::Result<()> {
    let t_entry = epoch_ms();
    // Register the post phase before any fallible setup. Otherwise a main
    // failure makes the runner invoke this action's main phase again at post.
    let binary = std::env::current_exe().context("resolving current executable")?;
    append_workflow_file(
        "GITHUB_STATE",
        &["main=1".to_owned(), format!("binary={}", binary.display())],
    )?;
    for var in ["ACTIONS_RUNTIME_TOKEN", "ACTIONS_RESULTS_URL"] {
        anyhow::ensure!(
            env_value(var).is_some(),
            "{var} is not set: action-start must run inside a node action step; \
                only node and docker action handlers receive cache service credentials"
        );
    }
    let state_file = args
        .state_file
        .clone()
        .or_else(|| env_value("INPUT_STATE-FILE").map(PathBuf::from))
        .unwrap_or_else(|| PathBuf::from(state::DEFAULT_PATH));
    let sign_key = args
        .sign_key
        .clone()
        .or_else(|| env_value("INPUT_SIGN-KEY").map(PathBuf::from));

    ensure_parent_dir(&state_file)?;
    // A stale file from an earlier daemon must not satisfy the wait below.
    let _ = std::fs::remove_file(&state_file);

    // The executable path was captured before setup for the post phase.
    let log_path = runner_temp().join(LOG_NAME);
    let log = std::fs::File::create(&log_path)
        .with_context(|| format!("creating daemon log {}", log_path.display()))?;
    let mut daemon = Command::new(&binary);
    daemon
        .arg("daemon")
        .arg("--state-file")
        .arg(&state_file)
        .stdin(Stdio::null())
        .stdout(log.try_clone().context("duplicating log handle")?)
        .stderr(log);
    if let Some(key) = &sign_key {
        daemon.arg("--sign-key").arg(key);
    }
    // Spawned, never waited on: the daemon outlives this step and is
    // terminated by `action-stop` in the post phase.
    let child = daemon.spawn().context("spawning gha-cache daemon")?;
    drop(child);
    let t_spawned = epoch_ms();

    let state = wait_ready(&state_file, START_BUDGET, &log_path)?;
    let t_ready = epoch_ms();
    append_workflow_file(
        "GITHUB_STATE",
        &[
            format!("state_file={}", state_file.display()),
            format!("pid={}", state.pid),
        ],
    )?;

    append_workflow_file(
        "GITHUB_PATH",
        &[binary
            .parent()
            .context("gha-cache executable has no parent directory")?
            .display()
            .to_string()],
    )?;

    register_substituter(state.port)?;

    let jit_source = if Path::new(gha_cache_daemon::events::DETERMINATE_SOCKET).exists() {
        "determinate-nixd events"
    } else {
        install_post_build_hook(&binary, &state_file)?;
        "post-build hook"
    };

    report_bring_up(args, &state, jit_source, t_entry, t_spawned, t_ready)
}

/// Emit the bring-up report -- one workflow notice line plus a step
/// summary table row, each phase in milliseconds -- then enforce the
/// budget when `enforce-budget` asks for it. Flake (dogfood build) mode
/// is reported but never enforced: its `nix build` wall time is out of
/// budget scope by construction.
fn report_bring_up(
    args: &ActionStartArgs,
    state: &StateFile,
    jit_source: &str,
    t_entry: u64,
    t_spawned: u64,
    t_ready: u64,
) -> anyhow::Result<()> {
    let t_done = epoch_ms();
    let budget_ms = args
        .startup_budget_ms
        .or_else(|| env_value("INPUT_STARTUP-BUDGET-MS").and_then(|v| v.trim().parse().ok()))
        .unwrap_or(DEFAULT_BUDGET_MS);
    let enforce = args
        .enforce_budget
        .or_else(|| {
            env_value("INPUT_ENFORCE-BUDGET").map(|v| v.trim().eq_ignore_ascii_case("true"))
        })
        .unwrap_or(false);
    let mode = env_value("GHA_CACHE_SETUP_MODE").unwrap_or_else(|| "standalone".to_owned());
    let flake_mode = mode == "flake";
    let (phases, total) = bring_up_phases(t_entry, t_spawned, t_ready, t_done);

    let phase_line = phases
        .iter()
        .map(|(name, v)| format!("{name}={}", fmt_ms(*v)))
        .collect::<Vec<_>>()
        .join(" ");
    let enforcement = if flake_mode {
        "not enforced: flake mode, build time out of scope".to_owned()
    } else {
        format!("enforce={enforce}")
    };
    println!(
        "::notice title=gha.nix cache bring-up::{phase_line} total={} budget={budget_ms}ms mode={mode} ({enforcement})",
        fmt_ms(total)
    );

    let names = phases.map(|(name, _)| name).join(" | ");
    let values = phases.map(|(_, v)| fmt_ms(v)).join(" | ");
    append_workflow_file(
        "GITHUB_STEP_SUMMARY",
        &[
            format!(
                "gha.nix cache: daemon pid {} on `127.0.0.1:{}` (JIT source: {jit_source})",
                state.pid, state.port
            ),
            String::new(),
            format!("| bring-up ({mode}) | {names} | total | budget |"),
            format!("| --- |{}", " --- |".repeat(phases.len() + 2)),
            format!(
                "| {enforcement} | {values} | {} | {budget_ms}ms |",
                fmt_ms(total)
            ),
        ],
    )?;

    if enforce
        && !flake_mode
        && let Some(total) = total
    {
        anyhow::ensure!(
            total <= budget_ms,
            "gha.nix cache bring-up took {total}ms, over the {budget_ms}ms budget ({phase_line})"
        );
    }
    Ok(())
}

/// The `action-stop` body.
///
/// Order is deliberate: drain first (uploads must finish while the runtime
/// token is alive), then always print the report and the log tail, then
/// always signal the daemon. Strictness only decides the exit status.
///
/// # Errors
///
/// In strict mode: drain transport failures and unclean reports
/// (`failed > 0 || pending > 0`). Non-strict mode warns and succeeds.
pub fn stop(args: &ActionStopArgs) -> anyhow::Result<()> {
    let strict = args
        .strict
        .or_else(|| env_value("INPUT_STRICT").map(|v| v.trim().eq_ignore_ascii_case("true")))
        .unwrap_or(true);
    let state_file = env_value("STATE_state_file")
        .map_or_else(|| PathBuf::from(state::DEFAULT_PATH), PathBuf::from);

    let outcome = drain(&state_file);
    print_log_tail(&runner_temp().join(LOG_NAME));
    terminate_daemon(&state_file);

    let problem = match outcome {
        Ok(report) if report.clean() => return Ok(()),
        Ok(report) => format!(
            "drain left failed={} pending={} (uploaded={} already_present={} hook_failures={})",
            report.failed,
            report.pending,
            report.uploaded,
            report.already_present,
            report.hook_failures
        ),
        Err(e) => format!("drain failed: {e:#}"),
    };
    if strict {
        anyhow::bail!("gha.nix cache: {problem}");
    }
    println!("::warning::gha.nix cache: {problem}");
    Ok(())
}

/// Wait for the state file, then for a 200 from `/healthz`, polling at
/// [`READY_POLL`] against a hard deadline. The state file is written once
/// (post-bind), so the HTTP client is built exactly once after it appears.
fn wait_ready(state_file: &Path, budget: Duration, log_path: &Path) -> anyhow::Result<StateFile> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .context("building tokio runtime")?;
    let deadline = Instant::now() + budget;
    let overdue = |what: &str| {
        anyhow::ensure!(
            Instant::now() < deadline,
            "daemon {what} after {}s; log: {}",
            budget.as_secs(),
            log_path.display()
        );
        Ok(())
    };
    let state = loop {
        if let Ok(state) = state::read(state_file) {
            break state;
        }
        overdue("wrote no state file")?;
        std::thread::sleep(READY_POLL);
    };
    let control = Control::new(state.port, state.token.clone(), Duration::from_secs(1))
        .context("building HTTP client")?;
    loop {
        if runtime.block_on(control.healthy()) {
            return Ok(state);
        }
        overdue("not healthy")?;
        std::thread::sleep(READY_POLL);
    }
}

/// Create the state file's parent directory, escalating once via sudo
/// when the runner user cannot (default location is under `/etc/nix`).
fn ensure_parent_dir(state_file: &Path) -> anyhow::Result<()> {
    let Some(parent) = state_file.parent() else {
        return Ok(());
    };
    if parent.as_os_str().is_empty() || parent.is_dir() {
        return Ok(());
    }
    match std::fs::create_dir_all(parent) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
            let dir = parent
                .to_str()
                .with_context(|| format!("non-UTF-8 state directory {}", parent.display()))?;
            let user = std::env::var("USER").context("USER is not set for sudo chown")?;
            sudo(&["install", "-d", "-m", "0755", "-o", &user, dir])
        }
        Err(e) => Err(e).with_context(|| format!("creating {}", parent.display())),
    }
}

/// Append `lines` to the runner user's `$HOME/.config/nix/nix.conf`.
///
/// Settings written here are forwarded to the daemon per connection and
/// honored because the runner user is a trusted-user under both installers,
/// so they take effect WITHOUT restarting the already-running nix-daemon.
fn append_user_nix_conf(lines: &str) -> anyhow::Result<()> {
    let home = std::env::var_os("HOME").context("HOME is not set")?;
    let conf_dir = PathBuf::from(home).join(".config").join("nix");
    std::fs::create_dir_all(&conf_dir)
        .with_context(|| format!("creating {}", conf_dir.display()))?;
    let conf = conf_dir.join("nix.conf");
    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(&conf)
        .with_context(|| format!("opening {}", conf.display()))?;
    writeln!(file, "{lines}").with_context(|| format!("writing {}", conf.display()))?;
    Ok(())
}

/// Register the daemon as a substituter for the runner user.
fn register_substituter(port: u16) -> anyhow::Result<()> {
    append_user_nix_conf(&format!(
        "extra-substituters = http://127.0.0.1:{port}/?trusted=1&priority=10\nfallback = true"
    ))
}

/// Install the stock-nix JIT path: a root-owned hook script the daemon can
/// execute, plus the `post-build-hook` setting.
///
/// The setting goes in the RUNNER USER's config, not the system one: the
/// nix-daemon parses `/etc/nix/nix.conf` once at startup and is already
/// running by the time this action executes, so a system-scope write is
/// silently ignored and no build ever triggers the hook (observed as a
/// drain report of all zeros). Client-side settings from a trusted user are
/// forwarded per connection, which takes effect immediately.
///
/// The script itself must stay root-readable under /etc/nix because the
/// daemon runs it as root from a different mount namespace than $HOME.
fn install_post_build_hook(binary: &Path, state_file: &Path) -> anyhow::Result<()> {
    let script = format!(
        "#!/bin/sh\nexec {} hook --state-file {}\n",
        binary.display(),
        state_file.display()
    );
    sudo_write(HOOK_SCRIPT, &script, false)?;
    sudo(&["chmod", "0755", HOOK_SCRIPT])?;
    append_user_nix_conf(&format!("post-build-hook = {HOOK_SCRIPT}"))
}

/// Drain the daemon and print the report JSON to the job log.
fn drain(state_file: &Path) -> anyhow::Result<DrainReport> {
    let state = state::read(state_file)
        .with_context(|| format!("reading state file {}", state_file.display()))?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .context("building tokio runtime")?;
    let control =
        Control::new(state.port, state.token, DRAIN_DEADLINE).context("building HTTP client")?;
    let report = runtime
        .block_on(control.drain(DRAIN_DEADLINE))
        .context("POST /api/drain")?;
    println!(
        "{}",
        serde_json::to_string(&report).context("serializing drain report")?
    );
    Ok(report)
}

/// Echo the last [`LOG_TAIL`] daemon log lines under a collapsible group.
fn print_log_tail(log_path: &Path) {
    let Ok(content) = std::fs::read_to_string(log_path) else {
        println!(
            "::warning::gha.nix cache: no daemon log at {}",
            log_path.display()
        );
        return;
    };
    let lines: Vec<&str> = content.lines().collect();
    let tail = &lines[lines.len().saturating_sub(LOG_TAIL)..];
    println!("::group::gha-cache daemon log (last {} lines)", tail.len());
    for line in tail {
        println!("{line}");
    }
    println!("::endgroup::");
}

/// SIGTERM the daemon, preferring the pid GitHub carried over in
/// `STATE_pid` and falling back to the state file. Best-effort: a daemon
/// that already exited is not an error.
fn terminate_daemon(state_file: &Path) {
    let pid = env_value("STATE_pid")
        .and_then(|v| v.parse::<u32>().ok())
        .or_else(|| state::read(state_file).ok().map(|s| s.pid));
    let Some(pid) = pid else {
        println!("::warning::gha.nix cache: daemon pid unknown; nothing to terminate");
        return;
    };
    let _ = Command::new("kill")
        .args(["-TERM", &pid.to_string()])
        .status();
}
