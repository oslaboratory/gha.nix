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

use std::collections::HashSet;
use std::fs::OpenOptions;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant, SystemTime};

use crate::daemon::control::{Control, DrainReport};
use crate::daemon::pipeline::StoreSnapshot;
use crate::daemon::state::{self, StateFile};
use anyhow::Context as _;
use serde::Deserialize;

use crate::github::{self, env_value};
use crate::{ActionStartArgs, ActionStopArgs};

/// Where the stock-nix post-build hook script is installed (root-owned).
const HOOK_SCRIPT: &str = "/etc/nix/gha-nix-cache-hook";

/// How long `action-start` waits for the daemon to write its state file
/// and answer `/healthz`. Independent of the reported bring-up budget:
/// a daemon that never comes healthy fails the step regardless.
const START_BUDGET: Duration = Duration::from_secs(10);

/// Readiness poll interval: the state file and `/healthz` are checked on
/// a tight cadence against a hard deadline instead of coarse sleeps.
const READY_POLL: Duration = Duration::from_millis(20);

/// Default bring-up budget when the `startup-budget-ms` input is absent.
const DEFAULT_BUDGET_MS: u64 = 10_000;

/// Passive cache retention when `passive-retention-days` is absent.
const DEFAULT_PASSIVE_RETENTION_DAYS: u64 = 2;
/// Whether passive cache cleanup runs when the action input is absent.
const DEFAULT_PASSIVE_CLEANUP: bool = true;

/// Daemon-side deadline passed to `/api/drain` by `action-stop`. Post-job
/// drains get a comfortable window (matching Cachix daemon practice) so
/// large closures finish uploading instead of being abandoned; a healthy
/// drain returns as soon as the queue is empty.
const DRAIN_DEADLINE: Duration = Duration::from_mins(15);

/// Per-request budget for the post-drain `/api/metrics` fetch.
const METRICS_BUDGET: Duration = Duration::from_secs(5);

/// Daemon log file name under `$RUNNER_TEMP`.
const LOG_NAME: &str = "gha-nix-cache.log";

/// Startup store-hash snapshot file for `niks3-push-mode: delta` under `$RUNNER_TEMP`.
const NIKS3_SNAPSHOT_NAME: &str = "gha-nix-cache-niks3-store-pre.txt";

/// Default `niks3` max concurrent NAR uploads when the env var is empty.
const DEFAULT_NIKS3_MAX_CONCURRENT_UPLOADS: u32 = 30;

/// Log lines `action-stop` echoes into the job log.
const LOG_TAIL: usize = 100;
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

/// Composite-recorded phase mark `GHA_NIX_CACHE_T_<NAME>` (epoch ms).
fn mark(name: &str) -> Option<u64> {
    env_value(&format!("GHA_NIX_CACHE_T_{name}")).and_then(|v| v.parse().ok())
}

/// Assemble the bring-up phase table from the composite's `GHA_NIX_CACHE_T_*`
/// marks plus this process's own spawn/ready/config measurements. Mark
/// names must match the writers: actions/nix-setup/prefetch.mjs and
/// import.mjs. A phase whose marks were never recorded (flake mode has no
/// resolve/verify/download; standalone node-action runs have no composite
/// marks at all)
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
fn sudo_write(path: &str, content: &str) -> anyhow::Result<()> {
    let mut child = Command::new("sudo")
        .arg("tee")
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
    let state_file = resolve_state_file(
        args.state_file.as_deref(),
        std::env::var_os("INPUT_STATE-FILE"),
    );
    validate_workflow_file_value(&state_file, "state-file")?;
    let sign_key = args
        .sign_key
        .clone()
        .or_else(|| env_value("INPUT_SIGN-KEY").map(PathBuf::from));
    let passive_retention_days = passive_retention_days(args.passive_retention_days)?;
    let passive_cleanup = passive_cleanup(args.passive_cleanup, "INPUT_PASSIVE-CLEANUP")?;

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
    if passive_retention_days > 0 {
        daemon.arg("--passive-cache");
    }
    // Spawned, never waited on: the daemon outlives this step and is
    // terminated by `action-stop` in the post phase.
    daemon.spawn().context("spawning gha-nix-cache daemon")?;
    let t_spawned = epoch_ms();

    let state = wait_ready(&state_file, START_BUDGET, &log_path)?;
    tracing::debug!(port = state.port, pid = state.pid, "daemon ready");
    let t_ready = epoch_ms();
    append_workflow_file(
        "GITHUB_STATE",
        &[
            format!("state_file={}", state_file.display()),
            format!("pid={}", state.pid),
            format!("passive_retention_days={passive_retention_days}"),
            format!("passive_cleanup={passive_cleanup}"),
        ],
    )?;

    append_workflow_file(
        "GITHUB_ENV",
        &[format!("GHA_NIX_CACHE_STATE_FILE={}", state_file.display())],
    )?;

    append_workflow_file(
        "GITHUB_PATH",
        &[binary
            .parent()
            .context("gha-nix-cache executable has no parent directory")?
            .display()
            .to_string()],
    )?;

    register_substituter(state.port)?;

    let jit_source = if Path::new(crate::daemon::events::DETERMINATE_SOCKET).exists() {
        "determinate-nixd events"
    } else {
        install_post_build_hook(&binary, &state_file)?;
        "post-build hook"
    };

    capture_niks3_delta_snapshot(Path::new("/nix/store"))?;

    report_bring_up(args, &state, jit_source, t_entry, t_spawned, t_ready)
}

/// Emit the bring-up report -- a log line plus a step summary table row,
/// each phase in milliseconds -- then enforce the budget when
/// `enforce-budget` asks for it. The report becomes a workflow notice
/// only when the budget was exceeded, so healthy jobs stay free of
/// annotations. Flake (dogfood build) mode is reported but never
/// enforced: its `nix build` wall time is out of budget scope by
/// construction.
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
    let mode = env_value("GHA_NIX_CACHE_SETUP_MODE").unwrap_or_else(|| "standalone".to_owned());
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
    let notice = format!(
        "{phase_line} total={} budget={budget_ms}ms mode={mode} ({enforcement})",
        fmt_ms(total)
    );
    let over_budget = !flake_mode && total.is_some_and(|total| total > budget_ms);
    if over_budget && github::Annotations::from_env().notices() {
        github::notice("gha.nix cache bring-up", &notice);
    } else {
        println!("gha.nix cache bring-up: {notice}");
    }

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
/// token is alive), clean stale passive entries through GitHub REST, then
/// render metrics while the daemon still answers. The log tail and daemon
/// termination always run before the outcome is reported.
///
/// # Errors
///
/// Never fails the job for cache outcomes: a cache is allowed to miss, so
/// drain transport failures, unfinished or failed uploads, hook enqueue
/// failures, invalid retention input, and GitHub cleanup failures are all
/// reported as clearly-labeled warnings while the step exits successfully.
pub fn stop(args: &ActionStopArgs) -> anyhow::Result<()> {
    let annotations = github::Annotations::from_env();

    let summary = env_value("INPUT_SUMMARY").is_none_or(|v| v.trim().eq_ignore_ascii_case("true"));
    let state_file = env_value("STATE_state_file")
        .map_or_else(|| PathBuf::from(state::DEFAULT_PATH), PathBuf::from);
    let retention_days =
        passive_retention_days_from(args.passive_retention_days, "STATE_passive_retention_days");
    let cleanup_enabled = passive_cleanup(args.passive_cleanup, "STATE_passive_cleanup");

    tracing::debug!(summary, "draining upload queue");
    let drain_outcome = drain(&state_file);
    let cleanup_outcome = cleanup_enabled.and_then(|enabled| {
        retention_days.and_then(|days| {
            if enabled {
                crate::passive_cleanup::cleanup(days)
            } else {
                tracing::debug!("passive cache cleanup disabled by action input");
                Ok(0)
            }
        })
    });
    // Metrics are collected by the daemon but rendered HERE: workflow
    // output is only interpreted on a step's stdout/summary, never on the
    // detached daemon's log file.
    if summary {
        match fetch_metrics(&state_file) {
            Ok(metrics) => {
                if let Err(e) = write_metrics_summary(&metrics) {
                    warn_gated(annotations, &format!("step summary write failed: {e:#}"));
                }
            }
            // An older daemon has no /api/metrics; degradation is a debug
            // line, never a drain failure.
            Err(e) => github::debug(&format!(
                "gha.nix cache: /api/metrics unavailable (older daemon?): {e:#}"
            )),
        }
    }
    print_log_tail(&runner_temp().join(LOG_NAME), annotations);
    terminate_daemon(&state_file, annotations);
    // Run after the gha-nix-cache daemon has already exited so a slow or
    // stalled niks3 upload can never delay local daemon teardown.
    let niks3_delta_outcome = push_niks3_delta(Path::new("/nix/store"));

    if let Ok(report) = &drain_outcome {
        if report.failed > 0 {
            warn_gated(
                annotations,
                &format!(
                    "{} upload(s) failed terminally; the affected paths stay uncached and the job continues",
                    report.failed
                ),
            );
        }
        if report.passive.failed > 0 || report.passive.pending > 0 {
            warn_gated(
                annotations,
                &format!(
                    "passive cache left failed={} pending={} (best-effort; job remains successful)",
                    report.passive.failed, report.passive.pending
                ),
            );
        }
        if report.hook_failures > 0 {
            warn_gated(
                annotations,
                &format!(
                    "{} post-build hook enqueue(s) failed; those paths were never queued for upload",
                    report.hook_failures
                ),
            );
        }
    }

    let drain_problem = match drain_outcome {
        Ok(report) if report.clean() && report.hook_failures == 0 => None,
        Ok(report) => Some(format!(
            "drain left failed={} pending={} (uploaded={} already_present={} write_denied={} hook_failures={}; passive failed={} pending={})",
            report.failed,
            report.pending,
            report.uploaded,
            report.already_present,
            report.write_denied,
            report.hook_failures,
            report.passive.failed,
            report.passive.pending
        )),
        Err(e) => Some(format!("drain failed: {e:#}")),
    };
    let cleanup_problem = cleanup_outcome
        .err()
        .map(|error| format!("passive cache cleanup failed: {error:#}"));
    let niks3_problem = niks3_delta_outcome
        .err()
        .map(|error| format!("niks3 delta push failed: {error:#}"));
    let problems: Vec<String> = [drain_problem, cleanup_problem, niks3_problem]
        .into_iter()
        .flatten()
        .collect();
    if problems.is_empty() {
        return Ok(());
    }
    // A cache is allowed to miss: report loudly, succeed regardless.
    warn_gated(
        annotations,
        &format!("{}; job remains successful", problems.join("; ")),
    );
    Ok(())
}

/// `::warning::` honoring the annotations input; suppressed severities
/// degrade to a plain log line, never to silence.
fn warn_gated(mode: github::Annotations, msg: &str) {
    if mode.warnings() {
        github::warning(github::TITLE, msg);
    } else {
        println!("{}: {msg}", github::TITLE);
    }
}

fn passive_retention_days(explicit: Option<u64>) -> anyhow::Result<u64> {
    passive_retention_days_from(explicit, "INPUT_PASSIVE-RETENTION-DAYS")
}

fn passive_retention_days_from(explicit: Option<u64>, variable: &str) -> anyhow::Result<u64> {
    let input = env_value(variable);
    parse_passive_retention_days(explicit, input.as_deref())
        .with_context(|| format!("{variable} must be a non-negative integer"))
}

fn parse_passive_retention_days(explicit: Option<u64>, input: Option<&str>) -> anyhow::Result<u64> {
    if let Some(days) = explicit {
        return Ok(days);
    }
    input.map_or(Ok(DEFAULT_PASSIVE_RETENTION_DAYS), |value| {
        value.trim().parse().context("invalid retention days")
    })
}

fn passive_cleanup(explicit: Option<bool>, variable: &str) -> anyhow::Result<bool> {
    parse_passive_cleanup(explicit, env_value(variable).as_deref())
        .with_context(|| format!("{variable} must be true or false"))
}

fn parse_passive_cleanup(explicit: Option<bool>, input: Option<&str>) -> anyhow::Result<bool> {
    if let Some(enabled) = explicit {
        return Ok(enabled);
    }
    input.map_or(Ok(DEFAULT_PASSIVE_CLEANUP), |value| {
        value.trim().parse().context("invalid passive cleanup flag")
    })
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

/// Resolve the public state-file input without lossy UTF-8 conversion. Empty
/// action inputs mean "use the default"; non-UTF-8 values survive into the
/// validator and produce an explicit error instead of silently falling back.
fn resolve_state_file(explicit: Option<&Path>, input: Option<std::ffi::OsString>) -> PathBuf {
    explicit.map_or_else(
        || match input {
            Some(value) if value.is_empty() => PathBuf::from(state::DEFAULT_PATH),
            Some(value) => PathBuf::from(value),
            None => PathBuf::from(state::DEFAULT_PATH),
        },
        Path::to_path_buf,
    )
}

/// Workflow command files use newlines as record boundaries. Paths written to
/// `GITHUB_STATE`/`GITHUB_ENV` must therefore be one physical line; accepting
/// CR/LF would let a caller inject a second environment or state record.
fn validate_workflow_file_value(path: &Path, name: &str) -> anyhow::Result<()> {
    let value = path
        .to_str()
        .with_context(|| format!("{name} is not valid UTF-8"))?;
    anyhow::ensure!(
        !value.contains(['\r', '\n']),
        "{name} must not contain carriage returns or newlines"
    );
    Ok(())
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

/// Shell-quote a path for the root-owned POSIX dispatcher.
fn shell_quote(path: &Path) -> anyhow::Result<String> {
    let value = path
        .to_str()
        .with_context(|| format!("non-UTF-8 hook path {}", path.display()))?;
    Ok(format!("'{}'", value.replace('\'', "'\"'\"'")))
}

/// Chained `niks3-hook` binary directory and daemon socket for `built` push mode.
struct Niks3Hook<'a> {
    bin_dir: &'a Path,
    socket: &'a Path,
}

/// Configured `niks3` push mode.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Niks3PushMode {
    Built,
    Delta,
}

fn parse_niks3_push_mode(raw: Option<&str>) -> anyhow::Result<Niks3PushMode> {
    match raw.map(str::trim).filter(|v| !v.is_empty()) {
        None | Some("built") => Ok(Niks3PushMode::Built),
        Some("delta") => Ok(Niks3PushMode::Delta),
        Some(other) => anyhow::bail!("niks3-push-mode must be 'built' or 'delta', got '{other}'"),
    }
}

fn parse_niks3_max_concurrent(raw: Option<&str>) -> anyhow::Result<u32> {
    match raw.map(str::trim).filter(|v| !v.is_empty()) {
        None => Ok(DEFAULT_NIKS3_MAX_CONCURRENT_UPLOADS),
        Some(v) => {
            let n: u32 = v.parse().with_context(|| {
                format!("niks3-max-concurrent-uploads must be a positive integer, got '{v}'")
            })?;
            anyhow::ensure!(
                n > 0,
                "niks3-max-concurrent-uploads must be positive, got 0"
            );
            Ok(n)
        }
    }
}

/// Render the stock-Nix dispatcher. gha-nix-cache runs first, followed by
/// Cachix and niks3-hook when active; failure from any hook is propagated,
/// with earlier hooks taking precedence when more than one fails. Paths are
/// embedded because the system nix-daemon does not inherit the runner step's
/// environment.
fn post_build_hook_script(
    binary: &Path,
    state_file: &Path,
    cachix_daemon_dir: Option<&Path>,
    niks3_hook: Option<Niks3Hook<'_>>,
) -> anyhow::Result<String> {
    use std::fmt::Write as _;

    let mut script = format!(
        "#!/bin/sh\n{} hook --state-file {}\nstatus=$?\n",
        shell_quote(binary)?,
        shell_quote(state_file)?
    );
    if let Some(dir) = cachix_daemon_dir {
        let hook = shell_quote(&dir.join("post-build-hook.sh"))?;
        let _ = write!(
            script,
            "{hook}\ncachix_status=$?\nif [ \"$status\" -eq 0 ]; then\n  status=$cachix_status\nfi\n"
        );
    }
    if let Some(niks3) = niks3_hook {
        let hook = shell_quote(&niks3.bin_dir.join("niks3-hook"))?;
        let socket = shell_quote(niks3.socket)?;
        let _ = write!(
            script,
            "{hook} send --socket {socket}\nniks3_status=$?\nif [ \"$status\" -eq 0 ]; then\n  status=$niks3_status\nfi\n"
        );
    }
    script.push_str("exit \"$status\"\n");
    Ok(script)
}

/// Append the dispatcher override after every existing environment setting.
fn nix_config_with_hook(existing: Option<&str>) -> String {
    let mut config = existing.unwrap_or_default().to_owned();
    if !config.is_empty() && !config.ends_with('\n') {
        config.push('\n');
    }
    config.push_str("post-build-hook = ");
    config.push_str(HOOK_SCRIPT);
    config
}

/// Render GitHub's multiline workflow-file form with a collision-free delimiter.
fn workflow_env_multiline(name: &str, value: &str) -> anyhow::Result<[String; 3]> {
    let delimiter = (0..100)
        .map(|suffix| format!("GHA_NIX_CACHE_{name}_{suffix}"))
        .find(|candidate| !value.lines().any(|line| line == candidate))
        .context("could not select a GITHUB_ENV multiline delimiter")?;
    Ok([format!("{name}<<{delimiter}"), value.to_owned(), delimiter])
}

/// Install the stock-Nix JIT path and make its dispatcher the final, effective
/// scalar hook through `NIX_CONFIG`. Determinate Nix never calls this function.
fn install_post_build_hook(binary: &Path, state_file: &Path) -> anyhow::Result<()> {
    let cachix_daemon_dir = env_value("CACHIX_DAEMON_DIR").map(PathBuf::from);
    let niks3_bin_dir = env_value("GHA_NIX_CACHE_NIKS3_BIN_DIR").map(PathBuf::from);
    let niks3_socket = env_value("GHA_NIX_CACHE_NIKS3_SOCKET").map(PathBuf::from);
    let niks3_hook = niks3_bin_dir
        .as_deref()
        .zip(niks3_socket.as_deref())
        .map(|(bin_dir, socket)| Niks3Hook { bin_dir, socket });
    sudo_write(
        HOOK_SCRIPT,
        &post_build_hook_script(binary, state_file, cachix_daemon_dir.as_deref(), niks3_hook)?,
    )?;
    sudo(&["chmod", "0755", HOOK_SCRIPT])?;

    let existing = match std::env::var("NIX_CONFIG") {
        Ok(value) => Some(value),
        Err(std::env::VarError::NotPresent) => None,
        Err(std::env::VarError::NotUnicode(_)) => {
            anyhow::bail!("NIX_CONFIG is not valid UTF-8")
        }
    };
    let config = nix_config_with_hook(existing.as_deref());
    append_workflow_file(
        "GITHUB_ENV",
        &workflow_env_multiline("NIX_CONFIG", &config)?,
    )
}

/// Validate a single-line string written to `GITHUB_STATE`.
fn validate_state_str(value: &str, name: &str) -> anyhow::Result<()> {
    anyhow::ensure!(
        !value.contains(['\n', '\r']),
        "{name} must not contain carriage returns or newlines"
    );
    Ok(())
}

/// Capture a startup `/nix/store` snapshot when `niks3-push-mode: delta` is
/// active with credentials, persisting the snapshot path and push settings to
/// `GITHUB_STATE` for `action-stop`.
fn capture_niks3_delta_snapshot(store_root: &Path) -> anyhow::Result<()> {
    let Some(server_url) = env_value("GHA_NIX_CACHE_NIKS3_SERVER_URL") else {
        return Ok(());
    };
    let mode = parse_niks3_push_mode(env_value("GHA_NIX_CACHE_NIKS3_PUSH_MODE").as_deref())?;
    if mode != Niks3PushMode::Delta {
        return Ok(());
    }
    let skip_push = env_value("GHA_NIX_CACHE_NIKS3_SKIP_PUSH")
        .is_some_and(|v| v.trim().eq_ignore_ascii_case("true"));
    if skip_push {
        return Ok(());
    }
    let Some(bin_dir) = env_value("GHA_NIX_CACHE_NIKS3_BIN_DIR") else {
        tracing::debug!("niks3 delta mode skipped: binary directory unavailable");
        return Ok(());
    };
    let Some(auth_token_script) = env_value("GHA_NIX_CACHE_NIKS3_AUTH_TOKEN_SCRIPT") else {
        tracing::info!("niks3 delta mode skipped: no OIDC auth token script available");
        return Ok(());
    };
    let max_concurrent = parse_niks3_max_concurrent(
        env_value("GHA_NIX_CACHE_NIKS3_MAX_CONCURRENT_UPLOADS").as_deref(),
    )?;

    validate_state_str(&server_url, "niks3-server-url")?;
    validate_state_str(&bin_dir, "niks3-bin-dir")?;
    validate_state_str(&auth_token_script, "niks3-auth-token-script")?;

    let snapshot = StoreSnapshot::capture(store_root).with_context(|| {
        format!(
            "capturing startup store snapshot from {}",
            store_root.display()
        )
    })?;
    let snapshot_path = runner_temp().join(NIKS3_SNAPSHOT_NAME);
    validate_workflow_file_value(&snapshot_path, "niks3-snapshot-file")?;
    write_snapshot_file(&snapshot_path, &snapshot)?;

    append_workflow_file(
        "GITHUB_STATE",
        &[
            format!("niks3_server_url={server_url}"),
            format!("niks3_bin_dir={bin_dir}"),
            format!("niks3_auth_token_script={auth_token_script}"),
            format!("niks3_max_concurrent_uploads={max_concurrent}"),
            format!("niks3_snapshot_file={}", snapshot_path.display()),
        ],
    )
}

fn write_snapshot_file(path: &Path, snapshot: &StoreSnapshot) -> anyhow::Result<()> {
    let mut hashes: Vec<&str> = snapshot.hashes().collect();
    hashes.sort_unstable();
    let mut body = String::with_capacity(hashes.len() * 33);
    for hash in hashes {
        body.push_str(hash);
        body.push('\n');
    }
    std::fs::write(path, body).with_context(|| format!("writing snapshot {}", path.display()))
}

fn read_snapshot_file(path: &Path) -> anyhow::Result<StoreSnapshot> {
    let text = std::fs::read_to_string(path)
        .with_context(|| format!("reading snapshot {}", path.display()))?;
    let hashes: HashSet<String> = text
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .map(ToOwned::to_owned)
        .collect();
    Ok(StoreSnapshot::from_hashes(hashes))
}

#[derive(Debug, Default, PartialEq, Eq)]
struct Niks3PushSummary {
    ok: usize,
    skipped: usize,
    errors: usize,
}

#[derive(Deserialize)]
struct Niks3StdinReply {
    status: String,
    #[serde(default)]
    skipped: Option<String>,
}

/// Collect newly realized store outputs (excluding `.drv` files) since
/// `snapshot` and push them via `niks3 push --stdin`.
fn run_niks3_delta_push(
    store_root: &Path,
    snapshot_path: &Path,
    niks3_bin: &Path,
    server_url: &str,
    auth_token_script: &str,
    max_concurrent: u32,
    deadline: Duration,
) -> anyhow::Result<Niks3PushSummary> {
    let snapshot = read_snapshot_file(snapshot_path)?;
    let mut paths: Vec<String> = snapshot
        .delta(store_root)
        .with_context(|| format!("scanning store delta in {}", store_root.display()))?
        .into_iter()
        .map(|p| p.as_str().to_owned())
        .filter(|p| {
            !Path::new(p)
                .extension()
                .is_some_and(|ext| ext.eq_ignore_ascii_case("drv"))
        })
        .collect();
    paths.sort();

    if paths.is_empty() {
        println!("gha.nix cache: niks3 delta push skipped (no new store outputs)");
        return Ok(Niks3PushSummary::default());
    }

    github::group(&format!(
        "niks3: pushing {} realized store path(s)",
        paths.len()
    ));
    let result = stream_paths_to_niks3(
        niks3_bin,
        server_url,
        auth_token_script,
        max_concurrent,
        &paths,
        deadline,
    );
    github::endgroup();
    result
}

fn stream_paths_to_niks3(
    niks3_bin: &Path,
    server_url: &str,
    auth_token_script: &str,
    max_concurrent: u32,
    paths: &[String],
    deadline: Duration,
) -> anyhow::Result<Niks3PushSummary> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .context("building tokio runtime for niks3 push")?;
    runtime.block_on(stream_paths_to_niks3_async(
        niks3_bin,
        server_url,
        auth_token_script,
        max_concurrent,
        paths,
        deadline,
    ))
}

async fn stream_paths_to_niks3_async(
    niks3_bin: &Path,
    server_url: &str,
    auth_token_script: &str,
    max_concurrent: u32,
    paths: &[String],
    deadline: Duration,
) -> anyhow::Result<Niks3PushSummary> {
    use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader};

    let mut child = tokio::process::Command::new(niks3_bin)
        .arg("push")
        .arg("--server-url")
        .arg(server_url)
        .arg("--auth-token-script")
        .arg(auth_token_script)
        .arg("--max-concurrent-uploads")
        .arg(max_concurrent.to_string())
        .arg("--stdin")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .kill_on_drop(true)
        .spawn()
        .with_context(|| format!("spawning {}", niks3_bin.display()))?;

    let mut stdin = child.stdin.take().context("taking niks3 push stdin")?;
    let stdout = child.stdout.take().context("taking niks3 push stdout")?;

    let run = async {
        let write_fut = async {
            for path in paths {
                stdin.write_all(path.as_bytes()).await?;
                stdin.write_all(b"\n").await?;
            }
            stdin.shutdown().await?;
            drop(stdin);
            Ok::<_, std::io::Error>(())
        };

        let read_fut = async {
            let mut summary = Niks3PushSummary::default();
            let mut lines = BufReader::new(stdout).lines();
            while let Some(line) = lines.next_line().await? {
                if let Ok(reply) = serde_json::from_str::<Niks3StdinReply>(&line) {
                    match reply.status.as_str() {
                        "ok" if reply.skipped.is_some() => summary.skipped += 1,
                        "ok" => summary.ok += 1,
                        _ => {
                            summary.errors += 1;
                            println!("{line}");
                        }
                    }
                } else if !line.is_empty() {
                    println!("{line}");
                }
            }
            Ok::<_, std::io::Error>(summary)
        };

        let (write_res, read_res) = tokio::join!(write_fut, read_fut);
        let summary = read_res.context("reading niks3 push stdout")?;
        write_res.context("writing paths to niks3 push stdin")?;
        let status = child.wait().await.context("waiting for niks3 push")?;
        Ok::<_, anyhow::Error>((summary, status))
    };

    let Ok(outcome) = tokio::time::timeout(deadline, run).await else {
        let _ = child.kill().await;
        anyhow::bail!("niks3 push timed out after {}s", deadline.as_secs_f64());
    };
    let (summary, status) = outcome?;

    println!(
        "gha.nix cache: niks3 delta push finished (ok={} skipped={} errors={} exit={})",
        summary.ok,
        summary.skipped,
        summary.errors,
        status
            .code()
            .map_or_else(|| "signal".to_owned(), |c| c.to_string())
    );
    anyhow::ensure!(
        status.success() && summary.errors == 0,
        "niks3 push exited with status {status} (ok={} skipped={} errors={})",
        summary.ok,
        summary.skipped,
        summary.errors
    );
    Ok(summary)
}

fn push_niks3_delta(store_root: &Path) -> anyhow::Result<()> {
    let Some(snapshot_file) = env_value("STATE_niks3_snapshot_file") else {
        return Ok(());
    };
    let server_url =
        env_value("STATE_niks3_server_url").context("STATE_niks3_server_url missing")?;
    let bin_dir = env_value("STATE_niks3_bin_dir").context("STATE_niks3_bin_dir missing")?;
    let auth_token_script = env_value("STATE_niks3_auth_token_script")
        .context("STATE_niks3_auth_token_script missing")?;
    let max_concurrent =
        parse_niks3_max_concurrent(env_value("STATE_niks3_max_concurrent_uploads").as_deref())?;

    let niks3_bin = PathBuf::from(bin_dir).join("niks3");
    let snapshot_path = PathBuf::from(snapshot_file);
    let result = run_niks3_delta_push(
        store_root,
        &snapshot_path,
        &niks3_bin,
        &server_url,
        &auth_token_script,
        max_concurrent,
        DRAIN_DEADLINE,
    );
    let _ = std::fs::remove_file(&snapshot_path);
    result.map(|_| ())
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

/// Latency percentile triple as reported by the daemon (log2-bucket
/// upper-bound approximations; the contract also carries `max`, which
/// the summary does not render and serde therefore ignores).
#[derive(Debug, Deserialize)]
struct Percentiles {
    p50: f64,
    p90: f64,
    p99: f64,
}

/// Frozen `/api/metrics` contract, deserialized locally so the CLI never
/// depends on the daemon's internal metric types.
#[derive(Debug, Deserialize)]
struct Metrics {
    uptime_ms: u64,
    serve: ServeMetrics,
    upload: UploadMetrics,
    twirp: TwirpMetrics,
    hook: HookMetrics,
}

#[derive(Debug, Deserialize)]
struct ServeMetrics {
    narinfo: NarinfoMetrics,
    nar: NarMetrics,
}

#[derive(Debug, Deserialize)]
struct NarinfoMetrics {
    count: u64,
    hits: u64,
    misses: u64,
    upstream: u64,
    latency_ms: Percentiles,
}

#[derive(Debug, Deserialize)]
struct NarMetrics {
    count: u64,
    bytes_out: u64,
    latency_ms: Percentiles,
}

#[derive(Debug, Deserialize)]
struct UploadMetrics {
    uploaded: u64,
    already_present: u64,
    failed: u64,
    pending: u64,
    write_denied: u64,
    passive: OutcomeMetrics,
    bytes_raw: u64,
    bytes_compressed: u64,
    durable_ms: Percentiles,
    queue_wait_ms: Percentiles,
}

#[derive(Debug, Deserialize)]
struct OutcomeMetrics {
    uploaded: u64,
    already_present: u64,
    failed: u64,
    pending: u64,
    write_denied: u64,
}

#[derive(Debug, Deserialize)]
struct TwirpMetrics {
    calls: u64,
    retries: u64,
    rate_limited: u64,
}

#[derive(Debug, Deserialize)]
struct HookMetrics {
    invocations: u64,
    failures: u64,
    latency_ms: Percentiles,
}

/// Fetch and decode `/api/metrics` from the still-running daemon.
///
/// # Errors
///
/// Transport failures, a 404 from an older daemon, or a payload that no
/// longer matches the frozen contract. Callers degrade to a debug line.
fn fetch_metrics(state_file: &Path) -> anyhow::Result<Metrics> {
    let state = state::read(state_file)
        .with_context(|| format!("reading state file {}", state_file.display()))?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .context("building tokio runtime")?;
    let control =
        Control::new(state.port, state.token, METRICS_BUDGET).context("building HTTP client")?;
    let value = runtime
        .block_on(control.fetch_metrics())
        .context("GET /api/metrics")?;
    serde_json::from_value(value).context("decoding /api/metrics payload")
}

/// Lossy display conversion; summary numbers are rounded anyway.
#[allow(clippy::cast_precision_loss)] // display-rounded to <= 2 decimals
fn as_f64(n: u64) -> f64 {
    n as f64
}

/// `1.5 MiB`-style human size.
fn fmt_bytes(n: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut value = as_f64(n);
    let mut unit = 0;
    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{n} B")
    } else {
        format!("{value:.1} {}", UNITS[unit])
    }
}

/// Bucket-upper-bound percentile: always a whole number of milliseconds.
fn fmt_p(ms: f64) -> String {
    format!("{ms:.0}ms")
}

/// `p50 / p90 / p99` cell.
fn fmt_percentiles(p: &Percentiles) -> String {
    format!("{} / {} / {}", fmt_p(p.p50), fmt_p(p.p90), fmt_p(p.p99))
}

/// Append the drain-time cache summary to `GITHUB_STEP_SUMMARY`.
fn write_metrics_summary(m: &Metrics) -> anyhow::Result<()> {
    let env = |name: &str| env_value(name).unwrap_or_else(|| "?".to_owned());
    let ni = &m.serve.narinfo;
    let classified = ni.hits + ni.misses;
    let hit_rate = if classified == 0 {
        "n/a".to_owned()
    } else {
        format!("{:.1}%", 100.0 * as_f64(ni.hits) / as_f64(classified))
    };
    let up = &m.upload;
    let ratio = if up.bytes_compressed == 0 {
        "n/a".to_owned()
    } else {
        format!("{:.2}x", as_f64(up.bytes_raw) / as_f64(up.bytes_compressed))
    };
    append_workflow_file(
        "GITHUB_STEP_SUMMARY",
        &[
            "### gha.nix cache".to_owned(),
            String::new(),
            format!(
                "Run {} attempt {} | job `{}` | {} {} | daemon uptime {}s",
                env("GITHUB_RUN_ID"),
                env("GITHUB_RUN_ATTEMPT"),
                env("GITHUB_JOB"),
                env("RUNNER_OS"),
                env("RUNNER_ARCH"),
                m.uptime_ms / 1000
            ),
            String::new(),
            "| substitution | count | outcome | p50 | p90 | p99 |".to_owned(),
            "| --- | --- | --- | --- | --- | --- |".to_owned(),
            format!(
                "| narinfo | {} | {} hits / {} misses / {} upstream skips ({hit_rate} hit rate) | {} | {} | {} |",
                ni.count,
                ni.hits,
                ni.misses,
                ni.upstream,
                fmt_p(ni.latency_ms.p50),
                fmt_p(ni.latency_ms.p90),
                fmt_p(ni.latency_ms.p99)
            ),
            format!(
                "| nar | {} | {} served | {} | {} | {} |",
                m.serve.nar.count,
                fmt_bytes(m.serve.nar.bytes_out),
                fmt_p(m.serve.nar.latency_ms.p50),
                fmt_p(m.serve.nar.latency_ms.p90),
                fmt_p(m.serve.nar.latency_ms.p99)
            ),
            String::new(),
            "| class | uploaded | deduped | failed | pending | write denied | raw -> zstd | durable p50/p90/p99 | queue wait p50/p90/p99 |"
                .to_owned(),
            "| --- | --- | --- | --- | --- | --- | --- | --- | --- |".to_owned(),
            format!(
                "| durable | {} | {} | {} | {} | {} | {} -> {} ({ratio}) | {} | {} |",
                up.uploaded,
                up.already_present,
                up.failed,
                up.pending,
                up.write_denied,
                fmt_bytes(up.bytes_raw),
                fmt_bytes(up.bytes_compressed),
                fmt_percentiles(&up.durable_ms),
                fmt_percentiles(&up.queue_wait_ms)
            ),
            format!(
                "| passive | {} | {} | {} | {} | {} | n/a | n/a | n/a |",
                up.passive.uploaded,
                up.passive.already_present,
                up.passive.failed,
                up.passive.pending,
                up.passive.write_denied
            ),
            String::new(),
            format!(
                "twirp: {} calls, {} retries, {} rate-limited; hook: {} invocations, {} failures, p99 {}",
                m.twirp.calls,
                m.twirp.retries,
                m.twirp.rate_limited,
                m.hook.invocations,
                m.hook.failures,
                fmt_p(m.hook.latency_ms.p99)
            ),
            String::new(),
            "Latency percentiles are approximate (log2-bucket upper bounds).".to_owned(),
        ],
    )
}

/// Echo the last [`LOG_TAIL`] daemon log lines under a collapsible group.
fn print_log_tail(log_path: &Path, annotations: github::Annotations) {
    let Ok(content) = std::fs::read_to_string(log_path) else {
        warn_gated(
            annotations,
            &format!("no daemon log at {}", log_path.display()),
        );
        return;
    };
    let lines: Vec<&str> = content.lines().collect();
    let tail = &lines[lines.len().saturating_sub(LOG_TAIL)..];
    github::group(&format!(
        "gha-nix-cache daemon log (last {} lines)",
        tail.len()
    ));
    for line in tail {
        println!("{line}");
    }
    github::endgroup();
}

/// SIGTERM the daemon, preferring the pid GitHub carried over in
/// `STATE_pid` and falling back to the state file. Best-effort: a daemon
/// that already exited is not an error.
fn terminate_daemon(state_file: &Path, annotations: github::Annotations) {
    let pid = env_value("STATE_pid")
        .and_then(|v| v.parse::<u32>().ok())
        .or_else(|| state::read(state_file).ok().map(|s| s.pid));
    let Some(pid) = pid else {
        warn_gated(annotations, "daemon pid unknown; nothing to terminate");
        return;
    };
    let _ = Command::new("kill")
        .args(["-TERM", &pid.to_string()])
        .status();
}

#[cfg(test)]
mod tests {
    use std::os::unix::ffi::{OsStrExt as _, OsStringExt as _};
    use std::os::unix::fs::PermissionsExt as _;

    use super::*;

    #[test]
    fn dispatcher_quotes_paths_and_chains_cachix_and_niks3() {
        let script = post_build_hook_script(
            Path::new("/tmp/gha cache's/bin"),
            Path::new("/tmp/state file"),
            Some(Path::new("/tmp/cachix daemon's")),
            Some(Niks3Hook {
                bin_dir: Path::new("/tmp/niks3 bin's"),
                socket: Path::new("/tmp/niks3 sock's/daemon.sock"),
            }),
        )
        .expect("render dispatcher");

        assert!(
            script.contains("'/tmp/gha cache'\"'\"'s/bin' hook --state-file '/tmp/state file'")
        );
        assert!(script.contains("'/tmp/cachix daemon'\"'\"'s/post-build-hook.sh'"));
        assert!(script.contains(
            "'/tmp/niks3 bin'\"'\"'s/niks3-hook' send --socket '/tmp/niks3 sock'\"'\"'s/daemon.sock'"
        ));
    }

    #[test]
    fn workflow_file_paths_reject_record_boundaries_and_non_utf8() {
        assert!(validate_workflow_file_value(Path::new("/tmp/state file"), "state-file").is_ok());

        for path in ["/tmp/state\ninjected=value", "/tmp/state\rinjected=value"] {
            let error = validate_workflow_file_value(Path::new(path), "state-file")
                .unwrap_err()
                .to_string();
            assert!(error.contains("carriage returns or newlines"), "{error}");
        }

        let non_utf8 = Path::new(std::ffi::OsStr::from_bytes(b"/tmp/state-\xff"));
        let error = validate_workflow_file_value(non_utf8, "state-file")
            .unwrap_err()
            .to_string();
        assert_eq!(error, "state-file is not valid UTF-8");
    }

    #[test]
    fn public_state_file_input_preserves_non_utf8_for_rejection() {
        let input = std::ffi::OsString::from_vec(b"/tmp/state-\xff".to_vec());
        let resolved = resolve_state_file(None, Some(input));
        let error = validate_workflow_file_value(&resolved, "state-file")
            .unwrap_err()
            .to_string();
        assert_eq!(error, "state-file is not valid UTF-8");

        assert_eq!(
            resolve_state_file(None, Some(std::ffi::OsString::new())),
            Path::new(state::DEFAULT_PATH)
        );
        assert_eq!(
            resolve_state_file(Some(Path::new("/explicit")), Some("/input".into())),
            Path::new("/explicit")
        );
    }

    #[test]
    fn nix_config_export_retains_prior_settings_and_appends_override() {
        let prior = "experimental-features = nix-command\npost-build-hook = /cachix/hook";
        let config = nix_config_with_hook(Some(prior));
        assert_eq!(config, format!("{prior}\npost-build-hook = {HOOK_SCRIPT}"));

        let lines = workflow_env_multiline("NIX_CONFIG", &config).expect("render export");
        assert_eq!(lines[0], "NIX_CONFIG<<GHA_NIX_CACHE_NIX_CONFIG_0");
        assert_eq!(lines[1], config);
        assert_eq!(lines[2], "GHA_NIX_CACHE_NIX_CONFIG_0");
    }

    #[test]
    fn dispatcher_without_cachix_preserves_gha_status() {
        let script =
            post_build_hook_script(Path::new("false"), Path::new("/tmp/state"), None, None)
                .expect("render dispatcher");
        let status = Command::new("sh")
            .arg("-c")
            .arg(script)
            .status()
            .expect("run dispatcher");

        assert_eq!(status.code(), Some(1));
    }

    #[test]
    fn dispatcher_preserves_cachix_failure_status() {
        let dir = std::env::temp_dir().join(format!(
            "gha-nix-cache-cachix-hook-{}-{}",
            std::process::id(),
            epoch_ms()
        ));
        std::fs::create_dir(&dir).expect("create Cachix test directory");
        let cachix_hook = dir.join("post-build-hook.sh");
        std::fs::write(&cachix_hook, "#!/bin/sh\nexit 23\n").expect("write Cachix hook");
        let mut permissions = std::fs::metadata(&cachix_hook)
            .expect("read Cachix hook metadata")
            .permissions();
        permissions.set_mode(0o755);
        std::fs::set_permissions(&cachix_hook, permissions).expect("make Cachix hook executable");

        let script =
            post_build_hook_script(Path::new("true"), Path::new("/tmp/state"), Some(&dir), None)
                .expect("render dispatcher");
        let status = Command::new("sh")
            .arg("-c")
            .arg(script)
            .status()
            .expect("run dispatcher");
        let _ = std::fs::remove_dir_all(&dir);

        assert_eq!(status.code(), Some(23));
    }

    #[test]
    fn dispatcher_preserves_gha_failure_when_cachix_succeeds() {
        let dir = std::env::temp_dir().join(format!(
            "gha-nix-cache-cachix-success-hook-{}-{}",
            std::process::id(),
            epoch_ms()
        ));
        std::fs::create_dir(&dir).expect("create Cachix test directory");
        let cachix_hook = dir.join("post-build-hook.sh");
        std::fs::write(&cachix_hook, "#!/bin/sh\nexit 0\n").expect("write Cachix hook");
        let mut permissions = std::fs::metadata(&cachix_hook)
            .expect("read Cachix hook metadata")
            .permissions();
        permissions.set_mode(0o755);
        std::fs::set_permissions(&cachix_hook, permissions).expect("make Cachix hook executable");

        let script = post_build_hook_script(
            Path::new("false"),
            Path::new("/tmp/state"),
            Some(&dir),
            None,
        )
        .expect("render dispatcher");
        let status = Command::new("sh")
            .arg("-c")
            .arg(script)
            .status()
            .expect("run dispatcher");
        let _ = std::fs::remove_dir_all(&dir);

        assert_eq!(status.code(), Some(1));
    }

    #[test]
    fn passive_retention_input_defaults_and_zero_disables() {
        assert_eq!(parse_passive_retention_days(None, None).unwrap(), 2);
        assert_eq!(parse_passive_retention_days(None, Some("0")).unwrap(), 0);
        assert_eq!(
            parse_passive_retention_days(Some(7), Some("bad")).unwrap(),
            7
        );
        assert!(parse_passive_retention_days(None, Some("-1")).is_err());
        assert!(parse_passive_retention_days(None, Some("two")).is_err());
    }

    #[test]
    fn passive_cleanup_input_defaults_and_parses_booleans() {
        assert!(parse_passive_cleanup(None, None).unwrap());
        assert!(parse_passive_cleanup(None, Some("true")).unwrap());
        assert!(!parse_passive_cleanup(None, Some("false")).unwrap());
        assert!(!parse_passive_cleanup(Some(false), Some("bad")).unwrap());
        assert!(parse_passive_cleanup(None, Some("yes")).is_err());
    }

    #[test]
    fn dispatcher_preserves_niks3_failure_and_earlier_precedence() {
        let dir = std::env::temp_dir().join(format!(
            "gha-nix-cache-niks3-hook-{}-{}",
            std::process::id(),
            epoch_ms()
        ));
        std::fs::create_dir(&dir).expect("create niks3 test directory");
        let hook = dir.join("niks3-hook");
        std::fs::write(&hook, "#!/bin/sh\nexit 19\n").expect("write niks3-hook");
        let mut perms = std::fs::metadata(&hook).expect("metadata").permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(&hook, perms).expect("chmod niks3-hook");

        let sock = dir.join("daemon.sock");
        let script_niks3_fail = post_build_hook_script(
            Path::new("true"),
            Path::new("/tmp/state"),
            None,
            Some(Niks3Hook {
                bin_dir: &dir,
                socket: &sock,
            }),
        )
        .expect("render dispatcher");
        let status = Command::new("sh")
            .arg("-c")
            .arg(script_niks3_fail)
            .status()
            .expect("run dispatcher");
        assert_eq!(status.code(), Some(19));

        let script_gha_wins = post_build_hook_script(
            Path::new("false"),
            Path::new("/tmp/state"),
            None,
            Some(Niks3Hook {
                bin_dir: &dir,
                socket: &sock,
            }),
        )
        .expect("render dispatcher");
        let status = Command::new("sh")
            .arg("-c")
            .arg(script_gha_wins)
            .status()
            .expect("run dispatcher");
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(status.code(), Some(1));
    }

    #[test]
    fn niks3_push_mode_and_concurrency_validation() {
        assert_eq!(parse_niks3_push_mode(None).unwrap(), Niks3PushMode::Built);
        assert_eq!(
            parse_niks3_push_mode(Some("")).unwrap(),
            Niks3PushMode::Built
        );
        assert_eq!(
            parse_niks3_push_mode(Some("built")).unwrap(),
            Niks3PushMode::Built
        );
        assert_eq!(
            parse_niks3_push_mode(Some("delta")).unwrap(),
            Niks3PushMode::Delta
        );
        assert!(parse_niks3_push_mode(Some("invalid")).is_err());

        assert_eq!(
            parse_niks3_max_concurrent(None).unwrap(),
            DEFAULT_NIKS3_MAX_CONCURRENT_UPLOADS
        );
        assert_eq!(parse_niks3_max_concurrent(Some("12")).unwrap(), 12);
        assert!(parse_niks3_max_concurrent(Some("0")).is_err());
        assert!(parse_niks3_max_concurrent(Some("abc")).is_err());
    }

    #[test]
    fn niks3_delta_filters_drv_and_streams_realized_outputs() {
        let dir = std::env::temp_dir().join(format!(
            "gha-nix-cache-niks3-delta-{}-{}",
            std::process::id(),
            epoch_ms()
        ));
        let store = dir.join("store");
        std::fs::create_dir_all(&store).expect("create fake store");

        let pre_existing = "0000000000000000000000000000000a-preexisting";
        std::fs::write(store.join(pre_existing), b"old").expect("write pre-existing");
        let snap = StoreSnapshot::capture(&store).expect("capture pre");
        let snap_file = dir.join("store-pre.txt");
        write_snapshot_file(&snap_file, &snap).expect("write snapshot");

        let added_out = "0000000000000000000000000000000b-realized-pkg";
        let added_drv = "0000000000000000000000000000000c-ignored.drv";
        std::fs::write(store.join(added_out), b"new").expect("write realized");
        std::fs::write(store.join(added_drv), b"drv").expect("write drv");

        let recorded_stdin = dir.join("stdin.txt");
        let mock_niks3 = dir.join("niks3");
        std::fs::write(
            &mock_niks3,
            format!(
                "#!/bin/sh\ncat > '{}'\nprintf '{{\"path\":\"/nix/store/{added_out}\",\"status\":\"ok\"}}\\n'\n",
                recorded_stdin.display()
            ),
        )
        .expect("write mock niks3");
        let mut perms = std::fs::metadata(&mock_niks3)
            .expect("metadata")
            .permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(&mock_niks3, perms).expect("chmod mock niks3");

        let summary = run_niks3_delta_push(
            &store,
            &snap_file,
            &mock_niks3,
            "https://push.cache.lab.build",
            "echo token",
            16,
            Duration::from_secs(10),
        )
        .expect("delta push succeeds");
        assert_eq!(
            summary,
            Niks3PushSummary {
                ok: 1,
                skipped: 0,
                errors: 0
            }
        );
        let streamed = std::fs::read_to_string(&recorded_stdin).expect("read stdin");
        assert_eq!(streamed, format!("/nix/store/{added_out}\n"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn niks3_delta_kills_stalled_child_at_deadline() {
        let dir = std::env::temp_dir().join(format!(
            "gha-nix-cache-niks3-timeout-{}-{}",
            std::process::id(),
            epoch_ms()
        ));
        let store = dir.join("store");
        std::fs::create_dir_all(&store).expect("create fake store");
        let snap = StoreSnapshot::capture(&store).expect("capture pre");
        let snap_file = dir.join("store-pre.txt");
        write_snapshot_file(&snap_file, &snap).expect("write snapshot");

        let added_out = "0000000000000000000000000000000d-stalled-pkg";
        std::fs::write(store.join(added_out), b"new").expect("write realized");

        let mock_niks3 = dir.join("niks3");
        std::fs::write(&mock_niks3, "#!/bin/sh\nsleep 30\n").expect("write stalled mock");
        let mut perms = std::fs::metadata(&mock_niks3)
            .expect("metadata")
            .permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(&mock_niks3, perms).expect("chmod stalled mock");

        let started = Instant::now();
        let err = run_niks3_delta_push(
            &store,
            &snap_file,
            &mock_niks3,
            "https://push.cache.lab.build",
            "echo token",
            4,
            Duration::from_millis(200),
        )
        .expect_err("stalled push must time out");
        assert!(err.to_string().contains("timed out"), "{err:#}");
        assert!(started.elapsed() < Duration::from_secs(5));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
