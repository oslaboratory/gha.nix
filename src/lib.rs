//! `gha-nix-cache` command-line interface: the clap command tree and the
//! entry point the binary drives.

pub mod action;
pub mod backend;
pub mod daemon;
pub mod github;
pub mod hook;
pub mod nar;
mod passive_cleanup;

use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

// Re-exported so the binary can call `Cli::parse` without a direct clap
// dependency.
pub use clap::Parser;
use clap::{ArgAction, Args, Subcommand};

use crate::daemon::config::{DaemonConfig, uring_override_from_env};
use crate::daemon::control::Control;
use crate::daemon::state;

/// Per-request budget for the `status` subcommand.
const STATUS_BUDGET: Duration = Duration::from_secs(5);

/// The `gha-nix-cache` command line.
#[derive(Debug, Parser)]
#[command(
    name = "gha-nix-cache",
    version,
    about = "GitHub Actions cache tooling"
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Command,
}

/// Subcommands.
#[derive(Debug, Subcommand)]
pub enum Command {
    /// Run the binary-cache bridge daemon (foreground; `action-start`
    /// detaches it).
    Daemon(DaemonArgs),
    /// Post-build-hook body: enqueue `OUT_PATHS` with the daemon. ALWAYS
    /// exits 0 (a hook failure would fail the build); failures are counted
    /// in `<state-file>.hook-failures`.
    Hook(StateFileArg),
    /// Print the daemon's `/api/status` counters as JSON.
    Status(StateFileArg),
    /// Action main phase: spawn the daemon, wait for health, register the
    /// substituter, save state, write the step summary.
    ActionStart(ActionStartArgs),
    /// Action post phase: drain uploads, report, terminate the daemon.
    ActionStop(ActionStopArgs),
    /// Delete passive cache entries idle for longer than the retention window.
    PassiveCleanup(PassiveCleanupArgs),
    /// Self-contained pipeline exercise: NAR encode, zstd, sha256, and the
    /// HTTP surface against an in-process mock cache service. Hidden: it is
    /// the PGO training workload and a build-time diagnostic, not part of
    /// the user surface.
    #[command(hide = true)]
    Selftest,
}

/// Flags mirroring [`DaemonConfig`]; every flag doubles as a `GHA_NIX_CACHE_*`
/// environment variable.
#[derive(Debug, Args)]
pub struct DaemonArgs {
    /// Listen address; port 0 lets the kernel pick.
    #[arg(long, env = "GHA_NIX_CACHE_LISTEN", default_value = "127.0.0.1:0")]
    pub listen: SocketAddr,
    /// State file path (parent directory must exist).
    #[arg(
        long,
        env = "GHA_NIX_CACHE_STATE_FILE",
        default_value = state::DEFAULT_PATH
    )]
    pub state_file: PathBuf,
    /// Spool directory (default: $RUNNER_TEMP/gha-nix-cache-spool).
    #[arg(long, env = "GHA_NIX_CACHE_SPOOL_DIR")]
    pub spool_dir: Option<PathBuf>,
    /// Upstream cache for the cutoff check.
    #[arg(
        long,
        env = "GHA_NIX_CACHE_UPSTREAM",
        default_value = crate::daemon::config::DEFAULT_UPSTREAM
    )]
    pub upstream: String,
    /// zstd compression level for NAR payloads.
    #[arg(
        long,
        env = "GHA_NIX_CACHE_ZSTD_LEVEL",
        default_value_t = crate::daemon::config::DEFAULT_ZSTD_LEVEL
    )]
    pub zstd_level: i32,
    /// Max concurrent uploads.
    #[arg(
        long,
        env = "GHA_NIX_CACHE_UPLOAD_JOBS",
        default_value_t = crate::daemon::config::DEFAULT_UPLOAD_JOBS
    )]
    pub upload_jobs: usize,
    /// Narinfo signing key file (nix-store --generate-binary-cache-key).
    #[arg(long, env = "GHA_NIX_CACHE_SIGN_KEY")]
    pub sign_key: Option<PathBuf>,
    /// Priority advertised in /nix-cache-info.
    #[arg(
        long,
        env = "GHA_NIX_CACHE_PRIORITY",
        default_value_t = crate::daemon::config::DEFAULT_PRIORITY
    )]
    pub priority: u32,
    /// Capture store paths that appear during the job as passive cache entries.
    #[arg(long, env = "GHA_NIX_CACHE_PASSIVE_CACHE", action = ArgAction::SetTrue)]
    pub passive_cache: bool,
    /// Log verbosity. Precedence: this flag (`GHA_NIX_CACHE_LOG_LEVEL`) >
    /// `RUST_LOG` > `RUNNER_DEBUG=1` (debug) > info; the daemon's tracing
    /// init applies the fallbacks when the flag is absent.
    #[arg(long, env = "GHA_NIX_CACHE_LOG_LEVEL")]
    pub log_level: Option<crate::daemon::config::LogLevel>,
}

/// The one flag `hook` and `status` share.
#[derive(Debug, Args)]
pub struct StateFileArg {
    /// Daemon state file to read the port and token from.
    #[arg(
        long,
        env = "GHA_NIX_CACHE_STATE_FILE",
        default_value = state::DEFAULT_PATH
    )]
    pub state_file: PathBuf,
}

/// `action-start` flags. Every flag falls back to the corresponding
/// `INPUT_*` action-input variable (empty input = absent), because the
/// node shim passes no arguments.
#[derive(Debug, Args)]
pub struct ActionStartArgs {
    /// State file path (INPUT_STATE-FILE, then /etc/nix/gha-nix-cache/state.json).
    #[arg(long)]
    pub state_file: Option<PathBuf>,
    /// Narinfo signing key file (INPUT_SIGN-KEY when absent).
    #[arg(long)]
    pub sign_key: Option<PathBuf>,
    /// Bring-up budget in milliseconds, measured from the composite
    /// step's pre-installer mark to full daemon configuration
    /// (INPUT_STARTUP-BUDGET-MS when absent; default 10000).
    #[arg(long)]
    pub startup_budget_ms: Option<u64>,
    /// Fail the step when the measured bring-up total exceeds the budget
    /// (INPUT_ENFORCE-BUDGET when absent; default false). Never enforced
    /// in flake (dogfood build) mode.
    #[arg(long, action = ArgAction::Set)]
    pub enforce_budget: Option<bool>,
    /// Passive cache inactivity retention in days (INPUT_PASSIVE-RETENTION-DAYS
    /// when absent; default 2). Zero disables capture and cleanup.
    #[arg(long)]
    pub passive_retention_days: Option<u64>,
    /// Delete stale passive entries in the post phase (INPUT_PASSIVE-CLEANUP
    /// when absent; default true). Capture remains enabled independently.
    #[arg(long, action = ArgAction::Set)]
    pub passive_cleanup: Option<bool>,
}

/// `passive-cleanup` flags.
#[derive(Debug, Args)]
pub struct PassiveCleanupArgs {
    /// Passive cache inactivity retention in days.
    #[arg(long, default_value_t = 2)]
    pub retention_days: u64,
}

/// `action-stop` flags.
#[derive(Debug, Args)]
pub struct ActionStopArgs {
    /// Fail the job when the drain report is unclean or the daemon is
    /// unreachable (`INPUT_STRICT` when absent; default true).
    #[arg(long, action = ArgAction::Set)]
    pub strict: Option<bool>,
    /// Passive cache inactivity retention in days (INPUT_PASSIVE-RETENTION-DAYS
    /// when absent; default 2). Zero disables cleanup.
    #[arg(long)]
    pub passive_retention_days: Option<u64>,
    /// Delete stale passive entries in the post phase (saved action state
    /// when absent; default true).
    #[arg(long, action = ArgAction::Set)]
    pub passive_cleanup: Option<bool>,
}

impl From<DaemonArgs> for DaemonConfig {
    fn from(args: DaemonArgs) -> Self {
        Self {
            listen: args.listen,
            state_file: args.state_file,
            spool_dir: args.spool_dir,
            upstream: args.upstream,
            zstd_level: args.zstd_level,
            upload_jobs: args.upload_jobs,
            sign_key: args.sign_key,
            priority: args.priority,
            log_level: args.log_level,
            passive_cache: args.passive_cache,
            // GHA_NIX_CACHE_URING is a pure env override (no flag): it gates a
            // machine-level capability probe, not per-invocation behavior.
            uring_override: uring_override_from_env(
                std::env::var("GHA_NIX_CACHE_URING").ok().as_deref(),
            ),
        }
    }
}

/// Run the parsed command line.
///
/// # Errors
///
/// Returns any error produced while executing the requested command. The
/// `hook` subcommand never errors by contract (a post-build hook exit != 0
/// fails the build).
pub fn run(cli: Cli) -> anyhow::Result<()> {
    match cli.command {
        Command::Daemon(args) => crate::daemon::run(args.into()),
        Command::Selftest => crate::daemon::selftest::run(),
        Command::Hook(args) => {
            let out_paths = std::env::var("OUT_PATHS").unwrap_or_default();
            let drv_path = std::env::var("DRV_PATH").ok();
            if let hook::HookOutcome::Failed(reason) =
                hook::run_hook(&args.state_file, &out_paths, drv_path.as_deref())
            {
                eprintln!("gha-nix-cache hook: enqueue failed (recorded): {reason}");
            }
            Ok(())
        }
        Command::Status(args) => {
            let state = state::read(&args.state_file)?;
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()?;
            let control = Control::new(state.port, state.token, STATUS_BUDGET)?;
            let status = runtime.block_on(control.status())?;
            println!("{status}");
            Ok(())
        }
        Command::PassiveCleanup(args) => {
            let deleted = passive_cleanup::cleanup(args.retention_days)?;
            println!("{{\"deleted\":{deleted}}}");
            Ok(())
        }
        Command::ActionStart(args) => {
            // Workflow-command tracing lives in the CLI (a step process);
            // the detached daemon logs to a file and never emits commands.
            github::init_tracing();
            action::start(&args)
        }
        Command::ActionStop(args) => {
            github::init_tracing();
            action::stop(&args)
        }
    }
}
