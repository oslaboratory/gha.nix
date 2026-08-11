//! `gha-cache` command-line interface: the clap command tree and the
//! entry point the binary (and the fuzz targets) drive.

pub mod action;
pub mod hook;

use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

// Re-exported so consumers (the binary, fuzz targets) can bring the trait
// methods (`parse`, `try_parse_from`) into scope without a direct clap dep.
pub use clap::Parser;
use clap::{ArgAction, Args, Subcommand};

use gha_cache_daemon::config::{DaemonConfig, uring_override_from_env};
use gha_cache_daemon::control::Control;
use gha_cache_daemon::state;

/// Per-request budget for the `status` subcommand.
const STATUS_BUDGET: Duration = Duration::from_secs(5);

/// The `gha-cache` command line.
#[derive(Debug, Parser)]
#[command(name = "gha-cache", version, about = "GitHub Actions cache tooling")]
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
    /// Self-contained pipeline exercise: NAR encode, zstd, sha256, and the
    /// HTTP surface against an in-process mock cache service. Hidden: it is
    /// the PGO training workload and a build-time diagnostic, not part of
    /// the user surface.
    #[command(hide = true)]
    Selftest,
}

/// Flags mirroring [`DaemonConfig`]; every flag doubles as a `GHA_CACHE_*`
/// environment variable.
#[derive(Debug, Args)]
pub struct DaemonArgs {
    /// Listen address; port 0 lets the kernel pick.
    #[arg(long, env = "GHA_CACHE_LISTEN", default_value = "127.0.0.1:0")]
    pub listen: SocketAddr,
    /// State file path (parent directory must exist).
    #[arg(
        long,
        env = "GHA_CACHE_STATE_FILE",
        default_value = state::DEFAULT_PATH
    )]
    pub state_file: PathBuf,
    /// Spool directory (default: $RUNNER_TEMP/gha-cache-spool).
    #[arg(long, env = "GHA_CACHE_SPOOL_DIR")]
    pub spool_dir: Option<PathBuf>,
    /// Upstream cache for the cutoff check.
    #[arg(
        long,
        env = "GHA_CACHE_UPSTREAM",
        default_value = "https://cache.nixos.org"
    )]
    pub upstream: String,
    /// zstd compression level for NAR payloads.
    #[arg(long, env = "GHA_CACHE_ZSTD_LEVEL", default_value_t = 3)]
    pub zstd_level: i32,
    /// Max concurrent uploads.
    #[arg(long, env = "GHA_CACHE_UPLOAD_JOBS", default_value_t = 8)]
    pub upload_jobs: usize,
    /// Narinfo signing key file (nix-store --generate-binary-cache-key).
    #[arg(long, env = "GHA_CACHE_SIGN_KEY")]
    pub sign_key: Option<PathBuf>,
    /// Priority advertised in /nix-cache-info.
    #[arg(long, env = "GHA_CACHE_PRIORITY", default_value_t = 10)]
    pub priority: u32,
}

/// The one flag `hook` and `status` share.
#[derive(Debug, Args)]
pub struct StateFileArg {
    /// Daemon state file to read the port and token from.
    #[arg(
        long,
        env = "GHA_CACHE_STATE_FILE",
        default_value = state::DEFAULT_PATH
    )]
    pub state_file: PathBuf,
}

/// `action-start` flags. Every flag falls back to the corresponding
/// `INPUT_*` action-input variable (empty input = absent), because the
/// node shim passes no arguments.
#[derive(Debug, Args)]
pub struct ActionStartArgs {
    /// State file path (INPUT_STATE-FILE, then /etc/nix/gha-cache/state.json).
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
}

/// `action-stop` flags.
#[derive(Debug, Args)]
pub struct ActionStopArgs {
    /// Fail the job when the drain report is unclean or the daemon is
    /// unreachable (`INPUT_STRICT` when absent; default true).
    #[arg(long, action = ArgAction::Set)]
    pub strict: Option<bool>,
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
            // GHA_CACHE_URING is a pure env override (no flag): it gates a
            // machine-level capability probe, not per-invocation behavior.
            uring_override: uring_override_from_env(
                std::env::var("GHA_CACHE_URING").ok().as_deref(),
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
        Command::Daemon(args) => gha_cache_daemon::run(args.into()),
        Command::Selftest => gha_cache_daemon::selftest::run(),
        Command::Hook(args) => {
            let out_paths = std::env::var("OUT_PATHS").unwrap_or_default();
            let drv_path = std::env::var("DRV_PATH").ok();
            match hook::run_hook(&args.state_file, &out_paths, drv_path.as_deref()) {
                hook::HookOutcome::Enqueued | hook::HookOutcome::Nothing => {}
                hook::HookOutcome::Failed(reason) => {
                    eprintln!("gha-cache hook: enqueue failed (recorded): {reason}");
                }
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
        Command::ActionStart(args) => action::start(&args),
        Command::ActionStop(args) => action::stop(&args),
    }
}
