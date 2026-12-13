//! Command-line interface for the GitHub Actions Nix cache.

mod action;
pub mod backend;
pub mod daemon;
mod github;
pub mod hook;
pub mod nar;
pub mod otel;
mod passive_cleanup;

use std::io::{self, Read as _};
use std::net::SocketAddr;
use std::num::NonZeroUsize;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use clap::{ArgAction, Args, Parser, Subcommand};
use serde::{Deserialize, Serialize};

use crate::backend::{BackendEnv, GhaBackend};
pub use crate::daemon::CacheMode;
use crate::daemon::config::DaemonConfig;
use crate::daemon::control::Control;
use crate::daemon::path_info::NixPathInfo;
use crate::daemon::state;
use crate::otel::OtelArgs;
use crate::passive_cleanup::DEFAULT_PASSIVE_RETENTION_DAYS;

const STATUS_TIMEOUT: Duration = Duration::from_secs(5);
const DAEMON_SECRETS_LIMIT: u64 = 1024 * 1024;

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct DaemonSecrets {
    #[serde(default)]
    results_url: Option<String>,
    #[serde(default)]
    runtime_token: Option<String>,
    otel: Option<OtelArgs>,
}

impl DaemonSecrets {
    fn read_stdin() -> anyhow::Result<Self> {
        let mut stdin = io::stdin().lock().take(DAEMON_SECRETS_LIMIT + 1);
        let secrets = serde_json::from_reader(&mut stdin)
            .map_err(|_| anyhow::anyhow!("invalid daemon secrets on stdin"))?;
        anyhow::ensure!(stdin.limit() != 0, "daemon secrets exceed the size limit");
        Ok(secrets)
    }

    fn encode(self) -> anyhow::Result<Vec<u8>> {
        let bytes = serde_json::to_vec(&self)
            .map_err(|_| anyhow::anyhow!("could not encode daemon secrets"))?;
        anyhow::ensure!(
            bytes.len() as u64 <= DAEMON_SECRETS_LIMIT,
            "daemon secrets exceed the size limit"
        );
        Ok(bytes)
    }
}

#[derive(Debug, Parser)]
#[command(
    name = "gha-nix-cache",
    version,
    about = "GitHub Actions cache tooling"
)]
pub struct Cli {
    /// Tracing filter. Falls back to `RUST_LOG`, runner debug, then info.
    #[arg(long, global = true, env = "INPUT_LOG-LEVEL")]
    log_level: Option<String>,
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Run the binary-cache bridge in the foreground.
    Daemon(DaemonArgs),
    /// Enqueue `OUT_PATHS`. Record failures without failing the build.
    Hook(StateFileArg),
    /// Print the daemon report as JSON.
    Status(StateFileArg),
    /// Start the cache daemon and register it with Nix.
    ActionStart(ActionStartArgs),
    /// Drain the cache daemon, report its results, and remove its registration.
    ActionStop(ActionStopArgs),
    /// Delete passive cache entries older than the inactivity window.
    PassiveCleanup(PassiveCleanupArgs),
    /// Print the deterministic GitHub job or step traceparent.
    Traceparent {
        /// Exact GitHub step display name.
        #[arg(long)]
        step: Option<String>,
    },
    /// Export workflow traces, redacted job logs, and metrics.
    TraceRun(TraceRunArgs),
}

#[derive(Debug, Args)]
pub struct DaemonArgs {
    /// Loopback listen address. Use port 0 to let the OS choose a port.
    #[arg(long, env = "GHA_NIX_CACHE_LISTEN")]
    listen: Option<SocketAddr>,
    #[command(flatten)]
    state: StateFileArg,
    /// Directory for in-flight NARs.
    #[arg(long, env = "GHA_NIX_CACHE_SPOOL_DIR")]
    spool_dir: Option<PathBuf>,
    /// Maximum number of concurrent uploads.
    #[arg(long, env = "GHA_NIX_CACHE_UPLOAD_JOBS")]
    upload_jobs: Option<NonZeroUsize>,
    /// Path to a Nix cache signing key.
    #[arg(long, env = "GHA_NIX_CACHE_SIGN_KEY")]
    sign_key: Option<PathBuf>,
    /// Priority advertised in /nix-cache-info.
    #[arg(long, env = "GHA_NIX_CACHE_PRIORITY")]
    priority: Option<u32>,
    /// Capture store paths that appear during the job. Use =false to disable.
    #[arg(
        long,
        env = "GHA_NIX_CACHE_PASSIVE_CACHE",
        action = ArgAction::Set,
        num_args = 0..=1,
        default_missing_value = "true"
    )]
    passive_cache: Option<bool>,
    /// Effective GitHub Actions cache access mode.
    #[arg(long, env = "GHA_NIX_CACHE_MODE")]
    cache_mode: Option<CacheMode>,
    /// Read one JSON object with cache credentials and OTLP settings, then EOF.
    #[arg(long)]
    secrets_from_stdin: bool,
    #[command(flatten)]
    otel: OtelArgs,
}

impl DaemonArgs {
    async fn serve(self) -> anyhow::Result<()> {
        let cache_mode = self.cache_mode.unwrap_or_default();
        let (backend, otel) = if self.secrets_from_stdin {
            let secrets = tokio::task::spawn_blocking(DaemonSecrets::read_stdin).await??;
            let backend = if cache_mode == CacheMode::None {
                None
            } else {
                let results_url = secrets
                    .results_url
                    .ok_or_else(|| anyhow::anyhow!("daemon secrets missing results_url"))?;
                let runtime_token = secrets
                    .runtime_token
                    .ok_or_else(|| anyhow::anyhow!("daemon secrets missing runtime_token"))?;
                let env = BackendEnv::new(&results_url, runtime_token)?;
                Some(Arc::new(GhaBackend::new(&env)?))
            };
            (backend, secrets.otel.unwrap_or_default().config()?)
        } else {
            let backend = if cache_mode == CacheMode::None {
                None
            } else {
                Some(Arc::new(GhaBackend::new(&BackendEnv::from_env()?)?))
            };
            (backend, self.otel.with_env()?.config()?)
        };
        let defaults = DaemonConfig::default();
        let config = DaemonConfig {
            bind_addr: self.listen.unwrap_or(defaults.bind_addr),
            state_file: self.state.state_file,
            spool_dir: self.spool_dir.unwrap_or(defaults.spool_dir),
            upload_jobs: self
                .upload_jobs
                .map_or(defaults.upload_jobs, NonZeroUsize::get),
            sign_key_path: self.sign_key,
            priority: self.priority.unwrap_or(defaults.priority),
            passive_capture: self.passive_cache.unwrap_or(defaults.passive_capture),
            cache_mode,
            otel,
            ..defaults
        };
        daemon::run(config, backend, Arc::new(NixPathInfo)).await
    }
}

#[derive(Debug, Args)]
pub struct StateFileArg {
    /// Daemon state file containing its port and control credential.
    #[arg(long, env = "GHA_NIX_CACHE_STATE_FILE", default_value = state::DEFAULT_PATH)]
    state_file: PathBuf,
}

#[derive(Debug, Args)]
pub struct ActionStartArgs {
    /// Override the state file selected by the action input.
    #[arg(long)]
    state_file: Option<PathBuf>,
    /// Override the signing key selected by the action input.
    #[arg(long)]
    sign_key: Option<PathBuf>,
    /// Passive cache inactivity window in days. Zero disables capture and cleanup.
    #[arg(long)]
    passive_retention_days: Option<u64>,
    /// Delete expired passive entries in the post step.
    #[arg(long, action = ArgAction::Set, num_args = 0..=1, default_missing_value = "true")]
    passive_cleanup: Option<bool>,
    /// Effective GitHub Actions cache access mode (read-write, write, read, write-only, none).
    #[arg(long)]
    cache_mode: Option<CacheMode>,
    #[command(flatten)]
    otel: OtelArgs,
}

#[derive(Debug, Args)]
pub struct ActionStopArgs {
    /// Override the saved passive retention window. Zero disables cleanup.
    #[arg(long)]
    passive_retention_days: Option<u64>,
    /// Override whether the post step deletes expired passive entries.
    #[arg(long, action = ArgAction::Set, num_args = 0..=1, default_missing_value = "true")]
    passive_cleanup: Option<bool>,
}

#[derive(Debug, Args)]
pub struct TraceRunArgs {
    /// Skip downloading and exporting GitHub job logs.
    #[arg(long)]
    no_logs: bool,
    #[command(flatten)]
    otel: OtelArgs,
}

#[derive(Debug, Args)]
pub struct PassiveCleanupArgs {
    /// Passive cache inactivity window in days.
    #[arg(long, default_value_t = DEFAULT_PASSIVE_RETENTION_DAYS)]
    retention_days: u64,
}

#[derive(Serialize)]
struct PassiveCleanupReport {
    deleted: usize,
}

/// Execute a parsed command on the caller's Tokio runtime.
///
/// # Errors
///
/// Propagates command failures, except that the post-build hook records
/// enqueue failures without failing the build.
pub async fn run(cli: Cli) -> anyhow::Result<()> {
    let log_level = cli.log_level.as_deref();
    github::init_tracing(log_level);
    match cli.command {
        Command::Daemon(args) => args.serve().await,
        Command::Hook(args) => {
            let out_paths = std::env::var("OUT_PATHS").unwrap_or_default();
            if let hook::HookOutcome::Failed(reason) =
                hook::run_hook(&args.state_file, &out_paths).await
            {
                tracing::warn!(%reason, "post-build hook enqueue failed");
            }
            Ok(())
        }
        Command::Status(args) => {
            let state = state::read(&args.state_file)?;
            let control = Control::new(state.port, state.token, STATUS_TIMEOUT);
            println!("{}", serde_json::to_string(&control.status().await?)?);
            Ok(())
        }
        Command::PassiveCleanup(args) => {
            let deleted = passive_cleanup::cleanup(args.retention_days).await?;
            println!(
                "{}",
                serde_json::to_string(&PassiveCleanupReport { deleted })?
            );
            Ok(())
        }
        Command::ActionStart(args) => action::start(args, log_level).await,
        Command::ActionStop(args) => action::stop(&args).await,
        Command::Traceparent { step } => {
            println!("{}", otel::github_traceparent(step.as_deref())?);
            Ok(())
        }
        Command::TraceRun(args) => otel::trace_run(args.otel, args.no_logs).await,
    }
}
