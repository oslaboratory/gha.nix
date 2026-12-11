//! Typed settings for the action's main and post steps.

use std::num::NonZeroU32;
use std::path::{Path, PathBuf};
use std::str::FromStr;

use anyhow::Context as _;
use serde::{Deserialize, Serialize};

use crate::backend::{BackendEnv, ENV_RESULTS_URL, ENV_RUNTIME_TOKEN, parse_http_base_url};
use crate::daemon::state::DEFAULT_PATH;
use crate::github::{append_workflow_file, env_value};
use crate::otel::TraceContext;
use crate::otel::context::{RunIds, check_run_id, job_name, positive_id};
use crate::otel::model::unix_nanos;
use crate::passive_cleanup::DEFAULT_PASSIVE_RETENTION_DAYS;
use crate::{ActionStartArgs, ActionStopArgs, DaemonSecrets};

const DEFAULT_NIKS3_UPLOADS: NonZeroU32 = NonZeroU32::new(30).unwrap();

pub(super) struct StartInputs {
    pub(super) state_file: PathBuf,
    pub(super) sign_key: Option<PathBuf>,
    pub(super) passive_retention_days: u64,
    pub(super) passive_cleanup: bool,
    pub(super) summary: bool,
    pub(super) is_determinate: bool,
    pub(super) niks3: Option<Niks3Config>,
    pub(super) otel: Option<StartOtel>,
}

impl StartInputs {
    pub(super) fn read(args: ActionStartArgs) -> anyhow::Result<(Self, DaemonSecrets)> {
        let env = BackendEnv::from_env().with_context(|| {
            format!("action-start requires {ENV_RUNTIME_TOKEN} and {ENV_RESULTS_URL}")
        })?;
        let state_file = args
            .state_file
            .or_else(|| env_path("INPUT_STATE-FILE"))
            .or_else(|| env_path("GHA_NIX_CACHE_STATE_FILE"))
            .unwrap_or_else(|| PathBuf::from(DEFAULT_PATH));
        let state_file = std::path::absolute(state_file).context("resolving state file path")?;
        workflow_path(&state_file)?;
        let settings = args.otel.with_env()?;
        let otel = settings.config()?.map(|config| {
            let check_run_id = check_run_id();
            let sample_rate = config.sample_rate();
            let context = RunIds::from_env()
                .map_or_else(TraceContext::random, |run| {
                    run.job(check_run_id.as_deref(), &job_name())
                })
                .sampled_at(sample_rate);
            StartOtel {
                sample_rate,
                context,
                check_run_id,
                job_start_ns: unix_nanos(),
            }
        });
        let secrets = DaemonSecrets {
            results_url: env.results_url().to_string(),
            runtime_token: env.runtime_token().to_owned(),
            otel: otel.is_some().then_some(settings),
        };
        let inputs = Self {
            state_file,
            sign_key: args
                .sign_key
                .or_else(|| env_path("INPUT_SIGN-KEY"))
                .or_else(|| env_path("GHA_NIX_CACHE_SIGN_KEY")),
            passive_retention_days: setting(
                args.passive_retention_days,
                "INPUT_PASSIVE-RETENTION-DAYS",
                DEFAULT_PASSIVE_RETENTION_DAYS,
            )?,
            passive_cleanup: setting(args.passive_cleanup, "INPUT_PASSIVE-CLEANUP", true)?,
            summary: setting(args.summary, "INPUT_SUMMARY", true)?,
            is_determinate: setting(None, "GHA_NIX_CACHE_DETERMINATE", false)?,
            niks3: niks3_config()?,
            otel,
        };
        Ok((inputs, secrets))
    }
}

pub(super) struct StartOtel {
    pub(super) sample_rate: f64,
    pub(super) context: TraceContext,
    pub(super) check_run_id: Option<String>,
    pub(super) job_start_ns: u64,
}

pub(super) struct StopOtel {
    pub(super) port: u16,
    pub(super) job_start_ns: u64,
    pub(super) context: TraceContext,
    pub(super) check_run_id: Option<String>,
}

impl StopOtel {
    fn read() -> Option<Self> {
        Some(Self {
            port: env_value("STATE_otel_port")?.parse().ok()?,
            job_start_ns: env_value("STATE_job_start_ns")?.parse().ok()?,
            context: TraceContext::parse_traceparent(&env_value("STATE_otel_traceparent")?)?,
            check_run_id: env_value("STATE_otel_check_run_id").and_then(positive_id),
        })
    }
}

pub(super) struct StopInputs {
    pub(super) state_file: PathBuf,
    pub(super) state_digest: Option<String>,
    pub(super) process_identity: Option<String>,
    pub(super) passive_cleanup_days: anyhow::Result<Option<u64>>,
    pub(super) summary: anyhow::Result<bool>,
    pub(super) niks3: anyhow::Result<Option<DeltaRun>>,
    pub(super) otel: Option<StopOtel>,
}

impl StopInputs {
    pub(super) fn read(args: &ActionStopArgs) -> Option<Self> {
        let state_file = env_path("STATE_state_file")?;
        Some(Self {
            state_file,
            state_digest: env_value("STATE_state_digest"),
            process_identity: env_value("STATE_process_identity"),
            passive_cleanup_days: cleanup_days(args.passive_cleanup, args.passive_retention_days),
            summary: setting(args.summary, "STATE_summary", true),
            niks3: DeltaRun::read(),
            otel: StopOtel::read(),
        })
    }
}

fn cleanup_days(enabled: Option<bool>, days: Option<u64>) -> anyhow::Result<Option<u64>> {
    if !setting(enabled, "STATE_passive_cleanup", true)? {
        return Ok(None);
    }
    let days = setting(
        days,
        "STATE_passive_retention_days",
        DEFAULT_PASSIVE_RETENTION_DAYS,
    )?;
    Ok((days != 0).then_some(days))
}

pub(super) enum Niks3Config {
    Built { bin_dir: PathBuf, socket: PathBuf },
    Delta(DeltaConfig),
}

#[derive(Deserialize, Serialize)]
pub(super) struct DeltaConfig {
    pub(super) server_url: String,
    pub(super) bin_dir: PathBuf,
    pub(super) auth_token_script: String,
    pub(super) max_concurrent_uploads: NonZeroU32,
}

#[derive(Deserialize, Serialize)]
pub(super) struct DeltaRun {
    pub(super) config: DeltaConfig,
    pub(super) snapshot_file: PathBuf,
    pub(super) snapshot_records: usize,
}

impl DeltaRun {
    pub(super) fn save(&self) -> anyhow::Result<()> {
        append_workflow_file(
            "GITHUB_STATE",
            &[format!("niks3_delta={}", serde_json::to_string(self)?)],
        )
    }

    fn read() -> anyhow::Result<Option<Self>> {
        env_value("STATE_niks3_delta")
            .map(|value| serde_json::from_str(&value).context("reading saved niks3 delta inputs"))
            .transpose()
    }
}

fn niks3_config() -> anyhow::Result<Option<Niks3Config>> {
    let Some(server_url) = env_value("GHA_NIX_CACHE_NIKS3_SERVER_URL") else {
        return Ok(None);
    };
    if setting(None, "GHA_NIX_CACHE_NIKS3_SKIP_PUSH", false)? {
        return Ok(None);
    }
    let bin_dir =
        || env_path("GHA_NIX_CACHE_NIKS3_BIN_DIR").context("niks3 binary directory is missing");
    let mode = env_value("GHA_NIX_CACHE_NIKS3_PUSH_MODE");
    let mode = mode.as_deref().map(str::trim);
    let server_url = parse_http_base_url(&server_url, mode == Some("delta"))
        .context("invalid niks3 server URL")?;
    match mode {
        None | Some("built") => {
            let Some(socket) = env_path("GHA_NIX_CACHE_NIKS3_SOCKET") else {
                // The provider can choose substituter-only operation when OIDC is unavailable.
                tracing::debug!("niks3 did not start an upload socket");
                return Ok(None);
            };
            Ok(Some(Niks3Config::Built {
                bin_dir: std::path::absolute(bin_dir()?)?,
                socket: std::path::absolute(socket)?,
            }))
        }
        Some("delta") => {
            let Some(auth_token_script) = env_value("GHA_NIX_CACHE_NIKS3_AUTH_TOKEN_SCRIPT") else {
                tracing::info!("niks3 delta push needs an OIDC token script");
                return Ok(None);
            };
            Ok(Some(Niks3Config::Delta(DeltaConfig {
                server_url: server_url.into(),
                bin_dir: std::path::absolute(bin_dir()?)?,
                auth_token_script,
                max_concurrent_uploads: setting(
                    None,
                    "GHA_NIX_CACHE_NIKS3_MAX_CONCURRENT_UPLOADS",
                    DEFAULT_NIKS3_UPLOADS,
                )?,
            })))
        }
        Some(_) => anyhow::bail!("niks3 push mode must be built or delta"),
    }
}

fn setting<T: FromStr>(explicit: Option<T>, key: &str, default: T) -> anyhow::Result<T> {
    if let Some(value) = explicit {
        return Ok(value);
    }
    env_value(key).map_or(Ok(default), |value| {
        value
            .trim()
            .parse()
            .map_err(|_| anyhow::anyhow!("invalid {key}"))
    })
}

fn env_path(name: &str) -> Option<PathBuf> {
    std::env::var_os(name)
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
}

pub(super) fn workflow_path(path: &Path) -> anyhow::Result<&str> {
    let value = path.to_str().context("workflow path is not valid UTF-8")?;
    anyhow::ensure!(
        !value.contains(['\r', '\n']),
        "workflow path must fit on one line"
    );
    Ok(value)
}
