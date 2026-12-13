//! Own the cache daemon between the action's main and post steps.

mod inputs;
mod niks3;
mod nix_conf;

use std::io;
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::path::Path;
use std::process::Stdio;
use std::time::Duration;

use anyhow::Context as _;
use sha2::{Digest as _, Sha256};
use tokio::fs::{self, File, OpenOptions};
use tokio::io::{AsyncReadExt as _, AsyncSeekExt as _, AsyncWriteExt as _};
use tokio::process::Command;
use tokio::time::{Instant, sleep, timeout, timeout_at};

use crate::backend::ENV_RUNTIME_TOKEN;
use crate::daemon::control::Control;
use crate::daemon::events::EventSourceKind;
use crate::daemon::report::DaemonReport;
use crate::daemon::state::{self, StateFile};
use crate::github::{self, Group, append_workflow_file, write_sanitized_block};
use crate::otel::context::{RunIds, job_name};
use crate::otel::model::{SpanKind, SpanRecord, SpanStatus, StartedSpan, unix_nanos};
use crate::otel::{self, TraceContext};
use crate::{ActionStartArgs, ActionStopArgs, passive_cleanup};

use self::inputs::{Niks3Config, StartInputs, StopInputs, StopOtel, workflow_path};
use self::nix_conf::Registration;

const START_TIMEOUT: Duration = Duration::from_secs(10);
const START_POLL: Duration = Duration::from_millis(20);
const HEALTH_TIMEOUT: Duration = Duration::from_millis(500);
const CONTROL_TIMEOUT: Duration = Duration::from_secs(3);
const DRAIN_TIMEOUT: Duration = Duration::from_mins(15);
const EXIT_TIMEOUT: Duration = Duration::from_secs(15);
const EXIT_POLL: Duration = Duration::from_millis(100);
const LOG_NAME: &str = "gha-nix-cache.log";
const LOG_TAIL_BYTES: u64 = 32 * 1024;
const DAEMON_ENV: &[&str] = &[
    "PATH",
    "HOME",
    "RUNNER_TEMP",
    "SSL_CERT_FILE",
    "TMPDIR",
    "USER",
    "NIX_SSL_CERT_FILE",
    "NIX_CONFIG",
    "NIX_USER_CONF_FILES",
    "GITHUB_ACTIONS",
    "GITHUB_WORKFLOW",
    "GITHUB_WORKFLOW_REF",
    "GITHUB_WORKFLOW_SHA",
    "GITHUB_REPOSITORY",
    "GITHUB_REPOSITORY_OWNER",
    "GITHUB_RUN_ID",
    "GITHUB_RUN_ATTEMPT",
    "GITHUB_REF_NAME",
    "GITHUB_SHA",
    "RUNNER_NAME",
    "RUNNER_OS",
    "RUNNER_ARCH",
    "RUNNER_DEBUG",
    "RUST_LOG",
    "TRACEPARENT",
];

pub async fn start(args: ActionStartArgs, log_level: Option<&str>) -> anyhow::Result<()> {
    let binary = std::env::current_exe().context("resolving gha-nix-cache executable")?;
    append_workflow_file(
        "GITHUB_STATE",
        &[format!("binary={}", workflow_path(&binary)?)],
    )?;
    let (mut inputs, secrets) = StartInputs::read(args)?;
    if !inputs.needs_daemon() {
        Registration::install(&inputs, &binary, None, EventSourceKind::Disabled).await?;
        if let Some(Niks3Config::Delta(delta)) = inputs.niks3.take() {
            niks3::capture(delta).await?;
        }
        tracing::info!(cache_mode = %inputs.cache_mode, "cache daemon skipped");
        return Ok(());
    }
    let secrets = secrets.encode()?;
    ensure_state_parent(&inputs.state_file).await?;
    match fs::symlink_metadata(&inputs.state_file).await {
        Ok(_) => anyhow::bail!(
            "daemon state already exists at {}",
            inputs.state_file.display()
        ),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error).context("checking daemon state file"),
    }

    let log_path = github::runner_temp().join(LOG_NAME);
    match regular_metadata(&log_path).await {
        Ok(_) => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error).context("checking daemon log"),
    }
    let log = replace_file(&log_path, b"", 0o600)
        .await
        .context("opening daemon log")?
        .into_std()
        .await;
    // The post step owns the child after setup. During setup this process can
    // still reap it directly without signaling any PID read from disk.
    let mut child = daemon_command(&binary, &inputs, log_level, log)?
        .spawn()
        .context("spawning gha-nix-cache daemon")?;
    let pid = child.id().context("daemon exited before readiness")?;
    let result = async {
        let mut stdin = child.stdin.take().context("daemon stdin is missing")?;
        timeout(START_TIMEOUT, stdin.write_all(&secrets))
            .await
            .context("sending daemon secrets timed out")?
            .context("sending daemon secrets")?;
        drop(stdin);
        drop(secrets);
        let (state, report) = tokio::select! {
            exit = child.wait() => {
                anyhow::bail!("daemon exited before readiness: {}", exit?);
            },
            ready = wait_ready(&inputs.state_file, pid) => ready?,
        };
        save_post_state(&inputs, &state).await?;
        Registration::install(&inputs, &binary, Some(state.port), report.event_source).await?;
        if let Some(Niks3Config::Delta(delta)) = inputs.niks3.take() {
            niks3::capture(delta).await?;
        }
        export_cache_env(&inputs, state.port)?;
        tracing::info!(
            port = state.port,
            cache_mode = %inputs.cache_mode,
            event_source = %report.event_source,
            "cache daemon ready"
        );
        Ok(())
    }
    .await;
    if result.is_err() {
        warn_on_error(
            abort_startup(&mut child, &inputs.state_file, pid).await,
            "could not stop daemon after setup failed",
        );
        show_log_tail(&log_path).await;
    }
    result
}

fn daemon_command(
    binary: &Path,
    inputs: &StartInputs,
    log_level: Option<&str>,
    log: std::fs::File,
) -> anyhow::Result<Command> {
    let mut command = Command::new(binary);
    command
        .arg("daemon")
        .arg("--secrets-from-stdin")
        .arg("--state-file")
        .arg(&inputs.state_file)
        .arg("--cache-mode")
        .arg(inputs.cache_mode.as_str())
        .arg(format!(
            "--passive-cache={}",
            inputs.passive_retention_days != 0
        ))
        .env_clear()
        .envs(
            DAEMON_ENV
                .iter()
                .filter_map(|&name| std::env::var_os(name).map(|value| (name, value))),
        )
        .stdin(Stdio::piped())
        .stdout(log.try_clone()?)
        .stderr(log);
    if let Some(key) = &inputs.sign_key {
        command.arg("--sign-key").arg(key);
    }
    if let Some(level) = log_level {
        command.arg("--log-level").arg(level);
    }
    if let Some(otel) = &inputs.otel {
        command.env("TRACEPARENT", otel.context.to_traceparent());
    }
    Ok(command)
}

fn export_cache_env(inputs: &StartInputs, port: u16) -> anyhow::Result<()> {
    let state_path = workflow_path(&inputs.state_file)?;
    let mut env = vec![format!("GHA_NIX_CACHE_STATE_FILE={state_path}")];
    if let Some(otel) = &inputs.otel {
        env.extend([
            format!("TRACEPARENT={}", otel.context.to_traceparent()),
            format!("OTEL_EXPORTER_OTLP_ENDPOINT=http://127.0.0.1:{port}"),
            "OTEL_EXPORTER_OTLP_PROTOCOL=http/json".to_owned(),
        ]);
        if otel.sample_rate < 1.0 {
            env.push("OTEL_TRACES_SAMPLER=parentbased_traceidratio".to_owned());
            env.push(format!("OTEL_TRACES_SAMPLER_ARG={}", otel.sample_rate));
        } else {
            env.push("OTEL_TRACES_SAMPLER=parentbased_always_on".to_owned());
        }
        if let Some(check_run_id) = &otel.check_run_id {
            env.push(format!("GHA_NIX_CACHE_CHECK_RUN_ID={check_run_id}"));
        }
    }
    append_workflow_file("GITHUB_ENV", &env)
}

fn scrub_child_env(command: &mut Command) -> &mut Command {
    otel::clear_export_env(command)
        .env_remove("GITHUB_TOKEN")
        .env_remove("INPUT_GITHUB-TOKEN")
        .env_remove(ENV_RUNTIME_TOKEN);
    for (name, _) in std::env::vars_os() {
        if name.as_encoded_bytes().starts_with(b"OTEL_") {
            command.env_remove(name);
        }
    }
    command
}

async fn regular_metadata(path: &Path) -> io::Result<std::fs::Metadata> {
    let metadata = fs::symlink_metadata(path).await?;
    if !metadata.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "expected a regular file, not a symlink or special file",
        ));
    }
    Ok(metadata)
}

async fn open_regular_file(path: &Path) -> io::Result<(File, std::fs::Metadata)> {
    let named = regular_metadata(path).await?;
    let file = File::open(path).await?;
    let opened = file.metadata().await?;
    if (named.dev(), named.ino()) != (opened.dev(), opened.ino()) {
        return Err(io::Error::other("file changed before opening"));
    }
    Ok((file, opened))
}

async fn replace_file(path: &Path, bytes: &[u8], mode: u32) -> io::Result<File> {
    let temporary = path.with_extension(format!("{:032x}.tmp", rand::random::<u128>()));
    let mut file = OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(&temporary)
        .await?;
    let result = async {
        file.write_all(bytes).await?;
        file.flush().await?;
        file.set_permissions(std::fs::Permissions::from_mode(mode))
            .await?;
        fs::rename(&temporary, path).await
    }
    .await;
    if let Err(error) = result {
        if let Err(cleanup) = fs::remove_file(&temporary).await {
            tracing::warn!(%cleanup, "could not remove incomplete temporary file");
        }
        return Err(error);
    }
    Ok(file)
}

async fn abort_startup(
    child: &mut tokio::process::Child,
    path: &Path,
    pid: u32,
) -> anyhow::Result<()> {
    let owned = state::read(path).ok().filter(|saved| saved.pid == pid);
    if let Some(saved) = &owned
        && child.id().is_some()
    {
        let control = Control::new(saved.port, saved.token.clone(), CONTROL_TIMEOUT);
        if control.shutdown().await.is_ok()
            && let Ok(status) = timeout(EXIT_TIMEOUT, child.wait()).await
        {
            status?;
        }
    }
    if child.id().is_some() {
        timeout(EXIT_TIMEOUT, child.kill())
            .await
            .context("reaping daemon timed out")??;
    }
    if let Some(saved) = owned
        && state::read(path).is_ok_and(|current| current == saved)
    {
        fs::remove_file(path).await?;
    }
    Ok(())
}

async fn wait_ready(path: &Path, pid: u32) -> anyhow::Result<(StateFile, DaemonReport)> {
    let deadline = Instant::now() + START_TIMEOUT;
    timeout_at(deadline, async {
        while !fs::try_exists(path).await? {
            sleep(START_POLL).await;
        }
        let state = state::read(path).context("reading new daemon state")?;
        anyhow::ensure!(state.pid == pid, "state file belongs to a different daemon");
        let health = Control::new(state.port, String::new(), HEALTH_TIMEOUT);
        // The enclosing absolute deadline clips the last probe and inter-probe wait.
        while health.health().await.is_err() {
            sleep(START_POLL).await;
        }
        let control = Control::new(state.port, state.token.clone(), CONTROL_TIMEOUT);
        let report = control
            .status()
            .await
            .context("querying cache daemon status")?;
        Ok((state, report))
    })
    .await
    .context("daemon did not become ready within 10 seconds")?
}

async fn save_post_state(inputs: &StartInputs, state: &StateFile) -> anyhow::Result<()> {
    let mut records = vec![
        format!("passive_retention_days={}", inputs.passive_retention_days),
        format!("passive_cleanup={}", inputs.passive_cleanup),
    ];
    if let Some(otel) = &inputs.otel {
        records.extend([
            format!("otel_port={}", state.port),
            format!("job_start_ns={}", otel.job_start_ns),
            format!("otel_traceparent={}", otel.context.to_traceparent()),
        ]);
        if let Some(check_run_id) = &otel.check_run_id {
            records.push(format!("otel_check_run_id={check_run_id}"));
        }
    }
    match process_identity(state.pid).await {
        Ok(Some(identity)) => records.push(format!("process_identity={identity}")),
        Ok(None) => anyhow::bail!("daemon exited during startup"),
        Err(error) => tracing::debug!(%error, "no process identity for shutdown fallback"),
    }
    records.push(format!("state_digest={}", state_digest(state)));
    records.push(format!("state_file={}", workflow_path(&inputs.state_file)?));
    append_workflow_file("GITHUB_STATE", &records)
}

pub async fn stop(args: &ActionStopArgs) -> anyhow::Result<()> {
    let Some(inputs) = StopInputs::read(args) else {
        return Ok(());
    };
    let daemon = inputs.state_file.as_deref().and_then(|state_file| {
        OwnedDaemon::read(
            state_file,
            inputs.state_digest.as_deref(),
            inputs.process_identity.as_deref(),
        )
    });
    let otel = inputs.otel.filter(|otel| {
        otel.context.sampled
            && daemon
                .as_ref()
                .is_some_and(|daemon| daemon.port == otel.port)
    });
    let parent = otel.as_ref().map(|otel| otel.context);
    let mut spans = Vec::new();
    let mut failed = if inputs.state_file.is_some() {
        drain_before_cleanup(daemon.as_ref(), parent, &mut spans).await
    } else {
        false
    };
    failed |= warn_on_error(
        Registration::undo_saved().await,
        "could not remove Nix registration",
    );
    let cleanup = if matches!(&inputs.passive_cleanup_days, Ok(None)) {
        None
    } else {
        parent.and_then(StartedSpan::child)
    };
    let passive = match inputs.passive_cleanup_days {
        Ok(Some(days)) => passive_cleanup::cleanup(days)
            .await
            .map(|deleted| {
                tracing::info!(deleted, "passive cache cleanup finished");
            })
            .map_err(Into::into),
        Ok(None) => Ok(()),
        Err(error) => Err(error),
    };
    finish_span(
        &mut spans,
        cleanup,
        "cache.passive_cleanup",
        passive.is_err(),
    );
    failed |= warn_on_error(passive, "passive cache cleanup failed");
    let niks3 = if matches!(&inputs.niks3, Ok(None)) {
        None
    } else {
        parent.and_then(StartedSpan::child)
    };
    let push = match inputs.niks3 {
        Ok(Some(delta)) => niks3::push_delta(delta).await,
        Ok(None) => Ok(()),
        Err(error) => Err(error),
    };
    finish_span(&mut spans, niks3, "cache.niks3", push.is_err());
    failed |= warn_on_error(push, "niks3 delta push failed");
    if let (Some(otel), Some(daemon)) = (otel, &daemon) {
        warn_on_error(
            export_post_spans(daemon, otel, spans).await,
            "could not enqueue cache job spans",
        );
        failed |= daemon.shutdown().await;
    }
    if inputs.state_file.is_some() && (failed || tracing::enabled!(tracing::Level::DEBUG)) {
        show_log_tail(&github::runner_temp().join(LOG_NAME)).await;
    }
    Ok(())
}

async fn drain_before_cleanup(
    daemon: Option<&OwnedDaemon<'_>>,
    parent: Option<TraceContext>,
    spans: &mut Vec<SpanRecord>,
) -> bool {
    let drain = parent.and_then(StartedSpan::child);
    let report = if let Some(daemon) = daemon {
        daemon.drain().await
    } else {
        None
    };
    finish_span(
        spans,
        drain,
        "cache.drain",
        report.as_ref().is_none_or(|report| !report.drained),
    );
    let mut failed = report.is_none();
    if parent.is_none()
        && let Some(daemon) = daemon
    {
        failed |= daemon.shutdown().await;
    }
    if let Some(report) = &report {
        let hook_failures = report.metrics.service.hook_failures;
        let incomplete = !report.drained
            || report.durable.failed != 0
            || report.durable.pending != 0
            || report.passive.failed != 0
            || report.passive.pending != 0
            || hook_failures != 0;
        failed |= incomplete;
        if incomplete {
            tracing::warn!(
                drained = report.drained,
                durable_failed = report.durable.failed,
                durable_pending = report.durable.pending,
                passive_failed = report.passive.failed,
                passive_pending = report.passive.pending,
                hook_failures,
                "cache drain left incomplete work"
            );
        }
    }
    failed
}

fn finish_span(
    spans: &mut Vec<SpanRecord>,
    span: Option<StartedSpan>,
    name: &'static str,
    failed: bool,
) {
    if let Some(span) = span {
        let status = if failed {
            SpanStatus::Error
        } else {
            SpanStatus::Ok
        };
        spans.push(span.finish(name, SpanKind::Internal, status, Vec::new()));
    }
}

async fn export_post_spans(
    daemon: &OwnedDaemon<'_>,
    saved: StopOtel,
    mut spans: Vec<SpanRecord>,
) -> anyhow::Result<()> {
    let run = RunIds::from_env();
    let (job, workflow) = match (run.as_ref(), saved.check_run_id.as_deref()) {
        (Some(run), Some(check)) => otel::action_job_metadata(run, check).await,
        _ => (None, None),
    };
    let now = unix_nanos();
    let root = run.as_ref().map(RunIds::root);
    let name = job.as_ref().map_or_else(job_name, |job| job.name.clone());
    spans.push(otel::job_span(
        saved.context,
        root.map(|root| root.span_id),
        name,
        saved.job_start_ns,
        now,
        job.as_ref().and_then(|job| job.conclusion.as_deref()),
    ));
    if let Some(job) = job {
        job.append_children(saved.context, &mut spans);
    }
    if let (Some(workflow), Some(root)) = (workflow, root)
        && let Some(root) = workflow.span(root, now)
    {
        spans.push(root);
    }
    anyhow::ensure!(
        daemon.owns(&state::read(daemon.path)?),
        "daemon state changed before OTLP enqueue"
    );
    let body = serde_json::to_vec(&otel::action_trace_payload(&spans))?;
    daemon.control.post_traces(body).await?;
    Ok(())
}

struct OwnedDaemon<'a> {
    path: &'a Path,
    digest: &'a str,
    identity: Option<&'a str>,
    pid: u32,
    port: u16,
    control: Control,
}

impl<'a> OwnedDaemon<'a> {
    fn read(path: &'a Path, digest: Option<&'a str>, identity: Option<&'a str>) -> Option<Self> {
        let state = match state::read(path) {
            Ok(state) if digest.is_some_and(|digest| digest == state_digest(&state)) => state,
            Ok(_) => {
                tracing::warn!(
                    "saved state file no longer belongs to this action; leaving daemon alone"
                );
                return None;
            }
            Err(error) => {
                tracing::warn!(%error, "could not read saved daemon state");
                return None;
            }
        };
        Some(Self {
            path,
            digest: digest?,
            identity,
            pid: state.pid,
            port: state.port,
            control: Control::new(state.port, state.token, CONTROL_TIMEOUT),
        })
    }

    fn owns(&self, state: &StateFile) -> bool {
        state.pid == self.pid && self.digest == state_digest(state)
    }

    async fn drain(&self) -> Option<DaemonReport> {
        match self.control.drain(DRAIN_TIMEOUT).await {
            Ok(report) => Some(report),
            Err(error) => {
                tracing::warn!(%error, "daemon drain failed");
                None
            }
        }
    }

    async fn shutdown(&self) -> bool {
        match self.control.shutdown().await {
            Ok(()) => warn_on_error(
                wait_for_exit(self.path, self.pid, self.identity).await,
                "cache daemon did not confirm exit",
            ),
            Err(error) => {
                tracing::warn!(%error, "authenticated daemon shutdown failed");
                warn_on_error(
                    terminate_owned(self).await,
                    "cache daemon did not confirm exit",
                );
                true
            }
        }
    }
}

fn state_digest(state: &StateFile) -> String {
    let mut digest = Sha256::new();
    digest.update(state.pid.to_le_bytes());
    digest.update(state.port.to_le_bytes());
    digest.update(state.token.as_bytes());
    data_encoding::HEXLOWER.encode(&digest.finalize())
}

async fn process_identity(pid: u32) -> anyhow::Result<Option<String>> {
    let output = timeout(
        CONTROL_TIMEOUT,
        Command::new("/bin/ps")
            .env_clear()
            .env("LC_ALL", "C")
            .env("TZ", "UTC0")
            .arg("-p")
            .arg(pid.to_string())
            .args(["-o", "stat=", "-o", "lstart=", "-o", "comm="])
            .kill_on_drop(true)
            .output(),
    )
    .await
    .context("process identity lookup timed out")??;
    if output.status.code() == Some(1) && output.stdout.is_empty() && output.stderr.is_empty() {
        return Ok(None);
    }
    anyhow::ensure!(output.status.success(), "ps exited with {}", output.status);
    let output = std::str::from_utf8(&output.stdout)?.trim();
    let Some((status, identity)) = output.split_once(char::is_whitespace) else {
        anyhow::bail!("ps returned no process identity");
    };
    // An unreaped child has already exited even when its PID still exists.
    if status.starts_with('Z') {
        return Ok(None);
    }
    Ok(Some(
        data_encoding::HEXLOWER.encode(&Sha256::digest(identity.trim_start())),
    ))
}

async fn wait_for_exit(path: &Path, pid: u32, identity: Option<&str>) -> anyhow::Result<()> {
    timeout(EXIT_TIMEOUT, async {
        loop {
            let exited = if let Some(identity) = identity {
                process_identity(pid).await?.as_deref() != Some(identity)
            } else {
                // The daemon removes its state file as its last shutdown step.
                !fs::try_exists(path).await?
            };
            if exited {
                return Ok(());
            }
            sleep(EXIT_POLL).await;
        }
    })
    .await
    .context("daemon exit wait timed out")?
}

async fn terminate_owned(daemon: &OwnedDaemon<'_>) -> anyhow::Result<()> {
    let identity = daemon.identity.context("no saved process identity")?;
    let pid = daemon.pid;
    anyhow::ensure!(pid > 1, "pid is not a cache daemon");
    let saved = match state::read(daemon.path) {
        Ok(saved) => saved,
        Err(state::StateError::Io(error)) if error.kind() == io::ErrorKind::NotFound => {
            return wait_for_exit(daemon.path, pid, Some(identity)).await;
        }
        Err(error) => return Err(error.into()),
    };
    anyhow::ensure!(
        daemon.owns(&saved),
        "daemon state changed after the drain request"
    );
    let Some(current) = process_identity(pid).await? else {
        return Ok(());
    };
    anyhow::ensure!(current == identity, "pid no longer belongs to this action");
    // POSIX kill cannot bind the signal to the observed process birth time.
    // Only the RPC provides atomic ownership; this fallback checks immediately
    // before signaling to minimize the PID-reuse window.
    let status = timeout(
        CONTROL_TIMEOUT,
        Command::new("/bin/kill")
            .env_clear()
            .arg("-TERM")
            .arg(pid.to_string())
            .kill_on_drop(true)
            .status(),
    )
    .await
    .context("sending SIGTERM timed out")??;
    if !status.success() && process_identity(pid).await?.as_deref() == Some(identity) {
        anyhow::bail!("SIGTERM failed with {status}");
    }
    wait_for_exit(daemon.path, pid, Some(identity)).await
}

async fn ensure_state_parent(path: &Path) -> anyhow::Result<()> {
    let parent = path
        .parent()
        .context("state file has no parent directory")?;
    match fs::create_dir_all(parent).await {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::PermissionDenied => {
            let user =
                std::env::var("USER").context("USER is required to create the state directory")?;
            nix_conf::sudo(&[
                "install",
                "-d",
                "-m",
                "0755",
                "-o",
                &user,
                workflow_path(parent)?,
            ])
            .await
        }
        Err(error) => Err(error).context("creating daemon state directory"),
    }
}

fn warn_on_error(result: anyhow::Result<()>, message: &str) -> bool {
    if let Err(error) = result {
        tracing::warn!(error = %error, "{message}");
        return true;
    }
    false
}

async fn show_log_tail(path: &Path) {
    warn_on_error(log_tail(path).await, "could not read daemon log tail");
}

async fn log_tail(path: &Path) -> anyhow::Result<()> {
    let (mut file, metadata) = open_regular_file(path).await?;
    let len = metadata.len();
    let tail_len = len.min(LOG_TAIL_BYTES);
    file.seek(io::SeekFrom::Start(len - tail_len)).await?;
    let mut tail = Vec::with_capacity(usize::try_from(tail_len)?);
    file.take(tail_len).read_to_end(&mut tail).await?;
    let _group = Group::new("Nix cache daemon log tail");
    let text = String::from_utf8_lossy(&tail);
    let lines: Vec<_> = text.lines().collect();
    write_sanitized_block(&mut io::stdout().lock(), &lines)?;
    Ok(())
}
