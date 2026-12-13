//! Local Nix binary cache backed by the runner's cache service.

pub mod config;
pub mod control;
pub mod events;
pub mod path_info;
pub mod report;
pub mod state;

mod counters;
mod metrics;
mod server;
mod spool;
mod upload;

use std::collections::HashMap;
use std::io::{self, Read as _};
use std::net::{IpAddr, Ipv4Addr};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::time::Duration;

use anyhow::{Context as _, ensure};
use bytes::Bytes;
use ed25519_dalek::SigningKey;
use tokio::net::TcpListener;
use tokio::signal::unix::{SignalKind, signal};
use tokio::sync::{Semaphore, mpsc, watch};
use tokio::task::JoinHandle;
use tokio::time::{Instant, MissedTickBehavior, interval_at};

use crate::backend::{BackendServiceMetrics, CacheClass, GhaBackend};
use crate::nar::{NarInfo, STORE_DIR, StorePath, StoreSnapshot};
use crate::otel::OtelHandle;

pub use self::config::CacheMode;
use self::config::DaemonConfig;
use self::events::{EventSource, EventSourceKind};
use self::metrics::Metrics;
use self::path_info::{PathInfo, PathInfoError, PathInfoSource};
use self::report::DaemonReport;
use self::spool::{Reclaimer, SpoolDirectory, SpoolMap};
use self::upload::{Job, UploadQueue};
const SHUTDOWN_DRAIN: Duration = Duration::from_secs(10);
const MAX_QUEUE_CAPACITY: usize = 65_536;
const MAX_PARALLEL_JOBS: usize = 64;
const MAX_SIGNING_KEY_BYTES: u64 = 4096;
const METRICS_INTERVAL: Duration = Duration::from_secs(30);
const OTEL_FLUSH_BUDGET: Duration = Duration::from_secs(3);

struct Daemon {
    config: DaemonConfig,
    backend: Option<Arc<GhaBackend>>,
    path_info: Arc<dyn PathInfoSource>,
    path_info_slot: Semaphore,
    cache_info: Bytes,
    cache: server::Cache,
    uploads: UploadQueue,
    spools: SpoolMap,
    spool_dir: SpoolDirectory,
    put_slots: Arc<Semaphore>,
    signer: Option<Signer>,
    token: String,
    event_source: EventSourceKind,
    metrics: Arc<Metrics>,
    otel: OtelHandle,
    shutdown: watch::Sender<bool>,
    read_denied: AtomicBool,
}

impl Daemon {
    fn request_shutdown(&self) {
        self.uploads.close_admission();
        self.put_slots.close();
        self.shutdown.send_replace(true);
    }

    fn latch_write_denied(&self) {
        if self.uploads.latch_write_denied() {
            tracing::warn!("cache service denied write access; latching read-only mode");
        }
    }

    fn latch_read_denied(&self) {
        if !self.read_denied.swap(true, Relaxed) {
            tracing::warn!("cache service denied read access; skipping remaining cache lookups");
        }
    }

    fn is_read_denied(&self) -> bool {
        !self.config.cache_mode.allows_read()
            || self.backend.is_none()
            || self.read_denied.load(Relaxed)
    }
    async fn query_paths(
        &self,
        paths: &[StorePath],
    ) -> Result<HashMap<StorePath, PathInfo>, PathInfoError> {
        let _slot = self
            .path_info_slot
            .acquire()
            .await
            .expect("path-info queries stay open while accepted uploads drain");
        self.path_info.query_batch(paths).await
    }

    async fn report(&self) -> io::Result<DaemonReport> {
        let hook_failures = state::count_hook_failures(&self.config.state_file).await?;
        let (durable, passive, drained) = self.uploads.snapshot();
        let service_metrics = self
            .backend
            .as_deref()
            .map_or_else(BackendServiceMetrics::default, GhaBackend::service_metrics);
        Ok(DaemonReport {
            durable,
            passive,
            drained,
            event_source: self.event_source,
            cache_mode: self.config.cache_mode,
            write_denied: self.uploads.is_write_denied(),
            metrics: self.metrics.snapshot(service_metrics, hook_failures),
        })
    }

    async fn export_otel_metrics(&self) {
        match self.report().await {
            Ok(report) => self.otel.export_metrics_snapshot(&report),
            Err(error) => tracing::warn!(%error, "could not collect OTLP metrics snapshot"),
        }
    }

    async fn export_periodic_metrics(&self) {
        if !self.otel.enabled() {
            return;
        }
        let mut shutdown = self.shutdown.subscribe();
        let mut ticks = interval_at(Instant::now() + METRICS_INTERVAL, METRICS_INTERVAL);
        ticks.set_missed_tick_behavior(MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                biased;
                () = stopping(&mut shutdown) => return,
                _ = ticks.tick() => self.export_otel_metrics().await,
            }
        }
    }
}

struct Signer {
    name: String,
    key: SigningKey,
}

impl Signer {
    fn sign(&self, narinfo: &mut NarInfo) {
        let existing = narinfo.sigs.len();
        narinfo.sign(&self.name, &self.key);
        if narinfo.sigs[..existing].contains(&narinfo.sigs[existing]) {
            narinfo.sigs.pop();
        }
    }
}

fn load_signer(path: &Path) -> anyhow::Result<Signer> {
    let mut raw = String::new();
    std::fs::File::open(path)?
        .take(MAX_SIGNING_KEY_BYTES + 1)
        .read_to_string(&mut raw)?;
    ensure!(
        raw.len() as u64 <= MAX_SIGNING_KEY_BYTES,
        "signing key file exceeds its size limit"
    );
    let (name, encoded) = raw
        .trim()
        .split_once(':')
        .context("expected a name:base64 signing key")?;
    ensure!(
        !name.is_empty()
            && name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.')),
        "invalid signing key name"
    );
    let bytes = data_encoding::BASE64
        .decode(encoded.as_bytes())
        .context("invalid signing key base64")?;
    let keypair: [u8; 64] = bytes
        .try_into()
        .map_err(|_| anyhow::anyhow!("signing key must contain a 64-byte keypair"))?;
    let key = SigningKey::from_keypair_bytes(&keypair)
        .map_err(|_| anyhow::anyhow!("invalid signing keypair"))?;
    Ok(Signer {
        name: name.to_owned(),
        key,
    })
}

pub(crate) fn signing_public_key(path: &Path) -> anyhow::Result<String> {
    let signer = load_signer(path)?;
    Ok(format!(
        "{}:{}",
        signer.name,
        data_encoding::BASE64.encode(signer.key.verifying_key().as_bytes())
    ))
}

/// Serve requests until an authorized shutdown, SIGTERM, or SIGINT.
///
/// # Errors
///
/// Returns startup, listener, or shutdown failures. Work item failures go in the report.
pub async fn run(
    config: DaemonConfig,
    backend: Option<Arc<GhaBackend>>,
    path_info: Arc<dyn PathInfoSource>,
) -> anyhow::Result<()> {
    let mut terminate = signal(SignalKind::terminate()).context("installing SIGTERM handler")?;
    let mut interrupt = signal(SignalKind::interrupt()).context("installing SIGINT handler")?;
    let mut daemon = DaemonHandle::spawn(config, backend, path_info).await?;
    tokio::select! {
        result = &mut daemon.task => result.context("daemon task failed")?,
        _ = terminate.recv() => daemon.shutdown().await,
        _ = interrupt.recv() => daemon.shutdown().await,
    }
}

/// In-process daemon with injectable backend and Nix metadata source.
pub struct DaemonHandle {
    port: u16,
    token: String,
    shutdown: watch::Sender<bool>,
    task: JoinHandle<anyhow::Result<()>>,
}

impl DaemonHandle {
    /// Start a daemon without registering process signal handlers.
    ///
    /// # Errors
    ///
    /// Returns configuration, store snapshot, listener, or discovery-state errors.
    pub async fn spawn(
        config: DaemonConfig,
        backend: impl Into<Option<Arc<GhaBackend>>>,
        path_info: Arc<dyn PathInfoSource>,
    ) -> anyhow::Result<Self> {
        start(config, backend.into(), path_info).await
    }
    #[must_use]
    pub fn port(&self) -> u16 {
        self.port
    }

    #[must_use]
    pub fn token(&self) -> &str {
        &self.token
    }

    #[must_use]
    pub fn base_url(&self) -> String {
        format!("http://127.0.0.1:{}", self.port)
    }

    /// Stop admission, drain within the shutdown budget, and join the daemon.
    ///
    /// # Errors
    ///
    /// Returns a daemon shutdown failure or a task join error.
    pub async fn shutdown(mut self) -> anyhow::Result<()> {
        self.shutdown.send_replace(true);
        (&mut self.task).await.context("daemon task failed")?
    }
}

impl Drop for DaemonHandle {
    fn drop(&mut self) {
        self.shutdown.send_replace(true);
    }
}

fn validate_config(config: &DaemonConfig, has_backend: bool) -> anyhow::Result<()> {
    ensure!(
        config.bind_addr.ip() == IpAddr::V4(Ipv4Addr::LOCALHOST),
        "daemon must bind to 127.0.0.1"
    );
    ensure!(
        config.cache_mode == CacheMode::None || has_backend,
        "cache mode {} requires a cache backend",
        config.cache_mode
    );
    ensure!(
        (1..=MAX_QUEUE_CAPACITY).contains(&config.queue_capacity),
        "queue capacity is outside the supported range"
    );
    ensure!(
        (1..=MAX_PARALLEL_JOBS).contains(&config.encode_jobs),
        "encode jobs is outside the supported range"
    );
    ensure!(
        (1..=MAX_PARALLEL_JOBS).contains(&config.upload_jobs),
        "upload jobs is outside the supported range"
    );
    Ok(())
}

async fn start(
    config: DaemonConfig,
    backend: Option<Arc<GhaBackend>>,
    path_info: Arc<dyn PathInfoSource>,
) -> anyhow::Result<DaemonHandle> {
    validate_config(&config, backend.is_some())?;

    let writable = config.cache_mode.allows_write() && backend.is_some();
    let passive_capture = config.passive_capture && writable;
    let addr = config.bind_addr;
    let listener = TcpListener::bind(addr)
        .await
        .with_context(|| format!("binding {addr}"))?;
    let port = listener.local_addr()?.port();
    tokio::fs::create_dir_all(&config.spool_dir)
        .await
        .context("creating spool directory")?;
    let key_path = writable.then(|| config.sign_key_path.clone()).flatten();
    let socket = writable.then(|| config.determinate_socket.clone());
    let store = passive_capture.then(|| config.store_root.clone());
    let (signer, snapshot, source) = tokio::task::spawn_blocking(move || {
        let signer = key_path
            .as_deref()
            .map(load_signer)
            .transpose()
            .context("loading Nix signing key")?;
        let snapshot = store
            .as_deref()
            .map(StoreSnapshot::capture)
            .transpose()
            .context("capturing startup store paths")?;
        let source = socket
            .as_deref()
            .map_or(EventSource::Disabled, events::detect);
        Ok::<_, anyhow::Error>((signer, snapshot, source))
    })
    .await
    .context("daemon startup task")??;
    let otel = OtelHandle::new(config.otel.as_ref())?;

    let token = format!("{:032x}", rand::random::<u128>());
    let event_source = source.kind();
    let discovered = state::StateFile {
        port,
        token: token.clone(),
        pid: std::process::id(),
        event_source,
    };
    let state_file = config.state_file.clone();
    tokio::task::spawn_blocking(move || {
        state::reset_hook_failures(&state_file).context("resetting hook failure log")?;
        state::write_atomic(&state_file, &discovered).context("publishing daemon discovery state")
    })
    .await
    .context("daemon state publication task")??;

    let cache_info = Bytes::from(format!(
        "StoreDir: {STORE_DIR}\nWantMassQuery: 1\nPriority: {}\n",
        config.priority
    ));
    let (uploads, jobs) = UploadQueue::new(config.queue_capacity, passive_capture, writable);
    let (spool_dir, reclaimer) = SpoolDirectory::new(
        config.spool_dir.clone(),
        config.queue_capacity + config.encode_jobs + server::MAX_CONNECTIONS,
    );
    let (shutdown, _) = watch::channel(false);
    let daemon = Arc::new(Daemon {
        put_slots: Arc::new(Semaphore::new(config.encode_jobs)),
        config,
        backend,
        path_info,
        path_info_slot: Semaphore::new(1),
        cache_info,
        cache: server::Cache::default(),
        uploads,
        spools: SpoolMap::default(),
        spool_dir,
        signer,
        token: token.clone(),
        event_source,
        metrics: Arc::new(Metrics::default()),
        otel,
        shutdown: shutdown.clone(),
        read_denied: AtomicBool::new(false),
    });
    tracing::info!(
        port,
        cache_mode = %daemon.config.cache_mode,
        event_source = %daemon.event_source,
        "cache daemon ready"
    );
    let task = tokio::spawn(supervise(
        daemon, listener, jobs, snapshot, source, reclaimer,
    ));
    Ok(DaemonHandle {
        port,
        token,
        shutdown,
        task,
    })
}

async fn supervise(
    daemon: Arc<Daemon>,
    listener: TcpListener,
    jobs: mpsc::Receiver<Job>,
    snapshot: Option<StoreSnapshot>,
    source: EventSource,
    reclaimer: Reclaimer,
) -> anyhow::Result<()> {
    let state_file = daemon.config.state_file.clone();
    let token = daemon.token.clone();
    let (service, spools) = tokio::join!(
        service(daemon, listener, jobs, snapshot, source),
        reclaimer.run()
    );
    let remove = tokio::task::spawn_blocking(move || state::remove_owned(&state_file, &token))
        .await
        .context("daemon state removal task")?;
    service.context("serving local cache connections")?;
    spools.context("removing temporary NAR files")?;
    remove.context("removing daemon discovery state")?;
    Ok(())
}

async fn service(
    daemon: Arc<Daemon>,
    listener: TcpListener,
    jobs: mpsc::Receiver<Job>,
    snapshot: Option<StoreSnapshot>,
    source: EventSource,
) -> io::Result<()> {
    let (worker_stop, stopped) = watch::channel(false);
    let finish = async {
        stopping(&mut daemon.shutdown.subscribe()).await;
        daemon.request_shutdown();
        daemon.uploads.drain(Instant::now() + SHUTDOWN_DRAIN).await;
        worker_stop.send_replace(true);
    };
    let (http, (), (), (), (), (), ()) = tokio::join!(
        server::serve(&daemon, listener),
        upload::run(&daemon, jobs, stopped.clone()),
        daemon.uploads.capture(
            snapshot,
            &daemon.config.store_root,
            daemon.backend.as_deref(),
            stopped,
        ),
        events::run(source, &daemon.uploads, daemon.shutdown.subscribe()),
        daemon.spools.expire(daemon.shutdown.subscribe()),
        daemon.export_periodic_metrics(),
        finish,
    );
    if daemon.otel.enabled() {
        daemon.export_otel_metrics().await;
        daemon.otel.flush(OTEL_FLUSH_BUDGET).await;
    }
    http
}

async fn stopping(shutdown: &mut watch::Receiver<bool>) {
    let _ = shutdown.wait_for(|stopped| *stopped).await;
}

fn class_name(class: CacheClass) -> &'static str {
    match class {
        CacheClass::Durable => "durable",
        CacheClass::Passive => "passive",
    }
}

#[cfg(test)]
mod tests {
    use ed25519_dalek::SigningKey;

    #[test]
    fn derives_the_public_key_from_the_same_keypair_used_for_signing() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("signing-key");
        let key = SigningKey::from_bytes(&[7; 32]);
        let pair = data_encoding::BASE64.encode(&key.to_keypair_bytes());
        std::fs::write(&path, format!("cache-1:{pair}\n")).unwrap();
        let public = data_encoding::BASE64.encode(key.verifying_key().as_bytes());
        assert_eq!(
            super::signing_public_key(&path).unwrap(),
            format!("cache-1:{public}")
        );
    }
}
