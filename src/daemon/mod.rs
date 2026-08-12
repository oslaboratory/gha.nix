//! Localhost Nix binary-cache daemon bridging to the GHA cache service.
//!
//! Architecture (plan step 4): a hyper HTTP/1.1 server implements the Nix
//! binary-cache protocol plus a control API; an async pipeline encodes,
//! compresses, verifies, and uploads store paths as packed entries; JIT
//! enqueues arrive from the determinate-nixd SSE stream or the post-build
//! hook. Typed errors everywhere inside; `anyhow` appears only at the
//! [`run`] boundary.

pub mod config;
pub mod control;
pub mod counters;
pub mod events;
pub mod metrics;
pub mod pipeline;
pub mod selftest;
pub mod server;
pub mod spool;
pub mod state;
pub mod upstream;
pub mod uring;

use std::collections::HashMap;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::Context as _;
use ed25519_dalek::SigningKey;
use tokio::sync::{RwLock, mpsc, watch};

use crate::backend::{BackendError, CacheClass, CacheEntryClient, FoundEntry, RunnerEnv};
use crate::nar::StorePath;

use config::DaemonConfig;
use counters::{Counters, Outcome};
use events::EventSource;
use pipeline::{Job, PreparedUpload, StoreSnapshot};
use spool::SpoolState;
use state::StateFile;
use uring::{DataPath, UringStatus};

/// Refresh window for cached SAS URLs (GitHub-issued lifetimes are
/// undocumented; ~1 h observed, refreshed well before).
const SAS_FRESH: Duration = Duration::from_mins(45);

/// Queue depth between enqueue sources and the pipeline.
const QUEUE_DEPTH: usize = 1024;

/// Maximum distinct store-path hashes accepted during one daemon run. Once
/// full, new work fails explicitly rather than growing memory without bound.
const MAX_ACCEPTED_PATHS: usize = 1_000_000;
const STORE_DIR: &str = "/nix/store";

#[derive(Debug, Default)]
struct AcceptedPaths {
    classes: HashMap<String, CacheClass>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Acceptance {
    New,
    Duplicate,
    Full,
}

impl AcceptedPaths {
    fn accept(&mut self, hash_part: &str, class: CacheClass) -> Acceptance {
        match self.classes.get_mut(hash_part) {
            Some(accepted) if *accepted == CacheClass::Passive && class == CacheClass::Durable => {
                *accepted = CacheClass::Durable;
                return Acceptance::New;
            }
            Some(_) => return Acceptance::Duplicate,
            None => {}
        }
        if self.classes.len() >= MAX_ACCEPTED_PATHS {
            return Acceptance::Full;
        }
        self.classes.insert(hash_part.to_owned(), class);
        Acceptance::New
    }
}

/// Narinfo signing identity loaded from a
/// `nix-store --generate-binary-cache-key` secret key file.
pub struct Signer {
    /// Key name (the part before `:` in signatures).
    pub name: String,
    /// ed25519 signing key.
    pub key: SigningKey,
}

impl std::fmt::Debug for Signer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Signer")
            .field("name", &self.name)
            .finish_non_exhaustive()
    }
}

/// Shared daemon state: configuration, backend client, caches, counters.
#[derive(Debug)]
pub struct Daemon {
    /// Immutable runtime configuration.
    pub config: DaemonConfig,
    /// Resolved spool directory (created at construction).
    pub spool_dir: PathBuf,
    /// GHA cache service client stack.
    pub client: CacheEntryClient,
    /// Upstream cutoff prober.
    pub upstream: upstream::UpstreamCutoff,
    /// Outcome counters.
    pub counters: Counters,
    /// Runtime metrics served by `GET /api/metrics`. `Arc`: NAR stream
    /// forwarding tasks outlive the request-scoped daemon borrow.
    pub metrics: Arc<metrics::Metrics>,
    /// Producer side of the pipeline queue.
    pub queue: mpsc::Sender<Job>,
    /// Bounded cross-source dedup set; insertion happens before queueing.
    accepted: Mutex<AcceptedPaths>,
    /// Startup store snapshot, consumed exactly once by the final drain.
    pub(crate) passive_snapshot: Mutex<Option<StoreSnapshot>>,
    /// Bearer token for `/api/*` (published via the state file).
    pub token: String,
    /// Narinfo texts servable locally: uploaded this run or accepted via
    /// `PUT` (keeps references GET-able during `nix copy`).
    pub local_narinfos: RwLock<HashMap<String, String>>,
    /// Backend lookup hits keyed by hash part (SAS + packed header reuse
    /// between the narinfo and nar requests).
    pub found: RwLock<HashMap<String, Arc<FoundEntry>>>,
    /// Backend lookup misses (30 s TTL, see `server`).
    pub negative: RwLock<HashMap<String, Instant>>,
    /// Spooled `PUT /nar/...` bodies awaiting their narinfo.
    pub spool: SpoolState,
    /// Selected file-read path (`io_uring` or blocking fallback).
    pub data_path: DataPath,
    /// Probe outcome, for the startup banner and `/api/status` debugging.
    pub uring_status: UringStatus,
    /// Optional narinfo signer.
    pub signer: Option<Signer>,
    /// Ensures the write-denied warning fires once per run.
    pub write_denied_warned: AtomicBool,
}

impl Daemon {
    /// Build the daemon state and its pipeline queue.
    ///
    /// # Errors
    ///
    /// Failure to create the spool directory or to load the signing key.
    pub fn new(
        config: DaemonConfig,
        client: CacheEntryClient,
    ) -> io::Result<(Arc<Self>, mpsc::Receiver<Job>)> {
        let (data_path, uring_status) = DataPath::probe(config.uring_override);
        let signer = config.sign_key.as_deref().map(load_signer).transpose()?;
        let passive_snapshot =
            StoreSnapshot::capture_if_enabled(config.passive_cache, Path::new(STORE_DIR))?;
        let spool_dir = config.resolved_spool_dir();
        std::fs::create_dir_all(&spool_dir)?;
        let upstream = upstream::UpstreamCutoff::new(&config.upstream);
        let (queue, rx) = mpsc::channel(QUEUE_DEPTH);
        let daemon = Arc::new(Self {
            spool_dir,
            client,
            upstream,
            counters: Counters::default(),
            metrics: Arc::new(metrics::Metrics::default()),
            queue,
            accepted: Mutex::new(AcceptedPaths::default()),
            passive_snapshot: Mutex::new(passive_snapshot),
            token: state::generate_token(),
            local_narinfos: RwLock::new(HashMap::new()),
            found: RwLock::new(HashMap::new()),
            negative: RwLock::new(HashMap::new()),
            spool: SpoolState::default(),
            data_path,
            uring_status,
            signer,
            write_denied_warned: AtomicBool::new(false),
            config,
        });
        Ok((daemon, rx))
    }

    /// Enqueue automatically discovered built paths as durable entries.
    pub async fn enqueue_paths(&self, paths: Vec<StorePath>) -> usize {
        self.enqueue_paths_with_class(paths, CacheClass::Durable)
            .await
    }

    pub(crate) async fn enqueue_paths_with_class(
        &self,
        paths: Vec<StorePath>,
        class: CacheClass,
    ) -> usize {
        let mut accepted = Vec::with_capacity(paths.len());
        {
            let mut seen = self.accepted.lock().expect("accepted-path mutex poisoned");
            for path in paths {
                self.counters.enqueued(class);
                match seen.accept(path.hash_part(), class) {
                    Acceptance::New => accepted.push(path),
                    Acceptance::Duplicate => {
                        tracing::debug!(
                            path = path.as_str(),
                            ?class,
                            "duplicate enqueue; skipping"
                        );
                        self.counters.settle(class, Outcome::Duplicate);
                    }
                    Acceptance::Full => {
                        tracing::warn!(
                            path = path.as_str(),
                            limit = MAX_ACCEPTED_PATHS,
                            "accepted-path dedup set full; rejecting enqueue"
                        );
                        self.counters.settle(class, Outcome::Failed);
                    }
                }
            }
        }
        let n = accepted.len();
        if n == 0 {
            return 0;
        }
        let job = Job::Paths {
            paths: accepted,
            class,
            enqueued_at: Instant::now(),
        };
        if self.queue.send(job).await.is_err() {
            tracing::warn!(count = n, "upload queue closed; dropping enqueue");
            for _ in 0..n {
                self.counters.settle(class, Outcome::Failed);
            }
            return 0;
        }
        n
    }

    /// Enqueue a client-supplied prepared entry as durable.
    pub async fn enqueue_prepared(&self, prepared: PreparedUpload) {
        self.counters.enqueued(CacheClass::Durable);
        let acceptance = self
            .accepted
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .accept(&prepared.hash_part, CacheClass::Durable);
        if acceptance != Acceptance::New {
            let outcome = if acceptance == Acceptance::Duplicate {
                Outcome::Duplicate
            } else {
                Outcome::Failed
            };
            tracing::debug!(
                hash = %prepared.hash_part,
                ?acceptance,
                "prepared entry not accepted"
            );
            let _ = tokio::fs::remove_file(&prepared.file).await;
            self.counters.settle(CacheClass::Durable, outcome);
            return;
        }

        let file = prepared.file.clone();
        if self
            .queue
            .send(Job::Prepared(Box::new(prepared)))
            .await
            .is_err()
        {
            tracing::warn!("upload queue closed; dropping prepared entry");
            let _ = tokio::fs::remove_file(&file).await;
            self.counters.settle(CacheClass::Durable, Outcome::Failed);
        }
    }

    /// Backend lookup with SAS-freshness caching: reuses a cached
    /// [`FoundEntry`] younger than `SAS_FRESH`, otherwise refreshes it.
    ///
    /// # Errors
    ///
    /// Propagates [`BackendError`] from the underlying lookup.
    pub async fn lookup_found(&self, hash: &str) -> Result<Option<Arc<FoundEntry>>, BackendError> {
        if let Some(entry) = self.found.read().await.get(hash)
            && entry.fetched_at.elapsed() < SAS_FRESH
        {
            return Ok(Some(Arc::clone(entry)));
        }
        self.metrics.twirp_lookup();
        match self.client.lookup(hash).await {
            Ok(Some(entry)) => {
                let entry = Arc::new(entry);
                self.found
                    .write()
                    .await
                    .insert(hash.to_owned(), Arc::clone(&entry));
                Ok(Some(entry))
            }
            Ok(None) => {
                self.found.write().await.remove(hash);
                Ok(None)
            }
            Err(e) => {
                self.metrics.twirp_failure(&e);
                Err(e)
            }
        }
    }
}

/// Parse a `nix-store --generate-binary-cache-key` secret key file:
/// `name:base64(64-byte libsodium ed25519 secret key)`.
///
/// # Errors
///
/// `InvalidData` on any shape violation; I/O errors reading the file.
pub fn load_signer(path: &Path) -> io::Result<Signer> {
    let invalid = |msg: String| io::Error::new(io::ErrorKind::InvalidData, msg);
    let raw = std::fs::read_to_string(path)?;
    let (name, b64) = raw
        .trim()
        .split_once(':')
        .ok_or_else(|| invalid("signing key must be 'name:base64'".to_owned()))?;
    let bytes = data_encoding::BASE64
        .decode(b64.as_bytes())
        .map_err(|e| invalid(format!("signing key base64: {e}")))?;
    let keypair: [u8; 64] = bytes.try_into().map_err(|_| {
        invalid("signing key must decode to 64 bytes (libsodium secret key)".to_owned())
    })?;
    let key = SigningKey::from_keypair_bytes(&keypair)
        .map_err(|e| invalid(format!("signing key rejected: {e}")))?;
    Ok(Signer {
        name: name.to_owned(),
        key,
    })
}

/// Daemon entry point: runtime, tracing, state file, serve until SIGTERM.
///
/// # Errors
///
/// Startup failures only (credentials, bind, state file, signing key);
/// per-path and per-request failures never propagate here.
pub fn run(config: DaemonConfig) -> anyhow::Result<()> {
    let log_level = config.log_level;
    init_tracing(log_level);
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .context("building tokio runtime")?;
    runtime.block_on(async_main(config))
}

/// Install the global tracing subscriber.
///
/// Filter precedence, highest first (also documented at the `--log-level`
/// flag):
///
/// 1. an explicit `--log-level` flag (`GHA_NIX_CACHE_LOG_LEVEL`), forwarded
///    here as `level`;
/// 2. `RUST_LOG`, full `EnvFilter` syntax;
/// 3. `RUNNER_DEBUG=1` (GitHub Actions debug mode) -> `debug`;
/// 4. `info`.
fn init_tracing(level: Option<config::LogLevel>) {
    use tracing_subscriber::EnvFilter;
    let filter = level.map_or_else(
        || {
            EnvFilter::try_from_default_env().unwrap_or_else(|_| {
                if runner_debug() {
                    EnvFilter::new("debug")
                } else {
                    EnvFilter::new("info")
                }
            })
        },
        |level| EnvFilter::new(level.as_str()),
    );
    // try_init: embedding contexts (tests) may already own a subscriber.
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .compact()
        .with_writer(std::io::stderr)
        .try_init();
}

/// GitHub Actions debug mode: the runner sets `RUNNER_DEBUG=1` when re-run
/// with debug logging or when `ACTIONS_RUNNER_DEBUG` is a repo secret.
fn runner_debug() -> bool {
    std::env::var("RUNNER_DEBUG").is_ok_and(|v| v.trim() == "1")
}

async fn async_main(config: DaemonConfig) -> anyhow::Result<()> {
    let env = RunnerEnv::from_env().context("reading cache service credentials")?;
    let client = CacheEntryClient::new(&env).context("building cache service client")?;
    let (daemon, queue_rx) = Daemon::new(config, client).context("building daemon state")?;

    let listener = tokio::net::TcpListener::bind(daemon.config.listen)
        .await
        .with_context(|| format!("binding {}", daemon.config.listen))?;
    let addr = listener.local_addr().context("reading bound address")?;

    state::write_atomic(
        &daemon.config.state_file,
        &StateFile {
            port: addr.port(),
            token: daemon.token.clone(),
            pid: std::process::id(),
        },
    )
    .with_context(|| {
        format!(
            "writing state file {} (its parent directory must already exist)",
            daemon.config.state_file.display()
        )
    })?;

    let source = events::detect();
    if let EventSource::DeterminateEvents(socket) = &source {
        tokio::spawn(events::run_sse(socket.clone(), Arc::clone(&daemon)));
    }

    tracing::info!(
        listen = %addr,
        event_source = %source,
        io_uring = %daemon.uring_status,
        zstd_level = daemon.config.zstd_level,
        upstream = %daemon.config.upstream,
        priority = daemon.config.priority,
        "gha-nix-cache daemon ready"
    );

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    tokio::spawn(pipeline::run(Arc::clone(&daemon), queue_rx));
    let server_task = tokio::spawn(server::serve(Arc::clone(&daemon), listener, shutdown_rx));

    wait_for_signal().await;
    tracing::info!("shutdown signal received");
    let _ = shutdown_tx.send(true);
    let snap = pipeline::drain(&daemon, Duration::from_secs(10)).await;
    tracing::info!(
        uploaded = snap.uploaded,
        already_present = snap.already_present,
        failed = snap.failed,
        pending = snap.pending,
        "final drain before exit"
    );
    server_task.abort();
    Ok(())
}

async fn wait_for_signal() {
    let mut sigterm = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        .expect("installing SIGTERM handler");
    tokio::select! {
        _ = sigterm.recv() => {}
        _ = tokio::signal::ctrl_c() => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::Signer as _;

    #[test]
    fn acceptance_promotes_passive_to_durable_and_never_demotes() {
        let mut accepted = AcceptedPaths::default();
        let hash = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        assert_eq!(accepted.accept(hash, CacheClass::Passive), Acceptance::New);
        assert_eq!(accepted.accept(hash, CacheClass::Durable), Acceptance::New);
        assert_eq!(
            accepted.accept(hash, CacheClass::Passive),
            Acceptance::Duplicate
        );
        assert_eq!(
            accepted.accept(hash, CacheClass::Durable),
            Acceptance::Duplicate
        );
    }

    #[test]
    fn signer_file_roundtrips_through_nix_store_key_format() {
        // Build a deterministic 64-byte libsodium-style secret key
        // (seed || public key), encode it the way
        // `nix-store --generate-binary-cache-key` does, and load it.
        let seed = [7_u8; 32];
        let key = SigningKey::from_bytes(&seed);
        let mut keypair = Vec::with_capacity(64);
        keypair.extend_from_slice(&seed);
        keypair.extend_from_slice(key.verifying_key().as_bytes());
        let encoded = format!("test-key-1:{}", data_encoding::BASE64.encode(&keypair));

        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock after epoch")
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "gha-nix-cache-signer-{}-{nanos}",
            std::process::id()
        ));
        std::fs::write(&path, format!("{encoded}\n")).unwrap();

        let signer = load_signer(&path).unwrap();
        assert_eq!(signer.name, "test-key-1");
        let sig = signer.key.sign(b"fingerprint");
        key.verifying_key()
            .verify_strict(b"fingerprint", &sig)
            .unwrap();
        std::fs::remove_file(&path).unwrap();
    }

    #[test]
    fn malformed_signer_files_are_invalid_data() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock after epoch")
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "gha-nix-cache-badsigner-{}-{nanos}",
            std::process::id()
        ));
        for content in ["no-colon", "name:%%%", "name:AAAA"] {
            std::fs::write(&path, content).unwrap();
            let err = load_signer(&path).unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::InvalidData, "content: {content}");
        }
        std::fs::remove_file(&path).unwrap();
    }
}
