//! Admission, preparation, and settlement of durable and passive uploads.

use std::collections::HashMap;
use std::ops::ControlFlow;
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::sync::{Notify, OwnedSemaphorePermit, Semaphore, mpsc, watch};
use tokio::task::JoinSet;
use tokio::time::{Instant, sleep_until, timeout_at};

use crate::backend::retry::{DEFAULT_COOLDOWN, lock_or_recover};
use crate::backend::{BackendError, CacheClass, GhaBackend, UploadOutcome, UploadRequest};
use crate::nar::{Compression, NarInfo, NarInfoError, StoreHash, StorePath, StoreSnapshot};
use crate::otel::model::{KeyValue, LogRecord, Severity, SpanKind, SpanStatus, StartedSpan};
use crate::otel::{OtelHandle, TraceContext};

use super::counters::{Counters, Outcome};
use super::path_info::{PATH_INFO_BATCH, PathInfo};
use super::report::TierReport;
use super::spool::{self, SpoolFile, SpoolReservation, SpooledNar};
use super::{Daemon, class_name, stopping};

// Cover up to a full store scan without retaining an unbounded run history.
const MAX_TRACKED_HASHES: usize = 1_000_000;
const MAX_DEFERRALS: u32 = 32;
const MAX_DEFER_WINDOW: Duration = Duration::from_mins(15);
const DELTA_LOOKUP_CONCURRENCY: usize = 16;
type ReplayKey = [u8; 32];

#[derive(Clone, Copy)]
struct DurableReceipt {
    replay: Option<ReplayKey>,
}

#[derive(Default)]
struct PathProgress {
    durable: Option<DurableReceipt>,
    passive: bool,
    known_present: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Capture {
    Disabled,
    Waiting,
    Requested,
    Finished,
}

struct Admission {
    paths: HashMap<StoreHash, PathProgress>,
    counters: Counters,
    capture: Capture,
    known_present_full: bool,
    closing: bool,
    write_denied: bool,
}

impl Admission {
    fn drained(&self) -> bool {
        matches!(self.capture, Capture::Disabled | Capture::Finished)
            && !self.counters.has_pending()
    }

    fn check(
        &self,
        class: CacheClass,
        hash: StoreHash,
        replay: Option<ReplayKey>,
    ) -> Result<bool, QueueError> {
        if class == CacheClass::Durable && self.closing {
            return Err(QueueError::Closed);
        }
        if class == CacheClass::Passive && self.known_present_full {
            return Err(QueueError::TrackingLimit);
        }
        match self.paths.get(&hash) {
            Some(progress) if class == CacheClass::Passive => {
                Ok(!progress.known_present && progress.durable.is_none() && !progress.passive)
            }
            Some(progress) => match progress.durable {
                Some(DurableReceipt {
                    replay: Some(existing),
                }) if replay.is_some_and(|submitted| submitted != existing) => {
                    Err(QueueError::Conflict)
                }
                Some(_) => Ok(false),
                None => Ok(true),
            },
            None if self.paths.len() == MAX_TRACKED_HASHES => Err(QueueError::TrackingLimit),
            None => Ok(true),
        }
    }
}

struct Ledger {
    admission: Mutex<Admission>,
    changed: Notify,
}

pub(super) struct Ticket {
    ledger: Arc<Ledger>,
    hash: StoreHash,
    class: CacheClass,
    outcome: Outcome,
    enqueued_at: Instant,
    parent: Option<TraceContext>,
    _capacity: OwnedSemaphorePermit,
}

impl Ticket {
    fn finish(mut self, outcome: Outcome) {
        self.outcome = outcome;
    }

    fn passive_superseded(&self) -> bool {
        if self.class != CacheClass::Passive {
            return false;
        }
        let book = lock_or_recover(&self.ledger.admission);
        book.known_present_full
            || book
                .paths
                .get(&self.hash)
                .is_some_and(|progress| progress.known_present || progress.durable.is_some())
    }
}

impl Drop for Ticket {
    fn drop(&mut self) {
        {
            let mut book = lock_or_recover(&self.ledger.admission);
            book.counters.settle(self.class, self.outcome);
            if matches!(self.outcome, Outcome::Failed | Outcome::Skipped)
                && let Some(progress) = book.paths.get_mut(&self.hash)
            {
                match self.class {
                    CacheClass::Durable => progress.durable = None,
                    CacheClass::Passive => progress.passive = false,
                }
                if progress.durable.is_none() && !progress.passive && !progress.known_present {
                    book.paths.remove(&self.hash);
                }
            }
        }
        self.ledger.changed.notify_waiters();
    }
}

pub(super) struct PreparedUpload {
    pub(super) narinfo: NarInfo,
    pub(super) file: SpoolFile,
}

impl PreparedUpload {
    fn from_store(
        path: StorePath,
        hash: StoreHash,
        info: PathInfo,
        nar: SpooledNar,
    ) -> Result<Self, NarInfoError> {
        let mut narinfo = NarInfo::new(
            path.into(),
            nar_url(hash),
            Compression::Zstd,
            info.nar_hash,
            info.nar_size,
        );
        narinfo.file_hash = Some(format!("sha256:{}", nar.zstd_hash));
        narinfo.file_size = Some(nar.file.byte_len());
        narinfo.references = info.references;
        narinfo.deriver = info.deriver;
        narinfo.sigs = info.signatures;
        narinfo.ca = info.ca;
        narinfo.set_provenance(info.provenance)?;
        Ok(Self {
            narinfo,
            file: nar.file,
        })
    }
}

pub(super) enum Job {
    Path(StorePath, Ticket),
    Prepared(Box<PreparedUpload>, Ticket),
}

#[derive(Debug, thiserror::Error)]
pub(super) enum QueueError {
    #[error("upload admission has closed")]
    Closed,
    #[error("cache write access is disabled")]
    ReadOnly,
    #[error("store hash tracking limit reached")]
    TrackingLimit,
    #[error("a different upload already owns this store path")]
    Conflict,
}

pub(super) enum PutError<E> {
    Queue(QueueError),
    Prepare(E),
}

pub(super) struct UploadQueue {
    tx: mpsc::Sender<Job>,
    capacity: Arc<Semaphore>,
    ledger: Arc<Ledger>,
    capture_requested: Notify,
    write_denied: AtomicBool,
}

impl UploadQueue {
    pub(super) fn new(
        capacity: usize,
        passive_capture: bool,
        writable: bool,
    ) -> (Self, mpsc::Receiver<Job>) {
        let (tx, rx) = mpsc::channel(capacity);
        let admission = Admission {
            paths: HashMap::new(),
            counters: Counters::default(),
            capture: if passive_capture && writable {
                Capture::Waiting
            } else {
                Capture::Disabled
            },
            known_present_full: false,
            closing: false,
            write_denied: !writable,
        };
        let queue = Self {
            tx,
            capacity: Arc::new(Semaphore::new(capacity)),
            ledger: Arc::new(Ledger {
                admission: Mutex::new(admission),
                changed: Notify::new(),
            }),
            capture_requested: Notify::new(),
            write_denied: AtomicBool::new(!writable),
        };
        (queue, rx)
    }

    pub(super) fn is_write_denied(&self) -> bool {
        self.write_denied.load(Relaxed)
    }

    /// Latch read-only mode after a cache write denial. Returns `true` only on
    /// the first transition from writable to read-only.
    pub(super) fn latch_write_denied(&self) -> bool {
        let first = !self.write_denied.swap(true, Relaxed);
        {
            let mut book = lock_or_recover(&self.ledger.admission);
            book.write_denied = true;
            if book.capture == Capture::Waiting {
                book.capture = Capture::Disabled;
            }
        }
        self.ledger.changed.notify_waiters();
        first
    }

    pub(super) async fn enqueue_paths(
        &self,
        paths: Vec<StorePath>,
        parent: Option<TraceContext>,
    ) -> Result<usize, QueueError> {
        if self.is_write_denied() {
            if !paths.is_empty() {
                lock_or_recover(&self.ledger.admission)
                    .counters
                    .record_skipped(CacheClass::Durable, paths.len() as u64);
            }
            return Ok(0);
        }
        let mut queued = 0;
        for path in paths {
            queued += usize::from(self.enqueue_path(path, CacheClass::Durable, parent).await?);
        }
        Ok(queued)
    }

    async fn enqueue_path(
        &self,
        path: StorePath,
        class: CacheClass,
        parent: Option<TraceContext>,
    ) -> Result<bool, QueueError> {
        let hash = path.hash();
        {
            let mut book = lock_or_recover(&self.ledger.admission);
            if book.write_denied {
                if class == CacheClass::Durable {
                    book.counters.record_skipped(class, 1);
                }
                return Ok(false);
            }
            if !book.check(class, hash, None)? {
                return Ok(false);
            }
        }
        let (permit, capacity) = self.reserve().await?;
        let mut book = lock_or_recover(&self.ledger.admission);
        if book.write_denied {
            if class == CacheClass::Durable {
                book.counters.record_skipped(class, 1);
            }
            return Ok(false);
        }
        if !book.check(class, hash, None)? {
            return Ok(false);
        }
        let ticket = self.accept(&mut book, hash, class, None, capacity, parent);
        drop(book);
        permit.send(Job::Path(path, ticket));
        Ok(true)
    }

    pub(super) async fn enqueue_prepared<E>(
        &self,
        hash: StoreHash,
        replay: ReplayKey,
        parent: Option<TraceContext>,
        prepare: impl FnOnce() -> Result<PreparedUpload, E>,
    ) -> Result<bool, PutError<E>> {
        let class = CacheClass::Durable;
        let replay = Some(replay);
        {
            let book = lock_or_recover(&self.ledger.admission);
            if book.write_denied {
                return Err(PutError::Queue(QueueError::ReadOnly));
            }
            if !book.check(class, hash, replay).map_err(PutError::Queue)? {
                return Ok(false);
            }
        }
        let (permit, capacity) = self.reserve().await.map_err(PutError::Queue)?;
        let mut book = lock_or_recover(&self.ledger.admission);
        if book.write_denied {
            return Err(PutError::Queue(QueueError::ReadOnly));
        }
        if !book.check(class, hash, replay).map_err(PutError::Queue)? {
            return Ok(false);
        }
        // Pair the spool and accept its receipt in one synchronous transaction.
        let prepared = prepare().map_err(PutError::Prepare)?;
        let ticket = self.accept(&mut book, hash, class, replay, capacity, parent);
        drop(book);
        permit.send(Job::Prepared(Box::new(prepared), ticket));
        Ok(true)
    }
    async fn reserve(&self) -> Result<(mpsc::Permit<'_, Job>, OwnedSemaphorePermit), QueueError> {
        let permit = self.tx.reserve().await.map_err(|_| QueueError::Closed)?;
        // Channel capacity alone does not bound workers waiting on the write gate.
        let capacity = Arc::clone(&self.capacity)
            .acquire_owned()
            .await
            .map_err(|_| QueueError::Closed)?;
        Ok((permit, capacity))
    }

    fn accept(
        &self,
        book: &mut Admission,
        hash: StoreHash,
        class: CacheClass,
        replay: Option<ReplayKey>,
        capacity: OwnedSemaphorePermit,
        parent: Option<TraceContext>,
    ) -> Ticket {
        let progress = book.paths.entry(hash).or_default();
        match class {
            CacheClass::Durable => progress.durable = Some(DurableReceipt { replay }),
            CacheClass::Passive => progress.passive = true,
        }
        book.counters.enqueue(class);
        Ticket {
            ledger: Arc::clone(&self.ledger),
            hash,
            class,
            outcome: Outcome::Failed,
            enqueued_at: Instant::now(),
            parent,
            _capacity: capacity,
        }
    }

    pub(super) fn record_served(&self, hash: StoreHash) {
        let mut book = lock_or_recover(&self.ledger.admission);
        if book.capture == Capture::Disabled || book.known_present_full {
            return;
        }
        if book.paths.len() == MAX_TRACKED_HASHES && !book.paths.contains_key(&hash) {
            // Do not classify a delta as new once we can no longer track served hashes.
            book.known_present_full = true;
            book.counters.capture_failed();
            tracing::warn!("store hash tracking limit reached; stopping passive capture");
            return;
        }
        book.paths.entry(hash).or_default().known_present = true;
    }

    pub(super) fn close_admission(&self) {
        lock_or_recover(&self.ledger.admission).closing = true;
    }

    pub(super) fn snapshot(&self) -> (TierReport, TierReport, bool) {
        let book = lock_or_recover(&self.ledger.admission);
        let (durable, passive) = book.counters.snapshot();
        (durable, passive, book.drained())
    }

    pub(super) async fn drain(&self, deadline: Instant) {
        {
            let mut book = lock_or_recover(&self.ledger.admission);
            if book.capture == Capture::Waiting {
                book.capture = Capture::Requested;
                self.capture_requested.notify_one();
            }
        }
        let drained = async {
            loop {
                let changed = self.ledger.changed.notified();
                if lock_or_recover(&self.ledger.admission).drained() {
                    break;
                }
                changed.await;
            }
        };
        // A caller timing out does not cancel work that has already been accepted.
        let _ = timeout_at(deadline, drained).await;
    }

    pub(super) async fn capture(
        &self,
        snapshot: Option<StoreSnapshot>,
        root: &std::path::Path,
        backend: Option<&Arc<GhaBackend>>,
        mut stop: watch::Receiver<bool>,
    ) {
        let (Some(snapshot), Some(backend)) = (snapshot, backend) else {
            return;
        };
        tokio::select! {
            () = stopping(&mut stop) => return,
            () = self.capture_requested.notified() => {}
        }
        if self.is_write_denied() {
            lock_or_recover(&self.ledger.admission).capture = Capture::Finished;
            self.ledger.changed.notify_waiters();
            return;
        }
        let root = root.to_owned();
        let result = tokio::task::spawn_blocking(move || snapshot.delta(&root)).await;
        let failed = match result {
            Ok(Ok(paths)) => self.enqueue_delta(paths, backend, &mut stop).await,
            Ok(Err(error)) => {
                tracing::warn!(%error, "passive store scan failed");
                true
            }
            Err(error) => {
                tracing::warn!(%error, "passive store scan task failed");
                true
            }
        };
        {
            let mut book = lock_or_recover(&self.ledger.admission);
            if failed && !book.known_present_full {
                book.counters.capture_failed();
            }
            book.capture = Capture::Finished;
        }
        self.ledger.changed.notify_waiters();
    }

    async fn enqueue_delta(
        &self,
        paths: Vec<StorePath>,
        backend: &Arc<GhaBackend>,
        stop: &mut watch::Receiver<bool>,
    ) -> bool {
        let mut candidates = Vec::new();
        for path in paths
            .into_iter()
            .filter(|path| path.name().strip_suffix(".drv").is_none())
        {
            if self.is_write_denied() {
                return false;
            }
            let hash = path.hash();
            match lock_or_recover(&self.ledger.admission).check(CacheClass::Passive, hash, None) {
                Ok(true) => candidates.push(path),
                Ok(false) => {}
                Err(error) => {
                    tracing::warn!(%hash, %error, "passive store delta admission stopped");
                    return true;
                }
            }
        }
        let mut iter = candidates.into_iter();
        let mut checks = JoinSet::new();
        for path in iter.by_ref().take(DELTA_LOOKUP_CONCURRENCY) {
            spawn_delta_check(&mut checks, backend, path);
        }
        while !checks.is_empty() {
            let completed = tokio::select! {
                biased;
                () = stopping(stop) => {
                    checks.shutdown().await;
                    return true;
                }
                completed = checks.join_next() => completed,
            };
            let Some(completed) = completed else { break };
            let (path, exists) = match completed {
                Ok(result) => result,
                Err(error) => {
                    tracing::warn!(%error, "passive delta lookup task failed");
                    checks.shutdown().await;
                    return true;
                }
            };
            if let Some(next) = iter.next() {
                spawn_delta_check(&mut checks, backend, next);
            }
            let hash = path.hash();
            match exists {
                Ok(true) => {}
                Ok(false) => {
                    let enqueue = tokio::select! {
                        biased;
                        () = stopping(stop) => {
                            checks.shutdown().await;
                            return true;
                        }
                        result = self.enqueue_path(path, CacheClass::Passive, None) => result,
                    };
                    if let Err(error) = enqueue {
                        tracing::warn!(%hash, %error, "passive store delta admission stopped");
                        checks.shutdown().await;
                        return true;
                    }
                }
                Err(error) => {
                    tracing::warn!(%hash, %error, "passive store delta admission stopped");
                    checks.shutdown().await;
                    return true;
                }
            }
        }
        false
    }
}

fn spawn_delta_check(
    checks: &mut JoinSet<(StorePath, Result<bool, BackendError>)>,
    backend: &Arc<GhaBackend>,
    path: StorePath,
) {
    let backend = Arc::clone(backend);
    checks.spawn(async move {
        let hash = path.hash();
        let exists = backend.exists(hash).await;
        (path, exists)
    });
}

struct Slots {
    encode_sem: Arc<Semaphore>,
    upload_sem: Arc<Semaphore>,
}

struct PathJob {
    path: StorePath,
    info: PathInfo,
    ticket: Ticket,
}

enum Finished {
    Metadata(Vec<PathJob>),
    Upload,
}

pub(super) async fn run(
    daemon: &Arc<Daemon>,
    mut rx: mpsc::Receiver<Job>,
    mut stop: watch::Receiver<bool>,
) {
    let slots = Arc::new(Slots {
        encode_sem: Arc::new(Semaphore::new(daemon.config.encode_jobs)),
        upload_sem: Arc::new(Semaphore::new(daemon.config.upload_jobs)),
    });
    let mut workers = JoinSet::new();
    let mut batch = Vec::with_capacity(PATH_INFO_BATCH);
    loop {
        tokio::select! {
            biased;
            () = stopping(&mut stop) => break,
            completed = workers.join_next(), if !workers.is_empty() => {
                match completed {
                    Some(Ok(Finished::Metadata(jobs))) => {
                        for job in jobs {
                            spawn_path(&mut workers, daemon, &slots, job, stop.clone());
                        }
                    }
                    Some(Err(error)) => tracing::warn!(%error, "upload worker failed"),
                    Some(Ok(Finished::Upload)) | None => {}
                }
            }
            count = rx.recv_many(&mut batch, PATH_INFO_BATCH) => {
                if count == 0 {
                    break;
                }
                dispatch(&mut workers, daemon, &slots, &mut batch, &stop);
            }
        }
    }
    drop(rx);
    while let Some(completed) = workers.join_next().await {
        if let Err(error) = completed {
            tracing::warn!(%error, "upload worker failed during shutdown");
        }
    }
}

fn dispatch(
    workers: &mut JoinSet<Finished>,
    daemon: &Arc<Daemon>,
    slots: &Arc<Slots>,
    batch: &mut Vec<Job>,
    stop: &watch::Receiver<bool>,
) {
    let count = batch.len();
    let mut paths = Vec::new();
    let mut tickets = Vec::new();
    for job in batch.drain(..) {
        match job {
            Job::Path(path, ticket) => {
                if paths.is_empty() {
                    paths.reserve(count);
                    tickets.reserve(count);
                }
                paths.push(path);
                tickets.push(ticket);
            }
            Job::Prepared(prepared, ticket) => {
                let daemon = Arc::clone(daemon);
                let slots = Arc::clone(slots);
                let stop = stop.clone();
                workers.spawn(async move {
                    let name = prepared
                        .narinfo
                        .store_path
                        .split_once('-')
                        .map_or("", |(_, name)| name);
                    let mut trace = UploadTrace::start(&daemon.otel, &ticket, name);
                    let outcome = upload_prepared(
                        &daemon,
                        &slots,
                        *prepared,
                        &ticket,
                        stop,
                        QueueWait::UntilUpload,
                        trace.as_mut(),
                    )
                    .await;
                    settle(ticket, outcome, trace);
                    Finished::Upload
                });
            }
        }
    }
    if !paths.is_empty() {
        workers.spawn(resolve_batch_path_info(
            Arc::clone(daemon),
            paths,
            tickets,
            stop.clone(),
        ));
    }
}

async fn resolve_batch_path_info(
    daemon: Arc<Daemon>,
    paths: Vec<StorePath>,
    tickets: Vec<Ticket>,
    mut stop: watch::Receiver<bool>,
) -> Finished {
    if daemon.uploads.is_write_denied() {
        for ticket in tickets {
            ticket.finish(Outcome::Skipped);
        }
        return Finished::Upload;
    }
    let parent = daemon.otel.job_context().map(|job| {
        let first = tickets[0].parent.unwrap_or(job);
        if tickets
            .iter()
            .all(|ticket| ticket.parent.unwrap_or(job) == first)
        {
            first
        } else {
            job
        }
    });
    let span = parent.and_then(StartedSpan::child);
    let result = tokio::select! {
        biased;
        () = stopping(&mut stop) => None,
        result = daemon.query_paths(&paths) => Some(result),
    };
    let context = span.as_ref().map(|span| span.context).or(parent);
    if let Some(span) = span {
        let succeeded = matches!(&result, Some(Ok(_)));
        daemon.otel.record_span(span.finish(
            "cache.upload.batch_path_info",
            SpanKind::Internal,
            if succeeded {
                SpanStatus::Ok
            } else {
                SpanStatus::Error
            },
            vec![
                KeyValue::integer("cache.upload.paths", paths.len() as u64),
                KeyValue::text(
                    "cache.upload.outcome",
                    if succeeded { "ok" } else { "failed" },
                ),
            ],
        ));
    }
    match result {
        Some(Ok(mut records)) => {
            let mut jobs = Vec::with_capacity(records.len().min(paths.len()));
            for (path, ticket) in paths.into_iter().zip(tickets) {
                if let Some(info) = records.remove(&path) {
                    jobs.push(PathJob { path, info, ticket });
                } else {
                    tracing::warn!(
                        hash = %ticket.hash,
                        "nix path-info omitted upload metadata"
                    );
                    let trace = UploadTrace::start(&daemon.otel, &ticket, path.name());
                    upload_log(
                        trace.as_ref(),
                        Severity::Warn,
                        "Nix path-info omitted upload metadata",
                    );
                }
            }
            Finished::Metadata(jobs)
        }
        Some(Err(error)) => {
            tracing::warn!(%error, "nix path-info batch failed");
            if let Some(context) = context {
                daemon.otel.record_log(LogRecord::new(
                    context,
                    Severity::Error,
                    "Nix path-info batch failed",
                    Vec::new(),
                ));
            }
            Finished::Upload
        }
        None => Finished::Upload,
    }
}

fn spawn_path(
    workers: &mut JoinSet<Finished>,
    daemon: &Arc<Daemon>,
    slots: &Arc<Slots>,
    job: PathJob,
    stop: watch::Receiver<bool>,
) {
    let daemon = Arc::clone(daemon);
    let slots = Arc::clone(slots);
    workers.spawn(async move {
        upload_path(&daemon, &slots, job, stop).await;
        Finished::Upload
    });
}

async fn upload_path(
    daemon: &Daemon,
    slots: &Slots,
    job: PathJob,
    mut stop: watch::Receiver<bool>,
) {
    let PathJob { path, info, ticket } = job;
    let mut trace = UploadTrace::start(&daemon.otel, &ticket, path.name());
    if daemon.uploads.is_write_denied() || ticket.passive_superseded() {
        settle(ticket, Outcome::Skipped, trace);
        return;
    }
    let expected_raw_bytes = info.nar_size;
    let Some((permit, reservation)) =
        reserve_encoding(daemon, slots, expected_raw_bytes, &mut stop).await
    else {
        tracing::warn!(hash = %ticket.hash, "NAR encoding did not obtain capacity");
        upload_log(
            trace.as_ref(),
            Severity::Warn,
            "NAR encoding did not obtain capacity",
        );
        return;
    };
    if daemon.uploads.is_write_denied() || ticket.passive_superseded() {
        settle(ticket, Outcome::Skipped, trace);
        return;
    }
    daemon.metrics.started_job(ticket.enqueued_at.elapsed());
    let source = daemon.config.store_root.join(path.basename());
    let hash = ticket.hash;
    let encode_stop = stop.clone();
    let result = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        spool::encode_store_path(
            reservation,
            hash.as_str(),
            &source,
            expected_raw_bytes,
            &encode_stop,
        )
    })
    .await;
    let nar = match result {
        Ok(Ok(nar)) => nar,
        Ok(Err(error)) => {
            tracing::warn!(%hash, %error, "NAR encoding failed");
            upload_log(trace.as_ref(), Severity::Error, "NAR encoding failed");
            return;
        }
        Err(error) => {
            tracing::warn!(%hash, %error, "NAR encoder task failed");
            upload_log(trace.as_ref(), Severity::Error, "NAR encoder task failed");
            return;
        }
    };
    if let Some(trace) = &mut trace {
        trace.raw_bytes = nar.raw_len;
        trace.zstd_bytes = nar.file.byte_len();
    }
    if info.nar_hash.strip_prefix("sha256:") != Some(nar.raw_hash.as_str())
        || info.nar_size != nar.raw_len
    {
        tracing::warn!(%hash, "encoded NAR does not match nix path-info");
        upload_log(
            trace.as_ref(),
            Severity::Error,
            "encoded NAR does not match Nix path-info",
        );
        return;
    }
    let prepared = match PreparedUpload::from_store(path, hash, info, nar) {
        Ok(prepared) => prepared,
        Err(error) => {
            tracing::warn!(%hash, %error, "cannot render local NAR provenance");
            upload_log(
                trace.as_ref(),
                Severity::Error,
                "invalid local NAR provenance",
            );
            return;
        }
    };
    let outcome = upload_prepared(
        daemon,
        slots,
        prepared,
        &ticket,
        stop,
        QueueWait::RecordedAtEncode,
        trace.as_mut(),
    )
    .await;
    settle(ticket, outcome, trace);
}

async fn reserve_encoding(
    daemon: &Daemon,
    slots: &Slots,
    expected_raw_bytes: u64,
    stop: &mut watch::Receiver<bool>,
) -> Option<(OwnedSemaphorePermit, SpoolReservation)> {
    let backend = daemon.backend.as_deref()?;
    let mut defer_deadline = None;
    let permit = writable_slot(backend, &slots.encode_sem, &mut defer_deadline, stop).await?;
    let deadline = Instant::now() + MAX_DEFER_WINDOW;
    let reservation = tokio::select! {
        biased;
        () = stopping(stop) => return None,
        result = timeout_at(deadline, daemon.spool_dir.reserve_for_raw(expected_raw_bytes)) => {
            result.ok().flatten()?
        }
    };
    Some((permit, reservation))
}

pub(super) fn nar_url(hash: StoreHash) -> String {
    format!("nar/{hash}.nar.zst")
}

enum QueueWait {
    UntilUpload,
    RecordedAtEncode,
}

async fn upload_prepared(
    daemon: &Daemon,
    slots: &Slots,
    mut prepared: PreparedUpload,
    ticket: &Ticket,
    mut stop: watch::Receiver<bool>,
    queue_wait: QueueWait,
    mut trace: Option<&mut UploadTrace<'_>>,
) -> Outcome {
    let Some(backend) = daemon.backend.as_deref() else {
        return Outcome::Skipped;
    };
    if daemon.uploads.is_write_denied() {
        return Outcome::Skipped;
    }
    let hash = ticket.hash;
    if let Some(signer) = &daemon.signer {
        signer.sign(&mut prepared.narinfo);
    }
    let request = UploadRequest {
        narinfo: prepared.narinfo,
        hash,
        class: ticket.class,
        zstd_len: prepared.file.byte_len(),
        payload: prepared.file.to_upload_payload(),
    };
    if let Some(trace) = trace.as_deref_mut() {
        trace.raw_bytes = request.narinfo.nar_size;
        trace.zstd_bytes = request.zstd_len;
    }
    let mut deferrals = 0_u32;
    let mut defer_deadline = None;
    loop {
        if daemon.uploads.is_write_denied() {
            return Outcome::Skipped;
        }
        let Some(slot) =
            writable_slot(backend, &slots.upload_sem, &mut defer_deadline, &mut stop).await
        else {
            tracing::warn!(%hash, "upload did not obtain a writable slot");
            upload_log(
                trace.as_deref(),
                Severity::Warn,
                "upload did not obtain a writable slot",
            );
            return Outcome::Failed;
        };
        if daemon.uploads.is_write_denied() || ticket.passive_superseded() {
            return Outcome::Skipped;
        }
        if matches!(queue_wait, QueueWait::UntilUpload) && deferrals == 0 {
            daemon.metrics.started_job(ticket.enqueued_at.elapsed());
        }
        let result = tokio::select! {
            biased;
            () = stopping(&mut stop) => return Outcome::Failed,
            result = backend.upload(&request) => result,
        };
        drop(slot);
        let outcome = record_attempt(daemon, &request, ticket, &result, trace.as_deref_mut());
        let retry_after = match outcome {
            ControlFlow::Continue(retry_after) => retry_after,
            ControlFlow::Break(outcome) => return outcome,
        };
        let now = Instant::now();
        let deadline = *defer_deadline.get_or_insert_with(|| now + MAX_DEFER_WINDOW);
        let floor = retry_after.unwrap_or(DEFAULT_COOLDOWN);
        let backoff = Duration::from_millis(10).saturating_mul(1 << deferrals.min(10));
        let delay = floor.max(backoff);
        let wake = now.checked_add(delay).unwrap_or(deadline);
        if deferrals == MAX_DEFERRALS || wake >= deadline {
            tracing::warn!(%hash, "upload exhausted its rate-limit deferral budget");
            upload_log(
                trace.as_deref(),
                Severity::Error,
                "upload exhausted its rate-limit deferral budget",
            );
            return Outcome::Failed;
        }
        tokio::select! {
            biased;
            () = stopping(&mut stop) => return Outcome::Failed,
            () = sleep_until(wake) => {}
        }
        deferrals += 1;
    }
}

fn record_attempt(
    daemon: &Daemon,
    request: &UploadRequest,
    ticket: &Ticket,
    result: &Result<UploadOutcome, BackendError>,
    mut trace: Option<&mut UploadTrace<'_>>,
) -> ControlFlow<Outcome, Option<Duration>> {
    let hash = request.hash;
    let class = request.class;
    match result {
        Ok(UploadOutcome::Uploaded {
            raw_bytes,
            zstd_bytes,
            retries,
            ..
        }) => {
            if let Some(trace) = trace {
                trace.raw_bytes = *raw_bytes;
                trace.zstd_bytes = *zstd_bytes;
                trace.retries = *retries;
            }
            daemon
                .metrics
                .uploaded(class, *raw_bytes, *zstd_bytes, ticket.enqueued_at.elapsed());
            daemon.cache.publish(hash, class, &request.narinfo);
            ControlFlow::Break(Outcome::Uploaded)
        }
        Ok(UploadOutcome::AlreadyPresent { retries, .. }) => {
            if let Some(trace) = trace {
                trace.retries = *retries;
            }
            // The backend confirmed the key, not this client's metadata. The next
            // lookup must read the metadata that won the reservation.
            daemon.cache.invalidate_remote(hash);
            ControlFlow::Break(Outcome::AlreadyPresent)
        }
        Ok(UploadOutcome::WriteDenied) => {
            daemon.latch_write_denied();
            upload_log(
                trace.as_deref(),
                Severity::Warn,
                "cache upload write access denied",
            );
            ControlFlow::Break(Outcome::Skipped)
        }
        Ok(UploadOutcome::RateLimited { retry_after }) => {
            if let Some(trace) = trace.as_deref_mut() {
                trace.deferrals += 1;
            }
            upload_log(
                trace.as_deref(),
                Severity::Warn,
                "cache upload deferred by write admission or rate limiting",
            );
            ControlFlow::Continue(*retry_after)
        }
        Err(error) => {
            tracing::warn!(%hash, %error, "cache upload failed");
            upload_log(trace.as_deref(), Severity::Error, "cache upload failed");
            ControlFlow::Break(Outcome::Failed)
        }
    }
}

struct UploadTrace<'a> {
    otel: &'a OtelHandle,
    span: Option<StartedSpan>,
    context: TraceContext,
    hash: StoreHash,
    name: Option<String>,
    class: CacheClass,
    outcome: Outcome,
    raw_bytes: u64,
    zstd_bytes: u64,
    retries: u64,
    deferrals: u64,
}

impl<'a> UploadTrace<'a> {
    fn start(otel: &'a OtelHandle, ticket: &Ticket, name: &str) -> Option<Self> {
        let parent = ticket.parent.or_else(|| otel.job_context())?;
        let span = StartedSpan::child(parent);
        let context = span.as_ref().map_or(parent, |span| span.context);
        Some(Self {
            otel,
            name: span.as_ref().map(|_| name.to_owned()),
            span,
            context,
            hash: ticket.hash,
            class: ticket.class,
            outcome: Outcome::Failed,
            raw_bytes: 0,
            zstd_bytes: 0,
            retries: 0,
            deferrals: 0,
        })
    }
}

impl Drop for UploadTrace<'_> {
    fn drop(&mut self) {
        let Some(span) = self.span.take() else { return };
        let (outcome, status) = match self.outcome {
            Outcome::Uploaded => ("uploaded", SpanStatus::Ok),
            Outcome::AlreadyPresent => ("already_present", SpanStatus::Ok),
            Outcome::Skipped => ("skipped", SpanStatus::Unset),
            Outcome::Failed => ("failed", SpanStatus::Error),
        };
        self.otel.record_span(span.finish(
            "cache.upload.path",
            SpanKind::Internal,
            status,
            vec![
                KeyValue::text("nix.store.hash", self.hash.as_str().to_owned()),
                KeyValue::text("nix.store.name", self.name.take().unwrap_or_default()),
                KeyValue::text("cache.class", class_name(self.class)),
                KeyValue::text("cache.upload.outcome", outcome),
                KeyValue::integer("cache.upload.raw_bytes", self.raw_bytes),
                KeyValue::integer("cache.upload.zstd_bytes", self.zstd_bytes),
                KeyValue::integer("cache.upload.retries", self.retries),
                KeyValue::integer("cache.upload.deferrals", self.deferrals),
            ],
        ));
    }
}

fn upload_log(trace: Option<&UploadTrace<'_>>, severity: Severity, message: &'static str) {
    if let Some(trace) = trace {
        trace.otel.record_log(LogRecord::new(
            trace.context,
            severity,
            message,
            vec![
                KeyValue::text("nix.store.hash", trace.hash.as_str().to_owned()),
                KeyValue::text("cache.class", class_name(trace.class)),
            ],
        ));
    }
}

fn settle(ticket: Ticket, outcome: Outcome, mut trace: Option<UploadTrace<'_>>) {
    if let Some(trace) = &mut trace {
        trace.outcome = outcome;
    }
    ticket.finish(outcome);
}

async fn writable_slot(
    backend: &GhaBackend,
    semaphore: &Arc<Semaphore>,
    defer_deadline: &mut Option<Instant>,
    stop: &mut watch::Receiver<bool>,
) -> Option<OwnedSemaphorePermit> {
    loop {
        let now = Instant::now();
        if let Some(not_before) = backend.write_gate_until().filter(|at| *at > now) {
            let deadline = *defer_deadline.get_or_insert_with(|| now + MAX_DEFER_WINDOW);
            if not_before >= deadline {
                return None;
            }
            tokio::select! {
                biased;
                () = stopping(stop) => return None,
                () = sleep_until(not_before) => {}
            }
            continue;
        }
        let permit = tokio::select! {
            biased;
            () = stopping(stop) => return None,
            permit = Arc::clone(semaphore).acquire_owned() => permit.ok()?,
        };
        if backend
            .write_gate_until()
            .is_none_or(|at| at <= Instant::now())
        {
            return Some(permit);
        }
        drop(permit);
    }
}

#[cfg(test)]
mod tests {
    use super::{CacheClass, Instant, PreparedUpload, StorePath, UploadQueue};
    use std::task::Poll;
    use std::time::Duration;

    #[tokio::test]
    async fn canceling_a_full_queue_reservation_never_claims_the_path() {
        let (queue, mut rx) = UploadQueue::new(1, false, true);
        let first = StorePath::parse("/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-first").unwrap();
        let second =
            StorePath::parse("/nix/store/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb-second").unwrap();
        assert!(
            queue
                .enqueue_path(first, CacheClass::Durable, None)
                .await
                .unwrap()
        );
        {
            let waiting = queue.enqueue_path(second.clone(), CacheClass::Durable, None);
            tokio::pin!(waiting);
            assert!(matches!(
                std::future::poll_fn(|cx| Poll::Ready(waiting.as_mut().poll(cx))).await,
                Poll::Pending
            ));
        }
        assert_eq!(queue.snapshot().0.pending, 1);
        drop(rx.recv().await.unwrap());
        assert!(
            queue
                .enqueue_path(second, CacheClass::Durable, None)
                .await
                .unwrap()
        );
        drop(rx.recv().await.unwrap());
        queue.drain(Instant::now() + Duration::from_secs(1)).await;
        let (durable, _, drained) = queue.snapshot();
        assert!(drained);
        assert_eq!(
            (durable.enqueued, durable.failed, durable.pending),
            (2, 2, 0)
        );
    }

    #[tokio::test]
    async fn hook_admission_acknowledges_a_narinfo_put_without_claiming_its_nar() {
        let (queue, _rx) = UploadQueue::new(2, false, true);
        let path = StorePath::parse("/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-hook").unwrap();
        let hash = path.hash();
        assert!(
            queue
                .enqueue_path(path, CacheClass::Durable, None)
                .await
                .unwrap()
        );

        let put = queue
            .enqueue_prepared(hash, [0; 32], None, || Err::<PreparedUpload, _>(()))
            .await;
        assert!(matches!(put, Ok(false)));
        assert_eq!(queue.snapshot().0.enqueued, 1);
    }

    #[tokio::test]
    async fn served_hash_is_not_admitted_as_passive_delta() {
        let (queue, _rx) = UploadQueue::new(1, true, true);
        let path = StorePath::parse("/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-served").unwrap();
        queue.record_served(path.hash());
        assert!(
            !queue
                .enqueue_path(path, CacheClass::Passive, None)
                .await
                .unwrap()
        );
        assert_eq!(queue.snapshot().1.pending, 0);
    }

    #[tokio::test]
    async fn writable_slot_waits_for_semaphore_without_tripping_defer_deadline() {
        use std::sync::Arc;
        use tokio::sync::{Semaphore, watch};

        let env =
            crate::backend::BackendEnv::new("http://127.0.0.1:1/", "token".to_owned()).unwrap();
        let backend = crate::backend::GhaBackend::new(&env).unwrap();
        let sem = Arc::new(Semaphore::new(1));
        let held = Arc::clone(&sem).acquire_owned().await.unwrap();
        let (_tx, mut stop) = watch::channel(false);
        let mut defer_deadline = Some(Instant::now() - Duration::from_secs(1));
        let waiter = tokio::spawn(async move {
            super::writable_slot(&backend, &sem, &mut defer_deadline, &mut stop)
                .await
                .is_some()
        });
        tokio::task::yield_now().await;
        drop(held);
        assert!(waiter.await.unwrap());
    }
}
