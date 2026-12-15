//! Binary cache lookup, NAR streaming, and verified client-supplied uploads.

use std::collections::{BTreeSet, HashMap};
use std::fmt::Write as _;
use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, ready};
use std::time::Duration;

use bytes::Bytes;
use http_body::{Body as HttpBody, Frame, SizeHint};
use http_body_util::{BodyExt as _, combinators::UnsyncBoxBody};
use hyper::body::Incoming;
use hyper::{Method, Request, StatusCode};
use sha2::{Digest as _, Sha256};
use tokio::sync::mpsc;
use tokio::time::{Instant, timeout, timeout_at};

use crate::backend::retry::lock_or_recover;
use crate::backend::{BackendError, CacheClass, MAX_NARINFO_LEN, TwirpCode};
use crate::daemon::metrics::{Metrics, NarinfoOutcome};
use crate::daemon::path_info::{PathInfo, sha256_base32};
use crate::daemon::spool::{self, Chunk, NarEncoding, SpoolError, SpoolMap, SpooledNar};
use crate::daemon::upload::{PreparedUpload, PutError, QueueError, nar_url};
use crate::daemon::{Daemon, class_name, stopping};
use crate::nar::{Compression, NarInfo, StoreHash, StorePath};
use crate::otel::model::{KeyValue, LogRecord, Severity, SpanKind, SpanStatus, StartedSpan};
use crate::otel::{OtelHandle, TraceContext};

use super::{Response, buffered, empty, full, read_body, response, text};

const NARINFO_TYPE: &str = "text/x-nix-narinfo";
const NAR_TYPE: &str = "application/octet-stream";
const NEGATIVE_TTL: Duration = Duration::from_secs(30);
const REMOTE_NARINFO_TTL: Duration = Duration::from_secs(600);
const MAX_NEGATIVE_ENTRIES: usize = 65_536;
const MAX_LOCAL_ENTRIES: usize = 32_768;
const MAX_LOCAL_BYTES: usize = 32 * 1024 * 1024;
const MAX_REMOTE_ENTRIES: usize = 32_768;
const MAX_REMOTE_BYTES: usize = 32 * 1024 * 1024;
const MAX_PUT_NAME_LEN: usize = 200;
const PUT_BUDGET: Duration = Duration::from_mins(15);
const PUT_ADMISSION_BUDGET: Duration = Duration::from_secs(5);

#[derive(Clone)]
struct LocalNarinfo {
    body: Bytes,
    class: CacheClass,
}

struct CachedNarinfo {
    seq: u64,
    entry: LocalNarinfo,
    expires_at: Option<Instant>,
}

#[derive(Default)]
struct BoundedNarinfos {
    entries: HashMap<StoreHash, CachedNarinfo>,
    order: BTreeSet<(u64, StoreHash)>,
    next_seq: u64,
    bytes: usize,
}

impl BoundedNarinfos {
    fn contains_key(&self, hash: &StoreHash) -> bool {
        self.entries.contains_key(hash)
    }

    fn get(&mut self, hash: StoreHash, now: Instant) -> Option<LocalNarinfo> {
        if self
            .entries
            .get(&hash)
            .is_some_and(|cached| cached.expires_at.is_some_and(|exp| exp <= now))
        {
            self.remove(hash);
            return None;
        }
        self.entries.get(&hash).map(|cached| cached.entry.clone())
    }
    fn remove(&mut self, hash: StoreHash) {
        if let Some(old) = self.entries.remove(&hash) {
            self.order.remove(&(old.seq, hash));
            self.bytes -= old.entry.body.len();
        }
    }

    fn insert(
        &mut self,
        hash: StoreHash,
        class: CacheClass,
        body: Bytes,
        expires_at: Option<Instant>,
        max_entries: usize,
        max_bytes: usize,
    ) {
        if class == CacheClass::Passive
            && self
                .entries
                .get(&hash)
                .is_some_and(|old| old.entry.class == CacheClass::Durable)
        {
            return;
        }
        if body.len() > max_bytes {
            return;
        }
        self.remove(hash);
        while self.entries.len() >= max_entries || self.bytes + body.len() > max_bytes {
            let Some((_, oldest)) = self.order.pop_first() else {
                break;
            };
            if let Some(old) = self.entries.remove(&oldest) {
                self.bytes -= old.entry.body.len();
            }
        }
        let seq = self.next_seq;
        self.next_seq = self.next_seq.wrapping_add(1);
        self.bytes += body.len();
        self.entries.insert(
            hash,
            CachedNarinfo {
                seq,
                entry: LocalNarinfo { body, class },
                expires_at,
            },
        );
        self.order.insert((seq, hash));
    }
}

#[derive(Default)]
struct Records {
    local_narinfos: BoundedNarinfos,
    remote_narinfos: BoundedNarinfos,
    negative: HashMap<StoreHash, Instant>,
    expiry: BTreeSet<(Instant, StoreHash)>,
}

impl Records {
    fn forget_miss(&mut self, hash: StoreHash) {
        if let Some(expires) = self.negative.remove(&hash) {
            self.expiry.remove(&(expires, hash));
        }
    }

    fn remember_miss(&mut self, hash: StoreHash, now: Instant) {
        self.forget_miss(hash);
        if self.negative.len() == MAX_NEGATIVE_ENTRIES
            && let Some((_, oldest)) = self.expiry.pop_first()
        {
            self.negative.remove(&oldest);
        }
        let expires = now + NEGATIVE_TTL;
        self.negative.insert(hash, expires);
        self.expiry.insert((expires, hash));
    }

    fn lookup(&mut self, hash: StoreHash, now: Instant) -> Option<LocalNarinfo> {
        self.local_narinfos
            .get(hash, now)
            .or_else(|| self.remote_narinfos.get(hash, now))
    }

    fn remember_local(&mut self, hash: StoreHash, class: CacheClass, body: Bytes) {
        self.forget_miss(hash);
        self.remote_narinfos.remove(hash);
        self.local_narinfos
            .insert(hash, class, body, None, MAX_LOCAL_ENTRIES, MAX_LOCAL_BYTES);
    }

    fn remember_remote(&mut self, hash: StoreHash, class: CacheClass, body: Bytes, now: Instant) {
        self.forget_miss(hash);
        if self.local_narinfos.entries.contains_key(&hash) {
            return;
        }
        self.remote_narinfos.insert(
            hash,
            class,
            body,
            Some(now + REMOTE_NARINFO_TTL),
            MAX_REMOTE_ENTRIES,
            MAX_REMOTE_BYTES,
        );
    }
}

#[derive(Default)]
pub(in crate::daemon) struct Cache {
    records: Mutex<Records>,
}

impl Cache {
    pub(in crate::daemon) fn publish(&self, hash: StoreHash, class: CacheClass, info: &NarInfo) {
        let body = render(info);
        let mut records = lock_or_recover(&self.records);
        if let Ok(body) = body {
            records.remember_local(hash, class, body);
        } else {
            records.forget_miss(hash);
        }
    }

    fn remember_remote(&self, hash: StoreHash, class: CacheClass, body: Bytes) {
        lock_or_recover(&self.records).remember_remote(hash, class, body, Instant::now());
    }

    pub(in crate::daemon) fn invalidate_remote(&self, hash: StoreHash) {
        let mut records = lock_or_recover(&self.records);
        records.forget_miss(hash);
        records.remote_narinfos.remove(hash);
    }

    fn sync_remote_class(&self, hash: StoreHash, class: CacheClass, relocated: bool) {
        let mut records = lock_or_recover(&self.records);
        records.forget_miss(hash);
        if relocated
            || records
                .remote_narinfos
                .entries
                .get(&hash)
                .is_some_and(|cached| cached.entry.class != class)
        {
            records.remote_narinfos.remove(hash);
        }
    }
}

#[derive(Clone, Copy)]
enum ReadMethod {
    Get,
    Head,
}

pub(super) async fn route(daemon: &Daemon, request: Request<Incoming>) -> Response {
    let (parts, body) = request.into_parts();
    let path = parts.uri.path();
    let parent = daemon.otel.request_context(&parts.headers);
    match (parts.method, path) {
        (Method::GET | Method::HEAD, "/nix-cache-info") => {
            if !daemon.config.cache_mode.allows_read() || daemon.backend.is_none() {
                empty(StatusCode::NOT_FOUND)
            } else {
                buffered(StatusCode::OK, super::PLAIN_TEXT, daemon.cache_info.clone())
            }
        }
        (Method::GET, "/healthz") => text(StatusCode::OK, "ok"),
        (method @ (Method::GET | Method::HEAD), _) => {
            let read = if method == Method::HEAD {
                ReadMethod::Head
            } else {
                ReadMethod::Get
            };
            if let Some(hash) = narinfo_hash(path) {
                let start = Instant::now();
                let span = parent.and_then(StartedSpan::child);
                let (reply, outcome) = get_narinfo(daemon, hash).await;
                daemon.metrics.narinfo(outcome, start.elapsed());
                if let Some(span) = span {
                    let (outcome, tier) = match outcome {
                        NarinfoOutcome::Hit(class) => ("hit", class_name(class)),
                        NarinfoOutcome::Miss => ("miss", "none"),
                        NarinfoOutcome::Error => ("error", "none"),
                    };
                    let (name, method) = match read {
                        ReadMethod::Head => ("HEAD /{hash}.narinfo", "HEAD"),
                        ReadMethod::Get => ("GET /{hash}.narinfo", "GET"),
                    };
                    server_span(
                        &daemon.otel,
                        span,
                        name,
                        method,
                        Some(hash),
                        reply.status().into(),
                        vec![
                            KeyValue::text("cache.outcome", outcome),
                            KeyValue::text("cache.tier", tier),
                        ],
                    );
                }
                reply
            } else if let Some(hash) = served_nar_hash(path) {
                get_nar(daemon, hash, read, parent.and_then(StartedSpan::child)).await
            } else {
                empty(StatusCode::NOT_FOUND)
            }
        }
        (Method::PUT, _) => {
            if let Some(hash) = narinfo_hash(path) {
                let span = parent.and_then(StartedSpan::child);
                let context = span.as_ref().map(|span| span.context).or(parent);
                let reply = put_narinfo(daemon, hash, body, context).await;
                if let Some(span) = span {
                    server_span(
                        &daemon.otel,
                        span,
                        "PUT /{hash}.narinfo",
                        "PUT",
                        Some(hash),
                        reply.status().into(),
                        Vec::new(),
                    );
                }
                reply
            } else if let Some(name) = path.strip_prefix("/nar/") {
                let span = parent.and_then(StartedSpan::child);
                let reply = put_nar(daemon, name, body).await;
                if let Some(span) = span {
                    server_span(
                        &daemon.otel,
                        span,
                        "PUT /nar/{name}",
                        "PUT",
                        served_nar_hash(path),
                        reply.status().into(),
                        Vec::new(),
                    );
                }
                reply
            } else {
                empty(StatusCode::NOT_FOUND)
            }
        }
        _ => empty(StatusCode::NOT_FOUND),
    }
}

#[derive(Clone, Copy)]
enum ServerOutcome {
    Response(StatusCode),
    NarStreamError(&'static str),
}

impl From<StatusCode> for ServerOutcome {
    fn from(status: StatusCode) -> Self {
        Self::Response(status)
    }
}

fn server_span(
    otel: &OtelHandle,
    span: StartedSpan,
    name: &'static str,
    method: &'static str,
    hash: Option<StoreHash>,
    outcome: ServerOutcome,
    mut attrs: Vec<KeyValue>,
) {
    let (status, span_status) = match outcome {
        ServerOutcome::Response(status) if status.is_server_error() => (status, SpanStatus::Error),
        ServerOutcome::Response(status) => (status, SpanStatus::Unset),
        ServerOutcome::NarStreamError(error) => {
            attrs.push(KeyValue::text("error.type", error));
            // The response status cannot change after the headers were sent.
            (StatusCode::OK, SpanStatus::Error)
        }
    };
    if let Some(hash) = hash {
        attrs.push(KeyValue::text("nix.store.hash", hash.as_str().to_owned()));
    }
    attrs.extend([
        KeyValue::text("http.request.method", method),
        KeyValue::integer("http.response.status_code", u64::from(status.as_u16())),
    ]);
    otel.record_span(span.finish(name, SpanKind::Server, span_status, attrs));
}

fn narinfo_hash(path: &str) -> Option<StoreHash> {
    StoreHash::parse(path.strip_prefix('/')?.strip_suffix(".narinfo")?).ok()
}

fn served_nar_hash(path: &str) -> Option<StoreHash> {
    StoreHash::parse(path.strip_prefix("/nar/")?.strip_suffix(".nar.zst")?).ok()
}

fn render(narinfo: &NarInfo) -> Result<Bytes, std::fmt::Error> {
    let mut text = String::with_capacity(512);
    write!(text, "{narinfo}")?;
    Ok(Bytes::from(text))
}

fn narinfo_hit(local: LocalNarinfo) -> (Response, NarinfoOutcome) {
    let reply = buffered(StatusCode::OK, NARINFO_TYPE, local.body);
    (reply, NarinfoOutcome::Hit(local.class))
}

fn narinfo_miss() -> (Response, NarinfoOutcome) {
    (empty(StatusCode::NOT_FOUND), NarinfoOutcome::Miss)
}

async fn get_narinfo(daemon: &Daemon, hash: StoreHash) -> (Response, NarinfoOutcome) {
    if daemon.is_read_denied() {
        return narinfo_miss();
    }
    let Some(backend) = daemon.backend.as_deref() else {
        return narinfo_miss();
    };
    {
        let now = Instant::now();
        let mut records = lock_or_recover(&daemon.cache.records);
        if let Some(hit) = records.lookup(hash, now) {
            return narinfo_hit(hit);
        }
        if records
            .negative
            .get(&hash)
            .is_some_and(|expires| *expires > now)
        {
            return narinfo_miss();
        }
    }
    match backend.lookup(hash).await {
        Ok(Some(mut hit)) => {
            // The local server owns the download route, including for remote metadata.
            hit.narinfo.url = nar_url(hash);
            match render(&hit.narinfo) {
                Ok(body) => {
                    daemon.cache.remember_remote(hash, hit.class, body.clone());
                    narinfo_hit(LocalNarinfo {
                        body,
                        class: hit.class,
                    })
                }
                Err(error) => {
                    tracing::warn!(%hash, %error, "cannot render backend narinfo");
                    (
                        text(StatusCode::BAD_GATEWAY, "invalid backend narinfo\n"),
                        NarinfoOutcome::Error,
                    )
                }
            }
        }
        Ok(None) => {
            let mut records = lock_or_recover(&daemon.cache.records);
            if let Some(local) = records.local_narinfos.get(hash, Instant::now()) {
                return narinfo_hit(local);
            }
            records.remember_miss(hash, Instant::now());
            narinfo_miss()
        }
        Err(BackendError::Twirp {
            code: TwirpCode::PermissionDenied,
            ..
        }) => {
            daemon.latch_read_denied();
            narinfo_miss()
        }
        Err(error) => {
            tracing::warn!(%hash, %error, "backend narinfo lookup failed");
            (
                text(StatusCode::BAD_GATEWAY, "backend lookup failed\n"),
                NarinfoOutcome::Error,
            )
        }
    }
}

async fn get_nar(
    daemon: &Daemon,
    hash: StoreHash,
    method: ReadMethod,
    span: Option<StartedSpan>,
) -> Response {
    let start = Instant::now();
    let mut trace = span.map(|span| NarTrace {
        otel: daemon.otel.clone(),
        span: Some(span),
        hash,
        method,
        outcome: StatusCode::NOT_FOUND.into(),
        class: None,
        bytes: None,
        ttfb: None,
    });
    if daemon.is_read_denied() {
        return empty(StatusCode::NOT_FOUND);
    }
    let Some(backend) = daemon.backend.as_deref() else {
        return empty(StatusCode::NOT_FOUND);
    };
    if lock_or_recover(&daemon.cache.records)
        .negative
        .get(&hash)
        .is_some_and(|expires| *expires > start)
    {
        return empty(StatusCode::NOT_FOUND);
    }
    if let ReadMethod::Head = method {
        return head_nar(daemon, backend, hash, start, &mut trace).await;
    }
    let stream = match backend.open_nar(hash).await {
        Ok(Some(stream)) => stream,
        Ok(None) => return nar_not_found(&daemon.cache, hash),
        Err(BackendError::Twirp {
            code: TwirpCode::PermissionDenied,
            ..
        }) => {
            daemon.latch_read_denied();
            return empty(StatusCode::NOT_FOUND);
        }
        Err(error) => {
            tracing::warn!(%hash, %error, "backend NAR stream could not open");
            if let Some(trace) = &mut trace {
                trace.outcome = StatusCode::BAD_GATEWAY.into();
            }
            return text(
                StatusCode::BAD_GATEWAY,
                "backend NAR stream could not open\n",
            );
        }
    };
    if let Some(trace) = &mut trace {
        trace.opened(stream.class, Some(stream.zstd_len));
        trace.outcome = ServerOutcome::NarStreamError("nar_stream_cancelled");
    }
    daemon
        .cache
        .sync_remote_class(hash, stream.class, stream.relocated());
    daemon.uploads.record_served(hash);
    daemon.metrics.opened_nar();
    let body = NarBody {
        upstream: stream.body,
        metrics: Arc::clone(&daemon.metrics),
        first_byte: Some(start),
        trace,
    }
    .boxed_unsync();
    response(StatusCode::OK, NAR_TYPE, Some(stream.zstd_len), body)
}

async fn head_nar(
    daemon: &Daemon,
    backend: &crate::backend::GhaBackend,
    hash: StoreHash,
    start: Instant,
    trace: &mut Option<NarTrace>,
) -> Response {
    if let Some((class, len)) = backend.cached_nar_info(hash) {
        if let Some(trace) = trace {
            trace.opened(class, Some(len));
            trace.ttfb = Some(start.elapsed());
        }
        return response(StatusCode::OK, NAR_TYPE, Some(len), full(Bytes::new()));
    }
    match backend.lookup(hash).await {
        Ok(Some(hit)) => {
            if let Some(trace) = trace {
                trace.opened(hit.class, hit.narinfo.file_size);
                trace.ttfb = Some(start.elapsed());
            }
            response(
                StatusCode::OK,
                NAR_TYPE,
                hit.narinfo.file_size,
                full(Bytes::new()),
            )
        }
        Ok(None) => nar_not_found(&daemon.cache, hash),
        Err(BackendError::Twirp {
            code: TwirpCode::PermissionDenied,
            ..
        }) => {
            daemon.latch_read_denied();
            empty(StatusCode::NOT_FOUND)
        }
        Err(error) => {
            tracing::warn!(%hash, %error, "backend NAR lookup failed");
            if let Some(trace) = trace {
                trace.outcome = StatusCode::BAD_GATEWAY.into();
            }
            text(StatusCode::BAD_GATEWAY, "backend lookup failed\n")
        }
    }
}

struct NarBody {
    upstream: UnsyncBoxBody<Bytes, BackendError>,
    metrics: Arc<Metrics>,
    first_byte: Option<Instant>,
    trace: Option<NarTrace>,
}

impl NarBody {
    fn finish(&mut self, outcome: ServerOutcome) {
        if let Some(mut trace) = self.trace.take() {
            trace.outcome = outcome;
        }
    }
}

impl HttpBody for NarBody {
    type Data = Bytes;
    type Error = io::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, io::Error>>> {
        let frame = ready!(Pin::new(&mut self.upstream).poll_frame(cx));
        match frame {
            Some(Ok(frame)) => {
                if let Some(data) = frame.data_ref().filter(|data| !data.is_empty()) {
                    let elapsed = self.first_byte.take().map(|start| start.elapsed());
                    self.metrics.nar_frame(data.len(), elapsed);
                    if let (Some(trace), Some(ttfb)) = (&mut self.trace, elapsed) {
                        trace.ttfb = Some(ttfb);
                    }
                }
                // Hyper need not poll for EOF after the last Content-Length frame.
                if self.upstream.is_end_stream() {
                    self.finish(StatusCode::OK.into());
                }
                Poll::Ready(Some(Ok(frame)))
            }
            Some(Err(error)) => {
                self.finish(ServerOutcome::NarStreamError("nar_stream_error"));
                Poll::Ready(Some(Err(io::Error::other(error))))
            }
            None => {
                self.finish(StatusCode::OK.into());
                Poll::Ready(None)
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        self.upstream.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.upstream.size_hint()
    }
}

struct NarTrace {
    otel: OtelHandle,
    span: Option<StartedSpan>,
    hash: StoreHash,
    method: ReadMethod,
    outcome: ServerOutcome,
    class: Option<CacheClass>,
    bytes: Option<u64>,
    ttfb: Option<Duration>,
}

impl NarTrace {
    fn opened(&mut self, class: CacheClass, bytes: Option<u64>) {
        self.outcome = StatusCode::OK.into();
        self.class = Some(class);
        self.bytes = bytes;
    }
}

impl Drop for NarTrace {
    fn drop(&mut self) {
        let Some(span) = self.span.take() else { return };
        let (name, method) = match self.method {
            ReadMethod::Head => ("HEAD /nar/{hash}.nar.zst", "HEAD"),
            ReadMethod::Get => ("GET /nar/{hash}.nar.zst", "GET"),
        };
        let tier = self.class.map_or("none", class_name);
        let mut attrs = vec![KeyValue::text("cache.tier", tier)];
        if let Some(bytes) = self.bytes {
            attrs.push(KeyValue::integer("cache.nar.compressed_bytes", bytes));
        }
        if let Some(ttfb) = self.ttfb {
            attrs.push(KeyValue::double(
                "cache.ttfb_ms",
                ttfb.as_secs_f64() * 1000.0,
            ));
        }
        server_span(
            &self.otel,
            span,
            name,
            method,
            Some(self.hash),
            self.outcome,
            attrs,
        );
    }
}

fn nar_not_found(cache: &Cache, hash: StoreHash) -> Response {
    let mut records = lock_or_recover(&cache.records);
    records.remote_narinfos.remove(hash);
    if !records.local_narinfos.contains_key(&hash) {
        records.remember_miss(hash, Instant::now());
    }
    empty(StatusCode::NOT_FOUND)
}

fn put_name(name: &str) -> Option<NarEncoding> {
    if name.len() > MAX_PUT_NAME_LEN
        || name.starts_with('.')
        || !name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'+' | b'-'))
    {
        return None;
    }
    if name.strip_suffix(".nar.zst").is_some() {
        Some(NarEncoding::Zstd)
    } else {
        name.strip_suffix(".nar").map(|_| NarEncoding::Raw)
    }
}

#[derive(Debug, thiserror::Error)]
enum ReceiveError {
    #[error("NAR PUT interrupted: {0}")]
    Http(#[from] hyper::Error),
    #[error("NAR PUT worker: {0}")]
    Task(#[from] tokio::task::JoinError),
    #[error(transparent)]
    Spool(#[from] SpoolError),
    #[error("NAR PUT admission closed")]
    Closed,
}

async fn put_nar(daemon: &Daemon, name: &str, body: Incoming) -> Response {
    if daemon.uploads.is_write_denied() || daemon.backend.is_none() {
        return text(StatusCode::FORBIDDEN, "cache writes disabled\n");
    }
    let Some(encoding) = put_name(name) else {
        return text(StatusCode::CONFLICT, "use a .nar or .nar.zst upload name\n");
    };
    match timeout(
        PUT_BUDGET,
        receive_nar(daemon, name.to_owned(), encoding, body),
    )
    .await
    {
        Ok(Ok((name, nar))) => {
            daemon.spools.insert(name, nar);
            empty(StatusCode::CREATED)
        }
        Ok(Err(error)) => {
            let status = match &error {
                ReceiveError::Http(_)
                | ReceiveError::Spool(SpoolError::Incomplete | SpoolError::InvalidZstd) => {
                    StatusCode::BAD_REQUEST
                }
                ReceiveError::Spool(SpoolError::Io(error))
                    if error.kind() == io::ErrorKind::FileTooLarge =>
                {
                    StatusCode::PAYLOAD_TOO_LARGE
                }
                ReceiveError::Spool(SpoolError::Io(error))
                    if error.kind() == io::ErrorKind::StorageFull =>
                {
                    StatusCode::INSUFFICIENT_STORAGE
                }
                ReceiveError::Closed => StatusCode::SERVICE_UNAVAILABLE,
                ReceiveError::Spool(_) | ReceiveError::Task(_) => StatusCode::INTERNAL_SERVER_ERROR,
            };
            tracing::warn!(%error, "NAR PUT failed");
            text(status, "cannot spool NAR\n")
        }
        Err(_) => text(StatusCode::REQUEST_TIMEOUT, "NAR PUT timed out\n"),
    }
}

async fn receive_nar(
    daemon: &Daemon,
    name: String,
    encoding: NarEncoding,
    body: Incoming,
) -> Result<(String, SpooledNar), ReceiveError> {
    let slot = Arc::clone(&daemon.put_slots)
        .acquire_owned()
        .await
        .map_err(|_| ReceiveError::Closed)?;
    let mut stop = daemon.shutdown.subscribe();
    let reservation = tokio::select! {
        biased;
        () = stopping(&mut stop) => return Err(ReceiveError::Closed),
        reservation = daemon.spool_dir.reserve() => reservation.ok_or(ReceiveError::Closed)?,
    };
    let (tx, rx) = mpsc::channel(2);
    let spool = tokio::task::spawn_blocking(move || {
        let _slot = slot;
        let nar = spool::spool_put(reservation, &name, encoding, rx, &stop)?;
        Ok::<_, SpoolError>((name, nar))
    });
    let (sent, spool) = tokio::join!(feed_body(body, tx), spool);
    sent?;
    Ok(spool??)
}

async fn feed_body(mut body: Incoming, tx: mpsc::Sender<Chunk>) -> Result<(), hyper::Error> {
    while let Some(frame) = body.frame().await {
        if let Ok(data) = frame?.into_data()
            && tx.send(Chunk::Data(data)).await.is_err()
        {
            return Ok(());
        }
    }
    let _ = tx.send(Chunk::End).await;
    Ok(())
}

#[derive(Clone, Copy)]
enum PairError {
    MissingNar,
    InvalidMetadata,
    DigestMismatch,
}

async fn put_narinfo(
    daemon: &Daemon,
    hash: StoreHash,
    body: Incoming,
    parent: Option<TraceContext>,
) -> Response {
    if daemon.uploads.is_write_denied() || daemon.backend.is_none() {
        return text(StatusCode::FORBIDDEN, "cache writes disabled\n");
    }
    let body = match read_body(body, MAX_NARINFO_LEN as usize).await {
        Ok(body) => body,
        Err(error) => return error.response(),
    };
    let Some(mut narinfo) = std::str::from_utf8(&body)
        .ok()
        .and_then(|text| NarInfo::parse(text).ok())
    else {
        return text(StatusCode::BAD_REQUEST, "malformed narinfo\n");
    };
    if !matches!(narinfo.compression, Compression::None | Compression::Zstd) {
        return text(StatusCode::CONFLICT, "use zstd or no compression\n");
    }
    let Ok(path) = StorePath::parse(&narinfo.store_path) else {
        return text(StatusCode::BAD_REQUEST, "invalid store path in narinfo\n");
    };
    if path.hash() != hash {
        return text(
            StatusCode::BAD_REQUEST,
            "store path does not match narinfo URL\n",
        );
    }
    let replay = Sha256::digest(body).into();
    let deadline = Instant::now() + PUT_ADMISSION_BUDGET;
    narinfo.nar_hash = {
        let query = daemon.query_paths(std::slice::from_ref(&path));
        let mut records = match timeout_at(deadline, query).await {
            Ok(Ok(records)) => records,
            Ok(Err(error)) => {
                tracing::warn!(%hash, %error, "could not verify narinfo against the local store");
                return text(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "local store metadata unavailable\n",
                );
            }
            Err(_) => {
                return text(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "local store metadata lookup timed out\n",
                );
            }
        };
        let Some(local) = records.remove(&path) else {
            return text(
                StatusCode::BAD_REQUEST,
                "narinfo store path is not in the local store\n",
            );
        };
        if !matches_local_metadata(&mut narinfo, &local) {
            return text(
                StatusCode::BAD_REQUEST,
                "narinfo does not match the local store\n",
            );
        }
        local.nar_hash
    };

    let submit = daemon
        .uploads
        .enqueue_prepared(hash, replay, parent, || pair(&daemon.spools, hash, narinfo));
    match timeout_at(deadline, submit).await {
        Ok(Ok(_)) => empty(StatusCode::CREATED),
        Ok(Err(PutError::Prepare(PairError::MissingNar))) => text(
            StatusCode::CONFLICT,
            "upload the referenced NAR before its narinfo\n",
        ),
        Ok(Err(PutError::Prepare(PairError::InvalidMetadata))) => {
            text(StatusCode::BAD_REQUEST, "invalid narinfo metadata\n")
        }
        Ok(Err(PutError::Prepare(PairError::DigestMismatch))) => {
            if let Some(context) = parent {
                daemon.otel.record_log(LogRecord::new(
                    context,
                    Severity::Error,
                    "narinfo does not match the uploaded NAR",
                    vec![KeyValue::text("nix.store.hash", hash.as_str().to_owned())],
                ));
            }
            text(
                StatusCode::BAD_REQUEST,
                "narinfo does not match the uploaded NAR\n",
            )
        }
        Ok(Err(PutError::Queue(QueueError::ReadOnly))) => {
            text(StatusCode::FORBIDDEN, "cache writes disabled\n")
        }
        Ok(Err(PutError::Queue(QueueError::Conflict))) => text(
            StatusCode::CONFLICT,
            "a different upload already owns this store path\n",
        ),
        Ok(Err(PutError::Queue(_))) | Err(_) => text(
            StatusCode::SERVICE_UNAVAILABLE,
            "upload queue unavailable\n",
        ),
    }
}

fn matches_local_metadata(narinfo: &mut NarInfo, local: &PathInfo) -> bool {
    if narinfo.nar_size != local.nar_size
        || narinfo.deriver != local.deriver
        || narinfo.ca != local.ca
        || sha256_base32(&narinfo.nar_hash)
            .is_none_or(|claimed| local.nar_hash.strip_prefix("sha256:") != Some(claimed.as_ref()))
    {
        return false;
    }
    // Nix fingerprints the sorted reference basenames.
    narinfo.references.sort_unstable();
    narinfo.references == local.references
}

fn pair(
    spools: &SpoolMap,
    hash: StoreHash,
    mut narinfo: NarInfo,
) -> Result<PreparedUpload, PairError> {
    let name = narinfo.url.strip_prefix("nar/").unwrap_or(&narinfo.url);
    let encoding = put_name(name).ok_or(PairError::InvalidMetadata)?;
    let expected_encoding = match narinfo.compression {
        Compression::None => NarEncoding::Raw,
        Compression::Zstd => NarEncoding::Zstd,
        _ => return Err(PairError::InvalidMetadata),
    };
    if encoding != expected_encoding {
        return Err(PairError::InvalidMetadata);
    }
    let raw_hash = narinfo
        .nar_hash
        .strip_prefix("sha256:")
        .ok_or(PairError::InvalidMetadata)?;
    let file_hash = narinfo
        .file_hash
        .as_deref()
        .map(|hash| sha256_base32(hash).ok_or(PairError::InvalidMetadata))
        .transpose()?;
    let spooled = spools
        .claim(name, |spooled| {
            verify_spool(spooled, &narinfo, encoding, raw_hash, file_hash.as_deref())
        })?
        .ok_or(PairError::MissingNar)?;
    narinfo.url = nar_url(hash);
    narinfo.compression = Compression::Zstd;
    narinfo.file_hash = Some(format!("sha256:{}", spooled.zstd_hash));
    narinfo.file_size = Some(spooled.file.byte_len());
    Ok(PreparedUpload {
        narinfo,
        file: spooled.file,
    })
}

fn verify_spool(
    spool: &SpooledNar,
    narinfo: &NarInfo,
    encoding: NarEncoding,
    raw_hash: &str,
    file_hash: Option<&str>,
) -> Result<(), PairError> {
    let (sent_hash, sent_bytes) = match encoding {
        NarEncoding::Raw => (&spool.raw_hash, spool.raw_len),
        NarEncoding::Zstd => (&spool.zstd_hash, spool.file.byte_len()),
    };
    if encoding != spool.encoding
        || spool.raw_len == 0
        || raw_hash != spool.raw_hash
        || narinfo.nar_size != spool.raw_len
        || file_hash.is_some_and(|hash| hash != sent_hash)
        || narinfo.file_size.is_some_and(|bytes| bytes != sent_bytes)
    {
        return Err(PairError::DigestMismatch);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{
        Bytes, Chunk, Instant, MAX_NEGATIVE_ENTRIES, NEGATIVE_TTL, NarEncoding, NarInfo, PairError,
        PathInfo, Records, Sha256, SpoolMap, StoreHash, matches_local_metadata, narinfo_hash, pair,
        put_name, spool,
    };
    use crate::daemon::spool::SpoolDirectory;
    use crate::nar::{Compression, nix_base32_encode};
    use sha2::Digest as _;
    use tokio::sync::{mpsc, watch};

    #[test]
    fn miss_cache_evicts_the_oldest_key_at_capacity() {
        let mut records = Records::default();
        let now = Instant::now();
        let oldest = StoreHash::parse(&"0".repeat(32)).unwrap();
        records.remember_miss(oldest, now);
        for n in 1..=MAX_NEGATIVE_ENTRIES {
            let hash = StoreHash::parse(&format!("{n:032b}")).unwrap();
            records.remember_miss(hash, now + NEGATIVE_TTL);
        }
        assert_eq!(records.negative.len(), MAX_NEGATIVE_ENTRIES);
        assert!(!records.negative.contains_key(&oldest));
    }

    #[test]
    fn rejects_out_of_root_or_incompatible_put_names() {
        for name in [
            "../payload.nar",
            "nested/payload.nar",
            "payload.nar.xz",
            "%2e%2e.nar",
        ] {
            assert!(put_name(name).is_none());
        }
        assert!(put_name("payload.nar.zst").is_some());
        assert!(narinfo_hash("/eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee.narinfo").is_none());
    }

    #[test]
    fn binds_uploaded_metadata_to_the_local_store_record() {
        let nar_hash = format!("sha256:{}", nix_base32_encode(&[7; 32]));
        let local = PathInfo {
            nar_hash: nar_hash.clone(),
            nar_size: 42,
            references: vec![
                "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-first".to_owned(),
                "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb-second".to_owned(),
            ],
            deriver: Some("cccccccccccccccccccccccccccccccc-entry.drv".to_owned()),
            signatures: Vec::new(),
            ca: Some(format!("fixed:r:{nar_hash}")),
            provenance: None,
        };
        let mut claimed = NarInfo::new(
            "/nix/store/cccccccccccccccccccccccccccccccc-entry".to_owned(),
            "nar/entry.nar.zst".to_owned(),
            Compression::Zstd,
            format!("sha256-{}", data_encoding::BASE64.encode(&[7; 32])),
            local.nar_size,
        );
        claimed.deriver.clone_from(&local.deriver);
        claimed.ca.clone_from(&local.ca);
        claimed.references = local.references.iter().rev().cloned().collect();
        assert!(matches_local_metadata(&mut claimed, &local));
        let changes: [fn(&mut NarInfo); 5] = [
            |info| info.nar_size += 1,
            |info| info.references.clear(),
            |info| info.deriver = None,
            |info| info.ca = None,
            |info| info.nar_hash = format!("sha256:{}", nix_base32_encode(&[6; 32])),
        ];
        for change in changes {
            let mut modified = claimed.clone();
            change(&mut modified);
            assert!(!matches_local_metadata(&mut modified, &local));
        }
    }

    #[tokio::test]
    async fn malformed_file_hash_leaves_the_nar_available_for_a_corrected_put() {
        let root = tempfile::tempdir().unwrap();
        let (dir, _reclaim) = SpoolDirectory::new(root.path().to_owned(), 2);
        let (_, stop) = watch::channel(false);
        let payload = b"raw NAR payload";
        let compressed = zstd::encode_all(payload.as_slice(), 3).unwrap();
        let file_hash = format!("sha256:{}", nix_base32_encode(&Sha256::digest(&compressed)));
        let nar_hash = format!("sha256:{}", nix_base32_encode(&Sha256::digest(payload)));
        let (tx, rx) = mpsc::channel(2);
        assert!(tx.try_send(Chunk::Data(Bytes::from(compressed))).is_ok());
        assert!(tx.try_send(Chunk::End).is_ok());
        let name = "entry.nar.zst";
        let reservation = dir.reserve().await.unwrap();
        let spooled = tokio::task::spawn_blocking(move || {
            spool::spool_put(reservation, name, NarEncoding::Zstd, rx, &stop)
        })
        .await
        .unwrap()
        .unwrap();
        let spools = SpoolMap::default();
        spools.insert(name.to_owned(), spooled);
        let hash = StoreHash::parse("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa").unwrap();
        let mut narinfo = NarInfo::parse(&format!(
            "StorePath: /nix/store/{hash}-entry\nURL: nar/{name}\nCompression: zstd\n\
            FileHash: sha256:invalid\nNarHash: {nar_hash}\nNarSize: {}\n",
            payload.len(),
        ))
        .unwrap();
        assert!(matches!(
            pair(&spools, hash, narinfo.clone()),
            Err(PairError::InvalidMetadata)
        ));
        narinfo.file_hash = Some(file_hash);
        assert!(pair(&spools, hash, narinfo).is_ok());
    }

    #[test]
    fn local_narinfo_cache_evicts_oldest_and_keeps_durable_over_passive() {
        use super::{MAX_LOCAL_ENTRIES, MAX_REMOTE_ENTRIES};
        use crate::backend::CacheClass;

        let mut records = Records::default();
        let now = Instant::now();
        let first = StoreHash::parse(&"0".repeat(32)).unwrap();
        records.remember_local(first, CacheClass::Durable, Bytes::from_static(b"durable"));
        records.remember_local(first, CacheClass::Passive, Bytes::from_static(b"passive"));
        assert_eq!(
            records.lookup(first, now).unwrap().body,
            Bytes::from_static(b"durable")
        );
        // Remote hits live in a separate map and never evict local publications.
        for n in 1..=MAX_REMOTE_ENTRIES + 8 {
            let hash = StoreHash::parse(&format!("{n:032b}")).unwrap();
            records.remember_remote(hash, CacheClass::Durable, Bytes::from_static(b"r"), now);
        }
        assert_eq!(records.remote_narinfos.entries.len(), MAX_REMOTE_ENTRIES);
        assert_eq!(
            records.remote_narinfos.order.len(),
            records.remote_narinfos.entries.len()
        );
        assert!(records.local_narinfos.entries.contains_key(&first));
        for n in 1..=MAX_LOCAL_ENTRIES {
            let hash = StoreHash::parse(&format!("{n:032b}")).unwrap();
            records.remember_local(hash, CacheClass::Durable, Bytes::from_static(b"x"));
        }
        assert_eq!(records.local_narinfos.entries.len(), MAX_LOCAL_ENTRIES);
        assert_eq!(
            records.local_narinfos.order.len(),
            records.local_narinfos.entries.len()
        );
        assert!(!records.local_narinfos.entries.contains_key(&first));
    }
}
