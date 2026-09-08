//! The localhost HTTP surface: Nix binary-cache protocol + control API.
//!
//! Serves EXACTLY the contract surface (plan, "Daemon HTTP surface"):
//! `/nix-cache-info`, `HEAD|GET /{hash}.narinfo`, `HEAD|GET
//! /nar/{hash}.nar.zst`, `PUT` narinfo/nar (plain `nix copy --to http://`
//! support), `/api/enqueue`, `/api/drain`, `/api/status`, `/healthz`.
//! HTTP/1.1 only: nix speaks http/1.1 to plain-http substituters and never
//! attempts h2c.

use std::convert::Infallible;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use http_body_util::{BodyExt, Full, Limited};
use hyper::body::{Body as HttpBody, Bytes, Frame, Incoming, SizeHint};
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use sha2::{Digest, Sha256};
use tokio::net::TcpListener;
use tokio::sync::{mpsc, watch};

use crate::nar::{NarInfo, StorePath};

use crate::daemon::metrics::NarinfoOutcome;
use crate::daemon::pipeline::{self, PreparedUpload};
use crate::daemon::spool::{NarEncoding, SpooledNar};
use crate::daemon::state;

/// Bound on control-plane and narinfo request bodies. NAR PUTs stream and
/// are not subject to this.
const SMALL_BODY_LIMIT: usize = 4 * 1024 * 1024;

/// TTL for memoized backend lookup misses.
const NEGATIVE_TTL: Duration = Duration::from_secs(30);

/// Response body: buffered or streamed from a channel.
#[derive(Debug)]
enum ResponseBody {
    Full(Full<Bytes>),
    Channel(mpsc::Receiver<Result<Bytes, std::io::Error>>),
}

impl ResponseBody {
    fn full(data: impl Into<Bytes>) -> Self {
        Self::Full(Full::new(data.into()))
    }

    fn empty() -> Self {
        Self::Full(Full::new(Bytes::new()))
    }
}

impl HttpBody for ResponseBody {
    type Data = Bytes;
    type Error = std::io::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, std::io::Error>>> {
        match self.get_mut() {
            Self::Full(full) => Pin::new(full)
                .poll_frame(cx)
                .map(|opt| opt.map(|res| res.map_err(|e| match e {}))),
            Self::Channel(rx) => rx
                .poll_recv(cx)
                .map(|opt| opt.map(|res| res.map(Frame::data))),
        }
    }

    fn is_end_stream(&self) -> bool {
        match self {
            Self::Full(full) => full.is_end_stream(),
            Self::Channel(_) => false,
        }
    }

    fn size_hint(&self) -> SizeHint {
        match self {
            Self::Full(full) => full.size_hint(),
            Self::Channel(_) => SizeHint::default(),
        }
    }
}

/// Accept loop; returns when `shutdown` flips to `true`. In-flight
/// connections finish on their own tasks (the process exits only after the
/// post-drain SIGTERM path).
pub async fn serve(
    daemon: Arc<crate::daemon::Daemon>,
    listener: TcpListener,
    mut shutdown: watch::Receiver<bool>,
) {
    loop {
        let accepted = tokio::select! {
            accepted = listener.accept() => accepted,
            _ = shutdown.changed() => break,
        };
        let Ok((stream, peer)) = accepted else {
            continue;
        };
        let daemon = Arc::clone(&daemon);
        tokio::spawn(async move {
            let service = service_fn(move |req| {
                let daemon = Arc::clone(&daemon);
                async move { Ok::<_, Infallible>(handle(daemon, req).await) }
            });
            if let Err(e) = hyper::server::conn::http1::Builder::new()
                .serve_connection(TokioIo::new(stream), service)
                .await
            {
                tracing::debug!(%peer, error = %e, "connection error");
            }
        });
    }
}

/// Route one request; every response is traced.
async fn handle(
    daemon: Arc<crate::daemon::Daemon>,
    req: Request<Incoming>,
) -> Response<ResponseBody> {
    let method = req.method().clone();
    let path = req.uri().path().to_owned();
    let head = method == Method::HEAD;
    let response = match (&method, path.as_str()) {
        (&Method::GET | &Method::HEAD, "/nix-cache-info") => text_response(
            StatusCode::OK,
            format!(
                "StoreDir: /nix/store\nWantMassQuery: 1\nPriority: {}\n",
                daemon.config.priority
            ),
            head,
        ),
        (&Method::GET, "/healthz") => text_response(StatusCode::OK, "ok".to_owned(), false),
        (&Method::GET, "/api/status") => api_status(&daemon),
        (&Method::GET, "/api/metrics") => api_metrics(&daemon, &req),
        (&Method::POST, "/api/enqueue") => {
            let started = Instant::now();
            let response = api_enqueue(&daemon, req).await;
            if response.status() != StatusCode::UNAUTHORIZED {
                daemon.metrics.hook_served(started.elapsed());
            }
            response
        }
        (&Method::POST, "/api/drain") => api_drain(&daemon, req).await,
        (&Method::GET | &Method::HEAD, p) => {
            if let Some(hash) = narinfo_hash(p) {
                let started = Instant::now();
                let (response, outcome) = get_narinfo(&daemon, hash, head).await;
                daemon.metrics.narinfo_served(outcome, started.elapsed());
                response
            } else if let Some(name) = p.strip_prefix("/nar/") {
                // Latency here is time to response headers; the body
                // streams and its bytes are counted by the forwarder.
                let started = Instant::now();
                let response = get_nar(&daemon, name, head).await;
                daemon.metrics.nar_served(started.elapsed());
                response
            } else {
                not_found()
            }
        }
        (&Method::PUT, p) => {
            if let Some(hash) = narinfo_hash(p) {
                put_narinfo(&daemon, hash, req).await
            } else if let Some(name) = p.strip_prefix("/nar/") {
                put_nar(&daemon, name, req).await
            } else {
                not_found()
            }
        }
        _ => not_found(),
    };
    tracing::debug!(%method, %path, status = response.status().as_u16(), "handled");
    response
}

/// `/{32-char-nix-base32}.narinfo` -> the hash part.
fn narinfo_hash(path: &str) -> Option<&str> {
    let hash = path.strip_prefix('/')?.strip_suffix(".narinfo")?;
    (hash.len() == 32 && hash.bytes().all(is_nix_base32_byte)).then_some(hash)
}

fn is_nix_base32_byte(b: u8) -> bool {
    b.is_ascii_digit() || (b.is_ascii_lowercase() && !matches!(b, b'e' | b'o' | b't' | b'u'))
}

async fn get_narinfo(
    daemon: &crate::daemon::Daemon,
    hash: &str,
    head: bool,
) -> (Response<ResponseBody>, NarinfoOutcome) {
    if let Some(text) = daemon.local_narinfos.read().await.get(hash) {
        return (
            text_response(StatusCode::OK, text.clone(), head),
            NarinfoOutcome::Hit,
        );
    }
    if let Some(at) = daemon.negative.read().await.get(hash)
        && at.elapsed() < NEGATIVE_TTL
    {
        return (not_found(), NarinfoOutcome::Miss);
    }
    // Prefer this repository's locality copy even when cache.nixos.org also
    // has the path. Only redirect misses to the upstream cache.
    match daemon.lookup_found(hash).await {
        Ok(Some(entry)) => {
            return (
                text_response(StatusCode::OK, entry.header.narinfo.to_string(), head),
                NarinfoOutcome::Hit,
            );
        }
        Ok(None) => {}
        Err(e) => {
            tracing::warn!(%hash, error = %e, "backend lookup failed");
            return (
                text_response(
                    StatusCode::BAD_GATEWAY,
                    format!("backend lookup failed: {e}\n"),
                    head,
                ),
                NarinfoOutcome::Error,
            );
        }
    }
    if daemon.upstream.has(hash).await {
        tracing::debug!(%hash, "local miss served as 404: upstream has the path");
        return (not_found(), NarinfoOutcome::Upstream);
    }
    daemon
        .negative
        .write()
        .await
        .insert(hash.to_owned(), Instant::now());
    (not_found(), NarinfoOutcome::Miss)
}

async fn get_nar(daemon: &crate::daemon::Daemon, name: &str, head: bool) -> Response<ResponseBody> {
    let hash = match name.strip_suffix(".nar.zst") {
        Some(h) if h.len() == 32 && h.bytes().all(is_nix_base32_byte) => h,
        _ => return not_found(),
    };
    let entry = match daemon.lookup_found(hash).await {
        Ok(Some(entry)) => entry,
        Ok(None) => return not_found(),
        Err(e) => {
            tracing::warn!(%hash, error = %e, "backend lookup for nar failed");
            return text_response(
                StatusCode::BAD_GATEWAY,
                format!("backend lookup failed: {e}\n"),
                head,
            );
        }
    };
    let mut builder = Response::builder()
        .status(StatusCode::OK)
        .header("Content-Type", "application/octet-stream");
    if let Some(len) = entry.header.narinfo.file_size {
        builder = builder.header("Content-Length", len);
    }
    if head {
        return builder
            .body(ResponseBody::empty())
            .expect("static response parts");
    }
    let stream = match daemon.client.nar_stream(&entry, None).await {
        Ok(stream) => stream,
        Err(e) => {
            tracing::warn!(%hash, error = %e, "opening nar stream failed");
            return text_response(
                StatusCode::BAD_GATEWAY,
                format!("nar stream failed: {e}\n"),
                false,
            );
        }
    };
    let (tx, rx) = mpsc::channel::<Result<Bytes, std::io::Error>>(8);
    let metrics = Arc::clone(&daemon.metrics);
    tokio::spawn(async move {
        let mut stream = stream;
        loop {
            match stream.chunk().await {
                Ok(Some(chunk)) => {
                    metrics.nar_bytes(chunk.len() as u64);
                    if tx.send(Ok(chunk)).await.is_err() {
                        return;
                    }
                }
                Ok(None) => return,
                Err(e) => {
                    let _ = tx.send(Err(std::io::Error::other(e.to_string()))).await;
                    return;
                }
            }
        }
    });
    builder
        .body(ResponseBody::Channel(rx))
        .expect("static response parts")
}

async fn put_narinfo(
    daemon: &crate::daemon::Daemon,
    hash: &str,
    req: Request<Incoming>,
) -> Response<ResponseBody> {
    let Some(body) = read_small_body(req).await else {
        return text_response(
            StatusCode::BAD_REQUEST,
            "narinfo body too large\n".to_owned(),
            false,
        );
    };
    let Ok(text) = std::str::from_utf8(&body) else {
        return bad_request("narinfo is not UTF-8");
    };
    let narinfo = match NarInfo::parse(text) {
        Ok(n) => n,
        Err(e) => return bad_request(&format!("malformed narinfo: {e}")),
    };
    let store_path = match StorePath::parse(&narinfo.store_path) {
        Ok(p) => p,
        Err(e) => return bad_request(&format!("narinfo StorePath invalid: {e}")),
    };
    if store_path.hash_part() != hash {
        return bad_request("narinfo StorePath does not match the URL hash");
    }
    if !matches!(narinfo.compression.as_str(), "zstd" | "none") {
        tracing::warn!(
            %hash,
            compression = %narinfo.compression,
            "rejecting narinfo: unsupported compression"
        );
        return text_response(
            StatusCode::CONFLICT,
            format!(
                "compression '{}' not supported by this cache; \
                    use --compression zstd or none (`nix copy --to \
                    'http://127.0.0.1:PORT?compression=zstd'`)\n",
                narinfo.compression
            ),
            false,
        );
    }
    let nar_name = narinfo.url.strip_prefix("nar/").unwrap_or(&narinfo.url);
    let Some(spooled) = daemon.spool.take(nar_name).await else {
        tracing::warn!(%hash, url = %narinfo.url, "narinfo PUT before its NAR");
        return text_response(
            StatusCode::CONFLICT,
            "the NAR referenced by this narinfo has not been uploaded yet\n".to_owned(),
            false,
        );
    };

    let normalized_nar_hash = match verify_spooled_digests(hash, &narinfo, &spooled).await {
        Ok(h) => h,
        Err(reason) => return bad_request(&reason),
    };

    let mut adjusted = NarInfo {
        url: format!("nar/{hash}.nar.zst"),
        compression: "zstd".to_owned(),
        file_hash: Some(format!("sha256:{}", spooled.zstd_sha256_b32)),
        file_size: Some(spooled.zstd_len),
        nar_hash: normalized_nar_hash,
        ..narinfo
    };
    if let Some(signer) = &daemon.signer {
        adjusted.sign(&signer.key, &signer.name);
    }
    // Serve this narinfo locally right away: nix PUTs dependents only after
    // their references are GET-able.
    daemon
        .local_narinfos
        .write()
        .await
        .insert(hash.to_owned(), adjusted.to_string());
    daemon
        .enqueue_prepared(PreparedUpload {
            hash_part: hash.to_owned(),
            narinfo: adjusted,
            zstd_len: spooled.zstd_len,
            file: spooled.file,
            enqueued_at: Instant::now(),
        })
        .await;
    empty_response(StatusCode::CREATED)
}
/// Verify the client's declared NAR digest against what actually arrived.
/// Returns the normalized `NarHash` on success; on any mismatch the spool file
/// is removed and the rejection reason is returned for the caller to render as
/// a `bad_request` response. Keeping `hyper::Response` out of the `Err` variant
/// satisfies the `clippy::result_large_err` lint.
async fn verify_spooled_digests(
    hash: &str,
    narinfo: &NarInfo,
    spooled: &SpooledNar,
) -> Result<String, String> {
    let normalized_nar_hash = match pipeline::normalize_nar_hash(&narinfo.nar_hash) {
        Ok(h) => h,
        Err(e) => {
            let _ = tokio::fs::remove_file(&spooled.file).await;
            tracing::warn!(%hash, error = %e, "rejecting narinfo: invalid NarHash");
            return Err(format!("narinfo NarHash: {e}"));
        }
    };
    let received_hash = format!("sha256:{}", spooled.raw_sha256_b32);
    if normalized_nar_hash != received_hash || narinfo.nar_size != spooled.raw_len {
        tracing::warn!(
            %hash,
            declared = %normalized_nar_hash,
            received = %received_hash,
            declared_size = narinfo.nar_size,
            received_size = spooled.raw_len,
            "rejecting narinfo: NAR digest mismatch"
        );
        let _ = tokio::fs::remove_file(&spooled.file).await;
        return Err("NAR digest mismatch between narinfo and uploaded NAR".to_owned());
    }
    if narinfo.compression == "zstd"
        && let Some(declared_file_hash) = &narinfo.file_hash
        && let Ok(normalized) = pipeline::normalize_nar_hash(declared_file_hash)
        && normalized != format!("sha256:{}", spooled.zstd_sha256_b32)
    {
        tracing::warn!(%hash, "rejecting narinfo: FileHash mismatch on zstd body");
        let _ = tokio::fs::remove_file(&spooled.file).await;
        return Err("FileHash mismatch between narinfo and uploaded NAR".to_owned());
    }
    Ok(normalized_nar_hash)
}

async fn put_nar(
    daemon: &crate::daemon::Daemon,
    name: &str,
    req: Request<Incoming>,
) -> Response<ResponseBody> {
    if name.is_empty() || name.contains('/') || name.contains("..") {
        return bad_request("invalid nar name");
    }
    // Suffix match is deliberately case-sensitive: nix emits lowercase
    // `nar/<hash>.nar[.zst]` URLs and spool keys must match them exactly.
    // (strip_suffix, not ends_with, keeps clippy's case-insensitivity lint away)
    let encoding = if name.strip_suffix(".nar.zst").is_some() {
        NarEncoding::Zstd
    } else if name.strip_suffix(".nar").is_some() {
        NarEncoding::Raw
    } else {
        tracing::warn!(%name, "rejecting NAR PUT: unsupported compression suffix");
        return text_response(
            StatusCode::CONFLICT,
            "only .nar (uncompressed) and .nar.zst uploads are supported; \
                use `nix copy` with ?compression=zstd or none\n"
                .to_owned(),
            false,
        );
    };
    let dest = daemon.spool_dir.join(format!("put-{name}.spool"));
    let (tx, rx) = mpsc::channel::<Vec<u8>>(8);
    let spool_task = tokio::spawn(crate::daemon::spool::spool_body(
        encoding,
        dest,
        daemon.config.zstd_level,
        rx,
    ));
    let mut body = req.into_body();
    let mut body_error = None;
    while let Some(frame) = body.frame().await {
        match frame {
            Ok(frame) => {
                if let Ok(data) = frame.into_data()
                    && tx.send(data.to_vec()).await.is_err()
                {
                    break;
                }
            }
            Err(e) => {
                body_error = Some(e);
                break;
            }
        }
    }
    drop(tx);
    let spooled = match spool_task.await {
        Ok(Ok(spooled)) => spooled,
        Ok(Err(e)) => {
            tracing::warn!(%name, error = %e, "spooling NAR body failed");
            let status = if e.kind() == std::io::ErrorKind::InvalidData {
                StatusCode::BAD_REQUEST
            } else {
                StatusCode::INTERNAL_SERVER_ERROR
            };
            return text_response(status, format!("spooling NAR failed: {e}\n"), false);
        }
        Err(join) => {
            tracing::warn!(%name, error = %join, "spool task panicked");
            return text_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "spool task failed\n".to_owned(),
                false,
            );
        }
    };
    if let Some(e) = body_error {
        tracing::warn!(%name, error = %e, "NAR PUT body aborted");
        let _ = tokio::fs::remove_file(&spooled.file).await;
        return bad_request("request body aborted");
    }
    daemon.spool.insert(name.to_owned(), spooled).await;
    empty_response(StatusCode::CREATED)
}

async fn api_enqueue(
    daemon: &crate::daemon::Daemon,
    req: Request<Incoming>,
) -> Response<ResponseBody> {
    if !authorized(daemon, &req) {
        return empty_response(StatusCode::UNAUTHORIZED);
    }
    let Some(body) = read_small_body(req).await else {
        return bad_request("enqueue body too large");
    };
    let Ok(value) = serde_json::from_slice::<serde_json::Value>(&body) else {
        return bad_request("enqueue body is not JSON");
    };
    let Some(out_paths) = value.get("out_paths").and_then(serde_json::Value::as_array) else {
        return bad_request("enqueue body lacks out_paths");
    };
    let drv_path = value
        .get("drv_path")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("");
    let mut paths = Vec::with_capacity(out_paths.len());
    for raw in out_paths.iter().filter_map(serde_json::Value::as_str) {
        match StorePath::parse(raw) {
            Ok(p) => paths.push(p),
            Err(e) => {
                tracing::warn!(path = %raw, error = %e, "ignoring invalid enqueue path");
            }
        }
    }
    tracing::debug!(drv = %drv_path, count = paths.len(), "enqueue request");
    let queued = daemon.enqueue_paths(paths).await;
    json_response(
        StatusCode::ACCEPTED,
        &serde_json::json!({ "queued": queued }),
    )
}

async fn api_drain(
    daemon: &crate::daemon::Daemon,
    req: Request<Incoming>,
) -> Response<ResponseBody> {
    if !authorized(daemon, &req) {
        return empty_response(StatusCode::UNAUTHORIZED);
    }
    let Some(body) = read_small_body(req).await else {
        return bad_request("drain body too large");
    };
    let deadline_secs = serde_json::from_slice::<serde_json::Value>(&body)
        .ok()
        .and_then(|v| v.get("deadline_secs").and_then(serde_json::Value::as_u64))
        .unwrap_or(60);
    let snap = pipeline::drain(daemon, Duration::from_secs(deadline_secs)).await;
    let hook_failures = state::count_hook_failures(&daemon.config.state_file);
    tracing::info!(
        uploaded = snap.uploaded,
        already_present = snap.already_present,
        failed = snap.failed,
        pending = snap.pending,
        passive_failed = snap.passive.failed,
        passive_pending = snap.passive.pending,
        hook_failures,
        "drain complete"
    );
    json_response(
        StatusCode::OK,
        &serde_json::to_value(crate::daemon::control::DrainReport {
            uploaded: snap.uploaded,
            already_present: snap.already_present,
            failed: snap.failed,
            pending: snap.pending,
            write_denied: snap.write_denied,
            passive: crate::daemon::control::OutcomeReport {
                uploaded: snap.passive.uploaded,
                already_present: snap.passive.already_present,
                failed: snap.passive.failed,
                pending: snap.passive.pending,
                write_denied: snap.passive.write_denied,
            },
            hook_failures,
        })
        .expect("DrainReport serialization is infallible"),
    )
}

fn api_status(daemon: &crate::daemon::Daemon) -> Response<ResponseBody> {
    let snap = daemon.counters.snapshot();
    json_response(
        StatusCode::OK,
        &serde_json::json!({
            "uploaded": snap.uploaded,
            "already_present": snap.already_present,
            "failed": snap.failed,
            "pending": snap.pending,
            "write_denied": snap.write_denied,
            "passive": {
                "uploaded": snap.passive.uploaded,
                "already_present": snap.passive.already_present,
                "failed": snap.passive.failed,
                "pending": snap.passive.pending,
                "write_denied": snap.passive.write_denied,
            },
            "hook_failures": state::count_hook_failures(&daemon.config.state_file),
        }),
    )
}

/// `GET /api/metrics`: the frozen metrics contract, same bearer token as
/// the rest of the control API.
fn api_metrics(daemon: &crate::daemon::Daemon, req: &Request<Incoming>) -> Response<ResponseBody> {
    if !authorized(daemon, req) {
        return empty_response(StatusCode::UNAUTHORIZED);
    }
    let report = daemon.metrics.report(
        &daemon.counters.snapshot(),
        state::count_hook_failures(&daemon.config.state_file),
    );
    json_response(StatusCode::OK, &report)
}

/// Bearer-token check.
fn authorized(daemon: &crate::daemon::Daemon, req: &Request<Incoming>) -> bool {
    req.headers()
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .is_some_and(|token| token_eq(token, &daemon.token))
}

/// Constant-time-enough equality: compare fixed-length digests so neither
/// length nor prefix timing leaks token bytes.
fn token_eq(a: &str, b: &str) -> bool {
    Sha256::digest(a.as_bytes()) == Sha256::digest(b.as_bytes())
}

async fn read_small_body(req: Request<Incoming>) -> Option<Bytes> {
    Limited::new(req.into_body(), SMALL_BODY_LIMIT)
        .collect()
        .await
        .ok()
        .map(http_body_util::Collected::to_bytes)
}

fn text_response(status: StatusCode, body: String, head: bool) -> Response<ResponseBody> {
    let builder = Response::builder()
        .status(status)
        .header("Content-Type", "text/x-nix-narinfo; charset=utf-8")
        .header("Content-Length", body.len());
    let payload = if head {
        ResponseBody::empty()
    } else {
        ResponseBody::full(body)
    };
    builder.body(payload).expect("static response parts")
}

fn json_response(status: StatusCode, value: &serde_json::Value) -> Response<ResponseBody> {
    Response::builder()
        .status(status)
        .header("Content-Type", "application/json")
        .body(ResponseBody::full(value.to_string()))
        .expect("static response parts")
}

fn empty_response(status: StatusCode) -> Response<ResponseBody> {
    Response::builder()
        .status(status)
        .body(ResponseBody::empty())
        .expect("static response parts")
}

fn not_found() -> Response<ResponseBody> {
    empty_response(StatusCode::NOT_FOUND)
}

fn bad_request(reason: &str) -> Response<ResponseBody> {
    tracing::warn!(%reason, "bad request");
    text_response(StatusCode::BAD_REQUEST, format!("{reason}\n"), false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn narinfo_hash_accepts_only_valid_hashes() {
        let hash = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        assert_eq!(narinfo_hash(&format!("/{hash}.narinfo")), Some(hash));
        assert_eq!(narinfo_hash("/short.narinfo"), None);
        assert_eq!(narinfo_hash("/nix-cache-info"), None);
        // 'e' is outside the nix-base32 alphabet.
        assert_eq!(narinfo_hash(&format!("/{}.narinfo", "e".repeat(32))), None);
        assert_eq!(narinfo_hash(&format!("/{hash}.narinfo.bak")), None);
    }

    #[test]
    fn token_eq_matches_exactly() {
        assert!(token_eq("abc123", "abc123"));
        assert!(!token_eq("abc123", "abc124"));
        assert!(!token_eq("abc123", "abc1234"));
        assert!(!token_eq("", "abc123"));
    }
}
