//! Upload pipeline: queue -> dedup -> upstream cutoff -> `nix path-info`
//! -> NAR encode + zstd + verify -> packed upload.
//!
//! Per-path failures are counted and traced, never fatal to the daemon;
//! digest mismatches refuse the upload outright.

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::io::{AsyncRead, ReadBuf};
use tokio::sync::{Semaphore, mpsc};
use tokio::time::Instant;

use gha_cache_backend::UploadOutcome;
use gha_cache_nar::{NarInfo, StorePath, nix_base32_decode, nix_base32_encode};

use crate::counters::{Outcome, Snapshot};
use crate::spool;
use crate::uring::DataPath;

/// Max store paths batched into one `nix path-info --json` subprocess.
const PATH_INFO_BATCH: usize = 32;

/// One unit of queued work.
#[derive(Debug)]
pub enum Job {
    /// Locally built store paths to encode and upload, stamped with their
    /// enqueue time (feeds the queue-wait and durability histograms).
    Paths(Vec<StorePath>, std::time::Instant),
    /// A client-supplied entry already spooled and verified (`nix copy`
    /// PUT route); skips encoding entirely. Boxed: this variant is an
    /// order of magnitude larger than [`Job::Paths`].
    Prepared(Box<PreparedUpload>),
}

/// A ready-to-upload packed entry backed by a spool file.
#[derive(Debug)]
pub struct PreparedUpload {
    /// Store path hash part (cache key input).
    pub hash_part: String,
    /// Final narinfo (URL/compression/FileHash already adjusted).
    pub narinfo: NarInfo,
    /// Spool file with the zstd NAR bytes.
    pub file: PathBuf,
    /// Length of `file` in bytes.
    pub zstd_len: u64,
    /// When the entry entered the queue (queue-wait and durability
    /// metrics).
    pub enqueued_at: std::time::Instant,
}

/// Pipeline consumer: run until the queue closes.
pub async fn run(daemon: Arc<crate::Daemon>, mut rx: mpsc::Receiver<Job>) {
    let sem = Arc::new(Semaphore::new(daemon.config.upload_jobs.max(1)));
    // Per-process dedup: a path enqueued twice (hook + event race, repeated
    // builds) settles silently the second time.
    let mut seen: HashSet<String> = HashSet::new();
    while let Some(job) = rx.recv().await {
        let mut paths: Vec<(StorePath, std::time::Instant)> = Vec::new();
        let mut prepared: Vec<PreparedUpload> = Vec::new();
        absorb(&daemon, job, &mut seen, &mut paths, &mut prepared);
        while paths.len() < PATH_INFO_BATCH
            && let Ok(job) = rx.try_recv()
        {
            absorb(&daemon, job, &mut seen, &mut paths, &mut prepared);
        }
        for p in prepared {
            let daemon = Arc::clone(&daemon);
            let sem = Arc::clone(&sem);
            tokio::spawn(upload_prepared(daemon, sem, p));
        }
        if !paths.is_empty() {
            tokio::spawn(handle_batch(Arc::clone(&daemon), Arc::clone(&sem), paths));
        }
    }
}

fn absorb(
    daemon: &crate::Daemon,
    job: Job,
    seen: &mut HashSet<String>,
    paths: &mut Vec<(StorePath, std::time::Instant)>,
    prepared: &mut Vec<PreparedUpload>,
) {
    match job {
        Job::Paths(list, enqueued_at) => {
            for path in list {
                if seen.insert(path.hash_part().to_owned()) {
                    paths.push((path, enqueued_at));
                } else {
                    tracing::debug!(path = path.as_str(), "duplicate enqueue; skipping");
                    daemon.counters.settle(Outcome::Duplicate);
                }
            }
        }
        Job::Prepared(p) => {
            if seen.insert(p.hash_part.clone()) {
                prepared.push(*p);
            } else {
                tracing::debug!(hash = %p.hash_part, "duplicate prepared entry; skipping");
                let _ = std::fs::remove_file(&p.file);
                daemon.counters.settle(Outcome::Duplicate);
            }
        }
    }
}

async fn handle_batch(
    daemon: Arc<crate::Daemon>,
    sem: Arc<Semaphore>,
    paths: Vec<(StorePath, std::time::Instant)>,
) {
    let mut remaining = Vec::with_capacity(paths.len());
    for (path, enqueued_at) in paths {
        if daemon.upstream.has(path.hash_part()).await {
            tracing::debug!(
                path = path.as_str(),
                "upstream already has it; skipping upload"
            );
            daemon.counters.settle(Outcome::AlreadyPresent);
        } else {
            remaining.push((path, enqueued_at));
        }
    }
    if remaining.is_empty() {
        return;
    }
    let batch: Vec<StorePath> = remaining.iter().map(|(p, _)| p.clone()).collect();
    let info = query_path_info_resilient(&batch).await;
    for (path, enqueued_at) in remaining {
        if let Some(pi) = info.get(path.as_str()) {
            let daemon = Arc::clone(&daemon);
            let sem = Arc::clone(&sem);
            tokio::spawn(upload_path(daemon, sem, path, enqueued_at, pi.clone()));
        } else {
            tracing::warn!(
                path = path.as_str(),
                "nix path-info has no valid record; failing path"
            );
            daemon.counters.settle(Outcome::Failed);
        }
    }
}

async fn upload_path(
    daemon: Arc<crate::Daemon>,
    sem: Arc<Semaphore>,
    path: StorePath,
    enqueued_at: std::time::Instant,
    info: PathInfo,
) {
    let _permit = sem
        .acquire_owned()
        .await
        .expect("upload semaphore never closed");
    daemon.metrics.queue_waited(enqueued_at.elapsed());
    let spool_file = daemon
        .spool_dir
        .join(format!("pl-{}.nar.zst", path.hash_part()));
    let encoded = {
        let source = PathBuf::from(path.as_str());
        let dest = spool_file.clone();
        let level = daemon.config.zstd_level;
        tokio::task::spawn_blocking(move || spool::encode_to_spool(&source, &dest, level)).await
    };
    let encoded = match encoded {
        Ok(Ok(encoded)) => encoded,
        Ok(Err(e)) => {
            tracing::warn!(path = path.as_str(), error = %e, "NAR encode failed");
            daemon.counters.settle(Outcome::Failed);
            return;
        }
        Err(join) => {
            tracing::warn!(path = path.as_str(), error = %join, "NAR encode task panicked");
            daemon.counters.settle(Outcome::Failed);
            return;
        }
    };

    let nar_hash = format!("sha256:{}", encoded.raw_sha256_b32);
    if nar_hash != info.nar_hash || encoded.raw_len != info.nar_size {
        tracing::warn!(
            path = path.as_str(),
            got_hash = %nar_hash,
            want_hash = %info.nar_hash,
            got_size = encoded.raw_len,
            want_size = info.nar_size,
            "NAR digest mismatch vs nix path-info; refusing to upload corrupt entry"
        );
        daemon.counters.settle(Outcome::Failed);
        let _ = tokio::fs::remove_file(&spool_file).await;
        return;
    }

    let mut narinfo = NarInfo {
        store_path: path.as_str().to_owned(),
        url: format!("nar/{}.nar.zst", path.hash_part()),
        compression: "zstd".to_owned(),
        file_hash: Some(format!("sha256:{}", encoded.zstd_sha256_b32)),
        file_size: Some(encoded.zstd_len),
        nar_hash,
        nar_size: encoded.raw_len,
        references: info.references,
        deriver: info.deriver,
        sigs: Vec::new(),
        ca: None,
    };
    if let Some(signer) = &daemon.signer {
        narinfo.sign(&signer.key, &signer.name);
    }
    finish_upload(
        &daemon,
        path.hash_part(),
        &narinfo,
        &spool_file,
        encoded.zstd_len,
        enqueued_at,
    )
    .await;
}

async fn upload_prepared(daemon: Arc<crate::Daemon>, sem: Arc<Semaphore>, p: PreparedUpload) {
    let _permit = sem
        .acquire_owned()
        .await
        .expect("upload semaphore never closed");
    daemon.metrics.queue_waited(p.enqueued_at.elapsed());
    finish_upload(
        &daemon,
        &p.hash_part,
        &p.narinfo,
        &p.file,
        p.zstd_len,
        p.enqueued_at,
    )
    .await;
}

async fn finish_upload(
    daemon: &crate::Daemon,
    hash_part: &str,
    narinfo: &NarInfo,
    file: &Path,
    zstd_len: u64,
    enqueued_at: std::time::Instant,
) {
    daemon.metrics.twirp_upload();
    let reader = spooled_reader(daemon.data_path.clone(), file.to_path_buf());
    match daemon
        .client
        .upload(hash_part, narinfo, reader, zstd_len)
        .await
    {
        Ok(outcome) => {
            let settled = match outcome {
                UploadOutcome::Uploaded => {
                    daemon
                        .metrics
                        .uploaded(narinfo.nar_size, zstd_len, enqueued_at.elapsed());
                    Outcome::Uploaded
                }
                UploadOutcome::AlreadyExists => Outcome::AlreadyPresent,
                UploadOutcome::WriteDenied => {
                    if !daemon.write_denied_warned.swap(true, Ordering::Relaxed) {
                        tracing::warn!(
                            "cache write denied by policy; uploads are skipped for this run"
                        );
                    }
                    Outcome::WriteDenied
                }
            };
            daemon.counters.settle(settled);
            daemon
                .local_narinfos
                .write()
                .await
                .insert(hash_part.to_owned(), narinfo.to_string());
        }
        Err(e) => {
            daemon.metrics.twirp_failure(&e);
            tracing::warn!(hash = %hash_part, error = %e, "upload failed");
            daemon.counters.settle(Outcome::Failed);
        }
    }
    let _ = tokio::fs::remove_file(file).await;
}

/// Wait until `pending == 0` or `deadline` elapses; returns the final
/// counter snapshot. Enqueues stay open throughout (builds may continue
/// while the post step drains).
pub async fn drain(daemon: &crate::Daemon, deadline: Duration) -> Snapshot {
    let end = Instant::now() + deadline;
    loop {
        let snap = daemon.counters.snapshot();
        if snap.pending == 0 || Instant::now() >= end {
            return snap;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// `AsyncRead` over chunks produced by the blocking data path (`io_uring`
/// worker or plain reads; see `crate::uring`).
#[derive(Debug)]
pub struct ChunkReader {
    rx: mpsc::Receiver<std::io::Result<Vec<u8>>>,
    current: Option<(Vec<u8>, usize)>,
}

/// Stream `file` through the selected data path as an `AsyncRead` for the
/// blob uploader.
#[must_use]
pub fn spooled_reader(data_path: DataPath, file: PathBuf) -> ChunkReader {
    let (tx, rx) = mpsc::channel(4);
    tokio::task::spawn_blocking(move || {
        let iter = match data_path.read_file_chunks(&file) {
            Ok(iter) => iter,
            Err(e) => {
                let _ = tx.blocking_send(Err(e));
                return;
            }
        };
        for chunk in iter {
            if tx.blocking_send(chunk).is_err() {
                return;
            }
        }
    });
    ChunkReader { rx, current: None }
}

impl AsyncRead for ChunkReader {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        loop {
            if let Some((chunk, pos)) = &mut this.current {
                let n = buf.remaining().min(chunk.len() - *pos);
                buf.put_slice(&chunk[*pos..*pos + n]);
                *pos += n;
                if *pos == chunk.len() {
                    this.current = None;
                }
                return Poll::Ready(Ok(()));
            }
            match this.rx.poll_recv(cx) {
                Poll::Ready(Some(Ok(chunk))) => {
                    if !chunk.is_empty() {
                        this.current = Some((chunk, 0));
                    }
                }
                Poll::Ready(Some(Err(e))) => return Poll::Ready(Err(e)),
                Poll::Ready(None) => return Poll::Ready(Ok(())),
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

/// Metadata for one valid store path from `nix path-info --json`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PathInfo {
    /// `sha256:<nix-base32>` (normalized from either JSON schema).
    pub nar_hash: String,
    pub nar_size: u64,
    /// Reference basenames, sorted.
    pub references: Vec<String>,
    /// Deriver basename.
    pub deriver: Option<String>,
}

/// `nix path-info` output could not be used.
#[derive(Debug)]
pub enum PathInfoError {
    /// Subprocess failed to spawn or exited non-zero.
    Subprocess(String),
    /// Output was not valid JSON.
    Json(serde_json::Error),
    /// A record had a missing or malformed field.
    Schema(String),
}

impl fmt::Display for PathInfoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Subprocess(msg) => write!(f, "nix path-info failed: {msg}"),
            Self::Json(e) => write!(f, "nix path-info output is not JSON: {e}"),
            Self::Schema(msg) => write!(f, "unrecognized nix path-info schema: {msg}"),
        }
    }
}

impl std::error::Error for PathInfoError {}

/// Query `nix path-info --json` for a batch, falling back to per-path
/// queries when the batch call fails (one bad path must not fail its
/// batchmates). Paths absent from the result map are failures.
async fn query_path_info_resilient(paths: &[StorePath]) -> HashMap<String, PathInfo> {
    match query_path_info(paths).await {
        Ok(map) => map,
        Err(e) if paths.len() > 1 => {
            tracing::warn!(error = %e, "batched nix path-info failed; retrying individually");
            let mut merged = HashMap::new();
            for path in paths {
                match query_path_info(std::slice::from_ref(path)).await {
                    Ok(map) => merged.extend(map),
                    Err(single) => {
                        tracing::warn!(path = path.as_str(), error = %single, "nix path-info failed");
                    }
                }
            }
            merged
        }
        Err(e) => {
            tracing::warn!(error = %e, "nix path-info failed");
            HashMap::new()
        }
    }
}

async fn query_path_info(paths: &[StorePath]) -> Result<HashMap<String, PathInfo>, PathInfoError> {
    let mut cmd = tokio::process::Command::new("nix");
    cmd.args([
        "--extra-experimental-features",
        "nix-command",
        "path-info",
        "--json",
    ]);
    for p in paths {
        cmd.arg(p.as_str());
    }
    let output = cmd
        .output()
        .await
        .map_err(|e| PathInfoError::Subprocess(e.to_string()))?;
    if !output.status.success() {
        return Err(PathInfoError::Subprocess(format!(
            "{}: {}",
            output.status,
            String::from_utf8_lossy(&output.stderr).trim()
        )));
    }
    parse_path_info(&String::from_utf8_lossy(&output.stdout))
}

/// Parse both known `nix path-info --json` schemas
/// (; plan contingency: 2.18 array-of-objects with a
/// `path` field vs 2.19+/2.24 map keyed by store path). A third shape is a
/// [`PathInfoError::Schema`] for the affected output, never a crash.
///
/// # Errors
///
/// [`PathInfoError`] on JSON or schema violations; individual `null`
/// records (invalid paths in the map schema) are silently absent from the
/// result.
pub fn parse_path_info(raw: &str) -> Result<HashMap<String, PathInfo>, PathInfoError> {
    let value: serde_json::Value = serde_json::from_str(raw).map_err(PathInfoError::Json)?;
    let mut out = HashMap::new();
    match value {
        serde_json::Value::Array(items) => {
            for item in items {
                let obj = item
                    .as_object()
                    .ok_or_else(|| PathInfoError::Schema("array item is not an object".into()))?;
                let path = obj
                    .get("path")
                    .and_then(serde_json::Value::as_str)
                    .ok_or_else(|| PathInfoError::Schema("array item lacks a path".into()))?;
                if obj.get("valid").and_then(serde_json::Value::as_bool) == Some(false) {
                    continue;
                }
                out.insert(path.to_owned(), record_from(obj)?);
            }
        }
        serde_json::Value::Object(map) => {
            for (path, item) in map {
                if item.is_null() {
                    // 2.19+ marks invalid paths as null values.
                    continue;
                }
                let obj = item.as_object().ok_or_else(|| {
                    PathInfoError::Schema(format!("record for {path} is not an object"))
                })?;
                out.insert(path, record_from(obj)?);
            }
        }
        _ => {
            return Err(PathInfoError::Schema(
                "top level is neither array nor object".into(),
            ));
        }
    }
    Ok(out)
}

fn record_from(
    obj: &serde_json::Map<String, serde_json::Value>,
) -> Result<PathInfo, PathInfoError> {
    let nar_hash_raw = obj
        .get("narHash")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| PathInfoError::Schema("missing narHash".into()))?;
    let nar_size = obj
        .get("narSize")
        .and_then(serde_json::Value::as_u64)
        .ok_or_else(|| PathInfoError::Schema("missing narSize".into()))?;
    let mut references: Vec<String> = obj
        .get("references")
        .and_then(serde_json::Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(serde_json::Value::as_str)
                .map(store_basename)
                .collect()
        })
        .unwrap_or_default();
    references.sort_unstable();
    references.dedup();
    let deriver = obj
        .get("deriver")
        .and_then(serde_json::Value::as_str)
        .filter(|d| *d != "unknown-deriver")
        .map(store_basename);
    Ok(PathInfo {
        nar_hash: normalize_nar_hash(nar_hash_raw)?,
        nar_size,
        references,
        deriver,
    })
}

fn store_basename(path: &str) -> String {
    path.strip_prefix("/nix/store/").unwrap_or(path).to_owned()
}

/// Normalize a `narHash` to `sha256:<nix-base32>`.
///
/// Accepts the SRI form `sha256-<base64>` and the nix form
/// `sha256:<nix-base32 or base64>`; everything is re-rendered as nix-base32
/// (the narinfo `NarHash` wire form).
///
/// # Errors
///
/// [`PathInfoError::Schema`] on unknown algorithms or undecodable digests.
pub fn normalize_nar_hash(raw: &str) -> Result<String, PathInfoError> {
    let rest = raw
        .strip_prefix("sha256-")
        .or_else(|| raw.strip_prefix("sha256:"))
        .ok_or_else(|| PathInfoError::Schema(format!("unsupported narHash algorithm: {raw}")))?;
    // nix-base32 sha256 is exactly 52 chars; SRI/base64 is 44 with padding.
    if rest.len() == 52
        && let Ok(bytes) = nix_base32_decode(rest)
    {
        return Ok(format!("sha256:{}", nix_base32_encode(&bytes)));
    }
    let decoded = data_encoding::BASE64
        .decode(rest.as_bytes())
        .map_err(|e| PathInfoError::Schema(format!("undecodable narHash {raw}: {e}")))?;
    if decoded.len() != 32 {
        return Err(PathInfoError::Schema(format!(
            "narHash {raw} decodes to {} bytes, want 32",
            decoded.len()
        )));
    }
    Ok(format!("sha256:{}", nix_base32_encode(&decoded)))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn b32() -> String {
        nix_base32_encode(&[7_u8; 32])
    }

    #[test]
    fn normalize_keeps_nix_base32() {
        let b32 = b32();
        let normalized = normalize_nar_hash(&format!("sha256:{b32}")).unwrap();
        assert_eq!(normalized, format!("sha256:{b32}"));
    }

    #[test]
    fn normalize_converts_sri_base64() {
        let sri = format!("sha256-{}", data_encoding::BASE64.encode(&[7_u8; 32]));
        assert_eq!(
            normalize_nar_hash(&sri).unwrap(),
            format!("sha256:{}", b32())
        );
    }

    #[test]
    fn normalize_rejects_other_algorithms_and_garbage() {
        assert!(normalize_nar_hash("md5:abcdef").is_err());
        assert!(normalize_nar_hash("sha256:!!!").is_err());
        assert!(normalize_nar_hash("sha256-dG9vc2hvcnQ=").is_err());
    }

    #[test]
    fn parses_map_schema_with_null_invalids() {
        let sri = data_encoding::BASE64.encode(&[7_u8; 32]);
        let raw = format!(
            r#"{{
                "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-pkg": {{
                "narHash": "sha256-{sri}",
                "narSize": 1234,
                "references": [
                    "/nix/store/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb-dep",
                    "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-pkg"
                ],
                "deriver": "/nix/store/cccccccccccccccccccccccccccccccc-pkg.drv"
                }},
                "/nix/store/dddddddddddddddddddddddddddddddd-gone": null
            }}"#
        );
        let map = parse_path_info(&raw).unwrap();
        assert_eq!(map.len(), 1);
        let info = &map["/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-pkg"];
        assert_eq!(info.nar_hash, format!("sha256:{}", b32()));
        assert_eq!(info.nar_size, 1234);
        assert_eq!(
            info.references,
            vec![
                "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-pkg".to_owned(),
                "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb-dep".to_owned()
            ]
        );
        assert_eq!(
            info.deriver.as_deref(),
            Some("cccccccccccccccccccccccccccccccc-pkg.drv")
        );
    }

    #[test]
    fn parses_array_schema() {
        let raw = format!(
            r#"[{{
                "path": "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-pkg",
                "narHash": "sha256:{}",
                "narSize": 99,
                "references": []
            }}]"#,
            b32()
        );
        let map = parse_path_info(&raw).unwrap();
        let info = &map["/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-pkg"];
        assert_eq!(info.nar_size, 99);
        assert!(info.references.is_empty());
        assert_eq!(info.deriver, None);
    }

    #[test]
    fn third_schema_shape_is_an_error_not_a_panic() {
        assert!(parse_path_info("42").is_err());
        assert!(parse_path_info(r#"{"x": "not an object"}"#).is_err());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn chunk_reader_streams_file_contents() {
        use tokio::io::AsyncReadExt as _;
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock after epoch")
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "gha-cache-chunkreader-{}-{nanos}",
            std::process::id()
        ));
        let payload = b"streamed payload".repeat(3000);
        std::fs::write(&path, &payload).unwrap();
        let (dp, _status) = DataPath::probe(Some(false));
        let mut reader = spooled_reader(dp, path.clone());
        let mut collected = Vec::new();
        reader.read_to_end(&mut collected).await.unwrap();
        assert_eq!(collected, payload);
        std::fs::remove_file(&path).unwrap();
    }
}
