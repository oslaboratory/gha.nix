//! The `GNC1` packed header and the cache backend's lookup and upload contract.

use std::fmt::{self, Write as _};
use std::path::PathBuf;

use bytes::Bytes;
use http_body::Body;
use http_body_util::{BodyExt as _, combinators::UnsyncBoxBody};
use sha2::{Digest, Sha256};
use tokio::time::Instant;
use url::Url;

use crate::nar::{Compression, NarInfo, NarInfoError, StoreHash, StorePath};

use super::blob::{BlobIdentity, BlobReader, BlobWriter, PackedUpload};
use super::retry::{
    GatePermitResult, RatePacer, RetryFailure, RetryOutcome, RetryPolicy, WriteGate,
};
use super::twirp::{CreateResult, FinalizeResult, PACER_SCOPE, TwirpClient};
use super::{BackendEnv, BackendError, BackendServiceMetrics, ErrorClass, TwirpCode, http_client};

pub const MAGIC: [u8; 4] = *b"GNC1";
pub const MAX_NARINFO_LEN: u32 = 1024 * 1024;
const HEADER_BYTES: usize = 8;
const PROBE_WINDOW: u64 = 64 * 1024;
const VERSION_SUFFIX: &str = "|zstd|1.0";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CacheClass {
    Durable,
    Passive,
}

impl CacheClass {
    #[must_use]
    pub fn key(self, hash: StoreHash) -> String {
        format!("{}{hash}", self.prefix())
    }

    #[must_use]
    pub const fn prefix(self) -> &'static str {
        match self {
            Self::Durable => "nix/v1/",
            Self::Passive => "nix/passive/v1/",
        }
    }
}

// Lookup receives just the store hash, so the version must derive from the key
// rather than from the name or the full path.
fn cache_version(key: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(key.as_bytes());
    hasher.update(VERSION_SUFFIX.as_bytes());
    data_encoding::HEXLOWER.encode(&hasher.finalize())
}

#[derive(Clone, PartialEq, Eq)]
pub struct PackedHeader {
    pub narinfo: NarInfo,
    pub nar_offset: u64,
}

impl fmt::Debug for PackedHeader {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PackedHeader")
            .field("nar_offset", &self.nar_offset)
            .finish_non_exhaustive()
    }
}

#[derive(Debug, thiserror::Error)]
pub enum PackedError {
    #[error("bad packed entry magic {0:02x?} (expected GNC1)")]
    BadMagic([u8; 4]),
    #[error("truncated packed header: have {have} bytes, need {need}")]
    Truncated { have: usize, need: usize },
    #[error("narinfo length {0} exceeds the 1 MiB bound")]
    TooLarge(u32),
    #[error("packed narinfo is not UTF-8")]
    NotUtf8,
    #[error("packed narinfo: {0}")]
    NarInfo(#[from] NarInfoError),
}

/// Serialize `GNC1`, the little-endian narinfo length, and the narinfo bytes.
///
/// # Errors
///
/// Fails when the narinfo exceeds the format's 1 MiB limit.
///
/// # Panics
///
/// Only if the internal formatter fails without recording an overflow.
pub fn write_packed_header(narinfo: &NarInfo) -> Result<Vec<u8>, PackedError> {
    let mut writer = HeaderWriter {
        bytes: Vec::with_capacity(1024),
        overflow: None,
    };
    writer.bytes.extend_from_slice(&MAGIC);
    writer.bytes.extend_from_slice(&[0; 4]);
    write!(writer, "{narinfo}").map_err(|_| {
        PackedError::TooLarge(
            writer
                .overflow
                .expect("the header writer only fails on overflow"),
        )
    })?;
    let len = u32::try_from(writer.bytes.len() - HEADER_BYTES)
        .map_err(|_| PackedError::TooLarge(u32::MAX))?;
    writer.bytes[4..HEADER_BYTES].copy_from_slice(&len.to_le_bytes());
    Ok(writer.bytes)
}

struct HeaderWriter {
    bytes: Vec<u8>,
    overflow: Option<u32>,
}

impl fmt::Write for HeaderWriter {
    fn write_str(&mut self, text: &str) -> fmt::Result {
        let size = (self.bytes.len() - HEADER_BYTES).saturating_add(text.len());
        if size > MAX_NARINFO_LEN as usize {
            self.overflow = Some(u32::try_from(size).unwrap_or(u32::MAX));
            return Err(fmt::Error);
        }
        self.bytes.extend_from_slice(text.as_bytes());
        Ok(())
    }
}

/// Parse the packed header without reading or allocating the compressed NAR.
///
/// # Errors
///
/// [`PackedError::Truncated`] reports the next total prefix length to read.
/// Other errors mean the header cannot be decoded.
pub fn parse_packed_header(bytes: &[u8]) -> Result<PackedHeader, PackedError> {
    let truncated = |need| PackedError::Truncated {
        have: bytes.len(),
        need,
    };
    let (magic, rest) = bytes
        .split_first_chunk::<4>()
        .ok_or_else(|| truncated(HEADER_BYTES))?;
    if *magic != MAGIC {
        return Err(PackedError::BadMagic(*magic));
    }
    let (len, narinfo) = rest
        .split_first_chunk::<4>()
        .ok_or_else(|| truncated(HEADER_BYTES))?;
    let len = u32::from_le_bytes(*len);
    if len > MAX_NARINFO_LEN {
        return Err(PackedError::TooLarge(len));
    }
    let need = HEADER_BYTES + len as usize;
    let text = std::str::from_utf8(narinfo.get(..len as usize).ok_or_else(|| truncated(need))?)
        .map_err(|_| PackedError::NotUtf8)?;
    Ok(PackedHeader {
        narinfo: NarInfo::parse(text)?,
        nar_offset: need as u64,
    })
}

#[derive(Clone)]
pub struct LookupHit {
    pub narinfo: NarInfo,
    pub class: CacheClass,
}

impl fmt::Debug for LookupHit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LookupHit")
            .field("class", &self.class)
            .finish_non_exhaustive()
    }
}

pub struct NarStream {
    pub zstd_len: u64,
    pub class: CacheClass,
    pub body: UnsyncBoxBody<Bytes, BackendError>,
}

impl NarStream {
    #[must_use]
    pub fn new(
        zstd_len: u64,
        class: CacheClass,
        body: impl Body<Data = Bytes, Error = BackendError> + Send + 'static,
    ) -> Self {
        Self {
            zstd_len,
            class,
            body: body.boxed_unsync(),
        }
    }
}

impl fmt::Debug for NarStream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NarStream")
            .field("zstd_len", &self.zstd_len)
            .finish_non_exhaustive()
    }
}

/// Metadata and a caller-owned compressed NAR.
pub struct UploadRequest {
    pub narinfo: NarInfo,
    pub hash: StoreHash,
    pub class: CacheClass,
    pub zstd_len: u64,
    /// Keep the spool file and its contents in place until the upload returns.
    pub file: PathBuf,
}

impl fmt::Debug for UploadRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UploadRequest")
            .field("hash", &self.hash)
            .field("class", &self.class)
            .field("zstd_len", &self.zstd_len)
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UploadOutcome {
    Uploaded {
        raw_bytes: u64,
        zstd_bytes: u64,
        retries: u64,
        twirp_calls: u64,
    },
    AlreadyPresent {
        retries: u64,
        twirp_calls: u64,
    },
    WriteDenied,
    RateLimited {
        retry_after: Option<std::time::Duration>,
    },
}

pub struct GhaBackend {
    twirp: TwirpClient,
    writer: BlobWriter,
    reader: BlobReader,
    gate: WriteGate,
    pacer: RatePacer,
}

impl fmt::Debug for GhaBackend {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GhaBackend")
            .field("gate", &self.gate)
            .finish_non_exhaustive()
    }
}

struct LocatedEntry {
    class: CacheClass,
    header: PackedHeader,
    url: Url,
    identity: BlobIdentity,
}

impl GhaBackend {
    /// # Errors
    ///
    /// Fails when the HTTP client cannot be initialized.
    pub fn new(env: &BackendEnv) -> Result<Self, BackendError> {
        let client = http_client()?;
        Ok(Self {
            twirp: TwirpClient::new(env, client.clone()),
            writer: BlobWriter::new(client.clone()),
            reader: BlobReader::new(client),
            gate: WriteGate::default(),
            pacer: RatePacer::default(),
        })
    }

    async fn locate(&self, hash: StoreHash) -> Result<Option<LocatedEntry>, BackendError> {
        for class in [CacheClass::Durable, CacheClass::Passive] {
            let key = class.key(hash);
            let lookup = self
                .twirp
                .get_cache_entry_download_url(&key, &cache_version(&key))
                .await
                .map_err(|failure| failure.error)?;
            let Some(url) = lookup.value else { continue };
            let (header, identity) = self.read_header(&url).await?;
            let len = identity
                .total
                .checked_sub(header.nar_offset)
                .filter(|len| *len != 0)
                .ok_or(BackendError::InvalidRange("packed entry has no NAR bytes"))?;
            validate_metadata(&header.narinfo, hash, len)?;
            return Ok(Some(LocatedEntry {
                class,
                header,
                url,
                identity,
            }));
        }
        Ok(None)
    }

    async fn read_header(&self, url: &Url) -> Result<(PackedHeader, BlobIdentity), BackendError> {
        let deadline = Instant::now() + RetryPolicy::default_read().operation_budget;
        let first = self
            .reader
            .read_header_window(url, 0..PROBE_WINDOW, None, deadline)
            .await?;
        let header = match parse_packed_header(&first.bytes) {
            Ok(header) => header,
            Err(PackedError::Truncated { have, need }) if (need as u64) <= first.identity.total => {
                let remainder = self
                    .reader
                    .read_header_window(
                        url,
                        have as u64..need as u64,
                        Some(&first.identity),
                        deadline,
                    )
                    .await?;
                let mut bytes = Vec::with_capacity(need);
                bytes.extend_from_slice(&first.bytes);
                bytes.extend_from_slice(&remainder.bytes);
                parse_packed_header(&bytes)?
            }
            Err(error) => return Err(error.into()),
        };
        Ok((header, first.identity))
    }

    /// Reserve and publish the immutable entry, or report why it was not written.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid upload data, failed transfers or unconfirmed writes.
    pub async fn upload(&self, req: &UploadRequest) -> Result<UploadOutcome, BackendError> {
        let probe = match self.gate.try_enter() {
            GatePermitResult::Open => None,
            GatePermitResult::Probe(probe) => Some(probe),
            GatePermitResult::Closed { retry_after } => {
                return Ok(UploadOutcome::RateLimited {
                    retry_after: Some(retry_after),
                });
            }
        };
        match self.upload_packed(req).await {
            Ok(outcome) => {
                if matches!(
                    outcome,
                    UploadOutcome::Uploaded { .. } | UploadOutcome::AlreadyPresent { .. }
                ) && let Some(probe) = probe
                {
                    probe.record_success();
                }
                Ok(outcome)
            }
            Err(BackendError::WriteDenied) => Ok(UploadOutcome::WriteDenied),
            Err(error) => {
                if let ErrorClass::RateLimited { retry_after } = error.class() {
                    if !matches!(
                        error,
                        BackendError::RateLimited {
                            scope: PACER_SCOPE,
                            ..
                        }
                    ) {
                        self.gate.trip(retry_after);
                    }
                    return Ok(UploadOutcome::RateLimited { retry_after });
                }
                Err(error)
            }
        }
    }

    async fn upload_packed(&self, req: &UploadRequest) -> Result<UploadOutcome, BackendError> {
        let zstd_len = req.zstd_len;
        validate_metadata(&req.narinfo, req.hash, zstd_len)?;
        let header = write_packed_header(&req.narinfo)?;
        let transfer = PackedUpload::prepare(Bytes::from(header), &req.file, zstd_len).await?;
        let total = transfer.total;
        let key = req.class.key(req.hash);
        let version = cache_version(&key);
        let mut stats = UploadStats::default();
        let create = stats.record(
            self.twirp
                .create_cache_entry(&key, &version, &self.pacer)
                .await,
        );
        let url = match create {
            Ok(CreateResult::Reserved { signed_upload_url }) => signed_upload_url,
            Ok(CreateResult::WriteDenied) => return Ok(UploadOutcome::WriteDenied),
            // A sibling's live reservation can exist before the download URL is published.
            Ok(CreateResult::Taken) if stats.retries == 0 => return Ok(stats.already_present()),
            Ok(CreateResult::Taken) => {
                return self
                    .reconcile(
                        &key,
                        &version,
                        stats,
                        BackendError::CommitUnconfirmed.uncertain("CreateCacheEntry"),
                    )
                    .await;
            }
            Err(error) if stats.retries != 0 && error.class() == ErrorClass::UncertainCommit => {
                return self.reconcile(&key, &version, stats, error).await;
            }
            Err(error) => return Err(error),
        };
        stats.retries += self.writer.upload(&url, transfer).await?;
        let finalize = stats.record(
            self.twirp
                .finalize_cache_entry_upload(&key, &version, total)
                .await,
        );
        match finalize {
            Ok(FinalizeResult::Committed) => Ok(UploadOutcome::Uploaded {
                raw_bytes: req.narinfo.nar_size,
                zstd_bytes: zstd_len,
                retries: stats.retries,
                twirp_calls: stats.twirp_calls,
            }),
            Ok(FinalizeResult::Unconfirmed) => {
                self.reconcile(
                    &key,
                    &version,
                    stats,
                    BackendError::CommitUnconfirmed.uncertain("FinalizeCacheEntryUpload"),
                )
                .await
            }
            Err(error)
                if error.class() == ErrorClass::UncertainCommit
                    || matches!(
                        error,
                        BackendError::Twirp {
                            code: TwirpCode::AlreadyExists,
                            ..
                        }
                    ) =>
            {
                self.reconcile(&key, &version, stats, error).await
            }
            Err(error) => Err(error),
        }
    }

    async fn reconcile(
        &self,
        key: &str,
        version: &str,
        mut stats: UploadStats,
        original: BackendError,
    ) -> Result<UploadOutcome, BackendError> {
        let download = stats.record(self.twirp.get_cache_entry_download_url(key, version).await)?;
        if download.is_none() {
            return Err(original);
        }
        Ok(stats.already_present())
    }

    /// Look up the preferred cache tier and validate its metadata.
    ///
    /// # Errors
    ///
    /// Propagates cache service, transfer or packed metadata errors.
    pub async fn lookup(&self, hash: StoreHash) -> Result<Option<LookupHit>, BackendError> {
        Ok(self.locate(hash).await?.map(|hit| LookupHit {
            narinfo: hit.header.narinfo,
            class: hit.class,
        }))
    }

    /// Open a ranged stream for the compressed NAR in the preferred cache tier.
    ///
    /// # Errors
    ///
    /// Propagates cache service, metadata or stream initialization errors.
    pub async fn open_nar(&self, hash: StoreHash) -> Result<Option<NarStream>, BackendError> {
        let Some(hit) = self.locate(hash).await? else {
            return Ok(None);
        };
        let len = hit.identity.total - hit.header.nar_offset;
        let body = self
            .reader
            .open_nar_stream(hit.url, hit.header.nar_offset, hit.identity)
            .await?;
        Ok(Some(NarStream::new(len, hit.class, body)))
    }

    #[must_use]
    pub fn write_gate_until(&self) -> Option<Instant> {
        self.gate.closed_until()
    }

    #[must_use]
    pub fn service_metrics(&self) -> BackendServiceMetrics {
        self.twirp.service_metrics()
    }
}

#[derive(Default)]
struct UploadStats {
    retries: u64,
    twirp_calls: u64,
}

impl UploadStats {
    fn already_present(&self) -> UploadOutcome {
        UploadOutcome::AlreadyPresent {
            retries: self.retries,
            twirp_calls: self.twirp_calls,
        }
    }

    fn record<T>(
        &mut self,
        operation: Result<RetryOutcome<T>, RetryFailure<BackendError>>,
    ) -> Result<T, BackendError> {
        match operation {
            Ok(outcome) => {
                self.retries += outcome.retries;
                self.twirp_calls += outcome.attempts;
                Ok(outcome.value)
            }
            Err(failure) => {
                self.retries += failure.retries;
                self.twirp_calls += failure.attempts;
                Err(failure.error)
            }
        }
    }
}

fn validate_metadata(info: &NarInfo, hash: StoreHash, zstd_len: u64) -> Result<(), BackendError> {
    let path_hash = StorePath::validated_hash(&info.store_path)
        .map_err(|_| BackendError::InvalidNarInfo("invalid store path"))?;
    if path_hash != hash {
        return Err(BackendError::InvalidNarInfo(
            "store path does not match the cache key",
        ));
    }
    if info.compression != Compression::Zstd {
        return Err(BackendError::InvalidNarInfo(
            "NAR must use zstd compression",
        ));
    }
    if info.file_size.is_some_and(|declared| declared != zstd_len) {
        return Err(BackendError::InvalidNarInfo(
            "FileSize does not match the compressed NAR length",
        ));
    }
    Ok(())
}

impl From<PackedError> for BackendError {
    fn from(error: PackedError) -> Self {
        match error {
            PackedError::TooLarge(_) => Self::PayloadTooLarge {
                operation: "packed narinfo",
                limit: u64::from(MAX_NARINFO_LEN),
            },
            PackedError::BadMagic(_) => Self::InvalidResponse("bad packed entry magic"),
            PackedError::Truncated { .. } => Self::InvalidResponse("truncated packed header"),
            PackedError::NotUtf8 | PackedError::NarInfo(_) => {
                Self::InvalidNarInfo("invalid packed text")
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write as _;
    use std::net::SocketAddr;
    use std::time::Duration;

    use tokio::net::TcpListener;

    use super::super::test_http::{json_reply, serve};

    const HASH: &str = "0000000000000000000000000000000a";

    #[test]
    fn durable_version_stays_wire_compatible() {
        let key = CacheClass::Durable.key(StoreHash::parse(HASH).unwrap());
        assert_eq!(key, format!("nix/v1/{HASH}"));
        assert_eq!(
            cache_version(&key),
            "941abdc0e045eac0e42e053cff26d575ded0803db671544b0c6327d4331aa9f6"
        );
    }

    fn sample_narinfo() -> NarInfo {
        NarInfo::parse(&format!("StorePath: /nix/store/{HASH}-sample\nURL: nar/sample.nar.zst\nCompression: zstd\nNarHash: sha256:0\nNarSize: 120\nProvenance: {{\"name\":\"sample\"}}\n")).unwrap()
    }

    fn backend_for(addr: SocketAddr) -> GhaBackend {
        let env = BackendEnv::new(&format!("http://{addr}/"), "test-token".to_owned()).unwrap();
        GhaBackend::new(&env).unwrap()
    }

    fn upload_request() -> (tempfile::NamedTempFile, UploadRequest) {
        let mut file = tempfile::NamedTempFile::new().unwrap();
        file.write_all(b"nar").unwrap();
        let request = UploadRequest {
            narinfo: sample_narinfo(),
            hash: StoreHash::parse(HASH).unwrap(),
            class: CacheClass::Durable,
            zstd_len: 3,
            file: file.path().to_owned(),
        };
        (file, request)
    }

    #[test]
    fn packed_header_retains_wire_bytes_and_does_not_consume_nar_data() {
        let narinfo = sample_narinfo();
        let mut bytes = write_packed_header(&narinfo).unwrap();
        let len = bytes.len();
        assert_eq!(&bytes[..4], b"GNC1");
        assert_eq!(&bytes[4..8], &u32::try_from(len - 8).unwrap().to_le_bytes());
        assert_eq!(&bytes[8..], narinfo.to_string().as_bytes());
        bytes.extend_from_slice(b"zstd-payload");
        let header = parse_packed_header(&bytes).unwrap();
        assert_eq!(header.nar_offset, len as u64);
        assert_eq!(header.narinfo, narinfo);
    }

    #[test]
    fn parsing_rejects_oversized_lengths_and_reports_prefix_truncation() {
        let bytes = write_packed_header(&sample_narinfo()).unwrap();
        let needed = bytes.len();
        assert!(
            matches!(parse_packed_header(&bytes[..10]), Err(PackedError::Truncated { have: 10, need }) if need == needed)
        );
        let mut oversized = Vec::from(MAGIC);
        oversized.extend_from_slice(&(MAX_NARINFO_LEN + 1).to_le_bytes());
        assert!(matches!(
            parse_packed_header(&oversized),
            Err(PackedError::TooLarge(_))
        ));
    }

    #[tokio::test]
    async fn taken_on_first_attempt_uses_the_sibling_reservation() {
        let (_file, request) = upload_request();
        for taken in [
            json_reply("200 OK", r#"{"ok":false}"#),
            json_reply("409 Conflict", r#"{"code":"already_exists"}"#),
        ] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let backend = backend_for(listener.local_addr().unwrap());
            let replies = [taken.as_bytes()];
            let (outcome, requests) = tokio::time::timeout(Duration::from_secs(2), async {
                tokio::join!(backend.upload(&request), serve(listener, &replies))
            })
            .await
            .unwrap();
            assert_eq!(
                outcome.unwrap(),
                UploadOutcome::AlreadyPresent {
                    retries: 0,
                    twirp_calls: 1,
                }
            );
            assert!(requests[0].contains("/CreateCacheEntry "));
        }
    }

    #[tokio::test]
    async fn taken_after_a_transport_retry_requires_reconciliation() {
        let (_file, request) = upload_request();
        for committed in [false, true] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let backend = backend_for(addr);
            let taken = json_reply("409 Conflict", r#"{"code":"already_exists"}"#);
            let lookup = if committed {
                json_reply(
                    "200 OK",
                    &format!(
                        r#"{{"ok":true,"matched_key":"nix/v1/{HASH}","signed_download_url":"http://{addr}/blob"}}"#
                    ),
                )
            } else {
                json_reply("200 OK", r#"{"ok":false}"#)
            };
            let replies: &[&[u8]] = &[
                b"HTTP/1.1 200 OK\r\nContent-Length: 13\r\nConnection: close\r\n\r\n{\"ok\":",
                taken.as_bytes(),
                lookup.as_bytes(),
            ];
            let (outcome, requests) = tokio::time::timeout(Duration::from_secs(2), async {
                tokio::join!(backend.upload(&request), serve(listener, replies))
            })
            .await
            .unwrap();
            if committed {
                assert_eq!(
                    outcome.unwrap(),
                    UploadOutcome::AlreadyPresent {
                        retries: 1,
                        twirp_calls: 3,
                    }
                );
            } else {
                assert!(matches!(
                    outcome,
                    Err(BackendError::UncertainCommit {
                        operation: "CreateCacheEntry",
                        ..
                    })
                ));
            }
            assert!(requests[0].contains("/CreateCacheEntry "));
            assert!(requests[1].contains("/CreateCacheEntry "));
            assert!(requests[2].contains("/GetCacheEntryDownloadURL "));
        }
    }

    #[tokio::test]
    async fn uncertain_finalize_confirms_commit_and_counts_reconciliation_attempt() {
        tokio::time::timeout(Duration::from_secs(2), async {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let backend = backend_for(addr);
            let server = tokio::spawn(async move {
                let reserved = json_reply("200 OK", &format!(r#"{{"ok":true,"signed_upload_url":"http://{addr}/blob?sig=upload"}}"#));
                let timeout = json_reply("504 Gateway Timeout", r#"{"code":"deadline_exceeded","msg":"lost acknowledgement"}"#);
                let committed = json_reply("200 OK", &format!(r#"{{"ok":true,"matched_key":"nix/v1/{HASH}","signed_download_url":"http://{addr}/blob?sig=download"}}"#));
                serve(listener, &[
                    reserved.as_bytes(),
                    b"HTTP/1.1 201 Created\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    timeout.as_bytes(),
                    committed.as_bytes(),
                ]).await
            });
            let (_file, request) = upload_request();
            let outcome = backend.upload(&request).await.unwrap();
            assert_eq!(outcome, UploadOutcome::AlreadyPresent { retries: 0, twirp_calls: 3 });
            assert_eq!(
                backend.service_metrics(),
                BackendServiceMetrics { twirp_calls: 3, twirp_retries: 0, twirp_rate_limited: 0 },
            );
            let requests = server.await.unwrap();
            assert!(requests[1].starts_with("PUT /blob?sig=upload "));
            assert!(!requests[1].contains("authorization:"));
            assert!(requests[2].contains("/FinalizeCacheEntryUpload "));
            assert!(requests[3].contains("/GetCacheEntryDownloadURL "));
        }).await.unwrap();
    }

    #[tokio::test]
    async fn service_metrics_include_denials_and_errors_but_exclude_local_gating() {
        tokio::time::timeout(Duration::from_secs(2), async {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let backend = backend_for(listener.local_addr().unwrap());
            let server = tokio::spawn(async move {
                let denied = json_reply("403 Forbidden", r#"{"code":"permission_denied","msg":"cache write denied: scope"}"#);
                let bad_route = json_reply("404 Not Found", r#"{"code":"bad_route"}"#);
                serve(listener, &[
                    denied.as_bytes(),
                    b"HTTP/1.1 429 Too Many Requests\r\nRetry-After: 60\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    bad_route.as_bytes(),
                ]).await
            });
            let (_file, request) = upload_request();
            assert_eq!(backend.upload(&request).await.unwrap(), UploadOutcome::WriteDenied);
            assert_eq!(
                backend.upload(&request).await.unwrap(),
                UploadOutcome::RateLimited { retry_after: Some(Duration::from_secs(60)) },
            );
            assert!(matches!(backend.upload(&request).await, Ok(UploadOutcome::RateLimited { .. })));
            assert!(matches!(
                backend.open_nar(request.hash).await,
                Err(BackendError::Twirp { code: TwirpCode::BadRoute, .. })
            ));
            assert_eq!(
                backend.service_metrics(),
                BackendServiceMetrics { twirp_calls: 3, twirp_retries: 0, twirp_rate_limited: 1 },
            );
            assert_eq!(server.await.unwrap().len(), 3);
        }).await.unwrap();
    }
}
