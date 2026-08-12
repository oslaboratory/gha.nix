//! Packed cache entries: key/version scheme, the `GNC1` header, and the
//! high-level [`CacheEntryClient`].
//!
//! One cache entry per store path packs the narinfo and the zstd NAR into a
//! single blob (: two entries and ~6 round
//! trips per path burn the 200 uploads/min/repo budget twice as fast).

use std::fmt;
use std::ops::Range;
use std::time::Instant;

use crate::nar::NarInfo;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncRead, AsyncReadExt};

use crate::backend::blob::{BlobReader, BlobWriter, ByteStream};
use crate::backend::retry::WriteGate;
use crate::backend::twirp::TwirpClient;
use crate::backend::{BackendError, RunnerEnv};

/// Magic prefix of a packed entry blob.
pub const MAGIC: [u8; 4] = *b"GNC1";

/// Sanity bound on the narinfo segment. Real narinfos are a few hundred
/// bytes; anything past 1 MiB is corruption, not data.
pub const MAX_NARINFO_LEN: u32 = 1024 * 1024;

/// Default first-probe window for [`CacheEntryClient::lookup`] (64 KiB
/// covers every real-world narinfo in one round trip).
const PROBE_WINDOW: u64 = 64 * 1024;

/// Compression label and salt baked into the version string.
const VERSION_SUFFIX: &str = "|zstd|1.0";

/// Retention class for a packed cache entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CacheClass {
    /// Built paths and explicit `nix copy` uploads.
    Durable,
    /// Paths discovered from the daemon's store delta.
    Passive,
}

impl CacheClass {
    /// Cache key for a store path hash part.
    #[must_use]
    pub fn key(self, hash_part: &str) -> String {
        let prefix = match self {
            Self::Durable => "nix/v1/",
            Self::Passive => "nix/passive/v1/",
        };
        let mut key = String::with_capacity(prefix.len() + hash_part.len());
        key.push_str(prefix);
        key.push_str(hash_part);
        key
    }
}

/// Version discriminator for `key`: lowercase hex sha256 of
/// `<key>|zstd|1.0`.
///
/// The input is the KEY, not the full store path: a narinfo `GET
/// /{hash}.narinfo` gives the daemon only the 32-character hash part, so
/// both lookup and upload must be able to derive the version from the hash
/// part alone. The shape (sha256 over `|`-joined components plus the `1.0`
/// salt) deliberately mirrors the toolkit's `getCacheVersion` so our entries
/// live in a disjoint, well-formed version namespace on every
/// actions-cache-compatible service ( "version
/// computation": the server treats `version` as an opaque exact-match
/// discriminator).
#[must_use]
fn cache_version(key: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(key.as_bytes());
    hasher.update(VERSION_SUFFIX.as_bytes());
    data_encoding::HEXLOWER.encode(&hasher.finalize())
}

/// Parsed header of a packed entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PackedHeader {
    /// The narinfo stored in the entry.
    pub narinfo: NarInfo,
    /// Byte offset of the zstd NAR segment within the blob.
    pub nar_offset: u64,
}

/// Malformed packed entry header.
#[derive(Debug)]
pub enum PackedError {
    /// The first four bytes were not `GNC1`.
    BadMagic([u8; 4]),
    /// More bytes are required. `need` is the total prefix length that
    /// would allow parsing to proceed; recoverable when the caller can
    /// fetch a wider range.
    Truncated {
        /// Bytes available.
        have: usize,
        /// Total bytes required.
        need: usize,
    },
    /// Declared narinfo length exceeds [`MAX_NARINFO_LEN`].
    TooLarge(u32),
    /// The narinfo segment is not UTF-8.
    NotUtf8,
    /// The narinfo text failed to parse.
    NarInfo(crate::nar::NarInfoError),
}

impl fmt::Display for PackedError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BadMagic(m) => write!(f, "bad magic {m:02x?} (expected GNC1)"),
            Self::Truncated { have, need } => {
                write!(f, "truncated header: have {have} bytes, need {need}")
            }
            Self::TooLarge(len) => write!(f, "narinfo length {len} exceeds 1 MiB sanity bound"),
            Self::NotUtf8 => f.write_str("narinfo segment is not valid UTF-8"),
            Self::NarInfo(e) => write!(f, "narinfo: {e}"),
        }
    }
}

impl std::error::Error for PackedError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::NarInfo(e) => Some(e),
            _ => None,
        }
    }
}

/// Serialize the packed entry header: `GNC1` + u32 LE narinfo byte length +
/// the exact `NarInfo::to_string()` bytes. The zstd NAR stream follows
/// immediately after in the blob.
///
/// # Panics
///
/// If the rendered narinfo text exceeds `u32::MAX` bytes; real narinfos are
/// a few hundred bytes, and [`parse_packed_header`] bounds them at 1 MiB.
#[must_use]
pub fn write_packed_header(narinfo: &NarInfo) -> Vec<u8> {
    let text = narinfo.to_string();
    let len = u32::try_from(text.len()).expect("narinfo text always far below 4 GiB");
    let mut out = Vec::with_capacity(8 + text.len());
    out.extend_from_slice(&MAGIC);
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(text.as_bytes());
    out
}

/// Parse a packed entry header from the blob prefix.
///
/// # Errors
///
/// [`PackedError::Truncated`] when `bytes` is a valid but incomplete prefix
/// (its `need` field tells the caller how many bytes to fetch); the other
/// variants are unrecoverable corruption.
pub fn parse_packed_header(bytes: &[u8]) -> Result<PackedHeader, PackedError> {
    let truncated = |need: usize| PackedError::Truncated {
        have: bytes.len(),
        need,
    };
    let Some((magic, rest)) = bytes.split_first_chunk::<4>() else {
        return Err(truncated(8));
    };
    if *magic != MAGIC {
        return Err(PackedError::BadMagic(*magic));
    }
    let Some((len_bytes, narinfo_bytes)) = rest.split_first_chunk::<4>() else {
        return Err(truncated(8));
    };
    let len = u32::from_le_bytes(*len_bytes);
    if len > MAX_NARINFO_LEN {
        return Err(PackedError::TooLarge(len));
    }
    let need = 8 + len as usize;
    let Some(text_bytes) = narinfo_bytes.get(..len as usize) else {
        return Err(truncated(need));
    };
    let text = std::str::from_utf8(text_bytes).map_err(|_| PackedError::NotUtf8)?;
    let narinfo = NarInfo::parse(text).map_err(PackedError::NarInfo)?;
    Ok(PackedHeader {
        narinfo,
        nar_offset: need as u64,
    })
}

/// A cache hit: the SAS URL it was found under plus its parsed header.
#[derive(Debug)]
pub struct FoundEntry {
    /// `signed_download_url` for the packed blob. Treat as a secret; log
    /// only through the SAS-redaction helper.
    pub sas_url: String,
    /// Parsed packed header (narinfo + NAR offset).
    pub header: PackedHeader,
    /// When the SAS URL was issued; callers refresh stale entries
    /// (GitHub-issued SAS lifetimes are undocumented, treat as ~1 h).
    pub fetched_at: Instant,
}

/// Outcome of [`CacheEntryClient::upload`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UploadOutcome {
    /// The entry was uploaded and finalized.
    Uploaded,
    /// The (key, version) entry already exists; entries are immutable and
    /// content-addressed, so this is success.
    AlreadyExists,
    /// The token lacks write access to this scope; a policy outcome, not an
    /// error.
    WriteDenied,
}

/// High-level client tying the twirp RPCs, blob transfer, and the write
/// gate together around the packed entry format.
#[derive(Debug)]
pub struct CacheEntryClient {
    /// Authenticated twirp client (the only holder of the runtime token).
    pub twirp: TwirpClient,
    /// Token-free blob writer (shares one pooled client with `reader`).
    pub writer: BlobWriter,
    /// Token-free blob reader.
    pub reader: BlobReader,
    /// Write-side circuit breaker; reads never consult it.
    pub gate: WriteGate,
    /// First-probe window for `lookup` ranged GETs.
    pub probe_window: u64,
}

impl CacheEntryClient {
    /// Build the client stack from runner credentials.
    ///
    /// One token-free client is shared by the writer and reader so SAS
    /// traffic pools connections across every block and path.
    ///
    /// # Errors
    ///
    /// [`BackendError::Transport`] when a TLS backend fails to initialize.
    pub fn new(env: &RunnerEnv) -> Result<Self, BackendError> {
        let twirp = TwirpClient::new(env)?;
        let blob_client = reqwest::Client::builder()
            .connect_timeout(std::time::Duration::from_secs(10))
            .build()?;
        Ok(Self {
            twirp,
            writer: BlobWriter::new(blob_client.clone()),
            reader: BlobReader::new(blob_client),
            gate: WriteGate::new(),
            probe_window: PROBE_WINDOW,
        })
    }

    /// Look up a packed entry, preferring the durable class and falling back
    /// to the passive class.
    ///
    /// Returns `Ok(None)` when both classes miss, including read-denied policy
    /// outcomes and `not_found` envelopes.
    ///
    /// # Errors
    ///
    /// Transport, retry, and blob errors; also corruption of a found packed
    /// header ([`BackendError::Packed`]).
    pub async fn lookup(&self, hash_part: &str) -> Result<Option<FoundEntry>, BackendError> {
        for class in [CacheClass::Durable, CacheClass::Passive] {
            if let Some(found) = self.lookup_class(class, hash_part).await? {
                return Ok(Some(found));
            }
        }
        Ok(None)
    }

    async fn lookup_class(
        &self,
        class: CacheClass,
        hash_part: &str,
    ) -> Result<Option<FoundEntry>, BackendError> {
        let key = class.key(hash_part);
        let version = cache_version(&key);
        let resp = match self
            .twirp
            .get_cache_entry_download_url(&key, &version)
            .await
        {
            Ok(resp) => resp,
            Err(BackendError::Twirp(e)) if e.is_read_denied() || e.http_status == 404 => {
                tracing::info!(%key, code = %e.code, "lookup denied/absent; treating as miss");
                return Ok(None);
            }
            Err(other) => return Err(other),
        };
        if !resp.ok || resp.signed_download_url.is_empty() {
            tracing::debug!(%key, "cache miss");
            return Ok(None);
        }
        tracing::debug!(%key, matched = %resp.matched_key, "cache hit; probing header");
        let sas_url = resp.signed_download_url;
        let fetched_at = Instant::now();

        let probe_end = self.probe_window.max(8);
        let mut bytes = self
            .reader
            .get_range(&sas_url, 0..probe_end)
            .await?
            .collect()
            .await?;
        let got_full_window = bytes.len() as u64 >= probe_end;
        let header = match parse_packed_header(&bytes) {
            Ok(header) => header,
            Err(PackedError::Truncated { have, need }) if got_full_window && need > have => {
                let remainder = self
                    .reader
                    .get_range(&sas_url, bytes.len() as u64..need as u64)
                    .await?
                    .collect()
                    .await?;
                bytes.extend_from_slice(&remainder);
                parse_packed_header(&bytes)?
            }
            Err(e) => return Err(e.into()),
        };
        Ok(Some(FoundEntry {
            sas_url,
            header,
            fetched_at,
        }))
    }

    /// Stream the zstd NAR segment of a found entry; `range` is relative to
    /// the NAR segment (half-open), `None` streams it to the end.
    ///
    /// # Errors
    ///
    /// Blob, retry, and transport errors.
    pub async fn nar_stream(
        &self,
        entry: &FoundEntry,
        range: Option<Range<u64>>,
    ) -> Result<ByteStream, BackendError> {
        let base = entry.header.nar_offset;
        match range {
            None => self.reader.get_from(&entry.sas_url, base).await,
            Some(r) => {
                self.reader
                    .get_range(&entry.sas_url, base + r.start..base + r.end)
                    .await
            }
        }
    }

    /// Upload a packed entry: `GNC1` header + narinfo + pre-compressed zstd
    /// NAR stream of `nar_zstd_len` bytes.
    ///
    /// # Errors
    ///
    /// [`BackendError::RateLimited`] when the write gate is closed or the
    /// service returns 429 (which also trips the gate); transport, retry,
    /// twirp, and blob errors otherwise. Policy denials and pre-existing
    /// entries are `Ok` outcomes, not errors.
    pub async fn upload(
        &self,
        class: CacheClass,
        hash_part: &str,
        narinfo: &NarInfo,
        nar_zstd: impl AsyncRead + Send + Unpin,
        nar_zstd_len: u64,
    ) -> Result<UploadOutcome, BackendError> {
        if let Err(remaining) = self.gate.check() {
            tracing::debug!(
                hash_part,
                remaining_secs = remaining.as_secs(),
                "write gate closed"
            );
            return Err(BackendError::RateLimited {
                retry_after: Some(remaining),
            });
        }
        let key = class.key(hash_part);
        let version = cache_version(&key);

        let created = match self.twirp.create_cache_entry(&key, &version).await {
            Ok(resp) => resp,
            Err(BackendError::Twirp(e)) if e.is_already_exists() => {
                tracing::debug!(%key, "entry already exists; skipping upload");
                return Ok(UploadOutcome::AlreadyExists);
            }
            Err(BackendError::Twirp(e)) if e.is_write_denied() => {
                tracing::info!(%key, "cache write denied; skipping upload");
                return Ok(UploadOutcome::WriteDenied);
            }
            Err(e) => return Err(self.noting_rate_limit(e)),
        };
        if !created.ok {
            // Per , an ok:false create means the
            // (key, version) pair is already reserved or exists; with
            // immutable content-addressed entries that is success.
            tracing::debug!(%key, message = %created.message, "create not ok; treating as existing");
            return Ok(UploadOutcome::AlreadyExists);
        }

        let header = write_packed_header(narinfo);
        let total = header.len() as u64 + nar_zstd_len;
        let body = header.as_slice().chain(nar_zstd);
        self.writer
            .upload(&created.signed_upload_url, body, total)
            .await
            .map_err(|e| self.noting_rate_limit(e))?;

        let finalized = match self
            .twirp
            .finalize_cache_entry_upload(&key, &version, total)
            .await
        {
            Ok(resp) => resp,
            Err(BackendError::Twirp(e)) if e.is_already_exists() => {
                tracing::debug!(%key, "finalize raced an existing entry");
                return Ok(UploadOutcome::AlreadyExists);
            }
            Err(e) => return Err(self.noting_rate_limit(e)),
        };
        if !finalized.ok {
            // Finalize-time race: parallel jobs building overlapping store
            // paths can each pass CreateCacheEntry for the same (key,
            // version) -- both reserve before either commits -- and the
            // service rejects the loser's finalize with a 200 `ok: false`.
            // Identical key means identical content-addressed narinfo/NAR
            // bytes, so if the entry now exists the winner's commit
            // satisfies this upload. Only when the entry is also absent is
            // the failed finalize a real error.
            match self
                .twirp
                .get_cache_entry_download_url(&key, &version)
                .await
            {
                Ok(resp) if resp.ok && !resp.signed_download_url.is_empty() => {
                    tracing::debug!(%key, "finalize lost a commit race; entry present");
                    return Ok(UploadOutcome::AlreadyExists);
                }
                _ => {
                    return Err(BackendError::InvalidResponse(format!(
                        "FinalizeCacheEntryUpload not ok for {key}: {}",
                        finalized.message
                    )));
                }
            }
        }
        tracing::info!(%key, entry_id = %finalized.entry_id, bytes = total, "uploaded packed entry");
        Ok(UploadOutcome::Uploaded)
    }

    /// Trip the write gate when `err` is a rate limit, then pass it on.
    fn noting_rate_limit(&self, err: BackendError) -> BackendError {
        if let BackendError::RateLimited { retry_after } = &err {
            self.gate.trip(*retry_after);
        }
        err
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_shapes_are_stable() {
        let hash = "0123456789abcdfghijklmnpqrsvwxyz";
        assert_eq!(CacheClass::Durable.key(hash), format!("nix/v1/{hash}"));
        assert_eq!(
            CacheClass::Passive.key(hash),
            format!("nix/passive/v1/{hash}")
        );
    }

    #[test]
    fn version_vector_is_key_derived_sha256() {
        // sha256("nix/v1/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa|zstd|1.0")
        assert_eq!(
            cache_version("nix/v1/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
            "09744123a590dcc977fdae65b14fc3de0a06f37c0e472a676f7a3b9d94907ac9"
        );
        // sha256("nix/v1/0000000000000000000000000000000a|zstd|1.0")
        assert_eq!(
            cache_version("nix/v1/0000000000000000000000000000000a"),
            "941abdc0e045eac0e42e053cff26d575ded0803db671544b0c6327d4331aa9f6"
        );
    }

    fn sample_narinfo() -> NarInfo {
        NarInfo {
            store_path: "/nix/store/0000000000000000000000000000000a-sample-1.0".to_owned(),
            url: "nar/0000000000000000000000000000000a.nar.zst".to_owned(),
            compression: "zstd".to_owned(),
            file_hash: None,
            file_size: None,
            nar_hash: "sha256:0000000000000000000000000000000000000000000000000000".to_owned(),
            nar_size: 120,
            references: vec![],
            deriver: None,
            sigs: vec![],
            ca: None,
        }
    }

    #[test]
    fn packed_header_roundtrip() {
        let narinfo = sample_narinfo();
        let bytes = write_packed_header(&narinfo);
        assert_eq!(&bytes[0..4], b"GNC1");
        let len = u32::from_le_bytes(bytes[4..8].try_into().unwrap()) as usize;
        assert_eq!(bytes.len(), 8 + len);

        let header = parse_packed_header(&bytes).unwrap();
        assert_eq!(header.nar_offset, bytes.len() as u64);
        assert_eq!(header.narinfo, narinfo);

        // Trailing NAR bytes after the header must not disturb parsing.
        let mut with_nar = bytes.clone();
        with_nar.extend_from_slice(b"zstd-payload");
        let header2 = parse_packed_header(&with_nar).unwrap();
        assert_eq!(header2, header);
    }

    #[test]
    fn packed_header_rejects_bad_magic() {
        let narinfo = sample_narinfo();
        let mut bytes = write_packed_header(&narinfo);
        bytes[0] = b'X';
        assert!(matches!(
            parse_packed_header(&bytes),
            Err(PackedError::BadMagic(_))
        ));
    }

    #[test]
    fn packed_header_reports_recoverable_truncation() {
        let narinfo = sample_narinfo();
        let bytes = write_packed_header(&narinfo);
        match parse_packed_header(&bytes[..10]) {
            Err(PackedError::Truncated { have, need }) => {
                assert_eq!(have, 10);
                assert_eq!(need, bytes.len());
            }
            other => panic!("expected Truncated, got {other:?}"),
        }
        match parse_packed_header(&bytes[..3]) {
            Err(PackedError::Truncated { have: 3, need: 8 }) => {}
            other => panic!("expected Truncated to 8, got {other:?}"),
        }
    }

    #[test]
    fn packed_header_rejects_oversized_length() {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(b"GNC1");
        bytes.extend_from_slice(&(MAX_NARINFO_LEN + 1).to_le_bytes());
        assert!(matches!(
            parse_packed_header(&bytes),
            Err(PackedError::TooLarge(_))
        ));
    }

    #[test]
    fn packed_header_rejects_non_utf8_narinfo() {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(b"GNC1");
        bytes.extend_from_slice(&4u32.to_le_bytes());
        bytes.extend_from_slice(&[0xff, 0xfe, 0xfd, 0xfc]);
        assert!(matches!(
            parse_packed_header(&bytes),
            Err(PackedError::NotUtf8)
        ));
    }
}
