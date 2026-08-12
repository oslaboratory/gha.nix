//! Spooling NAR payloads to disk with in-flight hashing and compression.
//!
//! Two producers write spool files:
//! - `PUT /nar/...` bodies from `nix copy` (streamed here chunk by chunk,
//!   recompressed to zstd when the client sent an uncompressed `.nar`);
//! - the upload pipeline's own NAR encoding of local store paths.
//!
//! Every spool file holds ZSTD bytes; raw NAR hash and size are computed
//! in flight on both routes so corruption is caught before upload.

use std::collections::HashMap;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};
use tokio::sync::RwLock;

use crate::nar::{nar_encode, nix_base32_encode};

/// How the client encoded the NAR it is `PUT`ting, derived from the URL
/// suffix (`.nar` = uncompressed, `.nar.zst` = zstd). Anything else is
/// rejected at the HTTP layer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NarEncoding {
    /// `.nar`: recompress to zstd while spooling.
    Raw,
    /// `.nar.zst`: store as-is; decompress on the side for raw hashing.
    Zstd,
}

/// A fully spooled zstd NAR with both-side digests.
#[derive(Clone, Debug)]
pub struct SpooledNar {
    /// Spool file containing the zstd bytes.
    pub file: PathBuf,
    /// Stored (compressed) byte count.
    pub zstd_len: u64,
    /// nix-base32 sha256 of the stored bytes (narinfo `FileHash` value,
    /// without the `sha256:` prefix).
    pub zstd_sha256_b32: String,
    /// Uncompressed NAR byte count.
    pub raw_len: u64,
    /// nix-base32 sha256 of the uncompressed NAR.
    pub raw_sha256_b32: String,
}

/// Spooled `PUT /nar/...` bodies keyed by their URL name, waiting for the
/// matching narinfo PUT (nix uploads the narinfo LAST;
///  `nix copy` PUT order).
#[derive(Debug, Default)]
pub struct SpoolState {
    map: RwLock<HashMap<String, SpooledNar>>,
}

impl SpoolState {
    /// Register a spooled NAR under its PUT URL name (replacing -- and
    /// deleting -- any stale spool under the same name).
    pub async fn insert(&self, name: String, nar: SpooledNar) {
        if let Some(stale) = self.map.write().await.insert(name, nar) {
            let _ = std::fs::remove_file(&stale.file);
        }
    }

    /// Claim the spooled NAR for `name`, removing it from the registry.
    pub async fn take(&self, name: &str) -> Option<SpooledNar> {
        self.map.write().await.remove(name)
    }
}

/// `Write` adapter hashing and counting everything that passes through.
struct HashCount<W: Write> {
    inner: W,
    hasher: Sha256,
    len: u64,
}

impl<W: Write> HashCount<W> {
    fn new(inner: W) -> Self {
        Self {
            inner,
            hasher: Sha256::new(),
            len: 0,
        }
    }

    fn finish(self) -> (W, String, u64) {
        (
            self.inner,
            nix_base32_encode(&self.hasher.finalize()),
            self.len,
        )
    }
}

impl<W: Write> Write for HashCount<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = self.inner.write(buf)?;
        self.hasher.update(&buf[..n]);
        self.len += n as u64;
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

/// Spool an incoming `PUT /nar/...` body (fed as chunks over `rx`) into
/// `dest` as zstd bytes, hashing both representations in flight.
///
/// Blocking work (compression, hashing, file writes) runs on the blocking
/// pool; the async side only pumps body frames into the channel.
///
/// # Errors
///
/// I/O errors writing `dest`; `InvalidData` when a `.nar.zst` body is not
/// valid zstd.
pub async fn spool_body(
    encoding: NarEncoding,
    dest: PathBuf,
    zstd_level: i32,
    mut rx: tokio::sync::mpsc::Receiver<Vec<u8>>,
) -> io::Result<SpooledNar> {
    tokio::task::spawn_blocking(move || {
        let file = std::fs::File::create(&dest)?;
        let digests = match encoding {
            NarEncoding::Raw => spool_raw(file, zstd_level, &mut rx),
            NarEncoding::Zstd => spool_zstd(file, &mut rx),
        }
        .inspect_err(|_| {
            let _ = std::fs::remove_file(&dest);
        })?;
        Ok(SpooledNar {
            file: dest,
            zstd_len: digests.zstd_len,
            zstd_sha256_b32: digests.zstd_sha256_b32,
            raw_len: digests.raw_len,
            raw_sha256_b32: digests.raw_sha256_b32,
        })
    })
    .await
    .map_err(|join| io::Error::other(format!("spool task panicked: {join}")))?
}

fn spool_raw(
    file: std::fs::File,
    zstd_level: i32,
    rx: &mut tokio::sync::mpsc::Receiver<Vec<u8>>,
) -> io::Result<EncodedNar> {
    let mut raw = HashCount::new(zstd::stream::write::Encoder::new(
        HashCount::new(io::BufWriter::new(file)),
        zstd_level,
    )?);
    while let Some(chunk) = rx.blocking_recv() {
        raw.write_all(&chunk)?;
    }
    let (encoder, raw_sha256_b32, raw_len) = raw.finish();
    let (writer, zstd_sha256_b32, zstd_len) = encoder.finish()?.finish();
    writer.into_inner()?.sync_all()?;
    Ok(EncodedNar {
        raw_len,
        raw_sha256_b32,
        zstd_len,
        zstd_sha256_b32,
    })
}

fn spool_zstd(
    file: std::fs::File,
    rx: &mut tokio::sync::mpsc::Receiver<Vec<u8>>,
) -> io::Result<EncodedNar> {
    let mut stored = HashCount::new(io::BufWriter::new(file));
    let mut side_decoder = zstd::stream::write::Decoder::new(HashCount::new(io::sink()))?;
    while let Some(chunk) = rx.blocking_recv() {
        stored.write_all(&chunk)?;
        side_decoder.write_all(&chunk).map_err(|e| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("body is not valid zstd: {e}"),
            )
        })?;
    }
    side_decoder.flush()?;
    let (_sink, raw_sha256_b32, raw_len) = side_decoder.into_inner().finish();
    let (writer, zstd_sha256_b32, zstd_len) = stored.finish();
    writer.into_inner()?.sync_all()?;
    Ok(EncodedNar {
        raw_len,
        raw_sha256_b32,
        zstd_len,
        zstd_sha256_b32,
    })
}

/// Digest bundle for a locally encoded store path.
#[derive(Clone, Debug)]
pub struct EncodedNar {
    /// NAR byte count as reported by [`nar_encode`].
    pub raw_len: u64,
    /// nix-base32 sha256 of the raw NAR.
    pub raw_sha256_b32: String,
    /// Compressed byte count written to the spool file.
    pub zstd_len: u64,
    /// nix-base32 sha256 of the compressed bytes.
    pub zstd_sha256_b32: String,
}

/// NAR-encode `store_path` into `dest` as zstd, hashing both streams in
/// flight (blocking; callers wrap in `spawn_blocking`).
///
/// Store file reads happen inside [`nar_encode`] via `std::fs`; the
/// `io_uring` fast path applies to re-reading the spooled result during
/// upload (see `crate::daemon::uring`).
///
/// # Errors
///
/// Traversal and I/O errors from encoding or writing `dest` (the partial
/// spool file is removed on failure).
pub fn encode_to_spool(store_path: &Path, dest: &Path, zstd_level: i32) -> io::Result<EncodedNar> {
    let attempt = (|| {
        let file = std::fs::File::create(dest)?;
        let mut raw = HashCount::new(zstd::stream::write::Encoder::new(
            HashCount::new(io::BufWriter::new(file)),
            zstd_level,
        )?);
        let raw_len = nar_encode(store_path, &mut raw)?;
        let (encoder, raw_sha256_b32, counted) = raw.finish();
        debug_assert_eq!(raw_len, counted, "nar_encode return equals bytes written");
        let (writer, zstd_sha256_b32, zstd_len) = encoder.finish()?.finish();
        writer.into_inner()?.sync_all()?;
        Ok(EncodedNar {
            raw_len,
            raw_sha256_b32,
            zstd_len,
            zstd_sha256_b32,
        })
    })();
    if attempt.is_err() {
        let _ = std::fs::remove_file(dest);
    }
    attempt
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_file(label: &str) -> PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock after epoch")
            .as_nanos();
        std::env::temp_dir().join(format!(
            "gha-nix-cache-spool-{label}-{}-{nanos}",
            std::process::id()
        ))
    }

    fn sha256_b32(data: &[u8]) -> String {
        nix_base32_encode(&Sha256::digest(data))
    }

    fn feed(chunks: Vec<Vec<u8>>) -> tokio::sync::mpsc::Receiver<Vec<u8>> {
        let (tx, rx) = tokio::sync::mpsc::channel(4);
        tokio::spawn(async move {
            for c in chunks {
                if tx.send(c).await.is_err() {
                    break;
                }
            }
        });
        rx
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn raw_body_is_recompressed_and_double_hashed() {
        let payload = b"nar bytes that pretend to be a real archive".repeat(1000);
        let dest = temp_file("raw");
        let rx = feed(payload.chunks(1024).map(<[u8]>::to_vec).collect());
        let spooled = spool_body(NarEncoding::Raw, dest.clone(), 3, rx)
            .await
            .unwrap();

        assert_eq!(spooled.raw_len, payload.len() as u64);
        assert_eq!(spooled.raw_sha256_b32, sha256_b32(&payload));
        let stored = std::fs::read(&dest).unwrap();
        assert_eq!(stored.len() as u64, spooled.zstd_len);
        assert_eq!(spooled.zstd_sha256_b32, sha256_b32(&stored));
        assert_eq!(zstd::decode_all(stored.as_slice()).unwrap(), payload);
        std::fs::remove_file(&dest).unwrap();
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn zstd_body_is_stored_verbatim_and_raw_hashed_via_side_decode() {
        let payload = b"the raw nar the client compressed".repeat(500);
        let compressed = zstd::encode_all(payload.as_slice(), 5).unwrap();
        let dest = temp_file("zstd");
        let rx = feed(compressed.chunks(700).map(<[u8]>::to_vec).collect());
        let spooled = spool_body(NarEncoding::Zstd, dest.clone(), 3, rx)
            .await
            .unwrap();

        assert_eq!(std::fs::read(&dest).unwrap(), compressed);
        assert_eq!(spooled.zstd_len, compressed.len() as u64);
        assert_eq!(spooled.zstd_sha256_b32, sha256_b32(&compressed));
        assert_eq!(spooled.raw_len, payload.len() as u64);
        assert_eq!(spooled.raw_sha256_b32, sha256_b32(&payload));
        std::fs::remove_file(&dest).unwrap();
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn garbage_zstd_body_is_rejected_and_cleaned_up() {
        let dest = temp_file("garbage");
        let rx = feed(vec![b"definitely not zstd frames".to_vec()]);
        let err = spool_body(NarEncoding::Zstd, dest.clone(), 3, rx)
            .await
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert!(!dest.exists());
    }

    #[test]
    fn encode_to_spool_matches_nar_encode_digests() {
        let dir = temp_file("tree");
        std::fs::create_dir(&dir).unwrap();
        std::fs::write(dir.join("hello.txt"), b"hello spool\n").unwrap();

        let mut reference = Vec::new();
        let reference_len = nar_encode(&dir, &mut reference).unwrap();

        let dest = temp_file("encoded");
        let encoded = encode_to_spool(&dir, &dest, 3).unwrap();
        assert_eq!(encoded.raw_len, reference_len);
        assert_eq!(encoded.raw_sha256_b32, sha256_b32(&reference));
        let stored = std::fs::read(&dest).unwrap();
        assert_eq!(stored.len() as u64, encoded.zstd_len);
        assert_eq!(zstd::decode_all(stored.as_slice()).unwrap(), reference);

        std::fs::remove_file(&dest).unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
