//! Immutable spool files shared by local NAR encoding and HTTP PUTs.

use std::collections::{BTreeSet, HashMap};
use std::fs::{File, OpenOptions};
use std::io::{self, BufWriter, Write};
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use tokio::sync::{Notify, OwnedSemaphorePermit, Semaphore, mpsc, watch};
use tokio::time::{Instant, sleep_until};
use zstd::stream::raw::{DParameter, Decoder, Operation as _};

use crate::backend::retry::lock_or_recover;
use crate::nar::{NarEncodeError, NarHasher, encode_path};

use super::stopping;

const ZSTD_LEVEL: i32 = 3;
const UNPAIRED_TTL: Duration = Duration::from_mins(5);
const MAX_UNPAIRED_ENTRIES: usize = 1024;
const FILE_BYTE_BUDGET: u32 = 2 * 1024 * 1024 * 1024;
const MAX_UNPAIRED_BYTES: u64 = FILE_BYTE_BUDGET as u64;
const TOTAL_BYTE_BUDGET: usize = 4 * FILE_BYTE_BUDGET as usize;
const MAX_RAW_BYTES: u64 = 16 * 1024 * 1024 * 1024;
// Bound each decoder's window independently of network and file size.
const MAX_DECODE_WINDOW_LOG: u32 = 27;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum NarEncoding {
    Raw,
    Zstd,
}

pub(super) enum Chunk {
    Data(Bytes),
    End,
}

#[derive(Debug, thiserror::Error)]
pub(super) enum SpoolError {
    #[error("spool I/O: {0}")]
    Io(#[from] io::Error),
    #[error(transparent)]
    Encode(#[from] NarEncodeError),
    #[error("request ended before the complete NAR arrived")]
    Incomplete,
    #[error("invalid or incomplete zstd stream")]
    InvalidZstd,
}

pub(super) struct SpooledNar {
    pub(super) file: SpoolFile,
    pub(super) zstd_hash: String,
    pub(super) raw_len: u64,
    pub(super) raw_hash: String,
    pub(super) encoding: NarEncoding,
}

pub(super) struct SpoolFile {
    path: PathBuf,
    len: u64,
    cleanup: Option<(mpsc::OwnedPermit<Reclaim>, OwnedSemaphorePermit)>,
}

impl SpoolFile {
    pub(super) fn path(&self) -> &Path {
        &self.path
    }

    pub(super) fn byte_len(&self) -> u64 {
        self.len
    }

    fn release_unused_bytes(&mut self) {
        let (_, bytes) = self
            .cleanup
            .as_mut()
            .expect("live spool owns a reservation");
        let len = usize::try_from(self.len).expect("spool length fits its reservation");
        let unused = bytes.num_permits() - len;
        if unused != 0 {
            drop(bytes.split(unused));
        }
    }
}

impl Drop for SpoolFile {
    fn drop(&mut self) {
        if let Some((slot, bytes)) = self.cleanup.take() {
            // Keep the byte reservation until the reclaimer unlinks the file.
            slot.send(Reclaim {
                path: std::mem::take(&mut self.path),
                bytes,
            });
        }
    }
}

struct Reclaim {
    path: PathBuf,
    bytes: OwnedSemaphorePermit,
}

pub(super) struct SpoolDirectory {
    path: Arc<Path>,
    reclaim: mpsc::Sender<Reclaim>,
    capacity: Arc<Semaphore>,
}

pub(super) struct Reclaimer {
    receiver: mpsc::Receiver<Reclaim>,
}

pub(super) struct SpoolReservation {
    directory: Arc<Path>,
    slot: mpsc::OwnedPermit<Reclaim>,
    bytes: OwnedSemaphorePermit,
}

impl SpoolDirectory {
    pub(super) fn new(path: PathBuf, active_limit: usize) -> (Self, Reclaimer) {
        let (reclaim, receiver) = mpsc::channel(MAX_UNPAIRED_ENTRIES + active_limit);
        let reclaimer = Reclaimer { receiver };
        (
            Self {
                path: Arc::from(path),
                reclaim,
                capacity: Arc::new(Semaphore::new(TOTAL_BYTE_BUDGET)),
            },
            reclaimer,
        )
    }

    pub(super) async fn reserve(&self) -> Option<SpoolReservation> {
        // Reserve the largest possible file before encoding or reading a PUT.
        // Holding only the bytes written so far could leave every writer
        // blocked on space and unable to produce a file that can be reclaimed.
        let bytes = Arc::clone(&self.capacity)
            .acquire_many_owned(FILE_BYTE_BUDGET)
            .await
            .ok()?;
        let slot = self.reclaim.clone().reserve_owned().await.ok()?;
        Some(SpoolReservation {
            directory: Arc::clone(&self.path),
            slot,
            bytes,
        })
    }
}

impl SpoolReservation {
    fn create(self, identity: &str) -> io::Result<SpoolWriter> {
        let path = self
            .directory
            .join(format!("{:032x}-{identity}.spool", rand::random::<u128>()));
        let file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)?;
        let spool = SpoolFile {
            path,
            len: 0,
            cleanup: Some((self.slot, self.bytes)),
        };
        Ok(SpoolWriter { file, spool })
    }
}

impl Reclaimer {
    pub(super) async fn run(mut self) -> io::Result<()> {
        let mut failure = None;
        while let Some(reclaim) = self.receiver.recv().await {
            if let Err(error) = Self::unlink(reclaim).await {
                tracing::warn!(%error, "spool unlink failed");
                failure.get_or_insert(error);
            }
        }
        failure.map_or(Ok(()), Err)
    }

    async fn unlink(reclaim: Reclaim) -> io::Result<()> {
        match tokio::fs::remove_file(reclaim.path).await {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => {
                reclaim.bytes.forget();
                return Err(error);
            }
        }
        Ok(())
    }
}

struct SpoolWriter {
    file: File,
    spool: SpoolFile,
}

impl Write for SpoolWriter {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        let bytes = data.len() as u64;
        if bytes > u64::from(FILE_BYTE_BUDGET) - self.spool.len {
            return Err(io::Error::new(
                io::ErrorKind::FileTooLarge,
                "compressed NAR exceeds spool limit",
            ));
        }
        let written = self.file.write(data)?;
        self.spool.len += written as u64;
        Ok(written)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.file.flush()
    }
}

struct RawLimit<'a, W> {
    inner: W,
    remaining: u64,
    stop: &'a watch::Receiver<bool>,
}

impl<'a, W> RawLimit<'a, W> {
    fn new(inner: W, stop: &'a watch::Receiver<bool>) -> Self {
        Self {
            inner,
            remaining: MAX_RAW_BYTES,
            stop,
        }
    }
}

impl<W: Write> Write for RawLimit<'_, W> {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        if *self.stop.borrow() {
            return Err(io::Error::other("NAR spooling canceled"));
        }
        if data.len() as u64 > self.remaining {
            return Err(io::Error::new(
                io::ErrorKind::FileTooLarge,
                "decoded NAR exceeds spool limit",
            ));
        }
        let written = self.inner.write(data)?;
        self.remaining -= written as u64;
        Ok(written)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

type Stored = NarHasher<BufWriter<SpoolWriter>>;

pub(super) fn encode_store_path(
    reservation: SpoolReservation,
    identity: &str,
    path: &Path,
    stop: &watch::Receiver<bool>,
) -> Result<SpooledNar, SpoolError> {
    compress(reservation, identity, stop, |writer| {
        encode_path(path, writer).map_err(SpoolError::from)
    })
}

pub(super) fn spool_put(
    reservation: SpoolReservation,
    name: &str,
    encoding: NarEncoding,
    mut chunks: mpsc::Receiver<Chunk>,
    stop: &watch::Receiver<bool>,
) -> Result<SpooledNar, SpoolError> {
    match encoding {
        NarEncoding::Raw => compress(reservation, name, stop, |writer| {
            consume(&mut chunks, |data| Ok(writer.write_all(data)?))
        }),
        NarEncoding::Zstd => {
            let mut stored = NarHasher::new(BufWriter::new(reservation.create(name)?));
            let mut decoder = Decoder::new()?;
            decoder.set_parameter(DParameter::WindowLogMax(MAX_DECODE_WINDOW_LOG))?;
            let mut raw = RawLimit::new(NarHasher::new(io::sink()), stop);
            let mut output = vec![0; 64 * 1024];
            let mut frame_complete = false;
            consume(&mut chunks, |mut input| {
                if input.is_empty() {
                    return Ok(());
                }
                stored.write_all(input)?;
                loop {
                    let status = decoder
                        .run_on_buffers(input, &mut output)
                        .map_err(|_| SpoolError::InvalidZstd)?;
                    raw.write_all(&output[..status.bytes_written])?;
                    frame_complete = status.remaining == 0;
                    input = &input[status.bytes_read..];
                    // A full output window can leave decoded bytes after input is exhausted.
                    if input.is_empty() && (frame_complete || status.bytes_written < output.len()) {
                        break;
                    }
                    if status.bytes_read == 0 && status.bytes_written == 0 {
                        return Err(SpoolError::InvalidZstd);
                    }
                }
                Ok(())
            })?;
            let (_, raw_hash, raw_len) = raw.inner.finish();
            if !frame_complete || raw_len == 0 {
                return Err(SpoolError::InvalidZstd);
            }
            finish_spool(stored, raw_hash, raw_len, encoding)
        }
    }
}

fn consume(
    chunks: &mut mpsc::Receiver<Chunk>,
    mut write: impl FnMut(&[u8]) -> Result<(), SpoolError>,
) -> Result<(), SpoolError> {
    while let Some(chunk) = chunks.blocking_recv() {
        match chunk {
            Chunk::Data(data) => write(&data)?,
            Chunk::End => return Ok(()),
        }
    }
    Err(SpoolError::Incomplete)
}

fn compress(
    reservation: SpoolReservation,
    identity: &str,
    stop: &watch::Receiver<bool>,
    write: impl FnOnce(&mut dyn Write) -> Result<(), SpoolError>,
) -> Result<SpooledNar, SpoolError> {
    let stored = NarHasher::new(BufWriter::new(reservation.create(identity)?));
    let encoder = zstd::stream::write::Encoder::new(stored, ZSTD_LEVEL)?;
    let mut raw = RawLimit::new(NarHasher::new(encoder), stop);
    write(&mut raw)?;
    let (encoder, raw_hash, raw_len) = raw.inner.finish();
    finish_spool(encoder.finish()?, raw_hash, raw_len, NarEncoding::Raw)
}

fn finish_spool(
    stored: Stored,
    raw_hash: String,
    raw_len: u64,
    encoding: NarEncoding,
) -> Result<SpooledNar, SpoolError> {
    let (buffer, zstd_hash, _) = stored.finish();
    let mut writer = buffer
        .into_inner()
        .map_err(std::io::IntoInnerError::into_error)?;
    writer.spool.release_unused_bytes();
    Ok(SpooledNar {
        file: writer.spool,
        raw_len,
        raw_hash,
        zstd_hash,
        encoding,
    })
}

struct UnpairedNar {
    nar: SpooledNar,
    expires: Instant,
}

#[derive(Default)]
struct Unpaired {
    by_name: HashMap<Arc<str>, UnpairedNar>,
    by_expiry: BTreeSet<(Instant, Arc<str>)>,
    bytes: u64,
}

impl Unpaired {
    fn remove(&mut self, name: &str) -> Option<SpooledNar> {
        let (name, entry) = self.by_name.remove_entry(name)?;
        self.by_expiry.remove(&(entry.expires, name));
        self.bytes -= entry.nar.file.byte_len();
        Some(entry.nar)
    }

    fn evict_oldest(&mut self) {
        if let Some((_, name)) = self.by_expiry.pop_first()
            && let Some(entry) = self.by_name.remove(&name)
        {
            self.bytes -= entry.nar.file.byte_len();
        }
    }
}

#[derive(Default)]
pub(super) struct SpoolMap {
    pending: Mutex<Unpaired>,
    changed: Notify,
}

impl SpoolMap {
    pub(super) fn insert(&self, name: String, nar: SpooledNar) {
        let name: Arc<str> = Arc::from(name);
        let expires = Instant::now() + UNPAIRED_TTL;
        let len = nar.file.byte_len();
        {
            let mut pending = lock_or_recover(&self.pending);
            drop(pending.remove(&name));
            while pending.by_name.len() == MAX_UNPAIRED_ENTRIES
                || pending.bytes + len > MAX_UNPAIRED_BYTES
            {
                pending.evict_oldest();
            }
            pending.bytes += len;
            pending
                .by_name
                .insert(Arc::clone(&name), UnpairedNar { nar, expires });
            pending.by_expiry.insert((expires, name));
        }
        self.changed.notify_one();
    }

    pub(super) fn claim<E>(
        &self,
        name: &str,
        verify: impl FnOnce(&SpooledNar) -> Result<(), E>,
    ) -> Result<Option<SpooledNar>, E> {
        let mut pending = lock_or_recover(&self.pending);
        let Some(entry) = pending.by_name.get(name) else {
            return Ok(None);
        };
        if entry.expires <= Instant::now() {
            drop(pending.remove(name));
            return Ok(None);
        }
        verify(&entry.nar)?;
        Ok(pending.remove(name))
    }

    pub(super) async fn expire(&self, mut stop: watch::Receiver<bool>) {
        loop {
            let next = lock_or_recover(&self.pending)
                .by_expiry
                .first()
                .map(|entry| entry.0);
            let wait = async {
                match next {
                    Some(next) => sleep_until(next).await,
                    None => std::future::pending().await,
                }
            };
            tokio::select! {
                biased;
                () = stopping(&mut stop) => return,
                () = wait => {
                    let now = Instant::now();
                    let mut pending = lock_or_recover(&self.pending);
                    while pending.by_expiry.first().is_some_and(|entry| entry.0 <= now) {
                        pending.evict_oldest();
                    }
                }
                () = self.changed.notified() => {}
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::future::poll_fn;
    use std::pin::Pin;
    use std::task::Poll;

    use super::{
        Bytes, Chunk, NarEncoding, Reclaimer, SpoolDirectory, SpoolError, SpoolMap, SpooledNar,
        mpsc, spool_put, watch,
    };
    use crate::nar::nix_base32_encode;
    use sha2::{Digest as _, Sha256};

    fn input(bytes: Vec<u8>) -> mpsc::Receiver<Chunk> {
        let (tx, rx) = mpsc::channel(2);
        assert!(tx.try_send(Chunk::Data(Bytes::from(bytes))).is_ok());
        assert!(tx.try_send(Chunk::End).is_ok());
        rx
    }

    async fn spool_zstd(
        dir: &SpoolDirectory,
        compressed: Vec<u8>,
    ) -> Result<SpooledNar, SpoolError> {
        let reservation = dir.reserve().await.unwrap();
        let (_, stop) = watch::channel(false);
        tokio::task::spawn_blocking(move || {
            spool_put(
                reservation,
                "nar",
                NarEncoding::Zstd,
                input(compressed),
                &stop,
            )
        })
        .await
        .unwrap()
    }

    #[tokio::test]
    async fn refuses_truncated_zstd_even_if_the_payload_was_decoded() {
        let root = tempfile::tempdir().unwrap();
        let (dir, mut reclaim) = SpoolDirectory::new(root.path().to_owned(), 2);
        let mut compressed = zstd::encode_all(&b"some raw NAR bytes"[..], 3).unwrap();
        compressed.pop();
        let result = spool_zstd(&dir, compressed).await;
        assert!(matches!(result, Err(SpoolError::InvalidZstd)));
        assert!(reclaim.receiver.try_recv().is_ok());
    }

    #[tokio::test]
    async fn decodes_a_full_zstd_frame_larger_than_the_output_window() {
        let root = tempfile::tempdir().unwrap();
        let (dir, _reclaim) = SpoolDirectory::new(root.path().to_owned(), 2);
        let payload = vec![b'x'; 256 * 1024];
        let compressed = zstd::encode_all(payload.as_slice(), 3).unwrap();
        let spooled = spool_zstd(&dir, compressed).await.unwrap();
        assert_eq!(spooled.raw_len, payload.len() as u64);
        assert_eq!(
            spooled.raw_hash,
            nix_base32_encode(&Sha256::digest(&payload))
        );
    }

    async fn poll_once<F: Future>(mut future: Pin<&mut F>) -> Poll<F::Output> {
        poll_fn(move |cx| Poll::Ready(future.as_mut().poll(cx))).await
    }

    #[tokio::test]
    async fn a_full_spool_waits_for_unlink_before_admitting_another_writer() {
        let root = tempfile::tempdir().unwrap();
        let (dir, mut reclaimer) = SpoolDirectory::new(root.path().to_owned(), 5);
        let writer = dir.reserve().await.unwrap().create("pending").unwrap();
        let _other_writers = [
            dir.reserve().await.unwrap(),
            dir.reserve().await.unwrap(),
            dir.reserve().await.unwrap(),
        ];
        let waiting = dir.reserve();
        tokio::pin!(waiting);
        assert!(matches!(poll_once(waiting.as_mut()).await, Poll::Pending));
        drop(writer);
        assert!(matches!(poll_once(waiting.as_mut()).await, Poll::Pending));

        let removed = reclaimer.receiver.try_recv().unwrap();
        Reclaimer::unlink(removed).await.unwrap();
        assert!(matches!(
            poll_once(waiting.as_mut()).await,
            Poll::Ready(Some(_))
        ));
    }

    #[tokio::test]
    async fn unlinks_replaced_spool_without_unlinking_its_replacement() {
        let root = tempfile::tempdir().unwrap();
        let (dir, mut reclaim) = SpoolDirectory::new(root.path().to_owned(), 2);
        let (_, stop) = watch::channel(false);
        let map = SpoolMap::default();
        let old_reservation = dir.reserve().await.unwrap();
        let new_reservation = dir.reserve().await.unwrap();
        let (old, new) = tokio::task::spawn_blocking(move || {
            let old = spool_put(
                old_reservation,
                "same",
                NarEncoding::Raw,
                input(b"old".to_vec()),
                &stop,
            )
            .unwrap();
            let new = spool_put(
                new_reservation,
                "same",
                NarEncoding::Raw,
                input(b"new".to_vec()),
                &stop,
            )
            .unwrap();
            (old, new)
        })
        .await
        .unwrap();
        let old_path = old.file.path().to_owned();
        let new_path = new.file.path().to_owned();
        map.insert("same".to_owned(), old);
        map.insert("same".to_owned(), new);
        let retired = reclaim.receiver.try_recv().unwrap();
        Reclaimer::unlink(retired).await.unwrap();
        assert!(!old_path.exists());
        let keep = map.claim("same", |_| Ok::<_, ()>(())).unwrap().unwrap();
        assert_eq!(keep.raw_hash, nix_base32_encode(&Sha256::digest(b"new")));
        assert_eq!(
            zstd::decode_all(std::fs::File::open(new_path).unwrap()).unwrap(),
            b"new"
        );
    }
}
