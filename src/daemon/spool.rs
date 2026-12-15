//! Immutable spool files shared by local NAR encoding and HTTP PUTs.

use std::cell::RefCell;
use std::collections::{BTreeSet, HashMap};
use std::fs::{File, OpenOptions};
use std::io::{self, BufWriter, Write};
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::{Path, PathBuf};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::Duration;

use bytes::Bytes;
use tokio::sync::{Notify, OwnedSemaphorePermit, Semaphore, mpsc, watch};
use tokio::time::{Instant, sleep_until};
use zstd::stream::raw::{CParameter, DParameter, Decoder, Encoder as RawEncoder, Operation as _};
use zstd::zstd_safe::OutBuffer;

use crate::backend::UploadPayload;
use crate::backend::retry::lock_or_recover;
use crate::nar::{NarEncodeError, NarHasher, encode_path};

use super::stopping;

const ZSTD_LEVEL: i32 = 3;
const STREAM_BUF_LEN: usize = 128 * 1024;
const MT_RAW_THRESHOLD: u64 = 16 * 1024 * 1024;
const IN_MEMORY_MAX: usize = 256 * 1024;
const IN_MEMORY_BUDGET: usize = 64 * 1024 * 1024;
const MIN_DISK_RESERVATION: u32 = 64 * 1024;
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

enum SpoolBacking {
    Memory(Bytes),
    Disk(PathBuf),
}

enum SpoolCleanup {
    Memory {
        _bytes: OwnedSemaphorePermit,
    },
    Disk {
        slot: mpsc::OwnedPermit<Reclaim>,
        bytes: OwnedSemaphorePermit,
    },
}

pub(super) struct SpoolFile {
    backing: SpoolBacking,
    len: u64,
    cleanup: Option<SpoolCleanup>,
}

impl SpoolFile {
    pub(super) fn to_upload_payload(&self) -> UploadPayload {
        match &self.backing {
            SpoolBacking::Memory(bytes) => UploadPayload::Memory(bytes.clone()),
            SpoolBacking::Disk(path) => UploadPayload::File(path.clone()),
        }
    }

    #[cfg(test)]
    pub(super) fn path(&self) -> Option<&Path> {
        match &self.backing {
            SpoolBacking::Memory(_) => None,
            SpoolBacking::Disk(path) => Some(path.as_path()),
        }
    }

    pub(super) fn byte_len(&self) -> u64 {
        self.len
    }
}

impl Drop for SpoolFile {
    fn drop(&mut self) {
        if let Some(SpoolCleanup::Disk { slot, bytes }) = self.cleanup.take()
            && let SpoolBacking::Disk(path) = &mut self.backing
        {
            // Keep the byte reservation until the reclaimer unlinks the file.
            slot.send(Reclaim {
                path: std::mem::take(path),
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
    memory_capacity: Arc<Semaphore>,
    memory_threshold: usize,
}

pub(super) struct Reclaimer {
    receiver: mpsc::Receiver<Reclaim>,
}

pub(super) struct SpoolReservation {
    directory: Arc<Path>,
    slot: mpsc::OwnedPermit<Reclaim>,
    bytes: OwnedSemaphorePermit,
    memory_capacity: Arc<Semaphore>,
    memory_threshold: usize,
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
                memory_capacity: Arc::new(Semaphore::new(IN_MEMORY_BUDGET)),
                memory_threshold: IN_MEMORY_MAX,
            },
            reclaimer,
        )
    }

    #[cfg(test)]
    fn with_memory_threshold(mut self, threshold: usize) -> Self {
        self.memory_threshold = threshold;
        self
    }

    pub(super) async fn reserve(&self) -> Option<SpoolReservation> {
        // Reserve the largest possible file before reading an unknown-length PUT.
        // Holding only the bytes written so far could leave every writer
        // blocked on space and unable to produce a file that can be reclaimed.
        self.reserve_bytes(FILE_BYTE_BUDGET).await
    }

    pub(super) async fn reserve_for_raw(&self, raw_bytes: u64) -> Option<SpoolReservation> {
        // Zstd's worst-case frame expansion for incompressible input is < 0.1% + framing.
        // Adding raw/64 + 64 KiB strictly bounds any valid compressed output while
        // avoiding a 2 GiB reservation for small store paths.
        let bound = raw_bytes
            .saturating_add(raw_bytes / 64)
            .saturating_add(u64::from(MIN_DISK_RESERVATION))
            .clamp(u64::from(MIN_DISK_RESERVATION), u64::from(FILE_BYTE_BUDGET));
        let permits = u32::try_from(bound).unwrap_or(FILE_BYTE_BUDGET);
        self.reserve_bytes(permits).await
    }

    async fn reserve_bytes(&self, permits: u32) -> Option<SpoolReservation> {
        let bytes = Arc::clone(&self.capacity)
            .acquire_many_owned(permits)
            .await
            .ok()?;
        let slot = self.reclaim.clone().reserve_owned().await.ok()?;
        Some(SpoolReservation {
            directory: Arc::clone(&self.path),
            slot,
            bytes,
            memory_capacity: Arc::clone(&self.memory_capacity),
            memory_threshold: self.memory_threshold,
        })
    }
}

impl SpoolReservation {
    fn open_writer(self, identity: &str) -> io::Result<SpoolWriter> {
        let limit = self.bytes.num_permits() as u64;
        let mut writer = SpoolWriter {
            directory: self.directory,
            identity: identity.to_owned(),
            state: WriterState::Memory(Vec::new()),
            len: 0,
            limit,
            cleanup: Some((self.slot, self.bytes)),
            memory_capacity: self.memory_capacity,
            memory_threshold: self.memory_threshold,
        };
        if writer.memory_threshold == 0 {
            writer.spill_to_disk()?;
        }
        Ok(writer)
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

enum WriterState {
    Memory(Vec<u8>),
    Disk { path: PathBuf, file: File },
}

struct SpoolWriter {
    directory: Arc<Path>,
    identity: String,
    state: WriterState,
    len: u64,
    limit: u64,
    cleanup: Option<(mpsc::OwnedPermit<Reclaim>, OwnedSemaphorePermit)>,
    memory_capacity: Arc<Semaphore>,
    memory_threshold: usize,
}

impl SpoolWriter {
    fn spill_to_disk(&mut self) -> io::Result<()> {
        let buf = match &mut self.state {
            WriterState::Memory(buf) => std::mem::take(buf),
            WriterState::Disk { .. } => return Ok(()),
        };
        let path = self.directory.join(format!(
            "{:032x}-{}.spool",
            rand::random::<u128>(),
            self.identity
        ));
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)?;
        if !buf.is_empty()
            && let Err(error) = file.write_all(&buf)
        {
            self.state = WriterState::Disk { path, file };
            return Err(error);
        }
        self.state = WriterState::Disk { path, file };
        Ok(())
    }

    fn finish(mut self) -> io::Result<SpoolFile> {
        if let WriterState::Memory(buf) = &mut self.state {
            buf.shrink_to_fit();
            let permit_count = u32::try_from(buf.capacity()).unwrap_or(u32::MAX);
            if let Ok(mem_permit) =
                Arc::clone(&self.memory_capacity).try_acquire_many_owned(permit_count)
            {
                let bytes = Bytes::from(std::mem::take(buf));
                let len = bytes.len() as u64;
                // Release the disk reservation immediately; no file was created.
                self.cleanup = None;
                return Ok(SpoolFile {
                    backing: SpoolBacking::Memory(bytes),
                    len,
                    cleanup: Some(SpoolCleanup::Memory { _bytes: mem_permit }),
                });
            }
            self.spill_to_disk()?;
        }
        let WriterState::Disk { path, file } =
            std::mem::replace(&mut self.state, WriterState::Memory(Vec::new()))
        else {
            unreachable!("spilled to disk above");
        };
        drop(file);
        let (slot, mut bytes) = self.cleanup.take().expect("live spool owns a reservation");
        let len = usize::try_from(self.len).expect("spool length fits its reservation");
        let unused = bytes.num_permits() - len;
        if unused != 0 {
            drop(bytes.split(unused));
        }
        Ok(SpoolFile {
            backing: SpoolBacking::Disk(path),
            len: self.len,
            cleanup: Some(SpoolCleanup::Disk { slot, bytes }),
        })
    }
}

impl Drop for SpoolWriter {
    fn drop(&mut self) {
        if let WriterState::Disk { path, .. } = &mut self.state
            && let Some((slot, bytes)) = self.cleanup.take()
        {
            slot.send(Reclaim {
                path: std::mem::take(path),
                bytes,
            });
        }
    }
}

impl Write for SpoolWriter {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        let bytes = data.len() as u64;
        if bytes > self.limit - self.len {
            return Err(io::Error::new(
                io::ErrorKind::FileTooLarge,
                "compressed NAR exceeds spool limit",
            ));
        }
        match &mut self.state {
            WriterState::Memory(buf) if buf.len() + data.len() <= self.memory_threshold => {
                buf.extend_from_slice(data);
                self.len += bytes;
                Ok(data.len())
            }
            WriterState::Memory(_) => {
                self.spill_to_disk()?;
                let WriterState::Disk { file, .. } = &mut self.state else {
                    unreachable!("spilled to disk above");
                };
                let written = file.write(data)?;
                self.len += written as u64;
                Ok(written)
            }
            WriterState::Disk { file, .. } => {
                let written = file.write(data)?;
                self.len += written as u64;
                Ok(written)
            }
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match &mut self.state {
            WriterState::Memory(_) => Ok(()),
            WriterState::Disk { file, .. } => file.flush(),
        }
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

struct ZstdSession {
    encoder: RawEncoder<'static>,
    out_buf: Vec<u8>,
}

impl ZstdSession {
    fn new() -> io::Result<Self> {
        Ok(Self {
            encoder: RawEncoder::new(ZSTD_LEVEL)?,
            out_buf: vec![0; STREAM_BUF_LEN],
        })
    }
}

thread_local! {
    static ZSTD_SESSION: RefCell<Option<ZstdSession>> = const { RefCell::new(None) };
}

// Cap concurrent multithreaded zstd encoders so parallel encode_jobs do not
// oversubscribe CPU cores alongside the Nix build.
static MT_ENCODER_SLOTS: LazyLock<Semaphore> = LazyLock::new(|| {
    let cores = std::thread::available_parallelism().map_or(2, std::num::NonZeroUsize::get);
    Semaphore::new(if cores >= 8 { 2 } else { 1 })
});

fn mt_workers(expected_raw_bytes: Option<u64>) -> u32 {
    if expected_raw_bytes.is_none_or(|raw| raw < MT_RAW_THRESHOLD) {
        return 0;
    }
    let cores = std::thread::available_parallelism().map_or(2, std::num::NonZeroUsize::get);
    if cores < 4 {
        return 0;
    }
    u32::try_from((cores / 2).clamp(2, 4)).unwrap_or(2)
}
struct ZstdWriter<'a, W> {
    encoder: &'a mut RawEncoder<'static>,
    out: W,
    buf: &'a mut [u8],
}

impl<W: Write> ZstdWriter<'_, W> {
    fn finish(mut self) -> io::Result<W> {
        loop {
            let mut output = OutBuffer::around(self.buf);
            let remaining = self.encoder.finish(&mut output, true)?;
            let written = output.pos();
            if written != 0 {
                self.out.write_all(&self.buf[..written])?;
            }
            if remaining == 0 {
                break;
            }
        }
        Ok(self.out)
    }
}

impl<W: Write> Write for ZstdWriter<'_, W> {
    fn write(&mut self, mut input: &[u8]) -> io::Result<usize> {
        let total = input.len();
        while !input.is_empty() {
            let status = self.encoder.run_on_buffers(input, self.buf)?;
            if status.bytes_written != 0 {
                self.out.write_all(&self.buf[..status.bytes_written])?;
            }
            input = &input[status.bytes_read..];
            if status.bytes_read == 0 && status.bytes_written == 0 {
                return Err(io::Error::other("zstd encoder made no progress"));
            }
        }
        Ok(total)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.out.flush()
    }
}

pub(super) fn encode_store_path(
    reservation: SpoolReservation,
    identity: &str,
    path: &Path,
    expected_raw_bytes: u64,
    stop: &watch::Receiver<bool>,
) -> Result<SpooledNar, SpoolError> {
    compress(
        reservation,
        identity,
        Some(expected_raw_bytes),
        stop,
        |writer| encode_path(path, writer).map_err(SpoolError::from),
    )
}

pub(super) fn spool_put(
    reservation: SpoolReservation,
    name: &str,
    encoding: NarEncoding,
    mut chunks: mpsc::Receiver<Chunk>,
    stop: &watch::Receiver<bool>,
) -> Result<SpooledNar, SpoolError> {
    match encoding {
        NarEncoding::Raw => compress(reservation, name, None, stop, |writer| {
            consume(&mut chunks, |data| Ok(writer.write_all(data)?))
        }),
        NarEncoding::Zstd => {
            let mut stored = NarHasher::new(BufWriter::with_capacity(
                STREAM_BUF_LEN,
                reservation.open_writer(name)?,
            ));
            let mut decoder = Decoder::new()?;
            decoder.set_parameter(DParameter::WindowLogMax(MAX_DECODE_WINDOW_LOG))?;
            let mut raw = RawLimit::new(NarHasher::new(io::sink()), stop);
            let mut output = vec![0; STREAM_BUF_LEN];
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
    expected_raw_bytes: Option<u64>,
    stop: &watch::Receiver<bool>,
    write: impl FnOnce(&mut dyn Write) -> Result<(), SpoolError>,
) -> Result<SpooledNar, SpoolError> {
    let workers = mt_workers(expected_raw_bytes);
    if workers > 0
        && let Ok(_mt_permit) = MT_ENCODER_SLOTS.try_acquire()
    {
        // Never park a multithreaded ZSTD_CCtx (and its worker threads/buffers) in
        // the thread-local pool; allocate and drop it per large NAR instead.
        let mut encoder = RawEncoder::new(ZSTD_LEVEL)?;
        encoder.set_parameter(CParameter::NbWorkers(workers))?;
        let mut out_buf = vec![0; STREAM_BUF_LEN];
        return compress_with(
            &mut encoder,
            &mut out_buf,
            reservation,
            identity,
            stop,
            write,
        );
    }
    let mut session = ZSTD_SESSION
        .with(|slot| slot.borrow_mut().take())
        .map_or_else(ZstdSession::new, Ok)?;
    session.encoder.reinit()?;
    let result = compress_with(
        &mut session.encoder,
        &mut session.out_buf,
        reservation,
        identity,
        stop,
        write,
    );
    ZSTD_SESSION.with(|slot| *slot.borrow_mut() = Some(session));
    result
}

fn compress_with(
    encoder: &mut RawEncoder<'static>,
    out_buf: &mut [u8],
    reservation: SpoolReservation,
    identity: &str,
    stop: &watch::Receiver<bool>,
    write: impl FnOnce(&mut dyn Write) -> Result<(), SpoolError>,
) -> Result<SpooledNar, SpoolError> {
    let stored = NarHasher::new(BufWriter::with_capacity(
        STREAM_BUF_LEN,
        reservation.open_writer(identity)?,
    ));
    let zstd = ZstdWriter {
        encoder,
        out: stored,
        buf: out_buf,
    };
    let raw = RawLimit::new(NarHasher::new(zstd), stop);
    // Coalesce small NAR framing tokens into 128 KiB chunks before crossing
    // watch::Receiver::borrow, SHA-256, and libzstd C FFI.
    let mut buffered = BufWriter::with_capacity(STREAM_BUF_LEN, raw);
    write(&mut buffered)?;
    let raw = buffered
        .into_inner()
        .map_err(std::io::IntoInnerError::into_error)?;
    let (zstd, raw_hash, raw_len) = raw.inner.finish();
    finish_spool(zstd.finish()?, raw_hash, raw_len, NarEncoding::Raw)
}

fn finish_spool(
    stored: Stored,
    raw_hash: String,
    raw_len: u64,
    encoding: NarEncoding,
) -> Result<SpooledNar, SpoolError> {
    let (buffer, zstd_hash, _) = stored.finish();
    let writer = buffer
        .into_inner()
        .map_err(std::io::IntoInnerError::into_error)?;
    let file = writer.finish()?;
    Ok(SpooledNar {
        file,
        zstd_hash,
        raw_len,
        raw_hash,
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
        let dir = dir.with_memory_threshold(0);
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
        let dir = dir.with_memory_threshold(0);
        let writer = dir.reserve().await.unwrap().open_writer("pending").unwrap();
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
        let dir = dir.with_memory_threshold(0);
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
        let old_path = old.file.path().unwrap().to_owned();
        let new_path = new.file.path().unwrap().to_owned();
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

    #[tokio::test]
    async fn small_spool_stays_in_memory_without_touching_disk_and_large_spills() {
        let root = tempfile::tempdir().unwrap();
        let (dir, _reclaim) = SpoolDirectory::new(root.path().to_owned(), 2);
        let (_, stop) = watch::channel(false);
        let reservation = dir.reserve_for_raw(1024).await.unwrap();
        let small = tokio::task::spawn_blocking(move || {
            spool_put(
                reservation,
                "small",
                NarEncoding::Raw,
                input(b"hello small nar".to_vec()),
                &stop,
            )
        })
        .await
        .unwrap()
        .unwrap();
        assert!(small.file.path().is_none());
        assert!(matches!(
            small.file.to_upload_payload(),
            crate::backend::UploadPayload::Memory(_)
        ));
        assert_eq!(std::fs::read_dir(root.path()).unwrap().count(), 0);

        let dir_spill = dir.with_memory_threshold(4);
        let reservation = dir_spill.reserve_for_raw(1024).await.unwrap();
        let (_, stop) = watch::channel(false);
        let spilled = tokio::task::spawn_blocking(move || {
            spool_put(
                reservation,
                "spilled",
                NarEncoding::Raw,
                input(b"payload larger than 4 bytes".to_vec()),
                &stop,
            )
        })
        .await
        .unwrap()
        .unwrap();
        assert!(spilled.file.path().unwrap().exists());
    }
}
