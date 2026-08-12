//! File-read data path: `io_uring` fast path with a blocking fallback.
//!
//! What `io_uring` accelerates here: re-reading SPOOLED compressed NAR blobs
//! when they are streamed to the upload backend. NAR encoding itself reads
//! store files through `std::fs` inside [`crate::nar::nar_encode`] (which
//! owns file traversal), so the encode side is plain buffered I/O by
//! design; the upload side is where whole multi-hundred-MiB blobs flow
//! through the daemon a second time and where the ring pays off.
//!
//! The probe result is ALWAYS logged at startup (`data path selected`) so a
//! CI log answers "which read path ran" without reproduction.

use std::fmt;
use std::io;
use std::path::Path;

/// Chunk size for spooled-blob reads (uring and fallback alike).
pub const CHUNK_SIZE: usize = 1024 * 1024;

/// Outcome of the startup `io_uring` probe.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UringStatus {
    /// A ring was created; spooled-blob reads go through the uring worker.
    Active,
    /// `GHA_NIX_CACHE_URING=0` forced the blocking fallback.
    DisabledByEnv,
    /// Ring creation failed (kernel too old, seccomp, rlimit); the reason
    /// string is preserved for the startup banner.
    ProbeFailed(String),
    /// Non-Linux target or the `uring` feature is compiled out.
    Unsupported,
}

impl fmt::Display for UringStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Active => f.write_str("active"),
            Self::DisabledByEnv => f.write_str("disabled (GHA_NIX_CACHE_URING=0)"),
            Self::ProbeFailed(reason) => {
                write!(
                    f,
                    "unavailable (probe failed: {reason}); using blocking reads"
                )
            }
            Self::Unsupported => f.write_str("unsupported on this platform; using blocking reads"),
        }
    }
}

/// Cloneable handle to the selected read path.
#[derive(Clone, Debug)]
pub struct DataPath {
    #[cfg(all(target_os = "linux", feature = "uring"))]
    worker: Option<imp::Worker>,
    _priv: (),
}

impl DataPath {
    /// Probe `io_uring` availability once, honoring the `GHA_NIX_CACHE_URING`
    /// override, and return the selected data path plus its status for the
    /// startup banner.
    #[must_use]
    pub fn probe(uring_override: Option<bool>) -> (Self, UringStatus) {
        #[cfg(all(target_os = "linux", feature = "uring"))]
        {
            if uring_override == Some(false) {
                return (
                    Self {
                        worker: None,
                        _priv: (),
                    },
                    UringStatus::DisabledByEnv,
                );
            }
            match imp::Worker::start() {
                Ok(worker) => (
                    Self {
                        worker: Some(worker),
                        _priv: (),
                    },
                    UringStatus::Active,
                ),
                Err(e) => (
                    Self {
                        worker: None,
                        _priv: (),
                    },
                    UringStatus::ProbeFailed(e.to_string()),
                ),
            }
        }
        #[cfg(not(all(target_os = "linux", feature = "uring")))]
        {
            let _ = uring_override;
            (Self { _priv: () }, UringStatus::Unsupported)
        }
    }

    /// Sequentially read `path` in [`CHUNK_SIZE`] chunks through the active
    /// data path. The final chunk may be short; end of file ends the
    /// iterator.
    ///
    /// # Errors
    ///
    /// Failure to open `path`; per-chunk read errors surface through the
    /// iterator items.
    pub fn read_file_chunks(
        &self,
        path: &Path,
    ) -> io::Result<Box<dyn Iterator<Item = io::Result<Vec<u8>>> + Send>> {
        #[cfg(all(target_os = "linux", feature = "uring"))]
        if let Some(worker) = &self.worker {
            return Ok(Box::new(worker.chunks(path)?));
        }
        let file = std::fs::File::open(path)?;
        Ok(Box::new(StdChunks { file, done: false }))
    }
}

/// Blocking fallback: plain sequential `read` calls (run inside
/// `spawn_blocking` by the callers).
struct StdChunks {
    file: std::fs::File,
    done: bool,
}

impl Iterator for StdChunks {
    type Item = io::Result<Vec<u8>>;

    fn next(&mut self) -> Option<Self::Item> {
        use std::io::Read as _;
        if self.done {
            return None;
        }
        let mut buf = vec![0_u8; CHUNK_SIZE];
        let mut filled = 0;
        // Loop so a short read mid-file does not shrink the chunk (only EOF
        // may).
        while filled < buf.len() {
            match self.file.read(&mut buf[filled..]) {
                Ok(0) => break,
                Ok(n) => filled += n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => {
                    self.done = true;
                    return Some(Err(e));
                }
            }
        }
        if filled == 0 {
            self.done = true;
            return None;
        }
        if filled < buf.len() {
            self.done = true;
        }
        buf.truncate(filled);
        Some(Ok(buf))
    }
}

#[cfg(all(target_os = "linux", feature = "uring"))]
mod imp {
    //! Dedicated reader thread owning one ring; requests arrive over a std
    //! mpsc channel and answer over a per-request rendezvous channel.
    //! Requests are served one at a time: concurrency comes from the
    //! bounded set of upload tasks, each with its own chunk iterator, not
    //! from queue depth on a single file.

    use std::io;
    use std::os::fd::AsRawFd as _;
    use std::path::Path;
    use std::sync::Arc;
    use std::sync::mpsc;

    use io_uring::{IoUring, opcode, types};

    use super::CHUNK_SIZE;

    struct ReadReq {
        file: Arc<std::fs::File>,
        offset: u64,
        reply: mpsc::SyncSender<io::Result<Vec<u8>>>,
    }

    /// Handle to the reader thread. `mpsc::Sender` is `Sync` (since Rust
    /// 1.72), so the sender is shared directly and cloned per iterator.
    #[derive(Clone, Debug)]
    pub(super) struct Worker {
        tx: mpsc::Sender<ReadReq>,
    }

    impl std::fmt::Debug for ReadReq {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            // file and reply carry no useful state to print; non-exhaustive
            // marks them as deliberately elided.
            f.debug_struct("ReadReq")
                .field("offset", &self.offset)
                .finish_non_exhaustive()
        }
    }

    impl Worker {
        /// Probe ring creation and, on success, hand the ring to a
        /// dedicated thread.
        pub(super) fn start() -> io::Result<Self> {
            let mut ring = IoUring::new(8)?;
            let (tx, rx) = mpsc::channel::<ReadReq>();
            std::thread::Builder::new()
                .name("gha-nix-cache-uring".to_owned())
                .spawn(move || {
                    while let Ok(req) = rx.recv() {
                        let result = submit_read(&mut ring, &req);
                        // A dropped receiver means the iterator was
                        // abandoned; nothing to do.
                        let _ = req.reply.send(result);
                    }
                })?;
            Ok(Self { tx })
        }

        /// Chunk iterator over `path` served by the worker thread.
        pub(super) fn chunks(&self, path: &Path) -> io::Result<UringChunks> {
            let file = Arc::new(std::fs::File::open(path)?);
            Ok(UringChunks {
                tx: self.tx.clone(),
                file,
                offset: 0,
                done: false,
            })
        }
    }

    pub(super) struct UringChunks {
        tx: mpsc::Sender<ReadReq>,
        file: Arc<std::fs::File>,
        offset: u64,
        done: bool,
    }

    impl Iterator for UringChunks {
        type Item = io::Result<Vec<u8>>;

        fn next(&mut self) -> Option<Self::Item> {
            if self.done {
                return None;
            }
            let (reply, rx) = mpsc::sync_channel(1);
            let req = ReadReq {
                file: Arc::clone(&self.file),
                offset: self.offset,
                reply,
            };
            let sent = self.tx.send(req).is_ok();
            let outcome = if sent {
                rx.recv()
                    .unwrap_or_else(|_| Err(io::Error::other("uring worker thread exited")))
            } else {
                Err(io::Error::other("uring worker thread exited"))
            };
            match outcome {
                Ok(buf) if buf.is_empty() => {
                    self.done = true;
                    None
                }
                Ok(buf) => {
                    self.offset += buf.len() as u64;
                    if buf.len() < CHUNK_SIZE {
                        self.done = true;
                    }
                    Some(Ok(buf))
                }
                Err(e) => {
                    self.done = true;
                    Some(Err(e))
                }
            }
        }
    }

    /// One blocking read at `req.offset` via the ring.
    fn submit_read(ring: &mut IoUring, req: &ReadReq) -> io::Result<Vec<u8>> {
        let mut buf = vec![0_u8; CHUNK_SIZE];
        let entry = opcode::Read::new(
            types::Fd(req.file.as_raw_fd()),
            buf.as_mut_ptr(),
            u32::try_from(CHUNK_SIZE).expect("chunk size fits u32"),
        )
        .offset(req.offset)
        .build();
        // SAFETY: `buf` outlives the submission (we wait for the completion
        // below before touching or dropping it) and `req.file` keeps the fd
        // open for the same duration.
        unsafe {
            ring.submission()
                .push(&entry)
                .map_err(|e| io::Error::other(format!("uring submission queue full: {e}")))?;
        }
        ring.submit_and_wait(1)?;
        let cqe = ring.completion().next().ok_or_else(|| {
            io::Error::other("uring completion queue empty after submit_and_wait")
        })?;
        let res = cqe.result();
        if res < 0 {
            return Err(io::Error::from_raw_os_error(-res));
        }
        buf.truncate(usize::try_from(res).expect("non-negative read length"));
        Ok(buf)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write as _;

    #[test]
    fn status_display_names_every_outcome() {
        assert_eq!(UringStatus::Active.to_string(), "active");
        assert_eq!(
            UringStatus::DisabledByEnv.to_string(),
            "disabled (GHA_NIX_CACHE_URING=0)"
        );
        assert_eq!(
            UringStatus::ProbeFailed("ENOSYS".to_owned()).to_string(),
            "unavailable (probe failed: ENOSYS); using blocking reads"
        );
        assert_eq!(
            UringStatus::Unsupported.to_string(),
            "unsupported on this platform; using blocking reads"
        );
    }

    #[test]
    fn env_disable_forces_fallback() {
        let (_path, status) = DataPath::probe(Some(false));
        #[cfg(all(target_os = "linux", feature = "uring"))]
        assert_eq!(status, UringStatus::DisabledByEnv);
        #[cfg(not(all(target_os = "linux", feature = "uring")))]
        assert_eq!(status, UringStatus::Unsupported);
    }

    #[test]
    fn probe_reports_active_or_a_reason() {
        let (_path, status) = DataPath::probe(None);
        // Whatever the kernel says, the banner line always has something to
        // print (the Display test above pins the wording).
        assert!(!status.to_string().is_empty());
    }

    fn write_temp(label: &str, data: &[u8]) -> std::path::PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock after epoch")
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "gha-nix-cache-uring-{label}-{}-{nanos}",
            std::process::id()
        ));
        let mut f = std::fs::File::create(&path).unwrap();
        f.write_all(data).unwrap();
        path
    }

    #[test]
    fn chunk_reads_roundtrip_across_boundaries() {
        // Exercise whichever path the probe selects; both must agree on the
        // chunking contract (full chunks then one short tail).
        let data: Vec<u8> = (0..(CHUNK_SIZE + CHUNK_SIZE / 2))
            .map(|i| u8::try_from(i % 251).expect("mod 251 fits"))
            .collect();
        let path = write_temp("roundtrip", &data);
        let (dp, _status) = DataPath::probe(None);
        let mut collected = Vec::new();
        for chunk in dp.read_file_chunks(&path).unwrap() {
            collected.extend_from_slice(&chunk.unwrap());
        }
        assert_eq!(collected, data);
        std::fs::remove_file(&path).unwrap();
    }

    #[test]
    fn empty_file_yields_no_chunks() {
        let path = write_temp("empty", b"");
        let (dp, _status) = DataPath::probe(None);
        assert_eq!(dp.read_file_chunks(&path).unwrap().count(), 0);
        std::fs::remove_file(&path).unwrap();
    }
}
