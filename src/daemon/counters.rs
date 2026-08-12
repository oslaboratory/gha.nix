//! Upload outcome counters shared by the server and the pipeline.

use std::sync::atomic::{AtomicU64, Ordering};

/// Monotonic outcome counters. `pending` is the only gauge: it counts
/// enqueued-but-not-yet-settled paths and is what `/api/drain` waits on.
#[derive(Debug, Default)]
pub struct Counters {
    /// Entries uploaded and finalized this run.
    pub uploaded: AtomicU64,
    /// Entries skipped because the cache (ours or upstream) already had them.
    pub already_present: AtomicU64,
    /// Paths that failed terminally (encode, verify, or upload error).
    pub failed: AtomicU64,
    /// Enqueued paths not yet settled (queued + in flight).
    pub pending: AtomicU64,
    /// Uploads skipped because the token lacks write access (policy outcome,
    /// not an error; ).
    pub write_denied: AtomicU64,
}

/// A point-in-time copy of [`Counters`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Snapshot {
    pub uploaded: u64,
    pub already_present: u64,
    pub failed: u64,
    pub pending: u64,
    pub write_denied: u64,
}

impl Counters {
    /// Read every counter with relaxed ordering (values are advisory
    /// telemetry; `pending == 0` is re-checked by the drain loop).
    #[must_use]
    pub fn snapshot(&self) -> Snapshot {
        Snapshot {
            uploaded: self.uploaded.load(Ordering::Relaxed),
            already_present: self.already_present.load(Ordering::Relaxed),
            failed: self.failed.load(Ordering::Relaxed),
            pending: self.pending.load(Ordering::Relaxed),
            write_denied: self.write_denied.load(Ordering::Relaxed),
        }
    }

    /// One more path entered the queue.
    pub fn enqueued(&self) {
        self.pending.fetch_add(1, Ordering::Relaxed);
    }

    /// Record a terminal failure that did not enter the upload queue.
    pub fn record_failure(&self) {
        self.failed.fetch_add(1, Ordering::Relaxed);
    }

    /// Settle one pending path into `outcome`.
    pub fn settle(&self, outcome: Outcome) {
        match outcome {
            Outcome::Uploaded => self.uploaded.fetch_add(1, Ordering::Relaxed),
            Outcome::AlreadyPresent => self.already_present.fetch_add(1, Ordering::Relaxed),
            Outcome::Failed => self.failed.fetch_add(1, Ordering::Relaxed),
            Outcome::WriteDenied => self.write_denied.fetch_add(1, Ordering::Relaxed),
            Outcome::Duplicate => 0,
        };
        self.pending.fetch_sub(1, Ordering::Relaxed);
    }
}

/// Terminal state of one enqueued path.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    Uploaded,
    AlreadyPresent,
    Failed,
    /// Skipped-not-failed.
    WriteDenied,
    /// Second enqueue of a path already seen this run; settles silently.
    Duplicate,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn settle_balances_pending() {
        let c = Counters::default();
        for _ in 0..5 {
            c.enqueued();
        }
        c.settle(Outcome::Uploaded);
        c.settle(Outcome::AlreadyPresent);
        c.settle(Outcome::Failed);
        c.settle(Outcome::WriteDenied);
        c.settle(Outcome::Duplicate);
        c.record_failure();
        let s = c.snapshot();
        assert_eq!(
            (
                s.uploaded,
                s.already_present,
                s.failed,
                s.write_denied,
                s.pending
            ),
            (1, 1, 2, 1, 0)
        );
    }
}
