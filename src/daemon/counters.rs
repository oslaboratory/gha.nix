//! Upload outcome counters shared by the server and the pipeline.

use std::sync::atomic::{AtomicU64, Ordering};

use crate::backend::CacheClass;

/// Monotonic outcome counters split by cache class. Each ledger's `pending`
/// counts enqueued-but-not-yet-settled paths.
#[derive(Debug, Default)]
pub struct Counters {
    durable: Ledger,
    passive: Ledger,
}

/// One cache class's point-in-time outcome counters.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ClassSnapshot {
    pub uploaded: u64,
    pub already_present: u64,
    pub failed: u64,
    pub pending: u64,
    pub write_denied: u64,
}

/// A point-in-time copy of [`Counters`]. Top-level fields are the durable
/// ledger so existing strict consumers cannot accidentally include passive
/// best-effort work.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Snapshot {
    pub uploaded: u64,
    pub already_present: u64,
    pub failed: u64,
    pub pending: u64,
    pub write_denied: u64,
    pub passive: ClassSnapshot,
}

#[derive(Debug, Default)]
struct Ledger {
    uploaded: AtomicU64,
    already_present: AtomicU64,
    failed: AtomicU64,
    pending: AtomicU64,
    write_denied: AtomicU64,
}

impl Ledger {
    fn snapshot(&self) -> ClassSnapshot {
        ClassSnapshot {
            uploaded: self.uploaded.load(Ordering::Relaxed),
            already_present: self.already_present.load(Ordering::Relaxed),
            failed: self.failed.load(Ordering::Relaxed),
            pending: self.pending.load(Ordering::Relaxed),
            write_denied: self.write_denied.load(Ordering::Relaxed),
        }
    }

    fn enqueued(&self) {
        self.pending.fetch_add(1, Ordering::Relaxed);
    }

    fn record_failure(&self) {
        self.failed.fetch_add(1, Ordering::Relaxed);
    }

    fn settle(&self, outcome: Outcome) {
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

impl Counters {
    fn ledger(&self, class: CacheClass) -> &Ledger {
        match class {
            CacheClass::Durable => &self.durable,
            CacheClass::Passive => &self.passive,
        }
    }

    /// Read every counter with relaxed ordering (values are advisory
    /// telemetry; `pending == 0` is re-checked by the drain loop).
    #[must_use]
    pub fn snapshot(&self) -> Snapshot {
        let durable = self.durable.snapshot();
        Snapshot {
            uploaded: durable.uploaded,
            already_present: durable.already_present,
            failed: durable.failed,
            pending: durable.pending,
            write_denied: durable.write_denied,
            passive: self.passive.snapshot(),
        }
    }

    /// One more path entered the queue.
    pub fn enqueued(&self, class: CacheClass) {
        self.ledger(class).enqueued();
    }

    /// Record a terminal failure that did not enter the upload queue.
    pub fn record_failure(&self, class: CacheClass) {
        self.ledger(class).record_failure();
    }

    /// Settle one pending path into `outcome`.
    pub fn settle(&self, class: CacheClass, outcome: Outcome) {
        self.ledger(class).settle(outcome);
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
        let counters = Counters::default();
        for _ in 0..5 {
            counters.enqueued(CacheClass::Durable);
        }
        counters.settle(CacheClass::Durable, Outcome::Uploaded);
        counters.settle(CacheClass::Durable, Outcome::AlreadyPresent);
        counters.settle(CacheClass::Durable, Outcome::Failed);
        counters.settle(CacheClass::Durable, Outcome::WriteDenied);
        counters.settle(CacheClass::Durable, Outcome::Duplicate);
        counters.record_failure(CacheClass::Durable);
        let snapshot = counters.snapshot();
        assert_eq!(
            (
                snapshot.uploaded,
                snapshot.already_present,
                snapshot.failed,
                snapshot.write_denied,
                snapshot.pending
            ),
            (1, 1, 2, 1, 0)
        );
        assert_eq!(snapshot.passive, ClassSnapshot::default());
    }

    #[test]
    fn passive_failures_and_pending_do_not_affect_durable_snapshot() {
        let counters = Counters::default();
        counters.enqueued(CacheClass::Passive);
        counters.enqueued(CacheClass::Passive);
        counters.settle(CacheClass::Passive, Outcome::Failed);
        counters.record_failure(CacheClass::Passive);

        let snapshot = counters.snapshot();
        assert_eq!(
            (snapshot.failed, snapshot.pending),
            (0, 0),
            "passive outcomes must not leak into durable fields"
        );
        assert_eq!(snapshot.passive.failed, 2);
        assert_eq!(snapshot.passive.pending, 1);
    }
}
