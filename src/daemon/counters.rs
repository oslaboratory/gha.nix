//! Upload accounting, updated under the queue's admission lock.

use crate::backend::CacheClass;

use super::report::TierReport;

#[derive(Default)]
pub(super) struct Counters {
    durable: TierReport,
    passive: TierReport,
}

#[derive(Clone, Copy)]
pub(super) enum Outcome {
    Uploaded,
    AlreadyPresent,
    Skipped,
    Failed,
}

impl Counters {
    fn tier(&mut self, class: CacheClass) -> &mut TierReport {
        match class {
            CacheClass::Durable => &mut self.durable,
            CacheClass::Passive => &mut self.passive,
        }
    }

    pub(super) fn enqueue(&mut self, class: CacheClass) {
        let tier = self.tier(class);
        tier.enqueued += 1;
        tier.pending += 1;
    }

    pub(super) fn settle(&mut self, class: CacheClass, outcome: Outcome) {
        let tier = self.tier(class);
        tier.pending -= 1;
        match outcome {
            Outcome::Uploaded => tier.uploaded += 1,
            Outcome::AlreadyPresent => tier.already_present += 1,
            Outcome::Skipped => tier.skipped += 1,
            Outcome::Failed => tier.failed += 1,
        }
    }

    pub(super) fn record_skipped(&mut self, class: CacheClass, count: u64) {
        let tier = self.tier(class);
        tier.enqueued += count;
        tier.skipped += count;
    }

    pub(super) fn capture_failed(&mut self) {
        self.passive.failed += 1;
    }

    pub(super) fn has_pending(&self) -> bool {
        self.durable.pending != 0 || self.passive.pending != 0
    }

    pub(super) fn snapshot(&self) -> (TierReport, TierReport) {
        (self.durable.clone(), self.passive.clone())
    }
}

#[cfg(test)]
mod tests {
    use super::{CacheClass, Counters, Outcome};

    #[test]
    fn settles_each_tier_without_charging_the_other() {
        let mut counts = Counters::default();
        counts.enqueue(CacheClass::Durable);
        counts.enqueue(CacheClass::Passive);
        counts.enqueue(CacheClass::Passive);
        counts.settle(CacheClass::Durable, Outcome::AlreadyPresent);
        counts.settle(CacheClass::Passive, Outcome::Skipped);
        let (durable, passive) = counts.snapshot();
        assert_eq!((durable.already_present, durable.pending), (1, 0));
        assert_eq!((passive.skipped, passive.pending), (1, 1));
        assert!(counts.has_pending());
        counts.settle(CacheClass::Passive, Outcome::Failed);
        assert!(!counts.has_pending());
    }
}
