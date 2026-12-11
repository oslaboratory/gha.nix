//! Bounded latency histograms and counters for the daemon report.

use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::time::Duration;

use crate::backend::{BackendServiceMetrics, CacheClass};

use super::report::{
    LATENCY_BUCKETS, LatencyStats, MetricsReport, ServeMetrics, ServiceMetrics, UploadMetrics,
};

struct Histogram {
    // Microsecond buckets cover the 15-minute transfer budget.
    buckets: [AtomicU64; LATENCY_BUCKETS],
    max_us: AtomicU64,
}

impl Default for Histogram {
    fn default() -> Self {
        Self {
            buckets: [const { AtomicU64::new(0) }; LATENCY_BUCKETS],
            max_us: AtomicU64::new(0),
        }
    }
}

impl Histogram {
    fn record(&self, elapsed: Duration) {
        let micros = u64::try_from(elapsed.as_micros()).unwrap_or(u64::MAX);
        let index = (micros.max(1).ilog2() as usize).min(LATENCY_BUCKETS - 1);
        self.max_us.fetch_max(micros, Relaxed);
        self.buckets[index].fetch_add(1, Relaxed);
    }

    fn snapshot(&self) -> LatencyStats {
        let counts = self.buckets.each_ref().map(|counter| counter.load(Relaxed));
        let count = counts.iter().sum();
        if count == 0 {
            return LatencyStats::default();
        }
        let max_us = self.max_us.load(Relaxed);
        let percentile = |pct: u64| {
            let rank = u128::from(count) * u128::from(pct);
            let mut cumulative = 0;
            for (index, n) in counts.iter().enumerate() {
                cumulative += u128::from(*n);
                if cumulative * 100 >= rank {
                    return millis((1_u64 << (index + 1)).min(max_us));
                }
            }
            millis(max_us)
        };
        LatencyStats {
            count,
            p50: percentile(50),
            p95: percentile(95),
            p99: percentile(99),
            max: millis(max_us),
            bucket_counts: counts,
        }
    }
}

#[expect(
    clippy::cast_precision_loss,
    reason = "the wire format stores approximate milliseconds"
)]
fn millis(micros: u64) -> f64 {
    micros as f64 / 1000.0
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum NarinfoOutcome {
    Hit(CacheClass),
    Miss,
    Error,
}

#[derive(Default)]
pub(super) struct Metrics {
    narinfo_durable: AtomicU64,
    narinfo_passive: AtomicU64,
    narinfo_misses: AtomicU64,
    narinfo_errors: AtomicU64,
    narinfo_latency: Histogram,
    nar_served: AtomicU64,
    nar_bytes: AtomicU64,
    nar_ttfb: Histogram,
    bytes_raw: AtomicU64,
    bytes_compressed: AtomicU64,
    queue_wait: Histogram,
    durable: Histogram,
    hook_calls: AtomicU64,
    hook_latency: Histogram,
}

impl Metrics {
    pub(super) fn narinfo(&self, outcome: NarinfoOutcome, elapsed: Duration) {
        let counter = match outcome {
            NarinfoOutcome::Hit(CacheClass::Durable) => &self.narinfo_durable,
            NarinfoOutcome::Hit(CacheClass::Passive) => &self.narinfo_passive,
            NarinfoOutcome::Miss => &self.narinfo_misses,
            NarinfoOutcome::Error => &self.narinfo_errors,
        };
        counter.fetch_add(1, Relaxed);
        self.narinfo_latency.record(elapsed);
    }

    pub(super) fn opened_nar(&self) {
        self.nar_served.fetch_add(1, Relaxed);
    }

    pub(super) fn nar_frame(&self, len: usize, first_byte: Option<Duration>) {
        self.nar_bytes.fetch_add(len as u64, Relaxed);
        if let Some(elapsed) = first_byte {
            self.nar_ttfb.record(elapsed);
        }
    }

    pub(super) fn uploaded(&self, class: CacheClass, raw: u64, compressed: u64, elapsed: Duration) {
        self.bytes_raw.fetch_add(raw, Relaxed);
        self.bytes_compressed.fetch_add(compressed, Relaxed);
        if class == CacheClass::Durable {
            self.durable.record(elapsed);
        }
    }

    pub(super) fn started_job(&self, elapsed: Duration) {
        self.queue_wait.record(elapsed);
    }

    pub(super) fn hook_call(&self, elapsed: Duration) {
        self.hook_calls.fetch_add(1, Relaxed);
        self.hook_latency.record(elapsed);
    }

    pub(super) fn snapshot(
        &self,
        backend: BackendServiceMetrics,
        hook_failures: u64,
    ) -> MetricsReport {
        let durable = self.narinfo_durable.load(Relaxed);
        let passive = self.narinfo_passive.load(Relaxed);
        MetricsReport {
            serve: ServeMetrics {
                narinfo_hits: durable + passive,
                narinfo_durable_hits: durable,
                narinfo_passive_hits: passive,
                narinfo_misses: self.narinfo_misses.load(Relaxed),
                narinfo_errors: self.narinfo_errors.load(Relaxed),
                nar_served: self.nar_served.load(Relaxed),
                nar_bytes: self.nar_bytes.load(Relaxed),
                narinfo_latency_ms: self.narinfo_latency.snapshot(),
                nar_ttfb_ms: self.nar_ttfb.snapshot(),
            },
            upload: UploadMetrics {
                bytes_raw: self.bytes_raw.load(Relaxed),
                bytes_compressed: self.bytes_compressed.load(Relaxed),
                queue_wait_ms: self.queue_wait.snapshot(),
                durable_ms: self.durable.snapshot(),
            },
            service: ServiceMetrics {
                twirp_calls: backend.twirp_calls,
                twirp_retries: backend.twirp_retries,
                twirp_rate_limited: backend.twirp_rate_limited,
                hook_calls: self.hook_calls.load(Relaxed),
                hook_failures,
                hook_latency_ms: self.hook_latency.snapshot(),
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Duration, Histogram};

    #[test]
    fn histogram_preserves_submillisecond_max_and_clamps_percentiles() {
        let histogram = Histogram::default();
        for micros in 1..=200 {
            histogram.record(Duration::from_micros(micros));
        }
        let stats = histogram.snapshot();
        assert_eq!(stats.count, 200);
        assert!((stats.max - 0.2).abs() < f64::EPSILON);
        assert!((stats.p50 - 0.128).abs() < f64::EPSILON);
        assert!(stats.p95 <= stats.max && stats.p99 <= stats.max);
    }
}
