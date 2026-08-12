//! Runtime metrics served by `GET /api/metrics` and rendered by the CLI at
//! drain time.
//!
//! # Design
//!
//! The metrics answer exactly four questions:
//!
//! 1. **Did the cache help?** `serve.narinfo` hits vs misses and
//!    `serve.nar` bytes streamed to nix.
//! 2. **What did this job contribute?** `upload` outcomes plus raw and
//!    compressed bytes pushed to the cache service.
//! 3. **Was the bridge fast?** log2 latency histograms for serving,
//!    upload durability, and queue wait.
//! 4. **Was anything unhealthy?** twirp retries and 429s, hook failures.
//!
//! # Histogram design
//!
//! Hand-rolled lock-free histograms in the style of
//! [`crate::daemon::counters::Counters`]: 32 log2 buckets from 1 ms (bucket `i`
//! covers `[2^i, 2^(i+1))` ms), each an `AtomicU64` bumped with one relaxed
//! `fetch_add` -- hot paths gain only atomics, never locks. Percentiles use
//! the bucket-upper-bound approximation (clamped to the observed maximum,
//! so a percentile never exceeds `max`); an empty histogram reports all-zero
//! percentiles. Useful CI latencies live in 1 ms..~2 min; the remaining
//! buckets are overflow headroom, not resolution.
//!
//! # Why no metrics crate
//!
//! This is a localhost daemon with exactly one consumer (the CLI's drain
//! summary) reading one point-in-time snapshot per run. A registry,
//! exposition format, and dependency tree buy nothing here; the frozen JSON
//! literal in [`Metrics::report`] IS the exposition format.
//!
//! # Counting semantics (documented, deliberately approximate)
//!
//! - `twirp.calls` counts RPCs nominally issued per backend operation at
//!   the daemon's call sites (lookup = 1, upload = 2); per-attempt
//!   accounting stays inside the backend module, whose public API this
//!   module must not change.
//! - `twirp.retries` is a lower bound recovered from terminal
//!   [`BackendError::RetriesExhausted`] errors; retries that eventually
//!   succeed are invisible at the call site.
//! - `twirp.rate_limited` counts operations that terminated rate-limited,
//!   including write-gate fast-fails (the gate closing IS the rate limit
//!   in effect).
//! - `upload.bytes_*` and `durable_ms` count only entries this run actually
//!   uploaded; `already_present` entries contributed nothing new.

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use serde::Serialize;

use crate::backend::BackendError;

use crate::daemon::counters;

/// Number of log2 buckets: values from 1 ms up to `2^32` ms land in a
/// distinct bucket each doubling; larger values clamp into the last bucket.
const BUCKETS: usize = 32;

/// Lock-free log2-bucketed latency histogram (milliseconds).
#[derive(Debug)]
pub struct Histogram {
    /// `buckets[i]` counts samples in `[2^i, 2^(i+1))` ms.
    buckets: [AtomicU64; BUCKETS],
    /// Largest recorded sample (ms, floored at 1).
    max: AtomicU64,
}

impl Default for Histogram {
    fn default() -> Self {
        Self {
            buckets: [const { AtomicU64::new(0) }; BUCKETS],
            max: AtomicU64::new(0),
        }
    }
}

/// Percentile summary of a [`Histogram`], serialized as `latency_ms`
/// objects in the metrics contract.
#[derive(Clone, Copy, Debug, Default, PartialEq, Serialize)]
pub struct LatencyStats {
    pub p50: f64,
    pub p90: f64,
    pub p99: f64,
    pub max: f64,
}

impl Histogram {
    /// Record one sample. Sub-millisecond samples floor to 1 ms (the
    /// smallest representable bucket).
    pub fn record(&self, ms: u64) {
        let v = ms.max(1);
        // v >= 1, so leading_zeros <= 63 and the subtraction cannot wrap.
        let idx = (63 - v.leading_zeros() as usize).min(BUCKETS - 1);
        self.buckets[idx].fetch_add(1, Ordering::Relaxed);
        self.max.fetch_max(v, Ordering::Relaxed);
    }

    /// Record one sample from a [`Duration`].
    pub fn record_duration(&self, elapsed: Duration) {
        self.record(u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX));
    }

    /// Point-in-time percentile summary; all zeros when empty.
    #[must_use]
    #[allow(clippy::cast_precision_loss)] // advisory telemetry
    pub fn snapshot(&self) -> LatencyStats {
        let counts: [u64; BUCKETS] =
            std::array::from_fn(|i| self.buckets[i].load(Ordering::Relaxed));
        let total: u64 = counts.iter().sum();
        let max = self.max.load(Ordering::Relaxed);
        if total == 0 {
            return LatencyStats::default();
        }
        LatencyStats {
            p50: percentile(&counts, total, max, 0.50),
            p90: percentile(&counts, total, max, 0.90),
            p99: percentile(&counts, total, max, 0.99),
            max: max as f64,
        }
    }
}

/// Bucket-upper-bound percentile: the upper bound of the first bucket whose
/// cumulative count reaches the rank, clamped to the observed maximum.
#[allow(
    clippy::cast_precision_loss,
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss
)]
fn percentile(counts: &[u64; BUCKETS], total: u64, max: u64, q: f64) -> f64 {
    let rank = ((q * total as f64).ceil() as u64).max(1);
    let mut cumulative = 0_u64;
    for (i, count) in counts.iter().enumerate() {
        cumulative += count;
        if cumulative >= rank {
            let upper = 1_u64 << (i + 1);
            return upper.min(max) as f64;
        }
    }
    max as f64
}

/// Why a narinfo request finished with its response status.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum NarinfoOutcome {
    Hit,
    Miss,
    Upstream,
    Error,
}

/// All daemon metrics; every field is a relaxed atomic or a lock-free
/// histogram, so instrumented hot paths pay one `fetch_add` per event.
#[derive(Debug)]
pub struct Metrics {
    /// Process start, for `uptime_ms`.
    started: Instant,
    /// `GET|HEAD /{h}.narinfo` requests served.
    pub narinfo_count: AtomicU64,
    /// Narinfo requests answered 200.
    pub narinfo_hits: AtomicU64,
    /// Backend lookup misses, excluding deliberate upstream cutoffs.
    pub narinfo_misses: AtomicU64,
    /// Narinfo requests deliberately skipped because the upstream cache has them.
    pub narinfo_upstream: AtomicU64,
    /// Narinfo handler latency.
    pub narinfo_latency: Histogram,
    /// `GET|HEAD /nar/...` requests served.
    pub nar_count: AtomicU64,
    /// NAR bytes streamed to clients.
    pub nar_bytes_out: AtomicU64,
    /// NAR handler latency (time to response headers; the body streams).
    pub nar_latency: Histogram,
    /// Raw NAR bytes of entries uploaded this run.
    pub upload_bytes_raw: AtomicU64,
    /// Compressed (zstd) bytes of entries uploaded this run.
    pub upload_bytes_compressed: AtomicU64,
    /// Enqueue -> upload finalized, per uploaded entry.
    pub durable: Histogram,
    /// Enqueue -> upload task start (queue + concurrency wait).
    pub queue_wait: Histogram,
    /// Twirp RPCs nominally issued (see module docs).
    pub twirp_calls: AtomicU64,
    /// Retry attempts recovered from terminal errors (lower bound).
    pub twirp_retries: AtomicU64,
    /// Operations that terminated rate-limited (429 or closed write gate).
    pub twirp_rate_limited: AtomicU64,
    /// `POST /api/enqueue` requests (the hook's target).
    pub hook_invocations: AtomicU64,
    /// Enqueue handler latency.
    pub hook_latency: Histogram,
}

impl Default for Metrics {
    fn default() -> Self {
        Self {
            started: Instant::now(),
            narinfo_count: AtomicU64::new(0),
            narinfo_hits: AtomicU64::new(0),
            narinfo_misses: AtomicU64::new(0),
            narinfo_upstream: AtomicU64::new(0),
            narinfo_latency: Histogram::default(),
            nar_count: AtomicU64::new(0),
            nar_bytes_out: AtomicU64::new(0),
            nar_latency: Histogram::default(),
            upload_bytes_raw: AtomicU64::new(0),
            upload_bytes_compressed: AtomicU64::new(0),
            durable: Histogram::default(),
            queue_wait: Histogram::default(),
            twirp_calls: AtomicU64::new(0),
            twirp_retries: AtomicU64::new(0),
            twirp_rate_limited: AtomicU64::new(0),
            hook_invocations: AtomicU64::new(0),
            hook_latency: Histogram::default(),
        }
    }
}

impl Metrics {
    /// One narinfo request served, classified independently from its HTTP status.
    pub(crate) fn narinfo_served(&self, outcome: NarinfoOutcome, elapsed: Duration) {
        self.narinfo_count.fetch_add(1, Ordering::Relaxed);
        match outcome {
            NarinfoOutcome::Hit => &self.narinfo_hits,
            NarinfoOutcome::Miss => &self.narinfo_misses,
            NarinfoOutcome::Upstream => &self.narinfo_upstream,
            NarinfoOutcome::Error => {
                self.narinfo_latency.record_duration(elapsed);
                return;
            }
        }
        .fetch_add(1, Ordering::Relaxed);
        self.narinfo_latency.record_duration(elapsed);
    }

    /// One NAR request served (latency = time to response headers).
    pub fn nar_served(&self, elapsed: Duration) {
        self.nar_count.fetch_add(1, Ordering::Relaxed);
        self.nar_latency.record_duration(elapsed);
    }

    /// NAR body bytes forwarded to a client.
    pub fn nar_bytes(&self, n: u64) {
        self.nar_bytes_out.fetch_add(n, Ordering::Relaxed);
    }

    /// One `POST /api/enqueue` handled.
    pub fn hook_served(&self, elapsed: Duration) {
        self.hook_invocations.fetch_add(1, Ordering::Relaxed);
        self.hook_latency.record_duration(elapsed);
    }

    /// A backend lookup was issued (1 twirp RPC).
    pub fn twirp_lookup(&self) {
        self.twirp_calls.fetch_add(1, Ordering::Relaxed);
    }

    /// A backend upload was issued (nominally 2 twirp RPCs:
    /// create + finalize).
    pub fn twirp_upload(&self) {
        self.twirp_calls.fetch_add(2, Ordering::Relaxed);
    }

    /// Classify a terminal backend error into retry/rate-limit counters.
    pub fn twirp_failure(&self, error: &BackendError) {
        match error {
            BackendError::RateLimited { .. } => {
                self.twirp_rate_limited.fetch_add(1, Ordering::Relaxed);
            }
            BackendError::RetriesExhausted { attempts, .. } => {
                self.twirp_retries
                    .fetch_add(u64::from(attempts.saturating_sub(1)), Ordering::Relaxed);
            }
            _ => {}
        }
    }

    /// One entry became durable: count its bytes and its
    /// enqueue-to-finalized latency.
    pub fn uploaded(&self, bytes_raw: u64, bytes_compressed: u64, since_enqueue: Duration) {
        self.upload_bytes_raw
            .fetch_add(bytes_raw, Ordering::Relaxed);
        self.upload_bytes_compressed
            .fetch_add(bytes_compressed, Ordering::Relaxed);
        self.durable.record_duration(since_enqueue);
    }

    /// An upload task left the queue and started work.
    pub fn queue_waited(&self, since_enqueue: Duration) {
        self.queue_wait.record_duration(since_enqueue);
    }

    /// Assemble the frozen `/api/metrics` JSON. The literal below IS the
    /// contract: field names and nesting are load-bearing (the CLI drain
    /// summary decodes this shape verbatim). Outcome counts come from
    /// [`crate::daemon::counters::Counters`] (the single source of truth; never
    /// double-counted here) and `hook_failures` from the failure file next
    /// to the state file.
    #[must_use]
    pub fn report(&self, outcomes: &counters::Snapshot, hook_failures: u64) -> serde_json::Value {
        let load = |counter: &AtomicU64| counter.load(Ordering::Relaxed);
        serde_json::json!({
            "uptime_ms": u64::try_from(self.started.elapsed().as_millis()).unwrap_or(u64::MAX),
            "serve": {
                "narinfo": {
                    "count": load(&self.narinfo_count),
                    "hits": load(&self.narinfo_hits),
                    "misses": load(&self.narinfo_misses),
                    "upstream": load(&self.narinfo_upstream),
                    "latency_ms": self.narinfo_latency.snapshot(),
                },
                "nar": {
                    "count": load(&self.nar_count),
                    "bytes_out": load(&self.nar_bytes_out),
                    "latency_ms": self.nar_latency.snapshot(),
                },
            },
            "upload": {
                "uploaded": outcomes.uploaded,
                "already_present": outcomes.already_present,
                "failed": outcomes.failed,
                "pending": outcomes.pending,
                "write_denied": outcomes.write_denied,
                "passive": {
                    "uploaded": outcomes.passive.uploaded,
                    "already_present": outcomes.passive.already_present,
                    "failed": outcomes.passive.failed,
                    "pending": outcomes.passive.pending,
                    "write_denied": outcomes.passive.write_denied,
                },
                "bytes_raw": load(&self.upload_bytes_raw),
                "bytes_compressed": load(&self.upload_bytes_compressed),
                "durable_ms": self.durable.snapshot(),
                "queue_wait_ms": self.queue_wait.snapshot(),
            },
            "twirp": {
                "calls": load(&self.twirp_calls),
                "retries": load(&self.twirp_retries),
                "rate_limited": load(&self.twirp_rate_limited),
            },
            "hook": {
                "invocations": load(&self.hook_invocations),
                "failures": hook_failures,
                "latency_ms": self.hook_latency.snapshot(),
            },
        })
    }
}

#[cfg(test)]
#[allow(clippy::float_cmp, clippy::cast_precision_loss)] // exact integer-valued floats
mod tests {
    use super::*;

    #[test]
    fn empty_histogram_reports_all_zero() {
        let h = Histogram::default();
        assert_eq!(h.snapshot(), LatencyStats::default());
    }

    #[test]
    fn single_sample_clamps_percentiles_to_max() {
        let h = Histogram::default();
        h.record(5);
        // 5 ms lands in bucket [4, 8); the upper bound 8 clamps to the
        // observed max, so every percentile reports the exact sample.
        let s = h.snapshot();
        assert_eq!((s.p50, s.p90, s.p99, s.max), (5.0, 5.0, 5.0, 5.0));
    }

    #[test]
    fn known_distribution_percentiles_use_bucket_upper_bounds() {
        let h = Histogram::default();
        for ms in 1..=100 {
            h.record(ms);
        }
        // Cumulative bucket counts: [1,2): 1; [2,4): 3; [4,8): 7; [8,16):
        // 15; [16,32): 31; [32,64): 63; [64,128): 100. Rank 50 falls in
        // [32,64) -> upper bound 64; ranks 90 and 99 fall in [64,128) ->
        // upper bound 128 clamped to the observed max 100.
        let s = h.snapshot();
        assert_eq!((s.p50, s.p90, s.p99, s.max), (64.0, 100.0, 100.0, 100.0));
    }

    #[test]
    fn sub_millisecond_samples_floor_to_one() {
        let h = Histogram::default();
        h.record(0);
        let s = h.snapshot();
        assert_eq!((s.p50, s.max), (1.0, 1.0));
    }

    #[test]
    fn oversized_samples_clamp_into_the_last_bucket() {
        let h = Histogram::default();
        h.record(u64::MAX);
        let s = h.snapshot();
        // Percentiles saturate at the last bucket's upper bound (2^32 ms);
        // `max` still reports the exact observed sample.
        assert_eq!(s.max, u64::MAX as f64);
        assert_eq!(s.p99, 4_294_967_296.0);
    }

    #[test]
    fn report_serializes_to_the_frozen_contract_shape() {
        let metrics = Metrics::default();
        metrics.narinfo_served(NarinfoOutcome::Hit, Duration::from_millis(3));
        metrics.narinfo_served(NarinfoOutcome::Miss, Duration::from_millis(1));
        metrics.narinfo_served(NarinfoOutcome::Upstream, Duration::from_millis(1));
        metrics.narinfo_served(NarinfoOutcome::Error, Duration::from_millis(1));
        metrics.nar_served(Duration::from_millis(2));
        metrics.nar_bytes(4096);
        metrics.hook_served(Duration::from_millis(1));
        metrics.twirp_lookup();
        metrics.twirp_upload();
        metrics.twirp_failure(&BackendError::RateLimited { retry_after: None });
        metrics.twirp_failure(&BackendError::RetriesExhausted {
            status: 503,
            attempts: 5,
        });
        metrics.uploaded(1000, 300, Duration::from_millis(20));
        metrics.queue_waited(Duration::from_millis(2));

        let outcomes = counters::Snapshot {
            uploaded: 1,
            already_present: 2,
            failed: 3,
            pending: 0,
            write_denied: 0,
            passive: counters::ClassSnapshot {
                uploaded: 4,
                already_present: 5,
                failed: 6,
                pending: 7,
                write_denied: 8,
            },
        };
        let value = metrics.report(&outcomes, 7);

        // Every frozen field, by pointer; a rename or renesting fails here.
        for pointer in [
            "/uptime_ms",
            "/serve/narinfo/count",
            "/serve/narinfo/hits",
            "/serve/narinfo/misses",
            "/serve/narinfo/upstream",
            "/serve/narinfo/latency_ms/p50",
            "/serve/narinfo/latency_ms/p90",
            "/serve/narinfo/latency_ms/p99",
            "/serve/narinfo/latency_ms/max",
            "/serve/nar/count",
            "/serve/nar/bytes_out",
            "/serve/nar/latency_ms/p50",
            "/upload/uploaded",
            "/upload/already_present",
            "/upload/failed",
            "/upload/passive/uploaded",
            "/upload/passive/already_present",
            "/upload/passive/failed",
            "/upload/passive/pending",
            "/upload/passive/write_denied",
            "/upload/bytes_raw",
            "/upload/bytes_compressed",
            "/upload/durable_ms/p50",
            "/upload/queue_wait_ms/p50",
            "/twirp/calls",
            "/twirp/retries",
            "/twirp/rate_limited",
            "/hook/invocations",
            "/hook/failures",
            "/hook/latency_ms/p50",
        ] {
            assert!(value.pointer(pointer).is_some(), "missing {pointer}");
        }

        assert_eq!(value["serve"]["narinfo"]["count"], 4);
        assert_eq!(value["serve"]["narinfo"]["hits"], 1);
        assert_eq!(value["serve"]["narinfo"]["misses"], 1);
        assert_eq!(value["serve"]["narinfo"]["upstream"], 1);
        assert_eq!(value["serve"]["nar"]["bytes_out"], 4096);
        assert_eq!(value["upload"]["uploaded"], 1);
        assert_eq!(value["upload"]["already_present"], 2);
        assert_eq!(value["upload"]["failed"], 3);
        assert_eq!(value["upload"]["passive"]["uploaded"], 4);
        assert_eq!(value["upload"]["passive"]["already_present"], 5);
        assert_eq!(value["upload"]["passive"]["failed"], 6);
        assert_eq!(value["upload"]["passive"]["pending"], 7);
        assert_eq!(value["upload"]["passive"]["write_denied"], 8);
        assert_eq!(value["upload"]["bytes_raw"], 1000);
        assert_eq!(value["upload"]["bytes_compressed"], 300);
        assert_eq!(value["twirp"]["calls"], 3);
        assert_eq!(value["twirp"]["retries"], 4);
        assert_eq!(value["twirp"]["rate_limited"], 1);
        assert_eq!(value["hook"]["invocations"], 1);
        assert_eq!(value["hook"]["failures"], 7);
    }
}
