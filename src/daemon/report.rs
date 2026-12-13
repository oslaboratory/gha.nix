//! The report shared by the drain and status endpoints and OTLP metrics.

use serde::{Deserialize, Serialize};

use super::config::CacheMode;
use super::events::EventSourceKind;
pub(crate) const LATENCY_BUCKETS: usize = 32;

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct TierReport {
    pub enqueued: u64,
    pub uploaded: u64,
    pub already_present: u64,
    pub skipped: u64,
    pub failed: u64,
    pub pending: u64,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct LatencyStats {
    pub count: u64,
    pub p50: f64,
    pub p95: f64,
    pub p99: f64,
    pub max: f64,
    #[serde(skip)]
    pub(crate) bucket_counts: [u64; LATENCY_BUCKETS],
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct ServeMetrics {
    pub narinfo_hits: u64,
    pub narinfo_durable_hits: u64,
    pub narinfo_passive_hits: u64,
    pub narinfo_misses: u64,
    pub narinfo_errors: u64,
    pub nar_served: u64,
    pub nar_bytes: u64,
    pub narinfo_latency_ms: LatencyStats,
    pub nar_ttfb_ms: LatencyStats,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct UploadMetrics {
    pub bytes_raw: u64,
    pub bytes_compressed: u64,
    pub queue_wait_ms: LatencyStats,
    pub durable_ms: LatencyStats,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct ServiceMetrics {
    pub twirp_calls: u64,
    pub twirp_retries: u64,
    pub twirp_rate_limited: u64,
    pub hook_calls: u64,
    pub hook_failures: u64,
    pub hook_latency_ms: LatencyStats,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct MetricsReport {
    pub serve: ServeMetrics,
    pub upload: UploadMetrics,
    pub service: ServiceMetrics,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct DaemonReport {
    pub durable: TierReport,
    pub passive: TierReport,
    pub drained: bool,
    pub event_source: EventSourceKind,
    #[serde(default)]
    pub cache_mode: CacheMode,
    #[serde(default)]
    pub write_denied: bool,
    pub metrics: MetricsReport,
}
