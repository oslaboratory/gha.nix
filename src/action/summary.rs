//! Render the daemon's drain report for the workflow summary.

use crate::daemon::report::{DaemonReport, LatencyStats};
use crate::github::append_workflow_file;

pub(super) fn write(report: &DaemonReport) -> anyhow::Result<()> {
    let serve = &report.metrics.serve;
    let upload = &report.metrics.upload;
    let service = &report.metrics.service;
    let mut rows = vec![
        "### Nix cache".to_owned(),
        String::new(),
        "| Metric | Result |".to_owned(),
        "| --- | --- |".to_owned(),
        format!(
            "| Drain | {} |",
            if report.drained {
                "complete"
            } else {
                "incomplete"
            }
        ),
        format!(
            "| Narinfo | {} hits ({} durable, {} passive), {} misses, {} errors |",
            serve.narinfo_hits,
            serve.narinfo_durable_hits,
            serve.narinfo_passive_hits,
            serve.narinfo_misses,
            serve.narinfo_errors,
        ),
        format!(
            "| NAR downloads | {} served, {} bytes |",
            serve.nar_served, serve.nar_bytes
        ),
    ];
    for (class, tier) in [("Durable", &report.durable), ("Passive", &report.passive)] {
        rows.push(format!(
            concat!(
                "| {} uploads | {} enqueued, {} uploaded, {} already present, ",
                "{} skipped, {} failed, {} pending |",
            ),
            class,
            tier.enqueued,
            tier.uploaded,
            tier.already_present,
            tier.skipped,
            tier.failed,
            tier.pending,
        ));
    }
    rows.extend([
        format!(
            "| Upload bytes | {} raw, {} compressed |",
            upload.bytes_raw, upload.bytes_compressed
        ),
        format!(
            "| Cache service | {} calls, {} retries, {} rate-limited |",
            service.twirp_calls, service.twirp_retries, service.twirp_rate_limited,
        ),
        format!(
            "| Post-build hook | {} calls, {} failures |",
            service.hook_calls, service.hook_failures
        ),
    ]);
    for (name, latency) in [
        ("Narinfo latency", &serve.narinfo_latency_ms),
        ("NAR time to first byte", &serve.nar_ttfb_ms),
        ("Upload queue wait", &upload.queue_wait_ms),
        ("Durable upload latency", &upload.durable_ms),
        ("Hook latency", &service.hook_latency_ms),
    ] {
        if latency.count != 0 {
            rows.push(format!("| {name} | {} |", percentiles(latency)));
        }
    }
    rows.push(String::new());
    append_workflow_file("GITHUB_STEP_SUMMARY", &rows)
}

fn percentiles(latency: &LatencyStats) -> String {
    format!(
        "p50 {:.1} ms, p95 {:.1} ms, p99 {:.1} ms",
        latency.p50, latency.p95, latency.p99
    )
}
