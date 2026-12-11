//! Collector-facing behavior at the loopback HTTP and workflow CLI boundaries.

#[path = "support/mock_cache.rs"]
pub mod mock_cache;
#[path = "support/store.rs"]
pub mod store;

use std::convert::Infallible;
use std::io::{Read as _, Write as _};
use std::process::{Output, Stdio};
use std::sync::Arc;

use bytes::Bytes;
use flate2::{Compression, read::GzDecoder, write::GzEncoder};
use gha_nix_cache::backend::{CacheClass, UploadOutcome};
use gha_nix_cache::daemon::DaemonHandle;
use gha_nix_cache::daemon::state;
use gha_nix_cache::otel::model::{KeyValue, enrich_traces_json};
use gha_nix_cache::otel::{OtelConfig, TraceContext, queue_span_id, root_span_id, step_span_id};
use http_body_util::{BodyExt as _, Full, Limited};
use hyper::body::Incoming;
use hyper::header::{
    ACCEPT, AUTHORIZATION, CONTENT_ENCODING, CONTENT_TYPE, HeaderMap, LOCATION, RETRY_AFTER,
};
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use tokio::io::AsyncWriteExt as _;
use tokio::net::TcpListener;
use tokio::process::Command;
use tokio::sync::{Semaphore, mpsc};
use tokio::task::{JoinHandle, JoinSet};
use tokio::time::timeout;

use mock_cache::MockCache;
use store::{HASH_A, RPC_TIMEOUT, TestStore, http};

const TRACEPARENT: &str = "00-396e7579f84a592c00242249e6688d2c-8ed910b6f18a46de-01";
const COLLECTOR_TOKEN: &str = "fixture-collector-secret";
const GITHUB_TOKEN: &str = "fixture-github-secret";
const BLOB_SIGNATURE: &str = "fixture-blob-signature";
const REFUSED_SIGNATURE: &str = "fixture-refused-signature";
const WORKFLOW_URL: &str = "https://github.com/fixture/workflow/actions/runs/123456";
const FIRST_STEP_ERROR: &str = "Authorization: Bearer [REDACTED]";

#[test]
fn github_ids_match_receiver_vectors_and_validate_traceparent() {
    let job = TraceContext::from_github_job("123456", "2", "789", "build");
    assert_eq!(job.to_traceparent(), TRACEPARENT);
    assert_eq!(TraceContext::parse_traceparent(TRACEPARENT), Some(job));
    assert_eq!(
        TraceContext::from_github_job("123456", "2", "", "build")
            .span_id
            .to_string(),
        "35e2ddcb5066cb50"
    );
    assert_eq!(root_span_id("123456", "2").to_string(), "9ad51ec15f3b40d8");
    assert_eq!(queue_span_id("789").to_string(), "fb7165c37bd96709");
    assert_eq!(
        step_span_id("789", "Build app").to_string(),
        "90a9c3972f16dac9"
    );
    assert_ne!(
        TraceContext::from_github_job("123456", "1", "789", "build").trace_id,
        job.trace_id
    );

    let unsampled = TraceContext::parse_traceparent(&format!("{}00", &TRACEPARENT[..53])).unwrap();
    assert!(!unsampled.sampled);
    assert!(unsampled.to_traceparent().ends_with("-00"));
    for invalid in [
        "ff-396e7579f84a592c00242249e6688d2c-8ed910b6f18a46de-01",
        "00-00000000000000000000000000000000-8ed910b6f18a46de-01",
        "00-396e7579f84a592c00242249e6688d2c-0000000000000000-01",
        "00-396e7579f84a592c00242249e6688d2C-8ed910b6f18a46de-01",
        "00-396e7579f84a592c00242249e6688d2c-8ed910b6f18a46de-01-extra",
    ] {
        assert!(
            TraceContext::parse_traceparent(invalid).is_none(),
            "{invalid}"
        );
    }
}

#[test]
fn traceparent_cli_uses_the_step_id_and_inherited_sampling_decision() {
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_gha-nix-cache"))
        .args(["traceparent", "--step", "Build app"])
        .env_clear()
        .env("GITHUB_RUN_ID", "123456")
        .env("GITHUB_RUN_ATTEMPT", "2")
        .env("GITHUB_JOB", "build")
        .env("GHA_NIX_CACHE_CHECK_RUN_ID", "789")
        .env("TRACEPARENT", format!("{}00", &TRACEPARENT[..53]))
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        output.stdout,
        b"00-396e7579f84a592c00242249e6688d2c-90a9c3972f16dac9-00\n"
    );
}

#[test]
fn derivation_enrichment_preserves_producer_resource_and_activity_type() {
    let raw = serde_json::to_vec(&trace_request()).unwrap();
    let enriched = enrich_traces_json(
        &raw,
        &[
            KeyValue::text("service.name", "proxy-name"),
            KeyValue::text("service.namespace", "fixture"),
            KeyValue::text("deployment.environment.name", "ci"),
        ],
    )
    .unwrap();
    let resource = &enriched["resourceSpans"][0];
    assert_eq!(
        attr(&resource["resource"], "service.name")["stringValue"],
        "nix-client"
    );
    assert_eq!(
        attr(&resource["resource"], "service.namespace")["stringValue"],
        "fixture"
    );
    assert_eq!(
        attr(
            &enriched["resourceSpans"][1]["resource"],
            "deployment.environment.name"
        )["stringValue"],
        "ci"
    );
    let spans = resource["scopeSpans"][0]["spans"].as_array().unwrap();
    assert_eq!(spans[0]["name"], "Build openssl-3.8.0");
    assert_eq!(spans[1]["name"], "PostBuildHook curl");
    assert_eq!(
        attr(&spans[0], "nix.activity.type")["stringValue"],
        "custom-activity"
    );
    assert_eq!(
        attr(&spans[1], "nix.activity.type")["stringValue"],
        "PostBuildHook"
    );
    assert_eq!(
        attr(&spans[0], "cicd.pipeline.task.name")["stringValue"],
        "openssl"
    );
    assert_eq!(
        attr(&spans[0], "cicd.pipeline.task.version")["stringValue"],
        "3.8.0"
    );
    assert_eq!(spans[2]["name"], "CopyPath");
    let other_tool = &enriched["resourceSpans"][1]["scopeSpans"][0]["spans"][0];
    assert_eq!(other_tool["name"], "Download");
    assert!(
        other_tool["attributes"]
            .as_array()
            .unwrap()
            .iter()
            .all(|attribute| attribute["key"] != "nix.activity.type")
    );
}

#[tokio::test]
async fn forwards_plain_and_gzip_otlp_without_accepting_external_auth_from_loopback() {
    let mut collector = Collector::start(None).await;
    let config = collector.config();
    let debug = format!("{config:?}");
    assert!(!debug.contains(COLLECTOR_TOKEN));
    assert!(!debug.contains("x-fixture"));
    assert!(!debug.contains("hidden,field"));
    let store = TestStore::new();
    let cache = MockCache::start().await;
    let mut daemon_config = store.config("forwarding");
    daemon_config.otel = Some(config);
    let daemon = DaemonHandle::spawn(daemon_config, cache.backend(), store.path_info())
        .await
        .unwrap();
    let base = daemon.base_url();
    let client = http();
    let raw = serde_json::to_vec(&trace_request()).unwrap();
    let mut gzip = GzEncoder::new(Vec::new(), Compression::fast());
    gzip.write_all(&raw).unwrap();
    let encoded = gzip.finish().unwrap();
    assert_accepted(client.post(format!("{base}/v1/traces")).body(raw)).await;
    assert_accepted(
        client
            .post(format!("{base}/v1/traces"))
            .header(CONTENT_ENCODING, "gzip")
            .header(AUTHORIZATION, "Bearer loopback-only")
            .body(encoded),
    )
    .await;
    for (path, raw) in [
        (
            "metrics",
            r#"{"resourceMetrics":[{"scopeMetrics":[{"metrics":[{"name":"tool.requests"}]}]}]}"#,
        ),
        (
            "logs",
            r#"{"resourceLogs":[{"scopeLogs":[{"logRecords":[{"body":{"stringValue":"forwarded"}}]}]}]}"#,
        ),
    ] {
        assert_accepted(client.post(format!("{base}/v1/{path}")).body(raw)).await;
    }
    daemon.shutdown().await.unwrap();
    assert_forwarded_records(&collector.take());
}

fn assert_forwarded_records(records: &[Captured]) {
    let traces: Vec<_> = records
        .iter()
        .filter(|record| record.path == "/v1/traces")
        .collect();
    assert_eq!(traces.len(), 2);
    let arch = match std::env::consts::ARCH {
        "x86_64" => "amd64",
        "aarch64" | "arm64ec" => "arm64",
        "arm" => "arm32",
        "powerpc" => "ppc32",
        "powerpc64" => "ppc64",
        arch => arch,
    };
    for trace in traces {
        let resource_span = &trace.payload["resourceSpans"][0];
        assert_eq!(
            attr(&resource_span["resource"], "service.name")["stringValue"],
            "nix-client"
        );
        assert_eq!(
            attr(&resource_span["resource"], "service.namespace")["stringValue"],
            "fixture"
        );
        assert_eq!(
            attr(&resource_span["resource"], "host.arch")["stringValue"],
            arch
        );
        assert_eq!(
            resource_span["scopeSpans"][0]["spans"][0]["name"],
            "Build openssl-3.8.0"
        );
    }
    let forwarded_metric = records
        .iter()
        .filter(|record| record.path == "/v1/metrics")
        .find(|record| {
            record.payload["resourceMetrics"][0]["scopeMetrics"][0]["metrics"][0]["name"]
                == "tool.requests"
        })
        .unwrap();
    assert_eq!(
        attr(
            &forwarded_metric.payload["resourceMetrics"][0]["resource"],
            "service.namespace"
        )["stringValue"],
        "fixture"
    );
    let log = records
        .iter()
        .find(|record| record.path == "/v1/logs")
        .unwrap();
    assert_eq!(
        attr(
            &log.payload["resourceLogs"][0]["resource"],
            "service.namespace"
        )["stringValue"],
        "fixture"
    );
    assert_eq!(
        log.payload["resourceLogs"][0]["scopeLogs"][0]["logRecords"][0]["body"]["stringValue"],
        "forwarded"
    );
}

#[tokio::test]
async fn saturated_otlp_queue_returns_service_unavailable_with_retry_after() {
    let pause = Arc::new(Semaphore::new(0));
    let mut collector = Collector::start(Some(Arc::clone(&pause))).await;
    let store = TestStore::new();
    let cache = MockCache::start().await;
    let mut config = store.config("otlp-backpressure");
    config.otel = Some(collector.config());
    let daemon = DaemonHandle::spawn(config, cache.backend(), store.path_info())
        .await
        .unwrap();
    let traces = format!("{}/v1/traces", daemon.base_url());
    let client = http();
    assert_accepted(client.post(&traces).body("{}")).await;
    let first = timeout(RPC_TIMEOUT, collector.captured.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(first.path, "/v1/traces");

    // The collector holds the worker while the accepted bodies consume its byte budget.
    let mut body = vec![b' '; 9 * 1024 * 1024];
    body[..2].copy_from_slice(b"{}");
    let body = Bytes::from(body);
    for _ in 0..3 {
        assert_accepted(client.post(&traces).body(body.clone())).await;
    }
    let overload = client
        .post(&traces)
        .header(CONTENT_TYPE, "application/json")
        .body(body)
        .send()
        .await
        .unwrap();
    pause.close();
    assert_eq!(overload.status(), StatusCode::SERVICE_UNAVAILABLE);
    let retry_after = overload.headers()[RETRY_AFTER].to_str().unwrap();
    assert!(retry_after.parse::<u64>().unwrap() > 0);
    daemon.shutdown().await.unwrap();
}

#[tokio::test]
async fn daemon_prefers_stdin_backend_and_otel_settings_to_manual_configuration() {
    for (sample_rate, expected) in [
        (1.0, "daemon must bind to 127.0.0.1"),
        (2.0, "the OTLP sample rate must be a number between 0 and 1"),
    ] {
        let secrets = json!({
            "results_url": "http://127.0.0.1:1",
            "runtime_token": "fixture-token",
            "otel": {
                "endpoint": "http://127.0.0.1:2",
                "token": COLLECTOR_TOKEN,
                "sample_rate": sample_rate,
            },
        });
        // An invalid bind address keeps the test off the host's Nix daemon.
        let mut command = Command::new(env!("CARGO_BIN_EXE_gha-nix-cache"));
        command
            .args(["daemon", "--secrets-from-stdin", "--listen", "0.0.0.0:0"])
            .env_clear()
            .env("ACTIONS_RESULTS_URL", "invalid-results-url")
            .env("GHA_NIX_CACHE_OTEL_ENDPOINT", "invalid-collector-url");
        if let Some(certs) = std::env::var_os("SSL_CERT_FILE") {
            command.env("SSL_CERT_FILE", certs);
        }
        let mut child = command
            .stdin(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let mut stdin = child.stdin.take().unwrap();
        stdin
            .write_all(&serde_json::to_vec(&secrets).unwrap())
            .await
            .unwrap();
        drop(stdin);
        let output = timeout(RPC_TIMEOUT, child.wait_with_output())
            .await
            .unwrap()
            .unwrap();
        assert!(!output.status.success());
        let stderr = String::from_utf8(output.stderr).unwrap();
        assert!(stderr.contains(expected), "{stderr}");
    }
}

#[tokio::test]
async fn cache_requests_emit_child_spans_and_low_cardinality_cumulative_metrics() {
    let mut collector = Collector::start(None).await;
    let store = TestStore::new();
    let cache = MockCache::start().await;
    let entry = store.realize(HASH_A, "download", b"NAR returned by the cache\n");
    let (_file, request) = entry.upload(CacheClass::Durable);
    let uploaded = cache.backend().upload(&request).await.unwrap();
    assert!(matches!(uploaded, UploadOutcome::Uploaded { .. }));
    let mut config = store.config("cache-spans");
    config.otel = Some(collector.config());
    let state_file = config.state_file.clone();
    let daemon = DaemonHandle::spawn(config, cache.backend(), store.path_info())
        .await
        .unwrap();
    tokio::fs::write(
        state::hook_failures_path(&state_file),
        b"1 fixture failure\n",
    )
    .await
    .unwrap();
    let report = store::control(&daemon).status().await.unwrap();
    assert_eq!(report.metrics.service.hook_failures, 1);
    let base = daemon.base_url();
    let client = http();
    for method in [Method::GET, Method::HEAD] {
        for path in [
            format!("/{HASH_A}.narinfo"),
            format!("/nar/{HASH_A}.nar.zst"),
        ] {
            let response = client
                .request(method.clone(), format!("{base}{path}"))
                .header("traceparent", TRACEPARENT)
                .send()
                .await
                .unwrap()
                .error_for_status()
                .unwrap();
            let body = response.bytes().await.unwrap();
            assert_eq!(body.is_empty(), method == Method::HEAD);
        }
    }
    daemon.shutdown().await.unwrap();
    let records = collector.take();
    let spans = all_spans(&records);
    assert_eq!(spans.len(), 4);
    let parent = TraceContext::parse_traceparent(TRACEPARENT).unwrap();
    for span in &spans {
        assert_eq!(span["kind"], 2);
        assert_eq!(span["traceId"], parent.trace_id.to_string());
        assert_eq!(span["parentSpanId"], parent.span_id.to_string());
        assert_ne!(span["spanId"], span["parentSpanId"]);
        assert_eq!(attr(span, "cache.tier")["stringValue"], "durable");
        assert_eq!(attr(span, "nix.store.hash")["stringValue"], HASH_A);
        assert_eq!(attr(span, "http.response.status_code")["intValue"], "200");
    }
    let nar = span_by_name(&spans, "GET /nar/{hash}.nar.zst");
    assert!(attr(nar, "cache.ttfb_ms")["doubleValue"].as_f64().unwrap() >= 0.0);
    let nar_len = attr(nar, "cache.nar.compressed_bytes")["intValue"]
        .as_str()
        .unwrap();
    assert!(nar_len.parse::<u64>().unwrap() > 0);
    assert_eq!(
        attr(
            span_by_name(&spans, "HEAD /{hash}.narinfo"),
            "cache.outcome"
        )["stringValue"],
        "hit"
    );

    assert_cache_metrics_snapshot(&records, nar_len);
}

fn assert_cache_metrics_snapshot(records: &[Captured], nar_len: &str) {
    let snapshot = records
        .iter()
        .find(|record| record.path == "/v1/metrics")
        .unwrap();
    let metrics = snapshot.payload["resourceMetrics"][0]["scopeMetrics"][0]["metrics"]
        .as_array()
        .unwrap();
    let narinfo = metrics
        .iter()
        .find(|metric| metric["name"] == "gha_nix_cache.narinfo.requests")
        .unwrap();
    assert_eq!(narinfo["sum"]["dataPoints"][0]["asInt"], "2");
    let nar_metric = metrics
        .iter()
        .find(|metric| metric["name"] == "gha_nix_cache.nar.bytes_served")
        .unwrap();
    assert_eq!(nar_metric["sum"]["dataPoints"][0]["asInt"], nar_len);
    let hook = metrics
        .iter()
        .find(|metric| metric["name"] == "gha_nix_cache.hook.failures")
        .unwrap();
    assert_eq!(hook["sum"]["dataPoints"][0]["asInt"], "1");
    let latency = metrics
        .iter()
        .find(|metric| metric["name"] == "gha_nix_cache.narinfo.latency")
        .unwrap();
    let point = &latency["histogram"]["dataPoints"][0];
    assert_eq!(point["explicitBounds"].as_array().unwrap().len(), 31);
    let counts = point["bucketCounts"].as_array().unwrap();
    assert_eq!(counts.len(), 32);
    assert_eq!(
        counts
            .iter()
            .map(|count| count.as_str().unwrap().parse::<u64>().unwrap())
            .sum::<u64>(),
        2
    );
    assert!(!snapshot.payload.to_string().contains(HASH_A));
}

#[tokio::test]
async fn trace_run_exports_workflow_spans_redacted_logs_and_metrics() {
    let (blob, blob_server) = serve_job_log_blob().await;
    let mut collector = Collector::start_with_log_blob(None, Some(&blob)).await;
    let output = run_workflow_trace(&collector, &[]).await;
    timeout(RPC_TIMEOUT, blob_server).await.unwrap().unwrap();
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(stdout.contains("could not download GitHub job logs"));
    assert!(!stdout.contains(REFUSED_SIGNATURE));
    assert!(!String::from_utf8_lossy(&output.stderr).contains(REFUSED_SIGNATURE));

    let records = collector.take();
    let mut fetches: Vec<_> = records
        .iter()
        .filter_map(|record| {
            record
                .path
                .strip_prefix("/repos/fixture/workflow/actions/jobs/")
        })
        .collect();
    fetches.sort_unstable();
    assert_eq!(fetches, ["788/logs", "789/logs", "790/logs", "793/logs"]);
    assert_workflow_spans(&records, Some(FIRST_STEP_ERROR));
    assert_workflow_logs(&records);
    assert_workflow_metrics(&records);
    let log_counts = workflow_metric(&records, "cicd.pipeline.task.log_lines").unwrap();
    assert_eq!(log_counts["unit"], "{line}");
    assert_eq!(log_counts["sum"]["aggregationTemporality"], 2);
    assert_eq!(log_counts["sum"]["isMonotonic"], true);
    let error = metric_point(log_counts, "sum", "log.severity", "ERROR");
    assert_eq!(
        attr(error, "cicd.pipeline.task.name")["stringValue"],
        "build"
    );
    assert_eq!(error["asInt"], "1");
    for record in &records {
        let payload = record.payload.to_string();
        for secret in [
            GITHUB_TOKEN,
            COLLECTOR_TOKEN,
            BLOB_SIGNATURE,
            REFUSED_SIGNATURE,
            "fixture-log-signature",
            "hidden,field=value+1",
        ] {
            assert!(!payload.contains(secret));
        }
    }
}

#[tokio::test]
async fn trace_run_no_logs_skips_fetches_but_keeps_traces_and_metrics() {
    let mut collector = Collector::start(None).await;
    run_workflow_trace(&collector, &["--no-logs"]).await;
    let records = collector.take();
    assert!(records.iter().all(|record| !record.path.ends_with("/logs")));
    assert_workflow_spans(&records, None);
    assert_workflow_metrics(&records);
    assert!(workflow_metric(&records, "cicd.pipeline.task.log_lines").is_none());
}

async fn run_workflow_trace(collector: &Collector, args: &[&str]) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_gha-nix-cache"));
    command
        .args(["trace-run", "--otel-endpoint", &collector.url])
        .args(args)
        .env_clear();
    if let Some(certs) = std::env::var_os("SSL_CERT_FILE") {
        command.env("SSL_CERT_FILE", certs);
    }
    let run = command
        .env("GITHUB_API_URL", &collector.url)
        .env("GITHUB_TOKEN", GITHUB_TOKEN)
        .env("GITHUB_REPOSITORY", "fixture/workflow")
        .env("GITHUB_RUN_ID", "123456")
        .env("GITHUB_RUN_ATTEMPT", "2")
        .env("GHA_NIX_CACHE_CHECK_RUN_ID", "791")
        .env("GHA_NIX_CACHE_OTEL_TOKEN", COLLECTOR_TOKEN)
        .env(
            "GHA_NIX_CACHE_OTEL_HEADERS",
            "x-fixture=hidden%2Cfield%3Dvalue+1",
        )
        .kill_on_drop(true)
        .output();
    let output = timeout(RPC_TIMEOUT, run).await.unwrap().unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    output
}

fn assert_workflow_spans(records: &[Captured], step_error: Option<&str>) {
    let spans = all_spans(records);
    let root = span_by_name(&spans, "CI fixture");
    assert_eq!(root["spanId"], root_span_id("123456", "2").to_string());
    assert!(root.get("parentSpanId").is_none());
    assert_eq!(root["endTimeUnixNano"], "1767323050000000000");
    for (key, expected) in [
        ("cicd.pipeline.name", "CI fixture"),
        ("cicd.pipeline.run.id", "123456"),
        ("cicd.pipeline.run.url.full", WORKFLOW_URL),
        ("cicd.pipeline.result", "failure"),
        ("cicd.pipeline.trigger", "pull_request"),
        ("github.workflow.path", ".github/workflows/ci.yml"),
        ("vcs.ref.head.name", "topic"),
        ("vcs.ref.head.revision", "0123456789abcdef"),
        ("github.workflow.actor", "fixture-actor"),
        ("github.workflow.triggering_actor", "fixture-trigger"),
    ] {
        assert_eq!(attr(root, key)["stringValue"], expected);
    }
    assert_eq!(attr(root, "github.workflow.run_number")["intValue"], "17");
    for name in [
        "prepare", "build", "expired", "reporter", "running", "refused",
    ] {
        assert_eq!(span_by_name(&spans, name)["parentSpanId"], root["spanId"]);
    }
    let build = span_by_name(&spans, "build");
    assert_eq!(
        build["spanId"],
        TraceContext::parse_traceparent(TRACEPARENT)
            .unwrap()
            .span_id
            .to_string()
    );
    assert_eq!(
        attr(build, "cicd.worker.name")["stringValue"],
        "fixture-runner"
    );
    assert_eq!(attr(build, "cicd.worker.group")["stringValue"], "linux");
    let queue = spans
        .iter()
        .find(|span| span["spanId"] == queue_span_id("789").to_string())
        .unwrap();
    assert_eq!(queue["parentSpanId"], build["spanId"]);
    assert_eq!(attr(queue, "github.job.id")["intValue"], "789");
    assert_eq!(
        attr(queue, "cicd.pipeline.task.name")["stringValue"],
        "build"
    );
    let step = span_by_name(&spans, "Build app");
    assert_eq!(step["spanId"], "90a9c3972f16dac9");
    assert_eq!(step["parentSpanId"], build["spanId"]);
    assert_eq!(step["status"]["code"], 2);
    assert_eq!(step["status"]["message"].as_str(), step_error);
    assert_eq!(step["startTimeUnixNano"], "1767323048000000000");
    assert_eq!(step["endTimeUnixNano"], "1767323049250000000");
    assert_eq!(attr(step, "github.step.number")["intValue"], "4");
    assert_eq!(
        attr(step, "cicd.pipeline.task.run.result")["stringValue"],
        "failure"
    );
    assert!(spans.iter().all(|span| span["traceId"] == root["traceId"]));
}

fn assert_workflow_logs(records: &[Captured]) {
    let batches: Vec<_> = records
        .iter()
        .filter(|record| record.path == "/v1/logs")
        .map(|record| {
            record.payload["resourceLogs"][0]["scopeLogs"][0]["logRecords"]
                .as_array()
                .unwrap()
        })
        .collect();
    assert_eq!(
        batches.iter().map(|batch| batch.len()).collect::<Vec<_>>(),
        [512, 6]
    );
    let records: Vec<_> = batches.into_iter().flatten().collect();
    let job = TraceContext::parse_traceparent(TRACEPARENT).unwrap();
    let step = step_span_id("789", "Build app").to_string();
    let error = records
        .iter()
        .find(|record| record["severityText"] == "ERROR")
        .unwrap();
    assert_eq!(error["body"]["stringValue"], FIRST_STEP_ERROR);
    assert_eq!(error["severityNumber"], 17);
    assert_eq!(error["timeUnixNano"], "1767323048200000000");
    assert_eq!(error["traceId"], job.trace_id.to_string());
    assert_eq!(error["spanId"], step);
    assert_eq!(
        attr(error, "span.trace_id")["stringValue"],
        error["traceId"]
    );
    assert_eq!(attr(error, "span.span_id")["stringValue"], error["spanId"]);
    assert_eq!(
        attr(error, "github.log.group")["stringValue"],
        "compile [REDACTED]"
    );
    assert_eq!(attr(error, "github.step.number")["intValue"], "4");
    let warn = records
        .iter()
        .find(|record| record["severityText"] == "WARN")
        .unwrap();
    assert_eq!(warn["spanId"], step);
    assert_eq!(
        warn["body"]["stringValue"],
        "blob https://example.org/log?sig=[REDACTED]&visible=yes [REDACTED] [REDACTED]",
    );
    let debug = records
        .iter()
        .find(|record| record["severityText"] == "DEBUG")
        .unwrap();
    assert_eq!(debug["body"]["stringValue"], "masked ***");
    for body in ["setup", "teardown"] {
        let record = records
            .iter()
            .find(|record| record["body"]["stringValue"] == body)
            .unwrap();
        assert_eq!(record["spanId"], job.span_id.to_string());
    }
    assert_eq!(records[0]["body"]["stringValue"], "prepare ok");
}

fn assert_workflow_metrics(records: &[Captured]) {
    let pipeline = workflow_metric(records, "cicd.pipeline.run.duration").unwrap();
    assert_eq!(pipeline["unit"], "s");
    let run = &pipeline["gauge"]["dataPoints"][0];
    assert_eq!(run["asDouble"], 5.0);
    assert_eq!(attr(run, "cicd.pipeline.name")["stringValue"], "CI fixture");
    assert_eq!(attr(run, "cicd.pipeline.result")["stringValue"], "failure");
    assert_eq!(
        attr(run, "cicd.pipeline.trigger")["stringValue"],
        "pull_request"
    );
    let job = workflow_metric(records, "cicd.pipeline.task.duration").unwrap();
    let build = metric_point(job, "gauge", "cicd.pipeline.task.name", "build");
    assert_eq!(build["asDouble"], 1.25);
    assert_eq!(attr(build, "cicd.worker.group")["stringValue"], "linux");
    let queue = workflow_metric(records, "cicd.pipeline.task.queue_duration").unwrap();
    assert_eq!(
        metric_point(queue, "gauge", "cicd.pipeline.task.name", "build")["asDouble"],
        1.0
    );
    let steps = workflow_metric(records, "cicd.pipeline.step.duration").unwrap();
    let step = metric_point(steps, "gauge", "cicd.pipeline.task.name", "Build app");
    assert_eq!(step["asDouble"], 1.25);
    assert_eq!(attr(step, "github.job.name")["stringValue"], "build");
    assert_eq!(
        attr(step, "cicd.pipeline.task.run.result")["stringValue"],
        "failure"
    );
    let counts = workflow_metric(records, "cicd.pipeline.task.count").unwrap();
    assert_eq!(counts["unit"], "{job}");
    for (result, count) in [("success", "3"), ("cancellation", "1"), ("failure", "1")] {
        let point = metric_point(counts, "sum", "cicd.pipeline.task.run.result", result);
        assert_eq!(point["asInt"], count);
        assert_eq!(point["startTimeUnixNano"], "1767323045000000000");
    }
}

fn workflow_metric<'a>(records: &'a [Captured], name: &str) -> Option<&'a Value> {
    let snapshot = records.iter().find(|record| record.path == "/v1/metrics")?;
    snapshot.payload["resourceMetrics"][0]["scopeMetrics"][0]["metrics"]
        .as_array()?
        .iter()
        .find(|metric| metric["name"] == name)
}

fn metric_point<'a>(metric: &'a Value, kind: &str, key: &str, value: &str) -> &'a Value {
    metric[kind]["dataPoints"]
        .as_array()
        .unwrap()
        .iter()
        .find(|point| attr(point, key)["stringValue"] == value)
        .unwrap()
}

#[tokio::test]
async fn action_stop_submits_job_and_step_spans_before_shutdown() {
    let mut collector = Collector::start(None).await;
    let cache = MockCache::start().await;
    let store = TestStore::new();
    let mut config = store.config("post-action");
    config.otel = Some(collector.config());
    let state_file = config.state_file.clone();
    let daemon = DaemonHandle::spawn(config, cache.backend(), store.path_info())
        .await
        .unwrap();
    let state = state::read(&state_file).unwrap();
    let mut digest = Sha256::new();
    digest.update(state.pid.to_le_bytes());
    digest.update(state.port.to_le_bytes());
    digest.update(state.token.as_bytes());
    let mut command = Command::new(env!("CARGO_BIN_EXE_gha-nix-cache"));
    command.arg("action-stop").env_clear();
    if let Some(certs) = std::env::var_os("SSL_CERT_FILE") {
        command.env("SSL_CERT_FILE", certs);
    }
    let post = command
        .env("STATE_state_file", &state_file)
        .env(
            "STATE_state_digest",
            data_encoding::HEXLOWER.encode(&digest.finalize()),
        )
        .env("STATE_passive_cleanup", "false")
        .env("STATE_summary", "false")
        .env("STATE_job_start_ns", "1767323048000000000")
        .env("STATE_otel_port", state.port.to_string())
        .env("STATE_otel_traceparent", TRACEPARENT)
        .env("STATE_otel_check_run_id", "789")
        .env("GITHUB_API_URL", &collector.url)
        .env("GITHUB_REPOSITORY", "fixture/workflow")
        .env("GITHUB_RUN_ID", "123456")
        .env("GITHUB_RUN_ATTEMPT", "2")
        .env("GITHUB_TOKEN", GITHUB_TOKEN)
        .kill_on_drop(true)
        .output();
    let output = timeout(RPC_TIMEOUT, post).await.unwrap().unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(!state_file.exists());
    daemon.shutdown().await.unwrap();

    let records = collector.take();
    let spans = all_spans(&records);
    let build = span_by_name(&spans, "build");
    assert_eq!(
        build["parentSpanId"],
        span_by_name(&spans, "CI fixture")["spanId"]
    );
    assert_eq!(build["startTimeUnixNano"], "1767323048000000000");
    for name in ["Queue", "Build app", "cache.drain"] {
        assert_eq!(span_by_name(&spans, name)["parentSpanId"], build["spanId"]);
    }
}

fn trace_request() -> Value {
    json!({ "resourceSpans": [
        { "resource": { "attributes": [{ "key": "service.name", "value": { "stringValue": "nix-client" } }] },
        "scopeSpans": [{ "spans": [
            { "name": "Build", "attributes": [
                { "key": "nix.drv.name", "value": { "stringValue": "openssl" } },
                { "key": "nix.drv.version", "value": { "stringValue": "3.8.0" } },
                { "key": "nix.activity.type", "value": { "stringValue": "custom-activity" } },
            ] },
            { "name": "PostBuildHook", "attributes": [{ "key": "nix.drv.name", "value": { "stringValue": "curl" } }] },
            { "name": "CopyPath" },
        ] }] },
        { "resource": { "attributes": [
            { "key": "service.name", "value": { "stringValue": "unrelated-tool" } },
        ] }, "scopeSpans": [{ "spans": [
            { "name": "Download", "attributes": [
                { "key": "tool.phase", "value": { "stringValue": "fetch" } },
            ] },
        ] }] },
    ] })
}

async fn assert_accepted(request: reqwest::RequestBuilder) {
    let response = request
        .header(CONTENT_TYPE, "application/json")
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.text().await.unwrap(), "{}");
}

fn attr<'a>(record: &'a Value, key: &str) -> &'a Value {
    let attrs = record["attributes"].as_array().unwrap();
    &attrs
        .iter()
        .find(|attr| attr["key"] == key)
        .unwrap_or_else(|| panic!("missing {key} in {record}"))["value"]
}

fn all_spans(records: &[Captured]) -> Vec<&Value> {
    records
        .iter()
        .filter(|record| record.path == "/v1/traces")
        .flat_map(|record| record.payload["resourceSpans"].as_array().unwrap())
        .flat_map(|resource| resource["scopeSpans"].as_array().unwrap())
        .flat_map(|scope| scope["spans"].as_array().unwrap())
        .collect()
}

fn span_by_name<'a>(spans: &[&'a Value], name: &str) -> &'a Value {
    spans
        .iter()
        .copied()
        .find(|span| span["name"] == name)
        .unwrap_or_else(|| panic!("missing span {name}"))
}

struct Captured {
    path: String,
    payload: Value,
}

struct Collector {
    url: String,
    task: JoinHandle<()>,
    captured: mpsc::Receiver<Captured>,
}

impl Collector {
    async fn start(reply_gate: Option<Arc<Semaphore>>) -> Self {
        Self::start_with_log_blob(reply_gate, None).await
    }

    async fn start_with_log_blob(reply_gate: Option<Arc<Semaphore>>, blob: Option<&str>) -> Self {
        let blob = blob.map(Arc::<str>::from);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let (send, captured) = mpsc::channel(32);
        let task = tokio::spawn(async move {
            let mut connections = JoinSet::new();
            loop {
                tokio::select! {
                    connection = listener.accept() => {
                        let (stream, _) = connection.unwrap();
                        let send = send.clone();
                        let reply_gate = reply_gate.clone();
                        let blob = blob.clone();
                        connections.spawn(async move {
                            let _ = hyper::server::conn::http1::Builder::new().serve_connection(
                                TokioIo::new(stream),
                                service_fn(|request| {
                                    collect(request, send.clone(), reply_gate.clone(), blob.clone())
                                }),
                            ).await;
                        });
                    }
                    Some(result) = connections.join_next(), if !connections.is_empty() => result.unwrap(),
                }
            }
        });
        Self {
            url,
            task,
            captured,
        }
    }

    fn config(&self) -> OtelConfig {
        OtelConfig::new(
            &self.url,
            Some(COLLECTOR_TOKEN),
            Some("x-fixture=hidden%2Cfield%3Dvalue+1"),
            "fixture",
            "test",
            1.0,
        )
        .unwrap()
    }

    fn take(&mut self) -> Vec<Captured> {
        std::iter::from_fn(|| self.captured.try_recv().ok()).collect()
    }
}

impl Drop for Collector {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn collect(
    request: Request<Incoming>,
    send: mpsc::Sender<Captured>,
    reply_gate: Option<Arc<Semaphore>>,
    blob: Option<Arc<str>>,
) -> Result<Response<Full<Bytes>>, Infallible> {
    let (parts, body) = request.into_parts();
    let path = parts.uri.path();
    if parts.method == Method::GET {
        if path.ends_with("/logs") {
            assert_github_headers(&parts.headers);
            send.try_send(Captured {
                path: path.to_owned(),
                payload: Value::Null,
            })
            .unwrap_or_else(|_| panic!("collector queue exhausted"));
            return Ok(github_log_reply(path, blob.as_deref()));
        }
        let reply = github_reply(path, parts.uri.query().unwrap_or_default(), &parts.headers);
        return Ok(Response::new(Full::new(Bytes::from(
            serde_json::to_vec(&reply).unwrap(),
        ))));
    }
    assert_eq!(parts.method, Method::POST);
    assert_eq!(
        parts.headers[AUTHORIZATION],
        format!("Bearer {COLLECTOR_TOKEN}").as_str()
    );
    assert_eq!(parts.headers["x-fixture"], "hidden,field=value+1");
    assert_eq!(parts.headers[CONTENT_ENCODING], "gzip");
    assert_eq!(parts.headers[CONTENT_TYPE], "application/json");
    let body = Limited::new(body, 1024 * 1024)
        .collect()
        .await
        .unwrap()
        .to_bytes();
    let mut decoded = Vec::new();
    GzDecoder::new(body.as_ref())
        .read_to_end(&mut decoded)
        .unwrap();
    let payload = serde_json::from_slice(&decoded).unwrap();
    send.try_send(Captured {
        path: path.to_owned(),
        payload,
    })
    .unwrap_or_else(|_| panic!("collector queue exhausted"));
    if let Some(gate) = reply_gate {
        drop(gate.acquire().await);
    }
    Ok(Response::new(Full::new(Bytes::from_static(b"{}"))))
}

fn assert_github_headers(headers: &HeaderMap) {
    assert_eq!(
        headers[AUTHORIZATION],
        format!("Bearer {GITHUB_TOKEN}").as_str()
    );
    assert_eq!(headers["x-github-api-version"], "2026-03-10");
}

fn github_reply(path: &str, query: &str, headers: &HeaderMap) -> Value {
    assert_github_headers(headers);
    match (path, query) {
        ("/repos/fixture/workflow/actions/runs/123456/attempts/2", "") => {
            json!({
                "name": "CI fixture", "status": "completed", "conclusion": "failure",
                "path": ".github/workflows/ci.yml", "event": "pull_request", "run_number": 17,
                "created_at": "2026-01-02T03:04:04Z", "run_started_at": "2026-01-02T03:04:05Z",
                "updated_at": "2026-01-02T03:04:10Z", "html_url": WORKFLOW_URL,
                "head_branch": "topic", "head_sha": "0123456789abcdef",
                "actor": {"login": "fixture-actor", "id": 1},
                "triggering_actor": {"login": "fixture-trigger", "id": 2},
            })
        }
        ("/repos/fixture/workflow/actions/runs/123456/attempts/2/jobs", "per_page=100") => {
            json!({ "total_count": 6, "jobs": [{
                "id": 788, "name": "prepare", "created_at": "2026-01-02T03:04:05Z",
                "status": "completed", "conclusion": "success",
                "started_at": "2026-01-02T03:04:06Z", "completed_at": "2026-01-02T03:04:07Z",
            },
            { "id": 790, "name": "expired", "status": "completed", "conclusion": "cancelled" },
            { "id": 791, "name": "reporter", "status": "completed", "conclusion": "success" }
            ] })
        }
        ("/repos/fixture/workflow/actions/runs/123456/attempts/2/jobs", "per_page=100&page=2") => {
            json!({ "total_count": 6, "jobs": [
                build_job(),
                { "id": 792, "name": "running", "status": "in_progress" },
                { "id": 793, "name": "refused", "status": "completed", "conclusion": "success" },
            ] })
        }
        ("/repos/fixture/workflow/actions/runs/123456/attempts/2/jobs", "per_page=1") => {
            json!({ "total_count": 1, "jobs": [build_job()] })
        }
        ("/repos/fixture/workflow/actions/jobs/789", "") => build_job(),
        _ => panic!("unexpected GitHub API request: {path}?{query}"),
    }
}

fn build_job() -> Value {
    json!({
        "id": 789, "name": "build", "created_at": "2026-01-02T03:04:07Z",
        "started_at": "2026-01-02T03:04:08Z", "completed_at": "2026-01-02T03:04:09.250Z",
        "status": "completed", "conclusion": "failure",
        "runner_name": "fixture-runner", "runner_group_name": "linux", "labels": ["linux", "x64"],
        "html_url": format!("{WORKFLOW_URL}/job/789"),
        "steps": [{
            "number": 4, "name": "Build app", "status": "completed", "conclusion": "failure",
            "started_at": "2026-01-01T19:04:08.000-08:00", "completed_at": "2026-01-01T19:04:09.250-08:00",
        }],
    })
}

fn github_log_reply(path: &str, blob: Option<&str>) -> Response<Full<Bytes>> {
    match path {
        "/repos/fixture/workflow/actions/jobs/788/logs" => {
            let mut body = Vec::from(&b"2026-01-02T03:04:06Z prepare ok\n"[..]);
            body.resize(2 * 1024 * 1024 + 1, b'x');
            Response::new(Full::new(Bytes::from(body)))
        }
        "/repos/fixture/workflow/actions/jobs/789/logs" => Response::builder()
            .status(StatusCode::FOUND)
            .header(
                LOCATION,
                format!("{}/build-output?sig={BLOB_SIGNATURE}", blob.unwrap()),
            )
            .body(Full::new(Bytes::new()))
            .unwrap(),
        "/repos/fixture/workflow/actions/jobs/790/logs" => Response::builder()
            .status(StatusCode::GONE)
            .body(Full::new(Bytes::new()))
            .unwrap(),
        "/repos/fixture/workflow/actions/jobs/793/logs" => Response::builder()
            .status(StatusCode::FOUND)
            .header(
                LOCATION,
                format!("http://example.invalid/log?sig={REFUSED_SIGNATURE}"),
            )
            .body(Full::new(Bytes::new()))
            .unwrap(),
        _ => panic!("unexpected GitHub log request: {path}"),
    }
}

async fn serve_job_log_blob() -> (String, JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let task = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        hyper::server::conn::http1::Builder::new()
            .keep_alive(false)
            .serve_connection(TokioIo::new(stream), service_fn(|request: Request<Incoming>| async move {
                assert_eq!(request.method(), Method::GET);
                assert_eq!(request.uri().path(), "/build-output");
                assert_eq!(request.uri().query().unwrap(), format!("sig={BLOB_SIGNATURE}"));
                let headers = request.headers();
                assert!(!headers.contains_key(AUTHORIZATION));
                assert!(!headers.contains_key("x-github-api-version"));
                assert_ne!(headers.get(ACCEPT).and_then(|value| value.to_str().ok()), Some("application/vnd.github+json"));
                let body = format!(
                    concat!(
                        "2026-01-02T03:04:07.500Z [command]setup\n",
                        "2026-01-02T03:04:08.100Z ##[group]compile {token}\n",
                        "2026-01-02T03:04:08.200Z ##[error]Authorization: Bearer {token}\n",
                        "2026-01-02T03:04:08.500Z ##[warning]blob https://example.org/log?sig=fixture-log-signature&visible=yes {collector} hidden,field=value+1\n",
                        "2026-01-02T03:04:08.600Z ##[debug]masked ***\n",
                        "##[endgroup]\n",
                        "{filler}2026-01-02T03:04:10Z teardown\n",
                    ),
                    token = GITHUB_TOKEN,
                    collector = COLLECTOR_TOKEN,
                    filler = "fixture output\n".repeat(512),
                );
                Ok::<_, Infallible>(Response::new(Full::new(Bytes::from(body))))
            }))
            .await
            .unwrap();
    });
    (url, task)
}
