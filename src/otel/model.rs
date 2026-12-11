//! OTLP/HTTP JSON values and resource enrichment.

use std::borrow::Cow;
use std::fmt;
use std::ops::Range;
use std::time::SystemTime;

use serde::{Serialize, Serializer};
use serde_json::{Value, json};
use tokio::time::Instant;

use crate::daemon::report::{DaemonReport, LATENCY_BUCKETS, LatencyStats};
use crate::github::env_value;

use super::context::{SpanId, TraceContext, TraceId, check_run_id};

pub(crate) const SERVICE_NAME: &str = "gha-nix-cache";
const VERSION: &str = env!("CARGO_PKG_VERSION");

#[derive(Clone, Debug, Serialize)]
pub struct KeyValue {
    pub key: &'static str,
    pub value: AnyValue,
}

#[derive(Clone, Debug, Serialize)]
pub enum AnyValue {
    #[serde(rename = "stringValue")]
    Text(Cow<'static, str>),
    #[serde(rename = "intValue", serialize_with = "display")]
    Integer(i64),
    #[serde(rename = "doubleValue")]
    Double(f64),
}

impl KeyValue {
    #[must_use]
    pub fn text(key: &'static str, value: impl Into<Cow<'static, str>>) -> Self {
        Self {
            key,
            value: AnyValue::Text(value.into()),
        }
    }

    #[must_use]
    pub fn integer(key: &'static str, value: u64) -> Self {
        Self {
            key,
            value: AnyValue::Integer(i64::try_from(value).unwrap_or(i64::MAX)),
        }
    }

    #[must_use]
    pub fn double(key: &'static str, value: f64) -> Self {
        Self {
            key,
            value: AnyValue::Double(value),
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub enum SpanKind {
    Internal = 1,
    Server = 2,
}

#[derive(Clone, Copy, Debug)]
pub enum SpanStatus {
    Unset = 0,
    Ok = 1,
    Error = 2,
}

#[derive(Serialize)]
struct Status {
    code: u8,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SpanRecord {
    #[serde(serialize_with = "display")]
    trace_id: TraceId,
    span_id: SpanId,
    #[serde(skip_serializing_if = "Option::is_none")]
    parent_span_id: Option<SpanId>,
    flags: u8,
    name: Cow<'static, str>,
    kind: u8,
    #[serde(serialize_with = "display")]
    start_time_unix_nano: u64,
    #[serde(serialize_with = "display")]
    end_time_unix_nano: u64,
    status: Status,
    attributes: Vec<KeyValue>,
}

impl SpanRecord {
    #[must_use]
    pub fn new(
        context: TraceContext,
        parent_span_id: Option<SpanId>,
        name: impl Into<Cow<'static, str>>,
        kind: SpanKind,
        time_ns: Range<u64>,
        status: SpanStatus,
        attributes: Vec<KeyValue>,
    ) -> Self {
        Self {
            trace_id: context.trace_id,
            span_id: context.span_id,
            parent_span_id,
            flags: u8::from(context.sampled),
            name: name.into(),
            kind: kind as u8,
            start_time_unix_nano: time_ns.start,
            end_time_unix_nano: time_ns.end.max(time_ns.start),
            status: Status { code: status as u8 },
            attributes,
        }
    }

    pub(super) fn sampled(&self) -> bool {
        self.flags != 0
    }
}

pub(crate) struct StartedSpan {
    pub(crate) context: TraceContext,
    parent_id: SpanId,
    start_ns: u64,
    started: Instant,
}

impl StartedSpan {
    pub(crate) fn child(parent: TraceContext) -> Option<Self> {
        parent.sampled.then(|| Self {
            context: parent.child(),
            parent_id: parent.span_id,
            start_ns: unix_nanos(),
            started: Instant::now(),
        })
    }

    pub(crate) fn finish(
        self,
        name: &'static str,
        kind: SpanKind,
        status: SpanStatus,
        attributes: Vec<KeyValue>,
    ) -> SpanRecord {
        let elapsed_ns = u64::try_from(self.started.elapsed().as_nanos()).unwrap_or(u64::MAX);
        SpanRecord::new(
            self.context,
            Some(self.parent_id),
            name,
            kind,
            self.start_ns..self.start_ns.saturating_add(elapsed_ns),
            status,
            attributes,
        )
    }
}

#[derive(Clone, Copy)]
pub enum Severity {
    Warn,
    Error,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LogRecord {
    #[serde(serialize_with = "display")]
    time_unix_nano: u64,
    severity_number: u8,
    severity_text: &'static str,
    body: AnyValue,
    #[serde(serialize_with = "display")]
    trace_id: TraceId,
    span_id: SpanId,
    flags: u8,
    attributes: Vec<KeyValue>,
}

impl LogRecord {
    #[must_use]
    pub fn new(
        context: TraceContext,
        severity: Severity,
        message: &'static str,
        mut attributes: Vec<KeyValue>,
    ) -> Self {
        let (severity_number, severity_text) = match severity {
            Severity::Warn => (13, "WARN"),
            Severity::Error => (17, "ERROR"),
        };
        // Better Stack uses these attributes to correlate logs with traces.
        attributes.extend([
            KeyValue::text("span.trace_id", context.trace_id.to_string()),
            KeyValue::text("span.span_id", context.span_id.to_string()),
        ]);
        Self {
            time_unix_nano: unix_nanos(),
            severity_number,
            severity_text,
            body: AnyValue::Text(Cow::Borrowed(message)),
            trace_id: context.trace_id,
            span_id: context.span_id,
            flags: u8::from(context.sampled),
            attributes,
        }
    }
}

fn display<S: Serializer>(value: &impl fmt::Display, serializer: S) -> Result<S::Ok, S::Error> {
    serializer.collect_str(value)
}

pub(crate) fn unix_nanos() -> u64 {
    let elapsed = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap_or_default();
    u64::try_from(elapsed.as_nanos()).unwrap_or(u64::MAX)
}

#[must_use]
pub fn github_resource_attrs(namespace: &str, environment: &str) -> Vec<KeyValue> {
    let repository = env_value("GITHUB_REPOSITORY");
    let repo_parts = repository.as_deref().and_then(|repo| repo.split_once('/'));
    let owner = env_value("GITHUB_REPOSITORY_OWNER")
        .or_else(|| repo_parts.map(|(owner, _)| owner.to_owned()));
    let mut attrs = Vec::with_capacity(15);
    let namespace = if namespace.is_empty() {
        owner.as_deref()
    } else {
        Some(namespace)
    };
    if let Some(namespace) = namespace {
        attrs.push(KeyValue::text("service.namespace", namespace.to_owned()));
    }
    let instance = check_run_id().map_or_else(
        || {
            let runner = env_value("RUNNER_NAME").unwrap_or_default();
            format!("{runner}:{}:{}", std::process::id(), unix_nanos())
        },
        |id| format!("github-job:{id}"),
    );
    attrs.extend([
        KeyValue::text("service.version", VERSION),
        KeyValue::text("service.instance.id", instance),
        KeyValue::text("deployment.environment.name", environment.to_owned()),
        KeyValue::text("vcs.provider.name", "github"),
        KeyValue::text("host.arch", host_arch(std::env::consts::ARCH)),
        KeyValue::text(
            "os.type",
            if cfg!(target_os = "macos") {
                "darwin"
            } else {
                std::env::consts::OS
            },
        ),
    ]);
    for (key, var) in [
        ("cicd.pipeline.name", "GITHUB_WORKFLOW"),
        ("cicd.pipeline.run.id", "GITHUB_RUN_ID"),
        ("vcs.ref.head.name", "GITHUB_REF_NAME"),
        ("vcs.ref.head.revision", "GITHUB_SHA"),
    ] {
        if let Some(value) = env_value(var) {
            attrs.push(KeyValue::text(key, value));
        }
    }
    if let Some(name) = repo_parts.map(|(_, name)| name).or(repository.as_deref()) {
        attrs.push(KeyValue::text("vcs.repository.name", name.to_owned()));
    }
    if let Some(owner) = owner {
        attrs.push(KeyValue::text("vcs.owner.name", owner));
    }
    if let Some(attempt) = env_value("GITHUB_RUN_ATTEMPT").and_then(|value| value.parse().ok()) {
        attrs.push(KeyValue::integer("cicd.pipeline.run.attempt", attempt));
    }
    if let Some(host) = env_value("HOSTNAME").or_else(|| env_value("RUNNER_NAME")) {
        attrs.push(KeyValue::text("host.name", host));
    }
    attrs
}

fn host_arch(rust_arch: &str) -> &str {
    match rust_arch {
        "x86_64" => "amd64",
        "arm" => "arm32",
        "aarch64" | "arm64ec" => "arm64",
        "powerpc" => "ppc32",
        "powerpc64" => "ppc64",
        arch => arch,
    }
}

/// Merge resource and derivation attributes into a traces export request.
///
/// # Errors
///
/// Returns an error if `raw` is not valid JSON.
pub fn enrich_traces_json(
    raw: &[u8],
    extra_resource_attrs: &[KeyValue],
) -> Result<Value, serde_json::Error> {
    let mut body = enrich_resource_array(raw, "resourceSpans", extra_resource_attrs)?;
    for resource in array(&mut body, "resourceSpans") {
        let service = resource["resource"]["attributes"]
            .as_array()
            .and_then(|attrs| attribute_text(attrs, "service.name"));
        let nix_service = matches!(service, Some("nix" | "nix-daemon" | "nix-build-remote"));
        for scope in array(resource, "scopeSpans") {
            for span in array(scope, "spans") {
                enrich_span(span, nix_service);
            }
        }
    }
    Ok(body)
}

/// Merge missing resource attributes without replacing producer attributes.
///
/// # Errors
///
/// Returns an error if `raw` is not valid JSON.
pub fn enrich_resource_array(
    raw: &[u8],
    root_key: &str,
    extra_resource_attrs: &[KeyValue],
) -> Result<Value, serde_json::Error> {
    let mut body = serde_json::from_slice(raw)?;
    if extra_resource_attrs.is_empty() {
        return Ok(body);
    }
    let extra: Vec<_> = extra_resource_attrs
        .iter()
        .map(|attr| (attr.key, json!(attr)))
        .collect();
    let resources = array(&mut body, root_key)
        .iter_mut()
        .filter_map(Value::as_object_mut);
    for resource in resources {
        let Some(resource) = resource
            .entry("resource")
            .or_insert_with(|| json!({}))
            .as_object_mut()
        else {
            continue;
        };
        let Some(attrs) = attributes(resource) else {
            continue;
        };
        for (key, attribute) in &extra {
            if !attrs.iter().any(|attr| attr["key"] == *key) {
                attrs.push(attribute.clone());
            }
        }
    }
    Ok(body)
}

fn array<'a>(object: &'a mut Value, key: &str) -> &'a mut [Value] {
    object
        .get_mut(key)
        .and_then(Value::as_array_mut)
        .map_or(&mut [], Vec::as_mut_slice)
}

fn attributes(object: &mut serde_json::Map<String, Value>) -> Option<&mut Vec<Value>> {
    object
        .entry("attributes")
        .or_insert_with(|| Value::Array(Vec::new()))
        .as_array_mut()
}

fn attribute_text<'a>(attrs: &'a [Value], key: &str) -> Option<&'a str> {
    attrs.iter().find(|attr| attr["key"] == key)?["value"]["stringValue"].as_str()
}

fn set_attribute(attrs: &mut Vec<Value>, key: &str, value: &str) {
    let attribute = json!({ "key": key, "value": { "stringValue": value } });
    if let Some(found) = attrs.iter_mut().find(|attr| attr["key"] == key) {
        *found = attribute;
    } else {
        attrs.push(attribute);
    }
}

fn enrich_span(span: &mut Value, nix_service: bool) {
    let Some(span) = span.as_object_mut() else {
        return;
    };
    let is_nix = nix_service
        || span
            .get("attributes")
            .and_then(Value::as_array)
            .is_some_and(|attrs| {
                attrs.iter().any(|attr| {
                    attr["key"]
                        .as_str()
                        .is_some_and(|key| key.starts_with("nix."))
                })
            });
    if !is_nix {
        return;
    }
    let Some(name) = span.get("name").and_then(Value::as_str).map(str::to_owned) else {
        return;
    };
    let Some(attrs) = attributes(span) else {
        return;
    };
    let drv = attribute_text(attrs, "nix.drv.name").map(str::to_owned);
    let version = attribute_text(attrs, "nix.drv.version").map(str::to_owned);
    let rename = matches!(name.as_str(), "Build" | "PostBuildHook");
    if !attrs.iter().any(|attr| attr["key"] == "nix.activity.type") {
        set_attribute(attrs, "nix.activity.type", &name);
    }
    if let Some(drv) = drv {
        let build_name = rename.then(|| match &version {
            Some(version) if !version.is_empty() => format!("{name} {drv}-{version}"),
            _ => format!("{name} {drv}"),
        });
        set_attribute(attrs, "cicd.pipeline.task.name", &drv);
        if let Some(version) = version {
            set_attribute(attrs, "cicd.pipeline.task.version", &version);
        }
        if let Some(build_name) = build_name {
            span.insert("name".to_owned(), Value::String(build_name));
        }
    }
}

pub(super) fn signal_payload(
    root: &str,
    scope: &str,
    records_key: &str,
    records: &impl Serialize,
    resource_attrs: &[KeyValue],
) -> Value {
    json!({
        (root): [{
            "resource": { "attributes": resource_attrs },
            (scope): [{
                "scope": { "name": SERVICE_NAME, "version": VERSION },
                (records_key): records,
            }],
        }],
    })
}

#[must_use]
pub fn metrics_payload(
    report: &DaemonReport,
    resource_attrs: &[KeyValue],
    start_ns: u64,
    now_ns: u64,
) -> Value {
    let serve = &report.metrics.serve;
    let upload = &report.metrics.upload;
    let service = &report.metrics.service;
    let counters = [
        (
            "narinfo.requests",
            "{request}",
            serve.narinfo_hits + serve.narinfo_misses + serve.narinfo_errors,
        ),
        ("nar.bytes_served", "By", serve.nar_bytes),
        (
            "upload.paths",
            "{path}",
            report.durable.uploaded + report.passive.uploaded,
        ),
        ("upload.bytes_raw", "By", upload.bytes_raw),
        ("upload.bytes_compressed", "By", upload.bytes_compressed),
        ("twirp.calls", "{call}", service.twirp_calls),
        ("twirp.retries", "{retry}", service.twirp_retries),
        (
            "twirp.rate_limited",
            "{request}",
            service.twirp_rate_limited,
        ),
        ("hook.calls", "{call}", service.hook_calls),
        ("hook.failures", "{failure}", service.hook_failures),
    ];
    let histograms = [
        ("narinfo.latency", &serve.narinfo_latency_ms),
        ("nar.ttfb", &serve.nar_ttfb_ms),
        ("upload.queue_wait", &upload.queue_wait_ms),
        ("upload.durable_latency", &upload.durable_ms),
        ("hook.latency", &service.hook_latency_ms),
    ];
    let mut metrics = Vec::with_capacity(counters.len() + histograms.len());
    let start = start_ns.to_string();
    let now = now_ns.max(start_ns).to_string();
    for (name, unit, count) in counters {
        metrics.push(json!({
            "name": format!("gha_nix_cache.{name}"), "unit": unit,
            "sum": {
                "aggregationTemporality": 2,
                "isMonotonic": true,
                "dataPoints": [{ "startTimeUnixNano": start, "timeUnixNano": now, "asInt": count.to_string() }],
            },
        }));
    }
    let bounds: [f64; LATENCY_BUCKETS - 1] =
        std::array::from_fn(|index| f64::from((1_u32 << (index + 1)) - 1) / 1000.0);
    for (name, latency) in histograms
        .into_iter()
        .filter(|(_, latency)| latency.count > 0)
    {
        metrics.push(histogram(name, latency, &bounds, &start, &now));
    }
    signal_payload(
        "resourceMetrics",
        "scopeMetrics",
        "metrics",
        &metrics,
        resource_attrs,
    )
}

fn histogram(name: &str, latency: &LatencyStats, bounds: &[f64], start: &str, now: &str) -> Value {
    let buckets = latency.bucket_counts.each_ref().map(u64::to_string);
    json!({
        "name": format!("gha_nix_cache.{name}"), "unit": "ms",
        "histogram": {
            "aggregationTemporality": 2,
            "dataPoints": [{
                "startTimeUnixNano": start, "timeUnixNano": now,
                "count": latency.count.to_string(), "max": latency.max,
                "explicitBounds": bounds, "bucketCounts": buckets,
            }],
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn activity_enrichment_requires_nix_attributes_or_a_nix_service() {
        let payload = json!({
            "resourceSpans": [
                {
                    "resource": {"attributes": [
                        {"key": "service.name", "value": {"stringValue": "sdk"}}
                    ]},
                    "scopeSpans": [{"spans": [
                        {"name": "Build"},
                        {"name": "Download", "attributes": [
                            {"key": "nix.store.path", "value": {"stringValue": "/nix/store/path"}}
                        ]}
                    ]}]
                },
                {
                    "resource": {"attributes": [
                        {"key": "service.name", "value": {"stringValue": "nix-daemon"}}
                    ]},
                    "scopeSpans": [{"spans": [{"name": "Evaluate"}]}]
                }
            ]
        });
        let enriched = enrich_traces_json(&serde_json::to_vec(&payload).unwrap(), &[]).unwrap();
        let resources = enriched["resourceSpans"].as_array().unwrap();
        let sdk_spans = resources[0]["scopeSpans"][0]["spans"].as_array().unwrap();
        assert!(sdk_spans[0].get("attributes").is_none());
        let sdk_nix_attrs = sdk_spans[1]["attributes"].as_array().unwrap();
        assert_eq!(
            attribute_text(sdk_nix_attrs, "nix.activity.type"),
            Some("Download")
        );
        let nix_attrs = resources[1]["scopeSpans"][0]["spans"][0]["attributes"]
            .as_array()
            .unwrap();
        assert_eq!(
            attribute_text(nix_attrs, "nix.activity.type"),
            Some("Evaluate")
        );
    }
}
