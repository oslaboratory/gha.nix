//! OTLP/HTTP JSON values and resource enrichment.

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::fmt;
use std::ops::Range;
use std::time::{Duration, SystemTime};

use serde::ser::SerializeMap as _;
use serde::{Serialize, Serializer};
use serde_json::{Value, json};
use tokio::time::Instant;

use crate::daemon::report::{DaemonReport, LATENCY_BUCKETS, LatencyStats};
use crate::github::env_value;

use super::context::{SpanId, TraceContext, TraceId, check_run_id};
use super::logs::SecretRedactor;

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

    pub(super) fn redact(&mut self, redactor: &SecretRedactor) {
        if let AnyValue::Text(text) = &mut self.value {
            redactor.redact_text(text);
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
    #[serde(skip_serializing_if = "Option::is_none")]
    message: Option<String>,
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
            status: Status {
                code: status as u8,
                message: None,
            },
            attributes,
        }
    }

    #[must_use]
    pub fn with_status_message(mut self, message: String) -> Self {
        self.status.message = Some(message);
        self
    }

    pub(super) fn redact(&mut self, redactor: &SecretRedactor) {
        redactor.redact_text(&mut self.name);
        for attribute in &mut self.attributes {
            attribute.redact(redactor);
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
    Debug,
    Info,
    Warn,
    Error,
}

impl Severity {
    const fn fields(self) -> (u8, &'static str) {
        match self {
            Self::Debug => (5, "DEBUG"),
            Self::Info => (9, "INFO"),
            Self::Warn => (13, "WARN"),
            Self::Error => (17, "ERROR"),
        }
    }
}

#[derive(Clone, Copy, Default)]
pub struct LogSeverityCounts {
    counts: [u64; 4],
}

impl LogSeverityCounts {
    pub(super) fn record(&mut self, severity: Severity) {
        self.counts[severity as usize] += 1;
    }

    pub(super) fn nonzero(self) -> impl Iterator<Item = (&'static str, u64)> {
        [
            Severity::Debug,
            Severity::Info,
            Severity::Warn,
            Severity::Error,
        ]
        .into_iter()
        .zip(self.counts)
        .filter(|(_, count)| *count != 0)
        .map(|(severity, count)| (severity.fields().1, count))
    }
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
        attributes: Vec<KeyValue>,
    ) -> Self {
        Self::at(context, unix_nanos(), severity, message, attributes)
    }

    #[must_use]
    pub fn at(
        context: TraceContext,
        time_unix_nano: u64,
        severity: Severity,
        message: impl Into<Cow<'static, str>>,
        mut attributes: Vec<KeyValue>,
    ) -> Self {
        let (severity_number, severity_text) = severity.fields();
        // Better Stack uses these attributes to correlate logs with traces.
        attributes.extend([
            KeyValue::text("span.trace_id", context.trace_id.to_string()),
            KeyValue::text("span.span_id", context.span_id.to_string()),
        ]);
        Self {
            time_unix_nano,
            severity_number,
            severity_text,
            body: AnyValue::Text(message.into()),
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

/// Typed zero-DOM OTLP signal envelope that streams directly into a JSON writer.
pub(super) struct SignalEnvelope<'a, T> {
    pub(super) root: &'static str,
    pub(super) scope: &'static str,
    pub(super) records_key: &'static str,
    pub(super) records: &'a [T],
    pub(super) resource_attrs: &'a [KeyValue],
}

impl<T: Serialize> Serialize for SignalEnvelope<'_, T> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        #[derive(Serialize)]
        struct Resource<'a> {
            attributes: &'a [KeyValue],
        }
        #[derive(Serialize)]
        struct Scope {
            name: &'static str,
            version: &'static str,
        }
        struct ScopeEntry<'a, T> {
            records_key: &'static str,
            records: &'a [T],
        }
        impl<T: Serialize> Serialize for ScopeEntry<'_, T> {
            fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                let mut map = serializer.serialize_map(Some(2))?;
                map.serialize_entry(
                    "scope",
                    &Scope {
                        name: SERVICE_NAME,
                        version: VERSION,
                    },
                )?;
                map.serialize_entry(self.records_key, self.records)?;
                map.end()
            }
        }
        struct ResourceEntry<'a, T> {
            scope: &'static str,
            records_key: &'static str,
            records: &'a [T],
            resource_attrs: &'a [KeyValue],
        }
        impl<T: Serialize> Serialize for ResourceEntry<'_, T> {
            fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                let mut map = serializer.serialize_map(Some(2))?;
                map.serialize_entry(
                    "resource",
                    &Resource {
                        attributes: self.resource_attrs,
                    },
                )?;
                map.serialize_entry(
                    self.scope,
                    &[ScopeEntry {
                        records_key: self.records_key,
                        records: self.records,
                    }],
                )?;
                map.end()
            }
        }
        let mut map = serializer.serialize_map(Some(1))?;
        map.serialize_entry(
            self.root,
            &[ResourceEntry {
                scope: self.scope,
                records_key: self.records_key,
                records: self.records,
                resource_attrs: self.resource_attrs,
            }],
        )?;
        map.end()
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

pub struct WorkflowMetrics<'a> {
    pub name: &'a str,
    pub result: Option<&'a str>,
    pub trigger: Option<&'a str>,
    pub duration_ns: u64,
    pub jobs: Vec<WorkflowJobMetrics<'a>>,
}

pub struct WorkflowJobMetrics<'a> {
    pub name: &'a str,
    pub result: Option<&'a str>,
    pub worker_group: Option<&'a str>,
    pub completed: bool,
    pub duration_ns: Option<u64>,
    pub queue_duration_ns: Option<u64>,
    pub steps: Vec<WorkflowStepMetrics<'a>>,
    pub log_lines: Option<LogSeverityCounts>,
}

pub struct WorkflowStepMetrics<'a> {
    pub name: &'a str,
    pub result: Option<&'a str>,
    pub duration_ns: u64,
}

#[must_use]
pub fn workflow_metrics_payload(
    summary: &WorkflowMetrics<'_>,
    resource_attrs: &[KeyValue],
    start_ns: u64,
    now_ns: u64,
) -> Value {
    let now = now_ns.max(start_ns).to_string();
    let start = start_ns.to_string();
    let mut job_durations = Vec::with_capacity(summary.jobs.len());
    let mut queue_durations = Vec::with_capacity(summary.jobs.len());
    let mut step_durations = Vec::new();
    let mut job_counts = BTreeMap::<_, u64>::new();
    let mut log_counts = Vec::new();
    for job in &summary.jobs {
        let job_attrs = [
            ("cicd.pipeline.task.name", Some(job.name)),
            ("cicd.pipeline.task.run.result", job.result),
            ("cicd.worker.group", job.worker_group),
        ];
        if job.completed {
            *job_counts
                .entry(job.result.unwrap_or("unknown"))
                .or_default() += 1;
            if let Some(duration) = job.duration_ns {
                job_durations.push(duration_point(duration, &now, &job_attrs));
            }
        }
        if let Some(duration) = job.queue_duration_ns {
            queue_durations.push(duration_point(duration, &now, &job_attrs));
        }
        for step in &job.steps {
            step_durations.push(duration_point(
                step.duration_ns,
                &now,
                &[
                    ("cicd.pipeline.task.name", Some(step.name)),
                    ("github.job.name", Some(job.name)),
                    ("cicd.pipeline.task.run.result", step.result),
                ],
            ));
        }
        if let Some(counts) = job.log_lines {
            log_counts.extend(counts.nonzero().map(|(severity, count)| {
                count_point(
                    count,
                    &start,
                    &now,
                    &[
                        ("cicd.pipeline.task.name", Some(job.name)),
                        ("log.severity", Some(severity)),
                    ],
                )
            }));
        }
    }
    let run_duration = vec![duration_point(
        summary.duration_ns,
        &now,
        &[
            ("cicd.pipeline.name", Some(summary.name)),
            ("cicd.pipeline.result", summary.result),
            ("cicd.pipeline.trigger", summary.trigger),
        ],
    )];
    let task_counts = job_counts
        .into_iter()
        .map(|(result, count)| {
            count_point(
                count,
                &start,
                &now,
                &[("cicd.pipeline.task.run.result", Some(result))],
            )
        })
        .collect();
    let metrics = [
        gauge_metric("cicd.pipeline.run.duration", run_duration),
        gauge_metric("cicd.pipeline.task.duration", job_durations),
        gauge_metric("cicd.pipeline.task.queue_duration", queue_durations),
        gauge_metric("cicd.pipeline.step.duration", step_durations),
        sum_metric("cicd.pipeline.task.count", "{job}", task_counts),
        sum_metric("cicd.pipeline.task.log_lines", "{line}", log_counts),
    ];
    let metrics: Vec<_> = metrics.into_iter().flatten().collect();
    signal_payload(
        "resourceMetrics",
        "scopeMetrics",
        "metrics",
        &metrics,
        resource_attrs,
    )
}

fn metric_attributes(attrs: &[(&str, Option<&str>)]) -> Vec<Value> {
    attrs
        .iter()
        .filter_map(|(key, text)| {
            text.map(|text| json!({"key": key, "value": {"stringValue": text}}))
        })
        .collect()
}

fn duration_point(duration_ns: u64, time: &str, attrs: &[(&str, Option<&str>)]) -> Value {
    json!({
        "attributes": metric_attributes(attrs),
        "timeUnixNano": time,
        "asDouble": Duration::from_nanos(duration_ns).as_secs_f64(),
    })
}

fn count_point(count: u64, start: &str, time: &str, attrs: &[(&str, Option<&str>)]) -> Value {
    json!({
        "attributes": metric_attributes(attrs),
        "startTimeUnixNano": start,
        "timeUnixNano": time,
        "asInt": count.to_string(),
    })
}

fn gauge_metric(name: &str, points: Vec<Value>) -> Option<Value> {
    if points.is_empty() {
        return None;
    }
    let mut metric = json!({ "name": name, "unit": "s", "gauge": {} });
    metric["gauge"]["dataPoints"] = Value::Array(points);
    Some(metric)
}

fn sum_metric(name: &str, unit: &str, points: Vec<Value>) -> Option<Value> {
    if points.is_empty() {
        return None;
    }
    let mut metric = json!({
        "name": name, "unit": unit,
        "sum": { "aggregationTemporality": 2, "isMonotonic": true },
    });
    metric["sum"]["dataPoints"] = Value::Array(points);
    Some(metric)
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
