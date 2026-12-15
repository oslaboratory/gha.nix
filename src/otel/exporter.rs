//! Bounded, best-effort OTLP delivery. Cache callers never wait for the collector.

use std::borrow::Cow;
use std::fmt;
use std::io::Read as _;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::time::{Duration, SystemTime};

use bytes::Bytes;
use clap::Args;
use flate2::{Compression, read::MultiGzDecoder, write::GzEncoder};
use reqwest::header::{
    AUTHORIZATION, CONTENT_ENCODING, CONTENT_TYPE, HeaderMap, HeaderName, HeaderValue,
};
use reqwest::{Client, StatusCode};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::process::Command;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, SemaphorePermit, mpsc, watch};
use tokio::task::{JoinHandle, JoinSet};
use tokio::time::{MissedTickBehavior, interval, timeout};
use url::Url;

use crate::backend::parse_http_base_url;
use crate::backend::retry::{
    ErrorClass, RetryPolicy, classify_reqwest_error, http_status_class, parse_retry_after,
    retry_async,
};
use crate::daemon::report::DaemonReport;
use crate::github::{PRODUCT_USER_AGENT, env_value};

use super::context::{RunIds, TraceContext, check_run_id, job_name};
use super::model::{
    KeyValue, LogRecord, SERVICE_NAME, SignalEnvelope, SpanRecord, enrich_resource_array,
    enrich_traces_json, github_resource_attrs, metrics_payload, unix_nanos,
};

pub(crate) const BODY_LIMIT: usize = 10 * 1024 * 1024;
const FORWARD_BUFFER_BYTES: usize = 32 * 1024 * 1024;
const BODY_READERS: usize = 4;
const FORWARD_CONCURRENCY: usize = 4;
const QUEUE_CAPACITY: usize = 1024;
const BATCH_SIZE: usize = 256;
const FLUSH_INTERVAL: Duration = Duration::from_secs(2);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(5);
const RETRY_POLICY: RetryPolicy = RetryPolicy {
    max_attempts: 3,
    base_delay: Duration::from_millis(100),
    max_delay: Duration::from_millis(500),
    operation_budget: Duration::from_secs(10),
};

const ENDPOINT: (&str, &str) = ("GHA_NIX_CACHE_OTEL_ENDPOINT", "INPUT_OTEL-ENDPOINT");
const TOKEN: (&str, &str) = ("GHA_NIX_CACHE_OTEL_TOKEN", "INPUT_OTEL-TOKEN");
const HEADERS: (&str, &str) = ("GHA_NIX_CACHE_OTEL_HEADERS", "INPUT_OTEL-HEADERS");
const NAMESPACE: (&str, &str) = (
    "GHA_NIX_CACHE_OTEL_SERVICE_NAMESPACE",
    "INPUT_OTEL-SERVICE-NAMESPACE",
);
const ENVIRONMENT: (&str, &str) = ("GHA_NIX_CACHE_OTEL_ENVIRONMENT", "INPUT_OTEL-ENVIRONMENT");
const SAMPLE_RATE: (&str, &str) = ("GHA_NIX_CACHE_OTEL_SAMPLE_RATE", "INPUT_OTEL-SAMPLE-RATE");

#[derive(Debug, thiserror::Error)]
pub enum OtelConfigError {
    #[error(
        "the OTLP endpoint must be HTTP(S) without credentials, query or fragment; custom headers and tokens require HTTPS or loopback HTTP"
    )]
    Endpoint,
    #[error("OTLP headers must be percent-encoded name=value pairs with valid HTTP header bytes")]
    Headers,
    #[error("the OTLP bearer token is not a valid HTTP header value")]
    Token,
    #[error("the OTLP sample rate must be a number between 0 and 1")]
    SampleRate,
    #[error("could not initialize the OTLP HTTP client")]
    Client,
}

#[derive(Clone)]
pub struct OtelConfig {
    endpoint: Url,
    headers: HeaderMap,
    namespace: String,
    environment: String,
    sample_rate: f64,
}

impl fmt::Debug for OtelConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OtelConfig")
            .field("headers", &"<redacted>")
            .field("sample_rate", &self.sample_rate)
            .finish_non_exhaustive()
    }
}

impl OtelConfig {
    /// Configure an OTLP/HTTP JSON collector. An explicit Authorization header takes precedence.
    ///
    /// # Errors
    ///
    /// Returns an error if the endpoint, headers, token or sample rate is invalid.
    pub fn new(
        endpoint: &str,
        token: Option<&str>,
        headers: Option<&str>,
        namespace: &str,
        environment: &str,
        sample_rate: f64,
    ) -> Result<Self, OtelConfigError> {
        let mut headers = headers.map(parse_headers).transpose()?.unwrap_or_default();
        if let Some(token) = token.filter(|_| !headers.contains_key(AUTHORIZATION)) {
            let value = HeaderValue::from_str(&format!("Bearer {token}"))
                .map_err(|_| OtelConfigError::Token)?;
            headers.insert(AUTHORIZATION, sensitive(value));
        }
        let endpoint = parse_http_base_url(endpoint, !headers.is_empty())
            .map_err(|_| OtelConfigError::Endpoint)?;
        Ok(Self {
            endpoint,
            headers,
            namespace: namespace.to_owned(),
            environment: environment.to_owned(),
            sample_rate: valid_sample_rate(sample_rate)?,
        })
    }

    #[must_use]
    pub fn sample_rate(&self) -> f64 {
        self.sample_rate
    }

    pub(super) fn resources(&self) -> Vec<KeyValue> {
        github_resource_attrs(&self.namespace, &self.environment)
    }
}

/// OTLP settings shared by CLI input and the daemon startup payload.
#[derive(Args, Default, Deserialize, Serialize)]
pub(crate) struct OtelArgs {
    /// OTLP/HTTP collector base URL.
    #[arg(long = "otel-endpoint")]
    endpoint: Option<String>,
    /// OTLP bearer token. Prefer the environment to keep it off the command line.
    #[arg(long = "otel-token")]
    token: Option<String>,
    /// Percent-encoded OTLP HTTP headers.
    #[arg(long = "otel-headers")]
    headers: Option<String>,
    /// OpenTelemetry service namespace.
    #[arg(long = "otel-service-namespace")]
    service_namespace: Option<String>,
    /// OpenTelemetry deployment environment.
    #[arg(long = "otel-environment")]
    environment: Option<String>,
    /// Fraction of workflow traces to sample.
    #[arg(long = "otel-sample-rate")]
    sample_rate: Option<f64>,
}

impl fmt::Debug for OtelArgs {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OtelArgs").finish_non_exhaustive()
    }
}

impl OtelArgs {
    pub(crate) fn with_env(mut self) -> Result<Self, OtelConfigError> {
        resolve(&mut self.endpoint, ENDPOINT);
        if self.endpoint.is_none() {
            return Ok(self);
        }
        resolve(&mut self.token, TOKEN);
        resolve(&mut self.headers, HEADERS);
        resolve(&mut self.service_namespace, NAMESPACE);
        resolve(&mut self.environment, ENVIRONMENT);
        self.sample_rate = Some(
            self.sample_rate
                .map_or_else(sample_rate_from_env, valid_sample_rate)?,
        );
        Ok(self)
    }

    pub(crate) fn config(&self) -> Result<Option<OtelConfig>, OtelConfigError> {
        self.endpoint
            .as_deref()
            .map(|endpoint| {
                OtelConfig::new(
                    endpoint.trim(),
                    self.token.as_deref(),
                    self.headers.as_deref(),
                    self.service_namespace.as_deref().unwrap_or_default(),
                    self.environment.as_deref().unwrap_or("ci"),
                    self.sample_rate.unwrap_or(1.0),
                )
            })
            .transpose()
    }

    pub(super) fn log_redaction_credentials(&self) -> (Option<&str>, Option<&str>) {
        (self.token.as_deref(), self.headers.as_deref())
    }
}

pub(crate) fn clear_export_env(command: &mut Command) -> &mut Command {
    for (env, input) in [
        ENDPOINT,
        TOKEN,
        HEADERS,
        NAMESPACE,
        ENVIRONMENT,
        SAMPLE_RATE,
    ] {
        command.env_remove(env).env_remove(input);
    }
    command
}

fn resolve(value: &mut Option<String>, keys: (&str, &str)) {
    if value.is_none() {
        *value = setting(keys);
    }
}

fn setting((env, input): (&str, &str)) -> Option<String> {
    env_value(env).or_else(|| env_value(input))
}

pub(crate) fn sample_rate_from_env() -> Result<f64, OtelConfigError> {
    setting(SAMPLE_RATE).map_or(Ok(1.0), |rate| {
        valid_sample_rate(
            rate.trim()
                .parse()
                .map_err(|_| OtelConfigError::SampleRate)?,
        )
    })
}

fn valid_sample_rate(rate: f64) -> Result<f64, OtelConfigError> {
    if (0.0..=1.0).contains(&rate) {
        Ok(rate)
    } else {
        Err(OtelConfigError::SampleRate)
    }
}

fn parse_headers(raw: &str) -> Result<HeaderMap, OtelConfigError> {
    let mut headers = HeaderMap::new();
    for pair in raw
        .split(',')
        .map(str::trim)
        .filter(|pair| !pair.is_empty())
    {
        let (name, value) = pair.split_once('=').ok_or(OtelConfigError::Headers)?;
        let name = HeaderName::from_bytes(&percent_decode(name.trim())?)
            .map_err(|_| OtelConfigError::Headers)?;
        if matches!(
            name.as_str(),
            "host"
                | "transfer-encoding"
                | "content-length"
                | "connection"
                | "content-type"
                | "content-encoding"
        ) {
            return Err(OtelConfigError::Headers);
        }
        let value = HeaderValue::from_bytes(&percent_decode(value.trim())?)
            .map_err(|_| OtelConfigError::Headers)?;
        headers.insert(name, sensitive(value));
    }
    Ok(headers)
}

fn sensitive(mut value: HeaderValue) -> HeaderValue {
    value.set_sensitive(true);
    value
}

pub(super) fn percent_decode(value: &str) -> Result<Cow<'_, [u8]>, OtelConfigError> {
    let mut bytes = value.as_bytes();
    if !bytes.contains(&b'%') {
        return Ok(Cow::Borrowed(bytes));
    }
    let mut decoded = Vec::with_capacity(bytes.len());
    while let Some((&first, rest)) = bytes.split_first() {
        bytes = rest;
        if first == b'%' {
            let (hex, rest) = bytes
                .split_first_chunk::<2>()
                .ok_or(OtelConfigError::Headers)?;
            let mut byte = [0];
            data_encoding::HEXLOWER_PERMISSIVE
                .decode_mut(hex, &mut byte)
                .map_err(|_| OtelConfigError::Headers)?;
            decoded.push(byte[0]);
            bytes = rest;
        } else {
            decoded.push(first);
        }
    }
    Ok(Cow::Owned(decoded))
}

#[derive(Clone, Copy)]
pub enum Signal {
    Traces,
    Metrics,
    Logs,
}

impl Signal {
    pub(crate) fn path(self) -> &'static str {
        match self {
            Self::Traces => "/v1/traces",
            Self::Metrics => "/v1/metrics",
            Self::Logs => "/v1/logs",
        }
    }

    pub(crate) fn from_path(path: &str) -> Option<Self> {
        match path {
            "/v1/traces" => Some(Self::Traces),
            "/v1/metrics" => Some(Self::Metrics),
            "/v1/logs" => Some(Self::Logs),
            _ => None,
        }
    }
}

#[derive(Clone, Default)]
pub struct OtelHandle(Option<Arc<Exporter>>);

struct Exporter {
    queue: mpsc::Sender<Pending>,
    stop: watch::Sender<bool>,
    finished: watch::Receiver<bool>,
    worker: JoinHandle<()>,
    forward_bytes: Arc<Semaphore>,
    body_readers: Semaphore,
    queue_warned: AtomicBool,
    export_warned: Arc<AtomicBool>,
    resource: Arc<[KeyValue]>,
    job: TraceContext,
    start_ns: u64,
}

impl Drop for Exporter {
    fn drop(&mut self) {
        self.worker.abort();
    }
}

struct Forwarded {
    signal: Signal,
    body: Bytes,
    gzip: bool,
    _bytes: OwnedSemaphorePermit,
}

enum Pending {
    Span(SpanRecord),
    Log(LogRecord),
    Metrics(Value),
    Forward(Forwarded),
}

impl OtelHandle {
    /// Start the worker on the caller's Tokio runtime only when a collector is configured.
    ///
    /// # Errors
    ///
    /// Returns an error if the HTTP client cannot initialize.
    pub fn new(config: Option<&OtelConfig>) -> Result<Self, OtelConfigError> {
        let Some(config) = config else {
            return Ok(Self::default());
        };
        let transport = Transport::new(config)?;
        let job = TraceContext::from_env().unwrap_or_else(|| {
            RunIds::from_env()
                .map_or_else(TraceContext::random, |run| {
                    run.job(check_run_id().as_deref(), &job_name())
                })
                .sampled_at(config.sample_rate)
        });
        let extra = config.resources();
        let mut resource = extra.clone();
        resource.push(KeyValue::text("service.name", SERVICE_NAME));
        let resource: Arc<[KeyValue]> = resource.into();
        let (queue, rx) = mpsc::channel(QUEUE_CAPACITY);
        let (stop, shutdown) = watch::channel(false);
        let (done, finished) = watch::channel(false);
        let export_warned = Arc::new(AtomicBool::new(false));
        let sink = Sink {
            transport,
            resource: Arc::clone(&resource),
            extra: extra.into(),
            warned: Arc::clone(&export_warned),
        };
        let worker = tokio::spawn(async move {
            sink.run(rx, shutdown).await;
            done.send_replace(true);
        });
        Ok(Self(Some(Arc::new(Exporter {
            queue,
            stop,
            finished,
            worker,
            resource,
            job,
            start_ns: unix_nanos(),
            forward_bytes: Arc::new(Semaphore::new(FORWARD_BUFFER_BYTES)),
            body_readers: Semaphore::new(BODY_READERS),
            queue_warned: AtomicBool::new(false),
            export_warned,
        }))))
    }

    #[must_use]
    pub fn enabled(&self) -> bool {
        self.0.is_some()
    }

    #[must_use]
    pub fn job_context(&self) -> Option<TraceContext> {
        self.0.as_ref().map(|exporter| exporter.job)
    }

    pub(crate) fn request_context(&self, headers: &HeaderMap) -> Option<TraceContext> {
        let job = self.job_context()?;
        let mut values = headers.get_all("traceparent").into_iter();
        let context = values
            .next()
            .and_then(|value| value.to_str().ok())
            .and_then(TraceContext::parse_traceparent);
        if values.next().is_some() {
            return Some(job);
        }
        let mut context = context.unwrap_or(job);
        if context.trace_id == job.trace_id {
            context.sampled &= job.sampled;
        }
        Some(context)
    }

    pub fn record_span(&self, span: SpanRecord) {
        if let Some(exporter) = &self.0
            && span.sampled()
        {
            exporter.send(Pending::Span(span));
        }
    }

    pub fn record_log(&self, log: LogRecord) {
        if let Some(exporter) = &self.0 {
            exporter.send(Pending::Log(log));
        }
    }

    pub fn export_metrics_snapshot(&self, report: &DaemonReport) {
        let Some(exporter) = &self.0 else { return };
        match exporter.queue.try_reserve() {
            Ok(slot) => slot.send(Pending::Metrics(metrics_payload(
                report,
                &exporter.resource,
                exporter.start_ns,
                unix_nanos(),
            ))),
            Err(mpsc::error::TrySendError::Full(())) => exporter.warn_queue_full(),
            Err(mpsc::error::TrySendError::Closed(())) => {}
        }
    }

    /// Returns whether the exporter accepted the request into its bounded queue.
    #[must_use]
    pub fn forward(&self, signal: Signal, body: Bytes, gzipped: bool) -> bool {
        let Some(exporter) = &self.0 else {
            return false;
        };
        let Some(permit) = exporter.reserve_forward(body.len()) else {
            return false;
        };
        exporter.send(Pending::Forward(Forwarded {
            signal,
            body,
            gzip: gzipped,
            _bytes: permit,
        }))
    }

    pub(crate) fn body_slot(&self) -> Option<SemaphorePermit<'_>> {
        let exporter = self.0.as_ref()?;
        exporter
            .body_readers
            .try_acquire()
            .map_err(|_| exporter.warn_queue_full())
            .ok()
    }

    /// Stop admission and drain telemetry until the deadline. The handle cannot export after flushing.
    pub async fn flush(&self, budget: Duration) {
        let Some(exporter) = &self.0 else { return };
        let mut finished = exporter.finished.clone();
        exporter.stop.send_replace(true);
        if !matches!(
            timeout(budget, finished.wait_for(|done| *done)).await,
            Ok(Ok(_))
        ) {
            exporter.worker.abort();
            warn_once(
                &exporter.export_warned,
                "OTLP export did not finish before shutdown",
            );
        }
    }
}

impl Exporter {
    fn reserve_forward(&self, bytes: usize) -> Option<OwnedSemaphorePermit> {
        if bytes > BODY_LIMIT {
            warn_once(&self.export_warned, "OTLP payload exceeds the body limit");
            return None;
        }
        let bytes = u32::try_from(bytes).ok()?;
        Arc::clone(&self.forward_bytes)
            .try_acquire_many_owned(bytes)
            .map_err(|_| self.warn_queue_full())
            .ok()
    }

    fn send(&self, item: Pending) -> bool {
        match self.queue.try_send(item) {
            Ok(()) => true,
            Err(mpsc::error::TrySendError::Full(_)) => {
                self.warn_queue_full();
                false
            }
            Err(mpsc::error::TrySendError::Closed(_)) => false,
        }
    }

    fn warn_queue_full(&self) {
        warn_once(
            &self.queue_warned,
            "OTLP export queue is full; dropping telemetry",
        );
    }
}

fn warn_once(warned: &AtomicBool, message: &'static str) {
    if !warned.swap(true, Relaxed) {
        tracing::warn!("{message}");
    }
}

struct Sink {
    transport: Transport,
    resource: Arc<[KeyValue]>,
    extra: Arc<[KeyValue]>,
    warned: Arc<AtomicBool>,
}

impl Sink {
    async fn run(&self, mut rx: mpsc::Receiver<Pending>, mut shutdown: watch::Receiver<bool>) {
        let mut ticks = interval(FLUSH_INTERVAL);
        ticks.set_missed_tick_behavior(MissedTickBehavior::Skip);
        ticks.tick().await;
        let mut batch = Vec::with_capacity(BATCH_SIZE);
        loop {
            let remaining = BATCH_SIZE - batch.len();
            tokio::select! {
                biased;
                _ = shutdown.changed() => break,
                _ = ticks.tick() => self.export_batch(&mut batch).await,
                count = rx.recv_many(&mut batch, remaining) => {
                    if count == 0 {
                        break;
                    }
                    if batch.len() == BATCH_SIZE {
                        self.export_batch(&mut batch).await;
                    }
                }
            }
        }
        rx.close();
        self.export_batch(&mut batch).await;
        while rx.recv_many(&mut batch, BATCH_SIZE).await != 0 {
            self.export_batch(&mut batch).await;
        }
    }

    async fn export_batch(&self, batch: &mut Vec<Pending>) {
        if batch.is_empty() {
            return;
        }
        let mut spans = Vec::new();
        let mut logs = Vec::new();
        let mut metrics = None;
        let mut forwarded = Vec::new();
        for item in batch.drain(..) {
            match item {
                Pending::Span(span) => spans.push(span),
                Pending::Log(log) => logs.push(log),
                Pending::Metrics(snapshot) => metrics = Some(snapshot),
                Pending::Forward(payload) => forwarded.push(payload),
            }
        }
        let ((), (), (), ()) = tokio::join!(
            self.send_records(
                Signal::Traces,
                spans,
                "resourceSpans",
                "scopeSpans",
                "spans"
            ),
            self.send_records(
                Signal::Logs,
                logs,
                "resourceLogs",
                "scopeLogs",
                "logRecords"
            ),
            async {
                if let Some(metrics) = metrics {
                    self.send(Signal::Metrics, metrics).await;
                }
            },
            self.send_forwarded(forwarded),
        );
    }

    async fn send_records<T: Serialize + Send + 'static>(
        &self,
        signal: Signal,
        records: Vec<T>,
        root: &'static str,
        scope: &'static str,
        key: &'static str,
    ) {
        if records.is_empty() {
            return;
        }
        let resource = Arc::clone(&self.resource);
        if let Err(error) = self
            .transport
            .send_records(signal, records, resource, root, scope, key)
            .await
        {
            self.warn_failure(&error);
        }
    }

    async fn send_forwarded(&self, forwarded: Vec<Forwarded>) {
        let mut iter = forwarded.into_iter();
        let mut tasks = JoinSet::new();
        for payload in iter.by_ref().take(FORWARD_CONCURRENCY) {
            spawn_forward(&mut tasks, &self.transport, &self.extra, payload);
        }
        while let Some(completed) = tasks.join_next().await {
            if let Some(next) = iter.next() {
                spawn_forward(&mut tasks, &self.transport, &self.extra, next);
            }
            match completed {
                Ok(Ok(())) => {}
                Ok(Err(error)) => self.warn_failure(&error),
                Err(error) => self.warn_failure(&ExportError::from(error)),
            }
        }
    }

    async fn send(&self, signal: Signal, payload: Value) {
        if let Err(error) = self.transport.send(signal, payload).await {
            self.warn_failure(&error);
        }
    }

    fn warn_failure(&self, error: &ExportError) {
        if !self.warned.swap(true, Relaxed) {
            tracing::warn!(%error, "OTLP export failed");
        }
    }
}

fn spawn_forward(
    tasks: &mut JoinSet<Result<(), ExportError>>,
    transport: &Transport,
    extra: &Arc<[KeyValue]>,
    payload: Forwarded,
) {
    let transport = transport.clone();
    let attrs = Arc::clone(extra);
    tasks.spawn(async move {
        let signal = payload.signal;
        let body = tokio::task::spawn_blocking(move || {
            let value = enrich(&payload, &attrs)?;
            gzip(&value)
        })
        .await??;
        transport.send_encoded(signal, body).await
    });
}
fn enrich(payload: &Forwarded, attrs: &[KeyValue]) -> Result<Value, ExportError> {
    let mut decoded = Vec::new();
    let body = if payload.gzip {
        MultiGzDecoder::new(payload.body.as_ref())
            .take(BODY_LIMIT as u64 + 1)
            .read_to_end(&mut decoded)
            .map_err(|_| ExportError::Decode)?;
        if decoded.len() > BODY_LIMIT {
            return Err(ExportError::Decode);
        }
        decoded.as_slice()
    } else {
        payload.body.as_ref()
    };
    match payload.signal {
        Signal::Traces => enrich_traces_json(body, attrs),
        Signal::Metrics => enrich_resource_array(body, "resourceMetrics", attrs),
        Signal::Logs => enrich_resource_array(body, "resourceLogs", attrs),
    }
    .map_err(|_| ExportError::Decode)
}

#[derive(Clone)]
pub(super) struct Transport {
    http: Client,
    endpoint: Url,
}

#[derive(Debug, thiserror::Error)]
pub(super) enum ExportError {
    #[error("OTLP request could not be encoded")]
    Encode,
    #[error("forwarded OTLP payload could not be decoded")]
    Decode,
    #[error("OTLP payload task was canceled")]
    Cancelled,
    #[error("OTLP payload task panicked")]
    TaskPanicked,
    #[error("OTLP collector request failed")]
    Transport(ErrorClass),
    #[error("OTLP collector returned HTTP {0}")]
    Status(StatusCode, Option<Duration>),
    #[error("OTLP export exceeded its retry budget")]
    Deadline,
}

impl ExportError {
    fn class(&self) -> ErrorClass {
        match self {
            Self::Transport(class) => *class,
            Self::Status(status, delay) => http_status_class(*status, *delay),
            Self::Encode | Self::Decode | Self::Cancelled | Self::TaskPanicked | Self::Deadline => {
                ErrorClass::Fatal
            }
        }
    }
}

impl From<tokio::task::JoinError> for ExportError {
    fn from(error: tokio::task::JoinError) -> Self {
        if error.is_cancelled() {
            Self::Cancelled
        } else {
            Self::TaskPanicked
        }
    }
}

impl Transport {
    pub(super) fn new(config: &OtelConfig) -> Result<Self, OtelConfigError> {
        let http = Client::builder()
            .default_headers(config.headers.clone())
            .user_agent(PRODUCT_USER_AGENT)
            .tcp_nodelay(true)
            .redirect(reqwest::redirect::Policy::none())
            .retry(reqwest::retry::never())
            .timeout(REQUEST_TIMEOUT)
            .build()
            .map_err(|_| OtelConfigError::Client)?;
        Ok(Self {
            http,
            endpoint: config.endpoint.clone(),
        })
    }

    pub(super) async fn send(&self, signal: Signal, payload: Value) -> Result<(), ExportError> {
        let body = tokio::task::spawn_blocking(move || gzip(&payload)).await??;
        self.send_encoded(signal, body).await
    }

    pub(super) async fn send_records<T: Serialize + Send + 'static>(
        &self,
        signal: Signal,
        records: Vec<T>,
        resource: Arc<[KeyValue]>,
        root: &'static str,
        scope: &'static str,
        key: &'static str,
    ) -> Result<(), ExportError> {
        let body = tokio::task::spawn_blocking(move || {
            gzip(&SignalEnvelope {
                root,
                scope,
                records_key: key,
                records: &records,
                resource_attrs: &resource,
            })
        })
        .await??;
        self.send_encoded(signal, body).await
    }

    async fn send_encoded(&self, signal: Signal, body: Bytes) -> Result<(), ExportError> {
        let url = format!(
            "{}{}",
            self.endpoint.as_str().trim_end_matches('/'),
            signal.path()
        );
        timeout(
            RETRY_POLICY.operation_budget,
            retry_async(&RETRY_POLICY, ExportError::class, || async {
                let response = self
                    .http
                    .post(url.as_str())
                    .header(CONTENT_TYPE, "application/json")
                    .header(CONTENT_ENCODING, "gzip")
                    .body(body.clone())
                    .send()
                    .await
                    .map_err(|error| ExportError::Transport(classify_reqwest_error(&error)))?;
                let status = response.status();
                if status.is_success() {
                    Ok(())
                } else {
                    Err(ExportError::Status(
                        status,
                        parse_retry_after(response.headers(), SystemTime::now()),
                    ))
                }
            }),
        )
        .await
        .map_err(|_| ExportError::Deadline)?
        .map(|_| ())
        .map_err(|failure| failure.error)
    }
}

fn gzip(payload: &impl Serialize) -> Result<Bytes, ExportError> {
    let mut gzip = GzEncoder::new(Vec::new(), Compression::fast());
    serde_json::to_writer(&mut gzip, payload).map_err(|_| ExportError::Encode)?;
    gzip.finish()
        .map(Bytes::from)
        .map_err(|_| ExportError::Encode)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn startup_payload_uses_credentials_without_leaking_them_in_debug() {
        let args: OtelArgs = serde_json::from_str(
            r#"{"endpoint":"https://collector.example",
                "token":"test-credential","sample_rate":0.5}"#,
        )
        .unwrap();
        let config = args.config().unwrap().unwrap();
        assert_eq!(config.sample_rate().to_bits(), 0.5_f64.to_bits());
        assert_eq!(
            config.headers[AUTHORIZATION].as_bytes(),
            b"Bearer test-credential"
        );
        assert!(!format!("{args:?} {config:?}").contains("test-credential"));
    }

    #[test]
    fn rejects_credentials_on_remote_cleartext_otlp() {
        let config =
            |endpoint, token, headers| OtelConfig::new(endpoint, token, headers, "", "ci", 1.0);
        for (token, headers) in [(Some("token"), None), (None, Some("x-api-key=token"))] {
            assert!(matches!(
                config("http://collector.example", token, headers),
                Err(OtelConfigError::Endpoint)
            ));
            assert!(config("http://127.0.0.1:4318", token, headers).is_ok());
        }
        assert!(config("http://collector.example", None, None).is_ok());
    }

    #[tokio::test]
    async fn forward_reports_a_full_queue_and_releases_the_dropped_bytes() {
        let config = OtelConfig::new("http://127.0.0.1:1", None, None, "", "ci", 1.0).unwrap();
        let handle = OtelHandle::new(Some(&config)).unwrap();
        // Do not yield to the exporter before the queue fills.
        let body = Bytes::from_static(b"{}");
        for _ in 0..QUEUE_CAPACITY {
            assert!(handle.forward(Signal::Traces, body.clone(), false));
        }
        assert!(!handle.forward(Signal::Traces, body, false));
        let exporter = handle.0.as_ref().unwrap();
        assert_eq!(
            exporter.forward_bytes.available_permits(),
            FORWARD_BUFFER_BYTES - QUEUE_CAPACITY * 2
        );
    }

    #[test]
    fn streaming_signal_envelope_matches_value_payload_json() {
        use super::super::model::signal_payload;

        let resource = [KeyValue::text("service.name", SERVICE_NAME)];
        let records = [LogRecord::new(
            TraceContext::random(),
            super::super::model::Severity::Info,
            "hello",
            vec![KeyValue::integer("count", 3)],
        )];
        let expected = signal_payload(
            "resourceLogs",
            "scopeLogs",
            "logRecords",
            &records,
            &resource,
        );
        let streamed: Value = serde_json::to_value(SignalEnvelope {
            root: "resourceLogs",
            scope: "scopeLogs",
            records_key: "logRecords",
            records: &records,
            resource_attrs: &resource,
        })
        .unwrap();
        assert_eq!(streamed, expected);
    }
}
