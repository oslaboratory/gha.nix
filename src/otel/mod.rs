//! GitHub workflow tracing and the local OTLP exporter.

pub mod context;
pub mod exporter;
mod logs;
pub mod model;

use std::borrow::Cow;
use std::collections::HashMap;
use std::ops::Range;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context as _, ensure};
use jiff::Timestamp;
use serde::Deserialize;
use tokio::sync::Semaphore;
use tokio::task::JoinSet;
use tokio::time::Instant;

use crate::github::GithubRestClient;

use self::context::{RunIds, check_run_id, job_name};
pub use self::context::{SpanId, TraceContext, TraceId, queue_span_id, root_span_id, step_span_id};
pub(crate) use self::exporter::{OtelArgs, clear_export_env};
pub use self::exporter::{OtelConfig, OtelHandle};
use self::exporter::{Signal, Transport, sample_rate_from_env};
use self::logs::{JobLogContext, JobLogReader, SecretRedactor, StepWindow};
use self::model::{
    KeyValue, LogRecord, LogSeverityCounts, SERVICE_NAME, SpanKind, SpanRecord, SpanStatus,
    WorkflowJobMetrics, WorkflowMetrics, WorkflowStepMetrics, signal_payload, unix_nanos,
    workflow_metrics_payload,
};

const JOB_API_TIMEOUT: Duration = Duration::from_secs(3);
const RUN_API_TIMEOUT: Duration = Duration::from_secs(30);
const GITHUB_BODY_LIMIT: usize = 4 * 1024 * 1024;
const JOBS_PER_PAGE: &str = "100";
const MAX_JOB_PAGES: usize = 100;
const WORKFLOW_SPAN_BATCH: usize = 256;
const WORKFLOW_LOG_BATCH: usize = 512;
const JOB_LOG_CONCURRENCY: usize = 4;
const JOB_LOG_LIMIT: usize = 2 * 1024 * 1024;
const WORKFLOW_LOG_LIMIT: usize = 16 * 1024 * 1024;

pub(crate) fn github_traceparent(step: Option<&str>) -> anyhow::Result<String> {
    let run = RunIds::from_env()
        .context("GITHUB_RUN_ID and GITHUB_RUN_ATTEMPT must be positive integers")?;
    let check = check_run_id();
    let mut context = run.job(check.as_deref(), &job_name());
    context = if let Some(inherited) =
        TraceContext::from_env().filter(|ctx| ctx.trace_id == context.trace_id)
    {
        TraceContext {
            sampled: inherited.sampled,
            ..context
        }
    } else {
        context.sampled_at(sample_rate_from_env()?)
    };
    if let Some(step) = step {
        let check = check
            .as_deref()
            .context("--step requires the job's check-run ID")?;
        context.span_id = step_span_id(check, step);
    }
    Ok(context.to_traceparent())
}

pub(crate) async fn trace_run(otel: OtelArgs, no_logs: bool) -> anyhow::Result<()> {
    let otel = otel.with_env()?;
    let config = otel
        .config()?
        .context("trace-run requires an OTLP endpoint")?;
    let run = RunIds::from_env()
        .context("GITHUB_RUN_ID and GITHUB_RUN_ATTEMPT must be positive integers")?;
    let root = run.root().sampled_at(config.sample_rate());
    if !root.sampled {
        return Ok(());
    }
    let api = GithubRestClient::from_env()?;
    let (workflow_path, jobs_path) = workflow_paths(&run);
    let deadline = Instant::now() + RUN_API_TIMEOUT;
    let (workflow, jobs) = tokio::try_join!(
        read_workflow(&api, &workflow_path, deadline),
        workflow_jobs(&api, &jobs_path, deadline),
    )?;
    let now_ns = unix_nanos();
    let start_ns = workflow
        .start_ns()
        .context("GitHub workflow is missing a valid start time")?;
    let (token, headers) = otel.log_redaction_credentials();
    let redactor = SecretRedactor::from_env(token, headers);
    let mut logs = if no_logs {
        HashMap::new()
    } else {
        workflow_log_bodies(api, &jobs, deadline).await?
    };
    let jobs: Vec<_> = jobs
        .iter()
        .map(|job| {
            let id = job.id.to_string();
            let context = run.job(Some(&id), &job.name);
            JobTrace::new(job, context, id, &redactor)
        })
        .collect();
    let end_ns = workflow.end_ns(&jobs, now_ns).max(start_ns);
    let transport = Transport::new(&config)?;
    let resources = workflow.resources(&config, &redactor);
    let mut spans = Vec::with_capacity(jobs.len() + 1);
    spans.push(workflow.span_at(root, Some(&run), start_ns..end_ns));
    for job in &jobs {
        spans.push(job.span(root.span_id, start_ns, end_ns));
        let body = logs.get(&job.job.id).map(Vec::as_slice);
        let errors = job.step_errors(body, start_ns, &redactor);
        job.append_children(&mut spans, errors);
    }
    for span in &mut spans {
        span.redact(&redactor);
    }
    let resources_arc: std::sync::Arc<[KeyValue]> = std::sync::Arc::from(resources.as_slice());
    export_span_batches(&transport, &resources_arc, spans).await?;
    let mut job_metrics = Vec::with_capacity(jobs.len());
    let mut batch = Vec::new();
    for job in &jobs {
        let context = job.log_context(start_ns);
        let counts = if let Some(raw) = logs.remove(&job.job.id) {
            Some(
                export_job_logs(
                    &transport,
                    &resources_arc,
                    &context,
                    &raw,
                    &redactor,
                    &mut batch,
                )
                .await?,
            )
        } else {
            None
        };
        job_metrics.push(job.metrics(counts));
    }
    if !batch.is_empty() {
        export_log_batch(&transport, &resources_arc, &mut batch).await?;
    }
    let name = redactor.redact(workflow.name());
    let trigger = workflow
        .event
        .as_deref()
        .map(|event| redactor.redact(event));
    let summary = WorkflowMetrics {
        name: &name,
        result: workflow.conclusion.as_deref().map(pipeline_result),
        trigger: trigger.as_deref(),
        duration_ns: end_ns - start_ns,
        jobs: job_metrics,
    };
    let body = workflow_metrics_payload(&summary, &resources, start_ns, now_ns);
    transport.send(Signal::Metrics, body).await?;
    Ok(())
}

async fn workflow_log_bodies(
    api: GithubRestClient,
    jobs: &[WorkflowJob],
    deadline: Instant,
) -> anyhow::Result<HashMap<u64, Vec<u8>>> {
    let self_id = check_run_id().and_then(|id| id.parse::<u64>().ok());
    let mut ids = jobs
        .iter()
        .filter_map(|job| {
            (job.status.as_deref() == Some("completed") && Some(job.id) != self_id)
                .then_some(job.id)
        })
        .peekable();
    let api = Arc::new(api);
    let permits = Arc::new(Semaphore::new(JOB_LOG_CONCURRENCY));
    let mut pending = JoinSet::new();
    let mut available = WORKFLOW_LOG_LIMIT;
    let mut bodies = HashMap::new();
    loop {
        while available != 0 && Instant::now() < deadline {
            let Ok(permit) = Arc::clone(&permits).try_acquire_owned() else {
                break;
            };
            let Some(job_id) = ids.next() else {
                break;
            };
            let limit = available.min(JOB_LOG_LIMIT);
            available -= limit;
            let api = Arc::clone(&api);
            pending.spawn(async move {
                let reply = api.get_job_logs(job_id, limit, deadline).await;
                (job_id, limit, reply, permit)
            });
        }
        let Some(outcome) = pending.join_next().await else {
            break;
        };
        let (job_id, limit, reply, _permit) = outcome.context("joining GitHub job log download")?;
        available += limit;
        match reply {
            Ok(Some(body)) => {
                // The allocation still includes any partial line discarded at the byte limit.
                available -= body.capacity().min(limit);
                bodies.insert(job_id, body);
            }
            Ok(None) => {}
            Err(error) => tracing::warn!(job_id, %error, "could not download GitHub job logs"),
        }
    }
    if ids.peek().is_some() {
        tracing::warn!("workflow log download budget exhausted");
    }
    Ok(bodies)
}

async fn export_job_logs(
    transport: &Transport,
    resources: &std::sync::Arc<[KeyValue]>,
    context: &JobLogContext<'_>,
    raw: &[u8],
    redactor: &SecretRedactor,
    batch: &mut Vec<LogRecord>,
) -> anyhow::Result<LogSeverityCounts> {
    let text = String::from_utf8_lossy(raw);
    let mut reader = JobLogReader::new(&text, context, redactor);
    let mut counts = LogSeverityCounts::default();
    loop {
        reader.read_batch(batch, WORKFLOW_LOG_BATCH, &mut counts);
        if batch.len() < WORKFLOW_LOG_BATCH {
            return Ok(counts);
        }
        export_log_batch(transport, resources, batch).await?;
    }
}

async fn export_span_batches(
    transport: &Transport,
    resources: &std::sync::Arc<[KeyValue]>,
    mut spans: Vec<SpanRecord>,
) -> anyhow::Result<()> {
    while !spans.is_empty() {
        let take = spans.len().min(WORKFLOW_SPAN_BATCH);
        let chunk: Vec<_> = spans.drain(..take).collect();
        transport
            .send_records(
                Signal::Traces,
                chunk,
                std::sync::Arc::clone(resources),
                "resourceSpans",
                "scopeSpans",
                "spans",
            )
            .await?;
    }
    Ok(())
}

async fn export_log_batch(
    transport: &Transport,
    resources: &std::sync::Arc<[KeyValue]>,
    batch: &mut Vec<LogRecord>,
) -> anyhow::Result<()> {
    transport
        .send_records(
            Signal::Logs,
            std::mem::take(batch),
            std::sync::Arc::clone(resources),
            "resourceLogs",
            "scopeLogs",
            "logRecords",
        )
        .await?;
    Ok(())
}

pub(crate) fn job_span(
    context: TraceContext,
    parent: Option<SpanId>,
    name: String,
    start_ns: u64,
    end_ns: u64,
    conclusion: Option<&str>,
) -> SpanRecord {
    let attrs = task_attrs(&name, "workflow_job", conclusion);
    SpanRecord::new(
        context,
        parent,
        name,
        SpanKind::Internal,
        start_ns..end_ns,
        status(conclusion),
        attrs,
    )
}

pub(crate) fn action_trace_payload(spans: &[SpanRecord]) -> serde_json::Value {
    signal_payload(
        "resourceSpans",
        "scopeSpans",
        "spans",
        &spans,
        &[KeyValue::text("service.name", SERVICE_NAME)],
    )
}

pub(crate) async fn action_job_metadata(
    run: &RunIds,
    check: &str,
) -> (Option<WorkflowJob>, Option<Workflow>) {
    let Ok(api) = GithubRestClient::from_env() else {
        return (None, None);
    };
    let Ok(check_id) = check.parse::<u64>() else {
        return (None, None);
    };
    let (workflow_path, jobs_path) = workflow_paths(run);
    let deadline = Instant::now() + JOB_API_TIMEOUT;
    let job_path = ["jobs", check];
    let (job, workflow) = tokio::join!(
        api.get_json::<WorkflowJob>(
            &job_path,
            &[],
            GITHUB_BODY_LIMIT,
            deadline,
            "reading GitHub workflow job",
        ),
        async {
            let page = read_job_page(&api, &jobs_path, "1", 1, deadline)
                .await
                .ok()?;
            if page.total_count != 1 || page.jobs.first().is_none_or(|job| job.id != check_id) {
                return None;
            }
            read_workflow(&api, &workflow_path, deadline).await.ok()
        },
    );
    (job.ok().filter(|job| job.id == check_id), workflow)
}

async fn read_workflow(
    api: &GithubRestClient,
    path: &[&str],
    deadline: Instant,
) -> anyhow::Result<Workflow> {
    Ok(api
        .get_json(
            path,
            &[],
            GITHUB_BODY_LIMIT,
            deadline,
            "reading GitHub workflow",
        )
        .await?)
}

async fn read_job_page(
    api: &GithubRestClient,
    path: &[&str],
    per_page: &str,
    page: usize,
    deadline: Instant,
) -> anyhow::Result<JobPage> {
    let page_number = (page > 1).then(|| page.to_string());
    let query = [
        ("per_page", per_page),
        ("page", page_number.as_deref().unwrap_or_default()),
    ];
    let query = &query[..=usize::from(page_number.is_some())];
    Ok(api
        .get_json(
            path,
            query,
            GITHUB_BODY_LIMIT,
            deadline,
            "listing GitHub workflow jobs",
        )
        .await?)
}

async fn workflow_jobs(
    api: &GithubRestClient,
    path: &[&str],
    deadline: Instant,
) -> anyhow::Result<Vec<WorkflowJob>> {
    let mut jobs = Vec::new();
    for page in 1..=MAX_JOB_PAGES {
        let reply = read_job_page(api, path, JOBS_PER_PAGE, page, deadline).await?;
        ensure!(
            !reply.jobs.is_empty() || jobs.len() == reply.total_count,
            "GitHub workflow job listing ended before the reported total",
        );
        jobs.extend(reply.jobs);
        if jobs.len() == reply.total_count {
            return Ok(jobs);
        }
        ensure!(
            jobs.len() < reply.total_count,
            "GitHub workflow job count changed while listing jobs"
        );
    }
    anyhow::bail!("GitHub workflow exceeds the {MAX_JOB_PAGES}-page job listing limit")
}

fn workflow_paths(run: &RunIds) -> ([&str; 4], [&str; 5]) {
    let path = ["runs", run.id.as_str(), "attempts", run.attempt.as_str()];
    let [runs, id, attempts, attempt] = path;
    (path, [runs, id, attempts, attempt, "jobs"])
}

#[derive(Deserialize)]
struct JobPage {
    total_count: usize,
    jobs: Vec<WorkflowJob>,
}

#[derive(Default, Deserialize)]
#[serde(default)]
pub(crate) struct Workflow {
    name: Option<String>,
    path: Option<String>,
    event: Option<String>,
    status: Option<String>,
    conclusion: Option<String>,
    run_number: Option<u64>,
    run_started_at: Option<String>,
    created_at: Option<String>,
    updated_at: Option<String>,
    html_url: Option<String>,
    head_branch: Option<String>,
    head_sha: Option<String>,
    actor: Option<GithubActor>,
    triggering_actor: Option<GithubActor>,
}

#[derive(Deserialize)]
struct GithubActor {
    login: Option<String>,
    id: Option<u64>,
}

impl Workflow {
    pub(crate) fn span(&self, context: TraceContext, now_ns: u64) -> Option<SpanRecord> {
        let start_ns = self.start_ns()?;
        let mut span = self.span_at(context, None, start_ns..self.end_ns(&[], now_ns));
        span.redact(&SecretRedactor::from_env(None, None));
        Some(span)
    }

    fn name(&self) -> &str {
        self.name.as_deref().unwrap_or("workflow_run")
    }

    fn start_ns(&self) -> Option<u64> {
        timestamp(self.run_started_at.as_deref()).or_else(|| timestamp(self.created_at.as_deref()))
    }

    fn end_ns(&self, jobs: &[JobTrace<'_>], now_ns: u64) -> u64 {
        if !matches!(self.status.as_deref(), Some("completed"))
            && (self.status.is_some() || self.conclusion.is_none())
        {
            return now_ns;
        }
        timestamp(self.updated_at.as_deref())
            .max(jobs.iter().filter_map(|job| job.completed_ns).max())
            .unwrap_or(now_ns)
    }

    fn resources(&self, config: &OtelConfig, redactor: &SecretRedactor) -> Vec<KeyValue> {
        let mut attrs = config.resources();
        attrs.push(KeyValue::text("service.name", SERVICE_NAME));
        for (key, value) in [
            ("cicd.pipeline.name", self.name.as_deref()),
            ("cicd.pipeline.run.url.full", self.html_url.as_deref()),
            ("vcs.ref.head.name", self.head_branch.as_deref()),
            ("vcs.ref.head.revision", self.head_sha.as_deref()),
        ] {
            if let Some(value) = value {
                if let Some(existing) = attrs.iter_mut().find(|attr| attr.key == key) {
                    *existing = KeyValue::text(key, value.to_owned());
                } else {
                    attrs.push(KeyValue::text(key, value.to_owned()));
                }
            }
        }
        for attr in &mut attrs {
            attr.redact(redactor);
        }
        attrs
    }

    fn span_at(
        &self,
        context: TraceContext,
        run: Option<&RunIds>,
        time_ns: Range<u64>,
    ) -> SpanRecord {
        let conclusion = self.conclusion.as_deref();
        let mut attrs = vec![
            KeyValue::text("github.actions.span.type", "workflow_run"),
            KeyValue::text("cicd.pipeline.name", self.name().to_owned()),
        ];
        append_text(
            &mut attrs,
            [
                ("cicd.pipeline.run.id", run.map(|run| run.id.as_str())),
                ("cicd.pipeline.run.url.full", self.html_url.as_deref()),
                (
                    "cicd.pipeline.run.state",
                    self.status.as_deref().map(pipeline_state),
                ),
                ("cicd.pipeline.trigger", self.event.as_deref()),
                ("github.workflow.status", self.status.as_deref()),
                ("github.workflow.path", self.path.as_deref()),
                (
                    "github.workflow.actor",
                    self.actor.as_ref().and_then(|actor| actor.login.as_deref()),
                ),
                (
                    "github.workflow.triggering_actor",
                    self.triggering_actor
                        .as_ref()
                        .and_then(|actor| actor.login.as_deref()),
                ),
                ("vcs.ref.head.name", self.head_branch.as_deref()),
                ("vcs.ref.head.revision", self.head_sha.as_deref()),
            ],
        );
        for (key, value) in [
            ("github.workflow.run_number", self.run_number),
            (
                "cicd.pipeline.run.attempt",
                run.and_then(|run| run.attempt.parse().ok()),
            ),
            (
                "github.workflow.actor.id",
                self.actor.as_ref().and_then(|actor| actor.id),
            ),
            (
                "github.workflow.triggering_actor.id",
                self.triggering_actor.as_ref().and_then(|actor| actor.id),
            ),
        ] {
            if let Some(value) = value {
                attrs.push(KeyValue::integer(key, value));
            }
        }
        append_result(&mut attrs, "cicd.pipeline.result", conclusion);
        SpanRecord::new(
            context,
            None,
            self.name().to_owned(),
            SpanKind::Server,
            time_ns,
            status(conclusion),
            attrs,
        )
    }
}

#[derive(Deserialize)]
pub(crate) struct WorkflowJob {
    id: u64,
    pub(crate) name: String,
    #[serde(default)]
    status: Option<String>,
    pub(crate) conclusion: Option<String>,
    created_at: Option<String>,
    started_at: Option<String>,
    completed_at: Option<String>,
    #[serde(default)]
    html_url: Option<String>,
    #[serde(default)]
    runner_name: Option<String>,
    #[serde(default)]
    runner_group_name: Option<String>,
    #[serde(default)]
    labels: Vec<String>,
    #[serde(default)]
    steps: Vec<WorkflowStep>,
}

#[derive(Deserialize)]
struct WorkflowStep {
    #[serde(default)]
    number: Option<u64>,
    name: String,
    status: String,
    conclusion: Option<String>,
    started_at: Option<String>,
    completed_at: Option<String>,
}

impl WorkflowJob {
    pub(crate) fn append_children(&self, context: TraceContext, spans: &mut Vec<SpanRecord>) {
        let redactor = SecretRedactor::from_env(None, None);
        let job = JobTrace::new(self, context, self.id.to_string(), &redactor);
        let first = spans.len();
        job.append_children(spans, HashMap::new());
        for span in &mut spans[first..] {
            span.redact(&redactor);
        }
    }
}

struct JobTrace<'a> {
    job: &'a WorkflowJob,
    context: TraceContext,
    id: String,
    name: Cow<'a, str>,
    worker_group: Option<Cow<'a, str>>,
    created_ns: Option<u64>,
    started_ns: Option<u64>,
    completed_ns: Option<u64>,
    steps: Vec<StepWindow<'a>>,
}

impl<'a> JobTrace<'a> {
    fn new(
        job: &'a WorkflowJob,
        context: TraceContext,
        id: String,
        redactor: &SecretRedactor,
    ) -> Self {
        let mut steps: Vec<_> = job
            .steps
            .iter()
            .enumerate()
            .filter_map(|(index, step)| {
                if step.status != "completed" {
                    return None;
                }
                let start_ns = timestamp(step.started_at.as_deref())?;
                let end_ns = timestamp(step.completed_at.as_deref())?.max(start_ns);
                Some(StepWindow {
                    number: step.number.unwrap_or(index as u64 + 1),
                    name: redactor.redact_label(&step.name).into_owned(),
                    span_id: step_span_id(&id, &step.name),
                    start_ns,
                    end_ns,
                    conclusion: step.conclusion.as_deref(),
                })
            })
            .collect();
        steps.sort_unstable_by_key(|step| (step.start_ns, step.number));
        Self {
            job,
            context,
            id,
            name: redactor.redact_label(&job.name),
            worker_group: job
                .runner_group_name
                .as_deref()
                .map(|name| redactor.redact_label(name)),
            created_ns: timestamp(job.created_at.as_deref()),
            started_ns: timestamp(job.started_at.as_deref()),
            completed_ns: timestamp(job.completed_at.as_deref()),
            steps,
        }
    }

    fn start_ns(&self, fallback_ns: u64) -> u64 {
        self.created_ns
            .or(self.started_ns)
            .or(self.completed_ns)
            .unwrap_or(fallback_ns)
    }

    fn log_context(&self, workflow_start_ns: u64) -> JobLogContext<'_> {
        JobLogContext {
            trace: self.context,
            job_id: self.job.id,
            job_name: &self.name,
            start_ns: self.start_ns(workflow_start_ns),
            steps: &self.steps,
        }
    }

    fn step_errors(
        &self,
        raw: Option<&[u8]>,
        workflow_start_ns: u64,
        redactor: &SecretRedactor,
    ) -> HashMap<SpanId, String> {
        let Some(raw) = raw.filter(|_| {
            self.steps
                .iter()
                .any(|step| matches!(status(step.conclusion), SpanStatus::Error))
        }) else {
            return HashMap::new();
        };
        // Scan failures before exporting spans without retaining every parsed log record.
        let text = String::from_utf8_lossy(raw);
        let context = self.log_context(workflow_start_ns);
        JobLogReader::new(&text, &context, redactor).first_step_errors()
    }

    fn span(&self, parent: SpanId, start_ns: u64, end_ns: u64) -> SpanRecord {
        let conclusion = self.job.conclusion.as_deref();
        let attrs = self.job_attributes("workflow_job", conclusion);
        SpanRecord::new(
            self.context,
            Some(parent),
            self.name.clone().into_owned(),
            SpanKind::Internal,
            self.start_ns(start_ns)..self.completed_ns.unwrap_or(end_ns),
            status(conclusion),
            attrs,
        )
    }

    fn job_attributes(&self, kind: &'static str, conclusion: Option<&str>) -> Vec<KeyValue> {
        let mut attrs = task_attrs(&self.name, kind, conclusion);
        self.append_job_context(&mut attrs);
        attrs.push(KeyValue::text("cicd.pipeline.task.run.id", self.id.clone()));
        append_text(
            &mut attrs,
            [(
                "cicd.pipeline.task.run.url.full",
                self.job.html_url.as_deref(),
            )],
        );
        attrs
    }

    fn append_job_context(&self, attrs: &mut Vec<KeyValue>) {
        attrs.extend([
            KeyValue::integer("github.job.id", self.job.id),
            KeyValue::text("github.job.name", self.name.clone().into_owned()),
        ]);
        append_text(
            attrs,
            [
                ("github.job.status", self.job.status.as_deref()),
                ("cicd.worker.name", self.job.runner_name.as_deref()),
                ("cicd.worker.group", self.worker_group.as_deref()),
            ],
        );
        if !self.job.labels.is_empty() {
            attrs.push(KeyValue::text(
                "github.job.labels",
                self.job.labels.join(","),
            ));
        }
    }

    fn append_children(&self, spans: &mut Vec<SpanRecord>, mut errors: HashMap<SpanId, String>) {
        if let Some((start, end)) = self.created_ns.zip(self.started_ns) {
            let ctx = TraceContext {
                span_id: queue_span_id(&self.id),
                ..self.context
            };
            spans.push(SpanRecord::new(
                ctx,
                Some(self.context.span_id),
                "Queue",
                SpanKind::Internal,
                start..end,
                SpanStatus::Unset,
                self.job_attributes("workflow_job_queue", None),
            ));
        }
        for step in &self.steps {
            let mut span = self.step_span(step);
            if matches!(status(step.conclusion), SpanStatus::Error)
                && let Some(message) = errors.remove(&step.span_id)
            {
                span = span.with_status_message(message);
            }
            spans.push(span);
        }
    }

    fn step_span(&self, step: &StepWindow<'_>) -> SpanRecord {
        let ctx = TraceContext {
            span_id: step.span_id,
            ..self.context
        };
        let mut attrs = task_attrs(&step.name, "workflow_step", step.conclusion);
        self.append_job_context(&mut attrs);
        attrs.extend([
            KeyValue::integer("github.step.number", step.number),
            KeyValue::text("github.step.name", step.name.clone()),
            KeyValue::text("github.step.status", "completed"),
            KeyValue::text(
                "cicd.pipeline.task.run.id",
                format!("{}:{}", self.id, step.number),
            ),
        ]);
        if let Some(url) = self.job.html_url.as_deref() {
            let base = url.split_once('#').map_or(url, |(base, _)| base);
            attrs.push(KeyValue::text(
                "cicd.pipeline.task.run.url.full",
                format!("{base}#step:{}:1", step.number),
            ));
        }
        SpanRecord::new(
            ctx,
            Some(self.context.span_id),
            step.name.clone(),
            SpanKind::Internal,
            step.start_ns..step.end_ns,
            status(step.conclusion),
            attrs,
        )
    }

    fn metrics(&self, log_lines: Option<LogSeverityCounts>) -> WorkflowJobMetrics<'_> {
        WorkflowJobMetrics {
            name: &self.name,
            result: self.job.conclusion.as_deref().map(pipeline_result),
            worker_group: self.worker_group.as_deref(),
            completed: self
                .job
                .status
                .as_deref()
                .map_or(self.completed_ns.is_some(), |state| state == "completed"),
            duration_ns: duration(self.started_ns, self.completed_ns),
            queue_duration_ns: duration(self.created_ns, self.started_ns),
            steps: self
                .steps
                .iter()
                .map(|step| WorkflowStepMetrics {
                    name: &step.name,
                    result: step.conclusion.map(pipeline_result),
                    duration_ns: step.end_ns - step.start_ns,
                })
                .collect(),
            log_lines,
        }
    }
}

fn duration(start_ns: Option<u64>, end_ns: Option<u64>) -> Option<u64> {
    end_ns?.checked_sub(start_ns?)
}

fn append_text<'a>(
    attrs: &mut Vec<KeyValue>,
    pairs: impl IntoIterator<Item = (&'static str, Option<&'a str>)>,
) {
    attrs.extend(pairs.into_iter().filter_map(|(key, value)| {
        value
            .filter(|value| !value.is_empty())
            .map(|value| KeyValue::text(key, value.to_owned()))
    }));
}

fn task_attrs(name: &str, kind: &'static str, conclusion: Option<&str>) -> Vec<KeyValue> {
    let mut attrs = vec![
        KeyValue::text("cicd.pipeline.task.name", name.to_owned()),
        KeyValue::text("github.actions.span.type", kind),
    ];
    append_result(&mut attrs, "cicd.pipeline.task.run.result", conclusion);
    attrs
}

fn append_result(attrs: &mut Vec<KeyValue>, key: &'static str, conclusion: Option<&str>) {
    if let Some(conclusion) = conclusion {
        let result = pipeline_result(conclusion);
        attrs.extend([
            KeyValue::text("github.actions.conclusion", conclusion.to_owned()),
            KeyValue::text(key, result.to_owned()),
        ]);
        if matches!(status(Some(conclusion)), SpanStatus::Error) {
            attrs.push(KeyValue::text("error.type", result.to_owned()));
        }
    }
}

fn pipeline_result(conclusion: &str) -> &'static str {
    match conclusion {
        "cancelled" => "cancellation",
        "skipped" => "skip",
        "timed_out" => "timeout",
        "action_required" | "startup_failure" => "error",
        "success" => "success",
        "failure" => "failure",
        "neutral" => "neutral",
        "stale" => "stale",
        _ => "unknown",
    }
}

fn pipeline_state(status: &str) -> &str {
    match status {
        "queued" | "requested" | "waiting" | "pending" => "pending",
        "in_progress" => "executing",
        other => other,
    }
}

fn timestamp(value: Option<&str>) -> Option<u64> {
    u64::try_from(value?.parse::<Timestamp>().ok()?.as_nanosecond()).ok()
}

fn status(conclusion: Option<&str>) -> SpanStatus {
    match conclusion {
        Some("success") => SpanStatus::Ok,
        Some("failure" | "timed_out" | "action_required" | "startup_failure") => SpanStatus::Error,
        _ => SpanStatus::Unset,
    }
}
