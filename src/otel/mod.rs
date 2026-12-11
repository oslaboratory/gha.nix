//! GitHub workflow tracing and the local OTLP exporter.

pub mod context;
pub mod exporter;
pub mod model;

use std::time::Duration;

use anyhow::{Context as _, ensure};
use jiff::Timestamp;
use serde::Deserialize;
use tokio::time::Instant;

use crate::github::GithubRestClient;

use self::context::{RunIds, check_run_id, job_name};
pub use self::context::{SpanId, TraceContext, TraceId, queue_span_id, root_span_id, step_span_id};
pub(crate) use self::exporter::{OtelArgs, clear_export_env};
pub use self::exporter::{OtelConfig, OtelHandle};
use self::exporter::{Signal, Transport, sample_rate_from_env};
use self::model::{
    KeyValue, SERVICE_NAME, SpanKind, SpanRecord, SpanStatus, signal_payload, unix_nanos,
};

const JOB_API_TIMEOUT: Duration = Duration::from_secs(3);
const RUN_API_TIMEOUT: Duration = Duration::from_secs(30);
const GITHUB_BODY_LIMIT: usize = 4 * 1024 * 1024;
const JOBS_PER_PAGE: &str = "100";
const MAX_JOB_PAGES: usize = 100;
const WORKFLOW_SPAN_BATCH: usize = 256;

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

pub(crate) async fn trace_run(otel: OtelArgs) -> anyhow::Result<()> {
    let config = otel
        .with_env()?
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
    let now = unix_nanos();
    let workflow_started = timestamp(workflow.run_started_at.as_deref())
        .context("GitHub workflow is missing a valid start time")?;
    let mut spans = Vec::with_capacity(jobs.len() + 1);
    spans.push(workflow.span_at(root, workflow_started, now));
    for job in jobs {
        let context = run.job(Some(&job.id.to_string()), &job.name);
        let completed = timestamp(job.completed_at.as_deref());
        let start = timestamp(job.created_at.as_deref())
            .or_else(|| timestamp(job.started_at.as_deref()))
            .or(completed)
            .unwrap_or(workflow_started);
        let end = completed.unwrap_or(now);
        spans.push(job_span(
            context,
            Some(root.span_id),
            job.name.clone(),
            start,
            end,
            job.conclusion.as_deref(),
        ));
        job.append_children(context, &mut spans);
    }
    let transport = Transport::new(&config)?;
    let mut attrs = config.resources();
    attrs.push(KeyValue::text("service.name", SERVICE_NAME));
    if let Some(name) = workflow.name {
        attrs.retain(|attr| attr.key != "cicd.pipeline.name");
        attrs.push(KeyValue::text("cicd.pipeline.name", name));
    }
    for batch in spans.chunks(WORKFLOW_SPAN_BATCH) {
        let body = signal_payload("resourceSpans", "scopeSpans", "spans", &batch, &attrs);
        transport.send(Signal::Traces, body).await?;
    }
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

#[derive(Deserialize)]
pub(crate) struct Workflow {
    name: Option<String>,
    run_started_at: Option<String>,
    conclusion: Option<String>,
}

impl Workflow {
    pub(crate) fn span(&self, context: TraceContext, now_ns: u64) -> Option<SpanRecord> {
        let start_ns = timestamp(self.run_started_at.as_deref())?;
        Some(self.span_at(context, start_ns, now_ns))
    }

    fn span_at(&self, context: TraceContext, start_ns: u64, now_ns: u64) -> SpanRecord {
        let conclusion = self.conclusion.as_deref();
        let name = self
            .name
            .clone()
            .unwrap_or_else(|| "workflow_run".to_owned());
        let mut attrs = vec![KeyValue::text("github.actions.span.type", "workflow_run")];
        if let Some(conclusion) = conclusion {
            attrs.push(KeyValue::text(
                "github.actions.conclusion",
                conclusion.to_owned(),
            ));
        }
        SpanRecord::new(
            context,
            None,
            name,
            SpanKind::Server,
            start_ns..now_ns,
            status(conclusion),
            attrs,
        )
    }
}

#[derive(Deserialize)]
pub(crate) struct WorkflowJob {
    id: u64,
    pub(crate) name: String,
    pub(crate) conclusion: Option<String>,
    created_at: Option<String>,
    started_at: Option<String>,
    completed_at: Option<String>,
    #[serde(default)]
    steps: Vec<WorkflowStep>,
}

#[derive(Deserialize)]
struct WorkflowStep {
    name: String,
    status: String,
    conclusion: Option<String>,
    started_at: Option<String>,
    completed_at: Option<String>,
}

impl WorkflowJob {
    pub(crate) fn append_children(&self, job: TraceContext, spans: &mut Vec<SpanRecord>) {
        let id = self.id.to_string();
        if let Some(start) = timestamp(self.created_at.as_deref())
            && let Some(end) = timestamp(self.started_at.as_deref())
        {
            let ctx = TraceContext {
                span_id: queue_span_id(&id),
                ..job
            };
            spans.push(SpanRecord::new(
                ctx,
                Some(job.span_id),
                "Queue",
                SpanKind::Internal,
                start..end,
                SpanStatus::Unset,
                task_attrs(&self.name, "workflow_job_queue", None),
            ));
        }
        for step in self.steps.iter().filter(|step| step.status == "completed") {
            if let Some((start, end)) =
                timestamp(step.started_at.as_deref()).zip(timestamp(step.completed_at.as_deref()))
            {
                let conclusion = step.conclusion.as_deref();
                let ctx = TraceContext {
                    span_id: step_span_id(&id, &step.name),
                    ..job
                };
                spans.push(SpanRecord::new(
                    ctx,
                    Some(job.span_id),
                    step.name.clone(),
                    SpanKind::Internal,
                    start..end,
                    status(conclusion),
                    task_attrs(&step.name, "workflow_step", conclusion),
                ));
            }
        }
    }
}

fn task_attrs(name: &str, kind: &'static str, conclusion: Option<&str>) -> Vec<KeyValue> {
    let mut attrs = vec![
        KeyValue::text("cicd.pipeline.task.name", name.to_owned()),
        KeyValue::text("github.actions.span.type", kind),
    ];
    if let Some(conclusion) = conclusion {
        attrs.push(KeyValue::text(
            "github.actions.conclusion",
            conclusion.to_owned(),
        ));
    }
    attrs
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
