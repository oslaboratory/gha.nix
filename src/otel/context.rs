//! GitHub receiver identifiers and W3C propagation.

use std::fmt;

use data_encoding::HEXLOWER;
use serde::{Serialize, Serializer};
use sha2::{Digest as _, Sha256};

use crate::github::env_value;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TraceId([u8; 16]);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SpanId([u8; 8]);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TraceContext {
    pub trace_id: TraceId,
    pub span_id: SpanId,
    pub sampled: bool,
}

impl fmt::Display for TraceId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write_hex(&self.0, &mut [0; 32], f)
    }
}

impl fmt::Display for SpanId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write_hex(&self.0, &mut [0; 16], f)
    }
}

impl Serialize for SpanId {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

fn write_hex(bytes: &[u8], hex: &mut [u8], f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.write_str(HEXLOWER.encode_mut_str(bytes, hex))
}

impl SpanId {
    #[must_use]
    pub fn random() -> Self {
        Self(random_nonzero())
    }
}

impl TraceContext {
    /// Uses the same IDs as the OpenTelemetry Collector's GitHub receiver.
    #[must_use]
    pub fn from_github_job(
        run_id: &str,
        run_attempt: &str,
        check_run_id: &str,
        job_name: &str,
    ) -> Self {
        let span_id = if check_run_id.is_empty() {
            derive_span_id(&[run_id, run_attempt, job_name, "-j"])
        } else {
            derive_span_id(&[check_run_id, "-j"])
        };
        Self {
            trace_id: workflow_trace_id(run_id, run_attempt),
            span_id,
            sampled: true,
        }
    }

    #[must_use]
    pub fn parse_traceparent(value: &str) -> Option<Self> {
        let mut fields = value.split('-');
        let [version] = decode_hex(fields.next()?)?;
        let trace_id = decode_hex(fields.next()?)?;
        let span_id = decode_hex(fields.next()?)?;
        let [flags] = decode_hex(fields.next()?)?;
        // Future versions can add fields after the version 00 prefix.
        if version == u8::MAX
            || (version == 0 && fields.next().is_some())
            || trace_id == [0; 16]
            || span_id == [0; 8]
        {
            return None;
        }
        Some(Self {
            trace_id: TraceId(trace_id),
            span_id: SpanId(span_id),
            sampled: flags & 1 != 0,
        })
    }

    #[must_use]
    pub fn to_traceparent(self) -> String {
        format!(
            "00-{}-{}-0{}",
            self.trace_id,
            self.span_id,
            u8::from(self.sampled)
        )
    }

    pub(crate) fn child(self) -> Self {
        Self {
            span_id: SpanId::random(),
            ..self
        }
    }

    pub(crate) fn sampled_at(self, ratio: f64) -> Self {
        let [.., a, b, c, d] = self.trace_id.0;
        let tail = u32::from_be_bytes([a, b, c, d]);
        // Sample the trace ID rather than the job ID, so jobs agree without coordination.
        Self {
            sampled: f64::from(tail) < ratio * 4_294_967_296.0,
            ..self
        }
    }

    pub(crate) fn from_env() -> Option<Self> {
        Self::parse_traceparent(&env_value("TRACEPARENT")?)
    }

    pub(crate) fn random() -> Self {
        Self {
            trace_id: TraceId(random_nonzero()),
            span_id: SpanId::random(),
            sampled: true,
        }
    }
}

fn random_nonzero<const N: usize>() -> [u8; N]
where
    rand::distr::StandardUniform: rand::distr::Distribution<[u8; N]>,
{
    loop {
        let bytes = rand::random();
        if bytes != [0; N] {
            return bytes;
        }
    }
}

fn decode_hex<const N: usize>(value: &str) -> Option<[u8; N]> {
    if value.len() != N * 2 {
        return None;
    }
    let mut bytes = [0; N];
    HEXLOWER.decode_mut(value.as_bytes(), &mut bytes).ok()?;
    Some(bytes)
}

fn digest(parts: &[&str]) -> [u8; 32] {
    let mut hash = Sha256::new();
    for part in parts {
        hash.update(part.as_bytes());
    }
    hash.finalize().into()
}

fn workflow_trace_id(run_id: &str, run_attempt: &str) -> TraceId {
    let hash = digest(&[run_id, run_attempt, "t"]);
    let (bytes, _) = hash
        .split_first_chunk::<16>()
        .expect("SHA-256 has 32 bytes");
    TraceId(*bytes)
}

fn derive_span_id(parts: &[&str]) -> SpanId {
    let hash = digest(parts);
    let bytes: [u8; 8] = hash[8..16].try_into().expect("SHA-256 has 32 bytes");
    SpanId(bytes)
}

#[must_use]
pub fn root_span_id(run_id: &str, run_attempt: &str) -> SpanId {
    derive_span_id(&[run_id, run_attempt, "s"])
}

#[must_use]
pub fn step_span_id(check_run_id: &str, step_name: &str) -> SpanId {
    derive_span_id(&[check_run_id, "-", step_name, "-s"])
}

#[must_use]
pub fn queue_span_id(check_run_id: &str) -> SpanId {
    derive_span_id(&[check_run_id, "-q"])
}

pub(crate) struct RunIds {
    pub(crate) id: String,
    pub(crate) attempt: String,
}

impl RunIds {
    pub(crate) fn from_env() -> Option<Self> {
        Some(Self {
            id: positive_id(env_value("GITHUB_RUN_ID")?)?,
            attempt: positive_id(env_value("GITHUB_RUN_ATTEMPT")?)?,
        })
    }

    pub(crate) fn job(&self, check_run_id: Option<&str>, name: &str) -> TraceContext {
        TraceContext::from_github_job(
            &self.id,
            &self.attempt,
            check_run_id.unwrap_or_default(),
            name,
        )
    }

    pub(crate) fn root(&self) -> TraceContext {
        TraceContext {
            trace_id: workflow_trace_id(&self.id, &self.attempt),
            span_id: root_span_id(&self.id, &self.attempt),
            sampled: true,
        }
    }
}

pub(crate) fn check_run_id() -> Option<String> {
    env_value("GHA_NIX_CACHE_CHECK_RUN_ID")
        .or_else(|| env_value("INPUT_CHECK-RUN-ID"))
        .and_then(positive_id)
}

pub(crate) fn positive_id(id: String) -> Option<String> {
    (!id.is_empty() && id.bytes().all(|b| b.is_ascii_digit()) && !id.starts_with('0')).then_some(id)
}

pub(crate) fn job_name() -> String {
    env_value("GITHUB_JOB").unwrap_or_else(|| "job".to_owned())
}
