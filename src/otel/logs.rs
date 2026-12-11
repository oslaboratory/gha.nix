//! GitHub job log parsing and redaction before OTLP serialization.

use std::borrow::Cow;
use std::collections::HashMap;
use std::hash::{Hash, Hasher};
use std::io::Write as _;
use std::ops::Range;
use std::str::Lines;

use data_encoding::BASE64;

use crate::github::env_value;

use super::context::{SpanId, TraceContext};
use super::exporter::percent_decode;
use super::model::{KeyValue, LogRecord, LogSeverityCounts, Severity};

const MAX_LINE_BYTES: usize = 8192;
const MIN_SECRET_CHARS: usize = 6;
const REDACTED: &str = "[REDACTED]";
const REDACTED_PRIVATE_KEY: &str = "[REDACTED PRIVATE KEY]";
const SECRET_ENV: [&str; 5] = [
    "GITHUB_TOKEN",
    "OTEL_TOKEN",
    "GHA_NIX_CACHE_OTEL_TOKEN",
    "INPUT_OTEL-TOKEN",
    "ACTIONS_RUNTIME_TOKEN",
];
const HEADERS_ENV: [&str; 2] = ["GHA_NIX_CACHE_OTEL_HEADERS", "INPUT_OTEL-HEADERS"];
const SENSITIVE_QUERY_KEYS: [&[u8]; 11] = [
    b"sig=",
    b"signature=",
    b"token=",
    b"access_token=",
    b"api_key=",
    b"apikey=",
    b"secret=",
    b"password=",
    b"x-amz-signature=",
    b"x-amz-security-token=",
    b"x-goog-signature=",
];

#[derive(Default)]
pub(super) struct SecretRedactor {
    secrets: Vec<String>,
}

impl SecretRedactor {
    pub(super) fn from_env(token: Option<&str>, headers: Option<&str>) -> Self {
        Self::from_lookup(env_value, token, headers)
    }

    fn from_lookup(
        get: impl Fn(&str) -> Option<String>,
        token: Option<&str>,
        headers: Option<&str>,
    ) -> Self {
        let mut redactor = Self::default();
        for secret in SECRET_ENV.into_iter().filter_map(&get) {
            redactor.add_secret(&secret);
        }
        if let Some(token) = token {
            redactor.add_secret(token);
        }
        for raw in HEADERS_ENV.into_iter().filter_map(get) {
            redactor.add_header_secrets(&raw);
        }
        if let Some(headers) = headers {
            redactor.add_header_secrets(headers);
        }
        redactor.secrets.sort_unstable_by(|left, right| {
            right.len().cmp(&left.len()).then_with(|| left.cmp(right))
        });
        redactor.secrets.dedup();
        redactor
    }

    fn add_header_secrets(&mut self, headers: &str) {
        for (name, value) in headers.split(',').filter_map(|pair| pair.split_once('=')) {
            let value = value.trim();
            let Ok(decoded) = percent_decode(value) else {
                self.add_secret(value);
                continue;
            };
            let decoded = String::from_utf8_lossy(&decoded);
            if decoded.chars().take(MIN_SECRET_CHARS).count() < MIN_SECRET_CHARS {
                continue;
            }
            if decoded != value {
                self.add_secret(value);
            }
            self.add_secret(&decoded);
            if let Ok(name) = percent_decode(name.trim())
                && name.eq_ignore_ascii_case(b"authorization")
                && let Some(range) = authorization_credential(decoded.as_bytes())
            {
                self.add_secret(&decoded[range]);
            }
        }
    }

    fn add_secret(&mut self, value: &str) {
        if value.chars().take(MIN_SECRET_CHARS).count() < MIN_SECRET_CHARS {
            return;
        }
        self.secrets.push(value.to_owned());
        self.secrets.push(BASE64.encode(value.as_bytes()));
        if value.contains('\n') {
            self.secrets.extend(
                value
                    .lines()
                    .filter(|line| line.chars().take(MIN_SECRET_CHARS).count() == MIN_SECRET_CHARS)
                    .map(str::to_owned),
            );
        }
    }

    pub(super) fn redact<'a>(&self, line: &'a str) -> Cow<'a, str> {
        if pem_boundary(line, "-----BEGIN ") {
            return Cow::Borrowed(REDACTED_PRIVATE_KEY);
        }
        let bytes = line.as_bytes();
        let mut cursor = 0;
        let mut copied = 0;
        let mut clean = String::new();
        while cursor < bytes.len() {
            let tail = &bytes[cursor..];
            let explicit = self
                .secrets
                .iter()
                .find(|secret| tail.starts_with(secret.as_bytes()))
                .map(String::len);
            let pattern = credential_range(bytes, cursor);
            let range = match (explicit, pattern) {
                (Some(len), Some(pattern)) => Some(0..len.max(pattern.end)),
                (Some(len), None) => Some(0..len),
                (None, pattern) => pattern,
            };
            let Some(range) = range else {
                cursor += 1;
                continue;
            };
            let start = cursor + range.start;
            cursor += range.end;
            if &bytes[start..cursor] == b"***" {
                continue;
            }
            if copied == 0 {
                clean.reserve(line.len());
            }
            clean.push_str(&line[copied..start]);
            clean.push_str(REDACTED);
            copied = cursor;
        }
        if copied == 0 {
            Cow::Borrowed(line)
        } else {
            clean.push_str(&line[copied..]);
            Cow::Owned(clean)
        }
    }

    pub(super) fn redact_label<'a>(&self, text: &'a str) -> Cow<'a, str> {
        limit_line(self.redact(text))
    }

    pub(super) fn redact_text(&self, text: &mut Cow<'static, str>) {
        match self.redact(text) {
            Cow::Owned(clean) => *text = Cow::Owned(clean),
            Cow::Borrowed(clean) if clean == REDACTED_PRIVATE_KEY => {
                *text = Cow::Borrowed(REDACTED_PRIVATE_KEY);
            }
            Cow::Borrowed(_) => {}
        }
        if text.len() > MAX_LINE_BYTES {
            *text = limit_line(std::mem::take(text));
        }
    }
}

fn credential_range(bytes: &[u8], cursor: usize) -> Option<Range<usize>> {
    let tail = &bytes[cursor..];
    if matches!(tail[0], b'a' | b'A')
        && let Some(range) = authorization_value(tail)
    {
        return Some(range);
    }
    let query_boundary =
        cursor == 0 || matches!(bytes[cursor - 1], b'?' | b'&' | b'\'' | b'"' | b' ' | b'\t');
    if query_boundary
        && let Some(key) = SENSITIVE_QUERY_KEYS
            .iter()
            .find(|key| ascii_prefix(tail, key))
    {
        return credential_value(tail, key.len(), |byte| byte == b'&');
    }
    let len = match tail[0] {
        b'g' => github_token_len(tail),
        b'A' => aws_token_len(tail),
        b'x' => slack_token_len(tail),
        // An invalid segment can be long. Test each base64url run from its start.
        b'e' if cursor == 0 || !is_token_byte(bytes[cursor - 1]) => jwt_len(tail),
        _ => None,
    }?;
    Some(0..len)
}

fn ascii_prefix(text: &[u8], prefix: &[u8]) -> bool {
    text.get(..prefix.len())
        .is_some_and(|start| start.eq_ignore_ascii_case(prefix))
}

fn authorization_value(text: &[u8]) -> Option<Range<usize>> {
    const HEADER: &[u8] = b"authorization:";
    if !ascii_prefix(text, HEADER) {
        return None;
    }
    let range = authorization_credential(&text[HEADER.len()..])?;
    Some(range.start + HEADER.len()..range.end + HEADER.len())
}

fn authorization_credential(text: &[u8]) -> Option<Range<usize>> {
    let scheme_start = whitespace_len(text);
    let scheme = [b"bearer".as_slice(), b"basic", b"token"]
        .into_iter()
        .find(|scheme| ascii_prefix(&text[scheme_start..], scheme))?;
    let scheme_end = scheme_start + scheme.len();
    let spaces = whitespace_len(&text[scheme_end..]);
    if spaces == 0 {
        return None;
    }
    credential_value(text, scheme_end + spaces, |_| false)
}

fn whitespace_len(text: &[u8]) -> usize {
    text.iter()
        .take_while(|byte| byte.is_ascii_whitespace())
        .count()
}

fn credential_value(
    text: &[u8],
    mut start: usize,
    is_separator: impl Fn(u8) -> bool,
) -> Option<Range<usize>> {
    if matches!(text.get(start), Some(b'\'' | b'"')) {
        start += 1;
    }
    let len = text[start..]
        .iter()
        .take_while(|&&byte| {
            !byte.is_ascii_whitespace() && !matches!(byte, b'\'' | b'"') && !is_separator(byte)
        })
        .count();
    (len != 0).then_some(start..start + len)
}

fn github_token_len(text: &[u8]) -> Option<usize> {
    let prefix = [
        b"github_pat_".as_slice(),
        b"ghp_",
        b"gho_",
        b"ghu_",
        b"ghs_",
        b"ghr_",
    ]
    .into_iter()
    .find(|prefix| text.starts_with(prefix))?;
    let len = token_len(&text[prefix.len()..]);
    (len >= 16).then_some(prefix.len() + len)
}

fn aws_token_len(text: &[u8]) -> Option<usize> {
    const KEY_LENGTH: usize = 20;
    let key = text.get(..KEY_LENGTH)?;
    ((key.starts_with(b"AKIA") || key.starts_with(b"ASIA"))
        && key[4..]
            .iter()
            .all(|byte| byte.is_ascii_uppercase() || byte.is_ascii_digit()))
    .then_some(KEY_LENGTH)
}

fn slack_token_len(text: &[u8]) -> Option<usize> {
    let [b'x', b'o', b'x', b'b' | b'a' | b'p' | b'r' | b's', b'-'] = *text.first_chunk::<5>()?
    else {
        return None;
    };
    let len = token_len(&text[5..]);
    (len != 0).then_some(5 + len)
}

fn jwt_len(text: &[u8]) -> Option<usize> {
    if !text.starts_with(b"eyJ") {
        return None;
    }
    let first = token_len(text);
    let rest = text[first..].strip_prefix(b".eyJ")?;
    let second = token_len(rest);
    let signature = token_len(rest[second..].strip_prefix(b".")?);
    (signature != 0).then_some(first + b".eyJ".len() + second + 1 + signature)
}

fn token_len(text: &[u8]) -> usize {
    text.iter().take_while(|&&byte| is_token_byte(byte)).count()
}

fn is_token_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-')
}

fn pem_boundary(line: &str, marker: &str) -> bool {
    line.split_once(marker)
        .is_some_and(|(_, tail)| tail.contains("PRIVATE KEY-----"))
}

fn strip_ansi(mut input: &str) -> Cow<'_, str> {
    let Some(mut escape) = input.find('\x1b') else {
        return Cow::Borrowed(input);
    };
    let mut clean = String::with_capacity(input.len());
    loop {
        clean.push_str(&input[..escape]);
        let tail = &input[escape + 1..];
        let bytes = tail.as_bytes();
        let skip = match bytes.split_first() {
            Some((&b'[', csi)) => csi
                .iter()
                .position(|byte| (0x40..=0x7e).contains(byte))
                .map_or(bytes.len(), |end| end + 2),
            Some((&b']', osc)) => 1 + osc_len(osc),
            _ => 0,
        };
        input = &tail[skip..];
        let Some(next) = input.find('\x1b') else {
            clean.push_str(input);
            return Cow::Owned(clean);
        };
        escape = next;
    }
}

fn osc_len(bytes: &[u8]) -> usize {
    for (index, &byte) in bytes.iter().enumerate() {
        match byte {
            b'\x07' => return index + 1,
            b'\x1b' if bytes.get(index + 1) == Some(&b'\\') => return index + 2,
            _ => {}
        }
    }
    bytes.len()
}

fn limit_line(line: Cow<'_, str>) -> Cow<'_, str> {
    if line.len() <= MAX_LINE_BYTES {
        return line;
    }
    let mut end = MAX_LINE_BYTES;
    while !line.is_char_boundary(end) {
        end -= 1;
    }
    match line {
        Cow::Borrowed(text) => Cow::Borrowed(&text[..end]),
        Cow::Owned(mut text) => {
            text.truncate(end);
            Cow::Owned(text)
        }
    }
}

impl Hash for SpanId {
    fn hash<H: Hasher>(&self, state: &mut H) {
        let mut hex = [0; 16];
        write!(&mut hex.as_mut_slice(), "{self}").expect("a span ID has 16 hex digits");
        state.write(&hex);
    }
}

pub(super) struct StepWindow<'a> {
    pub(super) number: u64,
    pub(super) name: String,
    pub(super) span_id: SpanId,
    pub(super) start_ns: u64,
    pub(super) end_ns: u64,
    pub(super) conclusion: Option<&'a str>,
}

pub(super) struct JobLogContext<'a> {
    pub(super) trace: TraceContext,
    pub(super) job_id: u64,
    pub(super) job_name: &'a str,
    pub(super) start_ns: u64,
    pub(super) steps: &'a [StepWindow<'a>],
}

#[derive(Clone, Copy)]
enum LogKind {
    Group,
    EndGroup,
    Wrapper,
    Message(Severity),
    Command,
}

fn log_kind(line: &str) -> (LogKind, &str) {
    const MARKERS: [(&str, LogKind); 9] = [
        ("##[group]", LogKind::Group),
        ("##[endgroup]", LogKind::EndGroup),
        ("##[start-action ", LogKind::Wrapper),
        ("##[end-action ", LogKind::Wrapper),
        ("##[error]", LogKind::Message(Severity::Error)),
        ("##[warning]", LogKind::Message(Severity::Warn)),
        ("##[debug]", LogKind::Message(Severity::Debug)),
        ("##[notice]", LogKind::Message(Severity::Info)),
        ("[command]", LogKind::Command),
    ];
    MARKERS
        .into_iter()
        .find_map(|(prefix, kind)| line.strip_prefix(prefix).map(|text| (kind, text)))
        .unwrap_or((LogKind::Message(Severity::Info), line))
}

fn take_timestamp<'a>(line: &'a str, time_ns: &mut u64) -> &'a str {
    if let Some((stamp, body)) = line.split_once(' ')
        && stamp.ends_with('Z')
        && stamp.as_bytes().get(10) == Some(&b'T')
        && let Some(parsed) = super::timestamp(Some(stamp))
    {
        *time_ns = parsed;
        return body;
    }
    line
}

struct ParsedLine<'a> {
    step: Option<&'a StepWindow<'a>>,
    severity: Severity,
    command: bool,
    body: String,
}

#[derive(Clone, Copy)]
enum LogSelection<'a> {
    All,
    NewStepErrors(&'a HashMap<SpanId, String>),
}

pub(super) struct JobLogReader<'a> {
    job: &'a JobLogContext<'a>,
    redactor: &'a SecretRedactor,
    lines: Lines<'a>,
    steps: &'a [StepWindow<'a>],
    time_ns: u64,
    groups: Vec<String>,
    in_pem: bool,
}

impl<'a> JobLogReader<'a> {
    pub(super) fn new(
        log: &'a str,
        job: &'a JobLogContext<'a>,
        redactor: &'a SecretRedactor,
    ) -> Self {
        Self {
            job,
            redactor,
            lines: log.strip_prefix('\u{feff}').unwrap_or(log).lines(),
            steps: job.steps,
            time_ns: job.start_ns,
            groups: Vec::new(),
            in_pem: false,
        }
    }

    pub(super) fn first_step_errors(mut self) -> HashMap<SpanId, String> {
        let mut errors = HashMap::new();
        while let Some(line) = self.next_line(LogSelection::NewStepErrors(&errors)) {
            if let Some(step) = line.step {
                errors.insert(step.span_id, line.body);
            }
        }
        errors
    }

    pub(super) fn read_batch(
        &mut self,
        records: &mut Vec<LogRecord>,
        limit: usize,
        counts: &mut LogSeverityCounts,
    ) {
        while records.len() < limit {
            let Some(line) = self.next_line(LogSelection::All) else {
                return;
            };
            counts.record(line.severity);
            records.push(self.record(line));
        }
    }

    fn next_line(&mut self, select: LogSelection<'_>) -> Option<ParsedLine<'a>> {
        loop {
            let raw = self.lines.next()?;
            let clean = strip_ansi(raw);
            let (kind, text) = log_kind(take_timestamp(&clean, &mut self.time_ns));
            let private_key = self.in_pem || pem_boundary(text, "-----BEGIN ");
            self.in_pem = private_key && !pem_boundary(text, "-----END ");
            let severity = match kind {
                LogKind::Group => {
                    if matches!(select, LogSelection::All) {
                        let title = if private_key {
                            Cow::Borrowed(REDACTED_PRIVATE_KEY)
                        } else {
                            self.redactor.redact(text)
                        };
                        self.groups.push(limit_line(title).into_owned());
                    }
                    continue;
                }
                LogKind::EndGroup => {
                    self.groups.pop();
                    continue;
                }
                LogKind::Wrapper => continue,
                LogKind::Message(severity) => severity,
                LogKind::Command => Severity::Info,
            };
            let step = self.step_at_time();
            if let LogSelection::NewStepErrors(errors) = select
                && (!matches!(severity, Severity::Error)
                    || (text.trim().is_empty() && !private_key)
                    || step.is_none_or(|step| errors.contains_key(&step.span_id)))
            {
                continue;
            }
            let body = if private_key {
                Cow::Borrowed(REDACTED_PRIVATE_KEY)
            } else {
                self.redactor.redact(text)
            };
            return Some(ParsedLine {
                step,
                severity,
                command: matches!(kind, LogKind::Command),
                body: limit_line(body).into_owned(),
            });
        }
    }

    fn step_at_time(&mut self) -> Option<&'a StepWindow<'a>> {
        while let Some((step, rest)) = self.steps.split_first() {
            if self.time_ns <= step.end_ns {
                return (step.start_ns <= self.time_ns).then_some(step);
            }
            self.steps = rest;
        }
        None
    }

    fn record(&self, line: ParsedLine<'_>) -> LogRecord {
        let mut context = self.job.trace;
        let mut attrs = Vec::with_capacity(
            4 + usize::from(line.step.is_some())
                + usize::from(self.groups.last().is_some())
                + usize::from(line.command),
        );
        attrs.push(KeyValue::integer("github.job.id", self.job.job_id));
        attrs.push(KeyValue::text(
            "github.job.name",
            self.job.job_name.to_owned(),
        ));
        if let Some(step) = line.step {
            context.span_id = step.span_id;
            attrs.push(KeyValue::integer("github.step.number", step.number));
        }
        if let Some(group) = self.groups.last().filter(|group| !group.is_empty()) {
            attrs.push(KeyValue::text("github.log.group", group.clone()));
        }
        if line.command {
            attrs.push(KeyValue::text("github.log.kind", "command"));
        }
        LogRecord::at(context, self.time_ns, line.severity, line.body, attrs)
    }
}

#[cfg(test)]
struct ParsedJobLogs {
    records: Vec<LogRecord>,
    counts: LogSeverityCounts,
    step_errors: HashMap<SpanId, String>,
}

#[cfg(test)]
fn parse_job_logs(raw: &[u8], job: &JobLogContext<'_>, redactor: &SecretRedactor) -> ParsedJobLogs {
    let text = String::from_utf8_lossy(raw);
    let step_errors = JobLogReader::new(&text, job, redactor).first_step_errors();
    let mut records = Vec::new();
    let mut counts = LogSeverityCounts::default();
    JobLogReader::new(&text, job, redactor).read_batch(&mut records, usize::MAX, &mut counts);
    ParsedJobLogs {
        records,
        counts,
        step_errors,
    }
}

#[cfg(test)]
mod tests {
    use serde_json::Value;

    use super::*;
    use crate::otel::step_span_id;

    fn job_context<'a>(steps: &'a [StepWindow<'static>]) -> JobLogContext<'a> {
        JobLogContext {
            trace: TraceContext::from_github_job("123", "2", "42", "build"),
            job_id: 42,
            job_name: "build",
            start_ns: seconds(0),
            steps,
        }
    }

    fn seconds(seconds: u32) -> u64 {
        1_767_225_600_000_000_000 + u64::from(seconds) * 1_000_000_000
    }

    fn attribute<'a>(record: &'a Value, key: &str) -> Option<&'a Value> {
        record["attributes"]
            .as_array()?
            .iter()
            .find_map(|attr| (attr["key"] == key).then_some(&attr["value"]))
    }

    fn step(
        number: u64,
        name: &str,
        start: u32,
        end: u32,
        conclusion: Option<&'static str>,
    ) -> StepWindow<'static> {
        StepWindow {
            number,
            name: name.to_owned(),
            span_id: step_span_id("42", name),
            start_ns: seconds(start),
            end_ns: seconds(end),
            conclusion,
        }
    }

    #[test]
    fn parses_runner_markers_and_correlates_inclusive_step_windows() {
        let steps = [
            step(1, "Prepare", 1, 2, Some("success")),
            step(2, "Build", 4, 5, Some("failure")),
        ];
        let job = job_context(&steps);
        let raw = b"\xef\xbb\xbfsetup\r\n\
            2026-01-01T00:00:01Z ##[group]outer\n\
            [command]\x1b[31mrun prepare\x1b[0m\n\
            2026-01-01T00:00:02Z ##[warning]boundary\n\
            2026-01-01T00:00:03Z ##[endgroup]\n\
            between\n\
            2026-01-01T00:00:04.125Z ##[start-action build]\n\
            ##[group]compile\n\
            ##[group]nested\n\
            ##[debug]\x1b]8;;https://example.org\x07details\x1b]8;;\x1b\\\n\
            ##[endgroup]\n\
            ##[error]Authorization: Bearer fixture-value\n\
            ##[error]second failure\n\
            ##[notice]notice\n\
            ##[endgroup]\n\
            ##[end-action build]\n\
            2026-01-01T00:00:06Z teardown\n";
        let parsed = parse_job_logs(raw, &job, &SecretRedactor::default());
        let records = serde_json::to_value(parsed.records).unwrap();
        let job_id = job.trace.span_id;
        let first = steps[0].span_id;
        let second = steps[1].span_id;
        let expected = [
            ("setup", "INFO", job_id, None, seconds(0)),
            ("run prepare", "INFO", first, Some("outer"), seconds(1)),
            ("boundary", "WARN", first, Some("outer"), seconds(2)),
            ("between", "INFO", job_id, None, seconds(3)),
            (
                "details",
                "DEBUG",
                second,
                Some("nested"),
                seconds(4) + 125_000_000,
            ),
            (
                "Authorization: Bearer [REDACTED]",
                "ERROR",
                second,
                Some("compile"),
                seconds(4) + 125_000_000,
            ),
            (
                "second failure",
                "ERROR",
                second,
                Some("compile"),
                seconds(4) + 125_000_000,
            ),
            (
                "notice",
                "INFO",
                second,
                Some("compile"),
                seconds(4) + 125_000_000,
            ),
            ("teardown", "INFO", job_id, None, seconds(6)),
        ];
        let records = records.as_array().unwrap();
        assert_eq!(records.len(), expected.len());
        for (record, (body, severity, span, group, time)) in records.iter().zip(expected) {
            assert_eq!(record["body"]["stringValue"], body);
            assert_eq!(record["severityText"], severity);
            assert_eq!(record["spanId"], span.to_string());
            assert_eq!(record["timeUnixNano"], time.to_string());
            assert_eq!(
                attribute(record, "github.log.group")
                    .and_then(|value| value["stringValue"].as_str()),
                group,
            );
        }
        assert_eq!(
            attribute(&records[1], "github.log.kind").unwrap()["stringValue"],
            "command"
        );
        assert_eq!(
            parsed.step_errors[&second],
            "Authorization: Bearer [REDACTED]"
        );
        assert_eq!(
            parsed.counts.nonzero().collect::<Vec<_>>(),
            [("DEBUG", 1), ("INFO", 5), ("WARN", 1), ("ERROR", 2),]
        );
    }

    #[test]
    fn redacts_literal_and_pattern_credentials_without_overwriting_masks() {
        let redactor = SecretRedactor::from_lookup(
            |key| match key {
                "GITHUB_TOKEN" => Some("fixture-github-secret".to_owned()),
                "OTEL_TOKEN" => Some("fixture-otel-secret".to_owned()),
                "ACTIONS_RUNTIME_TOKEN" => Some("short".to_owned()),
                "GHA_NIX_CACHE_OTEL_HEADERS" => Some(
                    "x-test=secret%2Cencoded,x-short=%73hort,authorization=Bearer%20header-secret"
                        .to_owned(),
                ),
                "INPUT_OTEL-HEADERS" => {
                    Some("x-other=other-secret,x-masked=***suffix,x-prefix=ghp_0123456".to_owned())
                }
                _ => None,
            },
            Some("fixture-cli-secret"),
            None,
        );
        for secret in [
            "fixture-github-secret",
            "fixture-otel-secret",
            "fixture-cli-secret",
            "secret,encoded",
            "secret%2Cencoded",
            "other-secret",
            "***suffix",
            "header-secret",
        ] {
            assert_eq!(redactor.redact(secret), REDACTED);
            assert_eq!(redactor.redact(&BASE64.encode(secret.as_bytes())), REDACTED);
        }
        for token in [
            "ghp_0123456789abcdef",
            "github_pat_0123456789abcdef",
            "ghs_0123456789abcdef",
            "AKIA0123456789ABCDEF",
            "ASIA0123456789ABCDEF",
            "xoxb-12-34-AbCd",
            "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.signature",
        ] {
            assert_eq!(redactor.redact(&format!("got {token}!")), "got [REDACTED]!");
        }
        assert_eq!(
            redactor.redact("AUTHORIZATION: bEaReR token&value; Authorization: Basic dXNlcjpwYXNz; Authorization: token ***"),
            "AUTHORIZATION: bEaReR [REDACTED] Authorization: Basic [REDACTED] Authorization: token ***",
        );
        assert_eq!(
            redactor.redact(
                "https://example.org?sig=one&X-Amz-Security-Token=two&api_key=***&ignore=short"
            ),
            "https://example.org?sig=[REDACTED]&X-Amz-Security-Token=[REDACTED]&api_key=***&ignore=short",
        );
        assert_eq!(
            redactor.redact("ghp_short *** short %73hort"),
            "ghp_short *** short %73hort"
        );
    }

    #[test]
    fn pem_redaction_crosses_batches_and_truncation_keeps_utf8_intact() {
        let job = job_context(&[]);
        let redactor = SecretRedactor::default();
        let large = format!("{}\u{e9} tail", "x".repeat(MAX_LINE_BYTES - 1));
        let log = format!(
            "prefix -----BEGIN OPENSSH PRIVATE KEY-----\nprivate fixture\n-----END OPENSSH PRIVATE KEY-----\nafter ***\n{large}",
        );
        let mut reader = JobLogReader::new(&log, &job, &redactor);
        let mut counts = LogSeverityCounts::default();
        let mut records = Vec::new();
        for expected in [
            REDACTED_PRIVATE_KEY,
            REDACTED_PRIVATE_KEY,
            REDACTED_PRIVATE_KEY,
            "after ***",
        ] {
            reader.read_batch(&mut records, 1, &mut counts);
            let record = serde_json::to_value(records.pop().unwrap()).unwrap();
            assert_eq!(record["body"]["stringValue"], expected);
        }
        reader.read_batch(&mut records, 1, &mut counts);
        let record = serde_json::to_value(records.pop().unwrap()).unwrap();
        assert_eq!(
            record["body"]["stringValue"],
            "x".repeat(MAX_LINE_BYTES - 1)
        );
    }
}
