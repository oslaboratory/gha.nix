//! Retry decisions, write admission, and pacing for the cache clients.

use std::error::Error as _;
use std::io;
use std::num::NonZeroU32;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, SystemTime};

use reqwest::StatusCode;
use reqwest::header::{HeaderMap, RETRY_AFTER};
use tokio::time::{Instant, sleep, sleep_until};

pub use super::error::ErrorClass;

pub(crate) const DEFAULT_COOLDOWN: Duration = Duration::from_secs(60);
const PROBE_BUSY_DELAY: Duration = Duration::from_millis(250);

#[derive(Clone, Copy, Debug)]
pub struct RetryPolicy {
    pub max_attempts: u32,
    pub base_delay: Duration,
    pub max_delay: Duration,
    pub operation_budget: Duration,
}

impl RetryPolicy {
    #[must_use]
    pub fn default_read() -> Self {
        Self {
            max_attempts: 4,
            base_delay: Duration::from_millis(250),
            max_delay: Duration::from_secs(4),
            operation_budget: Duration::from_secs(45),
        }
    }

    #[must_use]
    pub fn default_write() -> Self {
        Self {
            operation_budget: Duration::from_mins(2),
            ..Self::default_read()
        }
    }
}

#[derive(Debug)]
pub struct RetryOutcome<T> {
    pub value: T,
    pub attempts: u64,
    pub retries: u64,
}

#[derive(Debug)]
pub struct RetryFailure<E> {
    pub error: E,
    pub attempts: u64,
    pub retries: u64,
}

/// Expand a delay in seconds or an HTTP date into a nonnegative duration.
#[must_use]
pub fn parse_retry_after(headers: &HeaderMap, now: SystemTime) -> Option<Duration> {
    let value = headers.get(RETRY_AFTER)?.to_str().ok()?.trim();
    if !value.is_empty() && value.bytes().all(|byte| byte.is_ascii_digit()) {
        return value.parse().ok().map(Duration::from_secs);
    }
    let date = httpdate::parse_http_date(value).ok()?;
    Some(date.duration_since(now).unwrap_or_default())
}

pub(crate) fn http_status_class(status: StatusCode, retry_after: Option<Duration>) -> ErrorClass {
    match status.as_u16() {
        429 => ErrorClass::RateLimited { retry_after },
        408 | 500 | 502 | 503 | 504 => transient_with_retry_after(retry_after),
        _ => ErrorClass::Fatal,
    }
}

pub(super) fn transient_with_retry_after(retry_after: Option<Duration>) -> ErrorClass {
    if retry_after.is_some() {
        ErrorClass::RateLimited { retry_after }
    } else {
        ErrorClass::Transient
    }
}

/// Interpret GitHub REST quota and secondary limit responses, not ordinary 403s.
#[must_use]
pub fn parse_github_rate_limit(
    status: StatusCode,
    headers: &HeaderMap,
    body: &str,
    now: SystemTime,
) -> Option<Duration> {
    if !matches!(
        status,
        StatusCode::FORBIDDEN | StatusCode::TOO_MANY_REQUESTS
    ) {
        return None;
    }
    let header = |name| {
        headers
            .get(name)
            .and_then(|value| value.to_str().ok())
            .map(str::trim)
    };
    let primary = header("x-ratelimit-remaining") == Some("0");
    let retry_after = parse_retry_after(headers, now);
    let secondary = retry_after.is_some()
        || contains_ascii_case(body, b"secondary rate limit")
        || contains_ascii_case(body, b"abuse detection");
    if status == StatusCode::FORBIDDEN && !(primary || secondary) {
        return None;
    }
    let reset = header("x-ratelimit-reset")
        .and_then(|value| value.parse::<u64>().ok())
        .map(Duration::from_secs)
        .map(|reset| match now.duration_since(SystemTime::UNIX_EPOCH) {
            Ok(now) => reset.saturating_sub(now),
            Err(error) => reset.saturating_add(error.duration()),
        });
    let hint = if primary {
        retry_after.max(reset)
    } else {
        retry_after.or(reset)
    };
    Some(hint.unwrap_or(DEFAULT_COOLDOWN))
}

fn contains_ascii_case(text: &str, needle: &[u8]) -> bool {
    text.as_bytes()
        .windows(needle.len())
        .any(|window| window.eq_ignore_ascii_case(needle))
}

/// Classify a transport failure without reading or formatting its URL or message.
#[must_use]
pub fn classify_reqwest_error(error: &reqwest::Error) -> ErrorClass {
    if error.is_builder() || error.is_redirect() {
        return ErrorClass::Fatal;
    }
    let mut interrupted = error.is_connect() || error.is_timeout() || error.is_body();
    let mut cause = error.source();
    while let Some(source) = cause {
        if let Some(error) = source.downcast_ref::<io::Error>() {
            match error.kind() {
                // tokio-rustls reports certificate and TLS protocol failures as InvalidData.
                io::ErrorKind::InvalidData
                | io::ErrorKind::InvalidInput
                | io::ErrorKind::PermissionDenied => return ErrorClass::Fatal,
                io::ErrorKind::ConnectionReset
                | io::ErrorKind::ConnectionAborted
                | io::ErrorKind::BrokenPipe
                | io::ErrorKind::UnexpectedEof => interrupted = true,
                _ => {}
            }
            cause = error
                .get_ref()
                .map(|inner| inner as &(dyn std::error::Error + 'static));
            continue;
        }
        if let Some(error) = source.downcast_ref::<h2::Error>()
            && error.is_remote()
            && matches!(
                error.reason(),
                Some(
                    h2::Reason::NO_ERROR
                        | h2::Reason::REFUSED_STREAM
                        | h2::Reason::ENHANCE_YOUR_CALM
                )
            )
        {
            interrupted = true;
        }
        if let Some(error) = source.downcast_ref::<hyper::Error>() {
            if error.is_user() {
                return ErrorClass::Fatal;
            }
            interrupted |=
                error.is_incomplete_message() || error.is_closed() || error.is_canceled();
        }
        cause = source.source();
    }
    if interrupted {
        ErrorClass::Transient
    } else {
        ErrorClass::Fatal
    }
}

/// Retry a replayable attempt with capped full jitter and any server delay as a floor.
///
/// The caller sets I/O deadlines on `op`. This budget bounds when another attempt
/// may start; it cannot synthesize an `E` if an in-flight attempt is canceled.
///
/// # Errors
///
/// Returns the last attempt error with its counts when it cannot be replayed.
pub async fn retry_async<T, E, F, Fut>(
    policy: &RetryPolicy,
    classify: impl Fn(&E) -> ErrorClass,
    mut op: F,
) -> Result<RetryOutcome<T>, RetryFailure<E>>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = Result<T, E>>,
{
    let started = Instant::now();
    let mut cap = policy.base_delay.min(policy.max_delay);
    let mut attempt = 1_u32;
    loop {
        let attempts = u64::from(attempt);
        let error = match op().await {
            Ok(value) => {
                return Ok(RetryOutcome {
                    value,
                    attempts,
                    retries: attempts - 1,
                });
            }
            Err(error) => error,
        };
        let failure = RetryFailure {
            error,
            attempts,
            retries: attempts - 1,
        };
        if attempt >= policy.max_attempts {
            return Err(failure);
        }
        let floor = match classify(&failure.error) {
            ErrorClass::Transient => Duration::ZERO,
            ErrorClass::RateLimited { retry_after } => retry_after.unwrap_or(DEFAULT_COOLDOWN),
            ErrorClass::UncertainCommit | ErrorClass::Fatal => return Err(failure),
        };
        let remaining = policy.operation_budget.saturating_sub(started.elapsed());
        if floor >= remaining {
            return Err(failure);
        }
        let jitter_cap = cap.min(remaining.saturating_sub(floor));
        let jitter = Duration::try_from_secs_f64(jitter_cap.as_secs_f64() * rand::random::<f64>())
            .unwrap_or(jitter_cap)
            .min(jitter_cap);
        let delay = floor.saturating_add(jitter);
        if !delay.is_zero() {
            sleep(delay).await;
        }
        if started.elapsed() >= policy.operation_budget {
            return Err(failure);
        }
        attempt += 1;
        cap = cap.saturating_mul(2).min(policy.max_delay);
    }
}

/// Admission result. A half-open probe returns its slot on drop or cancellation.
#[must_use]
pub(super) enum GatePermitResult<'a> {
    Open,
    Probe(GateProbe<'a>),
    Closed { retry_after: Duration },
}

#[derive(Debug, Default)]
pub(super) struct WriteGate {
    state: Mutex<GateState>,
}

#[derive(Debug, Default)]
struct GateState {
    until: Option<Instant>,
    probe_in_flight: bool,
    probe_valid: bool,
    probe_id: u64,
}

pub(super) struct GateProbe<'a> {
    gate: &'a WriteGate,
    id: u64,
}

impl GateProbe<'_> {
    pub(super) fn record_success(self) {
        let mut state = lock_or_recover(&self.gate.state);
        if state.probe_id == self.id && state.probe_valid {
            state.until = None;
        }
    }
}

impl Drop for GateProbe<'_> {
    fn drop(&mut self) {
        let mut state = lock_or_recover(&self.gate.state);
        if state.probe_id == self.id {
            state.probe_in_flight = false;
        }
    }
}

impl WriteGate {
    #[must_use]
    pub(super) fn closed_until(&self) -> Option<Instant> {
        lock_or_recover(&self.state).until
    }

    pub(super) fn try_enter(&self) -> GatePermitResult<'_> {
        let mut state = lock_or_recover(&self.state);
        let Some(until) = state.until else {
            return GatePermitResult::Open;
        };
        let remaining = until.saturating_duration_since(Instant::now());
        if !remaining.is_zero() {
            return GatePermitResult::Closed {
                retry_after: remaining,
            };
        }
        if state.probe_in_flight {
            return GatePermitResult::Closed {
                retry_after: PROBE_BUSY_DELAY,
            };
        }
        state.probe_id = state.probe_id.wrapping_add(1);
        state.probe_in_flight = true;
        state.probe_valid = true;
        GatePermitResult::Probe(GateProbe {
            gate: self,
            id: state.probe_id,
        })
    }

    pub(super) fn trip(&self, retry_after: Option<Duration>) {
        let now = Instant::now();
        // A floor beyond the monotonic clock's range cannot expire on this runner.
        let until = now
            .checked_add(retry_after.unwrap_or(DEFAULT_COOLDOWN))
            .unwrap_or_else(|| now + Duration::from_secs(u64::from(u32::MAX)));
        let mut state = lock_or_recover(&self.state);
        state.until = state.until.max(Some(until));
        state.probe_valid = false;
    }
}

/// Token bucket for pacing requests before they reach a service.
#[derive(Debug)]
pub struct RatePacer {
    interval: Duration,
    capacity: Duration,
    state: Mutex<Bucket>,
}

#[derive(Debug)]
struct Bucket {
    credit: Duration,
    at: Instant,
}

impl RatePacer {
    #[must_use]
    pub fn new(requests_per_minute: NonZeroU32, burst: NonZeroU32) -> Self {
        let interval = Duration::from_mins(1) / requests_per_minute.get();
        let capacity = interval * burst.get();
        Self {
            interval,
            capacity,
            state: Mutex::new(Bucket {
                credit: capacity,
                at: Instant::now(),
            }),
        }
    }

    pub(super) fn interval(&self) -> Duration {
        self.interval
    }

    /// Return false without taking a token when none can arrive before `deadline`.
    pub async fn acquire(&self, deadline: Instant) -> bool {
        loop {
            let wake = {
                let mut state = lock_or_recover(&self.state);
                let now = Instant::now();
                if now >= deadline {
                    return false;
                }
                state.credit = state
                    .credit
                    .saturating_add(now - state.at)
                    .min(self.capacity);
                state.at = now;
                if state.credit >= self.interval {
                    state.credit -= self.interval;
                    return true;
                }
                now + self.interval.saturating_sub(state.credit)
            };
            if wake >= deadline {
                return false;
            }
            sleep_until(wake).await;
        }
    }
}

impl Default for RatePacer {
    fn default() -> Self {
        // GitHub documents 200 cache uploads per minute per repository.
        const PER_MINUTE: NonZeroU32 = NonZeroU32::new(180).expect("positive cache creation rate");
        const BURST: NonZeroU32 = NonZeroU32::new(8).expect("positive cache creation burst");
        Self::new(PER_MINUTE, BURST)
    }
}

pub(crate) fn lock_or_recover<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

#[cfg(test)]
mod tests {
    use std::future::ready;

    use reqwest::header::HeaderValue;

    use super::*;

    #[test]
    fn parses_both_retry_after_forms_and_github_quota_reset() {
        let now = httpdate::parse_http_date("Wed, 21 Oct 2015 07:28:00 GMT").unwrap();
        let mut headers = HeaderMap::new();
        headers.insert(
            RETRY_AFTER,
            HeaderValue::from_static("Wed, 21 Oct 2015 07:28:05 GMT"),
        );
        assert_eq!(
            parse_retry_after(&headers, now),
            Some(Duration::from_secs(5))
        );
        headers.insert(RETRY_AFTER, HeaderValue::from_static("3"));
        assert_eq!(
            parse_retry_after(&headers, now),
            Some(Duration::from_secs(3))
        );
        headers.insert("x-ratelimit-remaining", HeaderValue::from_static("0"));
        let reset = now
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_secs()
            + 30;
        headers.insert(
            "x-ratelimit-reset",
            HeaderValue::from_str(&reset.to_string()).unwrap(),
        );
        assert_eq!(
            parse_github_rate_limit(StatusCode::FORBIDDEN, &headers, "", now),
            Some(Duration::from_secs(30))
        );
    }

    #[test]
    fn distinguishes_secondary_limit_from_permission_denial() {
        let headers = HeaderMap::new();
        let now = SystemTime::UNIX_EPOCH;
        assert_eq!(
            parse_github_rate_limit(StatusCode::FORBIDDEN, &headers, "Secondary rate limit", now),
            Some(DEFAULT_COOLDOWN)
        );
        assert_eq!(
            parse_github_rate_limit(StatusCode::FORBIDDEN, &headers, "Permission denied", now),
            None
        );
    }

    #[tokio::test]
    async fn retries_transient_errors_and_counts_real_attempts() {
        let policy = RetryPolicy {
            base_delay: Duration::ZERO,
            ..RetryPolicy::default_read()
        };
        let mut calls = 0;
        let outcome = retry_async(
            &policy,
            |&error| error,
            || {
                calls += 1;
                ready(if calls == 3 {
                    Ok(42)
                } else {
                    Err(ErrorClass::Transient)
                })
            },
        )
        .await
        .unwrap();
        assert_eq!(
            (outcome.value, outcome.attempts, outcome.retries),
            (42, 3, 2)
        );
    }

    #[tokio::test]
    async fn retry_floor_above_budget_never_schedules_an_attempt() {
        let policy = RetryPolicy {
            operation_budget: Duration::from_secs(30),
            ..RetryPolicy::default_read()
        };
        let class = ErrorClass::RateLimited {
            retry_after: Some(Duration::from_secs(90)),
        };
        let failure = retry_async(&policy, |&error| error, || ready(Err::<(), _>(class)))
            .await
            .unwrap_err();
        assert_eq!(
            (failure.error, failure.attempts, failure.retries),
            (class, 1, 0)
        );
    }

    #[test]
    fn only_one_probe_runs_and_a_new_trip_invalidates_its_success() {
        let gate = WriteGate::default();
        gate.trip(Some(Duration::ZERO));
        let GatePermitResult::Probe(probe) = gate.try_enter() else {
            panic!("probe refused")
        };
        assert!(matches!(gate.try_enter(), GatePermitResult::Closed { .. }));
        gate.trip(Some(Duration::from_secs(30)));
        probe.record_success();
        assert!(matches!(gate.try_enter(), GatePermitResult::Closed { .. }));
    }

    #[test]
    fn canceled_probe_releases_the_slot() {
        let gate = WriteGate::default();
        gate.trip(Some(Duration::ZERO));
        let GatePermitResult::Probe(probe) = gate.try_enter() else {
            panic!("probe refused")
        };
        drop(probe);
        let GatePermitResult::Probe(probe) = gate.try_enter() else {
            panic!("probe slot leaked")
        };
        probe.record_success();
        assert!(matches!(gate.try_enter(), GatePermitResult::Open));
    }

    #[tokio::test]
    async fn pacer_does_not_exceed_burst_or_wait_past_its_caller() {
        let pacer = RatePacer::new(NonZeroU32::MIN, NonZeroU32::new(2).unwrap());
        let deadline = Instant::now() + Duration::from_secs(2);
        assert!(pacer.acquire(deadline).await);
        assert!(pacer.acquire(deadline).await);
        assert!(!pacer.acquire(deadline).await);
    }
}
