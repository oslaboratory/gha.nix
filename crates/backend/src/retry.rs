//! Retry policy and the write-side circuit breaker.
//!
//! Contract:
//! retry ONLY transport errors and HTTP 500/502/503/504; 429 is never
//! auto-retried -- it surfaces as [`BackendError::RateLimited`] and gates
//! writes while reads continue.

use std::sync::Mutex;
use std::time::{Duration, Instant};

use crate::BackendError;

/// Fixed retry policy for transient cache-service failures.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct RetryPolicy;

const ATTEMPTS: u32 = 5;
const BASE_DELAY: Duration = Duration::from_millis(500);
const FACTOR: u32 = 2;

/// HTTP statuses that are retried (transient service-side failures only).
fn is_retryable_status(status: u16) -> bool {
    matches!(status, 500 | 502 | 503 | 504)
}

/// Parse a `Retry-After` header value (seconds form only; the cache service
/// does not emit HTTP-date values).
fn parse_retry_after(resp: &reqwest::Response) -> Option<Duration> {
    resp.headers()
        .get("retry-after")?
        .to_str()
        .ok()?
        .trim()
        .parse::<u64>()
        .ok()
        .map(Duration::from_secs)
}

impl RetryPolicy {
    /// Run `op` until it yields a non-retryable outcome.
    ///
    /// `op` is invoked per attempt and must build a fresh request each time
    /// (reqwest requests are single-use). A 429 response short-circuits into
    /// [`BackendError::RateLimited`]; any other non-retryable status is
    /// returned to the caller for twirp/blob-specific handling.
    ///
    /// # Errors
    ///
    /// [`BackendError::Transport`] when the final attempt failed at the
    /// transport layer, [`BackendError::RetriesExhausted`] when every attempt
    /// hit a retryable status, [`BackendError::RateLimited`] on HTTP 429.
    pub async fn run<F, Fut>(
        &self,
        op_name: &str,
        mut op: F,
    ) -> Result<reqwest::Response, BackendError>
    where
        F: FnMut() -> Fut,
        Fut: Future<Output = Result<reqwest::Response, reqwest::Error>>,
    {
        let attempts = ATTEMPTS;
        let mut delay = BASE_DELAY;
        let mut last_status = 0_u16;
        for attempt in 1..=attempts {
            match op().await {
                Ok(resp) => {
                    let status = resp.status().as_u16();
                    if status == 429 {
                        let retry_after = parse_retry_after(&resp);
                        tracing::warn!(op = op_name, ?retry_after, "rate limited (429)");
                        return Err(BackendError::RateLimited { retry_after });
                    }
                    if !is_retryable_status(status) {
                        return Ok(resp);
                    }
                    last_status = status;
                    tracing::warn!(op = op_name, status, attempt, "retryable status");
                }
                Err(e) => {
                    if attempt == attempts {
                        tracing::warn!(op = op_name, error = %e, attempt, "transport error, giving up");
                        return Err(BackendError::Transport(e));
                    }
                    tracing::warn!(op = op_name, error = %e, attempt, "transport error, retrying");
                }
            }
            if attempt < attempts {
                tokio::time::sleep(jittered(delay)).await;
                delay = delay.saturating_mul(FACTOR);
            }
        }
        Err(BackendError::RetriesExhausted {
            status: last_status,
            attempts,
        })
    }
}

/// Apply +-50% jitter to `d` so concurrent workers do not retry in lockstep.
fn jittered(d: Duration) -> Duration {
    use rand::Rng as _;
    d.mul_f64(rand::rng().random_range(0.5..1.5))
}

/// Write-side circuit breaker.
///
/// Trips on [`BackendError::RateLimited`]; while closed, uploads fail fast
/// without touching the network. Reads intentionally bypass this gate so a
/// write-side quota never suppresses available reads. The gate reopens
/// automatically once the window passes.
#[derive(Debug, Default)]
pub struct WriteGate {
    closed_until: Mutex<Option<Instant>>,
}

/// Window applied when the 429 carried no `Retry-After` header.
const DEFAULT_CLOSE: Duration = Duration::from_mins(1);

impl WriteGate {
    /// New, open gate.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Check whether writes may proceed.
    ///
    /// # Errors
    ///
    /// Returns the remaining close window when the gate is shut. On natural
    /// expiry the reopen transition is traced and `Ok(())` is returned.
    pub fn check(&self) -> Result<(), Duration> {
        // The guarded state is a plain Option; a panic elsewhere cannot
        // leave it inconsistent, so poisoning is safely ignored.
        let mut guard = self
            .closed_until
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match *guard {
            None => Ok(()),
            Some(until) => {
                let now = Instant::now();
                if now >= until {
                    *guard = None;
                    tracing::warn!("write gate reopened; resuming uploads");
                    Ok(())
                } else {
                    Err(until - now)
                }
            }
        }
    }

    /// Close the gate for `retry_after` (default 60 s when the header was
    /// absent). Extending an already-closed gate keeps the later deadline.
    pub fn trip(&self, retry_after: Option<Duration>) {
        let window = retry_after.unwrap_or(DEFAULT_CLOSE);
        let until = Instant::now() + window;
        let mut guard = self
            .closed_until
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let extend = guard.is_none_or(|prev| until > prev);
        if extend {
            *guard = Some(until);
            tracing::warn!(
                window_secs = window.as_secs(),
                "write gate closed (429); reads continue, uploads paused"
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn jitter_stays_within_half_to_one_and_a_half() {
        let base = Duration::from_secs(1);
        for _ in 0..1000 {
            let j = jittered(base);
            assert!(j >= Duration::from_millis(500), "{j:?} below -50%");
            assert!(j < Duration::from_millis(1500), "{j:?} above +50%");
        }
    }

    #[test]
    fn gate_trips_and_reopens() {
        let gate = WriteGate::new();
        assert!(gate.check().is_ok());
        gate.trip(Some(Duration::from_millis(20)));
        let remaining = gate.check().expect_err("gate must be closed");
        assert!(remaining <= Duration::from_millis(20));
        std::thread::sleep(Duration::from_millis(25));
        assert!(gate.check().is_ok(), "gate must auto-reopen");
    }

    #[test]
    fn gate_defaults_to_sixty_seconds() {
        let gate = WriteGate::new();
        gate.trip(None);
        let remaining = gate.check().expect_err("gate must be closed");
        assert!(remaining > Duration::from_secs(55));
        assert!(remaining <= Duration::from_mins(1));
    }

    #[test]
    fn gate_keeps_later_deadline() {
        let gate = WriteGate::new();
        gate.trip(Some(Duration::from_secs(30)));
        gate.trip(Some(Duration::from_secs(1)));
        let remaining = gate.check().expect_err("gate must be closed");
        assert!(
            remaining > Duration::from_secs(25),
            "shorter trip must not shrink the window"
        );
    }

    #[test]
    fn retryable_statuses_are_exactly_the_gateway_set() {
        for s in [500, 502, 503, 504] {
            assert!(is_retryable_status(s));
        }
        for s in [200, 400, 403, 404, 409, 418, 429, 501] {
            assert!(!is_retryable_status(s));
        }
    }
}
