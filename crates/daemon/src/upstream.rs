//! Upstream binary-cache cutoff.
//!
//! Paths already present in the upstream cache (default
//! `https://cache.nixos.org`) are answered with 404 by this daemon and
//! skipped by the upload pipeline, so `nix copy` and the JIT sources never
//! ingest the nixpkgs closure into the per-repo 10 GB budget
//! ( "miss-redirect-to-upstream ... required";
//! ).

use std::collections::HashMap;
use std::time::{Duration, Instant};

use tokio::sync::RwLock;

/// TTL for negative (and errored) upstream probes; positives never expire
/// (binary cache entries are immutable).
const NEGATIVE_TTL: Duration = Duration::from_secs(30);

#[derive(Clone, Copy, Debug)]
enum Slot {
    Present,
    AbsentUntil(Instant),
}

/// Cached `HEAD {upstream}/{hash}.narinfo` prober.
#[derive(Debug)]
pub struct UpstreamCutoff {
    base: String,
    client: reqwest::Client,
    cache: RwLock<HashMap<String, Slot>>,
}

impl UpstreamCutoff {
    /// Build a prober for `base` (trailing slashes are normalized away).
    ///
    /// # Panics
    ///
    /// If the TLS backend fails to initialize (same failure would already
    /// have aborted [`gha_cache_backend::CacheEntryClient::new`]).
    #[must_use]
    pub fn new(base: &str) -> Self {
        Self {
            base: base.trim_end_matches('/').to_owned(),
            client: reqwest::Client::builder()
                .connect_timeout(Duration::from_secs(5))
                .timeout(Duration::from_secs(10))
                .build()
                .expect("reqwest client for upstream probes"),
            cache: RwLock::new(HashMap::new()),
        }
    }

    /// Whether the upstream cache has `{hash}.narinfo`.
    ///
    /// Probe errors are treated as "absent" (serving/uploading a path the
    /// upstream may have is wasteful but correct; refusing to serve one it
    /// lacks would break builds) and cached for the negative TTL so a dead
    /// upstream never turns into a per-request stall.
    pub async fn has(&self, hash: &str) -> bool {
        if let Some(slot) = self.cache.read().await.get(hash) {
            match slot {
                Slot::Present => return true,
                Slot::AbsentUntil(deadline) if Instant::now() < *deadline => return false,
                Slot::AbsentUntil(_) => {}
            }
        }
        let url = format!("{}/{hash}.narinfo", self.base);
        let present = match self.client.head(&url).send().await {
            Ok(resp) => resp.status().is_success(),
            Err(e) => {
                tracing::debug!(%hash, error = %e, "upstream probe failed; assuming absent");
                false
            }
        };
        let slot = if present {
            Slot::Present
        } else {
            Slot::AbsentUntil(Instant::now() + NEGATIVE_TTL)
        };
        self.cache.write().await.insert(hash.to_owned(), slot);
        tracing::debug!(%hash, present, "upstream cutoff probe");
        present
    }
}
