//! Upstream binary-cache redirect for local misses.
//!
//! The repository cache is a locality layer: it may store and serve immutable
//! paths that also exist in the default upstream (`https://cache.nixos.org`).
//! Only a local miss probes the upstream, returning 404 so Nix proceeds to that
//! substituter rather than redundantly materializing an upstream path through a
//! read miss.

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

/// Cached `HEAD {upstream}/{hash}.narinfo` prober for local misses.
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
    /// have aborted [`crate::backend::CacheEntryClient::new`]).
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
    /// Probe errors are treated as "absent" (a local miss then remains a normal
    /// miss) and cached for the negative TTL so a dead upstream never turns into
    /// a per-request stall.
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
        tracing::debug!(%hash, present, "upstream redirect probe for local miss");
        present
    }
}
