#[path = "support/mock_cache.rs"]
pub mod mock_cache;
#[path = "support/store.rs"]
pub mod store;

use gha_nix_cache::daemon::{DaemonHandle, state};
use gha_nix_cache::hook::{HookOutcome, run_hook};
use mock_cache::MockCache;
use store::{HASH_A, RPC_TIMEOUT, TestStore, control};

#[tokio::test]
async fn hook_enqueues_a_real_upload_without_recording_a_failure() {
    let mock = MockCache::start().await;
    let store = TestStore::new();
    let output = store.realize(HASH_A, "hook-built", b"built by the post-build hook");
    let config = store.config("hook");
    let state_file = config.state_file.clone();
    let daemon = DaemonHandle::spawn(config, mock.backend(), store.path_info())
        .await
        .unwrap();
    assert_eq!(
        run_hook(&state_file, output.path.as_str()).await,
        HookOutcome::Enqueued
    );
    let report = control(&daemon).drain(RPC_TIMEOUT).await.unwrap();
    assert_eq!(report.durable.uploaded, 1);
    assert_eq!(report.metrics.service.hook_failures, 0);
    assert!(!state::hook_failures_path(&state_file).exists());
    daemon.shutdown().await.unwrap();
}
