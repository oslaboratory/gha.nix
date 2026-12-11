//! Public binary-cache and control routes against an in-process backend.

#[path = "support/mock_cache.rs"]
pub mod mock_cache;
#[path = "support/store.rs"]
pub mod store;

use std::os::unix::fs::PermissionsExt as _;

use bytes::Bytes;
use gha_nix_cache::daemon::DaemonHandle;
use gha_nix_cache::nar::{Compression, NarInfo};
use mock_cache::MockCache;
use reqwest::StatusCode;
use reqwest::header::HOST;
use store::{HASH_A, HASH_B, Output, PROVENANCE, RPC_TIMEOUT, TestStore, control, http, sha256};

#[tokio::test]
async fn enqueue_drain_and_cold_serve_preserve_nar_and_provenance() {
    let service = MockCache::start().await;
    let store = TestStore::new();
    let built = store.realize(HASH_A, "built", b"a locally built output\n");
    let mut config = store.config("warm");
    config.priority = 17;
    let state_file = config.state_file.clone();
    let warm = DaemonHandle::spawn(config, service.backend(), store.path_info())
        .await
        .unwrap();
    assert_eq!(
        std::fs::metadata(state_file).unwrap().permissions().mode() & 0o777,
        0o600
    );
    let control = control(&warm);
    control.health().await.unwrap();
    let http = http();
    let cache_info = http
        .get(format!("{}/nix-cache-info", warm.base_url()))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(cache_info.contains("StoreDir: /nix/store\n"));
    assert!(cache_info.contains("Priority: 17\n"));

    let accepted = control.enqueue(&[built.path.as_str()], None).await.unwrap();
    assert_eq!(accepted.queued, 1);
    let report = control.drain(RPC_TIMEOUT).await.unwrap();
    assert!(report.drained, "{report:?}");
    assert_eq!(report.durable.uploaded, 1);
    assert_eq!(report.durable.failed, 0);
    assert_eq!(report.durable.pending, 0);
    assert_eq!(report.metrics.upload.bytes_raw, built.nar.len() as u64);
    warm.shutdown().await.unwrap();

    let cold = DaemonHandle::spawn(store.config("cold"), service.backend(), store.path_info())
        .await
        .unwrap();
    let base = cold.base_url();
    assert_download(&http, &base, &built, &service).await;
    let head = http
        .head(format!("{base}/{HASH_A}.narinfo"))
        .send()
        .await
        .unwrap();
    assert_eq!(head.status(), StatusCode::OK);
    assert!(head.bytes().await.unwrap().is_empty());
    let miss = http
        .get(format!("{base}/{HASH_B}.narinfo"))
        .send()
        .await
        .unwrap();
    assert_eq!(miss.status(), StatusCode::NOT_FOUND);
    cold.shutdown().await.unwrap();
}

#[tokio::test]
async fn duplicate_nar_put_leaves_the_replacement_spool_for_narinfo() {
    let service = MockCache::start().await;
    let store = TestStore::new();
    let original = store.realize(HASH_A, "discard", b"old content");
    let replacement = store.realize(HASH_B, "replacement", b"different content and length");
    let warm = DaemonHandle::spawn(store.config("warm"), service.backend(), store.path_info())
        .await
        .unwrap();
    let base = warm.base_url();
    let http = http();
    let url = "nar/client-chosen-name.nar";
    let narinfo = replacement.narinfo(url.to_owned(), Compression::None, &replacement.nar);
    let info_url = format!("{base}/{HASH_B}.narinfo");

    let early = http
        .put(&info_url)
        .bearer_auth(warm.token())
        .body(narinfo.to_string())
        .send()
        .await
        .unwrap();
    assert_eq!(early.status(), StatusCode::CONFLICT);
    for output in [&original, &replacement] {
        let response = http
            .put(format!("{base}/{url}"))
            .bearer_auth(warm.token())
            .body(output.nar.clone())
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::CREATED);
    }
    let accepted = http
        .put(&info_url)
        .bearer_auth(warm.token())
        .body(narinfo.to_string())
        .send()
        .await
        .unwrap();
    assert_eq!(accepted.status(), StatusCode::CREATED);

    let report = control(&warm).drain(RPC_TIMEOUT).await.unwrap();
    assert!(report.drained, "{report:?}");
    assert_eq!(report.durable.uploaded, 1);
    assert_eq!(report.durable.failed, 0);
    warm.shutdown().await.unwrap();
    let cold = DaemonHandle::spawn(store.config("cold"), service.backend(), store.path_info())
        .await
        .unwrap();
    assert_download(&http, &cold.base_url(), &replacement, &service).await;
    cold.shutdown().await.unwrap();
}

#[tokio::test]
async fn cache_put_requires_a_loopback_host_and_the_daemon_bearer() {
    let service = MockCache::start().await;
    let store = TestStore::new();
    let output = store.realize(HASH_A, "local", b"locally realized output");
    let daemon = DaemonHandle::spawn(
        store.config("write-auth"),
        service.backend(),
        store.path_info(),
    )
    .await
    .unwrap();
    let base = daemon.base_url();
    let client = http();
    let url = "nar/local.nar";
    let narinfo = output.narinfo(url.to_owned(), Compression::None, &output.nar);
    for (route, body) in [
        (format!("{base}/{url}"), Bytes::from(output.nar)),
        (
            format!("{base}/{HASH_A}.narinfo"),
            Bytes::from(narinfo.to_string()),
        ),
    ] {
        for token in [None, Some("wrong-bearer")] {
            let request = client.put(&route).body(body.clone());
            let request = if let Some(token) = token {
                request.bearer_auth(token)
            } else {
                request
            };
            assert_eq!(
                request.send().await.unwrap().status(),
                StatusCode::UNAUTHORIZED
            );
        }
        let response = client
            .put(&route)
            .bearer_auth(daemon.token())
            .header(HOST, format!("wrong.example.invalid:{}", daemon.port()))
            .body(body)
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
    }
    daemon.shutdown().await.unwrap();
}

#[tokio::test]
async fn authenticated_narinfo_put_rejects_a_store_path_missing_from_path_info() {
    let service = MockCache::start().await;
    let store = TestStore::new();
    let output = store.realize(HASH_A, "local", b"locally realized output");
    let empty_path_info = TestStore::new().path_info();
    let daemon = DaemonHandle::spawn(
        store.config("missing-path"),
        service.backend(),
        empty_path_info,
    )
    .await
    .unwrap();
    let base = daemon.base_url();
    let client = http();
    let url = "nar/unregistered.nar";
    let narinfo = output.narinfo(url.to_owned(), Compression::None, &output.nar);
    let response = client
        .put(format!("{base}/{url}"))
        .bearer_auth(daemon.token())
        .body(output.nar)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::CREATED);
    let response = client
        .put(format!("{base}/{HASH_A}.narinfo"))
        .bearer_auth(daemon.token())
        .body(narinfo.to_string())
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    daemon.shutdown().await.unwrap();
    assert!(service.calls().is_empty());
}

async fn assert_download(
    http: &reqwest::Client,
    base: &str,
    expected: &Output,
    service: &MockCache,
) {
    let hash = expected.path.hash();
    let narinfo = http
        .get(format!("{base}/{hash}.narinfo"))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .text()
        .await
        .unwrap();
    let narinfo = NarInfo::parse(&narinfo).unwrap();
    assert_eq!(narinfo.store_path, expected.path.as_str());
    assert_eq!(narinfo.compression, Compression::Zstd);
    assert_eq!(narinfo.url, format!("nar/{hash}.nar.zst"));
    assert_eq!(narinfo.provenance(), Some(PROVENANCE));
    assert_eq!(narinfo.nar_hash, sha256(&expected.nar));
    assert_eq!(narinfo.nar_size, expected.nar.len() as u64);

    service.rotate_download_urls();
    let compressed = http
        .get(format!("{base}/{}", narinfo.url))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .bytes()
        .await
        .unwrap();
    assert_eq!(narinfo.file_size, Some(compressed.len() as u64));
    assert_eq!(
        narinfo.file_hash.as_deref(),
        Some(sha256(&compressed).as_str())
    );
    assert_eq!(zstd::decode_all(compressed.as_ref()).unwrap(), expected.nar);
}
