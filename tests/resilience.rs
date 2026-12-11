#[path = "support/mock_cache.rs"]
pub mod mock_cache;
#[path = "support/store.rs"]
pub mod store;

use std::convert::Infallible;
use std::time::Duration;

use bytes::Bytes;
use gha_nix_cache::backend::{CacheClass, UploadOutcome};
use gha_nix_cache::daemon::DaemonHandle;
use gha_nix_cache::daemon::events::EventSourceKind;
use http_body_util::Full;
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper::{Request, Response};
use hyper_util::rt::TokioIo;
use mock_cache::{Call, MockCache};
use reqwest::{Method, StatusCode};
use store::{HASH_A, HASH_B, RPC_TIMEOUT, TestStore, control, http};
use tokio::net::UnixListener;
use tokio::task::JoinSet;
use tokio::time::timeout;

#[tokio::test]
async fn rate_limited_uploads_remain_pending_until_the_write_gate_reopens() {
    let service = MockCache::start().await;
    let store = TestStore::new();
    let a = store.realize(HASH_A, "a", b"a queued build");
    let b = store.realize(HASH_B, "b", b"another queued build");
    let mut config = store.config("rate-limit");
    config.upload_jobs = 1;
    let daemon = DaemonHandle::spawn(config, service.backend(), store.path_info())
        .await
        .unwrap();
    let delay = Duration::from_secs(1);
    service.limit_next_create(delay);
    let control = control(&daemon);
    assert_eq!(
        control
            .enqueue(&[a.path.as_str(), b.path.as_str()], None)
            .await
            .unwrap()
            .queued,
        2
    );
    let report = control.drain(RPC_TIMEOUT).await.unwrap();
    assert!(report.drained, "{report:?}");
    assert_eq!(report.durable.uploaded, 2);
    assert_eq!(report.durable.failed, 0);
    assert_eq!(report.durable.pending, 0);
    let calls = service.calls();
    let creates: Vec<_> = calls
        .iter()
        .filter_map(|call| match call {
            Call::Rpc { name, key, at } if name == "CreateCacheEntry" => Some((key, *at)),
            _ => None,
        })
        .collect();
    assert_eq!(creates.len(), 3);
    assert!(creates[1].1.duration_since(creates[0].1) >= delay);
    for path in [&a.path, &b.path] {
        assert!(
            service
                .backend()
                .lookup(path.hash())
                .await
                .unwrap()
                .is_some()
        );
    }
    daemon.shutdown().await.unwrap();
}

#[tokio::test]
async fn passive_delta_skips_nars_served_during_the_job() {
    let service = MockCache::start().await;
    let store = TestStore::new();
    let mut config = store.config("passive");
    config.passive_capture = true;
    let backend = service.backend();
    let daemon = DaemonHandle::spawn(config, backend.clone(), store.path_info())
        .await
        .unwrap();
    let served = store.realize(HASH_A, "substituted", b"realized during a download");
    let fresh = store.realize(HASH_B, "fresh", b"a different realized output");
    let (_file, upload) = served.upload(CacheClass::Durable);
    let url = format!("{}/{}", daemon.base_url(), upload.narinfo.url);
    assert!(matches!(
        backend.upload(&upload).await.unwrap(),
        UploadOutcome::Uploaded { .. }
    ));
    let response = http()
        .get(url)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap();
    assert_eq!(
        zstd::decode_all(response.bytes().await.unwrap().as_ref()).unwrap(),
        served.nar
    );

    let report = control(&daemon).drain(RPC_TIMEOUT).await.unwrap();
    assert!(report.drained, "{report:?}");
    assert_eq!(report.passive.uploaded, 1);
    assert_eq!(report.passive.failed, 0);
    assert_eq!(report.passive.pending, 0);
    assert_eq!(
        backend
            .lookup(fresh.path.hash())
            .await
            .unwrap()
            .unwrap()
            .class,
        CacheClass::Passive
    );
    let unexpected = CacheClass::Passive.key(served.path.hash());
    assert!(!service.calls().iter().any(|call| {
        matches!(call, Call::Rpc { name, key, .. } if name == "CreateCacheEntry" && key == &unexpected)
    }));
    daemon.shutdown().await.unwrap();
}

#[tokio::test]
async fn range_probe_rejects_http_200_without_reading_the_full_blob() {
    let service = MockCache::start().await;
    let store = TestStore::new();
    let backend = service.backend();
    let built = store.realize(HASH_A, "range", b"range probe fixture");
    let (_file, upload) = built.upload(CacheClass::Durable);
    backend.upload(&upload).await.unwrap();
    let daemon = DaemonHandle::spawn(store.config("range"), backend, store.path_info())
        .await
        .unwrap();
    let url = format!("{}/{HASH_A}.narinfo", daemon.base_url());
    let http = http();
    service.ignore_next_range();
    let response = timeout(Duration::from_secs(2), http.get(&url).send())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(response.status(), StatusCode::BAD_GATEWAY);
    let response = http
        .get(url)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap();
    let actual = gha_nix_cache::nar::NarInfo::parse(&response.text().await.unwrap()).unwrap();
    assert_eq!(actual.store_path, built.path.as_str());
    daemon.shutdown().await.unwrap();
}

#[tokio::test]
async fn determinate_sse_reconnects_after_eof_and_enqueues_the_next_build() {
    timeout(RPC_TIMEOUT, async {
        let service = MockCache::start().await;
        let store = TestStore::new();
        let a = store.realize(HASH_A, "first-event", b"first build event");
        let b = store.realize(HASH_B, "second-event", b"build event after reconnect");
        let config = store.config("sse");
        let listener = UnixListener::bind(&config.determinate_socket).unwrap();
        let mut events = JoinSet::new();
        events.spawn(serve_events(
            listener,
            [a.path.to_string(), b.path.to_string()],
        ));
        let daemon = DaemonHandle::spawn(config, service.backend(), store.path_info())
            .await
            .unwrap();
        let control = control(&daemon);
        assert_eq!(
            control.status().await.unwrap().event_source,
            EventSourceKind::DeterminateSse
        );
        events.join_next().await.unwrap().unwrap();
        for output in [&a, &b] {
            service
                .wait_for_create(&CacheClass::Durable.key(output.path.hash()))
                .await;
        }
        let report = control.drain(RPC_TIMEOUT).await.unwrap();
        assert!(report.drained, "{report:?}");
        assert_eq!(report.durable.uploaded, 2);
        assert_eq!(report.durable.failed, 0);
        daemon.shutdown().await.unwrap();
    })
    .await
    .unwrap();
}

async fn serve_events(listener: UnixListener, paths: [String; 2]) {
    for path in paths {
        let (socket, _) = listener.accept().await.unwrap();
        let payload =
            serde_json::json!({ "v": "1", "c": "BuiltPathResponseEventV1", "outputs": [path] });
        let event = Bytes::from(format!("data: {payload}\n\n"));
        let service = service_fn(|request: Request<Incoming>| {
            assert_eq!(request.method(), Method::GET);
            assert_eq!(request.uri().path(), "/events");
            let response = Response::builder()
                .header("Content-Type", "text/event-stream")
                .header("Connection", "close")
                .body(Full::new(event.clone()))
                .unwrap();
            std::future::ready(Ok::<_, Infallible>(response))
        });
        hyper::server::conn::http1::Builder::new()
            .serve_connection(TokioIo::new(socket), service)
            .await
            .unwrap();
    }
}

#[tokio::test]
async fn control_status_and_shutdown_reject_missing_and_wrong_bearers() {
    let service = MockCache::start().await;
    let store = TestStore::new();
    let daemon = DaemonHandle::spawn(store.config("auth"), service.backend(), store.path_info())
        .await
        .unwrap();
    let base = daemon.base_url();
    let http = http();
    for (method, route) in [
        (Method::GET, "status"),
        (Method::POST, "shutdown"),
        (Method::POST, "enqueue"),
    ] {
        for token in [None, Some("incorrect-token")] {
            let peer = http.request(method.clone(), format!("{base}/api/{route}"));
            let peer = if let Some(token) = token {
                peer.bearer_auth(token)
            } else {
                peer
            };
            assert_eq!(
                peer.send().await.unwrap().status(),
                StatusCode::UNAUTHORIZED
            );
        }
    }
    let control = control(&daemon);
    let report = control.status().await.unwrap();
    assert_eq!(report.event_source, EventSourceKind::Hook);
    control.shutdown().await.unwrap();
    daemon.shutdown().await.unwrap();
}

#[tokio::test]
async fn post_step_does_not_control_a_daemon_it_did_not_start() {
    let service = MockCache::start().await;
    let store = TestStore::new();
    let config = store.config("unowned");
    let state_file = config.state_file.clone();
    let daemon = DaemonHandle::spawn(config, service.backend(), store.path_info())
        .await
        .unwrap();
    for env_name in ["GHA_NIX_CACHE_STATE_FILE", "STATE_state_file"] {
        let output = tokio::process::Command::new(env!("CARGO_BIN_EXE_gha-nix-cache"))
            .args(["action-stop", "--passive-cleanup", "false"])
            .env_clear()
            .env(env_name, &state_file)
            .env("RUNNER_TEMP", state_file.parent().unwrap())
            .kill_on_drop(true)
            .output()
            .await
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        control(&daemon).health().await.unwrap();
    }
    daemon.shutdown().await.unwrap();
}
