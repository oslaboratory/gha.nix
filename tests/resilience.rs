#[path = "support/mock_cache.rs"]
pub mod mock_cache;
#[path = "support/store.rs"]
pub mod store;

use std::convert::Infallible;
use std::time::Duration;

use bytes::Bytes;
use gha_nix_cache::backend::{CacheClass, UploadOutcome};
use gha_nix_cache::daemon::events::EventSourceKind;
use gha_nix_cache::daemon::{CacheMode, DaemonHandle};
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

#[tokio::test]
async fn read_mode_serves_substitutions_without_enrolling_uploads_or_sse() {
    let service = MockCache::start().await;
    let store = TestStore::new();
    let cached = store.realize(HASH_A, "cached", b"served under cache-mode read");
    let (_file, upload) = cached.upload(CacheClass::Durable);
    let backend = service.backend();
    assert!(matches!(
        backend.upload(&upload).await.unwrap(),
        UploadOutcome::Uploaded { .. }
    ));

    let mut config = store.config("read-mode");
    config.cache_mode = CacheMode::Read;
    config.passive_capture = true;
    // Bind a Determinate SSE socket to confirm read mode does not subscribe to it.
    let _sse = UnixListener::bind(&config.determinate_socket).unwrap();
    let daemon = DaemonHandle::spawn(config, backend, store.path_info())
        .await
        .unwrap();
    let control = control(&daemon);
    let status = control.status().await.unwrap();
    assert_eq!(status.cache_mode, CacheMode::Read);
    assert_eq!(status.event_source, EventSourceKind::Disabled);
    assert!(status.write_denied);

    let http = http();
    let base = daemon.base_url();
    assert_eq!(
        http.get(format!("{base}/nix-cache-info"))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        http.get(format!("{base}/{HASH_A}.narinfo"))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );
    let nar = http
        .get(format!("{base}/nar/{HASH_A}.nar.zst"))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .bytes()
        .await
        .unwrap();
    assert_eq!(zstd::decode_all(nar.as_ref()).unwrap(), cached.nar);

    let fresh = store.realize(HASH_B, "fresh", b"built locally under read mode");
    let enqueue = control.enqueue(&[fresh.path.as_str()], None).await.unwrap();
    assert_eq!(enqueue.queued, 0);
    let put = http
        .put(format!("{base}/nar/fresh.nar"))
        .bearer_auth(daemon.token())
        .body(fresh.nar.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(put.status(), StatusCode::FORBIDDEN);

    let report = control.drain(RPC_TIMEOUT).await.unwrap();
    assert!(report.drained, "{report:?}");
    assert_eq!(report.durable.uploaded, 0);
    assert_eq!(report.durable.failed, 0);
    assert_eq!(report.durable.skipped, 1);
    assert_eq!(report.passive.enqueued, 0);
    assert_eq!(report.passive.failed, 0);
    // Only the initial pre-population CreateCacheEntry should exist.
    let creates = service
        .calls()
        .into_iter()
        .filter(|call| matches!(call, Call::Rpc { name, .. } if name == "CreateCacheEntry"))
        .count();
    assert_eq!(creates, 1);
    daemon.shutdown().await.unwrap();
}

#[tokio::test]
async fn none_mode_runs_otlp_only_without_backend_or_cache_routes() {
    let otel_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let otel_addr = otel_listener.local_addr().unwrap();
    let (seen_traces_tx, seen_traces_rx) = tokio::sync::oneshot::channel();
    let seen_traces_tx = std::sync::Arc::new(std::sync::Mutex::new(Some(seen_traces_tx)));
    let collector = tokio::spawn(async move {
        while let Ok((stream, _)) = otel_listener.accept().await {
            let seen_traces_tx = std::sync::Arc::clone(&seen_traces_tx);
            tokio::spawn(async move {
                let service = service_fn(move |request: Request<Incoming>| {
                    let seen_traces_tx = std::sync::Arc::clone(&seen_traces_tx);
                    async move {
                        if request.uri().path() == "/v1/traces"
                            && let Some(tx) = seen_traces_tx.lock().unwrap().take()
                        {
                            let _ = tx.send(());
                        }
                        Ok::<_, Infallible>(Response::new(Full::new(Bytes::from_static(b"{}"))))
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), service)
                    .await;
            });
        }
    });

    let store = TestStore::new();
    let mut config = store.config("none-otel");
    config.cache_mode = CacheMode::None;
    config.passive_capture = true;
    config.otel = Some(
        gha_nix_cache::otel::OtelConfig::new(
            &format!("http://{otel_addr}"),
            None,
            None,
            "test",
            "ci",
            1.0,
        )
        .unwrap(),
    );
    let daemon = DaemonHandle::spawn(config, None, store.path_info())
        .await
        .unwrap();
    let control = control(&daemon);
    let status = control.status().await.unwrap();
    assert_eq!(status.cache_mode, CacheMode::None);
    assert_eq!(status.event_source, EventSourceKind::Disabled);
    assert!(status.write_denied);

    let http = http();
    let base = daemon.base_url();
    assert_eq!(
        http.get(format!("{base}/nix-cache-info"))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        http.get(format!("{base}/{HASH_A}.narinfo"))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        http.put(format!("{base}/nar/none.nar"))
            .bearer_auth(daemon.token())
            .body(Bytes::from_static(b"data"))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );
    let trace_reply = http
        .post(format!("{base}/v1/traces"))
        .header("content-type", "application/json")
        .body(r#"{"resourceSpans":[]}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(trace_reply.status(), StatusCode::OK);
    timeout(RPC_TIMEOUT, seen_traces_rx).await.unwrap().unwrap();
    daemon.shutdown().await.unwrap();
    collector.abort();
}

#[tokio::test]
async fn permission_denied_on_create_latches_read_only_and_skips_subsequent_uploads() {
    let service = MockCache::start().await;
    service.deny_all_creates_permission_denied();
    let store = TestStore::new();
    let a = store.realize(HASH_A, "first-denied", b"first built path");
    let b = store.realize(HASH_B, "second-skipped", b"second built path");
    let mut config = store.config("write-denied-latch");
    config.upload_jobs = 1;
    config.passive_capture = true;
    let daemon = DaemonHandle::spawn(config, service.backend(), store.path_info())
        .await
        .unwrap();
    let control = control(&daemon);

    assert_eq!(
        control
            .enqueue(&[a.path.as_str()], None)
            .await
            .unwrap()
            .queued,
        1
    );
    let first = control.drain(RPC_TIMEOUT).await.unwrap();
    assert!(first.drained, "{first:?}");
    assert!(first.write_denied);
    assert_eq!(first.durable.skipped, 1);
    assert_eq!(first.durable.failed, 0);
    assert_eq!(first.passive.enqueued, 0);

    // Subsequent enqueue is rejected before spooling or contacting CacheService.
    assert_eq!(
        control
            .enqueue(&[b.path.as_str()], None)
            .await
            .unwrap()
            .queued,
        0
    );
    let second = control.drain(RPC_TIMEOUT).await.unwrap();
    assert!(second.drained, "{second:?}");
    assert!(second.write_denied);
    assert_eq!(second.durable.skipped, 2);
    assert_eq!(second.durable.failed, 0);
    assert_eq!(second.passive.enqueued, 0);
    let creates = service
        .calls()
        .into_iter()
        .filter(|call| matches!(call, Call::Rpc { name, .. } if name == "CreateCacheEntry"))
        .count();
    assert_eq!(creates, 1);
    daemon.shutdown().await.unwrap();
}

#[tokio::test]
async fn permission_denied_on_lookup_latches_read_denied_as_cache_miss() {
    let service = MockCache::start().await;
    service.deny_all_lookups_permission_denied();
    let store = TestStore::new();
    let daemon = DaemonHandle::spawn(
        store.config("read-denied-latch"),
        service.backend(),
        store.path_info(),
    )
    .await
    .unwrap();
    let http = http();
    let base = daemon.base_url();
    for hash in [HASH_A, HASH_B] {
        assert_eq!(
            http.get(format!("{base}/{hash}.narinfo"))
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::NOT_FOUND
        );
    }
    let lookups = service
        .calls()
        .into_iter()
        .filter(|call| matches!(call, Call::Rpc { name, .. } if name == "GetCacheEntryDownloadURL"))
        .count();
    assert_eq!(lookups, 1);
    daemon.shutdown().await.unwrap();
}
