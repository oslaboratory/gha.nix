//! End-to-end: enqueue a real store path, drain, then serve it back to a
//! cold daemon instance through the same mock cache service.
//!
//! Requires `nix` on PATH (skips with a message otherwise, mirroring the
//! crates/nar golden test). The mock below is a trimmed copy of
//! `crates/backend/tests/mock_service.rs` (duplication acceptable in tests):
//! the three twirp RPCs plus the Block Blob subset, no wire-shape
//! assertions.

use std::collections::HashMap;
use std::collections::hash_map::Entry;
use std::convert::Infallible;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};

use parking_lot::Mutex;

use http_body_util::{BodyExt, Full};
use hyper::body::{Bytes, Incoming};
use hyper::service::service_fn;
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use sha2::{Digest, Sha256};

use gha_nix_cache::backend::{CacheEntryClient, RunnerEnv};
use gha_nix_cache::daemon::config::DaemonConfig;
use gha_nix_cache::daemon::{Daemon, pipeline, server};
use gha_nix_cache::nar::{NarInfo, StorePath, nix_base32_decode};

// --- minimal mock cache service ---------------------------------------

#[derive(Clone, Debug)]
enum EntryState {
    Reserved { blob: String },
    Finalized { blob: String },
}

#[derive(Debug, PartialEq, Eq)]
struct DownloadRequest {
    generation: Option<u32>,
    range: Option<String>,
    auth: bool,
}

#[derive(Default)]
struct Downloads {
    generation: u32,
    deny_nar: bool,
    retire_after_probe: bool,
    lookups: usize,
    requests: Vec<DownloadRequest>,
}

struct MockState {
    addr: SocketAddr,
    entries: Mutex<HashMap<(String, String), EntryState>>,
    blobs: Mutex<HashMap<String, Vec<u8>>>,
    blocks: Mutex<HashMap<String, HashMap<String, Vec<u8>>>>,
    counter: AtomicU32,
    downloads: Mutex<Downloads>,
}

const RPC_BASE: &str = "/twirp/github.actions.results.api.v1.CacheService/";

fn json_response(status: StatusCode, body: &serde_json::Value) -> Response<Full<Bytes>> {
    Response::builder()
        .status(status)
        .header("Content-Type", "application/json")
        .body(Full::new(Bytes::from(body.to_string())))
        .unwrap()
}

fn empty_response(status: StatusCode) -> Response<Full<Bytes>> {
    Response::builder()
        .status(status)
        .body(Full::new(Bytes::new()))
        .unwrap()
}

fn percent_decode(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let hex = std::str::from_utf8(&bytes[i + 1..i + 3]).unwrap();
            out.push(u8::from_str_radix(hex, 16).unwrap());
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).unwrap()
}

fn query_params(query: &str) -> HashMap<String, String> {
    query
        .split('&')
        .filter(|kv| !kv.is_empty())
        .map(|kv| match kv.split_once('=') {
            Some((k, v)) => (k.to_owned(), percent_decode(v)),
            None => (kv.to_owned(), String::new()),
        })
        .collect()
}

fn parse_range(header: &str, len: u64) -> (u64, u64) {
    let spec = header.strip_prefix("bytes=").unwrap();
    let (start, end) = spec.split_once('-').unwrap();
    let start: u64 = start.parse().unwrap();
    let end: u64 = match end {
        "" => len,
        e => e.parse::<u64>().unwrap() + 1,
    };
    (start.min(len), end.min(len))
}

fn extract_latest_ids(xml: &str) -> Vec<String> {
    let mut ids = Vec::new();
    let mut rest = xml;
    while let Some(open) = rest.find("<Latest>") {
        let tail = &rest[open + "<Latest>".len()..];
        let close = tail.find("</Latest>").expect("unterminated Latest");
        ids.push(tail[..close].to_owned());
        rest = &tail[close + "</Latest>".len()..];
    }
    ids
}

fn handle_rpc(state: &MockState, rpc: &str, body: &[u8]) -> Response<Full<Bytes>> {
    let req_json: serde_json::Value = serde_json::from_slice(body).unwrap();
    let key = req_json["key"].as_str().unwrap_or_default().to_owned();
    let version = req_json["version"].as_str().unwrap_or_default().to_owned();
    let id = (key.clone(), version);
    match rpc {
        "CreateCacheEntry" => match state.entries.lock().entry(id) {
            Entry::Occupied(_) => json_response(
                StatusCode::CONFLICT,
                &serde_json::json!({"code": "already_exists", "msg": "cache entry already exists"}),
            ),
            Entry::Vacant(slot) => {
                let n = state.counter.fetch_add(1, Ordering::SeqCst);
                let blob = format!("entry-{n}");
                slot.insert(EntryState::Reserved { blob: blob.clone() });
                json_response(
                    StatusCode::OK,
                    &serde_json::json!({
                        "ok": true,
                        "signed_upload_url": format!("http://{}/blob/{blob}?sig=MOCKSAS", state.addr),
                    }),
                )
            }
        },
        "FinalizeCacheEntryUpload" => {
            let mut entries = state.entries.lock();
            let Some(EntryState::Reserved { blob }) = entries.get(&id).cloned() else {
                return json_response(
                    StatusCode::NOT_FOUND,
                    &serde_json::json!({"code": "not_found", "msg": "no reserved entry"}),
                );
            };
            entries.insert(id, EntryState::Finalized { blob });
            json_response(
                StatusCode::OK,
                &serde_json::json!({"ok": true, "entry_id": "1"}),
            )
        }
        "GetCacheEntryDownloadURL" => {
            let entries = state.entries.lock();
            let mut downloads = state.downloads.lock();
            downloads.lookups += 1;
            match entries.get(&id) {
                Some(EntryState::Finalized { blob }) => json_response(
                    StatusCode::OK,
                    &serde_json::json!({
                        "ok": true,
                        "signed_download_url": format!(
                            "http://{}/blob/{blob}?sig=MOCKSAS-{}",
                            state.addr, downloads.generation
                        ),
                        "matched_key": key,
                    }),
                ),
                _ => json_response(StatusCode::OK, &serde_json::json!({"ok": false})),
            }
        }
        other => json_response(
            StatusCode::NOT_FOUND,
            &serde_json::json!({"code": "bad_route", "msg": format!("unknown rpc {other}")}),
        ),
    }
}

#[allow(clippy::too_many_lines)]
async fn handle(
    state: &MockState,
    req: Request<Incoming>,
) -> Result<Response<Full<Bytes>>, Infallible> {
    let path = req.uri().path().to_owned();
    let query = req.uri().query().unwrap_or("").to_owned();
    let method = req.method().clone();
    let auth = req.headers().contains_key("authorization");
    let range = req
        .headers()
        .get("range")
        .map(|v| v.to_str().unwrap().to_owned());
    let body = req.into_body().collect().await.unwrap().to_bytes();

    if let Some(rpc) = path.strip_prefix(RPC_BASE) {
        return Ok(handle_rpc(state, rpc, &body));
    }
    if let Some(name) = path.strip_prefix("/blob/") {
        let params = query_params(&query);
        return Ok(
            match (method.as_str(), params.get("comp").map(String::as_str)) {
                ("PUT", Some("block")) => {
                    let blockid = params.get("blockid").cloned().unwrap_or_default();
                    state
                        .blocks
                        .lock()
                        .entry(name.to_owned())
                        .or_default()
                        .insert(blockid, body.to_vec());
                    empty_response(StatusCode::CREATED)
                }
                ("PUT", Some("blocklist")) => {
                    let xml = String::from_utf8(body.to_vec()).unwrap();
                    let staged = state.blocks.lock().remove(name).unwrap_or_default();
                    let mut assembled = Vec::new();
                    for id in extract_latest_ids(&xml) {
                        assembled.extend_from_slice(staged.get(&id).expect("unstaged block"));
                    }
                    state.blobs.lock().insert(name.to_owned(), assembled);
                    empty_response(StatusCode::CREATED)
                }
                ("PUT", None) => {
                    state.blobs.lock().insert(name.to_owned(), body.to_vec());
                    empty_response(StatusCode::CREATED)
                }
                ("GET", _) => {
                    let generation = params
                        .get("sig")
                        .and_then(|sig| sig.strip_prefix("MOCKSAS-"))
                        .and_then(|generation| generation.parse().ok());
                    let denied = {
                        let mut downloads = state.downloads.lock();
                        downloads.requests.push(DownloadRequest {
                            generation,
                            range: range.clone(),
                            auth,
                        });
                        let denied = generation != Some(downloads.generation)
                            || (downloads.deny_nar
                                && range.as_deref().is_some_and(|range| range.ends_with('-')));
                        if !denied
                            && downloads.retire_after_probe
                            && range
                                .as_deref()
                                .is_some_and(|range| range.starts_with("bytes=0-"))
                        {
                            downloads.generation += 1;
                            downloads.retire_after_probe = false;
                        }
                        denied
                    };
                    if denied {
                        return Ok(empty_response(StatusCode::FORBIDDEN));
                    }
                    let blobs = state.blobs.lock();
                    match blobs.get(name) {
                        None => empty_response(StatusCode::NOT_FOUND),
                        Some(data) => match &range {
                            Some(r) => {
                                let (start, end) = parse_range(r, data.len() as u64);
                                let slice = data[usize::try_from(start).unwrap()
                                    ..usize::try_from(end).unwrap()]
                                    .to_vec();
                                Response::builder()
                                    .status(StatusCode::PARTIAL_CONTENT)
                                    .body(Full::new(Bytes::from(slice)))
                                    .unwrap()
                            }
                            None => Response::builder()
                                .status(StatusCode::OK)
                                .body(Full::new(Bytes::from(data.clone())))
                                .unwrap(),
                        },
                    }
                }
                _ => empty_response(StatusCode::METHOD_NOT_ALLOWED),
            },
        );
    }
    Ok(empty_response(StatusCode::NOT_FOUND))
}

async fn start_mock() -> Arc<MockState> {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let state = Arc::new(MockState {
        addr,
        entries: Mutex::new(HashMap::new()),
        blobs: Mutex::new(HashMap::new()),
        blocks: Mutex::new(HashMap::new()),
        counter: AtomicU32::new(0),
        downloads: Mutex::new(Downloads::default()),
    });
    let accept_state = state.clone();
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let conn_state = accept_state.clone();
            tokio::spawn(async move {
                let service = service_fn(move |req| {
                    let state = conn_state.clone();
                    async move { handle(&state, req).await }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), service)
                    .await;
            });
        }
    });
    state
}

/// A stub upstream cache that has nothing (404 to every request), so the
/// upstream cutoff never suppresses the test path.
async fn start_404_upstream() -> SocketAddr {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let service = service_fn(|_req: Request<Incoming>| async {
                    Ok::<_, Infallible>(empty_response(StatusCode::NOT_FOUND))
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), service)
                    .await;
            });
        }
    });
    addr
}

/// A stub upstream cache that has everything (200 to every request), for
/// exercising the cutoff without touching `nix` or encoding a NAR.
async fn start_200_upstream() -> SocketAddr {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let service = service_fn(|_req: Request<Incoming>| async {
                    Ok::<_, Infallible>(empty_response(StatusCode::OK))
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), service)
                    .await;
            });
        }
    });
    addr
}

// --- daemon harness ----------------------------------------------------

struct RunningDaemon {
    daemon: Arc<Daemon>,
    addr: SocketAddr,
    _shutdown: tokio::sync::watch::Sender<bool>,
}

async fn start_daemon(mock: &MockState, upstream: SocketAddr, tempdir: &Path) -> RunningDaemon {
    let env = RunnerEnv {
        token: "test-runtime-token".to_owned(),
        results_url: format!("http://{}/", mock.addr),
    };
    let client = CacheEntryClient::new(&env).unwrap();
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock after epoch")
        .as_nanos();
    let config = DaemonConfig {
        state_file: tempdir.join(format!("state-{nanos}.json")),
        spool_dir: Some(tempdir.join(format!("spool-{nanos}"))),
        upstream: format!("http://{upstream}"),
        ..DaemonConfig::default()
    };
    let (daemon, queue_rx) = Daemon::new(config, client).unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    tokio::spawn(pipeline::run(Arc::clone(&daemon), queue_rx));
    tokio::spawn(server::serve(Arc::clone(&daemon), listener, shutdown_rx));
    RunningDaemon {
        daemon,
        addr,
        _shutdown: shutdown_tx,
    }
}

fn nix_binary() -> Option<PathBuf> {
    std::env::split_paths(&std::env::var_os("PATH")?)
        .map(|dir| dir.join("nix"))
        .find(|candidate| candidate.is_file())
}

/// Resolve a real store path from the dev shell's own closure: the store
/// path containing the `nix` binary on PATH.
fn devshell_store_path() -> Option<StorePath> {
    let real = std::fs::canonicalize(nix_binary()?).ok()?;
    let mut components = real.components();
    // /nix/store/<hash>-<name>/...
    let store_path: PathBuf = components.by_ref().take(4).collect();
    StorePath::parse(store_path.to_str()?).ok()
}

/// Contract surface basics: `/nix-cache-info`, `/healthz`, and bearer auth
/// on `/api/enqueue`.
async fn assert_contract_surface(http: &reqwest::Client, base: &str) {
    let info = http
        .get(format!("{base}/nix-cache-info"))
        .send()
        .await
        .unwrap();
    assert_eq!(info.status().as_u16(), 200);
    assert_eq!(
        info.text().await.unwrap(),
        "StoreDir: /nix/store\nWantMassQuery: 1\nPriority: 10\n"
    );
    let health = http.get(format!("{base}/healthz")).send().await.unwrap();
    assert_eq!(health.status().as_u16(), 200);
    assert_eq!(health.text().await.unwrap(), "ok");

    // Bearer auth is enforced.
    let unauthorized = http
        .post(format!("{base}/api/enqueue"))
        .body(r#"{"out_paths":[]}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(unauthorized.status().as_u16(), 401);
    let metrics_unauthorized = http
        .get(format!("{base}/api/metrics"))
        .send()
        .await
        .unwrap();
    assert_eq!(metrics_unauthorized.status().as_u16(), 401);
}

/// Cold-instance read side against `cold_base`: narinfo shape, NAR bytes
/// (zstd frame, sizes, digest), HEAD parity, and a clean 404 miss.
async fn assert_cold_serve(http: &reqwest::Client, cold_base: &str, store_path: &StorePath) {
    let hash = store_path.hash_part();
    let narinfo_text = {
        let resp = http
            .get(format!("{cold_base}/{hash}.narinfo"))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status().as_u16(), 200);
        resp.text().await.unwrap()
    };
    let narinfo = NarInfo::parse(&narinfo_text).unwrap();
    assert_eq!(narinfo.store_path, store_path.as_str());
    assert_eq!(narinfo.compression, "zstd");
    assert_eq!(narinfo.url, format!("nar/{hash}.nar.zst"));

    let nar_zstd = {
        let resp = http
            .get(format!("{cold_base}/nar/{hash}.nar.zst"))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status().as_u16(), 200);
        resp.bytes().await.unwrap()
    };
    assert_eq!(nar_zstd.len() as u64, narinfo.file_size.unwrap());

    let raw_nar = zstd::decode_all(nar_zstd.as_ref()).unwrap();
    assert_eq!(raw_nar.len() as u64, narinfo.nar_size);
    let expected_digest = nix_base32_decode(
        narinfo
            .nar_hash
            .strip_prefix("sha256:")
            .expect("sha256 NarHash"),
    )
    .unwrap();
    assert_eq!(
        Sha256::digest(&raw_nar).as_slice(),
        expected_digest.as_slice()
    );

    // HEAD parity on the narinfo route.
    let head = http
        .head(format!("{cold_base}/{hash}.narinfo"))
        .send()
        .await
        .unwrap();
    assert_eq!(head.status().as_u16(), 200);

    // Unknown hash is a 404, not an error.
    let miss = http
        .get(format!("{cold_base}/{}.narinfo", "z".repeat(32)))
        .send()
        .await
        .unwrap();
    assert_eq!(miss.status().as_u16(), 404);
}

/// Post-drain daemon metrics: the upload became durable, the warm narinfo
/// GET counted as a hit, and twirp calls covered lookup + upload.
async fn assert_run_metrics(http: &reqwest::Client, base: &str, token: &str) {
    let metrics: serde_json::Value = serde_json::from_str(
        &http
            .get(format!("{base}/api/metrics"))
            .bearer_auth(token)
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap(),
    )
    .unwrap();
    assert!(
        metrics["uptime_ms"].as_u64().is_some(),
        "metrics: {metrics}"
    );
    for (pointer, floor) in [
        ("/upload/uploaded", 1),
        ("/upload/bytes_compressed", 1),
        ("/serve/narinfo/hits", 1),
        ("/twirp/calls", 2),
    ] {
        let got = metrics.pointer(pointer).and_then(serde_json::Value::as_u64);
        assert!(
            got.is_some_and(|v| v >= floor),
            "{pointer} < {floor}: {metrics}"
        );
    }
    assert_eq!(
        metrics["hook"]["invocations"].as_u64(),
        Some(1),
        "unauthorized probes must not count: {metrics}"
    );
    assert!(
        metrics["upload"]["durable_ms"]["max"].as_f64().unwrap() >= 1.0,
        "metrics: {metrics}"
    );
}

// --- the test ----------------------------------------------------------

#[tokio::test(flavor = "multi_thread")]
async fn enqueue_drain_and_cold_serve_roundtrip() {
    let Some(store_path) = devshell_store_path() else {
        eprintln!("SKIP: no nix binary under /nix/store on PATH; e2e needs a real store path");
        return;
    };
    // The pipeline shells out to `nix path-info`.
    if !std::process::Command::new("nix")
        .args([
            "--extra-experimental-features",
            "nix-command",
            "path-info",
            store_path.as_str(),
        ])
        .output()
        .is_ok_and(|o| o.status.success())
    {
        eprintln!("SKIP: `nix path-info {}` unavailable", store_path.as_str());
        return;
    }

    let mock = start_mock().await;
    let upstream = start_404_upstream().await;
    let tempdir = std::env::temp_dir().join(format!("gha-nix-cache-e2e-{}", std::process::id()));
    std::fs::create_dir_all(&tempdir).unwrap();

    let warm = start_daemon(&mock, upstream, &tempdir).await;
    let http = reqwest::Client::new();
    let base = format!("http://{}", warm.addr);

    // Contract surface basics.
    assert_contract_surface(&http, &base).await;

    // Enqueue the real path. (reqwest is built without its `json` feature
    // here -- raw bodies + serde_json keep the dependency surface fixed.)
    let enqueue_body = serde_json::json!({
        "out_paths": [store_path.as_str()],
        "drv_path": "",
    })
    .to_string();
    let accepted = http
        .post(format!("{base}/api/enqueue"))
        .bearer_auth(&warm.daemon.token)
        .body(enqueue_body)
        .send()
        .await
        .unwrap();
    assert_eq!(accepted.status().as_u16(), 202);

    // Drain and check the report.
    let report_text = http
        .post(format!("{base}/api/drain"))
        .bearer_auth(&warm.daemon.token)
        .body(r#"{"deadline_secs": 300}"#)
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    let report: serde_json::Value = serde_json::from_str(&report_text).unwrap();
    assert!(
        report["uploaded"].as_u64().unwrap() >= 1,
        "report: {report}"
    );
    assert_eq!(report["failed"].as_u64().unwrap(), 0, "report: {report}");
    assert_eq!(report["pending"].as_u64().unwrap(), 0, "report: {report}");
    assert_eq!(
        report["passive"]["failed"].as_u64(),
        Some(0),
        "report: {report}"
    );
    assert_eq!(
        report["passive"]["pending"].as_u64(),
        Some(0),
        "report: {report}"
    );
    assert_eq!(
        report["hook_failures"].as_u64().unwrap(),
        0,
        "report: {report}"
    );

    // Warm daemon serves the narinfo locally.
    let hash = store_path.hash_part();
    let warm_narinfo = http
        .get(format!("{base}/{hash}.narinfo"))
        .send()
        .await
        .unwrap();
    assert_eq!(warm_narinfo.status().as_u16(), 200);

    // Metrics reflect the run: the upload became durable and the warm
    // narinfo GET above counted as a hit.
    assert_run_metrics(&http, &base, &warm.daemon.token).await;

    // Cold daemon instance against the same mock: everything must come
    // from the cache service, not process state.
    let cold = start_daemon(&mock, upstream, &tempdir).await;
    let cold_base = format!("http://{}", cold.addr);

    assert_cold_serve(&http, &cold_base, &store_path).await;

    let _ = std::fs::remove_dir_all(&tempdir);
}

/// POST /api/drain with a generous deadline and decode the report.
async fn drain_report(http: &reqwest::Client, base: &str, token: &str) -> serde_json::Value {
    let text = http
        .post(format!("{base}/api/drain"))
        .bearer_auth(token)
        .body(r#"{"deadline_secs": 60}"#)
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    serde_json::from_str(&text).unwrap()
}

/// The passive ledger must settle to zero failures and zero pending work.
fn assert_no_passive_leftovers(report: &serde_json::Value) {
    for field in ["failed", "pending"] {
        assert_eq!(
            report["passive"][field].as_u64(),
            Some(0),
            "passive {field}: {report}"
        );
    }
}

/// The plain `nix copy --to http://...` route: PUT the NAR (uncompressed),
/// PUT the narinfo, and the daemon recompresses, verifies, uploads, and
/// serves the adjusted entry back -- including to a cold instance.
#[tokio::test(flavor = "multi_thread")]
async fn nix_copy_put_flow_recompresses_and_uploads() {
    let mock = start_mock().await;
    let upstream = start_404_upstream().await;
    let tempdir =
        std::env::temp_dir().join(format!("gha-nix-cache-e2e-put-{}", std::process::id()));
    std::fs::create_dir_all(&tempdir).unwrap();

    let warm = start_daemon(&mock, upstream, &tempdir).await;
    let http = reqwest::Client::new();
    let base = format!("http://{}", warm.addr);

    // A synthetic NAR (prepared uploads bypass `nix path-info`, so the
    // store path does not need to exist locally).
    let tree = tempdir.join("put-tree");
    std::fs::create_dir_all(&tree).unwrap();
    std::fs::write(
        tree.join("payload.txt"),
        b"copied through the PUT protocol\n",
    )
    .unwrap();
    let mut raw_nar = Vec::new();
    let nar_size = gha_nix_cache::nar::nar_encode(&tree, &mut raw_nar).unwrap();
    let nar_hash = gha_nix_cache::nar::nix_base32_encode(&Sha256::digest(&raw_nar));

    let hash = "cccccccccccccccccccccccccccccccc";
    let narinfo = NarInfo {
        store_path: format!("/nix/store/{hash}-put-test"),
        url: "nar/client-chosen-name.nar".to_owned(),
        compression: "none".to_owned(),
        file_hash: None,
        file_size: None,
        nar_hash: format!("sha256:{nar_hash}"),
        nar_size,
        references: vec![],
        deriver: None,
        sigs: vec![],
        ca: None,
    };

    // Unsupported compression suffix on the NAR route is refused up front.
    let refused = http
        .put(format!("{base}/nar/whatever.nar.xz"))
        .body("irrelevant")
        .send()
        .await
        .unwrap();
    assert_eq!(refused.status().as_u16(), 409);

    // narinfo before its NAR is a 409, not a corrupt entry.
    let early = http
        .put(format!("{base}/{hash}.narinfo"))
        .body(narinfo.to_string())
        .send()
        .await
        .unwrap();
    assert_eq!(early.status().as_u16(), 409);

    // NAR first (nix upload order), then the narinfo.
    let put_nar = http
        .put(format!("{base}/nar/client-chosen-name.nar"))
        .body(raw_nar.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(put_nar.status().as_u16(), 201);
    let put_narinfo = http
        .put(format!("{base}/{hash}.narinfo"))
        .body(narinfo.to_string())
        .send()
        .await
        .unwrap();
    assert_eq!(put_narinfo.status().as_u16(), 201);

    // Immediately GET-able (nix checks references before dependent PUTs).
    let served = http
        .get(format!("{base}/{hash}.narinfo"))
        .send()
        .await
        .unwrap();
    assert_eq!(served.status().as_u16(), 200);
    let adjusted = NarInfo::parse(&served.text().await.unwrap()).unwrap();
    assert_eq!(adjusted.compression, "zstd");
    assert_eq!(adjusted.url, format!("nar/{hash}.nar.zst"));
    assert_eq!(adjusted.nar_size, nar_size);

    let report = drain_report(&http, &base, &warm.daemon.token).await;
    assert_eq!(report["uploaded"].as_u64().unwrap(), 1, "report: {report}");
    assert_eq!(report["failed"].as_u64().unwrap(), 0, "report: {report}");
    assert_no_passive_leftovers(&report);

    // Cold instance: entry round-trips from the mock service.
    let cold = start_daemon(&mock, upstream, &tempdir).await;
    let cold_base = format!("http://{}", cold.addr);
    let nar_resp = http
        .get(format!("{cold_base}/nar/{hash}.nar.zst"))
        .send()
        .await
        .unwrap();
    assert_eq!(nar_resp.status().as_u16(), 200);
    let round_tripped = zstd::decode_all(nar_resp.bytes().await.unwrap().as_ref()).unwrap();
    assert_eq!(round_tripped, raw_nar);

    let _ = std::fs::remove_dir_all(&tempdir);
}

/// Paths the upstream cache already serves are still uploaded locally: this
/// repository cache is a locality layer, and a cold daemon must prefer its
/// local copy over redirecting the request to the upstream substituter.
#[tokio::test(flavor = "multi_thread")]
async fn upstream_paths_are_uploaded_and_served_locally() {
    let mock = start_mock().await;
    let upstream = start_200_upstream().await;
    let tempdir =
        std::env::temp_dir().join(format!("gha-nix-cache-e2e-locality-{}", std::process::id()));
    std::fs::create_dir_all(&tempdir).unwrap();

    let Some(nix) = std::env::var_os("PATH")
        .into_iter()
        .flat_map(|paths| std::env::split_paths(&paths).collect::<Vec<_>>())
        .map(|path| path.join("nix"))
        .find(|path| path.is_file())
        .and_then(|path| path.canonicalize().ok())
    else {
        eprintln!("skipping upstream locality test: nix is not on PATH");
        return;
    };
    let Some(store_component) = nix
        .components()
        .map(std::path::Component::as_os_str)
        .find(|component| component.as_encoded_bytes().len() > 33)
        .and_then(|component| component.to_str())
        .filter(|component| component.as_bytes().get(32) == Some(&b'-'))
    else {
        eprintln!("skipping upstream locality test: nix is not in /nix/store");
        return;
    };
    let store_path = format!("/nix/store/{store_component}");
    StorePath::parse(&store_path).unwrap();

    let warm = start_daemon(&mock, upstream, &tempdir).await;
    let http = reqwest::Client::new();
    let base = format!("http://{}", warm.addr);
    let enqueue_body = serde_json::json!({
        "out_paths": [store_path],
        "drv_path": "",
    })
    .to_string();
    let accepted = http
        .post(format!("{base}/api/enqueue"))
        .bearer_auth(&warm.daemon.token)
        .body(enqueue_body)
        .send()
        .await
        .unwrap();
    assert_eq!(accepted.status().as_u16(), 202);

    let report = drain_report(&http, &base, &warm.daemon.token).await;
    assert_eq!(report["uploaded"].as_u64(), Some(1), "report: {report}");
    assert_eq!(report["failed"].as_u64(), Some(0), "report: {report}");
    assert_eq!(report["pending"].as_u64(), Some(0), "report: {report}");

    let hash = store_component.split_once('-').unwrap().0;
    let cold = start_daemon(&mock, upstream, &tempdir).await;
    let served = http
        .get(format!("http://{}/{hash}.narinfo", cold.addr))
        .send()
        .await
        .unwrap();
    assert_eq!(served.status().as_u16(), 200);

    let _ = std::fs::remove_dir_all(&tempdir);
}

async fn upload_download_fixture(mock: &MockState, tempdir: &Path) -> (NarInfo, Vec<u8>) {
    let tree = tempdir.join("tree");
    std::fs::create_dir_all(&tree).unwrap();
    std::fs::write(
        tree.join("payload"),
        b"request-scoped download capability\n",
    )
    .unwrap();
    let mut raw_nar = Vec::new();
    let nar_size = gha_nix_cache::nar::nar_encode(&tree, &mut raw_nar).unwrap();
    let nar_zstd = zstd::encode_all(raw_nar.as_slice(), 3).unwrap();
    let hash = "dddddddddddddddddddddddddddddddd";
    let narinfo = NarInfo {
        store_path: format!("/nix/store/{hash}-download-capability"),
        url: format!("nar/{hash}.nar.zst"),
        compression: "zstd".to_owned(),
        file_hash: Some(format!(
            "sha256:{}",
            gha_nix_cache::nar::nix_base32_encode(&Sha256::digest(&nar_zstd))
        )),
        file_size: Some(nar_zstd.len() as u64),
        nar_hash: format!(
            "sha256:{}",
            gha_nix_cache::nar::nix_base32_encode(&Sha256::digest(&raw_nar))
        ),
        nar_size,
        references: vec![],
        deriver: None,
        sigs: vec![],
        ca: None,
    };
    let client = CacheEntryClient::new(&RunnerEnv {
        token: "test-runtime-token".to_owned(),
        results_url: format!("http://{}/", mock.addr),
    })
    .unwrap();
    assert_eq!(
        client
            .upload(
                gha_nix_cache::backend::CacheClass::Durable,
                hash,
                &narinfo,
                nar_zstd.as_slice(),
                nar_zstd.len() as u64,
            )
            .await
            .unwrap(),
        gha_nix_cache::backend::UploadOutcome::Uploaded
    );
    (narinfo, nar_zstd)
}

fn assert_rotated_downloads(mock: &MockState, narinfo: &NarInfo) {
    let nar_offset = gha_nix_cache::backend::write_packed_header(narinfo).len();
    let downloads = mock.downloads.lock();
    assert_eq!(downloads.lookups, 2);
    assert_eq!(
        downloads.requests,
        vec![
            DownloadRequest {
                generation: Some(0),
                range: Some("bytes=0-65535".to_owned()),
                auth: false,
            },
            DownloadRequest {
                generation: Some(1),
                range: Some("bytes=0-65535".to_owned()),
                auth: false,
            },
            DownloadRequest {
                generation: Some(1),
                range: Some(format!("bytes={nar_offset}-")),
                auth: false,
            },
        ]
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn nar_download_renews_capability_after_narinfo() {
    let mock = start_mock().await;
    let upstream = start_404_upstream().await;
    let tempdir = std::env::temp_dir().join(format!(
        "gha-nix-cache-e2e-capability-{}",
        std::process::id()
    ));
    let (narinfo, nar_zstd) = upload_download_fixture(&mock, &tempdir).await;
    let daemon = start_daemon(&mock, upstream, &tempdir).await;
    let base = format!("http://{}", daemon.addr);
    let hash = "dddddddddddddddddddddddddddddddd";
    let http = reqwest::Client::new();
    let metadata = http
        .get(format!("{base}/{hash}.narinfo"))
        .send()
        .await
        .unwrap();
    assert_eq!(metadata.status(), StatusCode::OK);
    assert_eq!(metadata.text().await.unwrap(), narinfo.to_string());

    mock.downloads.lock().generation = 1;
    let response = http
        .get(format!("{base}/{}", narinfo.url))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.content_length(), narinfo.file_size);
    assert_eq!(response.bytes().await.unwrap().as_ref(), nar_zstd);
    assert_rotated_downloads(&mock, &narinfo);
    std::fs::remove_dir_all(tempdir).unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn fresh_capability_denial_remains_an_error_without_retry() {
    let mock = start_mock().await;
    let upstream = start_200_upstream().await;
    let tempdir = std::env::temp_dir().join(format!(
        "gha-nix-cache-e2e-capability-denied-{}",
        std::process::id()
    ));
    let (narinfo, _) = upload_download_fixture(&mock, &tempdir).await;
    let daemon = start_daemon(&mock, upstream, &tempdir).await;
    let base = format!("http://{}", daemon.addr);
    let hash = "dddddddddddddddddddddddddddddddd";
    let http = reqwest::Client::new();
    let metadata = http
        .get(format!("{base}/{hash}.narinfo"))
        .send()
        .await
        .unwrap();
    assert_eq!(metadata.status(), StatusCode::OK);
    assert_eq!(metadata.text().await.unwrap(), narinfo.to_string());

    {
        let mut downloads = mock.downloads.lock();
        downloads.generation = 1;
        downloads.deny_nar = true;
    }
    let response = http
        .get(format!("{base}/{}", narinfo.url))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::BAD_GATEWAY);
    assert_eq!(
        response.text().await.unwrap(),
        "nar stream failed: blob get blob failed with status 403\n"
    );
    assert_rotated_downloads(&mock, &narinfo);
    std::fs::remove_dir_all(tempdir).unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn nix_copy_renews_capability_after_narinfo() {
    let Some(nix) = nix_binary() else {
        eprintln!("SKIP: nix is not on PATH; real download consumer needs Nix");
        return;
    };
    let mock = start_mock().await;
    let upstream = start_404_upstream().await;
    let tempdir = std::env::temp_dir().join(format!(
        "gha-nix-cache-e2e-capability-copy-{}",
        std::process::id()
    ));
    let (narinfo, _) = upload_download_fixture(&mock, &tempdir).await;
    let daemon = start_daemon(&mock, upstream, &tempdir).await;
    let base = format!("http://{}", daemon.addr);
    mock.downloads.lock().retire_after_probe = true;

    let destination = tempdir.join("destination");
    let copied = tokio::process::Command::new(&nix)
        .env("XDG_CACHE_HOME", tempdir.join("cache"))
        .args(["--extra-experimental-features", "nix-command", "copy"])
        .arg("--from")
        .arg(&base)
        .arg("--to")
        .arg(&destination)
        .arg("--no-check-sigs")
        .arg(&narinfo.store_path)
        .output()
        .await
        .unwrap();
    assert!(
        copied.status.success(),
        "nix copy failed: {}",
        String::from_utf8_lossy(&copied.stderr)
    );
    let restored = destination
        .join(narinfo.store_path.strip_prefix('/').unwrap())
        .join("payload");
    assert_eq!(
        std::fs::read(restored).unwrap(),
        b"request-scoped download capability\n"
    );
    {
        let downloads = mock.downloads.lock();
        assert!(downloads.lookups >= 2);
        assert!(
            downloads.requests[1..]
                .iter()
                .all(|request| { request.generation == Some(1) && !request.auth })
        );
        assert!(downloads.requests.iter().any(|request| {
            request
                .range
                .as_deref()
                .is_some_and(|range| range.ends_with('-'))
        }));
    }
    let deleted = tokio::process::Command::new(&nix)
        .args([
            "--extra-experimental-features",
            "nix-command",
            "store",
            "delete",
            "--store",
        ])
        .arg(&destination)
        .arg(&narinfo.store_path)
        .output()
        .await
        .unwrap();
    assert!(
        deleted.status.success(),
        "nix store delete failed: {}",
        String::from_utf8_lossy(&deleted.stderr)
    );
    std::fs::remove_dir_all(tempdir).unwrap();
}
