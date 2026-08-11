//! `gha-cache selftest`: exercise the encode -> compress -> hash -> serve
//! pipeline in one process, with no network and no GHA credentials.
//!
//! This is the binary's PGO training workload (declared in
//! `[[package.metadata.pgo.gha-cache.runs]]`, crates/cli/Cargo.toml), so it
//! must walk the same hot paths production traffic does: NAR encoding,
//! zstd (re)compression, sha256 digesting, the hyper server surface, and
//! the backend twirp/blob client -- all against an in-process mock of the
//! GHA cache service. Every step is verified and any mismatch is a hard
//! error, so a broken workload fails the build that runs it. Like [`crate::run`],
//! this is a binary entry-point boundary, hence `anyhow` here.

use std::collections::HashMap;
use std::convert::Infallible;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};

use anyhow::{Context as _, ensure};
use http_body_util::{BodyExt as _, Full};
use hyper::body::{Bytes, Incoming};
use hyper::service::service_fn;
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use sha2::{Digest as _, Sha256};

use gha_cache_backend::{CacheEntryClient, RunnerEnv};
use gha_cache_nar::{NarInfo, nar_encode, nix_base32_decode, nix_base32_encode};

use crate::config::DaemonConfig;
use crate::{Daemon, pipeline, server};

/// Incompressible fixture payload size: large enough that zstd and sha256
/// dominate the profile the way real NARs do.
const RANDOM_BYTES: usize = 8 * 1024 * 1024;

/// Compressible fixture payload size (repetitive text; the zstd fast path).
const TEXT_BYTES: usize = 4 * 1024 * 1024;

// --- in-process mock of the GHA cache service --------------------------
//
// The three twirp RPCs plus the single-shot Block Blob PUT and ranged GET
// (the selftest payload is far below the 128 MiB block threshold; a block
// upload attempt is answered 400 so a routing regression fails loudly).

const RPC_BASE: &str = "/twirp/github.actions.results.api.v1.CacheService/";

struct MockCache {
    addr: SocketAddr,
    /// (key, version) -> (blob name, finalized).
    entries: Mutex<HashMap<(String, String), (String, bool)>>,
    blobs: Mutex<HashMap<String, Vec<u8>>>,
    counter: AtomicU32,
}

fn json_response(status: StatusCode, body: &serde_json::Value) -> Response<Full<Bytes>> {
    Response::builder()
        .status(status)
        .header("content-type", "application/json")
        .body(Full::new(Bytes::from(body.to_string())))
        .expect("static response")
}

fn empty_response(status: StatusCode) -> Response<Full<Bytes>> {
    Response::builder()
        .status(status)
        .body(Full::new(Bytes::new()))
        .expect("static response")
}

fn handle_rpc(state: &MockCache, rpc: &str, body: &[u8]) -> Response<Full<Bytes>> {
    let Ok(req_json) = serde_json::from_slice::<serde_json::Value>(body) else {
        return json_response(
            StatusCode::BAD_REQUEST,
            &serde_json::json!({"code": "malformed", "msg": "bad json"}),
        );
    };
    let key = req_json["key"].as_str().unwrap_or_default().to_owned();
    let version = req_json["version"].as_str().unwrap_or_default().to_owned();
    let id = (key.clone(), version);
    let mut entries = state.entries.lock().expect("mock entries lock");
    match rpc {
        "CreateCacheEntry" => {
            if entries.contains_key(&id) {
                return json_response(
                    StatusCode::CONFLICT,
                    &serde_json::json!({"code": "already_exists", "msg": "entry exists"}),
                );
            }
            let n = state.counter.fetch_add(1, Ordering::SeqCst);
            let blob = format!("entry-{n}");
            let url = format!("http://{}/blob/{blob}?sig=MOCKSAS", state.addr);
            entries.insert(id, (blob, false));
            json_response(
                StatusCode::OK,
                &serde_json::json!({"ok": true, "signed_upload_url": url}),
            )
        }
        "FinalizeCacheEntryUpload" => match entries.get_mut(&id) {
            Some((_, finalized @ false)) => {
                *finalized = true;
                json_response(
                    StatusCode::OK,
                    &serde_json::json!({"ok": true, "entry_id": "1"}),
                )
            }
            _ => json_response(
                StatusCode::NOT_FOUND,
                &serde_json::json!({"code": "not_found", "msg": "no reserved entry"}),
            ),
        },
        "GetCacheEntryDownloadURL" => match entries.get(&id) {
            Some((blob, true)) => {
                let url = format!("http://{}/blob/{blob}?sig=MOCKSAS", state.addr);
                json_response(
                    StatusCode::OK,
                    &serde_json::json!({
                        "ok": true,
                        "signed_download_url": url,
                        "matched_key": key,
                    }),
                )
            }
            _ => json_response(StatusCode::OK, &serde_json::json!({"ok": false})),
        },
        other => json_response(
            StatusCode::NOT_FOUND,
            &serde_json::json!({"code": "bad_route", "msg": format!("unknown rpc {other}")}),
        ),
    }
}

/// `bytes=a-b` (inclusive end) or `bytes=a-`; clamped to `len`.
fn parse_range(header: &str, len: u64) -> Option<(u64, u64)> {
    let (start, end) = header.strip_prefix("bytes=")?.split_once('-')?;
    let start: u64 = start.parse().ok()?;
    let end: u64 = if end.is_empty() {
        len
    } else {
        end.parse::<u64>().ok()?.saturating_add(1)
    };
    Some((start.min(len), end.min(len)))
}

async fn handle(
    state: &MockCache,
    req: Request<Incoming>,
) -> Result<Response<Full<Bytes>>, Infallible> {
    let path = req.uri().path().to_owned();
    let query = req.uri().query().unwrap_or("").to_owned();
    let method = req.method().clone();
    let range = req
        .headers()
        .get("range")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let Ok(collected) = req.into_body().collect().await else {
        return Ok(empty_response(StatusCode::BAD_REQUEST));
    };
    let body = collected.to_bytes();

    if let Some(rpc) = path.strip_prefix(RPC_BASE) {
        return Ok(handle_rpc(state, rpc, &body));
    }
    if let Some(name) = path.strip_prefix("/blob/") {
        if query.contains("comp=") {
            // Block upload path: unexpected for the selftest payload size.
            return Ok(empty_response(StatusCode::BAD_REQUEST));
        }
        return Ok(match method.as_str() {
            "PUT" => {
                state
                    .blobs
                    .lock()
                    .expect("mock blobs lock")
                    .insert(name.to_owned(), body.to_vec());
                empty_response(StatusCode::CREATED)
            }
            "GET" => {
                let blobs = state.blobs.lock().expect("mock blobs lock");
                match blobs.get(name) {
                    None => empty_response(StatusCode::NOT_FOUND),
                    Some(data) => {
                        let len = data.len() as u64;
                        match range.as_deref().and_then(|r| parse_range(r, len)) {
                            Some((start, end)) => {
                                let slice = data[usize::try_from(start).expect("range fits")
                                    ..usize::try_from(end).expect("range fits")]
                                    .to_vec();
                                Response::builder()
                                    .status(StatusCode::PARTIAL_CONTENT)
                                    .body(Full::new(Bytes::from(slice)))
                                    .expect("static response")
                            }
                            None => Response::builder()
                                .status(StatusCode::OK)
                                .body(Full::new(Bytes::from(data.clone())))
                                .expect("static response"),
                        }
                    }
                }
            }
            _ => empty_response(StatusCode::METHOD_NOT_ALLOWED),
        });
    }
    Ok(empty_response(StatusCode::NOT_FOUND))
}

async fn start_mock() -> anyhow::Result<Arc<MockCache>> {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .context("bind mock cache service")?;
    let addr = listener.local_addr().context("mock local addr")?;
    let state = Arc::new(MockCache {
        addr,
        entries: Mutex::new(HashMap::new()),
        blobs: Mutex::new(HashMap::new()),
        counter: AtomicU32::new(0),
    });
    let accept_state = Arc::clone(&state);
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let conn_state = Arc::clone(&accept_state);
            tokio::spawn(async move {
                let service = service_fn(move |req| {
                    let state = Arc::clone(&conn_state);
                    async move { handle(&state, req).await }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), service)
                    .await;
            });
        }
    });
    Ok(state)
}

/// A stub upstream cache with nothing in it (404 to everything), so the
/// upstream cutoff never leaves the process.
async fn start_404_upstream() -> anyhow::Result<SocketAddr> {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .context("bind stub upstream")?;
    let addr = listener.local_addr().context("upstream local addr")?;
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
    Ok(addr)
}

// --- fixture ------------------------------------------------------------

/// Deterministic xorshift64* byte stream (incompressible fixture data).
fn pseudo_random(len: usize, mut seed: u64) -> Vec<u8> {
    let mut out = Vec::with_capacity(len);
    while out.len() < len {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        let word = seed.wrapping_mul(0x2545_f491_4f6c_dd1d);
        let bytes = word.to_le_bytes();
        let take = bytes.len().min(len - out.len());
        out.extend_from_slice(&bytes[..take]);
    }
    out
}

/// Fixture tree covering the NAR encoder surface: nested directories,
/// regular + executable files, a symlink, an empty directory, and both
/// compressible and incompressible payloads.
fn build_fixture(root: &Path) -> anyhow::Result<()> {
    std::fs::create_dir_all(root.join("data"))?;
    std::fs::create_dir_all(root.join("bin"))?;
    std::fs::create_dir_all(root.join("empty"))?;
    std::fs::write(root.join("data/random.bin"), pseudo_random(RANDOM_BYTES, 7))?;
    let line = b"gha-cache selftest corpus line: compressible, repetitive.\n";
    let mut text = Vec::with_capacity(TEXT_BYTES);
    while text.len() < TEXT_BYTES {
        let take = line.len().min(TEXT_BYTES - text.len());
        text.extend_from_slice(&line[..take]);
    }
    std::fs::write(root.join("data/text.log"), text)?;
    std::fs::write(root.join("bin/tool"), b"#!/bin/sh\nexit 0\n")?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(
            root.join("bin/tool"),
            std::fs::Permissions::from_mode(0o755),
        )?;
        std::os::unix::fs::symlink("data/text.log", root.join("link"))?;
    }
    Ok(())
}

// --- daemon harness -----------------------------------------------------

struct RunningDaemon {
    daemon: Arc<Daemon>,
    addr: SocketAddr,
    _shutdown: tokio::sync::watch::Sender<bool>,
}

async fn start_daemon(
    mock: &MockCache,
    upstream: SocketAddr,
    tempdir: &Path,
    tag: &str,
) -> anyhow::Result<RunningDaemon> {
    let env = RunnerEnv {
        token: "selftest-runtime-token".to_owned(),
        results_url: format!("http://{}/", mock.addr),
    };
    let client = CacheEntryClient::new(&env).context("build backend client")?;
    let config = DaemonConfig {
        state_file: tempdir.join(format!("state-{tag}.json")),
        spool_dir: Some(tempdir.join(format!("spool-{tag}"))),
        upstream: format!("http://{upstream}"),
        ..DaemonConfig::default()
    };
    let (daemon, queue_rx) = Daemon::new(config, client).context("construct daemon")?;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .context("bind daemon listener")?;
    let addr = listener.local_addr().context("daemon local addr")?;
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    tokio::spawn(pipeline::run(Arc::clone(&daemon), queue_rx));
    tokio::spawn(server::serve(Arc::clone(&daemon), listener, shutdown_rx));
    Ok(RunningDaemon {
        daemon,
        addr,
        _shutdown: shutdown_tx,
    })
}

// --- the exercise -------------------------------------------------------

/// Contract surface basics: `/nix-cache-info`, `/healthz`, bearer auth.
async fn check_contract_surface(http: &reqwest::Client, base: &str) -> anyhow::Result<()> {
    let info = http.get(format!("{base}/nix-cache-info")).send().await?;
    ensure!(
        info.text().await? == "StoreDir: /nix/store\nWantMassQuery: 1\nPriority: 10\n",
        "unexpected /nix-cache-info payload"
    );
    let health = http.get(format!("{base}/healthz")).send().await?;
    ensure!(health.status().as_u16() == 200, "daemon not healthy");
    let unauthorized = http
        .post(format!("{base}/api/enqueue"))
        .body(r#"{"out_paths":[]}"#)
        .send()
        .await?;
    ensure!(
        unauthorized.status().as_u16() == 401,
        "control API accepted an unauthenticated request"
    );
    Ok(())
}

/// The `nix copy --to http://` PUT route (spool -> verify -> recompress ->
/// packed upload), then a drain that must settle everything cleanly.
async fn upload_via_put(
    http: &reqwest::Client,
    warm: &RunningDaemon,
    hash: &str,
    narinfo: &NarInfo,
    raw_nar: &[u8],
) -> anyhow::Result<()> {
    let base = format!("http://{}", warm.addr);
    let put_nar = http
        .put(format!("{base}/nar/selftest.nar"))
        .body(raw_nar.to_vec())
        .send()
        .await?;
    ensure!(
        put_nar.status().as_u16() == 201,
        "PUT nar: {}",
        put_nar.status()
    );
    let put_narinfo = http
        .put(format!("{base}/{hash}.narinfo"))
        .body(narinfo.to_string())
        .send()
        .await?;
    ensure!(
        put_narinfo.status().as_u16() == 201,
        "PUT narinfo: {}",
        put_narinfo.status()
    );

    let report_text = http
        .post(format!("{base}/api/drain"))
        .bearer_auth(&warm.daemon.token)
        .body(r#"{"deadline_secs": 120}"#)
        .send()
        .await?
        .text()
        .await?;
    let report: serde_json::Value =
        serde_json::from_str(&report_text).context("parse drain report")?;
    ensure!(
        report["uploaded"].as_u64() == Some(1)
            && report["failed"].as_u64() == Some(0)
            && report["pending"].as_u64() == Some(0),
        "drain report not clean: {report}"
    );
    Ok(())
}

async fn exercise(tempdir: &Path) -> anyhow::Result<(u64, u64)> {
    let mock = start_mock().await?;
    let upstream = start_404_upstream().await?;
    let http = reqwest::Client::new();

    // Encode + hash the fixture tree.
    let tree = tempdir.join("tree");
    build_fixture(&tree).context("build fixture tree")?;
    let mut raw_nar = Vec::new();
    let nar_size = nar_encode(&tree, &mut raw_nar).context("NAR-encode fixture")?;
    let nar_hash = nix_base32_encode(&Sha256::digest(&raw_nar));
    // A syntactically valid hash part: 32 leading chars of the (52-char)
    // base32 NAR hash. The path never has to exist locally -- the PUT flow
    // bypasses `nix path-info`.
    let hash: String = nar_hash.chars().take(32).collect();
    let narinfo = NarInfo {
        store_path: format!("/nix/store/{hash}-gha-cache-selftest"),
        url: "nar/selftest.nar".to_owned(),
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

    let warm = start_daemon(&mock, upstream, tempdir, "warm").await?;
    check_contract_surface(&http, &format!("http://{}", warm.addr)).await?;
    upload_via_put(&http, &warm, &hash, &narinfo, &raw_nar).await?;

    // Cold daemon against the same mock: the read path must reconstruct
    // everything from the cache service (twirp lookup + ranged blob GETs).
    let cold = start_daemon(&mock, upstream, tempdir, "cold").await?;
    let cold_base = format!("http://{}", cold.addr);

    let served = http
        .get(format!("{cold_base}/{hash}.narinfo"))
        .send()
        .await?;
    ensure!(
        served.status().as_u16() == 200,
        "cold narinfo: {}",
        served.status()
    );
    let served_info = NarInfo::parse(&served.text().await?).context("parse served narinfo")?;
    ensure!(
        served_info.compression == "zstd" && served_info.nar_size == nar_size,
        "served narinfo shape wrong: {served_info:?}"
    );
    let head = http
        .head(format!("{cold_base}/{hash}.narinfo"))
        .send()
        .await?;
    ensure!(head.status().as_u16() == 200, "HEAD/GET narinfo disagree");

    let nar_resp = http
        .get(format!("{cold_base}/nar/{hash}.nar.zst"))
        .send()
        .await?;
    ensure!(
        nar_resp.status().as_u16() == 200,
        "cold nar: {}",
        nar_resp.status()
    );
    let nar_zstd = nar_resp.bytes().await?;
    let packed_size = nar_zstd.len() as u64;
    let round_tripped = zstd::decode_all(nar_zstd.as_ref()).context("zstd decode served NAR")?;
    ensure!(
        round_tripped == raw_nar,
        "served NAR differs from encoded NAR"
    );
    let expected = nix_base32_decode(
        served_info
            .nar_hash
            .strip_prefix("sha256:")
            .context("served NarHash algo")?,
    )
    .context("decode served NarHash")?;
    ensure!(
        Sha256::digest(&round_tripped).as_slice() == expected.as_slice(),
        "served NAR digest mismatch"
    );

    // Miss path: unknown hash is a clean 404.
    let miss = http
        .get(format!("{cold_base}/{}.narinfo", "z".repeat(32)))
        .send()
        .await?;
    ensure!(miss.status().as_u16() == 404, "miss was not a 404");

    Ok((nar_size, packed_size))
}

/// Run the selftest to completion; any failure is an error (non-zero exit
/// at the binary boundary).
///
/// # Errors
///
/// Any pipeline step producing an unexpected result.
pub fn run() -> anyhow::Result<()> {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .context("build selftest runtime")?;
    let tempdir = std::env::temp_dir().join(format!("gha-cache-selftest-{}", std::process::id()));
    std::fs::create_dir_all(&tempdir).context("create selftest tempdir")?;
    let result = runtime.block_on(exercise(&tempdir));
    // Tear the runtime down before deleting the tempdir the daemons use.
    drop(runtime);
    let _ = std::fs::remove_dir_all(&tempdir);
    let (nar_size, packed_size) = result?;
    println!("selftest: ok (nar {nar_size} bytes, packed {packed_size} bytes)");
    Ok(())
}

#[cfg(test)]
mod tests {
    #[test]
    fn selftest_roundtrip_passes() {
        super::run().expect("selftest must pass");
    }

    #[test]
    fn parse_range_clamps_and_handles_open_end() {
        assert_eq!(super::parse_range("bytes=0-65535", 100), Some((0, 100)));
        assert_eq!(super::parse_range("bytes=10-", 100), Some((10, 100)));
        assert_eq!(super::parse_range("bytes=5-9", 100), Some((5, 10)));
        assert_eq!(super::parse_range("bogus", 100), None);
    }

    #[test]
    fn pseudo_random_is_deterministic_and_sized() {
        let a = super::pseudo_random(1000, 7);
        let b = super::pseudo_random(1000, 7);
        assert_eq!(a, b);
        assert_eq!(a.len(), 1000);
        assert_ne!(a, super::pseudo_random(1000, 8));
    }
}
