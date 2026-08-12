//! In-process mock of the cache service v2 (three twirp RPCs) plus the
//! Azure Block Blob subset (single PUT, Put Block, Put Block List, ranged
//! GET), asserting the exact wire shapes  and
//!  require.

use std::collections::HashMap;
use std::collections::hash_map::Entry;
use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};

use parking_lot::Mutex;

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::TokioIo;

use gha_nix_cache::backend::{
    BackendError, CacheClass, CacheEntryClient, RunnerEnv, UploadOutcome, write_packed_header,
};
use gha_nix_cache::nar::NarInfo;

/// Everything the mock records for later assertions.
#[derive(Clone, Debug)]
enum Event {
    Rpc {
        path: String,
        auth: bool,
    },
    PutBlob {
        auth: bool,
        blob_type: Option<String>,
        len: usize,
    },
    PutBlock {
        auth: bool,
        blockid: String,
        len: usize,
    },
    PutBlockList {
        auth: bool,
        content_type: Option<String>,
        body: String,
    },
    GetBlob {
        auth: bool,
        range: Option<String>,
    },
}

#[derive(Clone, Debug)]
enum EntryState {
    Reserved { blob: String },
    Finalized { blob: String },
}

struct MockState {
    addr: SocketAddr,
    entries: Mutex<HashMap<(String, String), EntryState>>,
    blobs: Mutex<HashMap<String, Vec<u8>>>,
    blocks: Mutex<HashMap<String, HashMap<String, Vec<u8>>>>,
    events: Mutex<Vec<Event>>,
    /// Respond 429 (Retry-After: 7) to this many upcoming `CreateCacheEntry`
    /// calls.
    rate_limit_creates: AtomicU32,
    /// Respond `{"ok": false}` (HTTP 200) to this many upcoming
    /// `FinalizeCacheEntryUpload` calls while still committing the entry,
    /// simulating losing a finalize-time race to a sibling job that
    /// uploaded identical content-addressed bytes.
    finalize_lose_race: AtomicU32,
    /// Respond `{"ok": false}` (HTTP 200) to this many upcoming
    /// `FinalizeCacheEntryUpload` calls WITHOUT committing the entry: a
    /// genuine finalize failure, not a race.
    finalize_reject: AtomicU32,
    counter: AtomicU32,
}

impl MockState {
    fn events(&self) -> Vec<Event> {
        self.events.lock().clone()
    }

    fn record(&self, event: Event) {
        self.events.lock().push(event);
    }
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

/// Parse `bytes=a-b` / `bytes=a-` into a half-open range over `len`.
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
        "CreateCacheEntry" => {
            if state.rate_limit_creates.load(Ordering::SeqCst) > 0 {
                state.rate_limit_creates.fetch_sub(1, Ordering::SeqCst);
                return Response::builder()
                    .status(StatusCode::TOO_MANY_REQUESTS)
                    .header("Retry-After", "7")
                    .header("Content-Type", "application/json")
                    .body(Full::new(Bytes::from(
                        serde_json::json!({"code": "resource_exhausted", "msg": "too many requests"})
                            .to_string(),
                    )))
                    .unwrap();
            }
            let mut entries = state.entries.lock();
            match entries.entry(id) {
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
                            "signed_upload_url":
                                format!("http://{}/blob/{blob}?sig=MOCKSAS", state.addr),
                        }),
                    )
                }
            }
        }
        "FinalizeCacheEntryUpload" => {
            let mut entries = state.entries.lock();
            let Some(EntryState::Reserved { blob }) = entries.get(&id).cloned() else {
                return json_response(
                    StatusCode::NOT_FOUND,
                    &serde_json::json!({"code": "not_found", "msg": "no reserved entry"}),
                );
            };
            let stored = state.blobs.lock().get(&blob).map_or(0, Vec::len);
            let declared: u64 = req_json["size_bytes"].as_str().unwrap().parse().unwrap();
            assert_eq!(
                declared, stored as u64,
                "finalize size must equal uploaded bytes"
            );
            if state.finalize_lose_race.load(Ordering::SeqCst) > 0 {
                state.finalize_lose_race.fetch_sub(1, Ordering::SeqCst);
                // The racing sibling committed first: the entry is
                // retrievable, but this caller's finalize is rejected.
                entries.insert(id, EntryState::Finalized { blob });
                return json_response(
                    StatusCode::OK,
                    &serde_json::json!({"ok": false, "message": "cache entry already finalized"}),
                );
            }
            if state.finalize_reject.load(Ordering::SeqCst) > 0 {
                state.finalize_reject.fetch_sub(1, Ordering::SeqCst);
                return json_response(
                    StatusCode::OK,
                    &serde_json::json!({"ok": false, "message": "finalize rejected"}),
                );
            }
            entries.insert(id, EntryState::Finalized { blob });
            json_response(
                StatusCode::OK,
                &serde_json::json!({"ok": true, "entry_id": "1"}),
            )
        }
        "GetCacheEntryDownloadURL" => {
            let entries = state.entries.lock();
            match entries.get(&id) {
                Some(EntryState::Finalized { blob }) => json_response(
                    StatusCode::OK,
                    &serde_json::json!({
                        "ok": true,
                        "signed_download_url":
                            format!("http://{}/blob/{blob}?sig=MOCKSAS", state.addr),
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

/// Everything `handle_blob` needs from the HTTP request.
struct BlobRequest {
    name: String,
    method: hyper::Method,
    query: String,
    blob_type: Option<String>,
    content_type: Option<String>,
    range: Option<String>,
    auth: bool,
    body: Bytes,
}

fn handle_blob(state: &MockState, req: BlobRequest) -> Response<Full<Bytes>> {
    let BlobRequest {
        name,
        method,
        query,
        blob_type,
        content_type,
        range,
        auth,
        body,
    } = req;
    let params = query_params(&query);
    match (method.as_str(), params.get("comp").map(String::as_str)) {
        ("PUT", Some("block")) => {
            let blockid = params.get("blockid").cloned().unwrap_or_default();
            state.record(Event::PutBlock {
                auth,
                blockid: blockid.clone(),
                len: body.len(),
            });
            state
                .blocks
                .lock()
                .entry(name)
                .or_default()
                .insert(blockid, body.to_vec());
            empty_response(StatusCode::CREATED)
        }
        ("PUT", Some("blocklist")) => {
            let xml = String::from_utf8(body.to_vec()).unwrap();
            state.record(Event::PutBlockList {
                auth,
                content_type,
                body: xml.clone(),
            });
            let staged = state.blocks.lock().remove(&name).unwrap_or_default();
            let mut assembled = Vec::new();
            for id in extract_latest_ids(&xml) {
                assembled.extend_from_slice(
                    staged
                        .get(&id)
                        .expect("blocklist references unstaged block"),
                );
            }
            state.blobs.lock().insert(name, assembled);
            empty_response(StatusCode::CREATED)
        }
        ("PUT", None) => {
            state.record(Event::PutBlob {
                auth,
                blob_type,
                len: body.len(),
            });
            state.blobs.lock().insert(name, body.to_vec());
            empty_response(StatusCode::CREATED)
        }
        ("GET", _) => {
            state.record(Event::GetBlob {
                auth,
                range: range.clone(),
            });
            let blobs = state.blobs.lock();
            let Some(data) = blobs.get(&name) else {
                return empty_response(StatusCode::NOT_FOUND);
            };
            match &range {
                Some(r) => {
                    let (start, end) = parse_range(r, data.len() as u64);
                    let slice = data
                        [usize::try_from(start).unwrap()..usize::try_from(end).unwrap()]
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
            }
        }
        _ => empty_response(StatusCode::METHOD_NOT_ALLOWED),
    }
}

async fn handle(
    state: &MockState,
    req: Request<Incoming>,
) -> Result<Response<Full<Bytes>>, Infallible> {
    let auth = req.headers().contains_key("authorization");
    let path = req.uri().path().to_owned();
    let query = req.uri().query().unwrap_or("").to_owned();
    let method = req.method().clone();
    let header = |name: &str| {
        req.headers()
            .get(name)
            .map(|v| v.to_str().unwrap().to_owned())
    };
    let blob_type = header("x-ms-blob-type");
    let content_type = header("content-type");
    let range = header("range");
    let body = req.into_body().collect().await.unwrap().to_bytes();

    if let Some(rpc) = path.strip_prefix(RPC_BASE) {
        state.record(Event::Rpc {
            path: path.clone(),
            auth,
        });
        assert_eq!(method, hyper::Method::POST, "twirp RPCs must be POST");
        return Ok(handle_rpc(state, rpc, &body));
    }
    if let Some(name) = path.strip_prefix("/blob/") {
        return Ok(handle_blob(
            state,
            BlobRequest {
                name: name.to_owned(),
                method,
                query,
                blob_type,
                content_type,
                range,
                auth,
                body,
            },
        ));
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
        events: Mutex::new(Vec::new()),
        rate_limit_creates: AtomicU32::new(0),
        finalize_lose_race: AtomicU32::new(0),
        finalize_reject: AtomicU32::new(0),
        counter: AtomicU32::new(0),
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

fn client_for(state: &MockState) -> CacheEntryClient {
    let env = RunnerEnv {
        token: "test-runtime-token".to_owned(),
        results_url: format!("http://{}/", state.addr),
    };
    CacheEntryClient::new(&env).unwrap()
}

fn narinfo_for(hash_part: &str, nar_size: u64) -> NarInfo {
    NarInfo {
        store_path: format!("/nix/store/{hash_part}-sample-1.0"),
        url: format!("nar/{hash_part}.nar.zst"),
        compression: "zstd".to_owned(),
        file_hash: None,
        file_size: None,
        nar_hash: format!("sha256:{}", "0".repeat(52)),
        nar_size,
        references: vec![format!("{hash_part}-sample-1.0")],
        deriver: None,
        sigs: vec![],
        ca: None,
    }
}

/// Deterministic pseudo-random payload so reassembly mistakes cannot cancel
/// out.
fn payload(len: usize) -> Vec<u8> {
    (0..len)
        .map(|i| u8::try_from((i * 31 + i / 251) % 251).unwrap())
        .collect()
}

const HASH_A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const HASH_B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

fn rpc_paths(events: &[Event]) -> Vec<String> {
    events
        .iter()
        .filter_map(|e| match e {
            Event::Rpc { path, .. } => Some(path.clone()),
            _ => None,
        })
        .collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn roundtrip_single_shot_upload_lookup_and_stream() {
    let state = start_mock().await;
    let client = client_for(&state);

    let nar = payload(4096);
    let narinfo = narinfo_for(HASH_A, 10_000);
    let outcome = client
        .upload(
            CacheClass::Durable,
            HASH_A,
            &narinfo,
            nar.as_slice(),
            nar.len() as u64,
        )
        .await
        .unwrap();
    assert_eq!(outcome, UploadOutcome::Uploaded);

    let found = client
        .lookup(HASH_A)
        .await
        .unwrap()
        .expect("uploaded entry must be found");
    assert_eq!(found.header.narinfo, narinfo);

    let mut stream = client.nar_stream(&found, None).await.unwrap();
    let mut streamed = Vec::new();
    while let Some(chunk) = stream.chunk().await.unwrap() {
        streamed.extend_from_slice(&chunk);
    }
    assert_eq!(
        streamed, nar,
        "nar_stream must reassemble the exact zstd NAR bytes"
    );

    let ranged = client
        .nar_stream(&found, Some(100..228))
        .await
        .unwrap()
        .collect()
        .await
        .unwrap();
    assert_eq!(ranged, &nar[100..228]);

    // Exact RPC paths, in order.
    assert_eq!(
        rpc_paths(&state.events()),
        vec![
            format!("{RPC_BASE}CreateCacheEntry"),
            format!("{RPC_BASE}FinalizeCacheEntryUpload"),
            format!("{RPC_BASE}GetCacheEntryDownloadURL"),
        ]
    );

    // Authorization present on every twirp call, absent on every blob op.
    for event in state.events() {
        match event {
            Event::Rpc { auth, ref path } => assert!(auth, "missing bearer on {path}"),
            Event::PutBlob { auth, .. }
            | Event::PutBlock { auth, .. }
            | Event::PutBlockList { auth, .. }
            | Event::GetBlob { auth, .. } => {
                assert!(!auth, "runtime token must never reach blob endpoints");
            }
        }
    }

    // Single-shot upload: exactly one Put Blob with the BlockBlob marker.
    let puts: Vec<Event> = state
        .events()
        .into_iter()
        .filter(|e| matches!(e, Event::PutBlob { .. }))
        .collect();
    assert_eq!(puts.len(), 1);
    let Event::PutBlob { blob_type, len, .. } = &puts[0] else {
        unreachable!()
    };
    assert_eq!(blob_type.as_deref(), Some("BlockBlob"));
    assert_eq!(*len, write_packed_header(&narinfo).len() + nar.len());
}

#[tokio::test(flavor = "multi_thread")]
async fn staged_blocks_above_single_shot_threshold() {
    let state = start_mock().await;
    let mut client = client_for(&state);
    client.writer.single_shot_max = 1024;
    client.writer.block_size = 512;

    let nar = payload(4000);
    let narinfo = narinfo_for(HASH_A, 9000);
    let total = write_packed_header(&narinfo).len() + nar.len();
    assert!(total > 1024);

    let outcome = client
        .upload(
            CacheClass::Durable,
            HASH_A,
            &narinfo,
            nar.as_slice(),
            nar.len() as u64,
        )
        .await
        .unwrap();
    assert_eq!(outcome, UploadOutcome::Uploaded);

    let events = state.events();
    assert!(
        !events.iter().any(|e| matches!(e, Event::PutBlob { .. })),
        "staged path must not use single-shot Put Blob"
    );

    // Block ids: equal length, base64 of the 32-digit zero-padded decimal
    // index, together covering the exact byte count.
    // Concurrent PUTs arrive in nondeterministic order; the Put Block List
    // (asserted below) is what fixes ordering. Sort by id for the index check.
    let mut blocks: Vec<(String, usize)> = events
        .iter()
        .filter_map(|e| match e {
            Event::PutBlock { blockid, len, .. } => Some((blockid.clone(), *len)),
            _ => None,
        })
        .collect();
    blocks.sort();
    assert_eq!(blocks.len(), total.div_ceil(512));
    assert_eq!(blocks.iter().map(|(_, l)| l).sum::<usize>(), total);
    for (i, (id, _)) in blocks.iter().enumerate() {
        assert_eq!(id.len(), blocks[0].0.len(), "ids must be equal length");
        let decoded = data_encoding::BASE64.decode(id.as_bytes()).unwrap();
        assert_eq!(
            String::from_utf8(decoded).unwrap(),
            format!("{i:032}"),
            "block id must decode to the zero-padded decimal index"
        );
    }

    // Block list: correct XML shape, ids in index order, application/xml.
    let block_lists: Vec<(Option<String>, String)> = events
        .iter()
        .filter_map(|e| match e {
            Event::PutBlockList {
                content_type, body, ..
            } => Some((content_type.clone(), body.clone())),
            _ => None,
        })
        .collect();
    assert_eq!(block_lists.len(), 1);
    let (content_type, xml) = &block_lists[0];
    assert_eq!(content_type.as_deref(), Some("application/xml"));
    assert!(xml.starts_with(r#"<?xml version="1.0" encoding="utf-8"?><BlockList><Latest>"#));
    assert!(xml.ends_with("</Latest></BlockList>"));
    assert_eq!(
        extract_latest_ids(xml),
        blocks.iter().map(|(id, _)| id.clone()).collect::<Vec<_>>()
    );

    // And the reassembled entry still round-trips.
    let found = client
        .lookup(HASH_A)
        .await
        .unwrap()
        .expect("entry must be found");
    let streamed = client
        .nar_stream(&found, None)
        .await
        .unwrap()
        .collect()
        .await
        .unwrap();
    assert_eq!(streamed, nar);
}

#[tokio::test(flavor = "multi_thread")]
async fn single_shot_boundary_is_inclusive() {
    let state = start_mock().await;
    let mut client = client_for(&state);
    client.writer.single_shot_max = 1024;
    client.writer.block_size = 512;

    let narinfo = narinfo_for(HASH_A, 100);
    let header_len = write_packed_header(&narinfo).len();
    // Choose the NAR size so header + nar == threshold exactly.
    let nar = payload(1024 - header_len);

    let outcome = client
        .upload(
            CacheClass::Durable,
            HASH_A,
            &narinfo,
            nar.as_slice(),
            nar.len() as u64,
        )
        .await
        .unwrap();
    assert_eq!(outcome, UploadOutcome::Uploaded);
    let events = state.events();
    assert!(events.iter().any(|e| matches!(e, Event::PutBlob { .. })));
    assert!(!events.iter().any(|e| matches!(e, Event::PutBlock { .. })));
}

#[tokio::test(flavor = "multi_thread")]
async fn rate_limit_trips_write_gate_but_reads_continue() {
    let state = start_mock().await;
    let client = client_for(&state);

    // Seed one entry while writes are healthy.
    let nar = payload(256);
    let seeded_info = narinfo_for(HASH_A, 500);
    client
        .upload(
            CacheClass::Durable,
            HASH_A,
            &seeded_info,
            nar.as_slice(),
            nar.len() as u64,
        )
        .await
        .unwrap();

    // Next create gets a 429 with Retry-After: 7.
    state.rate_limit_creates.store(1, Ordering::SeqCst);
    let gated_info = narinfo_for(HASH_B, 500);
    let err = client
        .upload(
            CacheClass::Durable,
            HASH_B,
            &gated_info,
            nar.as_slice(),
            nar.len() as u64,
        )
        .await
        .unwrap_err();
    let BackendError::RateLimited { retry_after } = err else {
        panic!("expected RateLimited, got {err:?}");
    };
    assert_eq!(retry_after, Some(std::time::Duration::from_secs(7)));

    // The gate is now closed: an immediate retry fails fast WITHOUT touching
    // the service (the mock's 429 budget is spent, so a network attempt
    // would succeed and betray a broken gate).
    let creates = |events: &[Event]| {
        rpc_paths(events)
            .iter()
            .filter(|p| p.ends_with("CreateCacheEntry"))
            .count()
    };
    let creates_before = creates(&state.events());
    let err = client
        .upload(
            CacheClass::Durable,
            HASH_B,
            &gated_info,
            nar.as_slice(),
            nar.len() as u64,
        )
        .await
        .unwrap_err();
    assert!(matches!(err, BackendError::RateLimited { .. }));
    assert_eq!(
        creates_before,
        creates(&state.events()),
        "closed gate must not hit the network"
    );

    // Reads are unaffected while the write gate is closed.
    let found = client.lookup(HASH_A).await.unwrap();
    assert!(
        found.is_some(),
        "lookup must succeed while writes are gated"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn second_upload_of_same_key_is_already_exists() {
    let state = start_mock().await;
    let client = client_for(&state);

    let nar = payload(512);
    let narinfo = narinfo_for(HASH_A, 900);
    let first = client
        .upload(
            CacheClass::Durable,
            HASH_A,
            &narinfo,
            nar.as_slice(),
            nar.len() as u64,
        )
        .await
        .unwrap();
    assert_eq!(first, UploadOutcome::Uploaded);

    let second = client
        .upload(
            CacheClass::Durable,
            HASH_A,
            &narinfo,
            nar.as_slice(),
            nar.len() as u64,
        )
        .await
        .unwrap();
    assert_eq!(second, UploadOutcome::AlreadyExists);

    // No second blob transfer happened.
    let put_blobs = state
        .events()
        .iter()
        .filter(|e| matches!(e, Event::PutBlob { .. }))
        .count();
    assert_eq!(put_blobs, 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn lookup_miss_and_narinfo_wider_than_probe_window() {
    let state = start_mock().await;
    let mut client = client_for(&state);

    assert!(
        client.lookup(HASH_B).await.unwrap().is_none(),
        "unknown key must miss"
    );

    let nar = payload(2048);
    let narinfo = narinfo_for(HASH_A, 4000);
    client
        .upload(
            CacheClass::Durable,
            HASH_A,
            &narinfo,
            nar.as_slice(),
            nar.len() as u64,
        )
        .await
        .unwrap();

    // Shrink the probe window below the narinfo length to force the second
    // ranged GET for the header remainder.
    client.probe_window = 16;
    let found = client
        .lookup(HASH_A)
        .await
        .unwrap()
        .expect("entry must be found");
    assert_eq!(found.header.narinfo, narinfo);

    let streamed = client
        .nar_stream(&found, None)
        .await
        .unwrap()
        .collect()
        .await
        .unwrap();
    assert_eq!(streamed, nar);

    // Two ranged header GETs (probe + remainder) preceded the NAR stream.
    let ranges: Vec<Option<String>> = state
        .events()
        .iter()
        .filter_map(|e| match e {
            Event::GetBlob { range, .. } => Some(range.clone()),
            _ => None,
        })
        .collect();
    assert!(
        ranges.len() >= 3,
        "expected probe, remainder, and stream GETs: {ranges:?}"
    );
    assert_eq!(ranges[ranges.len() - 3].as_deref(), Some("bytes=0-15"));
}

#[tokio::test(flavor = "multi_thread")]
async fn lookup_falls_back_to_passive_but_durable_takes_precedence() {
    let state = start_mock().await;
    let client = client_for(&state);
    let nar = payload(256);

    let passive = narinfo_for(HASH_A, 111);
    client
        .upload(
            CacheClass::Passive,
            HASH_A,
            &passive,
            nar.as_slice(),
            nar.len() as u64,
        )
        .await
        .unwrap();
    assert!(
        state
            .entries
            .lock()
            .keys()
            .any(|(key, _)| key == &CacheClass::Passive.key(HASH_A))
    );

    state.events.lock().clear();
    let found = client.lookup(HASH_A).await.unwrap().unwrap();
    assert_eq!(found.header.narinfo.nar_size, 111);
    assert_eq!(
        rpc_paths(&state.events()),
        vec![
            format!("{RPC_BASE}GetCacheEntryDownloadURL"),
            format!("{RPC_BASE}GetCacheEntryDownloadURL"),
        ]
    );

    let durable = narinfo_for(HASH_A, 222);
    client
        .upload(
            CacheClass::Durable,
            HASH_A,
            &durable,
            nar.as_slice(),
            nar.len() as u64,
        )
        .await
        .unwrap();
    state.events.lock().clear();
    let found = client.lookup(HASH_A).await.unwrap().unwrap();
    assert_eq!(found.header.narinfo.nar_size, 222);
    assert_eq!(
        rpc_paths(&state.events()),
        vec![format!("{RPC_BASE}GetCacheEntryDownloadURL")]
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn finalize_race_with_committed_sibling_is_already_exists() {
    let state = start_mock().await;
    let client = client_for(&state);
    // The next finalize returns HTTP 200 `ok: false` while the entry IS
    // committed (the racing sibling won with identical bytes).
    state.finalize_lose_race.store(1, Ordering::SeqCst);

    let nar = payload(512);
    let narinfo = narinfo_for(HASH_A, 900);
    let outcome = client
        .upload(
            CacheClass::Durable,
            HASH_A,
            &narinfo,
            nar.as_slice(),
            nar.len() as u64,
        )
        .await
        .unwrap();
    assert_eq!(
        outcome,
        UploadOutcome::AlreadyExists,
        "a key committed by a racing sibling is success, not failure"
    );

    // The recovery lookup is the final RPC on the wire.
    assert_eq!(
        rpc_paths(&state.events()),
        vec![
            format!("{RPC_BASE}CreateCacheEntry"),
            format!("{RPC_BASE}FinalizeCacheEntryUpload"),
            format!("{RPC_BASE}GetCacheEntryDownloadURL"),
        ]
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn finalize_not_ok_without_entry_stays_an_error() {
    let state = start_mock().await;
    let client = client_for(&state);
    // The next finalize returns HTTP 200 `ok: false` and the entry stays
    // uncommitted: no race, a genuine failure.
    state.finalize_reject.store(1, Ordering::SeqCst);

    let nar = payload(512);
    let narinfo = narinfo_for(HASH_B, 900);
    let err = client
        .upload(
            CacheClass::Durable,
            HASH_B,
            &narinfo,
            nar.as_slice(),
            nar.len() as u64,
        )
        .await
        .unwrap_err();
    assert!(
        matches!(
            &err,
            BackendError::InvalidResponse(msg)
                if msg.contains("FinalizeCacheEntryUpload not ok")
        ),
        "unexpected error: {err:?}"
    );
}
