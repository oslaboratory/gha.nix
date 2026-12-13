#![expect(
    clippy::missing_panics_doc,
    reason = "test fixture helpers panic on setup failure"
)]

//! Loopback cache v2 and Azure blob service for integration tests.

use std::collections::{HashMap, hash_map::Entry};
use std::convert::Infallible;
use std::io;
use std::net::SocketAddr;
use std::ops::Range;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use gha_nix_cache::backend::{BackendEnv, GhaBackend};
use http_body::{Body, Frame};
use http_body_util::{BodyExt as _, Full, Limited, combinators::UnsyncBoxBody};
use hyper::body::Incoming;
use hyper::header::{
    AUTHORIZATION, CONTENT_LENGTH, CONTENT_RANGE, CONTENT_TYPE, ETAG, IF_MATCH, RANGE, RETRY_AFTER,
};
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use parking_lot::Mutex;
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio::sync::{Notify, oneshot};
use tokio::task::{JoinHandle, JoinSet};
use tokio::time::Instant;
use url::form_urlencoded;

const TOKEN: &str = "fixture-token";
const SERVICE: &str = "/twirp/github.actions.results.api.v1.CacheService/";
const REQUEST_BYTES: usize = 16 * 1024 * 1024;

type ReplyBody = UnsyncBoxBody<Bytes, io::Error>;

#[derive(Clone, Debug)]
pub enum Call {
    Rpc {
        name: String,
        key: String,
        at: Instant,
    },
    PutBlob {
        len: usize,
    },
    GetBlob {
        range: Option<String>,
        if_match: Option<String>,
    },
}

pub struct MockCache {
    service: Arc<Service>,
    accept: JoinHandle<()>,
}

impl MockCache {
    pub async fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let service = Arc::new(Service {
            addr: listener.local_addr().unwrap(),
            state: Mutex::new(State::default()),
            changed: Notify::new(),
        });
        let accept = tokio::spawn(serve(listener, Arc::clone(&service)));
        Self { service, accept }
    }

    #[must_use]
    pub fn backend(&self) -> Arc<GhaBackend> {
        let url = format!("http://{}/", self.service.addr);
        let env = BackendEnv::new(&url, TOKEN.to_owned()).unwrap();
        Arc::new(GhaBackend::new(&env).unwrap())
    }

    pub fn limit_next_create(&self, after: Duration) {
        assert_eq!(after, Duration::from_secs(after.as_secs()));
        self.service.state.lock().faults.limit_create = Some(after.as_secs());
    }

    pub fn deny_all_creates_permission_denied(&self) {
        self.service.state.lock().faults.deny_creates = true;
    }

    pub fn deny_all_lookups_permission_denied(&self) {
        self.service.state.lock().faults.deny_lookups = true;
    }
    pub fn timeout_next_finalize_after_commit(&self) {
        self.service.state.lock().faults.finalize = Some(FinalizeFault::TimeoutAfterCommit);
    }

    pub fn reject_next_finalize(&self) {
        self.service.state.lock().faults.finalize = Some(FinalizeFault::Reject);
    }

    pub fn ignore_next_range(&self) {
        self.service.state.lock().faults.ignore_range = true;
    }

    #[must_use]
    pub fn interrupt_next_nar(&self, after: usize) -> oneshot::Sender<()> {
        let (release, wait) = oneshot::channel();
        self.service.state.lock().faults.interrupt_nar = Some((after, wait));
        release
    }

    pub fn rotate_download_urls(&self) {
        self.service.state.lock().download_generation += 1;
    }

    #[must_use]
    pub fn calls(&self) -> Vec<Call> {
        self.service.state.lock().calls.clone()
    }

    pub async fn wait_for_create(&self, expected_key: &str) {
        loop {
            let updated = self.service.changed.notified();
            if self.service.state.lock().calls.iter().any(|call| {
                matches!(call, Call::Rpc { name, key, .. } if name == "CreateCacheEntry" && key == expected_key)
            }) {
                return;
            }
            updated.await;
        }
    }
}

impl Drop for MockCache {
    fn drop(&mut self) {
        self.accept.abort();
    }
}

struct Service {
    addr: SocketAddr,
    state: Mutex<State>,
    changed: Notify,
}

#[derive(Default)]
struct State {
    entries: HashMap<(String, String), Reservation>,
    blobs: HashMap<String, Bytes>,
    blocks: HashMap<String, HashMap<String, Bytes>>,
    next_blob: u64,
    download_generation: u64,
    calls: Vec<Call>,
    faults: Faults,
}

struct Reservation {
    blob: String,
    committed: bool,
}

#[derive(Default)]
struct Faults {
    limit_create: Option<u64>,
    deny_creates: bool,
    deny_lookups: bool,
    finalize: Option<FinalizeFault>,
    ignore_range: bool,
    interrupt_nar: Option<(usize, oneshot::Receiver<()>)>,
}
#[derive(Clone, Copy)]
enum FinalizeFault {
    TimeoutAfterCommit,
    Reject,
}

async fn serve(listener: TcpListener, service: Arc<Service>) {
    let mut connections = JoinSet::new();
    loop {
        tokio::select! {
            accepted = listener.accept() => {
                let (stream, _) = accepted.unwrap();
                let service = Arc::clone(&service);
                connections.spawn(async move {
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(TokioIo::new(stream), service_fn(|req| handle(&service, req)))
                        .await;
                });
            }
            done = connections.join_next(), if !connections.is_empty() => {
                done.unwrap().expect("mock connection task panicked");
            }
        }
    }
}

async fn handle(
    service: &Service,
    request: Request<Incoming>,
) -> Result<Response<ReplyBody>, Infallible> {
    let (parts, body) = request.into_parts();
    let body = Limited::new(body, REQUEST_BYTES)
        .collect()
        .await
        .unwrap()
        .to_bytes();
    let (uri, headers, method) = (parts.uri, parts.headers, parts.method);
    let mut state = service.state.lock();
    if let Some(rpc) = uri.path().strip_prefix(SERVICE) {
        assert_eq!(method, Method::POST);
        assert_eq!(
            headers[AUTHORIZATION].to_str().unwrap(),
            format!("Bearer {TOKEN}")
        );
        let response = handle_rpc(&mut state, service.addr, rpc, &body);
        service.changed.notify_one();
        return Ok(response);
    }
    let Some(blob) = uri.path().strip_prefix("/blob/") else {
        return Ok(empty(StatusCode::NOT_FOUND));
    };
    assert!(
        !headers.contains_key(AUTHORIZATION),
        "runtime token reached a signed blob URL"
    );
    let query: HashMap<_, _> =
        form_urlencoded::parse(uri.query().unwrap_or_default().as_bytes()).collect();
    let expected = if method == Method::GET {
        format!("fixture-read-{}", state.download_generation)
    } else {
        "fixture-write".to_owned()
    };
    if query.get("sig").map(AsRef::as_ref) != Some(expected.as_str()) {
        return Ok(empty(StatusCode::FORBIDDEN));
    }
    let response = match method {
        Method::PUT => put_blob(&mut state, blob, &query, &headers, body),
        Method::GET => get_blob(&mut state, blob, &headers),
        _ => empty(StatusCode::METHOD_NOT_ALLOWED),
    };
    Ok(response)
}

fn handle_rpc(state: &mut State, addr: SocketAddr, rpc: &str, body: &[u8]) -> Response<ReplyBody> {
    let request: Value = serde_json::from_slice(body).unwrap();
    let key = request["key"].as_str().unwrap();
    let version = request["version"].as_str().unwrap();
    state.calls.push(Call::Rpc {
        name: rpc.to_owned(),
        key: key.to_owned(),
        at: Instant::now(),
    });
    let id = (key.to_owned(), version.to_owned());
    let signed_url = |blob: &str, sig: &str| format!("http://{addr}/blob/{blob}?sig={sig}");
    match rpc {
        "CreateCacheEntry" => {
            if state.faults.deny_creates {
                return json_reply(
                    StatusCode::FORBIDDEN,
                    &json!({"code":"permission_denied","msg":"scope does not permit cache writes"}),
                );
            }
            if let Some(seconds) = state.faults.limit_create.take() {
                let mut reply = json_reply(
                    StatusCode::TOO_MANY_REQUESTS,
                    &json!({"code":"resource_exhausted"}),
                );
                reply
                    .headers_mut()
                    .insert(RETRY_AFTER, seconds.to_string().parse().unwrap());
                return reply;
            }
            match state.entries.entry(id) {
                Entry::Occupied(_) => {
                    json_reply(StatusCode::CONFLICT, &json!({"code":"already_exists"}))
                }
                Entry::Vacant(slot) => {
                    let blob = format!("entry-{}", state.next_blob);
                    state.next_blob += 1;
                    let url = signed_url(&blob, "fixture-write");
                    slot.insert(Reservation {
                        blob,
                        committed: false,
                    });
                    json_reply(
                        StatusCode::OK,
                        &json!({ "ok": true, "signed_upload_url": url }),
                    )
                }
            }
        }
        "FinalizeCacheEntryUpload" => {
            let Some(entry) = state.entries.get_mut(&id) else {
                return json_reply(StatusCode::NOT_FOUND, &json!({"code":"not_found"}));
            };
            let length: usize = request["size_bytes"].as_str().unwrap().parse().unwrap();
            assert_eq!(length, state.blobs[&entry.blob].len());
            match state.faults.finalize.take() {
                Some(FinalizeFault::Reject) => json_reply(StatusCode::OK, &json!({ "ok": false })),
                Some(FinalizeFault::TimeoutAfterCommit) => {
                    entry.committed = true;
                    json_reply(
                        StatusCode::GATEWAY_TIMEOUT,
                        &json!({"code":"deadline_exceeded"}),
                    )
                }
                None => {
                    entry.committed = true;
                    json_reply(StatusCode::OK, &json!({ "ok": true, "entry_id": "1" }))
                }
            }
        }
        "GetCacheEntryDownloadURL" => {
            if state.faults.deny_lookups {
                return json_reply(
                    StatusCode::FORBIDDEN,
                    &json!({"code":"permission_denied","msg":"scope does not permit cache reads"}),
                );
            }
            let reply = state.entries.get(&id).filter(|entry| entry.committed).map_or(
                json!({ "ok": false }),
                |entry| {
                    let sig = format!("fixture-read-{}", state.download_generation);
                    json!({ "ok": true, "signed_download_url": signed_url(&entry.blob, &sig), "matched_key": key })
                },
            );
            json_reply(StatusCode::OK, &reply)
        }
        _ => empty(StatusCode::NOT_FOUND),
    }
}

fn put_blob(
    state: &mut State,
    name: &str,
    query: &HashMap<std::borrow::Cow<'_, str>, std::borrow::Cow<'_, str>>,
    headers: &hyper::HeaderMap,
    body: Bytes,
) -> Response<ReplyBody> {
    match query.get("comp").map(AsRef::as_ref) {
        Some("block") => {
            let id = query["blockid"].to_string();
            state
                .blocks
                .entry(name.to_owned())
                .or_default()
                .insert(id, body);
        }
        Some("blocklist") => {
            assert_eq!(headers[CONTENT_TYPE], "application/xml");
            let list = std::str::from_utf8(&body).unwrap();
            let staged = state.blocks.remove(name).unwrap();
            let mut assembled = BytesMut::new();
            for block in list.split("<Latest>").skip(1) {
                let id = block.split_once("</Latest>").unwrap().0;
                assembled.extend_from_slice(&staged[id]);
            }
            state.blobs.insert(name.to_owned(), assembled.freeze());
        }
        None => {
            assert_eq!(headers["x-ms-blob-type"], "BlockBlob");
            state.calls.push(Call::PutBlob { len: body.len() });
            state.blobs.insert(name.to_owned(), body);
        }
        _ => return empty(StatusCode::BAD_REQUEST),
    }
    empty(StatusCode::CREATED)
}

fn get_blob(state: &mut State, name: &str, headers: &hyper::HeaderMap) -> Response<ReplyBody> {
    let range = headers.get(RANGE).map(|value| value.to_str().unwrap());
    let if_match = headers.get(IF_MATCH).map(|value| value.to_str().unwrap());
    state.calls.push(Call::GetBlob {
        range: range.map(str::to_owned),
        if_match: if_match.map(str::to_owned),
    });
    let Some(bytes) = state.blobs.get(name) else {
        return empty(StatusCode::NOT_FOUND);
    };
    let etag = format!("\"{name}\"");
    if if_match.is_some_and(|value| value != etag) {
        return empty(StatusCode::PRECONDITION_FAILED);
    }
    if std::mem::take(&mut state.faults.ignore_range) && range.is_some() {
        // Send headers, then leave the body pending. A correct probe rejects
        // the status without waiting for, or buffering, any full blob bytes.
        return Response::builder()
            .status(StatusCode::OK)
            .header(CONTENT_LENGTH, 1024_u64 * 1024 * 1024)
            .body(WithheldBody.boxed_unsync())
            .unwrap();
    }
    let Some(range) = range else {
        return Response::builder()
            .header(ETAG, etag)
            .body(full(bytes.clone()))
            .unwrap();
    };
    let Some(bounds) = parse_range(range, bytes.len()) else {
        return Response::builder()
            .status(StatusCode::RANGE_NOT_SATISFIABLE)
            .header(CONTENT_RANGE, format!("bytes */{}", bytes.len()))
            .body(full(Bytes::new()))
            .unwrap();
    };
    let end = bounds.end - 1;
    let response = Response::builder()
        .status(StatusCode::PARTIAL_CONTENT)
        .header(ETAG, etag)
        .header(
            CONTENT_RANGE,
            format!("bytes {}-{end}/{}", bounds.start, bytes.len()),
        )
        .header(CONTENT_LENGTH, bounds.len());
    let bytes = bytes.slice(bounds);
    let body = if range.ends_with('-')
        && let Some((after, release)) = state.faults.interrupt_nar.take()
    {
        assert!(after > 0 && after < bytes.len());
        InterruptedBody {
            prefix: Some(bytes.slice(..after)),
            release,
        }
        .boxed_unsync()
    } else {
        full(bytes)
    };
    response.body(body).unwrap()
}

fn parse_range(range: &str, len: usize) -> Option<Range<usize>> {
    let (start, end) = range.strip_prefix("bytes=")?.split_once('-')?;
    let start = start.parse().ok()?;
    let end = if end.is_empty() {
        len
    } else {
        end.parse::<usize>().ok()?.checked_add(1)?.min(len)
    };
    (start < end).then_some(start..end)
}

fn full(bytes: Bytes) -> ReplyBody {
    Full::new(bytes)
        .map_err(|never| match never {})
        .boxed_unsync()
}

fn empty(status: StatusCode) -> Response<ReplyBody> {
    Response::builder()
        .status(status)
        .body(full(Bytes::new()))
        .unwrap()
}

fn json_reply(status: StatusCode, body: &Value) -> Response<ReplyBody> {
    Response::builder()
        .status(status)
        .header(CONTENT_TYPE, "application/json")
        .body(full(Bytes::from(body.to_string())))
        .unwrap()
}

struct WithheldBody;

impl Body for WithheldBody {
    type Data = Bytes;
    type Error = io::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, io::Error>>> {
        Poll::Pending
    }
}

struct InterruptedBody {
    prefix: Option<Bytes>,
    release: oneshot::Receiver<()>,
}

impl Body for InterruptedBody {
    type Data = Bytes;
    type Error = io::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, io::Error>>> {
        if let Some(prefix) = self.prefix.take() {
            return Poll::Ready(Some(Ok(Frame::data(prefix))));
        }
        let _ = std::task::ready!(Pin::new(&mut self.release).poll(cx));
        Poll::Ready(Some(Err(io::Error::from(io::ErrorKind::ConnectionReset))))
    }
}
