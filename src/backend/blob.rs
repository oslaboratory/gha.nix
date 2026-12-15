//! Azure Block Blob transfer using a cache reservation's signed URLs.

use bytes::{Bytes, BytesMut};
use http_body::{Body, Frame, SizeHint};
use http_body_util::BodyExt as _;
use reqwest::header::{
    ACCEPT_ENCODING, CONTENT_ENCODING, CONTENT_LENGTH, CONTENT_RANGE, CONTENT_TYPE, ETAG,
    HeaderValue, IF_MATCH, RANGE,
};
use reqwest::{Client, Response, StatusCode};
use std::io;
use std::ops::Range;
use std::os::unix::fs::FileExt as _;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, ready};
use std::time::{Duration, SystemTime};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::task::{JoinHandle, JoinSet};
use tokio::time::{Instant, Sleep, timeout_at};
use url::Url;

use super::entry::{
    MAX_NARINFO_LEN, PackedError, PackedHeader, UploadPayload, parse_packed_header,
};
use super::retry::{RetryPolicy, parse_retry_after, transient_with_retry_after};
use super::{BackendError, BlobCode, ErrorClass, read_body_prefix, retry_http};
// Match the toolkit's single-shot cutoff and staged block size.
const SINGLE_SHOT_MAX: u64 = 128 * 1024 * 1024;
const BLOCK_SIZE: u64 = 8 * 1024 * 1024;
const MAX_BLOCKS: u32 = 50_000; // Azure's committed-block limit.
const MAX_IN_FLIGHT: usize = 8;
const MS_VERSION: &str = "2025-01-05";
const MAX_HEADER_WINDOW: u64 = 1024 * 1024;
const MAX_PACKED_HEADER: u64 = MAX_NARINFO_LEN as u64 + 8;
const MAX_ERROR_BODY: usize = 4 * 1024;
const MAX_RESUMES: u8 = 3;
const UPLOAD_CHUNK_SIZE: usize = 1024 * 1024;
// Bound total upload time separately from the client's 30 s idle timeout.
const TRANSFER_BUDGET: Duration = Duration::from_mins(15);
// Bound sustained download stalls while allowing steady multi-GiB transfers to finish.
const DOWNLOAD_STALL_BUDGET: Duration = Duration::from_mins(5);
const DEADLINE_REFRESH_INTERVAL: Duration = Duration::from_secs(5);
#[derive(Clone)]
pub(super) struct BlobWriter {
    client: Client,
    slots: Arc<Semaphore>,
    single_shot_max: u64,
    block_size: u64,
}

impl BlobWriter {
    pub(super) fn new(client: Client) -> Self {
        Self {
            client,
            slots: Arc::new(Semaphore::new(MAX_IN_FLIGHT)),
            single_shot_max: SINGLE_SHOT_MAX,
            block_size: BLOCK_SIZE,
        }
    }

    pub(super) async fn upload(
        &self,
        url: &Url,
        transfer: PackedUpload,
    ) -> Result<u64, BackendError> {
        if transfer.total <= self.single_shot_max {
            let total = transfer.total;
            let _slot = self.acquire_slot("PutBlob").await?;
            let deadline = Instant::now() + TRANSFER_BUDGET;
            return self
                .put(
                    url,
                    Put::Blob {
                        transfer: &transfer,
                        range: 0..total,
                    },
                    deadline,
                )
                .await;
        }
        let count = u32::try_from(transfer.total.div_ceil(self.block_size))
            .ok()
            .filter(|count| *count <= MAX_BLOCKS)
            .ok_or(BackendError::PayloadTooLarge {
                operation: "PutBlockList",
                limit: u64::from(MAX_BLOCKS) * self.block_size,
            })?;
        self.upload_staged(url, &Arc::new(transfer), count).await
    }

    async fn upload_staged(
        &self,
        url: &Url,
        transfer: &Arc<PackedUpload>,
        count: u32,
    ) -> Result<u64, BackendError> {
        // Time spent waiting for the first PUT slot is not part of the transfer.
        let first_slot = self.acquire_slot("PutBlock").await?;
        let deadline = Instant::now() + TRANSFER_BUDGET;
        let mut tasks = JoinSet::new();
        let (xml, retries) = match self
            .stage_blocks(url, transfer, count, deadline, first_slot, &mut tasks)
            .await
        {
            Ok(staged) => staged,
            Err(error) => {
                tasks.shutdown().await;
                return Err(error);
            }
        };
        let url = with_params(url, &[("comp", "blocklist")]);
        let _slot = self.acquire_slot_before("PutBlockList", deadline).await?;
        Ok(retries + self.put(&url, Put::BlockList(&xml), deadline).await?)
    }

    async fn stage_blocks(
        &self,
        url: &Url,
        transfer: &Arc<PackedUpload>,
        count: u32,
        deadline: Instant,
        first_slot: OwnedSemaphorePermit,
        tasks: &mut JoinSet<Result<u64, BackendError>>,
    ) -> Result<(Bytes, u64), BackendError> {
        // Match @azure/storage-blob's generateBlockID(uuid, index): a 36-byte UUID prefix
        // plus a 12-digit zero-padded index produces a 48-byte source (64-byte Base64,
        // no '=' padding) whose trailing digits are strictly the block index.
        let prefix = block_id_prefix(rand::random::<[u8; 16]>());
        let mut xml = String::with_capacity(64 + count as usize * 84);
        xml.push_str(r#"<?xml version="1.0" encoding="utf-8"?><BlockList>"#);
        let mut retries = 0;
        let mut first_slot = Some(first_slot);
        for index in 0..count {
            let slot = match first_slot.take() {
                Some(slot) => slot,
                None => self.next_block_slot(tasks, deadline, &mut retries).await?,
            };
            let id = block_id(&prefix, index);
            xml.push_str("<Latest>");
            xml.push_str(&id);
            xml.push_str("</Latest>");
            let url = with_params(url, &[("comp", "block"), ("blockid", &id)]);
            let start = u64::from(index) * self.block_size;
            let end = transfer.total.min(start + self.block_size);
            let writer = self.clone();
            let transfer = Arc::clone(transfer);
            tasks.spawn(async move {
                let _slot = slot;
                writer
                    .put(
                        &url,
                        Put::Block {
                            transfer: &transfer,
                            range: start..end,
                        },
                        deadline,
                    )
                    .await
            });
        }
        while let Some(completed) = tasks.join_next().await {
            retries += completed.map_err(|error| block_task_error(&error))??;
        }
        xml.push_str("</BlockList>");
        Ok((Bytes::from(xml), retries))
    }

    async fn acquire_slot(
        &self,
        operation: &'static str,
    ) -> Result<OwnedSemaphorePermit, BackendError> {
        Arc::clone(&self.slots)
            .acquire_owned()
            .await
            .map_err(|_| BackendError::Cancelled(operation))
    }

    async fn acquire_slot_before(
        &self,
        operation: &'static str,
        deadline: Instant,
    ) -> Result<OwnedSemaphorePermit, BackendError> {
        timeout_at(deadline, self.acquire_slot(operation))
            .await
            .map_err(|_| BackendError::Timeout(operation))?
    }

    async fn next_block_slot(
        &self,
        tasks: &mut JoinSet<Result<u64, BackendError>>,
        deadline: Instant,
        retries: &mut u64,
    ) -> Result<OwnedSemaphorePermit, BackendError> {
        let slot = self.acquire_slot_before("PutBlock", deadline);
        tokio::pin!(slot);
        loop {
            tokio::select! {
                biased;
                Some(completed) = tasks.join_next() => {
                    *retries += completed.map_err(|error| block_task_error(&error))??;
                }
                permit = &mut slot => return permit,
            }
        }
    }

    async fn put(&self, url: &Url, put: Put<'_>, deadline: Instant) -> Result<u64, BackendError> {
        let operation = put.method();
        let outcome = retry_http(
            RetryPolicy {
                operation_budget: TRANSFER_BUDGET,
                ..RetryPolicy::default_read()
            },
            deadline,
            operation,
            |error| match error.class() {
                // A retry replaces the same bytes or commits the same owned block list.
                ErrorClass::UncertainCommit => replay_safe(error),
                ErrorClass::RateLimited { .. } => ErrorClass::Fatal,
                class => class,
            },
            || self.put_attempt(url, &put),
        )
        .await
        .map_err(|failure| failure.error)?;
        Ok(outcome.retries)
    }

    async fn put_attempt(&self, url: &Url, put: &Put<'_>) -> Result<(), BackendError> {
        let request = self
            .client
            .put(url.clone())
            .header("x-ms-version", MS_VERSION);
        let request = match put {
            Put::Blob { transfer, range } => request
                .header("x-ms-blob-type", "BlockBlob")
                .header(CONTENT_TYPE, "application/octet-stream")
                .header(CONTENT_LENGTH, range.end - range.start)
                .body(transfer.body(range.clone())),
            Put::Block { transfer, range } => request
                .header(CONTENT_LENGTH, range.end - range.start)
                .body(transfer.body(range.clone())),
            Put::BlockList(xml) => request
                .header(CONTENT_TYPE, "application/xml")
                .body((*xml).clone()),
        };
        let response = request.send().await?;
        if response.status().is_success() {
            return Ok(());
        }
        Err(blob_error(response, put.method()).await)
    }
}

fn block_task_error(error: &tokio::task::JoinError) -> BackendError {
    if error.is_cancelled() {
        BackendError::Cancelled("PutBlock")
    } else {
        BackendError::TaskPanicked("PutBlock")
    }
}

enum Put<'a> {
    Blob {
        transfer: &'a PackedUpload,
        range: Range<u64>,
    },
    Block {
        transfer: &'a PackedUpload,
        range: Range<u64>,
    },
    BlockList(&'a Bytes),
}

impl Put<'_> {
    fn method(&self) -> &'static str {
        match self {
            Self::Blob { .. } => "PutBlob",
            Self::Block { .. } => "PutBlock",
            Self::BlockList(_) => "PutBlockList",
        }
    }
}

enum UploadData {
    Memory(Bytes),
    File(Arc<std::fs::File>),
}

pub(super) struct PackedUpload {
    header: Bytes,
    data: UploadData,
    pub(super) total: u64,
}

impl PackedUpload {
    pub(super) async fn prepare(
        header: Bytes,
        payload: &UploadPayload,
        zstd_len: u64,
    ) -> Result<Self, BackendError> {
        let (data, size) = match payload {
            UploadPayload::Memory(bytes) => (UploadData::Memory(bytes.clone()), bytes.len() as u64),
            UploadPayload::File(path) => {
                let path = path.clone();
                let (file, size) = tokio::task::spawn_blocking(move || {
                    // Reject FIFOs and other non-regular nodes before File::open can block.
                    if !std::fs::metadata(&path)?.is_file() {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidInput,
                            "upload source is not a regular file",
                        ));
                    }
                    let file = std::fs::File::open(&path)?;
                    let metadata = file.metadata()?;
                    if !metadata.is_file() {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidInput,
                            "upload source is not a regular file",
                        ));
                    }
                    Ok((file, metadata.len()))
                })
                .await
                .map_err(|_| BackendError::TaskPanicked("prepare upload"))??;
                (UploadData::File(Arc::new(file)), size)
            }
        };
        if size != zstd_len || size == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "upload source length does not match the compressed NAR length",
            )
            .into());
        }
        let total = size
            .checked_add(header.len() as u64)
            .ok_or(BackendError::PayloadTooLarge {
                operation: "packed upload",
                limit: u64::MAX,
            })?;
        Ok(Self {
            header,
            data,
            total,
        })
    }

    fn body(&self, range: Range<u64>) -> reqwest::Body {
        let header_len = self.header.len();
        let prefix_end = usize::try_from(range.end)
            .unwrap_or(usize::MAX)
            .min(header_len);
        let prefix_start = usize::try_from(range.start)
            .unwrap_or(usize::MAX)
            .min(prefix_end);
        let prefix = self.header.slice(prefix_start..prefix_end);
        let start = range.start.saturating_sub(header_len as u64);
        let end = range.end.saturating_sub(header_len as u64);
        if end == start {
            return prefix.into();
        }
        match &self.data {
            UploadData::Memory(bytes) => {
                let start = usize::try_from(start).expect("in-memory upload offset fits usize");
                let end = usize::try_from(end).expect("in-memory upload end fits usize");
                let slice = bytes.slice(start..end);
                if prefix.is_empty() {
                    slice.into()
                } else {
                    reqwest::Body::wrap(PairBody {
                        first: Some(prefix),
                        second: Some(slice),
                    })
                }
            }
            UploadData::File(file) => reqwest::Body::wrap(PreadBody {
                prefix,
                file: Arc::clone(file),
                offset: start,
                remaining: end - start,
                inflight: None,
            }),
        }
    }
}

struct PairBody {
    first: Option<Bytes>,
    second: Option<Bytes>,
}

impl Body for PairBody {
    type Data = Bytes;
    type Error = io::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, io::Error>>> {
        if let Some(chunk) = self.first.take().or_else(|| self.second.take()) {
            Poll::Ready(Some(Ok(Frame::data(chunk))))
        } else {
            Poll::Ready(None)
        }
    }

    fn size_hint(&self) -> SizeHint {
        let len =
            self.first.as_ref().map_or(0, Bytes::len) + self.second.as_ref().map_or(0, Bytes::len);
        SizeHint::with_exact(len as u64)
    }
}

struct PreadBody {
    prefix: Bytes,
    file: Arc<std::fs::File>,
    offset: u64,
    remaining: u64,
    inflight: Option<JoinHandle<io::Result<Bytes>>>,
}

impl Body for PreadBody {
    type Data = Bytes;
    type Error = io::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, io::Error>>> {
        if !self.prefix.is_empty() {
            return Poll::Ready(Some(Ok(Frame::data(std::mem::take(&mut self.prefix)))));
        }
        if self.remaining == 0 {
            return Poll::Ready(None);
        }
        let handle = if let Some(handle) = self.inflight.as_mut() {
            handle
        } else {
            let file = Arc::clone(&self.file);
            let offset = self.offset;
            let to_read = usize::try_from(self.remaining.min(UPLOAD_CHUNK_SIZE as u64))
                .unwrap_or(UPLOAD_CHUNK_SIZE);
            self.inflight.insert(tokio::task::spawn_blocking(move || {
                let mut buf = vec![0; to_read];
                let n = loop {
                    match file.read_at(&mut buf, offset) {
                        Ok(n) => break n,
                        Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                        Err(error) => return Err(error),
                    }
                };
                buf.truncate(n);
                Ok(Bytes::from(buf))
            }))
        };
        let result = ready!(Pin::new(handle).poll(cx));
        self.inflight = None;
        match result {
            Ok(Ok(bytes)) if bytes.is_empty() => Poll::Ready(Some(Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "upload source shrank",
            )))),
            Ok(Ok(bytes)) => {
                let len = bytes.len() as u64;
                self.offset += len;
                self.remaining -= len;
                Poll::Ready(Some(Ok(Frame::data(bytes))))
            }
            Ok(Err(error)) => Poll::Ready(Some(Err(error))),
            Err(_) => Poll::Ready(Some(Err(io::Error::other("cannot read upload source")))),
        }
    }

    fn size_hint(&self) -> SizeHint {
        SizeHint::with_exact(self.remaining + self.prefix.len() as u64)
    }
}

fn block_id_prefix(bytes: [u8; 16]) -> String {
    let p0 = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    let p1 = u16::from_be_bytes([bytes[4], bytes[5]]);
    let p2 = u16::from_be_bytes([bytes[6], bytes[7]]);
    let p3 = u16::from_be_bytes([bytes[8], bytes[9]]);
    let p4 = u64::from_be_bytes([
        0, 0, bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15],
    ]);
    format!("{p0:08x}-{p1:04x}-{p2:04x}-{p3:04x}-{p4:012x}")
}

fn block_id(prefix: &str, index: u32) -> String {
    data_encoding::BASE64.encode(format!("{prefix}{index:012}").as_bytes())
}

fn with_params(url: &Url, params: &[(&str, &str)]) -> Url {
    let mut url = url.clone();
    url.query_pairs_mut().extend_pairs(params.iter().copied());
    url
}

fn replay_safe(error: &BackendError) -> ErrorClass {
    match error.class() {
        ErrorClass::UncertainCommit => transient_with_retry_after(error.retry_after()),
        class => class,
    }
}

async fn blob_error(mut response: Response, operation: &'static str) -> BackendError {
    let status = response.status();
    let retry_after = parse_retry_after(response.headers(), SystemTime::now());
    if status == StatusCode::TOO_MANY_REQUESTS {
        return BackendError::RateLimited {
            retry_after,
            scope: "blob service",
        };
    }
    let code = match response
        .headers()
        .get("x-ms-error-code")
        .and_then(|value| value.to_str().ok())
    {
        Some(code) => azure_code(code),
        None => match read_body_prefix(&mut response, MAX_ERROR_BODY).await {
            Ok(bytes) => std::str::from_utf8(&bytes)
                .ok()
                .and_then(|text| text.split_once("<Code>"))
                .and_then(|(_, suffix)| suffix.split_once("</Code>"))
                .map_or(BlobCode::Other, |(code, _)| azure_code(code)),
            Err(error) if !status.is_client_error() && retry_after.is_none() => return error,
            Err(_) => BlobCode::Other,
        },
    };
    BackendError::BlobService {
        operation,
        code,
        status,
        retry_after,
    }
}

fn azure_code(code: &str) -> BlobCode {
    match code {
        "ServerBusy" => BlobCode::ServerBusy,
        "OperationTimedOut" => BlobCode::OperationTimedOut,
        "InternalError" => BlobCode::InternalError,
        _ => BlobCode::Other,
    }
}

#[derive(Clone)]
pub(super) struct BlobReader {
    client: Client,
}

#[derive(Clone)]
pub(super) struct BlobIdentity {
    etag: HeaderValue,
    pub(super) total: u64,
}

pub(super) struct HeaderWindow {
    pub(super) bytes: Bytes,
    pub(super) identity: BlobIdentity,
}

pub(super) struct PackedNarStream {
    pub(super) header: PackedHeader,
    pub(super) identity: BlobIdentity,
    pub(super) body: BlobBody,
}

struct RangeResponse {
    response: Response,
    identity: BlobIdentity,
    len: u64,
}

impl BlobReader {
    pub(super) fn new(client: Client) -> Self {
        Self { client }
    }

    pub(super) async fn read_header_window(
        &self,
        url: &Url,
        range: Range<u64>,
        identity: Option<&BlobIdentity>,
        deadline: Instant,
    ) -> Result<HeaderWindow, BackendError> {
        if range.start >= range.end {
            return Err(BackendError::InvalidRange("header window is empty"));
        }
        if range.end - range.start > MAX_HEADER_WINDOW {
            return Err(BackendError::PayloadTooLarge {
                operation: "blob header window",
                limit: MAX_HEADER_WINDOW,
            });
        }
        let Range { start, end } = range;
        let result = retry_http(
            RetryPolicy::default_read(),
            deadline,
            "blob header window",
            replay_safe,
            || async {
                let mut part = self.range_response(url, start, Some(end), identity).await?;
                let limit = usize::try_from(part.len).map_err(|_| {
                    BackendError::InvalidRange("header length exceeds address space")
                })?;
                let bytes = read_body_prefix(&mut part.response, limit + 1).await?;
                match bytes.len().cmp(&limit) {
                    std::cmp::Ordering::Less => Err(truncated_range()),
                    std::cmp::Ordering::Greater => Err(BackendError::InvalidRange(
                        "header body exceeded Content-Range",
                    )),
                    std::cmp::Ordering::Equal => Ok(HeaderWindow {
                        bytes,
                        identity: part.identity,
                    }),
                }
            },
        )
        .await
        .map_err(|failure| failure.error)?;
        Ok(result.value)
    }

    pub(super) async fn open_nar_stream(
        &self,
        url: Url,
        start: u64,
        identity: BlobIdentity,
    ) -> Result<BlobBody, BackendError> {
        let now = Instant::now();
        let deadline = now + DOWNLOAD_STALL_BUDGET;
        let body = self.open_segment(&url, start, &identity, deadline).await?;
        Ok(BlobBody::new(
            self.clone(),
            url,
            identity,
            body,
            Bytes::new(),
            start,
            now,
        ))
    }

    /// Open a packed blob from byte 0 in one GET, parse the `GNC1` header inline,
    /// and return a resumable `BlobBody` starting at `header.nar_offset`.
    pub(super) async fn open_packed_nar_stream(
        &self,
        url: Url,
    ) -> Result<PackedNarStream, BackendError> {
        let deadline = Instant::now() + RetryPolicy::default_read().operation_budget;
        let result = retry_http(
            RetryPolicy::default_read(),
            deadline,
            "packed NAR open",
            replay_safe,
            || async {
                let part = self.range_response(&url, 0, None, None).await?;
                let identity = part.identity;
                let response: hyper::Response<reqwest::Body> = part.response.into();
                let mut body = response.into_body();
                let mut buf = BytesMut::new();
                let header = loop {
                    match parse_packed_header(&buf) {
                        Ok(header) => break header,
                        Err(PackedError::Truncated { need, .. })
                            if (need as u64) <= identity.total
                                && (need as u64) <= MAX_PACKED_HEADER => {}
                        Err(PackedError::Truncated { .. }) if buf.len() < 8 => {}
                        Err(error) => return Err(error.into()),
                    }
                    match body.frame().await {
                        Some(Ok(frame)) => {
                            if let Ok(data) = frame.into_data() {
                                buf.extend_from_slice(&data);
                            }
                        }
                        Some(Err(error)) => return Err(BackendError::from(error)),
                        None => return Err(truncated_range()),
                    }
                };
                let nar_offset = header.nar_offset;
                let offset_usize = usize::try_from(nar_offset).map_err(|_| {
                    BackendError::InvalidRange("header offset exceeds address space")
                })?;
                let trailing = buf.split_off(offset_usize).freeze();
                let nar_stream = BlobBody::new(
                    self.clone(),
                    url.clone(),
                    identity.clone(),
                    body,
                    trailing,
                    nar_offset,
                    Instant::now(),
                );
                Ok(PackedNarStream {
                    header,
                    identity,
                    body: nar_stream,
                })
            },
        )
        .await
        .map_err(|failure| failure.error)?;
        Ok(result.value)
    }
    async fn open_segment(
        &self,
        url: &Url,
        start: u64,
        identity: &BlobIdentity,
        deadline: Instant,
    ) -> Result<reqwest::Body, BackendError> {
        let result = retry_http(
            RetryPolicy::default_read(),
            deadline,
            "NAR range",
            replay_safe,
            || self.range_response(url, start, None, Some(identity)),
        )
        .await
        .map_err(|failure| failure.error)?;
        let response: hyper::Response<reqwest::Body> = result.value.response.into();
        Ok(response.into_body())
    }

    async fn range_response(
        &self,
        url: &Url,
        start: u64,
        end: Option<u64>,
        identity: Option<&BlobIdentity>,
    ) -> Result<RangeResponse, BackendError> {
        let range = end.map_or_else(
            || format!("bytes={start}-"),
            |end| format!("bytes={start}-{}", end - 1),
        );
        let mut request = self
            .client
            .get(url.clone())
            .header(RANGE, range)
            .header(ACCEPT_ENCODING, "identity");
        if let Some(identity) = identity {
            request = request.header(IF_MATCH, identity.etag.clone());
        }
        let response = request.send().await?;
        match response.status() {
            StatusCode::PARTIAL_CONTENT => {}
            StatusCode::OK => return Err(BackendError::InvalidRange("blob server ignored Range")),
            StatusCode::RANGE_NOT_SATISFIABLE => {
                return Err(BackendError::InvalidRange("blob range is not satisfiable"));
            }
            StatusCode::PRECONDITION_FAILED if identity.is_some() => {
                return Err(BackendError::InvalidHeader("ETag"));
            }
            _ => return Err(blob_error(response, "GetBlob").await),
        }
        if response
            .headers()
            .get(CONTENT_ENCODING)
            .is_some_and(|value| !value.as_bytes().eq_ignore_ascii_case(b"identity"))
        {
            return Err(BackendError::InvalidHeader("Content-Encoding"));
        }
        let (total, len) = content_range(response.headers().get(CONTENT_RANGE), start, end)?;
        let etag = response
            .headers()
            .get(ETAG)
            .filter(|value| strong_etag(value.as_bytes()))
            .ok_or(BackendError::InvalidHeader("ETag"))?;
        if let Some(identity) = identity {
            if etag != identity.etag {
                return Err(BackendError::InvalidHeader("ETag"));
            }
            if total != identity.total {
                return Err(BackendError::InvalidRange(
                    "blob length changed between ranges",
                ));
            }
        }
        if response
            .headers()
            .get(CONTENT_LENGTH)
            .is_some_and(|value| parse_header_u64(value) != Some(len))
        {
            return Err(BackendError::InvalidRange(
                "Content-Length does not match Content-Range",
            ));
        }
        let identity = BlobIdentity {
            etag: etag.clone(),
            total,
        };
        Ok(RangeResponse {
            response,
            identity,
            len,
        })
    }
}

fn parse_header_u64(value: &HeaderValue) -> Option<u64> {
    value.to_str().ok()?.parse().ok()
}

fn content_range(
    value: Option<&HeaderValue>,
    start: u64,
    end: Option<u64>,
) -> Result<(u64, u64), BackendError> {
    let parsed = || {
        let (span, total) = value?
            .to_str()
            .ok()?
            .strip_prefix("bytes ")?
            .split_once('/')?;
        let (first, last) = span.split_once('-')?;
        Some((
            first.parse::<u64>().ok()?,
            last.parse::<u64>().ok()?,
            total.parse::<u64>().ok()?,
        ))
    };
    let (first, last, total) = parsed().ok_or(BackendError::InvalidHeader("Content-Range"))?;
    let expected_end = end.map_or(total, |end| end.min(total));
    if first != start || last < first || last.checked_add(1) != Some(expected_end) {
        return Err(BackendError::InvalidRange(
            "Content-Range does not match the request",
        ));
    }
    Ok((total, expected_end - first))
}

fn strong_etag(value: &[u8]) -> bool {
    let [b'"', tag @ .., b'"'] = value else {
        return false;
    };
    tag.iter()
        .all(|&byte| matches!(byte, b'!' | b'#'..=b'~' | 0x80..=0xff))
}

fn truncated_range() -> BackendError {
    BackendError::Transport {
        context: "ranged blob body ended before its promised length",
        class: ErrorClass::Transient,
    }
}

type ResumeFuture = Pin<Box<dyn Future<Output = Result<reqwest::Body, BackendError>> + Send>>;

/// The response owns its resume request; dropping it drops both HTTP operations.
pub(super) struct BlobBody {
    reader: BlobReader,
    url: Url,
    identity: BlobIdentity,
    body: Option<reqwest::Body>,
    buffered: Bytes,
    resume: Option<ResumeFuture>,
    next: u64,
    resume_left: u8,
    stall_budget: Duration,
    refresh_interval: Duration,
    last_progress: Instant,
    deadline: Instant,
    timer: Pin<Box<Sleep>>,
}

impl BlobBody {
    fn new(
        reader: BlobReader,
        url: Url,
        identity: BlobIdentity,
        body: reqwest::Body,
        buffered: Bytes,
        start: u64,
        now: Instant,
    ) -> Self {
        let body = if start + buffered.len() as u64 == identity.total {
            None
        } else {
            Some(body)
        };
        let deadline = now + DOWNLOAD_STALL_BUDGET;
        Self {
            reader,
            url,
            identity,
            body,
            buffered,
            resume: None,
            next: start,
            resume_left: MAX_RESUMES,
            stall_budget: DOWNLOAD_STALL_BUDGET,
            refresh_interval: DEADLINE_REFRESH_INTERVAL,
            last_progress: now,
            deadline,
            timer: Box::pin(tokio::time::sleep_until(deadline)),
        }
    }

    fn record_progress(&mut self) {
        let now = Instant::now();
        if now.saturating_duration_since(self.last_progress) >= self.refresh_interval {
            self.last_progress = now;
            self.deadline = now + self.stall_budget;
            self.timer.as_mut().reset(self.deadline);
        }
    }

    fn resume_after(&mut self, error: BackendError) -> Result<(), BackendError> {
        self.body = None;
        if self.resume_left == 0 || error.class() != ErrorClass::Transient {
            return Err(error);
        }
        self.resume_left -= 1;
        let reader = self.reader.clone();
        let url = self.url.clone();
        let identity = self.identity.clone();
        let start = self.next;
        let deadline = self.deadline;
        self.resume = Some(Box::pin(async move {
            reader.open_segment(&url, start, &identity, deadline).await
        }));
        Ok(())
    }
}

impl Body for BlobBody {
    type Data = Bytes;
    type Error = BackendError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BackendError>>> {
        if self.is_end_stream() {
            return Poll::Ready(None);
        }
        if !self.buffered.is_empty() {
            let data = std::mem::take(&mut self.buffered);
            let bytes = data.len() as u64;
            if bytes > self.identity.total - self.next {
                self.body = None;
                return Poll::Ready(Some(Err(BackendError::InvalidRange(
                    "NAR body exceeded Content-Range",
                ))));
            }
            self.next += bytes;
            if self.next == self.identity.total {
                self.body = None;
            }
            self.record_progress();
            return Poll::Ready(Some(Ok(Frame::data(data))));
        }
        if self.timer.as_mut().poll(cx).is_ready() {
            self.body = None;
            self.resume = None;
            return Poll::Ready(Some(Err(BackendError::Timeout("NAR download"))));
        }
        loop {
            if let Some(resume) = &mut self.resume {
                let resumed = ready!(resume.as_mut().poll(cx));
                self.resume = None;
                match resumed {
                    Ok(body) => self.body = Some(body),
                    Err(error) => return Poll::Ready(Some(Err(error))),
                }
            }
            let Some(body) = &mut self.body else {
                return Poll::Ready(None);
            };
            let error = match ready!(Pin::new(body).poll_frame(cx)) {
                Some(Ok(frame)) => {
                    let Some(data) = frame.data_ref() else {
                        continue;
                    };
                    let bytes = data.len() as u64;
                    if bytes > self.identity.total - self.next {
                        self.body = None;
                        return Poll::Ready(Some(Err(BackendError::InvalidRange(
                            "NAR body exceeded Content-Range",
                        ))));
                    }
                    self.next += bytes;
                    if self.next == self.identity.total {
                        self.body = None;
                    }
                    if bytes != 0 {
                        self.record_progress();
                    }
                    return Poll::Ready(Some(Ok(frame)));
                }
                Some(Err(error)) => BackendError::from(error),
                None => truncated_range(),
            };
            if let Err(error) = self.resume_after(error) {
                return Poll::Ready(Some(Err(error)));
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        self.next == self.identity.total
            || (self.buffered.is_empty() && self.body.is_none() && self.resume.is_none())
    }

    fn size_hint(&self) -> SizeHint {
        SizeHint::with_exact(self.identity.total - self.next)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _, BufReader};
    use tokio::net::{TcpListener, TcpStream};

    use super::super::test_http::serve;

    const CREATED: &[u8] =
        b"HTTP/1.1 201 Created\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
    const TINY_HEADER: &[u8] = b"head";
    const TINY_NAR: &[u8] = b"012345";
    const TINY_PACKED_LEN: u64 = (TINY_HEADER.len() + TINY_NAR.len()) as u64;

    async fn upload_fixture(
        single_shot_max: u64,
        block_size: u64,
    ) -> (BlobWriter, TcpListener, Url) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = Url::parse(&format!(
            "http://{}/blob?sig=secret",
            listener.local_addr().unwrap(),
        ))
        .unwrap();
        let writer = BlobWriter {
            single_shot_max,
            block_size,
            ..BlobWriter::new(super::super::http_client().unwrap())
        };
        (writer, listener, url)
    }

    async fn tiny_transfer() -> (tempfile::NamedTempFile, PackedUpload) {
        let file = tempfile::NamedTempFile::new().unwrap();
        tokio::fs::write(file.path(), TINY_NAR).await.unwrap();
        let transfer = PackedUpload::prepare(
            Bytes::from_static(TINY_HEADER),
            &UploadPayload::File(file.path().to_owned()),
            TINY_NAR.len() as u64,
        )
        .await
        .unwrap();
        (file, transfer)
    }

    #[test]
    fn sas_query_stays_intact_when_staging_a_block() {
        let url = Url::parse("https://host.example/blob?sig=x%2By%2Fz%3D").unwrap();
        let staged = with_params(&url, &[("comp", "block"), ("blockid", "a+b/c=")]);
        assert_eq!(
            staged.query().unwrap(),
            "sig=x%2By%2Fz%3D&comp=block&blockid=a%2Bb%2Fc%3D"
        );
        let prefix_a = block_id_prefix([0xab; 16]);
        let prefix_b = block_id_prefix([0xcd; 16]);
        let id = block_id(&prefix_a, 49_999);
        assert_eq!(id.len(), 64);
        assert!(!id.ends_with('='));
        let decoded = data_encoding::BASE64.decode(id.as_bytes()).unwrap();
        assert_eq!(decoded.len(), 48);
        assert_eq!(decoded, b"abababab-abab-abab-abab-abababababab000000049999");
        assert_ne!(id, block_id(&prefix_b, 49_999));
    }

    #[test]
    fn header_range_can_clip_at_eof_but_cannot_shift_or_use_an_unknown_total() {
        let parse = |range| content_range(Some(&HeaderValue::from_static(range)), 4, Some(20));
        assert_eq!(parse("bytes 4-9/10").unwrap(), (10, 6));
        assert!(parse("bytes 5-9/10").is_err());
        assert!(parse("bytes 4-8/10").is_err());
        assert!(parse("bytes 4-9/*").is_err());
        assert!(!strong_etag(b"W/\"version\""));
    }

    #[tokio::test]
    async fn file_upload_spans_header_and_bounded_payload_without_copying_the_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("nar");
        tokio::fs::write(&path, b"abcdefgh").await.unwrap();
        let transfer =
            PackedUpload::prepare(Bytes::from_static(b"head"), &UploadPayload::File(path), 8)
                .await
                .unwrap();
        let first = transfer.body(2..7).collect().await.unwrap().to_bytes();
        let second = transfer.body(7..12).collect().await.unwrap().to_bytes();
        assert_eq!(first.as_ref(), b"adabc");
        assert_eq!(second.as_ref(), b"defgh");
    }

    #[tokio::test]
    async fn interrupted_nar_resumes_at_the_next_byte_under_the_same_etag() {
        tokio::time::timeout(Duration::from_secs(3), async {
            const REPLIES: &[&[u8]] = &[
                b"HTTP/1.1 206 Partial Content\r\nContent-Range: bytes 4-9/10\r\nETag: \"v1\"\r\nContent-Length: 6\r\nConnection: close\r\n\r\nabc",
                b"HTTP/1.1 206 Partial Content\r\nContent-Range: bytes 7-9/10\r\nETag: \"v1\"\r\nContent-Length: 3\r\nConnection: close\r\n\r\ndef",
            ];
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let url = Url::parse(&format!("http://{}/blob?sig=secret", listener.local_addr().unwrap())).unwrap();
            let server = tokio::spawn(serve(listener, REPLIES));
            let reader = BlobReader::new(super::super::http_client().unwrap());
            let identity = BlobIdentity { etag: HeaderValue::from_static("\"v1\""), total: 10 };
            let body = reader.open_nar_stream(url, 4, identity).await.unwrap();
            assert_eq!(body.collect().await.unwrap().to_bytes().as_ref(), b"abcdef");
            let requests = server.await.unwrap();
            assert!(requests[0].contains("range: bytes=4-"));
            assert!(requests[1].contains("range: bytes=7-"));
            assert!(requests[1].contains("if-match: \"v1\""));
        }).await.unwrap();
    }

    #[tokio::test]
    async fn ignored_ranges_and_changed_etags_are_terminal() {
        tokio::time::timeout(Duration::from_secs(2), async {
            const REPLIES: &[&[u8]] = &[
                b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\nConnection: close\r\n\r\nabc",
                b"HTTP/1.1 206 Partial Content\r\nContent-Range: bytes 2-4/5\r\nETag: \"changed\"\r\nContent-Length: 3\r\nConnection: close\r\n\r\nabc",
            ];
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let url = Url::parse(&format!("http://{}/blob", listener.local_addr().unwrap())).unwrap();
            let server = tokio::spawn(serve(listener, REPLIES));
            let reader = BlobReader::new(super::super::http_client().unwrap());
            let deadline = Instant::now() + Duration::from_secs(1);
            assert!(matches!(
                reader.read_header_window(&url, 0..3, None, deadline).await,
                Err(BackendError::InvalidRange(_))
            ));
            let identity = BlobIdentity { etag: HeaderValue::from_static("\"current\""), total: 5 };
            assert!(matches!(
                reader.open_nar_stream(url, 2, identity).await,
                Err(BackendError::InvalidHeader("ETag"))
            ));
            assert_eq!(server.await.unwrap().len(), 2);
        }).await.unwrap();
    }

    #[tokio::test]
    async fn single_shot_upload_includes_the_exact_threshold() {
        tokio::time::timeout(Duration::from_secs(2), async {
            let (writer, listener, url) = upload_fixture(TINY_PACKED_LEN, 4).await;
            let (_file, transfer) = tiny_transfer().await;
            let (result, requests) =
                tokio::join!(writer.upload(&url, transfer), serve(listener, &[CREATED]));
            assert_eq!(result.unwrap(), 0);
            let (headers, body) = requests[0].split_once("\r\n\r\n").unwrap();
            assert!(headers.starts_with("PUT /blob?sig=secret HTTP/1.1\r\n"));
            let headers = headers.to_ascii_lowercase();
            assert!(headers.contains("x-ms-blob-type: blockblob"));
            assert!(headers.contains("content-type: application/octet-stream"));
            assert!(headers.contains("content-length: 10"));
            assert_eq!(body, "head012345");
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn staged_upload_retries_only_the_failed_block_and_commits_in_offset_order() {
        tokio::time::timeout(Duration::from_secs(3), async {
            let (writer, listener, base) = upload_fixture(TINY_PACKED_LEN - 1, 4).await;
            let (_file, transfer) = tiny_transfer().await;
            let error = "<Error><Code>ServerBusy</Code></Error>";
            let busy = format!(
                "HTTP/1.1 503 Service Unavailable\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{error}",
                error.len(),
            );
            let replies = [busy.as_bytes(), CREATED, CREATED, CREATED, CREATED];
            let (result, requests) = tokio::join!(writer.upload(&base, transfer), serve(listener, &replies));
            assert_eq!(result.unwrap(), 1);
            let staged = requests[..4].iter().map(|request| {
                let (headers, data) = request.split_once("\r\n\r\n").unwrap();
                assert!(headers.starts_with("PUT /blob?sig=secret&comp=block&blockid="));
                let target = headers.split_ascii_whitespace().nth(1).unwrap();
                let id = base.join(target).unwrap().query_pairs()
                    .find(|(key, _)| key == "blockid").unwrap().1.into_owned();
                (id, data)
            }).collect::<Vec<_>>();
            let replays = staged.iter()
                .filter(|(id, _)| *id == staged[0].0)
                .map(|(_, data)| *data)
                .collect::<Vec<_>>();
            assert_eq!(replays, [staged[0].1; 2]);
            let (headers, xml) = requests[4].split_once("\r\n\r\n").unwrap();
            assert!(headers.starts_with("PUT /blob?sig=secret&comp=blocklist "));
            assert!(headers.contains("content-type: application/xml"));
            let committed = xml.split("<Latest>").skip(1).map(|part| {
                let (id, _) = part.split_once("</Latest>").unwrap();
                staged.iter().find(|(staged_id, _)| staged_id == id).unwrap().1
            }).collect::<Vec<_>>();
            assert_eq!(committed, ["head", "0123", "45"]);
        }).await.unwrap();
    }

    #[tokio::test]
    async fn terminal_block_error_cancels_an_unacknowledged_sibling() {
        tokio::time::timeout(Duration::from_secs(2), async {
            let (writer, listener, url) = upload_fixture(TINY_PACKED_LEN - 1, 5).await;
            let (_file, transfer) = tiny_transfer().await;
            let server =
                async {
                    let mut failed = accept_pending_block(&listener).await;
                    let sibling = accept_pending_block(&listener).await;
                    assert_eq!(writer.slots.available_permits(), MAX_IN_FLIGHT - 2);
                    failed.write_all(
                    b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                ).await.unwrap();
                    failed.shutdown().await.unwrap();
                    sibling
                };
            // Keep the sibling unanswered until upload returns and releases its permit.
            let (result, sibling) = tokio::join!(writer.upload(&url, transfer), server);
            assert!(matches!(
                result,
                Err(BackendError::BlobService {
                    operation: "PutBlock",
                    status: StatusCode::FORBIDDEN,
                    ..
                })
            ));
            assert_eq!(writer.slots.available_permits(), MAX_IN_FLIGHT);
            drop(sibling);
        })
        .await
        .unwrap();
    }

    async fn accept_pending_block(listener: &TcpListener) -> TcpStream {
        let (stream, _) = listener.accept().await.unwrap();
        let mut reader = BufReader::new(stream);
        let mut line = String::new();
        reader.read_line(&mut line).await.unwrap();
        assert!(line.starts_with("PUT /blob?sig=secret&comp=block&blockid="));
        let mut size = None;
        loop {
            line.clear();
            assert!(reader.read_line(&mut line).await.unwrap() > 0);
            if line == "\r\n" {
                break;
            }
            if let Some((key, value)) = line.split_once(':')
                && key.eq_ignore_ascii_case("content-length")
            {
                size = Some(value.trim().parse::<usize>().unwrap());
            }
        }
        let mut block = [0; 5];
        assert_eq!(size, Some(block.len()));
        reader.read_exact(&mut block).await.unwrap();
        reader.into_inner()
    }

    #[tokio::test]
    async fn memory_and_multichunk_pread_uploads_preserve_exact_byte_ranges() {
        let mem = PackedUpload::prepare(
            Bytes::from_static(b"head"),
            &UploadPayload::Memory(Bytes::from_static(b"abcdefgh")),
            8,
        )
        .await
        .unwrap();
        assert_eq!(
            mem.body(2..7).collect().await.unwrap().to_bytes(),
            &b"adabc"[..]
        );
        assert_eq!(
            mem.body(6..12).collect().await.unwrap().to_bytes(),
            &b"cdefgh"[..]
        );

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("big");
        let payload: Vec<u8> = (0..(UPLOAD_CHUNK_SIZE + 1234))
            .map(|i| u8::try_from(i % 251).unwrap())
            .collect();
        tokio::fs::write(&path, &payload).await.unwrap();
        let transfer = PackedUpload::prepare(
            Bytes::from_static(b"HDR!"),
            &UploadPayload::File(path),
            payload.len() as u64,
        )
        .await
        .unwrap();
        let collected = transfer
            .body(0..transfer.total)
            .collect()
            .await
            .unwrap()
            .to_bytes();
        assert_eq!(&collected[..4], b"HDR!");
        assert_eq!(&collected[4..], payload.as_slice());
    }

    #[tokio::test]
    async fn download_deadline_extends_on_progress_and_times_out_when_stalled() {
        use tokio::io::AsyncWriteExt as _;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut buf = [0_u8; 512];
            let _ = tokio::io::AsyncReadExt::read(&mut socket, &mut buf).await;
            socket
                .write_all(
                    b"HTTP/1.1 206 Partial Content\r\nContent-Length: 4\r\n\
                    Content-Range: bytes 0-3/4\r\nETag: \"v1\"\r\n\
                    Connection: close\r\n\r\n",
                )
                .await
                .unwrap();
            for byte in b"abcd" {
                tokio::time::sleep(Duration::from_millis(50)).await;
                socket.write_all(&[*byte]).await.unwrap();
            }
        });
        let reader = BlobReader::new(super::super::blob_http_client().unwrap());
        let url = Url::parse(&format!("http://{addr}/blob")).unwrap();
        let identity = BlobIdentity {
            etag: HeaderValue::from_static("\"v1\""),
            total: 4,
        };
        let mut body = reader.open_nar_stream(url, 0, identity).await.unwrap();
        body.stall_budget = Duration::from_millis(120);
        body.refresh_interval = Duration::from_millis(10);
        body.deadline = Instant::now() + body.stall_budget;
        body.timer.as_mut().reset(body.deadline);
        let data = body.collect().await.unwrap().to_bytes();
        assert_eq!(data, &b"abcd"[..]);
        server.await.unwrap();
    }
}
