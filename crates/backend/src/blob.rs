//! Azure Block Blob subset transfer over SAS URLs.
//!
//! ONLY the operations the official toolkit emits are used
//!:
//! single `PUT` + `x-ms-blob-type: BlockBlob` up to the single-shot cutoff,
//! staged `PUT ?comp=block&blockid=...` + ordered `PUT ?comp=blocklist`
//! above it, plain/ranged `GET` for reads. Append Blob operations are 405 on
//! Depot/WarpBuild/Namespace and MUST never appear here.

use std::ops::Range;
use std::sync::Arc;

use bytes::Bytes;
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::sync::Semaphore;
use tokio::task::JoinSet;

use crate::retry::RetryPolicy;
use crate::{BackendError, redact_sas};

/// Default single-shot cutoff: the toolkit's `maxSingleShotSize` (128 MiB).
const SINGLE_SHOT_MAX: u64 = 128 * 1024 * 1024;
/// Default staged block size (8 MiB; proven against Depot's emulation).
const BLOCK_SIZE: usize = 8 * 1024 * 1024;
/// Default bound on concurrently in-flight blocks.
const MAX_IN_FLIGHT: usize = 8;
/// Service version the toolkit's Azure SDK pins; sent for parity.
const MS_VERSION: &str = "2025-01-05";

/// Percent-encode a string for use as a URL query value (RFC 3986 unreserved
/// characters pass through). Base64 block ids contain `+`, `/`, `=` which
/// MUST be encoded inside `blockid=`.
fn encode_query_component(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len() * 3);
    for byte in raw.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(char::from(byte));
            }
            other => {
                out.push('%');
                out.push(
                    char::from_digit(u32::from(other >> 4), 16)
                        .expect("nibble")
                        .to_ascii_uppercase(),
                );
                out.push(
                    char::from_digit(u32::from(other & 0xf), 16)
                        .expect("nibble")
                        .to_ascii_uppercase(),
                );
            }
        }
    }
    out
}

/// Append `params` to a SAS URL. GitHub-issued SAS URLs always carry a query
/// string already, so `&` is the normal separator; `?` covers bare URLs (the
/// mock service and any future emulator that inlines auth elsewhere).
fn with_params(sas_url: &str, params: &str) -> String {
    let sep = if sas_url.contains('?') { '&' } else { '?' };
    format!("{sas_url}{sep}{params}")
}

/// Base64 block id for `index`: equal-length, zero-padded decimal before
/// encoding, exactly the toolkit-compatible shape (all ids the same length,
/// committed in index order).
fn block_id(index: u64) -> String {
    data_encoding::BASE64.encode(format!("{index:032}").as_bytes())
}

/// Read up to `limit` bytes from `src` into a fresh buffer; short only at EOF.
async fn read_block(
    src: &mut (impl AsyncRead + Send + Unpin),
    limit: usize,
) -> Result<Vec<u8>, std::io::Error> {
    let mut buf = vec![0u8; limit];
    let mut filled = 0;
    while filled < limit {
        let n = src.read(&mut buf[filled..]).await?;
        if n == 0 {
            break;
        }
        filled += n;
    }
    buf.truncate(filled);
    Ok(buf)
}

/// Writer for cache blobs over `signed_upload_url`.
///
/// The inner client is token-free by construction: SAS auth lives entirely
/// in the URL query and the GitHub runtime token must never reach Azure
/// One pooled client is reused across
/// all blocks and paths.
#[derive(Clone, Debug)]
pub struct BlobWriter {
    client: reqwest::Client,
    /// Bodies at or under this size go up as one `Put Blob` (default
    /// 128 MiB, the toolkit's `maxSingleShotSize`). Tests shrink this to
    /// exercise the staged path with tiny payloads.
    pub single_shot_max: u64,
    /// Staged-path block size (default 8 MiB).
    pub block_size: usize,
    /// Maximum concurrently in-flight `Put Block` requests (default 8).
    pub max_in_flight: usize,
    /// Retry policy for each individual HTTP operation.
    policy: RetryPolicy,
}

impl BlobWriter {
    /// Wrap a pooled token-free client with default transfer parameters.
    #[must_use]
    pub fn new(client: reqwest::Client) -> Self {
        Self {
            client,
            single_shot_max: SINGLE_SHOT_MAX,
            block_size: BLOCK_SIZE,
            max_in_flight: MAX_IN_FLIGHT,
            policy: RetryPolicy,
        }
    }

    /// Upload exactly `total_len` bytes from `body` to `sas_url`.
    ///
    /// # Errors
    ///
    /// [`BackendError::Io`] when `body` ends before `total_len` bytes,
    /// [`BackendError::Blob`] on unexpected blob-endpoint statuses, plus the
    /// retry/transport errors of the retry policy.
    pub async fn upload(
        &self,
        sas_url: &str,
        mut body: impl AsyncRead + Send + Unpin,
        total_len: u64,
    ) -> Result<(), BackendError> {
        if total_len <= self.single_shot_max {
            self.upload_single_shot(sas_url, &mut body, total_len).await
        } else {
            self.upload_blocks(sas_url, &mut body, total_len).await
        }
    }

    async fn upload_single_shot(
        &self,
        sas_url: &str,
        body: &mut (impl AsyncRead + Send + Unpin),
        total_len: u64,
    ) -> Result<(), BackendError> {
        // The whole body is buffered so the request can be replayed on
        // retry; bounded by `single_shot_max`, and NAR-packed entries on the
        // staged path never come through here.
        let len = usize::try_from(total_len)
            .map_err(|_| BackendError::InvalidResponse("single-shot body exceeds usize".into()))?;
        let data = read_block(body, len).await?;
        if data.len() != len {
            return Err(BackendError::Io(short_body(total_len, data.len() as u64)));
        }
        tracing::debug!(
            url = redact_sas(sas_url),
            bytes = total_len,
            "put blob (single shot)"
        );
        let resp = self
            .policy
            .run("PutBlob", || {
                self.client
                    .put(sas_url)
                    .header("x-ms-blob-type", "BlockBlob")
                    .header("x-ms-version", MS_VERSION)
                    .header("Content-Type", "application/octet-stream")
                    .body(data.clone())
                    .send()
            })
            .await?;
        expect_2xx(&resp, "put blob")
    }

    async fn upload_blocks(
        &self,
        sas_url: &str,
        body: &mut (impl AsyncRead + Send + Unpin),
        total_len: u64,
    ) -> Result<(), BackendError> {
        tracing::debug!(
            url = redact_sas(sas_url),
            bytes = total_len,
            block_size = self.block_size,
            "put blob (staged blocks)"
        );
        // The permit is acquired BEFORE the next block is read, so at most
        // `max_in_flight` blocks are buffered in memory at any time -- the
        // semaphore doubles as the bounded staging channel.
        let semaphore = Arc::new(Semaphore::new(self.max_in_flight.max(1)));
        let mut tasks: JoinSet<Result<(), BackendError>> = JoinSet::new();
        let mut ids: Vec<String> = Vec::new();
        let mut sent: u64 = 0;
        let mut failed: Option<BackendError> = None;

        while sent < total_len {
            let permit = semaphore
                .clone()
                .acquire_owned()
                .await
                .expect("semaphore never closed");
            // Drain any finished uploads eagerly so a failed block stops the
            // producer instead of uploading the remainder for nothing.
            while let Some(done) = tasks.try_join_next() {
                collect(done, &mut failed);
            }
            if failed.is_some() {
                break;
            }
            let want = usize::try_from((total_len - sent).min(self.block_size as u64))
                .expect("block size fits usize");
            let data = read_block(body, want).await?;
            if data.len() != want {
                failed = Some(BackendError::Io(short_body(
                    total_len,
                    sent + data.len() as u64,
                )));
                break;
            }
            sent += data.len() as u64;
            let id = block_id(ids.len() as u64);
            ids.push(id.clone());
            let client = self.client.clone();
            let policy = self.policy;
            let url = with_params(
                sas_url,
                &format!("comp=block&blockid={}", encode_query_component(&id)),
            );
            tasks.spawn(async move {
                let _permit = permit;
                let resp = policy
                    .run("PutBlock", || {
                        client
                            .put(url.as_str())
                            .header("x-ms-version", MS_VERSION)
                            .body(data.clone())
                            .send()
                    })
                    .await?;
                expect_2xx(&resp, "put block")
            });
        }

        while let Some(done) = tasks.join_next().await {
            collect(done, &mut failed);
        }
        if let Some(err) = failed {
            return Err(err);
        }

        let mut xml = String::with_capacity(64 + ids.len() * 64);
        xml.push_str(r#"<?xml version="1.0" encoding="utf-8"?><BlockList>"#);
        for id in &ids {
            xml.push_str("<Latest>");
            xml.push_str(id);
            xml.push_str("</Latest>");
        }
        xml.push_str("</BlockList>");
        tracing::debug!(
            url = redact_sas(sas_url),
            blocks = ids.len(),
            "put block list"
        );
        let resp = self
            .policy
            .run("PutBlockList", || {
                self.client
                    .put(with_params(sas_url, "comp=blocklist"))
                    .header("x-ms-version", MS_VERSION)
                    .header("Content-Type", "application/xml")
                    .body(xml.clone())
                    .send()
            })
            .await?;
        expect_2xx(&resp, "put block list")
    }
}

/// Fold a `JoinSet` result into the first-error slot.
fn collect(
    joined: Result<Result<(), BackendError>, tokio::task::JoinError>,
    failed: &mut Option<BackendError>,
) {
    let outcome = joined.unwrap_or_else(|join_err| {
        Err(BackendError::InvalidResponse(format!(
            "block upload task panicked: {join_err}"
        )))
    });
    if let Err(e) = outcome
        && failed.is_none()
    {
        *failed = Some(e);
    }
}

fn short_body(expected: u64, got: u64) -> std::io::Error {
    std::io::Error::new(
        std::io::ErrorKind::UnexpectedEof,
        format!("body ended at {got} bytes, expected {expected}"),
    )
}

fn expect_2xx(resp: &reqwest::Response, context: &'static str) -> Result<(), BackendError> {
    let status = resp.status().as_u16();
    if (200..300).contains(&status) {
        Ok(())
    } else {
        Err(BackendError::Blob { status, context })
    }
}

/// Reader for cache blobs over `signed_download_url` (plain and ranged GET;
/// Azure and every known emulator support arbitrary `Range` requests).
#[derive(Clone, Debug)]
pub struct BlobReader {
    client: reqwest::Client,
    /// Retry policy for each GET.
    policy: RetryPolicy,
}

impl BlobReader {
    /// Wrap a pooled token-free client.
    #[must_use]
    pub fn new(client: reqwest::Client) -> Self {
        Self {
            client,
            policy: RetryPolicy,
        }
    }

    /// Ranged GET of `range` (half-open, exclusive end; sent as the
    /// inclusive `bytes=a-b` wire form).
    ///
    /// # Errors
    ///
    /// [`BackendError::Blob`] on non-success statuses, plus retry/transport
    /// errors.
    pub async fn get_range(
        &self,
        sas_url: &str,
        range: Range<u64>,
    ) -> Result<ByteStream, BackendError> {
        let header = format!("bytes={}-{}", range.start, range.end - 1);
        self.get_inner(sas_url, header).await
    }

    /// Open-ended ranged GET from `offset` to the end of the blob.
    ///
    /// # Errors
    ///
    /// Same as [`BlobReader::get_range`].
    pub async fn get_from(&self, sas_url: &str, offset: u64) -> Result<ByteStream, BackendError> {
        self.get_inner(sas_url, format!("bytes={offset}-")).await
    }

    async fn get_inner(&self, sas_url: &str, range: String) -> Result<ByteStream, BackendError> {
        tracing::debug!(url = redact_sas(sas_url), %range, "get blob");
        let resp = self
            .policy
            .run("GetBlob", || {
                self.client
                    .get(sas_url)
                    .header("Range", range.clone())
                    .send()
            })
            .await?;
        let status = resp.status().as_u16();
        if !matches!(status, 200 | 206) {
            return Err(BackendError::Blob {
                status,
                context: "get blob",
            });
        }
        Ok(ByteStream { resp })
    }
}

/// Incrementally consumable blob body.
///
/// A thin pull adapter over the HTTP response so the daemon can forward
/// chunks to nix without buffering whole NARs.
#[derive(Debug)]
pub struct ByteStream {
    resp: reqwest::Response,
}

impl ByteStream {
    /// Next body chunk; `None` at end of stream.
    ///
    /// # Errors
    ///
    /// [`BackendError::Transport`] when the connection drops mid-body.
    pub async fn chunk(&mut self) -> Result<Option<Bytes>, BackendError> {
        Ok(self.resp.chunk().await?)
    }

    /// Drain the stream into one buffer (used for bounded reads such as the
    /// packed-header probe; callers know the response is range-limited).
    ///
    /// # Errors
    ///
    /// Same as [`ByteStream::chunk`].
    pub async fn collect(mut self) -> Result<Vec<u8>, BackendError> {
        let mut out = Vec::new();
        while let Some(chunk) = self.chunk().await? {
            out.extend_from_slice(&chunk);
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn block_ids_are_equal_length_base64_of_padded_decimal() {
        let id0 = block_id(0);
        let id1 = block_id(1);
        let id_big = block_id(49_999);
        assert_eq!(id0.len(), id1.len());
        assert_eq!(id0.len(), id_big.len());
        assert_eq!(
            data_encoding::BASE64.decode(id_big.as_bytes()).unwrap(),
            b"00000000000000000000000000049999"
        );
    }

    #[test]
    fn query_component_encoding_covers_base64_alphabet() {
        assert_eq!(encode_query_component("AbZ09-_.~"), "AbZ09-_.~");
        assert_eq!(encode_query_component("a+b/c="), "a%2Bb%2Fc%3D");
    }

    #[test]
    fn sas_param_append_uses_ampersand_when_query_present() {
        assert_eq!(
            with_params("https://h/p?sig=x", "comp=blocklist"),
            "https://h/p?sig=x&comp=blocklist"
        );
        assert_eq!(
            with_params("https://h/p", "comp=blocklist"),
            "https://h/p?comp=blocklist"
        );
    }
}
