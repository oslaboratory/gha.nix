#[path = "support/mock_cache.rs"]
pub mod mock_cache;

use std::io::Write as _;
use std::time::Duration;

use bytes::Bytes;
use gha_nix_cache::backend::{
    BackendError, CacheClass, UploadOutcome, UploadPayload, UploadRequest, write_packed_header,
};
use gha_nix_cache::nar::{Compression, NarInfo, STORE_DIR, StoreHash};
use http_body_util::BodyExt as _;
use mock_cache::{Call, MockCache};
use tempfile::NamedTempFile;
use tokio::time::timeout;

const HASH_A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const HASH_B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

fn request(hash: &str, class: CacheClass, bytes: &[u8]) -> (NamedTempFile, UploadRequest) {
    let mut file = NamedTempFile::new().unwrap();
    file.write_all(bytes).unwrap();
    let zstd_len = bytes.len() as u64;
    let mut narinfo = NarInfo::new(
        format!("{STORE_DIR}/{hash}-fixture"),
        format!("nar/{hash}.nar.zst"),
        Compression::Zstd,
        format!("sha256:{}", "0".repeat(52)),
        zstd_len,
    );
    narinfo.file_size = Some(zstd_len);
    let request = UploadRequest {
        narinfo,
        hash: StoreHash::parse(hash).unwrap(),
        class,
        zstd_len,
        payload: UploadPayload::File(file.path().to_owned()),
    };
    (file, request)
}

#[tokio::test]
async fn put_lookup_and_stream_preserve_large_packed_header_and_nar() {
    let service = MockCache::start().await;
    let backend = service.backend();
    let bytes = Bytes::from_static(b"original zstd payload");
    let (_file, mut request) = request(HASH_A, CacheClass::Durable, &bytes);
    request
        .narinfo
        .set_provenance(Some(format!(
            r#"{{"content":"{}"}}"#,
            "x".repeat(70 * 1024)
        )))
        .unwrap();
    let header = write_packed_header(&request.narinfo).unwrap();
    assert!(matches!(
        backend.upload(&request).await.unwrap(),
        UploadOutcome::Uploaded { .. }
    ));
    let found = backend.lookup(request.hash).await.unwrap().unwrap();
    assert_eq!(found.narinfo, request.narinfo);
    let stream = backend.open_nar(request.hash).await.unwrap().unwrap();
    assert_eq!(stream.class, CacheClass::Durable);
    assert_eq!(stream.zstd_len, bytes.len() as u64);
    assert_eq!(stream.body.collect().await.unwrap().to_bytes(), bytes);
    let calls = service.calls();
    assert!(
        calls.iter().any(
            |call| matches!(call, Call::PutBlob { len } if *len == header.len() + bytes.len())
        )
    );
    assert!(calls.iter().any(|call| {
        matches!(call, Call::GetBlob { range: Some(range), if_match: Some(_) }
            if range == &format!("bytes=65536-{}", header.len() - 1))
    }));
}

#[tokio::test]
async fn duplicate_upload_is_already_present_without_sending_another_blob() {
    let service = MockCache::start().await;
    let backend = service.backend();
    let (_file, request) = request(HASH_A, CacheClass::Durable, b"payload");
    assert!(matches!(
        backend.upload(&request).await.unwrap(),
        UploadOutcome::Uploaded { .. }
    ));
    assert!(matches!(
        backend.upload(&request).await.unwrap(),
        UploadOutcome::AlreadyPresent { .. }
    ));
    assert_eq!(
        service
            .calls()
            .iter()
            .filter(|call| matches!(call, Call::PutBlob { .. }))
            .count(),
        1
    );
}

#[tokio::test]
async fn durable_entries_take_precedence_and_reads_continue_while_writes_are_gated() {
    let service = MockCache::start().await;
    let backend = service.backend();
    let hash = StoreHash::parse(HASH_A).unwrap();
    assert!(backend.lookup(hash).await.unwrap().is_none());
    let (_passive_file, passive) = request(HASH_A, CacheClass::Passive, b"passive");
    backend.upload(&passive).await.unwrap();
    assert_eq!(
        backend.lookup(hash).await.unwrap().unwrap().class,
        CacheClass::Passive
    );
    let (_durable_file, durable) = request(HASH_A, CacheClass::Durable, b"durable");
    backend.upload(&durable).await.unwrap();
    let retry_after = Duration::from_secs(7);
    service.limit_next_create(retry_after);
    let (_blocked_file, blocked) = request(HASH_B, CacheClass::Durable, b"pending");
    assert_eq!(
        backend.upload(&blocked).await.unwrap(),
        UploadOutcome::RateLimited {
            retry_after: Some(retry_after)
        }
    );
    let calls_before = service.calls().len();
    assert!(matches!(
        backend.upload(&blocked).await.unwrap(),
        UploadOutcome::RateLimited { .. }
    ));
    assert_eq!(service.calls().len(), calls_before);
    assert_eq!(
        backend.lookup(hash).await.unwrap().unwrap().class,
        CacheClass::Durable
    );
}

#[tokio::test]
async fn finalize_timeout_reconciles_commit_without_replaying_the_write() {
    let service = MockCache::start().await;
    let backend = service.backend();
    service.timeout_next_finalize_after_commit();
    let (_file, request) = request(HASH_A, CacheClass::Durable, b"payload");
    assert!(matches!(
        backend.upload(&request).await.unwrap(),
        UploadOutcome::AlreadyPresent { .. }
    ));
    let calls = service.calls();
    let rpcs: Vec<_> = calls
        .iter()
        .filter_map(|call| match call {
            Call::Rpc { name, .. } => Some(name.as_str()),
            Call::GetBlob { .. } | Call::PutBlob { .. } => None,
        })
        .collect();
    assert_eq!(
        rpcs,
        [
            "CreateCacheEntry",
            "FinalizeCacheEntryUpload",
            "GetCacheEntryDownloadURL"
        ]
    );
    assert_eq!(
        backend.lookup(request.hash).await.unwrap().unwrap().narinfo,
        request.narinfo
    );
}

#[tokio::test]
async fn finalize_without_a_committed_entry_still_fails() {
    let service = MockCache::start().await;
    let backend = service.backend();
    service.reject_next_finalize();
    let (_file, request) = request(HASH_A, CacheClass::Durable, b"payload");
    assert!(matches!(
        backend.upload(&request).await,
        Err(BackendError::UncertainCommit {
            operation: "FinalizeCacheEntryUpload",
            ..
        })
    ));
}

#[tokio::test]
async fn interrupted_nar_resumes_at_the_first_unread_byte_with_the_same_etag() {
    timeout(Duration::from_secs(5), async {
        let service = MockCache::start().await;
        let backend = service.backend();
        let bytes = Bytes::from_static(b"abcdefghijklmnopqrstuvwxyz0123456789");
        let (_file, request) = request(HASH_A, CacheClass::Durable, &bytes);
        let header_len = write_packed_header(&request.narinfo).unwrap().len();
        backend.upload(&request).await.unwrap();

        let prefix_len = 12;
        let disconnect = service.interrupt_next_nar(header_len + prefix_len);
        let mut stream = backend.open_nar(request.hash).await.unwrap().unwrap().body;
        let mut received = Vec::new();
        while received.len() < prefix_len {
            let frame = stream.frame().await.unwrap().unwrap();
            received.extend_from_slice(&frame.into_data().unwrap());
        }
        assert_eq!(received.as_slice(), &bytes[..prefix_len]);
        disconnect.send(()).unwrap();
        received.extend_from_slice(&stream.collect().await.unwrap().to_bytes());
        assert_eq!(received.as_slice(), bytes.as_ref());

        let calls = service.calls();
        let gets: Vec<_> = calls
            .iter()
            .filter_map(|call| match call {
                Call::GetBlob { range, if_match } => Some((range.as_deref(), if_match.as_deref())),
                _ => None,
            })
            .collect();
        assert_eq!(gets.len(), 2);
        assert_eq!(gets[0], (Some("bytes=0-"), None));
        assert_eq!(
            gets[1].0,
            Some(format!("bytes={}-", header_len + prefix_len).as_str())
        );
        assert!(gets[1].1.is_some());
    })
    .await
    .unwrap();
}
