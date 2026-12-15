#![expect(
    clippy::missing_panics_doc,
    reason = "test fixture helpers panic on setup failure"
)]

//! Physical store files with an in-memory source of their logical Nix metadata.

use std::collections::HashMap;
use std::fs;
use std::io::Write as _;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use gha_nix_cache::backend::{CacheClass, UploadPayload, UploadRequest};
use gha_nix_cache::daemon::DaemonHandle;
use gha_nix_cache::daemon::config::DaemonConfig;
use gha_nix_cache::daemon::control::Control;
use gha_nix_cache::daemon::path_info::{BoxFuture, PathInfo, PathInfoError, PathInfoSource};
use gha_nix_cache::nar::{
    Compression, NarInfo, STORE_DIR, StorePath, encode_path, nix_base32_encode,
};
use parking_lot::Mutex;
use sha2::{Digest as _, Sha256};
use tempfile::{NamedTempFile, TempDir};

pub const HASH_A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
pub const HASH_B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
pub const PROVENANCE: &str = r#"{ "builder" : "test-runner", "notes" : "hello\nworld" }"#;
pub const RPC_TIMEOUT: Duration = Duration::from_secs(8);

pub struct TestStore {
    dir: TempDir,
    root: PathBuf,
    source: Arc<FakePathInfoSource>,
}

impl TestStore {
    #[must_use]
    pub fn new() -> Self {
        let dir = TempDir::new().unwrap();
        let root = dir.path().join("store");
        fs::create_dir(&root).unwrap();
        Self {
            dir,
            root,
            source: Arc::default(),
        }
    }

    #[must_use]
    pub fn config(&self, label: &str) -> DaemonConfig {
        let dir = self.dir.path().join(label);
        fs::create_dir(&dir).unwrap();
        DaemonConfig {
            state_file: dir.join("state.json"),
            store_root: self.root.clone(),
            spool_dir: dir.join("spool"),
            determinate_socket: dir.join("events.sock"),
            passive_capture: false,
            ..DaemonConfig::default()
        }
    }

    #[must_use]
    pub fn path_info(&self) -> Arc<dyn PathInfoSource> {
        self.source.clone()
    }

    #[must_use]
    pub fn realize(&self, hash: &str, name: &str, content: &[u8]) -> Output {
        let path = StorePath::parse(&format!("{STORE_DIR}/{hash}-{name}")).unwrap();
        let physical = self.root.join(path.basename());
        fs::write(&physical, content).unwrap();
        let mut nar = Vec::new();
        encode_path(&physical, &mut nar).unwrap();
        let nar_hash = sha256(&nar);
        self.source.0.lock().insert(
            path.clone(),
            PathInfo {
                nar_size: nar.len() as u64,
                nar_hash: nar_hash.clone(),
                references: Vec::new(),
                deriver: None,
                signatures: Vec::new(),
                ca: None,
                provenance: Some(PROVENANCE.to_owned()),
            },
        );
        Output {
            path,
            nar,
            nar_hash,
        }
    }
}

impl Default for TestStore {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Default)]
struct FakePathInfoSource(Mutex<HashMap<StorePath, PathInfo>>);

impl PathInfoSource for FakePathInfoSource {
    fn query_batch<'a>(
        &'a self,
        paths: &'a [StorePath],
    ) -> BoxFuture<'a, Result<HashMap<StorePath, PathInfo>, PathInfoError>> {
        Box::pin(async move {
            let stored = self.0.lock();
            let metadata = paths
                .iter()
                .filter_map(|path| Some((path.clone(), stored.get(path)?.clone())))
                .collect();
            Ok(metadata)
        })
    }
}

pub struct Output {
    pub path: StorePath,
    pub nar: Vec<u8>,
    nar_hash: String,
}

impl Output {
    #[must_use]
    pub fn narinfo(&self, url: String, compression: Compression, encoded: &[u8]) -> NarInfo {
        let mut narinfo = NarInfo::new(
            self.path.to_string(),
            url,
            compression,
            self.nar_hash.clone(),
            self.nar.len() as u64,
        );
        narinfo.file_hash = Some(sha256(encoded));
        narinfo.file_size = Some(encoded.len() as u64);
        narinfo.set_provenance(Some(PROVENANCE.to_owned())).unwrap();
        narinfo
    }

    #[must_use]
    pub fn upload(&self, class: CacheClass) -> (NamedTempFile, UploadRequest) {
        let bytes = zstd::encode_all(self.nar.as_slice(), 1).unwrap();
        let mut file = NamedTempFile::new().unwrap();
        file.write_all(&bytes).unwrap();
        let narinfo = self.narinfo(
            format!("nar/{}.nar.zst", self.path.hash()),
            Compression::Zstd,
            &bytes,
        );
        let request = UploadRequest {
            narinfo,
            hash: self.path.hash(),
            class,
            zstd_len: bytes.len() as u64,
            payload: UploadPayload::File(file.path().to_owned()),
        };
        (file, request)
    }
}

#[must_use]
pub fn control(daemon: &DaemonHandle) -> Control {
    Control::new(daemon.port(), daemon.token().to_owned(), RPC_TIMEOUT)
}

#[must_use]
pub fn http() -> reqwest::Client {
    reqwest::Client::builder()
        .no_proxy()
        .timeout(RPC_TIMEOUT)
        .build()
        .unwrap()
}

#[must_use]
pub fn sha256(bytes: &[u8]) -> String {
    format!("sha256:{}", nix_base32_encode(&Sha256::digest(bytes)))
}
