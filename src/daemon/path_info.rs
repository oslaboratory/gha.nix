//! Batch path metadata from Nix's version 1 JSON format.

use std::borrow::Cow;
use std::collections::HashMap;
use std::io;
use std::pin::Pin;
use std::process::{ExitStatus, Stdio};
use std::time::Duration;

use serde::Deserialize;
use tokio::io::{AsyncRead, AsyncReadExt as _};
use tokio::process::Command;
use tokio::time::timeout;

use crate::backend::ENV_RUNTIME_TOKEN;
use crate::nar::{STORE_DIR, StorePath, is_nix_base32_byte, nix_base32_encode};
use crate::otel::clear_export_env;

pub(super) const PATH_INFO_BATCH: usize = 128;
const QUERY_BUDGET: Duration = Duration::from_secs(30);
const STDOUT_LIMIT: u64 = 64 * 1024 * 1024;
const STDERR_LIMIT: u64 = 64 * 1024;

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PathInfo {
    /// Canonical `sha256:<nix-base32>` digest.
    pub nar_hash: String,
    pub nar_size: u64,
    /// Sorted, unique store basenames.
    pub references: Vec<String>,
    pub deriver: Option<String>,
    pub signatures: Vec<String>,
    pub ca: Option<String>,
    pub provenance: Option<String>,
}

pub trait PathInfoSource: Send + Sync + 'static {
    /// Missing paths are absent from the returned map.
    fn query_batch<'a>(
        &'a self,
        paths: &'a [StorePath],
    ) -> BoxFuture<'a, Result<HashMap<StorePath, PathInfo>, PathInfoError>>;
}

pub struct NixPathInfo;

#[derive(Debug, thiserror::Error)]
pub enum PathInfoError {
    #[error("nix path-info I/O: {0}")]
    Io(#[from] io::Error),
    #[error("nix path-info exceeded its 30-second batch budget")]
    Deadline,
    #[error("nix path-info output exceeded its size limit")]
    OutputLimit,
    #[error("nix daemon connection interrupted ({0})")]
    DaemonInterrupted(ExitStatus),
    #[error("nix path-info failed to resolve a store path ({0})")]
    MissingPath(ExitStatus),
    #[error("nix path-info failed ({0})")]
    Exit(ExitStatus),
    #[error("invalid nix path-info JSON: {0}")]
    Json(#[from] serde_json::Error),
    #[error("invalid nix path-info field {0}")]
    Field(&'static str),
}

impl PathInfoSource for NixPathInfo {
    fn query_batch<'a>(
        &'a self,
        paths: &'a [StorePath],
    ) -> BoxFuture<'a, Result<HashMap<StorePath, PathInfo>, PathInfoError>> {
        Box::pin(async move {
            let mut records = HashMap::with_capacity(paths.len());
            for batch in paths.chunks(PATH_INFO_BATCH) {
                records.extend(
                    timeout(QUERY_BUDGET, query_resilient(batch))
                        .await
                        .map_err(|_| PathInfoError::Deadline)??,
                );
            }
            Ok(records)
        })
    }
}

async fn query_resilient(
    paths: &[StorePath],
) -> Result<HashMap<StorePath, PathInfo>, PathInfoError> {
    resolve_with_bisection(paths, query).await
}
async fn resolve_with_bisection<'a, F, Fut>(
    paths: &'a [StorePath],
    mut run: F,
) -> Result<HashMap<StorePath, PathInfo>, PathInfoError>
where
    F: FnMut(&'a [StorePath]) -> Fut,
    Fut: Future<Output = Result<HashMap<StorePath, PathInfo>, PathInfoError>>,
{
    let mut recovered = HashMap::with_capacity(paths.len());
    let mut pending = vec![paths];
    let mut retried_root = false;
    while let Some(slice) = pending.pop() {
        let result = match run(slice).await {
            Err(PathInfoError::DaemonInterrupted(_))
                if slice.len() == paths.len() && !retried_root =>
            {
                retried_root = true;
                run(slice).await
            }
            result => result,
        };
        match result {
            Ok(records) => recovered.extend(records),
            Err(PathInfoError::MissingPath(_)) if slice.len() == 1 => {}
            Err(
                PathInfoError::MissingPath(_)
                | PathInfoError::DaemonInterrupted(_)
                | PathInfoError::Exit(_)
                | PathInfoError::Json(_)
                | PathInfoError::Field(_)
                | PathInfoError::OutputLimit,
            ) if slice.len() > 1 => {
                let mid = slice.len() / 2;
                pending.push(&slice[mid..]);
                pending.push(&slice[..mid]);
            }
            // A service-wide failure on a single path cannot be isolated further.
            Err(error) if recovered.is_empty() => return Err(error),
            Err(error) => {
                tracing::warn!(%error, "stopping bisected nix path-info queries");
                break;
            }
        }
    }
    Ok(recovered)
}

async fn query(paths: &[StorePath]) -> Result<HashMap<StorePath, PathInfo>, PathInfoError> {
    let mut child = clear_export_env(&mut Command::new("nix"))
        .env_remove("GITHUB_TOKEN")
        .env_remove("INPUT_GITHUB-TOKEN")
        .env_remove(ENV_RUNTIME_TOKEN)
        .env_remove("OTEL_EXPORTER_OTLP_ENDPOINT")
        .env_remove("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT")
        .env_remove("OTEL_EXPORTER_OTLP_METRICS_ENDPOINT")
        .env_remove("OTEL_EXPORTER_OTLP_LOGS_ENDPOINT")
        .env_remove("OTEL_EXPORTER_OTLP_HEADERS")
        .env_remove("OTEL_EXPORTER_OTLP_TRACES_HEADERS")
        .env_remove("OTEL_EXPORTER_OTLP_METRICS_HEADERS")
        .env_remove("OTEL_EXPORTER_OTLP_LOGS_HEADERS")
        .env_remove("OTEL_EXPORTER_OTLP_CLIENT_KEY")
        .env_remove("OTEL_EXPORTER_OTLP_TRACES_CLIENT_KEY")
        .env_remove("OTEL_EXPORTER_OTLP_METRICS_CLIENT_KEY")
        .env_remove("OTEL_EXPORTER_OTLP_LOGS_CLIENT_KEY")
        .args(["--extra-experimental-features", "nix-command"])
        .args(["path-info", "--json", "--json-format", "1", "--"])
        .args(paths.iter().map(StorePath::as_str))
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| io::Error::other("missing stdout pipe"))?;
    let stderr = child
        .stderr
        .take()
        .ok_or_else(|| io::Error::other("missing stderr pipe"))?;
    let (status, stdout, stderr) = tokio::try_join!(
        async { Ok::<_, PathInfoError>(child.wait().await?) },
        read_output(stdout, STDOUT_LIMIT),
        read_output(stderr, STDERR_LIMIT),
    )?;
    if !status.success() {
        return Err(classify_exit(status, &String::from_utf8_lossy(&stderr)));
    }
    parse_v1(&stdout)
}

async fn read_output(reader: impl AsyncRead + Unpin, limit: u64) -> Result<Vec<u8>, PathInfoError> {
    let mut bytes = Vec::new();
    if reader.take(limit + 1).read_to_end(&mut bytes).await? as u64 > limit {
        return Err(PathInfoError::OutputLimit);
    }
    Ok(bytes)
}

fn classify_exit(status: ExitStatus, stderr: &str) -> PathInfoError {
    if stderr.contains("Permission denied") || stderr.contains("Operation not permitted") {
        return PathInfoError::Exit(status);
    }
    if [
        "Connection refused",
        "Connection reset by peer",
        "Broken pipe",
        "unexpected end-of-file",
        "Connection timed out",
        "Resource temporarily unavailable",
    ]
    .iter()
    .any(|&message| stderr.contains(message))
    {
        return PathInfoError::DaemonInterrupted(status);
    }
    if stderr.lines().any(|line| {
        line.contains("path '")
            && line.contains(STORE_DIR)
            && (line.contains("is not valid") || line.contains("does not exist"))
    }) {
        return PathInfoError::MissingPath(status);
    }
    PathInfoError::Exit(status)
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Record {
    nar_hash: String,
    nar_size: u64,
    references: Vec<String>,
    deriver: Option<String>,
    #[serde(default)]
    signatures: Vec<String>,
    ca: Option<String>,
    provenance: Option<serde_json::Value>,
}

fn parse_v1(raw: &[u8]) -> Result<HashMap<StorePath, PathInfo>, PathInfoError> {
    let records: HashMap<String, Option<Record>> = serde_json::from_slice(raw)?;
    let mut paths = HashMap::with_capacity(records.len());
    for (path, record) in records {
        let Some(mut record) = record else { continue };
        let path = StorePath::parse(&path).map_err(|_| PathInfoError::Field("store path"))?;
        let digest = sha256_base32(&record.nar_hash).ok_or(PathInfoError::Field("narHash"))?;
        for reference in &mut record.references {
            shorten_path(reference, "references")?;
        }
        record.references.sort_unstable();
        record.references.dedup();
        let mut deriver = record.deriver.filter(|path| path != "unknown-deriver");
        if let Some(path) = &mut deriver {
            shorten_path(path, "deriver")?;
        }
        paths.insert(
            path,
            PathInfo {
                nar_hash: format!("sha256:{digest}"),
                nar_size: record.nar_size,
                references: record.references,
                deriver,
                signatures: record.signatures,
                ca: record.ca,
                provenance: record.provenance.map(|value| value.to_string()),
            },
        );
    }
    Ok(paths)
}

fn shorten_path(path: &mut String, field: &'static str) -> Result<(), PathInfoError> {
    StorePath::validated_hash(path).map_err(|_| PathInfoError::Field(field))?;
    drop(path.drain(..=STORE_DIR.len()));
    Ok(())
}

pub(super) fn sha256_base32(raw: &str) -> Option<Cow<'_, str>> {
    let bytes = if let Some(digest) = raw.strip_prefix("sha256-") {
        data_encoding::BASE64.decode(digest.as_bytes()).ok()?
    } else {
        let digest = raw.strip_prefix("sha256:")?;
        match digest.len() {
            52 if digest.starts_with(['0', '1']) && digest.bytes().all(is_nix_base32_byte) => {
                return Some(Cow::Borrowed(digest));
            }
            64 => data_encoding::HEXLOWER.decode(digest.as_bytes()).ok()?,
            44 => data_encoding::BASE64.decode(digest.as_bytes()).ok()?,
            _ => return None,
        }
    };
    (bytes.len() == 32).then(|| Cow::Owned(nix_base32_encode(&bytes)))
}

#[cfg(test)]
mod tests {
    use std::os::unix::process::ExitStatusExt as _;
    use std::process::ExitStatus;

    use super::{PathInfoError, classify_exit, parse_v1, sha256_base32};
    use crate::nar::{StorePath, nix_base32_encode};

    #[test]
    fn parses_v1_with_null_paths_and_keeps_signature_metadata() {
        let digest = data_encoding::BASE64.encode(&[7; 32]);
        let path = "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-package";
        let raw = format!(
            r#"{{"{path}": {{
            "narHash": "sha256-{digest}", "narSize": 120,
            "references": ["/nix/store/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb-dep", "{path}"],
            "deriver": "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-package.drv",
            "signatures": ["cache:signature"], "ca": "fixed:sha256:abc",
            "provenance": {{ "source" : [ "builder" ] }}
        }}, "/nix/store/cccccccccccccccccccccccccccccccc-gone": null}}"#
        );
        let records = parse_v1(raw.as_bytes()).unwrap();
        let info = &records[&StorePath::parse(path).unwrap()];
        assert_eq!(records.len(), 1);
        assert_eq!(
            info.nar_hash,
            format!("sha256:{}", nix_base32_encode(&[7; 32]))
        );
        assert_eq!(
            info.references,
            [
                "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-package",
                "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb-dep",
            ]
        );
        assert_eq!(
            info.deriver.as_deref(),
            Some("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-package.drv")
        );
        assert_eq!(info.signatures, ["cache:signature"]);
        assert_eq!(info.ca.as_deref(), Some("fixed:sha256:abc"));
        assert_eq!(
            info.provenance.as_deref(),
            Some(r#"{"source":["builder"]}"#)
        );
    }

    #[test]
    fn rejects_sha256_with_noncanonical_padding() {
        assert!(sha256_base32(&format!("sha256:2{}", "0".repeat(51))).is_none());
        assert!(sha256_base32(&format!("sha256-{}", "0".repeat(52))).is_none());
        assert!(sha256_base32("sha256-c2hvcnQ=").is_none());
    }

    #[test]
    fn permission_denied_is_not_a_retryable_daemon_disconnect() {
        let status = ExitStatus::from_raw(256);
        assert!(matches!(
            classify_exit(status, "error: daemon connection reset: Permission denied"),
            PathInfoError::Exit(_)
        ));
        assert!(matches!(
            classify_exit(status, "error: Connection reset by peer"),
            PathInfoError::DaemonInterrupted(_)
        ));
    }

    #[tokio::test]
    async fn bisection_isolates_missing_path_in_logarithmic_calls() {
        use std::collections::HashMap;
        use std::sync::atomic::{AtomicUsize, Ordering};

        use super::{PathInfo, resolve_with_bisection};

        let paths: Vec<StorePath> = (0_u8..16)
            .map(|i| StorePath::parse(&format!("/nix/store/{i:032}-pkg{i}")).unwrap())
            .collect();
        let missing = paths[11].clone();
        let calls = AtomicUsize::new(0);
        let records = resolve_with_bisection(&paths, |slice| {
            let calls = &calls;
            let missing = &missing;
            async move {
                calls.fetch_add(1, Ordering::Relaxed);
                if slice.iter().any(|path| path == missing) {
                    return Err(PathInfoError::MissingPath(ExitStatus::from_raw(256)));
                }
                let mut map = HashMap::with_capacity(slice.len());
                for path in slice {
                    map.insert(
                        path.clone(),
                        PathInfo {
                            nar_hash: format!("sha256:{}", nix_base32_encode(&[1; 32])),
                            nar_size: 10,
                            references: Vec::new(),
                            deriver: None,
                            signatures: Vec::new(),
                            ca: None,
                            provenance: None,
                        },
                    );
                }
                Ok(map)
            }
        })
        .await
        .unwrap();
        assert_eq!(records.len(), 15);
        assert!(!records.contains_key(&missing));
        assert_eq!(calls.load(Ordering::Relaxed), 9);
    }
}
