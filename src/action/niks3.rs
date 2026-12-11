//! Snapshot and push store outputs realized during the action.

use std::collections::{BTreeSet, HashSet};
use std::fs::{File, OpenOptions};
use std::io::{BufReader, BufWriter, Read as _, Write as _};
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use anyhow::Context as _;
use serde::Deserialize;
use tokio::io::{AsyncBufRead, AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _};
use tokio::process::{ChildStdin, Command};
use tokio::time::{Instant, sleep_until, timeout_at};

use crate::github::{self, Group, write_sanitized_block};
use crate::nar::{STORE_DIR, StoreHash, StorePath, StoreSnapshot};

use super::inputs::{DeltaConfig, DeltaRun};
use super::scrub_child_env;

const PUSH_TIMEOUT: Duration = Duration::from_mins(15);
const PUSH_RETRIES: u32 = 2;
const RETRY_DELAY: Duration = Duration::from_secs(1);
const MAX_REPLY_LINE: u64 = 64 * 1024;
const HASH_RECORD_LEN: usize = 33;

pub(super) async fn capture(config: DeltaConfig) -> anyhow::Result<()> {
    let file_id = data_encoding::HEXLOWER.encode(&rand::random::<[u8; 16]>());
    let snapshot_file = github::runner_temp().join(format!("gha-nix-cache-niks3-{file_id}.txt"));
    let path = snapshot_file.clone();
    let snapshot_records =
        tokio::task::spawn_blocking(move || write_snapshot(Path::new(STORE_DIR), &path)).await??;
    let delta = DeltaRun {
        config,
        snapshot_file,
        snapshot_records,
    };
    if let Err(error) = delta.save() {
        if let Err(cleanup) = tokio::fs::remove_file(&delta.snapshot_file).await {
            tracing::warn!(%cleanup, "could not remove an unsaved niks3 snapshot");
        }
        return Err(error);
    }
    Ok(())
}

fn write_snapshot(root: &Path, path: &Path) -> anyhow::Result<usize> {
    let snapshot = StoreSnapshot::capture(root).context("capturing niks3 store snapshot")?;
    let file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    let mut writer = BufWriter::new(file);
    let result = (|| {
        let mut records = 0;
        for hash in snapshot.hashes() {
            writeln!(writer, "{hash}")?;
            records += 1;
        }
        writer.flush()?;
        Ok(records)
    })();
    if result.is_err() {
        drop(writer);
        if let Err(error) = std::fs::remove_file(path) {
            tracing::warn!(%error, "could not remove an incomplete niks3 snapshot");
        }
    }
    result
}

fn read_snapshot(file: &Path, records: usize) -> anyhow::Result<StoreSnapshot> {
    let file = File::open(file).context("opening niks3 store snapshot")?;
    let len = records
        .checked_mul(HASH_RECORD_LEN)
        .context("invalid snapshot record count")?;
    anyhow::ensure!(
        file.metadata()?.len() == len as u64,
        "niks3 snapshot length changed"
    );
    let mut reader = BufReader::new(file);
    let mut hashes = HashSet::with_capacity(records);
    let mut record = [0; HASH_RECORD_LEN];
    for _ in 0..records {
        reader.read_exact(&mut record)?;
        let (hash, newline) = record.split_at(HASH_RECORD_LEN - 1);
        anyhow::ensure!(newline == b"\n", "malformed niks3 snapshot record");
        hashes.insert(StoreHash::parse(std::str::from_utf8(hash)?)?);
    }
    Ok(StoreSnapshot::from_hashes(hashes))
}

pub(super) async fn push_delta(delta: DeltaRun) -> anyhow::Result<()> {
    let file = delta.snapshot_file.clone();
    let records = delta.snapshot_records;
    let paths =
        tokio::task::spawn_blocking(move || delta_paths(Path::new(STORE_DIR), &file, records))
            .await??;
    let mut progress = Progress {
        pending: paths.iter().map(StorePath::as_str).collect(),
        ..Progress::default()
    };
    let count = progress.pending.len();
    if count != 0 {
        let _group = Group::new(&format!("niks3: pushing {count} realized store paths"));
        let result =
            push_pending(&delta.config, &mut progress, Instant::now() + PUSH_TIMEOUT).await;
        let summary = format!(
            "Acknowledged: {}; skipped: {}; rejected: {}; unconfirmed: {}",
            progress.acknowledged,
            progress.skipped,
            progress.rejected,
            progress.pending.len()
        );
        write_sanitized_block(&mut std::io::stdout().lock(), &[&summary])?;
        result?;
    }
    tokio::fs::remove_file(&delta.snapshot_file)
        .await
        .context("removing niks3 store snapshot")
}

#[expect(
    clippy::case_sensitive_file_extension_comparisons,
    reason = "Nix derivations use the lowercase .drv suffix"
)]
fn delta_paths(root: &Path, file: &Path, records: usize) -> anyhow::Result<Vec<StorePath>> {
    let mut paths = read_snapshot(file, records)?
        .delta(root)
        .context("scanning niks3 store delta")?;
    paths.retain(|path| !path.name().ends_with(".drv"));
    Ok(paths)
}

#[derive(Default)]
struct Progress<'a> {
    pending: BTreeSet<&'a str>,
    acknowledged: usize,
    skipped: usize,
    rejected: usize,
}

#[derive(Deserialize)]
struct Reply {
    path: String,
    status: ReplyStatus,
    skipped: Option<String>,
    other_build: Option<String>,
    message: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
enum ReplyStatus {
    Ok,
    Error,
}

async fn push_pending(
    config: &DeltaConfig,
    progress: &mut Progress<'_>,
    deadline: Instant,
) -> anyhow::Result<()> {
    for attempt in 0..=PUSH_RETRIES {
        let paths: Vec<_> = progress.pending.iter().copied().collect();
        if !push_once(config, &paths, progress, deadline).await? {
            anyhow::ensure!(
                progress.rejected == 0,
                "niks3 rejected one or more store paths"
            );
            return Ok(());
        }
        let next_attempt = Instant::now() + RETRY_DELAY * (attempt + 1);
        if attempt == PUSH_RETRIES || next_attempt >= deadline {
            break;
        }
        sleep_until(next_attempt).await;
    }
    anyhow::bail!("niks3 did not acknowledge all paths within the retry budget")
}

// True means the attempt had a transient failure and left paths to retry.
async fn push_once(
    config: &DeltaConfig,
    paths: &[&str],
    progress: &mut Progress<'_>,
    deadline: Instant,
) -> anyhow::Result<bool> {
    let binary: PathBuf = config.bin_dir.join("niks3");
    let mut child = scrub_child_env(&mut Command::new(&binary))
        .arg("push")
        .arg("--server-url")
        .arg(&config.server_url)
        .arg("--auth-token-script")
        .arg(&config.auth_token_script)
        .arg("--max-concurrent-uploads")
        .arg(config.max_concurrent_uploads.to_string())
        .arg("--stdin")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .context("starting niks3 push")?;
    let stdin = child.stdin.take().context("niks3 push stdin unavailable")?;
    let stdout = child
        .stdout
        .take()
        .context("niks3 push stdout unavailable")?;
    let stderr = child
        .stderr
        .take()
        .context("niks3 push stderr unavailable")?;
    let run = async {
        let (written, replies, diagnostics) = tokio::join!(
            write_paths(stdin, paths),
            read_replies(tokio::io::BufReader::new(stdout), progress),
            read_diagnostics(tokio::io::BufReader::new(stderr)),
        );
        let status = child.wait().await?;
        let retryable = replies? | diagnostics?;
        if !status.success() && !retryable {
            anyhow::bail!("niks3 push exited with {status}");
        }
        if let Err(error) = written
            && error.kind() != std::io::ErrorKind::BrokenPipe
        {
            return Err(error).context("streaming store paths to niks3");
        }
        if progress.pending.is_empty() {
            anyhow::ensure!(
                status.success(),
                "niks3 exited after acknowledging paths: {status}"
            );
            return Ok(false);
        }
        // A clean exit without one reply per input leaves those uploads unconfirmed.
        Ok(true)
    };
    timeout_at(deadline, run)
        .await
        .context("niks3 delta push timed out")?
}

async fn write_paths(mut stdin: ChildStdin, paths: &[&str]) -> std::io::Result<()> {
    for path in paths {
        stdin.write_all(path.as_bytes()).await?;
        stdin.write_all(b"\n").await?;
    }
    stdin.shutdown().await
}

async fn read_replies(
    mut reader: impl AsyncBufRead + Unpin,
    progress: &mut Progress<'_>,
) -> anyhow::Result<bool> {
    let mut line = Vec::new();
    let mut retryable = false;
    while let Some(complete) = read_line(&mut reader, &mut line).await? {
        anyhow::ensure!(complete, "niks3 reply exceeded the line limit");
        let reply: Reply = serde_json::from_slice(&line).context("invalid niks3 reply")?;
        if !progress.pending.contains(reply.path.as_str()) {
            continue;
        }
        match reply.status {
            ReplyStatus::Ok => {
                progress.pending.remove(reply.path.as_str());
                if reply.skipped.is_some() || reply.other_build.is_some() {
                    progress.skipped += 1;
                } else {
                    progress.acknowledged += 1;
                }
            }
            ReplyStatus::Error if reply.message.as_deref().is_some_and(transient_failure) => {
                retryable = true;
            }
            ReplyStatus::Error => {
                progress.pending.remove(reply.path.as_str());
                progress.rejected += 1;
            }
        }
    }
    Ok(retryable)
}

async fn read_diagnostics(mut reader: impl AsyncBufRead + Unpin) -> std::io::Result<bool> {
    let mut line = Vec::new();
    let mut retryable = false;
    while let Some(complete) = read_line(&mut reader, &mut line).await? {
        // Upstream diagnostics can include signed blob URLs. Inspect, never echo them.
        if complete && let Ok(text) = std::str::from_utf8(&line) {
            if text.contains("level=ERROR msg=\"Fatal error\"") {
                retryable = transient_failure(text);
            }
        } else if !complete && line.last() != Some(&b'\n') {
            skip_to_newline(&mut reader).await?;
        }
    }
    Ok(retryable)
}

async fn read_line(
    reader: &mut (impl AsyncBufRead + Unpin),
    line: &mut Vec<u8>,
) -> std::io::Result<Option<bool>> {
    line.clear();
    let bytes = reader
        .take(MAX_REPLY_LINE + 1)
        .read_until(b'\n', line)
        .await? as u64;
    Ok((bytes != 0).then_some(bytes <= MAX_REPLY_LINE))
}

async fn skip_to_newline(reader: &mut (impl AsyncBufRead + Unpin)) -> std::io::Result<()> {
    loop {
        let buf = reader.fill_buf().await?;
        if buf.is_empty() {
            return Ok(());
        }
        if let Some(pos) = buf.iter().position(|&b| b == b'\n') {
            reader.consume(pos + 1);
            return Ok(());
        }
        let len = buf.len();
        reader.consume(len);
    }
}

fn transient_failure(message: &str) -> bool {
    let bytes = message.as_bytes();
    if [
        "connection reset by peer",
        "connection refused",
        "broken pipe",
        "i/o timeout",
        "context deadline exceeded",
        "temporary failure in name resolution",
        "unexpected eof",
    ]
    .iter()
    .any(|needle| {
        bytes
            .windows(needle.len())
            .any(|part| part.eq_ignore_ascii_case(needle.as_bytes()))
    }) {
        return true;
    }
    ["server returned ", "http ", "status ", "status code "]
        .iter()
        .any(|prefix| {
            bytes
                .windows(prefix.len())
                .enumerate()
                .any(|(start, part)| {
                    if !part.eq_ignore_ascii_case(prefix.as_bytes()) {
                        return false;
                    }
                    let Some((code, suffix)) =
                        bytes[start + prefix.len()..].split_first_chunk::<3>()
                    else {
                        return false;
                    };
                    matches!(
                        code,
                        b"408" | b"429" | b"500" | b"502" | b"503" | b"504" | b"507"
                    ) && suffix.first().is_none_or(|byte| !byte.is_ascii_digit())
                })
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn delta_only_pushes_new_output_hashes() {
        let dir = tempfile::TempDir::new().unwrap();
        let root = dir.path().join("store");
        let snapshot = dir.path().join("snapshot");
        std::fs::create_dir(&root).unwrap();
        std::fs::write(root.join("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-before"), b"").unwrap();
        let records = write_snapshot(&root, &snapshot).unwrap();
        std::fs::write(root.join("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-same-hash"), b"").unwrap();
        std::fs::write(root.join("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb-output"), b"").unwrap();
        std::fs::write(
            root.join("cccccccccccccccccccccccccccccccc-source.drv"),
            b"",
        )
        .unwrap();
        let paths = delta_paths(&root, &snapshot, records).unwrap();
        assert_eq!(
            paths.iter().map(StorePath::basename).collect::<Vec<_>>(),
            ["bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb-output"]
        );
    }

    #[tokio::test]
    async fn retries_only_paths_without_a_success_or_permanent_rejection() {
        let mut progress = Progress {
            pending: BTreeSet::from(["first", "second", "third", "fourth"]),
            ..Progress::default()
        };
        let output = b"{\"path\":\"second\",\"status\":\"error\",\"message\":\"server returned 503: unavailable\"}\n\
            {\"path\":\"third\",\"status\":\"error\",\"message\":\"HTTP 403\"}\n\
            {\"path\":\"first\",\"status\":\"ok\"}\n\
            {\"path\":\"foreign\",\"status\":\"ok\"}\n\
            {\"path\":\"first\",\"status\":\"ok\"}\n";
        assert!(
            read_replies(output.as_slice(), &mut progress)
                .await
                .unwrap()
        );
        assert_eq!(progress.pending, BTreeSet::from(["second", "fourth"]));
        assert_eq!((progress.acknowledged, progress.rejected), (1, 1));
    }
}
