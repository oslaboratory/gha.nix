use std::fs;
use std::net::SocketAddr;
use std::num::NonZeroUsize;
use std::os::unix::fs::symlink;
use std::path::PathBuf;
use std::process::{Command as Process, Stdio};
use std::time::Duration;

use clap::{CommandFactory as _, Parser as _, error::ErrorKind};
use gha_nix_cache::Cli;
use tokio::io::AsyncWriteExt as _;
use tokio::time::timeout;

#[test]
fn parses_explicit_daemon_settings_and_global_log_filter() {
    let matches = Cli::command()
        .try_get_matches_from([
            "gha-nix-cache",
            "daemon",
            "--listen",
            "127.0.0.1:14000",
            "--upload-jobs",
            "2",
            "--state-file",
            "state.json",
            "--passive-cache=false",
            "--secrets-from-stdin",
            "--log-level",
            "gha_nix_cache=debug",
        ])
        .unwrap();
    let daemon = matches.subcommand_matches("daemon").unwrap();
    assert_eq!(
        daemon.get_one::<SocketAddr>("listen").copied(),
        Some("127.0.0.1:14000".parse().unwrap())
    );
    assert_eq!(
        daemon.get_one::<NonZeroUsize>("upload_jobs").copied(),
        NonZeroUsize::new(2)
    );
    assert_eq!(
        daemon.get_one::<PathBuf>("state_file"),
        Some(&PathBuf::from("state.json"))
    );
    assert_eq!(daemon.get_one::<bool>("passive_cache"), Some(&false));
    assert!(daemon.get_flag("secrets_from_stdin"));
    assert_eq!(
        matches.get_one::<String>("log_level").map(String::as_str),
        Some("gha_nix_cache=debug")
    );
}

#[tokio::test]
async fn malformed_daemon_secrets_do_not_echo_input_or_fall_back_to_env() {
    let mut child = tokio::process::Command::new(env!("CARGO_BIN_EXE_gha-nix-cache"))
        .args(["daemon", "--secrets-from-stdin", "--listen", "0.0.0.0:0"])
        .env_clear()
        .env("ACTIONS_RESULTS_URL", "https://cache.example.invalid/")
        .env("ACTIONS_RUNTIME_TOKEN", "fixture-runtime-env")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let malformed = concat!(
        r#"{"results_url":"http://127.0.0.1:1","runtime_token":"fixture-runtime","#,
        r#""otel":"fixture-otel"}"#,
    );
    stdin.write_all(malformed.as_bytes()).await.unwrap();
    drop(stdin);
    let output = timeout(Duration::from_secs(5), child.wait_with_output())
        .await
        .unwrap()
        .unwrap();
    assert!(!output.status.success());
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(
        stderr.contains("invalid daemon secrets on stdin"),
        "{stderr}"
    );
    for secret in ["fixture-runtime", "fixture-otel"] {
        assert!(!stderr.contains(secret));
        assert!(!String::from_utf8_lossy(&output.stdout).contains(secret));
    }
}

#[test]
fn action_boolean_overrides_accept_explicit_values_and_bare_true() {
    let stop = Cli::command()
        .try_get_matches_from(["gha-nix-cache", "action-stop", "--passive-cleanup", "false"])
        .unwrap();
    let post = stop.subcommand_matches("action-stop").unwrap();
    assert_eq!(post.get_one::<bool>("passive_cleanup"), Some(&false));

    let start = Cli::command()
        .try_get_matches_from(["gha-nix-cache", "action-start", "--passive-cleanup"])
        .unwrap();
    let main = start.subcommand_matches("action-start").unwrap();
    assert_eq!(main.get_one::<bool>("passive_cleanup"), Some(&true));
}

#[test]
fn action_start_refuses_to_write_through_a_symlinked_daemon_log() {
    let dir = tempfile::tempdir().unwrap();
    let target = dir.path().join("unrelated");
    let log = dir.path().join("gha-nix-cache.log");
    fs::write(&target, b"keep this file").unwrap();
    symlink(&target, &log).unwrap();
    let output = Process::new(env!("CARGO_BIN_EXE_gha-nix-cache"))
        .arg("action-start")
        .arg("--state-file")
        .arg(dir.path().join("state.json"))
        .env_clear()
        .env("RUNNER_TEMP", dir.path())
        .env("GITHUB_STATE", dir.path().join("github-state"))
        .env("ACTIONS_RESULTS_URL", "https://cache.example.invalid/")
        .env("ACTIONS_RUNTIME_TOKEN", "fixture-runtime")
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("checking daemon log"));
    assert!(fs::symlink_metadata(log).unwrap().file_type().is_symlink());
    assert_eq!(fs::read(target).unwrap(), b"keep this file");
}

#[test]
fn rejects_retired_flags_and_selftest() {
    for (subcommand, flag) in [
        ("action-start", "--annotations=none"),
        ("daemon", "--upstream=https://cache.example.com"),
        ("action-start", "--startup-budget-ms=1000"),
        ("action-start", "--enforce-budget=true"),
        ("daemon", "--uring"),
    ] {
        let error = Cli::try_parse_from(["gha-nix-cache", subcommand, flag]).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::UnknownArgument, "{flag}");
    }
    assert!(Cli::try_parse_from(["gha-nix-cache", "selftest"]).is_err());
}

#[test]
fn zero_retention_passive_cleanup_needs_no_credentials() {
    let output = Process::new(env!("CARGO_BIN_EXE_gha-nix-cache"))
        .args([
            "--log-level",
            "error",
            "passive-cleanup",
            "--retention-days",
            "0",
        ])
        .env_clear()
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(output.stdout, b"{\"deleted\":0}\n");
}

#[test]
fn action_start_none_mode_without_credentials_or_otel_skips_daemon() {
    for (env_key, env_val, args) in [
        ("ACTIONS_CACHE_MODE", "none", vec!["action-start"]),
        (
            "INPUT_CACHE-MODE",
            "none",
            vec!["action-start", "--cache-mode", "none"],
        ),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path().join("home");
        fs::create_dir_all(&home).unwrap();
        let state_file = dir.path().join("state.json");
        let gh_state = dir.path().join("github-state");
        let gh_env = dir.path().join("github-env");
        let output = Process::new(env!("CARGO_BIN_EXE_gha-nix-cache"))
            .args(&args)
            .arg("--state-file")
            .arg(&state_file)
            .env_clear()
            .env("HOME", &home)
            .env("RUNNER_TEMP", dir.path())
            .env("GITHUB_STATE", &gh_state)
            .env("GITHUB_ENV", &gh_env)
            .env(env_key, env_val)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(!state_file.exists());
        assert!(!home.join(".config/nix/nix.conf").exists());
        let stop = Process::new(env!("CARGO_BIN_EXE_gha-nix-cache"))
            .arg("action-stop")
            .env_clear()
            .env("HOME", &home)
            .env("RUNNER_TEMP", dir.path())
            .output()
            .unwrap();
        assert!(
            stop.status.success(),
            "{}",
            String::from_utf8_lossy(&stop.stderr)
        );
    }
}

#[tokio::test]
async fn action_start_and_stop_none_mode_with_otel_runs_without_cache_credentials() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("home");
    fs::create_dir_all(&home).unwrap();
    let state_file = dir.path().join("state.json");
    let gh_state = dir.path().join("github-state");
    let gh_env = dir.path().join("github-env");
    let mut start_cmd = tokio::process::Command::new(env!("CARGO_BIN_EXE_gha-nix-cache"));
    start_cmd
        .args(["action-start", "--state-file"])
        .arg(&state_file)
        .env_clear()
        .env("HOME", &home)
        .env("RUNNER_TEMP", dir.path())
        .env("GITHUB_STATE", &gh_state)
        .env("GITHUB_ENV", &gh_env)
        .env("ACTIONS_CACHE_MODE", "none")
        .env("INPUT_OTEL-ENDPOINT", "http://127.0.0.1:1");
    if let Some(certs) = std::env::var_os("SSL_CERT_FILE") {
        start_cmd.env("SSL_CERT_FILE", certs);
    }
    let start = start_cmd.output().await.unwrap();
    assert!(
        start.status.success(),
        "{}",
        String::from_utf8_lossy(&start.stderr)
    );
    assert!(state_file.exists());
    assert!(!home.join(".config/nix/nix.conf").exists());
    let env_text = fs::read_to_string(&gh_env).unwrap();
    assert!(
        env_text.contains("OTEL_EXPORTER_OTLP_ENDPOINT=http://127.0.0.1:"),
        "{env_text}"
    );

    let mut stop_cmd = tokio::process::Command::new(env!("CARGO_BIN_EXE_gha-nix-cache"));
    stop_cmd
        .arg("action-stop")
        .env_clear()
        .env("HOME", &home)
        .env("RUNNER_TEMP", dir.path());
    if let Some(certs) = std::env::var_os("SSL_CERT_FILE") {
        stop_cmd.env("SSL_CERT_FILE", certs);
    }
    for line in fs::read_to_string(&gh_state).unwrap().lines() {
        if let Some((key, value)) = line.split_once('=') {
            stop_cmd.env(format!("STATE_{key}"), value);
        }
    }
    let stop = stop_cmd.output().await.unwrap();
    assert!(
        stop.status.success(),
        "{}",
        String::from_utf8_lossy(&stop.stderr)
    );
    assert!(!state_file.exists());
}
