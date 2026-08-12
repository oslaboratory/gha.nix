//! Behavior of the post-build-hook body: exit-0 semantics with honest
//! failure accounting -- never fail the build, never mask silently.

use std::fs;
use std::io::{Read as _, Write as _};
use std::net::TcpListener;
use std::path::PathBuf;

use gha_nix_cache::daemon::state::{self, StateFile};
use gha_nix_cache::hook::{HookOutcome, run_hook};

fn temp_state(label: &str, port: u16) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock after epoch")
        .as_nanos();
    let path = std::env::temp_dir().join(format!(
        "gha-nix-cache-hooktest-{label}-{}-{nanos}.json",
        std::process::id()
    ));
    state::write_atomic(
        &path,
        &StateFile {
            port,
            token: "roundtriptoken0123456789abcdef00".to_owned(),
            pid: 1,
        },
    )
    .unwrap();
    path
}

fn cleanup(state_file: &PathBuf) {
    let _ = fs::remove_file(state_file);
    let _ = fs::remove_file(state::hook_failures_path(state_file));
}

/// Accept one connection, read the complete request (headers plus a
/// Content-Length body; the client may write in several chunks), answer
/// 202, and hand the raw request back for assertions.
fn one_shot_server(listener: TcpListener) -> std::thread::JoinHandle<String> {
    std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut raw = Vec::new();
        let mut buf = [0_u8; 4096];
        loop {
            let n = stream.read(&mut buf).unwrap();
            if n == 0 {
                break;
            }
            raw.extend_from_slice(&buf[..n]);
            if request_complete(&raw) {
                break;
            }
        }
        stream
            .write_all(
                b"HTTP/1.1 202 Accepted\r\nContent-Length: 12\r\nConnection: close\r\n\r\n{\"queued\":1}",
            )
            .unwrap();
        String::from_utf8_lossy(&raw).into_owned()
    })
}

fn request_complete(raw: &[u8]) -> bool {
    let Some(header_end) = raw.windows(4).position(|w| w == b"\r\n\r\n") else {
        return false;
    };
    let headers = String::from_utf8_lossy(&raw[..header_end]).to_ascii_lowercase();
    let content_length = headers
        .lines()
        .find_map(|l| l.strip_prefix("content-length:"))
        .and_then(|v| v.trim().parse::<usize>().ok())
        .unwrap_or(0);
    raw.len() >= header_end + 4 + content_length
}

#[test]
fn accepted_enqueue_reports_success_and_no_counter_file() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = one_shot_server(listener);

    let state_file = temp_state("ok", port);
    let outcome = run_hook(
        &state_file,
        "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-built",
        Some("/nix/store/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb-built.drv"),
    );
    assert_eq!(outcome, HookOutcome::Enqueued);
    assert!(!state::hook_failures_path(&state_file).exists());

    // Header casing is a client implementation detail; compare lowercased.
    let request = server.join().unwrap().to_ascii_lowercase();
    assert!(
        request.starts_with("post /api/enqueue http/1.1\r\n"),
        "{request}"
    );
    assert!(request.contains("authorization: bearer roundtriptoken0123456789abcdef00"));
    assert!(
        request.contains(r#""out_paths":["/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-built"]"#)
    );
    assert!(
        request.contains(r#""drv_path":"/nix/store/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb-built.drv""#)
    );
    cleanup(&state_file);
}

#[test]
fn refused_connection_records_a_failure_and_still_returns() {
    // Bind then drop to get a port with nothing listening.
    let dead_port = {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.local_addr().unwrap().port()
    };
    let state_file = temp_state("refused", dead_port);

    let outcome = run_hook(
        &state_file,
        "/nix/store/cccccccccccccccccccccccccccccccc-x",
        None,
    );
    assert!(matches!(outcome, HookOutcome::Failed(_)), "{outcome:?}");
    assert_eq!(state::count_hook_failures(&state_file), 1);

    // A second failure appends, never truncates.
    let outcome = run_hook(
        &state_file,
        "/nix/store/cccccccccccccccccccccccccccccccc-x",
        None,
    );
    assert!(matches!(outcome, HookOutcome::Failed(_)));
    assert_eq!(state::count_hook_failures(&state_file), 2);
    cleanup(&state_file);
}

#[test]
fn empty_out_paths_is_a_quiet_no_op() {
    let state_file = temp_state("noop", 1);
    assert_eq!(run_hook(&state_file, "   ", None), HookOutcome::Nothing);
    assert!(!state::hook_failures_path(&state_file).exists());
    cleanup(&state_file);
}

#[test]
fn missing_state_file_is_a_counted_failure() {
    let state_file = std::env::temp_dir().join("gha-nix-cache-hooktest-absent/state.json");
    let outcome = run_hook(
        &state_file,
        "/nix/store/dddddddddddddddddddddddddddddddd-y",
        None,
    );
    // The counter file cannot be written either (parent dir absent) -- the
    // outcome still reports the failure instead of pretending success.
    assert!(matches!(outcome, HookOutcome::Failed(_)));
}
