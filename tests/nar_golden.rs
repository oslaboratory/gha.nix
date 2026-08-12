use std::env;
use std::ffi::OsStr;
use std::fs;
use std::io::ErrorKind;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use gha_nix_cache::nar::{nar_encode, nix_base32_encode};
use sha2::{Digest, Sha256};

/// Self-cleaning unique temp dir (tempfile is not a workspace dep).
struct TempTree(PathBuf);

impl TempTree {
    fn new(label: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock after epoch")
            .as_nanos();
        let dir = env::temp_dir().join(format!(
            "gha-nix-cache-nar-{label}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir(&dir).expect("fresh temp dir");
        Self(dir)
    }
}

impl Drop for TempTree {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// `nix nar pack` output for `path`, falling back to the older
/// `nix nar dump-path` spelling. `None` = nix unavailable (skip).
fn nix_nar_pack(path: &Path) -> Option<Vec<u8>> {
    for subcommand in ["pack", "dump-path"] {
        let output = Command::new("nix")
            .args([
                "--extra-experimental-features",
                "nix-command flakes",
                "nar",
                subcommand,
            ])
            .arg(path)
            .output()
            .ok()?;
        if output.status.success() {
            return Some(output.stdout);
        }
    }
    None
}

fn fixture_tree() -> TempTree {
    let tree = TempTree::new("golden");
    let root = &tree.0;
    fs::write(root.join("regular.txt"), b"hello nar\n").unwrap();
    let script = root.join("script.sh");
    fs::write(&script, b"#!/bin/sh\necho ok\n").unwrap();
    fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
    symlink("regular.txt", root.join("link")).unwrap();
    symlink("does-not-exist", root.join("dangling")).unwrap();
    fs::create_dir(root.join("empty-dir")).unwrap();
    fs::create_dir_all(root.join("nested/inner")).unwrap();
    fs::write(root.join("nested/inner/file"), b"nested contents").unwrap();
    // Non-UTF8 name: NAR strings are raw bytes, names must survive verbatim.
    fs::write(root.join(OsStr::from_bytes(b"bad-\xff-name")), b"x").unwrap();
    tree
}

#[test]
fn matches_nix_nar_pack_byte_for_byte() {
    let tree = fixture_tree();
    let mut ours = Vec::new();
    let size = nar_encode(&tree.0, &mut ours).unwrap();
    assert_eq!(
        size,
        ours.len() as u64,
        "returned size must equal bytes written"
    );
    // Structural invariant that holds even without nix on PATH: the archive
    // opens with the framed magic string.
    let mut magic = 13u64.to_le_bytes().to_vec();
    magic.extend_from_slice(b"nix-archive-1\0\0\0");
    assert_eq!(&ours[..24], &magic[..]);

    let Some(theirs) = nix_nar_pack(&tree.0) else {
        eprintln!("skipping byte comparison: nix binary not available on PATH");
        return;
    };
    assert_eq!(ours, theirs, "NAR encoding must be byte-identical to nix's");
}

#[test]
fn single_file_root() {
    let tree = TempTree::new("single");
    let file = tree.0.join("only");
    fs::write(&file, b"exactly eight___").unwrap();
    let mut ours = Vec::new();
    nar_encode(&file, &mut ours).unwrap();
    if let Some(theirs) = nix_nar_pack(&file) {
        assert_eq!(ours, theirs);
    } else {
        eprintln!("skipping byte comparison: nix binary not available on PATH");
    }
}

#[test]
fn rejects_special_files() {
    let err = nar_encode(Path::new("/dev/null"), &mut Vec::new()).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::InvalidInput);
}

/// Encodes a real store path from the environment and checks our sha256
/// against the `NarHash` nix has registered for it.
#[test]
fn store_path_nar_hash_matches_path_info() {
    let Some(store_path) = nix_store_path_from_env() else {
        eprintln!("skipping: no /nix/store path derivable from PATH");
        return;
    };
    let output = Command::new("nix")
        .args([
            "--extra-experimental-features",
            "nix-command flakes",
            "path-info",
            "--json",
        ])
        .arg(&store_path)
        .output();
    let output = match output {
        Ok(o) if o.status.success() => o,
        _ => {
            eprintln!(
                "skipping: nix path-info unavailable for {}",
                store_path.display()
            );
            return;
        }
    };
    let json = String::from_utf8(output.stdout).expect("path-info JSON is UTF-8");
    let Some(nar_hash) = extract_nar_hash(&json) else {
        panic!("no narHash in path-info output: {json}");
    };

    let mut ours = Vec::new();
    nar_encode(&store_path, &mut ours).unwrap();
    let digest = Sha256::digest(&ours);

    // 2.19+ emits SRI (`sha256-<base64>`); older emits `sha256:<nix32>`.
    let expected_digest = if let Some(sri) = nar_hash.strip_prefix("sha256-") {
        data_encoding::BASE64
            .decode(sri.as_bytes())
            .expect("SRI base64")
    } else if let Some(b32) = nar_hash.strip_prefix("sha256:") {
        gha_nix_cache::nar::nix_base32_decode(b32).expect("nix32 hash")
    } else {
        panic!("unrecognized narHash shape: {nar_hash}");
    };
    assert_eq!(
        digest.as_slice(),
        expected_digest.as_slice(),
        "sha256(our NAR of {}) != registered NarHash {nar_hash} (nix32 of ours: {})",
        store_path.display(),
        nix_base32_encode(&digest)
    );
}

/// Store path root of the `nix` binary found on PATH, if any.
fn nix_store_path_from_env() -> Option<PathBuf> {
    let path_var = env::var_os("PATH")?;
    let nix = env::split_paths(&path_var)
        .map(|dir| dir.join("nix"))
        .find(|candidate| candidate.is_file())?;
    let real = fs::canonicalize(nix).ok()?;
    let rest = real.strip_prefix("/nix/store").ok()?;
    let first = rest.components().next()?;
    Some(Path::new("/nix/store").join(first))
}

/// Minimal scan for `"narHash":"<value>"` that tolerates both the array
/// (nix <= 2.18) and object-keyed (2.19+) path-info JSON shapes.
fn extract_nar_hash(json: &str) -> Option<String> {
    let key = "\"narHash\":";
    let start = json.find(key)? + key.len();
    let rest = json[start..].trim_start();
    let rest = rest.strip_prefix('"')?;
    let end = rest.find('"')?;
    Some(rest[..end].to_owned())
}
