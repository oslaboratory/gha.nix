use std::process::Command;

use gha_nix_cache::nar::{Base32Error, nix_base32_decode, nix_base32_encode};
use sha2::{Digest, Sha256};

/// Renders `hex` (a sha256 digest) in nix-base32 via the real nix binary.
/// Returns `None` (skip) when nix is not on PATH.
fn nix32_via_nix(hex: &str) -> Option<String> {
    let output = Command::new("nix")
        .args([
            "--extra-experimental-features",
            "nix-command flakes",
            "hash",
            "convert",
            "--hash-algo",
            "sha256",
            "--to",
            "nix32",
            hex,
        ])
        .output()
        .ok()?;
    assert!(
        output.status.success(),
        "nix hash convert failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8(output.stdout).expect("nix32 output is ASCII");
    let trimmed = stdout.trim();
    Some(
        trimmed
            .strip_prefix("sha256:")
            .unwrap_or(trimmed)
            .to_owned(),
    )
}

fn hex(data: &[u8]) -> String {
    use std::fmt::Write as _;
    data.iter().fold(String::new(), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

#[test]
fn matches_nix_hash_convert_on_deterministic_digests() {
    // Deterministic pseudo-random 32-byte digests: sha256 of a counter.
    let digests: Vec<[u8; 32]> = (0u32..32)
        .map(|i| Sha256::digest(i.to_le_bytes()).into())
        .collect();
    let Some(first) = nix32_via_nix(&hex(&digests[0])) else {
        eprintln!("skipping: nix binary not available on PATH");
        return;
    };
    assert_eq!(nix_base32_encode(&digests[0]), first);
    for digest in &digests[1..] {
        let expected = nix32_via_nix(&hex(digest)).expect("nix worked once already");
        assert_eq!(
            nix_base32_encode(digest),
            expected,
            "digest {}",
            hex(digest)
        );
    }
}

#[test]
fn encode_shape() {
    assert_eq!(nix_base32_encode(&[]), "");
    // 32 zero bytes -> ceil(256/5) = 52 zero digits.
    assert_eq!(nix_base32_encode(&[0u8; 32]), "0".repeat(52));
    // One byte -> 2 digits; 0xff = bits 11111111 -> high digit 0b111 = 7,
    // low digit 0b11111 = 31 = 'z'.
    assert_eq!(nix_base32_encode(&[0xff]), "7z");
}

#[test]
fn roundtrips() {
    for len in 0..=64usize {
        let data: Vec<u8> = (0..len)
            .map(|i| u8::try_from(i * 37 % 256).unwrap())
            .collect();
        let encoded = nix_base32_encode(&data);
        assert_eq!(encoded.len(), (len * 8).div_ceil(5));
        assert_eq!(nix_base32_decode(&encoded).unwrap(), data);
    }
}

#[test]
fn decode_rejects_bad_input() {
    // 'e' is not in the nix alphabet.
    assert_eq!(nix_base32_decode("7e"), Err(Base32Error::InvalidChar('e')));
    // Length 1 is not ceil(n*8/5) for any n.
    assert_eq!(nix_base32_decode("7"), Err(Base32Error::InvalidLength(1)));
    // "zz" would need 10 bits in 1 byte: non-zero padding.
    assert_eq!(nix_base32_decode("zz"), Err(Base32Error::NonZeroPadding));
    assert_eq!(nix_base32_decode(""), Ok(Vec::new()));
}
