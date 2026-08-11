#![no_main]

use gha_cache_nar::{nix_base32_decode, nix_base32_encode};
use libfuzzer_sys::fuzz_target;

// Encode/decode must round-trip for every byte sequence, and decoding
// arbitrary text must never panic (errors are the expected outcome).
fuzz_target!(|data: &[u8]| {
    let encoded = nix_base32_encode(data);
    let decoded = nix_base32_decode(&encoded).expect("encoder output must decode");
    assert_eq!(decoded, data);
    if let Ok(text) = std::str::from_utf8(data) {
        let _ = nix_base32_decode(text);
    }
});
