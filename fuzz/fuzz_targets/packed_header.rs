#![no_main]

use gha_cache_backend::{parse_packed_header, write_packed_header};
use libfuzzer_sys::fuzz_target;

// Arbitrary bytes must never panic the packed-header parser; errors are the
// expected outcome for garbage. When parsing succeeds, re-serializing the
// parsed narinfo must parse again to an equal header (the narinfo text is
// normalized by NarInfo, so equality is checked on the parsed value, not the
// raw bytes).
fuzz_target!(|data: &[u8]| {
    let Ok(header) = parse_packed_header(data) else {
        return;
    };
    let rewritten = write_packed_header(&header.narinfo);
    let reparsed = parse_packed_header(&rewritten).expect("re-serialized header must parse");
    assert_eq!(reparsed.narinfo, header.narinfo);
    assert_eq!(reparsed.nar_offset, rewritten.len() as u64);
});
