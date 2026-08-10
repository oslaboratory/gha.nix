#![no_main]

use gha_cache_nar::NarInfo;
use libfuzzer_sys::fuzz_target;

// Parsing arbitrary text must never panic, and anything that parses must
// survive an emit/reparse cycle unchanged (the daemon round-trips narinfos
// through NarInfo::to_string when packing entries).
fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    if let Ok(info) = NarInfo::parse(text) {
        let reparsed = NarInfo::parse(&info.to_string()).expect("emitted narinfo must reparse");
        assert_eq!(reparsed, info);
    }
});
