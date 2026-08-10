#![no_main]

use gha_cache_cli::{Cli, Parser as _};
use libfuzzer_sys::fuzz_target;

// Arbitrary argv must never panic the parser; errors are the expected outcome
// for garbage input, so only a panic/abort counts as a finding.
fuzz_target!(|args: Vec<String>| {
    let _ = Cli::try_parse_from(args);
});
