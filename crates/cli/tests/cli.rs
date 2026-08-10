use clap::CommandFactory;
use gha_cache_cli::Cli;

// clap's own consistency checks (conflicting flags, missing value names, ...)
// run at parse time in release; `debug_assert` surfaces them in tests instead.
#[test]
fn cli_definition_is_valid() {
    Cli::command().debug_assert();
}
