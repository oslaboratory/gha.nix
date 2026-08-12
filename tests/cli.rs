use clap::{CommandFactory, Parser};
use gha_nix_cache::{Cli, Command};

// clap's own consistency checks (conflicting flags, missing value names, ...)
// run at parse time in release; `debug_assert` surfaces them in tests instead.
#[test]
fn cli_definition_is_valid() {
    Cli::command().debug_assert();
}

#[test]
fn passive_cleanup_retention_defaults_to_two_days() {
    let cli = Cli::try_parse_from(["gha-nix-cache", "passive-cleanup"]).unwrap();
    let Command::PassiveCleanup(args) = cli.command else {
        panic!("parsed the wrong subcommand");
    };
    assert_eq!(args.retention_days, 2);
}
