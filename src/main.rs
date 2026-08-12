//! `gha-nix-cache` -- GitHub Actions cache tooling.
//!
//! This application binary stays thin; all real logic sits in the library
//! target so tests can drive it.

use gha_nix_cache::{Cli, Parser};

fn main() -> anyhow::Result<()> {
    gha_nix_cache::run(Cli::parse())
}
