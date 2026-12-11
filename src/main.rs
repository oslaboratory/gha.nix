//! Binary entry point for the GitHub Actions Nix cache.

use clap::Parser;
use gha_nix_cache::{Cli, run};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    run(Cli::parse()).await
}
