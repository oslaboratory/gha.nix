//! `gha-cache` — GitHub Actions cache tooling.
//!
//! This is an application binary, so it lives in `std` and leans on `anyhow`
//! for ergonomic, contextual errors. All real logic sits in the
//! `gha-cache-cli` library crate so tests and fuzz targets can drive it.

use gha_cache_cli::{Cli, Parser};

fn main() -> anyhow::Result<()> {
    gha_cache_cli::run(Cli::parse())
}
