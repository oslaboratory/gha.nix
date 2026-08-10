//! `gha-cache` command-line interface: the clap command tree and the
//! entry point the binary (and the fuzz targets) drive.

// Re-exported so consumers (the binary, fuzz targets) can bring the trait
// methods (`parse`, `try_parse_from`) into scope without a direct clap dep.
pub use clap::Parser;

/// The `gha-cache` command line.
#[derive(Debug, Parser)]
#[command(name = "gha-cache", version, about = "GitHub Actions cache tooling")]
pub struct Cli {}

/// Run the parsed command line.
///
/// # Errors
///
/// Returns any error produced while executing the requested command.
pub fn run(_cli: Cli) -> anyhow::Result<()> {
    Ok(())
}
