# Workspace API documentation as a build gate.
#
# Built with the shared nightly toolchain (the same `craneLibNightly` the fuzz
# check uses, so no extra pinning) because `--enable-index-page` is nightly
# only and keeps the multi-crate index honest. `-D warnings` turns broken
# intra-doc links and malformed docs into check failures.
#
# Exposed as a check, never as a package: the rendered site is not published
# anywhere, so its only job is to fail CI when the documentation breaks.
{
  perSystem =
    {
      craneLibNightly,
      commonArgs,
      ...
    }:
    {
      checks.docs = craneLibNightly.cargoDoc (
        commonArgs
        // {
          # Nightly cannot share the stable `cargoArtifacts`; dependencies are
          # built in-derivation instead.
          cargoArtifacts = null;

          # Document the workspace's own crates with every feature, excluding
          # dependencies and the fuzz crate (no library, all bins `doc = false`).
          cargoDocExtraArgs = "--no-deps --all-features --workspace --exclude gha-cache-fuzz";

          RUSTDOCFLAGS = "-D warnings -Z unstable-options --enable-index-page";
        }
      );
    };
}
