# Crate API documentation as a build gate.
#
# Built with the shared nightly toolchain because `--enable-index-page` is
# nightly only and provides the crate index. `-D warnings` turns broken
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

          # Document the package with every feature, excluding dependencies.
          cargoDocExtraArgs = "--no-deps --all-features";

          RUSTDOCFLAGS = "-D warnings -Z unstable-options --enable-index-page";
        }
      );
    };
}
