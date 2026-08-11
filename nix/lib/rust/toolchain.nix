{
  perSystem =
    { pkgs, ... }:
    let
      rustToolchainFor = p: p.rust-bin.fromRustupToolchainFile ../../../rust-toolchain.toml;
      rustToolchain = rustToolchainFor pkgs;

      # Shared nightly toolchain for nightly-only tooling; its sole consumer
      # is the docs check's `--enable-index-page` rustdoc (docs.nix).
      # This is intentionally separate from the stable toolchain above: it is
      # never used to build or release. `selectLatestNightlyWith` picks the
      # most recent complete nightly in the pinned rust-overlay input, so it
      # stays reproducible and only advances on `nix flake update
      # rust-overlay`.
      nightlyToolchainFor = p: p.rust-bin.selectLatestNightlyWith (toolchain: toolchain.default);
    in
    {
      _module.args = {
        inherit
          rustToolchainFor
          rustToolchain
          nightlyToolchainFor
          ;
      };
    };
}
