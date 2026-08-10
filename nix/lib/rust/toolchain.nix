{
  perSystem =
    { pkgs, ... }:
    let
      rustToolchainFor = p: p.rust-bin.fromRustupToolchainFile ../../../rust-toolchain.toml;
      rustToolchain = rustToolchainFor pkgs;

      # Shared nightly toolchain for nightly-only tooling (Miri, cargo-fuzz).
      # This is intentionally separate from the stable toolchain above: it is
      # never used to build or release. `selectLatestNightlyWith` picks the most
      # recent nightly in the pinned rust-overlay input that actually carries
      # the requested components (some nightlies drop `miri`), so it stays
      # reproducible and only advances on `nix flake update rust-overlay`.
      # `rust-src` is required to build the Miri sysroot and to fuzz with
      # `-Zbuild-std`.
      nightlyToolchainFor =
        p:
        p.rust-bin.selectLatestNightlyWith (
          toolchain:
          toolchain.default.override {
            extensions = [
              "miri"
              "rust-src"
            ];
          }
        );
      nightlyToolchain = nightlyToolchainFor pkgs;
    in
    {
      _module.args = {
        inherit
          rustToolchainFor
          rustToolchain
          nightlyToolchainFor
          nightlyToolchain
          ;
      };
    };
}
