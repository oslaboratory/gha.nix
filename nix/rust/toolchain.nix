{ inputs, ... }:
{
  perSystem =
    { pkgs, system, ... }:
    let
      stableFor = p: p.rust-bin.fromRustupToolchainFile ../../rust-toolchain.toml;
      # The overlay lock fixes the available nightlies. Only rustdoc needs one.
      nightlyFor = p: p.rust-bin.selectLatestNightlyWith (toolchain: toolchain.minimal);
      crane = inputs.crane.mkLib pkgs;
    in
    {
      _module.args = {
        pkgs = import inputs.nixpkgs {
          inherit system;
          overlays = [ inputs.rust-overlay.overlays.default ];
        };
        rustToolchain = stableFor pkgs;
        craneLib = crane.overrideToolchain stableFor;
        craneLibNightly = crane.overrideToolchain nightlyFor;
      };
    };
}
