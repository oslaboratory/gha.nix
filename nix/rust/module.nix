{
  imports = [
    ./toolchain.nix
    ./packages.nix
    ./checks.nix
  ];

  perSystem =
    { craneLib, ... }:
    let
      commonArgs = {
        src = craneLib.cleanCargoSource ../..;
        strictDeps = true;
        CARGO_NET_OFFLINE = "true";
      };
    in
    {
      _module.args = {
        inherit commonArgs;
        cargoArtifacts = craneLib.buildDepsOnly commonArgs;
      };
    };
}
