{ config, inputs, ... }:

{
  flake.overlays = import ./overlays { inherit inputs; };

  perSystem =
    { system, ... }:
    let
      # The Fabric package authority plus this repository's own overlays.
      # `overlays.default` reproduces the authority's `legacyPackages`
      # exactly, and composing it here lets the local rust toolchain overlay
      # apply on top.
      pkgs = import inputs.nixpkgs.inputs.nixpkgs {
        inherit system;
        overlays = [
          inputs.nixpkgs.overlays.default
        ]
        ++ builtins.attrValues config.flake.overlays;
      };
    in
    {
      _module.args.pkgs =
        assert pkgs.lib.assertMsg (
          pkgs ? sbomnix
        ) "the package authority must provide the supply-chain toolchain";
        pkgs;
    };
}
