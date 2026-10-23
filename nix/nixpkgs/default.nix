{ config, inputs, ... }:

{
  flake.overlays = import ./overlays { inherit inputs; };

  perSystem =
    { system, ... }:
    {
      # The Fabric package authority plus this repository's own overlays.
      # `overlays.default` reproduces the authority's `legacyPackages`
      # exactly, and composing it here lets the local rust toolchain overlay
      # apply on top.
      _module.args.pkgs = import inputs.pkgs.inputs.nixpkgs {
        inherit system;
        overlays = [
          inputs.pkgs.overlays.default
        ]
        ++ builtins.attrValues config.flake.overlays;
      };
    };
}
