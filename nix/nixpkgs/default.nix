{ config, inputs, ... }:

let
  overlays = import ./overlays { inherit inputs; };
in
{
  flake.overlays = overlays;

  perSystem =
    { system, ... }:
    {
      _module.args.pkgs = import inputs.nixpkgs {
        inherit system;
        overlays = builtins.attrValues config.flake.overlays;
      };
    };
}
