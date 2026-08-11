{ config, inputs, ... }:

{
  flake.overlays = import ./overlays { inherit inputs; };

  perSystem =
    { system, ... }:
    {
      _module.args.pkgs = import inputs.nixpkgs {
        inherit system;
        overlays = builtins.attrValues config.flake.overlays;
      };
    };
}
