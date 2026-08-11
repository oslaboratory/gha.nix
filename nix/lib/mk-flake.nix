{ inputs }:

inputs.flake-parts.lib.mkFlake { inherit inputs; } {
  imports = [
    ../nixpkgs
    ./dist.nix
    ./rust
    ./security
    ./tools
  ];

  systems = import ../systems.nix;

  perSystem =
    {
      config,
      pkgs,
      craneLib,
      inputs',
      ...
    }:
    {
      devShells.default = import ../shell.nix {
        inherit
          config
          pkgs
          craneLib
          inputs'
          ;
      };
    };
}
