inputs:
inputs.flake-parts.lib.mkFlake { inherit inputs; } {
  systems = [
    "x86_64-linux"
    "aarch64-linux"
    "aarch64-darwin"
  ];

  imports = [
    inputs.flake-parts.flakeModules.partitions
    ./rust/module.nix
    ./dist.nix
    ../.github/nix/module.nix
  ];

  flake.lib.deliverySelect = import ../.github/nix/select.nix;

  partitionedAttrs = {
    checks = "dev";
    devShells = "dev";
    formatter = "dev";
  };

  partitions.dev = {
    extraInputsFlake = ./dev;
    module = ./dev/module.nix;
  };
}
