{ inputs }:

inputs.flake-parts.lib.mkFlake { inherit inputs; } (
  { withSystem, ... }:
  {
    imports = [
      inputs.nixpkgs.flakeModule
      ../nixpkgs
      ./dist.nix
      ./rust
      ./tools
    ];

    systems = import ../systems.nix;

    # The shipped binary as a Fabric package: the authority's model attaches
    # the whole supply-chain decision surface (sbom, provenance, scan, verify,
    # gate, report) to `.#gha-nix-cache`. The static musl build that actually
    # ships on Linux is a variant carrying its own surface at
    # `.#gha-nix-cache.static`.
    fabric.packages.gha-nix-cache =
      { pkgs, ... }:
      withSystem pkgs.stdenv.hostPlatform.system (
        { config, ... }:
        {
          primary = config.dist.primary;
          supply-chain = {
            observations = [
              {
                layer = "lockfile";
                tool = pkgs.cargo-cyclonedx;
                document = config.dist.cargoObservation;
              }
            ];
            github.snapshot.manifests = [
              {
                layer = "lockfile";
                purlType = "cargo";
                name = "Cargo.lock";
                file = "Cargo.lock";
                scope = "runtime";
              }
            ];
          };
          variants = pkgs.lib.optionalAttrs pkgs.stdenv.hostPlatform.isLinux {
            # The variant inherits the whole base declaration (observations,
            # snapshot manifests); only the artifact changes.
            static = {
              primary = pkgs.lib.mkForce config.dist.static;
            };
          };
        }
      );

    perSystem =
      {
        config,
        pkgs,
        craneLib,
        ...
      }:
      {
        devShells.default = import ../shell.nix {
          inherit
            config
            pkgs
            craneLib
            ;
        };
      };
  }
)
