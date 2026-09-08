{ inputs }:

inputs.flake-parts.lib.mkFlake { inherit inputs; } (
  { withSystem, ... }:
  {
    imports = [
      inputs.pkgs.flakeModule
      ../nixpkgs
      ./dist.nix
      ./rust
      ./tools
    ];

    systems = import ../systems.nix;

    # Fabric's default evidence domain expects an input named `nixpkgs`.
    # Record the renamed package authority instead, without replacing any
    # other supply-chain domain.
    fabric.domains.evaluation-inputs = inputs.pkgs.lib.mkForce (_: {
      supply-chain.evaluationInputs.pkgs = {
        rev = inputs.pkgs.rev or inputs.pkgs.dirtyRev or "unknown";
        narHash = inputs.pkgs.narHash or "unknown";
      };
    });

    # The canonical Fabric package is exactly what the OCI artifact ships:
    # static musl on Linux and the dynamic Darwin executable. The Linux-only
    # dynamic variant remains available for diagnostics, with an independent
    # evidence surface.
    fabric.packages.gha-nix-cache =
      { pkgs, ... }:
      withSystem pkgs.stdenv.hostPlatform.system (
        { config, ... }:
        {
          primary = if pkgs.stdenv.hostPlatform.isLinux then config.dist.static else config.dist.primary;
          supply-chain = {
            propertyNamespace = "gha-nix-cache";
            producer.organization = "O'Shaughnessy Lab";
            sarif.category = "gha-nix-cache-supply-chain";
            verify.substituters = [
              "https://cache.nixos.org"
              "https://cache.numtide.com"
              "https://osventuresllc.cachix.org"
            ];
            observations = [
              {
                layer = "lockfile";
                tool = pkgs.cargo-cyclonedx;
                document = config.dist.cargoObservation;
              }
            ];
            github.snapshot = {
              correlator = "gha-nix-cache-supply-chain";
              manifests = [
                {
                  layer = "lockfile";
                  purlType = "cargo";
                  name = "Cargo.lock";
                  file = "Cargo.lock";
                  scope = "runtime";
                }
              ];
            };
          };
          variants = pkgs.lib.optionalAttrs pkgs.stdenv.hostPlatform.isLinux {
            dynamic = {
              primary = pkgs.lib.mkForce config.dist.primary;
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
