{ inputs, ... }:

{
  imports = [
    inputs.treefmt-nix.flakeModule
  ];

  perSystem =
    {
      lib,
      pkgs,
      rustToolchain,
      ...
    }:
    {
      treefmt = {
        projectRootFile = "flake.nix";

        programs = {
          nixfmt.enable = true;
          taplo.enable = true;

          rustfmt = {
            enable = true;
            package = rustToolchain;
            edition = "2024";
          };
        }
        // lib.optionalAttrs pkgs.stdenv.hostPlatform.isLinux {
          # See git-hooks.nix: nixpkgs' OXC source build is not Darwin-sandbox safe.
          oxfmt.enable = true;
        };
      };
    };
}
