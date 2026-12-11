{ inputs, ... }:
{
  imports = [ inputs.treefmt-nix.flakeModule ];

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
        flakeCheck = false;
        settings.excludes = [ ".direnv/**" ];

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
          # OXC fails to build in the Darwin sandbox.
          oxfmt.enable = true;
        };
      };
    };
}
