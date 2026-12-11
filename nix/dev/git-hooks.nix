{ inputs, ... }:
{
  imports = [ inputs.git-hooks.flakeModule ];

  perSystem =
    { lib, pkgs, ... }:
    {
      pre-commit.settings = {
        package = pkgs.prek;
        excludes = [ "^\\.direnv/" ];

        hooks = {
          treefmt = {
            enable = true;
            pass_filenames = false;
          };
          editorconfig-checker.enable = true;
          typos.enable = true;
          actionlint.enable = true;
          shellcheck.enable = true;
          deadnix.enable = true;
          # Statix scans the tree instead of reading the staged file list.
          statix = {
            enable = true;
            settings.ignore = [ ".direnv/**" ];
          };
        }
        // lib.optionalAttrs pkgs.stdenv.hostPlatform.isLinux {
          # OXC fails to build in the Darwin sandbox.
          oxlint = {
            enable = true;
            entry = "${lib.getExe pkgs.oxlint} --deny-warnings";
            files = "\\.(c|m)?js$";
          };
        };
      };
    };
}
