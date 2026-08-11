{ inputs, ... }:

{
  imports = [
    inputs.treefmt-nix.flakeModule
  ];

  perSystem =
    { rustToolchain, ... }:
    {
      treefmt = {
        projectRootFile = "flake.nix";

        programs = {
          nixfmt.enable = true;
          # Owns .js/.mjs formatting; oxlint (git hook) owns linting.
          oxfmt.enable = true;

          rustfmt = {
            enable = true;
            package = rustToolchain;
            edition = "2024";
          };
        };
      };
    };
}
