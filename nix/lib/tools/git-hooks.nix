{ inputs, ... }:

{
  imports = [
    inputs.git-hooks.flakeModule
  ];

  perSystem =
    { pkgs, ... }:
    {
      pre-commit.settings = {
        package = pkgs.prek;

        hooks = {
          treefmt.enable = true;

          editorconfig-checker.enable = true;
          taplo.enable = true;

          typos.enable = true;

          actionlint.enable = true;
          # `code-quality` is a permission scope newer than this actionlint's
          # known set (shipped 2026-05-26), so it falsely flags it. Ignore only
          # that exact message; other permission typos are still caught.
          actionlint.args = [
            "-ignore"
            ''unknown permission scope "code-quality"''
          ];
          shellcheck.enable = true;

          # oxlint is not in git-hooks.nix's builtin set; plain custom hook.
          # Rules live in .oxlintrc.json; --deny-warnings keeps the hook
          # binary: any finding fails the commit.
          oxlint = {
            enable = true;
            name = "oxlint";
            entry = "${pkgs.oxlint}/bin/oxlint --deny-warnings";
            files = "\\.(c|m)?js$";
          };

          deadnix.enable = true;
          statix.enable = true;
        };
      };
    };
}
