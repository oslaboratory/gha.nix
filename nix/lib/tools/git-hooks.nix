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

          deadnix.enable = true;
          statix.enable = true;
        };
      };
    };
}
