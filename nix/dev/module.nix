{
  imports = [
    ./treefmt.nix
    ./git-hooks.nix
  ];

  perSystem =
    {
      config,
      craneLib,
      pkgs,
      ...
    }:
    {
      devShells.default = pkgs.mkShell {
        inputsFrom = [
          (craneLib.devShell { })
          config.treefmt.build.devShell
          config.pre-commit.devShell
        ];

        packages = [
          pkgs.nixd
          pkgs.jq
          pkgs.gh
          pkgs.oras
          pkgs.regctl
          pkgs.cargo-cyclonedx
        ];
      };
    };
}
