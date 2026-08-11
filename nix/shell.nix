{
  config,
  pkgs,
  craneLib,
  inputs',
}:

let
  # All sbomnix packages, inferred automatically. The `default` alias is
  # dropped so it isn't duplicated with its named equivalent.
  sbomnixTools = builtins.attrValues (removeAttrs inputs'.sbomnix.packages [ "default" ]);
in
pkgs.mkShell {
  inputsFrom = [
    (craneLib.devShell { })
    config.treefmt.build.devShell
    config.pre-commit.devShell
  ];

  packages = [
    pkgs.nixd
    pkgs.grype # SBOM vulnerability scanning (delivery code-scanning step)
    pkgs.cargo-cyclonedx # cargo dependency SBOMs
    pkgs.gh # GitHub API calls in delivery (dependency snapshot submission)
    pkgs.oras # delivery publish-index: multi-arch `latest` index on ghcr.io
    pkgs.regctl # delivery publish: assemble/push per-platform image+closure manifests
    pkgs.syft # CycloneDX -> GitHub dependency snapshot conversion
    pkgs.jq # patch GitHub-required fields into the dependency snapshot
    pkgs.nix-eval-jobs # delivery `prepare`: drop cache-present checks from the matrix
  ]
  ++ sbomnixTools;

  inherit (config.pre-commit) shellHook;
}
