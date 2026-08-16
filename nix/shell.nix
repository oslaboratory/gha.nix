{
  config,
  pkgs,
  craneLib,
}:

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
    pkgs.sbomnix # supply-chain suite from the Fabric package authority
  ];

  inherit (config.pre-commit) shellHook;
}
