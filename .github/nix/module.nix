{ lib, ... }:
let
  yaml = lib.fileset.fileFilter (file: file.hasExt "yaml" || file.hasExt "yml");
  workflowSources = lib.fileset.toSource {
    root = ../..;
    fileset = lib.fileset.unions [
      (yaml ../workflows)
      ../../action.yml
      (yaml ../../actions)
    ];
  };
in
{
  perSystem =
    { pkgs, ... }:
    let
      actionCommits = pkgs.callPackage ./actions.nix { inherit workflowSources; };
    in
    {
      legacyPackages.ci-tools = pkgs.buildEnv {
        name = "ci-tools";
        paths = [
          pkgs.nix-eval-jobs
          pkgs.jq.bin
          pkgs.grype
        ];
      };

      checks.unit-workflow-inputs = pkgs.callPackage ./tests.nix { inherit actionCommits; };
    };
}
