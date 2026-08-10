# Networked supply-chain tools. These query vulnerability/version databases, so
# they can't be hermetic derivations; they are runnable apps that forward extra
# arguments, e.g. `nix run .#<pkg>.security.vulns -- --help`.
{ pkgs, tools }:
{
  pname,
  package,
  sbom,
}:
let
  mkTool =
    name:
    { runtimeInputs, text }:
    pkgs.writeShellApplication {
      name = "${pname}-${name}";
      inherit runtimeInputs text;
    };

  # The sbomnix suite tools share one invocation shape and one input set.
  mkSbomnixTool =
    name: argv:
    mkTool name {
      runtimeInputs = [
        tools
        pkgs.nix
      ];
      text = ''exec ${argv} "$@"'';
    };
in
{
  vulns = mkSbomnixTool "vulns" "vulnxscan ${package}";
  outdated = mkSbomnixTool "outdated" "nix_outdated ${package}";
  graph = mkSbomnixTool "graph" "nixgraph ${package}";
  repology = mkSbomnixTool "repology" "repology_cli";

  # SARIF vulnerability report over this package's own merged SBOM. The SBOM
  # store path is interpolated at eval time so no consumer ever reconstructs a
  # filename; grype fetches its vulnerability DB at runtime, hence an app.
  sarif = mkTool "sarif" {
    runtimeInputs = [ pkgs.grype ];
    text = ''exec grype "sbom:${sbom}/sbom.cdx.json" -o sarif'';
  };
}
