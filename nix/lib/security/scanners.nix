# Networked supply-chain tools. These query vulnerability/version databases, so
# they can't be hermetic derivations; they are runnable apps that forward extra
# arguments, e.g. `nix run .#<pkg>.security.vulns -- --help`.
{ pkgs, tools }:
{ pname, package }:
let
  mkTool =
    name: argv:
    pkgs.writeShellApplication {
      name = "${pname}-${name}";
      runtimeInputs = [
        tools
        pkgs.nix
      ];
      text = ''exec ${argv} "$@"'';
    };
in
{
  vulns = mkTool "vulns" "vulnxscan ${package}";
  outdated = mkTool "outdated" "nix_outdated ${package}";
  graph = mkTool "graph" "nixgraph ${package}";
  repology = mkTool "repology" "repology_cli";
}
