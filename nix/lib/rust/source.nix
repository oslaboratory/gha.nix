{
  perSystem =
    { craneLib, pkgs, ... }:
    let
      inherit (pkgs) lib;
      workspaceRoot = ../../../.;
      inherit (lib.importTOML (workspaceRoot + "/Cargo.toml")) workspace;

      src = lib.cleanSourceWith {
        src = workspaceRoot;
        filter = craneLib.filterCargoSources;
      };
    in
    {
      # Parse the root manifest once and share it (and the workspace root path)
      # with the other Rust modules so they don't each re-import Cargo.toml.
      _module.args = {
        inherit workspace workspaceRoot;

        commonArgs = {
          inherit src;
          strictDeps = true;

          pname = "gha-cache";
          inherit (workspace.package) version;
        };
      };
    };
}
