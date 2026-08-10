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

          # reqwest's rustls backend loads trust roots from the system store at
          # client construction (correct at runtime: runners and GHES carry
          # their own bundles). The build sandbox has no such store, so tests
          # that merely CONSTRUCT a client would fail; rustls-native-certs
          # honors SSL_CERT_FILE, and cacert is a fixed input, so hermeticity
          # is preserved.
          SSL_CERT_FILE = "${pkgs.cacert}/etc/ssl/certs/ca-bundle.crt";
        };
      };
    };
}
