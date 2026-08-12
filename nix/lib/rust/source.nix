{
  perSystem =
    { craneLib, pkgs, ... }:
    let
      inherit (pkgs) lib;
      sourceRoot = ../../../.;
      manifest = lib.importTOML (sourceRoot + "/Cargo.toml");

      src = lib.cleanSourceWith {
        src = sourceRoot;
        filter = craneLib.filterCargoSources;
      };
    in
    {
      # Parse the root manifest once and share it with the other Rust modules.
      _module.args = {
        inherit manifest;

        commonArgs = {
          inherit src;
          strictDeps = true;

          pname = manifest.package.name;
          inherit (manifest.package) version;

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
