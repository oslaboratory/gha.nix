{
  perSystem =
    { pkgs, inputs', ... }:
    let
      inherit (pkgs) lib;

      # One package bundles the whole sbomnix suite: sbomnix, provenance,
      # vulnxscan, nixgraph, nix_outdated, repology_cli, repology_cve.
      tools = inputs'.sbomnix.packages.sbomnix;

      # sbomnix/provenance read the Nix store, which the build sandbox forbids,
      # so these derivations opt into recursive-nix to reach the daemon. This
      # requires recursive-nix enabled on the daemon (both an experimental and a
      # system feature); it is best supported on Linux:
      #   extra-experimental-features = nix-command recursive-nix
      #   extra-system-features = recursive-nix
      withTools =
        attrs:
        {
          requiredSystemFeatures = [ "recursive-nix" ];
          NIX_CONFIG = "extra-experimental-features = nix-command recursive-nix";
          nativeBuildInputs = [
            tools
            pkgs.nix
          ];
        }
        // attrs;

      mkSbom = import ./sbom.nix { inherit pkgs withTools; };
      mkProvenance = import ./provenance.nix { inherit pkgs withTools; };
      mkScanners = import ./scanners.nix { inherit pkgs tools; };

      # Generalizable per-package security surface, attached as
      # `passthru.security`. Works on any derivation; language-specific SBOM
      # sources (e.g. a cargo CycloneDX) are merged in via `extraSbomDirs`
      # (name -> derivation, copied under `sbom/<name>/`).
      #
      #   packages.<name>.security.sbom          (hermetic: nix/ + extras)
      #   packages.<name>.security.provenance     (hermetic: SLSA v1.0; Linux only)
      #   packages.<name>.security.{vulns,outdated,graph,repology,sarif}  (apps)
      #
      # `provenance` is Linux-only for the same reason the SBOM's nix-closure
      # layer is (see sbom.nix): `provenance ${package.drvPath}` reads the
      # package's *build-time* `.drv` graph, which realises that whole
      # multi-GiB, 1000+-path closure into the store. cache.nixos.org
      # substitutes it in ~1 min on Linux, but the ephemeral macOS runner (slow
      # store I/O, no remote builder) takes far longer. That cost previously hid
      # inside the SBOM step; once that step became Linux-only the provenance
      # step inherited it and dominated the darwin packages job. Mirror the SBOM
      # fix and emit the hermetic sbomnix provenance only on Linux. Darwin still
      # gets signed build provenance from the GitHub-native
      # `actions/attest-build-provenance` step, which attests the built binaries
      # directly and runs on every platform (it never realises the build
      # closure), so darwin keeps a per-binary provenance guarantee; only the
      # heavier SLSA-from-nix-closure artifact is dropped there. Omitting the
      # attr (rather than nulling it) flips the delivery matrix's
      # `security.provenance` flag to false via its `or null` lookup, so the
      # darwin job cleanly skips the provenance build + upload steps.
      mkSecurityPassthrough =
        {
          pname,
          package,
          extraSbomDirs ? { },
        }:
        let
          sbom = mkSbom { inherit pname package extraSbomDirs; };
        in
        (mkScanners { inherit pname package sbom; })
        // {
          inherit sbom;
        }
        // lib.optionalAttrs pkgs.stdenv.hostPlatform.isLinux {
          provenance = mkProvenance { inherit pname package; };
        };
    in
    {
      _module.args = { inherit mkSecurityPassthrough; };
    };
}
