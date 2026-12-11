{ inputs, ... }:
{
  perSystem =
    {
      commonArgs,
      craneLib,
      pkgs,
      rustToolchain,
      ...
    }:
    let
      inherit (pkgs.stdenv.hostPlatform) isLinux;
      host = pkgs.stdenv.hostPlatform.rust;
      staticPkgs = pkgs.pkgsStatic;
      musl = staticPkgs.stdenv.hostPlatform.rust.rustcTarget;
      staticToolchain = rustToolchain.override { targets = [ musl ]; };
      staticCrane = (inputs.crane.mkLib staticPkgs).overrideToolchain (_: staticToolchain);

      releaseArgs = commonArgs // {
        cargoExtraArgs = "--locked";
        doCheck = false;
        meta.mainProgram = "gha-nix-cache";
      };
      sbomFor =
        target:
        craneLib.mkCargoDerivation (
          commonArgs
          // {
            cargoArtifacts = null;
            pnameSuffix = "-sbom";
            doInstallCargoArtifacts = false;
            nativeBuildInputs = [
              pkgs.cargo-cyclonedx
              pkgs.jq
            ];
            buildPhaseCargoCommand = ''
              cargo cyclonedx --format json --spec-version 1.4 --target ${target}
            '';
            installPhaseCommand = ''
              docs=( *.cdx.json )
              if (( ''${#docs[@]} != 1 )) || [[ ! -f "''${docs[0]}" ]]; then
                echo "expected one Cargo CycloneDX document" >&2
                exit 1
              fi
              hash=$(sha256sum "''${docs[0]}" | cut -c1-32)
              serial="urn:uuid:''${hash:0:8}-''${hash:8:4}-5''${hash:13:3}-8''${hash:17:3}-''${hash:20:12}"
              jq --arg serial "$serial" '.serialNumber //= $serial' "''${docs[0]}" > "$out"
            '';
          }
        );
      # Crane's install hooks scrub vendor and toolchain references.
      dynamic = craneLib.buildPackage (releaseArgs // { passthru.sbom = sbomFor host.rustcTarget; });
      static = staticCrane.buildPackage (
        releaseArgs
        // {
          CARGO_BUILD_TARGET = musl;
          # Cross stdenv exports -static even for build-platform links. Host
          # build scripts and proc macros need their normal dynamic linker.
          "CARGO_TARGET_${host.cargoEnvVarTarget}_LINKER" = pkgs.writeShellScript "link-rust-host" ''
            unset NIX_CFLAGS_LINK
            exec ${pkgs.stdenv.cc}/bin/cc "$@"
          '';
          passthru.sbom = sbomFor musl;
        }
      );
    in
    {
      packages.gha-nix-cache = if isLinux then static else dynamic;
    };
}
