# SBOM for a package: any language-specific SBOMs supplied via `extraSbomDirs`,
# plus the Nix build-time closure (pkg:nix purls, CycloneDX + SPDX) on Linux.
{ pkgs, withTools }:
{
  pname,
  package,
  extraSbomDirs ? { },
}:
let
  inherit (pkgs) lib;

  # Nix-closure SBOM. `--buildtime` makes sbomnix read the package's whole
  # build-time graph straight from the `.drv` closure: every node is a
  # derivation, so metadata comes from the `.drv` files themselves -- hermetic,
  # no out-path deriver lookup. Realising that closure is ~1 min on Linux
  # (cache.nixos.org) but far slower on the macOS runner, which must
  # materialise a multi-GiB build-time closure onto a fresh store with no
  # remote builder; that single step dominated the whole packages job.
  #
  # A runtime-closure scan would be tiny but is NOT viable in this hermetic
  # derivation: in runtime mode sbomnix resolves the target to its out-path and
  # then runs `nix derivation show` to recover each component's deriver, which
  # the recursive-nix sandbox can't supply (it aborts "No derivation metadata
  # found"). So keep the proven build-time scan but only emit it on Linux, where
  # it's cheap (see `sbomDirs`). The platform-independent cargo SBOM still ships
  # on every system and per-system build provenance stays in
  # `security.provenance`; darwin just omits the (largely redundant) nix layer.
  # --exclude-cpe-matching avoids the networked cpedict download.
  nixSbom = pkgs.runCommand "${pname}-sbom-nix" (withTools { }) ''
    export HOME="$(mktemp -d)"
    mkdir -p "$out"
    cd "$out"
    sbomnix --buildtime --exclude-cpe-matching ${package.drvPath}
  '';

  # Emit the expensive nix-closure layer only where it's cheap to realise;
  # darwin would otherwise spend a long time materialising the build-time
  # closure.
  sbomDirs = (lib.optionalAttrs pkgs.stdenv.hostPlatform.isLinux { nix = nixSbom; }) // extraSbomDirs;

  copyDir = name: drv: ''
    mkdir -p "$out/${name}"
    cp ${drv}/* "$out/${name}/"
  '';
in
pkgs.runCommand "${pname}-sbom" { nativeBuildInputs = [ pkgs.cyclonedx-cli ]; } ''
  mkdir -p "$out"
  ${lib.concatStringsSep "\n" (lib.mapAttrsToList copyDir sbomDirs)}

  # Coherent merged CycloneDX: one document with every component (each language
  # layer plus, on Linux, the nix closure) nested under the package as the root
  # subject. The per-layer files above are kept for traceability.
  mapfile -t boms < <(find "$out" -name '*.cdx.json' | sort)
  cyclonedx merge --hierarchical \
    --name ${pname} --version ${package.version or "0"} \
    --input-files "''${boms[@]}" \
    --output-file "$out/sbom.cdx.json" --output-format json
''
