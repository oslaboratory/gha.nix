{
  perSystem =
    {
      craneLib,
      commonArgs,
      cargoArtifacts,
      pkgs,
      mkSecurityPassthrough,
      workspace,
      workspaceRoot,
      ...
    }:
    let
      inherit (pkgs) lib;

      root = workspaceRoot;

      # Expand a workspace `members` entry (path or trailing `/*` glob) to paths.
      expandMember =
        pattern:
        if lib.hasSuffix "/*" pattern then
          let
            dir = lib.removeSuffix "/*" pattern;
          in
          map (name: "${dir}/${name}") (
            builtins.attrNames (
              lib.filterAttrs (_: type: type == "directory") (builtins.readDir (root + "/${dir}"))
            )
          )
        else
          [ pattern ];

      # Resolve pname/version straight from the manifest, falling back to the
      # workspace version when the crate inherits it (`version.workspace = true`)
      # - this avoids crane's placeholder-version warning from inherited fields.
      readCrate =
        path:
        let
          manifest = lib.importTOML (root + "/${path}/Cargo.toml");
          version = manifest.package.version or null;
        in
        {
          inherit manifest path;
          pname = manifest.package.name;
          version = if builtins.isString version then version else workspace.package.version;
        };

      # Use `default-members` (falling back to `members`) so crates excluded
      # from the default set - e.g. the `fuzz` crate, which only builds under
      # `cargo fuzz` - are never packaged with the stable toolchain.
      defaultMembers = workspace.default-members or workspace.members or [ ];
      crates = map readCrate (lib.concatMap expandMember defaultMembers);

      # A crate is exposed as a package when it declares binary targets.
      isBinaryCrate = crate: crate.manifest.bin or [ ] != [ ];

      # The installed entrypoint: the sole binary, or the one named by `default-run`.
      mainProgram =
        crate:
        let
          defaultRun = crate.manifest.package.default-run or null;
        in
        if defaultRun != null then
          defaultRun
        else if builtins.length crate.manifest.bin == 1 then
          (builtins.head crate.manifest.bin).name
        else
          throw "crate '${crate.pname}' declares multiple [[bin]] targets; set `default-run` in its Cargo.toml";

      # Host target triple, used to locate cargo's release output directory.
      inherit (pkgs.stdenv.hostPlatform.rust) rustcTarget;

      # The profiling workload for a binary is declared per-bin in its crate's
      # Cargo.toml so PGO data collection is designed alongside the binary:
      #
      #   [[package.metadata.pgo.<bin-name>.runs]]
      #   args  = ["--name", "world"]   # argv the instrumented binary is run with
      #   env   = { RUST_LOG = "info" } # optional environment for this run
      #   stdin = "some input"          # optional stdin piped to this run
      #
      # Each run exercises the instrumented binary once; list several to cover
      # more hot paths. With no config a binary falls back to a single `--help`
      # run, which keeps the variant building but profiles almost nothing.
      pgoRunsFor =
        crate: bin:
        let
          pgoMeta = crate.manifest.package.metadata.pgo or { };
        in
        (pgoMeta.${bin} or { }).runs or [ { args = [ "--help" ]; } ];

      pgoWorkloadCommand =
        bin: run:
        let
          env = lib.concatStringsSep " " (
            lib.mapAttrsToList (name: value: "${name}=${lib.escapeShellArg value}") (run.env or { })
          );
          invocation = "${env} ./target/${rustcTarget}/release/${bin} ${
            lib.escapeShellArgs (run.args or [ ])
          }";
        in
        if run ? stdin then "printf '%s' ${lib.escapeShellArg run.stdin} | ${invocation}" else invocation;

      buildCrate =
        crate:
        let
          bin = mainProgram crate;
          selectPackage = "--package ${crate.pname}";

          # Args shared by every build of this crate (default + variants).
          crateArgs = commonArgs // {
            inherit (crate) version;
            meta.mainProgram = bin;
          };

          # Profile-guided-optimized variant, exposed as `packages.<name>.pgo`.
          # cargo-pgo drives the standard PGO loop in one derivation: build
          # instrumented -> run the per-bin workloads to gather profiles ->
          # rebuild optimized from the merged profile.
          pgo = craneLib.mkCargoDerivation (
            crateArgs
            // {
              cargoArtifacts = null;
              pname = "${crate.pname}-pgo";
              doInstallCargoArtifacts = false;
              nativeBuildInputs = (commonArgs.nativeBuildInputs or [ ]) ++ [ pkgs.cargo-pgo ];

              buildPhaseCargoCommand = ''
                export HOME=$(mktemp -d)
                cargo pgo build -- ${selectPackage}
                ${lib.concatMapStringsSep "\n" (pgoWorkloadCommand bin) (pgoRunsFor crate bin)}
                cargo pgo optimize build -- ${selectPackage}
              '';

              installPhaseCommand = ''
                mkdir -p "$out/bin"
                cp "target/${rustcTarget}/release/${bin}" "$out/bin/${bin}"
              '';
            }
          );
          package = craneLib.buildPackage (
            crateArgs
            // {
              inherit cargoArtifacts;
              inherit (crate) pname;
              cargoExtraArgs = selectPackage;
              passthru.pgo = pgo;
            }
          );

          # Application supply chain: cargo dependencies with pkg:cargo purls
          # (GitHub/Dependabot-compatible), built offline through crane. Plugged
          # into the generic security module as the crate's language-specific SBOM.
          cargoSbom = craneLib.mkCargoDerivation (
            crateArgs
            // {
              inherit cargoArtifacts;
              pname = "${crate.pname}-sbom-cargo";
              doInstallCargoArtifacts = false;
              nativeBuildInputs = (commonArgs.nativeBuildInputs or [ ]) ++ [ pkgs.cargo-cyclonedx ];
              buildPhaseCargoCommand = ''
                cargo cyclonedx --manifest-path ${crate.path}/Cargo.toml \
                  --format json --spec-version 1.4 --all-features
              '';
              installPhaseCommand = ''
                mkdir -p "$out"
                find ${crate.path} -maxdepth 1 -name '*.cdx.json' -exec cp {} "$out/" \;
              '';
            }
          );

          security = mkSecurityPassthrough {
            inherit (crate) pname;
            inherit package;
            extraSbomDirs.cargo = cargoSbom;
          };
        in
        lib.nameValuePair crate.pname (
          package.overrideAttrs (old: {
            passthru = (old.passthru or { }) // {
              inherit security;
            };
          })
        );
    in
    {
      packages = builtins.listToAttrs (map buildCrate (lib.filter isBinaryCrate crates));
    };
}
