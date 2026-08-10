{ inputs, ... }:
{
  perSystem =
    {
      craneLib,
      commonArgs,
      cargoArtifacts,
      pkgs,
      mkSecurityPassthrough,
      rustToolchainFor,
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

      # Static musl builds of the same binaries, for the OCI-shipped Linux
      # artifact: one store path instead of the 7-path glibc closure, so a cold
      # runner imports it ~4x faster. pkgsStatic is the whole story for C
      # dependencies (aws-lc-sys included): its stdenv fronts a musl-targeting
      # static cc, so no per-crate inputs are needed. The toolchain still runs
      # on the build platform, so it comes from `pkgs` (not pkgsStatic) - the
      # pinned rustup file with the musl std target added on top. Only forced
      # behind isLinux guards below, so darwin eval never touches pkgsStatic.
      staticTarget = pkgs.pkgsStatic.stdenv.hostPlatform.rust.rustcTarget;
      staticToolchain = (rustToolchainFor pkgs).override { targets = [ staticTarget ]; };
      # Function form (with `p` deliberately unused) to satisfy crane's cross
      # splicing check: every role gets this build-platform-running toolchain,
      # which is exactly right for a binary rustup dist that cross-targets musl.
      craneLibStatic = (inputs.crane.mkLib pkgs.pkgsStatic).overrideToolchain (_p: staticToolchain);

      # The profiling workload for a binary is declared per-bin in its crate's
      # Cargo.toml so PGO data collection is designed alongside the binary:
      #
      #   [[package.metadata.pgo.<bin-name>.runs]]
      #   args  = ["--name", "world"]   # argv the instrumented binary is run with
      #   env   = { RUST_LOG = "info" } # optional environment for this run
      #   stdin = "some input"          # optional stdin piped to this run
      #
      # Each run exercises the instrumented binary once; list several to cover
      # more hot paths. PGO is the shipped default, so a missing workload is an
      # eval-time error: a fallback like `--help` would profile argument
      # parsing only, misannotating the real hot paths as cold.
      pgoRunsFor =
        crate: bin:
        let
          pgoMeta = crate.manifest.package.metadata.pgo or { };
        in
        (pgoMeta.${bin} or { }).runs or (throw ''
          crate '${crate.pname}' ships PGO by default but declares no profiling
          workload for bin '${bin}'; add [[package.metadata.pgo.${bin}.runs]]
          to ${crate.path}/Cargo.toml'');

      pgoWorkloadCommand =
        target: bin: run:
        let
          env = lib.concatStringsSep " " (
            lib.mapAttrsToList (name: value: "${name}=${lib.escapeShellArg value}") (run.env or { })
          );
          invocation = "${env} ./target/${target}/release/${bin} ${lib.escapeShellArgs (run.args or [ ])}";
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

          # Shipped packages are PGO+fat-LTO: cargo-pgo drives the standard
          # loop in one derivation (build instrumented -> run the per-bin
          # workloads to gather profiles -> rebuild optimized from the merged
          # profile). This is the single implementation of that pipeline; the
          # canonical (dynamic) and static musl variants differ only in crane
          # lib (toolchain + stdenv) and cargo target triple.
          #
          # Reproducibility: profile counters vary run to run, so byte-identical
          # rebuilds of the output are NOT claimed. drvPath determinism -- what
          # nix-eval-jobs --check-cache-status cache pruning relies on -- is
          # unaffected: the derivation inputs are fixed, only the built bytes
          # may drift.
          mkPgoPackage =
            {
              crane,
              # The toolchain `crane` was built with: scrubbed from the output
              # alongside the vendor dir (see installPhaseCommand).
              toolchain,
              # cargo output-directory triple; also where the workloads run the
              # instrumented binary from.
              target,
              # Appended to both cargo-pgo invocations: cross builds must pass
              # --target explicitly or cargo-pgo pins the host triple itself.
              cargoTargetArgs ? "",
              extraAttrs ? { },
            }:
            let
              # Pinned explicitly (instead of crane's implicit default) so the
              # scrub below names exactly the vendor path the build embeds.
              vendorDir = crane.vendorCargoDeps crateArgs;
            in
            crane.mkCargoDerivation (
              crateArgs
              // {
                cargoArtifacts = null;
                cargoVendorDir = vendorDir;
                inherit (crate) pname;
                doInstallCargoArtifacts = false;
                # cargo-pgo runs on the build platform for every variant, so it
                # always comes from `pkgs`.
                nativeBuildInputs = (commonArgs.nativeBuildInputs or [ ]) ++ [
                  pkgs.cargo-pgo
                  pkgs.removeReferencesTo
                ];

                buildPhaseCargoCommand = ''
                  export HOME=$(mktemp -d)
                  cargo pgo build -- ${selectPackage}${cargoTargetArgs}
                  ${lib.concatMapStringsSep "\n" (pgoWorkloadCommand target bin) (pgoRunsFor crate bin)}
                  cargo pgo optimize build -- ${selectPackage}${cargoTargetArgs}
                '';

                # The scrub: panic/debug Location strings embed the vendored-deps
                # and toolchain (rust-src) store paths, dragging gigabytes of
                # build inputs into the runtime closure. They are diagnostics,
                # not loadable code, so the hashes are zeroed post-install --
                # done here rather than via RUSTFLAGS --remap-path-prefix
                # because cargo-pgo owns RUSTFLAGS during the PGO loop.
                installPhaseCommand = ''
                  mkdir -p "$out/bin"
                  cp "target/${target}/release/${bin}" "$out/bin/${bin}"
                  remove-references-to -t ${vendorDir} -t ${toolchain} "$out/bin/${bin}"
                '';
              }
              // extraAttrs
            );

          # Canonical package: dynamic, host target. pname stays `crate.pname`
          # so artifact names are stable.
          package = mkPgoPackage {
            crane = craneLib;
            toolchain = rustToolchainFor pkgs;
            target = rustcTarget;
          };

          # Static musl variant, same PGO pipeline: the instrumented static
          # binary runs on the build machine regardless of its libc, so the
          # declared workloads profile it exactly like the canonical build.
          # pname stays `crate.pname`: the cross stdenv already stamps the
          # store name with `-static-<triple>`.
          static =
            let
              # cargo env-var form of the build-platform triple.
              hostTripleEnv = lib.toUpper (lib.replaceStrings [ "-" ] [ "_" ] rustcTarget);
            in
            mkPgoPackage {
              crane = craneLibStatic;
              toolchain = staticToolchain;
              target = staticTarget;
              cargoTargetArgs = " --target ${staticTarget}";
              extraAttrs = {
                CARGO_BUILD_TARGET = staticTarget;
                # pkgsStatic's mkDerivation exports NIX_CFLAGS_LINK=-static
                # globally and the glibc cc-wrapper honors it too, so the
                # host-target build scripts and proc-macros rustc links while
                # cross-building come out as dynamic EXECs with no PT_INTERP
                # and SIGSEGV on spawn. Scrub the flag from host links only
                # (crane already pins the target linker to the musl wrapper,
                # which keeps the full pkgsStatic environment).
                "CARGO_TARGET_${hostTripleEnv}_LINKER" = pkgs.writeShellScript "cc-host-no-static" ''
                  unset NIX_CFLAGS_LINK
                  exec ${pkgs.stdenv.cc}/bin/cc "$@"
                '';
              };
            };

          # Deterministic escape hatch: the plain (non-PGO) release build,
          # exposed as `passthru.plain`; never built unless requested.
          plain = craneLib.buildPackage (
            crateArgs
            // {
              inherit cargoArtifacts;
              inherit (crate) pname;
              cargoExtraArgs = selectPackage;
              nativeBuildInputs = (commonArgs.nativeBuildInputs or [ ]) ++ [ pkgs.removeReferencesTo ];
              # Same closure scrub as the PGO builds (see mkPgoPackage).
              postInstall = ''
                remove-references-to -t ${craneLib.vendorCargoDeps crateArgs} \
                  -t ${rustToolchainFor pkgs} "$out/bin/${bin}"
              '';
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
              # Stable, crate-name-independent document path: cargo-cyclonedx
              # names its output after the crate, and consumers (the merged
              # SBOM, the SARIF app, CI) must never reconstruct that name.
              installPhaseCommand = ''
                mkdir -p "$out"
                mapfile -t docs < <(find ${crate.path} -maxdepth 1 -name '*.cdx.json')
                if [ "''${#docs[@]}" -ne 1 ]; then
                  echo "expected exactly one cargo CycloneDX document, found ''${#docs[@]}" >&2
                  exit 1
                fi
                cp "''${docs[0]}" "$out/sbom.cdx.json"
              '';
            }
          );

          security = mkSecurityPassthrough {
            inherit (crate) pname;
            inherit package;
            extraSbomDirs.cargo = cargoSbom;
          };

          # The static artifact ships on its own (OCI), so it carries its own
          # supply-chain surface. The cargo SBOM is dependency-graph data, not
          # build output, so the canonical one is shared rather than rebuilt.
          staticWithSecurity = static.overrideAttrs (old: {
            passthru = (old.passthru or { }) // {
              security = mkSecurityPassthrough {
                pname = "${crate.pname}-static";
                package = static;
                extraSbomDirs.cargo = cargoSbom;
              };
            };
          });
        in
        [
          (lib.nameValuePair crate.pname (
            package.overrideAttrs (old: {
              passthru =
                (old.passthru or { })
                // {
                  inherit plain security;
                }
                # Discoverability alias for the packaged `<pname>-static` attr.
                # Linux-only: musl static linking has no darwin analogue, and
                # the guard keeps pkgsStatic out of darwin package listings.
                // lib.optionalAttrs pkgs.stdenv.hostPlatform.isLinux { static = staticWithSecurity; };
            })
          ))
        ]
        ++ lib.optional pkgs.stdenv.hostPlatform.isLinux (
          lib.nameValuePair "${crate.pname}-static" staticWithSecurity
        );
    in
    {
      packages = builtins.listToAttrs (lib.concatMap buildCrate (lib.filter isBinaryCrate crates));
    };
}
