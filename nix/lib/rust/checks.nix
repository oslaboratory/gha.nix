{
  perSystem =
    {
      pkgs,
      craneLib,
      craneLibNightly,
      nightlyToolchain,
      commonArgs,
      cargoArtifacts,
      ...
    }:
    let
      # The nightly fuzz check builds std from source (`-Zbuild-std`), so it
      # needs std's own lockfile in addition to ours. Centralised here so
      # the one brittle toolchain-relative path lives in a single place; pass any
      # extra workspace lockfiles (e.g. the fuzz crate's) as `extraLocks`.
      vendorNightlyDeps =
        extraLocks:
        craneLibNightly.vendorMultipleCargoDeps {
          cargoLockList = [
            ../../../Cargo.lock
            "${nightlyToolchain}/lib/rustlib/src/rust/library/Cargo.lock"
          ]
          ++ extraLocks;
        };
    in
    {
      checks = {
        clippy = craneLib.cargoClippy (
          commonArgs
          // {
            inherit cargoArtifacts;
            cargoClippyExtraArgs = "--all-targets --all-features -- -D warnings";
          }
        );

        # Source-based coverage via cargo-llvm-cov (uses the `llvm-tools`
        # component). Runs the instrumented test suite once, then emits every
        # report format from the same data into the result:
        #   $out/lcov.info      - lcov (Codecov, coverage-gutters, ...)
        #   $out/cobertura.xml  - Cobertura XML (GitHub Code Quality upload)
        #   $out/html/          - browsable HTML report
        # Dependency/stdlib sources under /nix/store are excluded so only
        # workspace code is reported; operates on `default-members`, so the
        # fuzz crate is excluded automatically.
        coverage = craneLib.mkCargoDerivation (
          commonArgs
          // {
            inherit cargoArtifacts;
            pnameSuffix = "-coverage";
            doInstallCargoArtifacts = false;
            nativeBuildInputs = (commonArgs.nativeBuildInputs or [ ]) ++ [ pkgs.cargo-llvm-cov ];

            buildPhaseCargoCommand = ''
              mkdir -p "$out"
              ignore='--ignore-filename-regex=/nix/store/'
              cargo llvm-cov test --locked --all-features --no-report
              cargo llvm-cov report $ignore --lcov --output-path "$out/lcov.info"
              cargo llvm-cov report $ignore --cobertura --output-path "$out/cobertura.xml"
              cargo llvm-cov report $ignore --html --output-dir "$out"

              # Rewrite absolute sandbox paths to repo-relative so the reports
              # map onto the repository when uploaded (Codecov / GitHub Code
              # Quality). The build runs from the workspace root ($PWD).
              for f in "$out/lcov.info" "$out/cobertura.xml"; do
                sed "s|$PWD/||g" "$f" >"$f.tmp" && mv "$f.tmp" "$f"
              done
            '';

            installPhaseCommand = "";
          }
        );

        test = craneLib.cargoTest (
          commonArgs
          // {
            inherit cargoArtifacts;
            cargoTestExtraArgs = "--all-targets --all-features";
          }
        );

        # Runs a bounded cargo-fuzz smoke campaign (Address Sanitizer +
        # `-Zbuild-std` by default). libFuzzer's log streams into the check
        # output, and the corpus / any crash reproducer are copied into the
        # result (`$out`) for inspection; a crash fails the check with the
        # reproducer printed in the log. The fuzz crate shares the root
        # lockfile, so only the std lockfile is added on top (for `-Zbuild-std`).
        fuzz = craneLibNightly.mkCargoDerivation (
          commonArgs
          // {
            cargoArtifacts = null;
            pnameSuffix = "-fuzz";
            doInstallCargoArtifacts = false;
            # `llvm` provides `llvm-symbolizer` so ASan/libFuzzer backtraces in
            # any crash report are symbolized rather than raw addresses.
            nativeBuildInputs = (commonArgs.nativeBuildInputs or [ ]) ++ [
              pkgs.cargo-fuzz
              pkgs.llvm
            ];
            cargoVendorDir = vendorNightlyDeps [ ];

            buildPhaseCargoCommand = ''
              export HOME=$(mktemp -d)

              # The workspace release profile sets `lto = "fat"` for the shipped
              # binary, but cargo-fuzz builds its targets in release too. Fat
              # LTO's whole-program passes drop the comdat SanitizerCoverage
              # globals (`__sancov_gen_*`) that AddressSanitizer's module
              # destructor still references, so the instrumented build fails to
              # link with `undefined symbol: __sancov_gen_` (on every arch, not
              # just aarch64). Disable LTO for the fuzz build only; the shipped
              # binary keeps fat LTO. See rust-fuzz/cargo-fuzz#384.
              export CARGO_PROFILE_RELEASE_LTO=off

              # Smoke-fuzz every target; enumerate dynamically so targets added
              # later are covered automatically, with the same per-target run
              # budget.
              for target in $(cargo fuzz list --fuzz-dir fuzz); do
                cargo fuzz run "$target" --fuzz-dir fuzz -- -runs=100000
              done
            '';

            installPhaseCommand = ''
              mkdir -p "$out"
              cp -r fuzz/corpus "$out/corpus" 2>/dev/null || true
              cp -r fuzz/artifacts "$out/artifacts" 2>/dev/null || true
            '';
          }
        );
      };
    };
}
