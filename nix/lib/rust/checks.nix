{
  perSystem =
    {
      pkgs,
      craneLib,
      commonArgs,
      cargoArtifacts,
      ...
    }:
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
        # workspace code is reported.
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
      };
    };
}
