{
  perSystem =
    {
      cargoArtifacts,
      commonArgs,
      craneLib,
      craneLibNightly,
      pkgs,
      ...
    }:
    let
      checkArgs = commonArgs // {
        inherit cargoArtifacts;
      };
      testArgs = checkArgs // {
        # The sandbox has no system trust roots when a test creates a TLS client.
        SSL_CERT_FILE = "${pkgs.cacert}/etc/ssl/certs/ca-bundle.crt";
      };
    in
    {
      checks = {
        clippy = craneLib.cargoClippy (
          checkArgs // { cargoClippyExtraArgs = "--all-targets --all-features -- -D warnings"; }
        );

        test = craneLib.cargoTest (testArgs // { cargoTestExtraArgs = "--all-targets --all-features"; });

        coverage = craneLib.mkCargoDerivation (
          testArgs
          // {
            pnameSuffix = "-coverage";
            doInstallCargoArtifacts = false;
            nativeBuildInputs = [ pkgs.cargo-llvm-cov ];
            buildPhaseCargoCommand = ''
              mkdir -p "$out"
              ignore='--ignore-filename-regex=/nix/store/'
              cargo llvm-cov test --locked --all-targets --all-features --no-report
              cargo llvm-cov report "$ignore" --lcov --output-path "$out/lcov.info"
              cargo llvm-cov report "$ignore" --cobertura --output-path "$out/cobertura.xml"
              cargo llvm-cov report "$ignore" --html --output-dir "$out"

              # Coverage consumers match source paths against the checkout.
              for report in "$out/lcov.info" "$out/cobertura.xml"; do
                sed "s|$PWD/||g" "$report" >"$report.tmp"
                mv "$report.tmp" "$report"
              done
            '';
            installPhaseCommand = "";
          }
        );

        docs = craneLibNightly.cargoDoc (
          commonArgs
          // {
            cargoArtifacts = null;
            cargoDocExtraArgs = "--no-deps --all-features";
            RUSTDOCFLAGS = "-D warnings -Z unstable-options --enable-index-page";
          }
        );
      };
    };
}
