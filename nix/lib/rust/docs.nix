# Workspace API documentation (`rustdoc`) as a self-contained, publishable site.
#
# Built with the shared NIGHTLY toolchain (the same `craneLibNightly` the
# fuzz check uses - no new pinning) so rustdoc's unstable
# `--enable-index-page` can generate a real multi-crate landing page that lists
# every documented workspace crate. `--no-deps` keeps external dependencies out
# of the index; `--all-features` documents every feature-gated item.
#
# Excluded from documentation:
#   - `gha-cache-fuzz` (the `fuzz` member): every `[[bin]]` is `doc = false`,
#     so it would never appear in the index anyway.
#
# crane installs the rendered tree under `$out/share/doc`; `postInstall` promotes
# it to the output root so `result` is the publishable site root as rustdoc wrote
# it (its own `index.html` plus the per-crate dirs) - no hand-written HTML. The
# same derivation is exposed as a package (`packages.<system>.docs`) and a check
# (`checks.<system>.docs`), so CI gates that the docs build clean for free.
{
  perSystem =
    {
      craneLibNightly,
      commonArgs,
      ...
    }:
    let
      docs = craneLibNightly.cargoDoc (
        commonArgs
        // {
          # Nightly checks can't share the stable `cargoArtifacts`; build the
          # dependencies fresh in-derivation. Plain `cargo doc` needs no
          # `-Zbuild-std`, so (unlike fuzz) the normal vendored deps suffice
          # and no extra std lockfile is required.
          cargoArtifacts = null;

          # Document the workspace crates with all features, but not their
          # dependencies; exclude the fuzz member.
          cargoDocExtraArgs = "--no-deps --all-features --workspace --exclude gha-cache-fuzz";

          # `--enable-index-page` (nightly, behind `-Z unstable-options`) makes
          # rustdoc emit the real multi-crate `index.html`; `-D warnings` keeps
          # the docs clean (broken intra-doc links, missing docs, ...).
          RUSTDOCFLAGS = "-D warnings -Z unstable-options --enable-index-page";

          # Make `$out` the site root (crane installs under `$out/share/doc`).
          # Portable across the dev's Linux/Darwin builders (no GNU-only flags).
          postInstall = ''
            shopt -s dotglob nullglob
            for entry in "$out/share/doc"/*; do
              mv "$entry" "$out/"
            done
            rm -rf "$out/share"
          '';
        }
      );
    in
    {
      packages.docs = docs;
      checks.docs = docs;
    };
}
