# OCI distribution: artifacts and the publish apps that ship them. Everything
# derives from the single canonical closure root (gha-nix-cache) so the
# runnable image, the importable closure, and the pushed manifests can never
# drift apart. The delivery workflow only runs `nix run .#publish-oci` /
# `.#publish-oci-index`; every store path, tool, and artifact name below is
# resolved by Nix, never reconstructed in YAML.
{
  perSystem =
    { config, pkgs, ... }:
    let
      inherit (pkgs) lib;
      inherit (pkgs.stdenv.hostPlatform) isLinux system;

      # What actually ships per platform. Linux gets the static (musl) build:
      # measured 1 store path / 2.98 MB xz / ~0.1 s import against 7 paths /
      # 12.9 MB / ~0.44 s for the dynamic closure, and runner bring-up is
      # budgeted in seconds. Darwin has no static build and keeps the
      # canonical dynamic closure.
      shipped = if isLinux then config.packages.gha-nix-cache-static else config.packages.gha-nix-cache;

      # The OCI platform string this system's manifest is published under.
      # publish-oci takes the platform as an argument (fixed CLI contract) but
      # refuses a value that contradicts what it was built to ship, so a
      # workflow matrix mixup fails loudly instead of pushing a mislabeled
      # manifest.
      ociPlatform =
        {
          x86_64-linux = "linux/amd64";
          aarch64-linux = "linux/arm64";
          aarch64-darwin = "darwin/arm64";
        }
        .${system};

      # Static OCI metadata stamped identically on the image config labels
      # (ghcr reads org.opencontainers.image.source from config labels to
      # auto-link the package to the repo), on every per-platform manifest,
      # and on the index. `created` is epoch-pinned for the same reason the
      # layer tar uses mtime=@0: manifest/index bytes (and so digests) must
      # stay a pure function of content. revision/version (and any other
      # sha- or wallclock-valued annotation) are deliberately absent: the
      # signed provenance attestation already binds digest -> commit, a
      # self-declared revision annotation is weaker evidence, and either
      # would break content-pure digests. No LICENSE file exists at the repo
      # root, so org.opencontainers.image.licenses is omitted.
      ociMetadata = {
        "org.opencontainers.image.title" = "gha.nix cache";
        "org.opencontainers.image.description" =
          "Nix binary-cache bridge over the GitHub Actions cache service; closure layer annotated build.lab.nix-closure=1";
        "org.opencontainers.image.source" = "https://github.com/oslaboratory/gha.nix";
        "org.opencontainers.image.url" = "https://github.com/oslaboratory/gha.nix";
        "org.opencontainers.image.vendor" = "oslaboratory";
        "org.opencontainers.image.created" = "1970-01-01T00:00:00Z";
      };
      # The same set, rendered once per consumer: jq object for the regctl
      # assembly in publish-oci, --annotation flags for oras in
      # publish-oci-index.
      ociMetadataJson = builtins.toJSON ociMetadata;
      ociAnnotationFlags = lib.concatMapStringsSep " " (
        k: "--annotation ${lib.escapeShellArg "${k}=${ociMetadata.${k}}"}"
      ) (builtins.attrNames ociMetadata);

      # regctl and oras each keep credentials in their own store, but the
      # provenance attestation that follows a push resolves its subject
      # through the docker config. Both apps write it from the credential
      # they already hold, so the attestation never needs a second copy of
      # the token and macOS (no docker CLI, no pre-existing config) behaves
      # exactly like Linux. `tr -d` because GNU base64 wraps at 76 columns.
      writeDockerAuth = ''
        write_docker_auth() {
          local registry=$1 auth
          auth=$(printf '%s:%s' "$GITHUB_ACTOR" "$GITHUB_TOKEN" | base64 | tr -d '\n')
          mkdir -p "$HOME/.docker"
          jq -n --arg r "$registry" --arg a "$auth" \
            '{auths: {($r): {auth: $a}}}' >"$HOME/.docker/config.json"
        }
      '';

      # Per-platform manifest assembly + push. Each platform manifest is a
      # runnable image (docker run -> gha-nix-cache entrypoint) whose last layer
      # additionally carries the xz'd `nix-store --export` of the full shipped
      # closure, wrapped in a deterministic tar: every layer in a runnable
      # manifest must be an unpackable tar matching a config diff_id, so a raw
      # export stream under a custom mediaType would break `docker pull`. The
      # layer descriptor is annotated (build.lab.nix-closure=1) so the setup
      # action can locate it in the manifest and fetch THAT BLOB ALONE by
      # digest (registries serve blobs individually), then import db-correctly
      # and signature-preservingly via `tar -xO nix-closure.xz | xz -d |
      # nix-store --import`; OCI layers are never untarred into the store. The
      # closure export overlaps the rootfs store paths (~2x blob bytes) -- the
      # accepted cost of shipping a single artifact per platform.
      # aarch64-darwin has no Linux rootfs to run, so its manifest is
      # synthesized from scratch: same annotated closure layer, config
      # os=darwin -- not runnable, but served from the same `latest` index.
      # Neither oras, regctl, nor skopeo can append an annotated layer to an
      # existing image in one command (verified: regctl `image mod
      # --layer-add` recompresses to gzip with a docker mediaType and cannot
      # annotate the layer; skopeo has no layer editing; oras cannot modify
      # existing manifests), so the manifest is assembled explicitly with
      # regctl blob/manifest commands + jq. Cross compilation is not
      # configured, so each system builds natively on its own Depot runner.
      publish-oci = pkgs.writeShellApplication {
        name = "publish-oci";
        runtimeInputs = [
          pkgs.nix # nix-store --export (client of the host daemon)
          pkgs.xz
          pkgs.gnutar # deterministic ustar flags on Linux AND macOS
          pkgs.coreutils # sha256sum, stat -c, wc, cut, mktemp
          pkgs.jq
          pkgs.regctl
        ];
        text = ''
          # Boundary: functional core = derivations (cache-image-oci, cache-closure-meta); imperative shell = store export + registry I/O (host store DB, secrets, network).
          ${writeDockerAuth}
          usage() {
            echo "usage: publish-oci <image-repo> <tag> <platform>" >&2
            echo "  e.g. publish-oci ghcr.io/oslaboratory/gha.nix/cache ${system} ${ociPlatform}" >&2
            echo "  GHA_NIX_CACHE_PUBLISH_DRY_RUN=1 stops before the registry push and" >&2
            echo "  prints the digest it would have pushed (layout kept on disk)." >&2
          }
          if [ "$#" -ne 3 ]; then
            usage
            exit 64
          fi
          repo=$1
          tag=$2
          platform=$3
          if [ "$platform" != "${ociPlatform}" ]; then
            echo "publish-oci: this build ships ${ociPlatform} (system ${system}); got '$platform'" >&2
            exit 64
          fi
          dry_run=''${GHA_NIX_CACHE_PUBLISH_DRY_RUN:-0}

          workdir=$(mktemp -d)
          if [ "$dry_run" = 1 ]; then
            # Keep the layout for inspection (regctl manifest get ocidir://...).
            echo "publish-oci: dry run; OCI layout kept at $workdir" >&2
          else
            trap 'rm -rf "$workdir"' EXIT
          fi
          cd "$workdir"

          # closureInfo pinned the exact closure of the shipped package at
          # build time, so the export ships precisely the attested closure
          # instead of re-deriving it with `nix-store -qR` at push time.
          # `nix-store --export` re-sorts its arguments topologically
          # (verified), so the sorted store-paths list still yields a
          # root-last stream, which the import side (the repository action)
          # relies on to find the package root. The layer tar is
          # bit-deterministic: ustar, sorted names, uid/gid 0, epoch mtime.
          mapfile -t closure_paths <"${config.packages.cache-closure-info}/store-paths"
          nix-store --export "''${closure_paths[@]}" | xz -T0 >nix-closure.xz
          tar --format=ustar --sort=name --owner=0 --group=0 --numeric-owner --mtime=@0 \
            -cf closure-layer.tar nix-closure.xz
          # Blob-derived closure identity, stamped on the closure layer
          # descriptor below. Computed at BUILD time by cache-closure-meta
          # from the same closureInfo data the export reads, instead of
          # querying the host store at push time. Content-purity rule:
          # every annotation value is a pure function of the exported blob
          # bytes -- the root store path, its NAR hash, the closure path
          # count, and the total uncompressed NAR size are all fully
          # determined by the store contents the export just read. drvPath
          # is deliberately excluded: derivations are input-addressed, so
          # identical output bytes could carry different drv digests and
          # break content-pure manifests (same rule that bans
          # revision/wallclock in ociMetadata above).
          closure_meta=${config.packages.cache-closure-meta}/meta.json
          closure_root=$(jq -r .root "$closure_meta")
          root_nar_hash=$(jq -r .rootNarHash "$closure_meta")
          closure_path_count=$(jq -r .pathCount "$closure_meta")
          closure_nar_size=$(jq -r .narSizeTotal "$closure_meta")

          # The closure layer stays uncompressed, so its blob digest doubles
          # as the rootfs diff_id and a consumer needs no gunzip step.
          layer_digest="sha256:$(sha256sum closure-layer.tar | cut -d' ' -f1)"
          layer_size=$(stat -c%s closure-layer.tar)

          ${
            if isLinux then
              ''
                # Runnable rootfs layout, already converted to OCI media
                # types at BUILD time (cache-image-oci). Copied because
                # regctl writes the closure blob into it below and the
                # store is read-only.
                cp -r --no-preserve=mode ${config.packages.cache-image-oci} build
                manifest=$(regctl manifest get ocidir://build:base --format raw-body)
                image_config=$(regctl blob get ocidir://build "$(jq -r .config.digest <<<"$manifest")")
              ''
            else
              ''
                # No Linux rootfs on darwin: synthesize the config and an empty
                # manifest skeleton; the closure layer appended below is the
                # only layer. The entrypoint is descriptive metadata (nothing
                # runs darwin containers) recording the in-closure binary path.
                image_config=$(jq -nc --arg entry "${lib.getExe' shipped "gha-nix-cache"}" '{
                  architecture: "arm64", os: "darwin", created: "1970-01-01T00:00:00Z",
                  config: { Entrypoint: [$entry] },
                  rootfs: { type: "layers", diff_ids: [] }, history: []
                }')
                manifest='{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","config":{},"layers":[]}'
              ''
          }
          # The closure blob goes only into this push-time copy of the
          # layout: the build-time OCI conversion in cache-image-oci
          # garbage-collects blobs the layout does not reference yet and
          # would silently drop it (verified).
          regctl blob put ocidir://build <closure-layer.tar >/dev/null
          # Append the closure layer to config and manifest, and stamp the
          # static metadata: config labels (ghcr's repo auto-link source) and
          # manifest annotations. jq -c plus printf %s keep the config blob
          # bytes, its digest, and the manifest size field in exact agreement
          # (a stray newline breaks docker pull).
          image_config=$(jq -c --arg d "$layer_digest" --argjson meta ${lib.escapeShellArg ociMetadataJson} '
            .rootfs.diff_ids += [$d]
            | .history += [{ created: "1970-01-01T00:00:00Z", created_by: "nix-closure layer (publish-oci)" }]
            | .config.Labels = ((.config.Labels // {}) + $meta)
          ' <<<"$image_config")
          config_digest=$(printf %s "$image_config" | regctl blob put ocidir://build)
          jq -c \
            --arg cd "$config_digest" --argjson cs "$(printf %s "$image_config" | wc -c)" \
            --arg ld "$layer_digest" --argjson ls "$layer_size" \
            --arg root "$closure_root" --arg rnh "$root_nar_hash" \
            --arg pc "$closure_path_count" --arg ns "$closure_nar_size" \
            --argjson meta ${lib.escapeShellArg ociMetadataJson} '
            .config = { mediaType: "application/vnd.oci.image.config.v1+json", digest: $cd, size: $cs }
            | .layers += [{
                mediaType: "application/vnd.oci.image.layer.v1.tar", digest: $ld, size: $ls,
                annotations: {
                  "build.lab.nix-closure": "1",
                  "build.lab.nix-closure.root": $root,
                  "build.lab.nix-closure.root.nar-hash": $rnh,
                  "build.lab.nix-closure.paths": $pc,
                  "build.lab.nix-closure.nar-size": $ns
                }
              }]
            | .annotations = ((.annotations // {}) + $meta)
          ' <<<"$manifest" \
            | regctl manifest put ocidir://build:final \
                --content-type application/vnd.oci.image.manifest.v1+json >/dev/null

          # The local and pushed digests are the same bytes; resolving it here
          # lets the dry run report exactly what a real run would push.
          digest=$(regctl manifest head ocidir://build:final)
          if [ "$dry_run" = 1 ]; then
            echo "publish-oci: dry run; would push $digest to $repo:$tag" >&2
            echo "$digest"
            exit 0
          fi

          : "''${GITHUB_ACTOR:?publish-oci: GITHUB_ACTOR is required to push}"
          : "''${GITHUB_TOKEN:?publish-oci: GITHUB_TOKEN is required to push}"
          regctl registry login "''${repo%%/*}" -u "$GITHUB_ACTOR" --pass-stdin <<<"$GITHUB_TOKEN" >&2
          # regctl keeps credentials in its own store (~/.regctl), but the
          # provenance attestation step that follows resolves the pushed
          # subject through the DOCKER config. Write it from the same
          # credential so the attestation never has to be handed a second
          # copy of the token.
          write_docker_auth "''${repo%%/*}"
          regctl image copy ocidir://build:final "$repo:$tag" >/dev/null
          # Read the digest back from the registry: proof the push landed, and
          # the exact subject the workflow attests.
          regctl manifest head "$repo:$tag"
        '';
      };

      # Fan-in: one multi-arch index over the per-platform manifests pushed by
      # publish-oci. oras reads each entry's platform (linux/amd64,
      # linux/arm64, darwin/arm64) back from the manifest configs. Consumers
      # resolve the tag (or digest-pin the index; renovate auto-bumps pinned
      # digests) and pick their platform entry.
      publish-oci-index = pkgs.writeShellApplication {
        name = "publish-oci-index";
        runtimeInputs = [
          pkgs.oras
          pkgs.jq
        ];
        text = ''
          ${writeDockerAuth}
          if [ "$#" -lt 3 ]; then
            echo "usage: publish-oci-index <image-repo> <tag> <digest>..." >&2
            exit 64
          fi
          repo=$1
          tag=$2
          shift 2
          : "''${GITHUB_ACTOR:?publish-oci-index: GITHUB_ACTOR is required to push}"
          : "''${GITHUB_TOKEN:?publish-oci-index: GITHUB_TOKEN is required to push}"
          oras login "''${repo%%/*}" -u "$GITHUB_ACTOR" --password-stdin <<<"$GITHUB_TOKEN" >&2
          write_docker_auth "''${repo%%/*}"
          # The index carries only the static metadata set (created pinned to
          # the epoch; see ociMetadata) so the index bytes (and digest) are a
          # pure function of the platform manifest digests.
          oras manifest index create "$repo:$tag" "$@" \
            ${ociAnnotationFlags} >&2
          oras manifest fetch --descriptor "$repo:$tag" | jq -r .digest
        '';
      };
    in
    {
      packages = {
        # The exact shipped closure as a store-path list. publish-oci exports
        # precisely these paths (`nix-store --export` needs a live daemon,
        # which the build sandbox lacks, so the export itself runs at push
        # time) instead of re-deriving the set with `nix-store -qR` against a
        # mutable out-link.
        cache-closure-info = pkgs.closureInfo { rootPaths = [ shipped ]; };
        # Push-time identity queries, moved to build time: parse the
        # closureInfo registration once in the sandbox instead of querying
        # the host store twice at push time. Registration records are
        # (path, narHash, narSize, deriver, nRefs, refs...) lines; narHash
        # arrives as sha256:<nix-base32> and `nix hash convert` (offline,
        # pure computation) renders the SRI form the closure-layer
        # annotations carry. The sha256- shape guard lives here so an
        # unexpected hash shape fails the build, not the publish.
        cache-closure-meta =
          pkgs.runCommand "cache-closure-meta"
            {
              nativeBuildInputs = [
                pkgs.nix
                pkgs.jq
              ];
            }
            ''
              # nix only computes a hash here (no store access), but it
              # resolves cache/config dirs under $HOME and the sandbox
              # HOME is not writable.
              export HOME="$TMPDIR"
              info=${config.packages.cache-closure-info}
              root=${shipped}
              # Structural walk of the record stream: a plain grep for the
              # root path could match a *references* line of another record.
              root_hash=$(awk -v root="$root" '
                skip > 0 { skip--; next }
                field == 0 { path = $0; field = 1; next }
                field == 1 { if (path == root) { print $0; exit }; field = 2; next }
                field == 2 { field = 3; next }
                field == 3 { field = 4; next }
                field == 4 { skip = $0 + 0; field = 0 }
              ' "$info/registration")
              if [ -z "$root_hash" ]; then
                echo "cache-closure-meta: root $root not found in registration" >&2
                exit 1
              fi
              root_nar_hash=$(nix --extra-experimental-features nix-command \
                hash convert --hash-algo sha256 --to sri "$root_hash")
              case "$root_nar_hash" in
                sha256-*) ;;
                *)
                  echo "cache-closure-meta: unexpected narHash '$root_nar_hash' for $root (want SRI sha256-)" >&2
                  exit 1
                  ;;
              esac
              mkdir "$out"
              jq -n \
                --arg root "$root" \
                --arg rnh "$root_nar_hash" \
                --argjson pc "$(wc -l <"$info/store-paths")" \
                --argjson ns "$(cat "$info/total-nar-size")" \
                '{ root: $root, rootNarHash: $rnh, pathCount: $pc, narSizeTotal: $ns }' \
                >"$out/meta.json"
            '';
      }
      # The runnable image is Linux-only: a darwin store closure has no Linux
      # rootfs to execute.
      // lib.optionalAttrs isLinux {
        # Deterministic by dockerTools defaults: created/mtime pinned to the
        # epoch, uid/gid 0, sorted layer tars, architecture inferred from the
        # host platform. Never set `created = "now"` -- it would break
        # byte-reproducibility of the image.
        cache-image-stream = pkgs.dockerTools.streamLayeredImage {
          name = "ghcr.io/oslaboratory/gha.nix/cache";
          tag = "latest";
          contents = [
            shipped
            # Outbound TLS (GHA cache service, ghcr.io) needs a trust root.
            pkgs.dockerTools.caCertificates
          ];
          config.Entrypoint = [ (lib.getExe' shipped "gha-nix-cache") ];
        };
        # The stream/import/convert dance publish-oci used to run at push
        # time, moved to build time: the OCI layout is a pure function of
        # the streamed image and regctl works entirely ocidir-local, no
        # network. publish-oci copies the layout (it must write the closure
        # blob into it) and picks up at manifest assembly.
        cache-image-oci = pkgs.runCommand "cache-image-oci" { nativeBuildInputs = [ pkgs.regctl ]; } ''
          # regctl resolves its config under $HOME; the sandbox HOME is
          # not writable.
          export HOME="$TMPDIR"
          ${config.packages.cache-image-stream} >image.tar
          regctl image import ocidir://build:base image.tar >/dev/null
          # Convert docker media types to OCI in place. This also
          # garbage-collects unreferenced blobs, which is why the closure
          # blob is only ever added to publish-oci's push-time copy.
          regctl image mod ocidir://build:base --to-oci --replace >/dev/null
          mv build "$out"
        '';
      };

      apps = {
        publish-oci = {
          type = "app";
          program = lib.getExe publish-oci;
          meta.description = "Publish one platform's cache OCI manifest";
        };
        publish-oci-index = {
          type = "app";
          program = lib.getExe publish-oci-index;
          meta.description = "Assemble the cache OCI index from platform manifests";
        };
      };
    };
}
