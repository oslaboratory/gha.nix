{ config, ... }:
let
  platforms = {
    x86_64-linux = {
      os = "linux";
      architecture = "amd64";
    };
    aarch64-linux = {
      os = "linux";
      architecture = "arm64";
    };
    aarch64-darwin = {
      os = "darwin";
      architecture = "arm64";
    };
  };
  shippedPlatforms = map (system: platforms.${system}) config.systems;
in
{
  perSystem =
    {
      config,
      lib,
      pkgs,
      system,
      ...
    }:
    let
      shipped = config.packages.gha-nix-cache;
      closure = pkgs.closureInfo { rootPaths = [ shipped ]; };
      baseImage = pkgs.dockerTools.streamLayeredImage {
        name = "gha-nix-cache";
        tag = "base";
        contents = [
          shipped
          pkgs.dockerTools.caCertificates
        ];
        config.Entrypoint = [ (lib.getExe shipped) ];
      };

      sourceEnv = ''
        : "''${GITHUB_REPOSITORY:?GITHUB_REPOSITORY is required}"
        : "''${GITHUB_SHA:?GITHUB_SHA is required}"
      '';
      registryLogin = sourceEnv + ''
        image="ghcr.io/''${GITHUB_REPOSITORY,,}/cache"
        : "''${GITHUB_ACTOR:?GITHUB_ACTOR is required}"
        : "''${GITHUB_TOKEN:?GITHUB_TOKEN is required}"
        registry_config="''${DOCKER_CONFIG:-$HOME/.docker}/config.json"
        mkdir -p "$(dirname "$registry_config")"
        auth=$(printf '%s:%s' "$GITHUB_ACTOR" "$GITHUB_TOKEN" | base64 | tr -d '\n')
        (umask 077 && jq -n --arg a "$auth" '{auths: {"ghcr.io": {auth: $a}}}' >"$registry_config")
      '';
      verifyProvenance = ''
        verify_provenance() {
          local provenance_run="/$GITHUB_REPOSITORY/actions/runs/''${GITHUB_RUN_ID:?GITHUB_RUN_ID is required}"
          if ! gh attestation verify "oci://$1" --bundle-from-oci \
            --repo "$GITHUB_REPOSITORY" --source-digest "$GITHUB_SHA" --source-ref refs/heads/main \
            --signer-workflow "$GITHUB_REPOSITORY/.github/workflows/delivery.yaml" --format json |
            jq -e --arg run "$provenance_run" 'any(.[].verificationResult.statement.predicate.runDetails.metadata.invocationId;
              endswith($run) or contains($run + "/"))' >/dev/null; then
            echo "no verified provenance for $1 at revision $GITHUB_SHA in this delivery run" >&2
            return 1
          fi
        }
      '';

      packPlatform = pkgs.writeShellApplication {
        name = "pack-platform";
        runtimeInputs = [
          pkgs.nix
          pkgs.coreutils
          pkgs.gnutar
          pkgs.xz
          pkgs.jq
          pkgs.regctl
        ];
        text = ''
          if [ "$#" -ne 1 ]; then
            echo 'usage: pack-platform <layout-directory>' >&2
            exit 64
          fi
          ${sourceEnv}
          destination=$(realpath -m "$1")
          work=$(mktemp -d)
          trap 'rm -rf "$work"' EXIT
          cd "$work"

          mapfile -t paths < ${closure}/store-paths
          nix-store --export "''${paths[@]}" | xz --threads=1 > nix-closure.xz
          tar --format=ustar --owner=0 --group=0 --numeric-owner --mtime=@0 -cf closure.tar nix-closure.xz
          layer_sum=$(sha256sum closure.tar)
          layer_digest="sha256:''${layer_sum%% *}"
          layer_size=$(stat -c%s closure.tar)
          root=${shipped}
          nar_hash=$(nix path-info --json --json-format 1 "$root" |
            jq -er 'map(.narHash) | .[0] | select(startswith("sha256-"))')

          ${
            if pkgs.stdenv.hostPlatform.isLinux then
              ''
                ${baseImage} > base.tar
                regctl image import ocidir://layout:base base.tar >/dev/null
                regctl image mod ocidir://layout:base --to-oci --replace >/dev/null
                manifest=$(regctl manifest get ocidir://layout:base --format raw-body)
                image_config=$(regctl blob get ocidir://layout "$(jq -er .config.digest <<< "$manifest")")
              ''
            else
              ''
                # Darwin ships an importable closure, without a runnable container rootfs.
                manifest='{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","layers":[]}'
                image_config=$(jq -cn --arg entry ${lib.escapeShellArg (lib.getExe shipped)} \
                  --argjson platform ${lib.escapeShellArg (builtins.toJSON platforms.${system})} '$platform + {
                    config: {Entrypoint: [$entry]}, rootfs: {type: "layers", diff_ids: []}, history: []
                  }')
              ''
          }

          # The consumer fetches only the annotated tar layer. Its uncompressed
          # blob digest is also the diff_id required by OCI image readers.
          regctl blob put ocidir://layout < closure.tar >/dev/null
          metadata=$(jq -cn --arg source "https://github.com/$GITHUB_REPOSITORY" --arg revision "$GITHUB_SHA" '{
            "org.opencontainers.image.source": $source,
            "org.opencontainers.image.revision": $revision
          }')
          image_config=$(jq -c --arg digest "$layer_digest" --argjson metadata "$metadata" '
            .rootfs.diff_ids += [$digest]
            | .history += [{created_by: "nix-store --export"}]
            | .config.Labels += $metadata
          ' <<< "$image_config")
          config_digest=$(printf %s "$image_config" | regctl blob put ocidir://layout)
          config_size=$(printf %s "$image_config" | wc -c)
          jq -c --arg config "$config_digest" --argjson configSize "$config_size" \
            --arg layer "$layer_digest" --argjson layerSize "$layer_size" \
            --arg root "$root" --arg narHash "$nar_hash" --argjson metadata "$metadata" '
            .config = {mediaType: "application/vnd.oci.image.config.v1+json", digest: $config, size: $configSize}
            | .layers += [{
              mediaType: "application/vnd.oci.image.layer.v1.tar", digest: $layer, size: $layerSize,
              annotations: {
                "build.lab.nix-closure": "1",
                "build.lab.nix-store-path": $root,
                "build.lab.nix-nar-hash": $narHash
              }
            }]
            | .annotations += $metadata
          ' <<< "$manifest" |
            regctl manifest put ocidir://layout:platform \
              --content-type application/vnd.oci.image.manifest.v1+json >/dev/null
          mv -T layout "$destination"
        '';
      };

      publishPlatform = pkgs.writeShellApplication {
        name = "publish-platform";
        runtimeInputs = [
          pkgs.coreutils
          pkgs.jq
          pkgs.oras
        ];
        text = ''
          if [ "$#" -ne 2 ]; then
            echo 'usage: publish-platform <layout-directory> <system>' >&2
            exit 64
          fi
          ${registryLogin}
          tag="sha-$GITHUB_SHA-$2"
          expected=$(oras manifest fetch --oci-layout --descriptor "$1:platform" | jq -er .digest)
          oras cp --from-oci-layout --to-registry-config "$registry_config" "$1:platform" "$image:$tag" >&2
          digest=$(oras manifest fetch --registry-config "$registry_config" --descriptor "$image:$tag" | jq -er .digest)
          if [ "$digest" != "$expected" ]; then
            echo "published manifest $digest differs from local manifest $expected" >&2
            exit 1
          fi
          printf '%s@%s\n' "$image" "$digest"
        '';
      };

      publishIndex = pkgs.writeShellApplication {
        name = "publish-index";
        runtimeInputs = [
          pkgs.coreutils
          pkgs.gh
          pkgs.jq
          pkgs.oras
        ];
        text = ''
          if [ "$#" -ne ${toString (builtins.length shippedPlatforms)} ]; then
            echo 'usage: publish-index <platform-manifest-digest>...' >&2
            exit 64
          fi
          ${registryLogin}
          ${verifyProvenance}
          for digest in "$@"; do
            verify_provenance "$image@$digest"
          done

          index=$(oras manifest index create --registry-config "$registry_config" "$image" "$@" --output - \
            --annotation "org.opencontainers.image.source=https://github.com/$GITHUB_REPOSITORY" \
            --annotation "org.opencontainers.image.revision=$GITHUB_SHA")
          if ! jq -e --argjson platforms ${lib.escapeShellArg (builtins.toJSON shippedPlatforms)} '
            (.manifests | map(.platform | {os, architecture}) | sort) == ($platforms | sort)
          ' <<< "$index" >/dev/null; then
            echo 'index must contain one manifest for each shipped platform' >&2
            exit 1
          fi
          digest=$(printf %s "$index" |
            oras manifest push --registry-config "$registry_config" --descriptor --media-type application/vnd.oci.image.index.v1+json \
              "$image:sha-$GITHUB_SHA" - | jq -er .digest)
          printf '%s@%s\n' "$image" "$digest"
        '';
      };

      promoteIndex = pkgs.writeShellApplication {
        name = "promote-index";
        runtimeInputs = [
          pkgs.coreutils
          pkgs.gh
          pkgs.jq
          pkgs.oras
        ];
        text = ''
          if [ "$#" -ne 1 ]; then
            echo 'usage: promote-index <index-digest>' >&2
            exit 64
          fi
          ${registryLogin}
          ${verifyProvenance}
          digest=$1
          published=$(oras manifest fetch --registry-config "$registry_config" --descriptor "$image:sha-$GITHUB_SHA" | jq -er .digest)
          if [ "$digest" != "$published" ]; then
            echo "revision tag resolves to $published, expected $digest" >&2
            exit 1
          fi
          verify_provenance "$image@$digest"
          head=$(gh api "repos/$GITHUB_REPOSITORY/git/ref/heads/main" --jq .object.sha)
          if [ "$head" != "$GITHUB_SHA" ]; then
            echo 'main advanced; leaving latest unchanged' >&2
            exit 0
          fi
          oras tag --registry-config "$registry_config" "$image@$digest" latest
          latest=$(oras manifest fetch --registry-config "$registry_config" --descriptor "$image:latest" | jq -er .digest)
          if [ "$latest" != "$digest" ]; then
            echo "latest resolves to $latest, expected $digest" >&2
            exit 1
          fi
        '';
      };

      deliveryPrograms = {
        pack-platform = {
          package = packPlatform;
          description = "Pack the platform OCI closure layout";
        };
        publish-platform = {
          package = publishPlatform;
          description = "Push the platform OCI manifest to GHCR";
        };
        publish-index = {
          package = publishIndex;
          description = "Assemble and push the multi-platform OCI index";
        };
        promote-index = {
          package = promoteIndex;
          description = "Verify and promote the revision index to latest";
        };
      };
    in
    {
      apps = lib.mapAttrs (_: entry: {
        program = lib.getExe entry.package;
        meta.description = entry.description;
      }) deliveryPrograms;

      checks = lib.mapAttrs' (
        name: entry: lib.nameValuePair "dist-${name}" entry.package
      ) deliveryPrograms;
    };
}
