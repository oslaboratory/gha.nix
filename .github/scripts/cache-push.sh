#!/usr/bin/env bash
set -euo pipefail

system="${SYSTEM:-$(nix config show system)}"
select="flake: (flake.outputs.lib.deliverySelect { system = \"${system}\"; }) flake"
offered="$(nix config show system-features)"

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

nix-eval-jobs \
  --flake . \
  --select "$select" \
  --option allow-import-from-derivation false \
  --force-recurse \
  --workers 2 \
  --max-memory-size 2048 |
  jq --slurp \
    --arg system "$system" \
    --arg offered "$offered" \
    -f .github/jq/cacheable.jq >"$tmp/selection.json"

jq --raw-output '.outputs[] | "\(.)^*"' "$tmp/selection.json" >"$tmp/installables"
jq --raw-output '.input_roots[]' "$tmp/selection.json" >"$tmp/input-roots.drvs"

if [ -s "$tmp/input-roots.drvs" ]; then
  xargs -n 200 nix derivation show <"$tmp/input-roots.drvs" |
    jq --raw-output -f .github/jq/input-drvs.jq >>"$tmp/installables"
fi

sort -u -o "$tmp/installables" "$tmp/installables"

nix build --stdin --no-link --keep-going --print-build-logs \
  --option allow-import-from-derivation false <"$tmp/installables"

if [ "${PUSH_FLAKE_INPUTS:-false}" = "true" ]; then
  nix flake archive --json --no-update-lock-file . >/dev/null
fi
