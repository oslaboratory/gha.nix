#!/usr/bin/env bash
set -euo pipefail

system=$(nix config show system)
select="flake: (flake.outputs.lib.deliverySelect { system = \"$system\"; }) flake"

nix-eval-jobs \
  --flake . \
  --select "$select" \
  --force-recurse \
  --option allow-import-from-derivation false \
  --workers 2 \
  --max-memory-size 2048 |
  jq --slurp --raw-output --arg system "$system" -f .github/jq/buildable.jq |
  nix build --stdin --no-link --keep-going --print-build-logs \
    --option allow-import-from-derivation false
