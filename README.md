# gha.nix

gha.nix installs Determinate Nix with build provenance and uses the GitHub Actions cache as a Nix binary cache.

## Usage

Use GitHub Actions runner `2.338.0` or later for `$/` action references.

```yaml
jobs:
  build:
    runs-on: ubuntu-24.04
    permissions:
      contents: read
      actions: write # Delete expired passive cache entries.
    steps:
      - uses: oslaboratory/gha.nix@<40-character-commit-sha>
```

Public daemon artifacts support anonymous GHCR pulls; private artifacts require package access and `packages: read`.
Passive capture caches new `/nix/store` outputs that pull requests can read. Keep secrets out of the store.

- Set `cache-mode` to `read-write` (or `write`), `read`, `write-only`, or `none`, or leave it empty to honor the GitHub Actions job-level `cache-mode` via `ACTIONS_CACHE_MODE` (defaulting to `read-write`).
  Effective access is capped by `ACTIONS_CACHE_MODE`, and a runtime `403`/`PermissionDenied` on cache creation latches read-only mode so subsequent builds skip encoding and upload.
  In `read` mode, GHA cache uploads, passive capture, and passive cleanup are disabled while the local substituter stays active.
  In `none` mode, no GHA cache credentials are required and the daemon starts only when `otel-endpoint` is set to serve the localhost OTLP proxy.
- Set `niks3-server-url` to your [niks3](https://github.com/Mic92/niks3) server and grant `id-token: write` for authenticated pushes.
  `niks3` substitution and pushes operate independently of GitHub Actions `cache-mode`.
- To move passive eviction to a scheduled workflow, set `passive-cleanup: false` and run `oslaboratory/gha.nix/actions/retention` pinned by commit SHA with `actions: write`.
- Set `otel-endpoint` to enable optional OTLP tracing through the localhost proxy.
  Supply `otel-token` or `otel-headers` if your endpoint requires authentication.
  The action sends OTLP credentials to the daemon over stdin and keeps them out of `nix.conf` and `GITHUB_ENV`.
- Run `oslaboratory/gha.nix/actions/trace-run` pinned by commit SHA in a final job that depends on all traced jobs, with `actions: read` and `otel-endpoint` (plus `otel-token` or `otel-headers` when required).
- Run `gha-nix-cache traceparent --step "<GitHub step name>"` with `GHA_NIX_CACHE_CHECK_RUN_ID` set to propagate the step's trace context.

See the [setup inputs](action.yml), [retention inputs](actions/retention/action.yml), and [trace-run inputs](actions/trace-run/action.yml).
