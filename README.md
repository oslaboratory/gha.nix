# gha.nix

Nix-native caching and setup for GitHub Actions. One action installs Nix,
imports a provenance-verified daemon closure from ghcr.io, and bridges the
Nix binary-cache protocol to the GitHub Actions cache service v2. Store
paths upload just-in-time while builds run, and later jobs substitute them
like any other binary cache. The base integration needs no user-managed
secrets or infrastructure; Cachix v14 is an optional durable cross-repository
tier.

## Usage

```yaml
permissions:
  contents: read
  packages: read # pulls the daemon artifact from ghcr.io
  actions: write # expires the shorter-retention passive cache tier

steps:
  - uses: oslaboratory/gha.nix@<40-character-commit-sha>
```

To layer Cachix onto the repository-local cache, name the cache explicitly.
Add a token for private pulls or token-authenticated pushes; a signing key is
also supported.

```yaml
steps:
  - uses: oslaboratory/gha.nix@<40-character-commit-sha>
    with:
      cachix-name: osventuresllc
      cachix-auth-token: ${{ secrets.CACHIX_AUTH_TOKEN }}
```

Leaving `cachix-name` empty (the default) disables Cachix.

`actions: write` lets the post step remove expired passive entries. Set
`passive-cleanup: false` when a scheduled retention workflow owns eviction instead.
Passive capture and inline cleanup are automatically disabled for fork and
Dependabot pull requests, whose tokens cannot delete cache entries.

That is the whole integration. Every `nix build` / `nix develop` in the job
transparently reads and feeds the repo-scoped Actions cache.
Branch refs like `@main` work too: the runner downloads the action as a git
archive, and an `export-subst` stamp tells the action its own resolved commit,
which selects that commit's provenance-attested daemon artifact. Pinning by
40-character SHA is still recommended so action code, artifact, and attestation
stay immutable under review.

## Inputs

| input                            | default                       | purpose                                                           |
| -------------------------------- | ----------------------------- | ----------------------------------------------------------------- |
| `extra-conf`                     | flakes + recursive-nix        | Extra nix.conf lines for the installer                            |
| `image`                          | inferred from the action repo | Caller-selected GHCR ref; repository provenance is still verified |
| `flake`                          | `""`                          | Bootstrap installable built only when nothing is published yet    |
| `cachix-name`                    | `""`                          | Cache name; non-empty opts into pinned v14 Cachix                 |
| `cachix-auth-token`              | `""`                          | Token for private access or authenticated pushes                  |
| `cachix-signing-key`             | `""`                          | Signing key for authenticated pushes                              |
| `cachix-extra-pull-names`        | `""`                          | Comma-separated additional Cachix substituters                    |
| `cachix-skip-push`               | `false`                       | Set to `true` to disable Cachix pushes                            |
| `cachix-skip-adding-substituter` | `false`                       | Set to `true` to avoid adding the named Cachix substituter        |
| `cachix-bin`                     | `""`                          | Custom Cachix binary path                                         |
| `cachix-install-command`         | `""`                          | Custom Cachix installation command                                |
| `passive-retention-days`         | `2`                           | Passive retention; `0` disables it, as enforced for untrusted PRs |
| `passive-cleanup`                | `true`                        | Set `false` when scheduled retention owns eviction                |
| `sign-key`                       | `""`                          | Optional ed25519 secret key path for narinfo signing              |
| `startup-budget-ms`              | `10000`                       | Bring-up budget; measured phases print every run                  |
| `enforce-budget`                 | `false`                       | Fail when bring-up exceeds the budget                             |
| `probe-with`                     | `""`                          | Extra command whose Nix also gets unknown-setting pruning         |
| `summary`                        | `true`                        | Render the cache metrics summary to the step summary              |
| `annotations`                    | `warnings`                    | `off` / `errors` / `warnings` workflow annotations                |
| `log-level`                      | auto                          | `error..trace`; defaults to debug under `ACTIONS_STEP_DEBUG`      |

Output: `daemon-path`, store path of the imported gha-nix-cache package.

## How it works

**Prefetch.** Overlapped with the Nix installer, it resolves the artifact for the
action's own commit from runner metadata, verifies its GitHub build-provenance
attestation, downloads only the closure layer annotated
`build.lab.nix-closure=1`, and verifies the manifest and blob digests.

**Import.** `nix-store --import` loads the verified layer, then checks the
imported root and NAR hash against the manifest's signed annotations.

**Cachix.** When `cachix-name` is non-empty, the pinned v14 action starts its
daemon before the gha.nix daemon. Locally built paths are pushed to the durable
Cachix tier when credentials permit; pulls use the named cache and any extra
pull names. The Cachix daemon's own post step stops the daemon after a fixed
60-second drain window, so a large path whose push exceeds that window would
otherwise be dropped. To avoid this, the cache-daemon post step runs first
(composite post steps run in reverse order of their main steps) and pushes the
job's new store paths explicitly and synchronously with `cachix push`, which
has no drain limit, before the Cachix daemon tears down. A failed explicit
push fails the job, so a downstream consumer that pulls these closures from
Cachix sees the failure. The push is a no-op when `cachix-skip-push` is true
or no `cachix-name`/credentials are configured.

**Daemon.** A localhost HTTP binary cache backed by the Actions cache service
(twirp + Azure Block Blob). Built paths use the durable `nix/v1/<hash>` tier. A
startup store snapshot and bounded drain-time delta also capture newly imported
or substituted paths in `nix/passive/v1/<hash>`; lookups try durable, then
passive. Passive entries default to two days of retention. The repository cache
is intentionally a locality layer: immutable paths that also exist on
cache.nixos.org may be stored locally so later jobs avoid the distant/global
round trip. An uncached path still redirects to the upstream substituter.

**Drain.** The post step finishes uploads and writes substitution hit rates, upload
volumes, and latency percentiles to the job's step summary. By default it also
removes passive cache IDs whose `last_accessed_at` exceeds the configured retention.
Set `passive-cleanup: false` to preserve capture while moving eviction to the
`actions/retention` action in a scheduled workflow:

```yaml
name: nix-cache-retention
on:
  schedule:
    - cron: "17 4 * * *"
permissions:
  contents: read
  packages: read
  actions: write
jobs:
  retention:
    runs-on: ubuntu-24.04
    steps:
      - uses: oslaboratory/gha.nix/actions/retention@<40-character-commit-sha>
```

Nothing here is rebuilt silently: a missing artifact may fall back to the
bootstrap flake, but verification, download, or import failures are fatal.

## Development

```sh
nix develop        # pinned toolchain + hooks
nix flake check    # clippy -D warnings, tests, coverage, docs, treefmt
```

Delivery publishes per-platform OCI manifests plus a multi-arch index to
`ghcr.io/<repo>/cache`, each digest bound to its commit by a signed
provenance attestation.
