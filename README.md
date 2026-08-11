# gha.nix

Nix-native caching and setup for GitHub Actions. One action installs Nix,
imports a provenance-verified daemon closure from ghcr.io, and bridges the
Nix binary-cache protocol to the GitHub Actions cache service v2. Store
paths upload just-in-time while builds run, and later jobs substitute them
like any other binary cache. No user-managed secrets or infrastructure.

## Usage

```yaml
permissions:
  contents: read
  packages: read # pulls the daemon artifact from ghcr.io

steps:
  - uses: oslaboratory/gha.nix@<40-character-commit-sha>
```

That is the whole integration. Every `nix build` / `nix develop` in the job
transparently reads and feeds the repo-scoped Actions cache.
The commit pin is required because `gha.nix` is internal: a workflow token cannot
resolve a moving ref such as `main` in another repository. The action imports that
commit's matching provenance-attested daemon artifact, so action code and daemon
code stay revision-aligned.

## Inputs

| input               | default                       | purpose                                                           |
| ------------------- | ----------------------------- | ----------------------------------------------------------------- |
| `extra-conf`        | flakes + recursive-nix        | Extra nix.conf lines for the installer                            |
| `image`             | inferred from the action repo | Caller-selected GHCR ref; repository provenance is still verified |
| `flake`             | `""`                          | Bootstrap installable built only when nothing is published yet    |
| `strict`            | `true`                        | Cache errors fail the job instead of degrading                    |
| `sign-key`          | `""`                          | Optional ed25519 secret key path for narinfo signing              |
| `startup-budget-ms` | `10000`                       | Bring-up budget; measured phases print every run                  |
| `enforce-budget`    | `false`                       | Fail when bring-up exceeds the budget                             |
| `probe-with`        | `""`                          | Extra command whose Nix also gets unknown-setting pruning         |
| `summary`           | `true`                        | Render the cache metrics summary to the step summary              |
| `annotations`       | `warnings`                    | `off` / `errors` / `warnings` workflow annotations                |
| `log-level`         | auto                          | `error..trace`; defaults to debug under `ACTIONS_STEP_DEBUG`      |

Output: `daemon-path`, store path of the imported gha-cache package.

## How it works

**Prefetch.** Overlapped with the Nix installer, it resolves the artifact for the
action's own commit from runner metadata, verifies its GitHub build-provenance
attestation, downloads only the closure layer annotated
`build.lab.nix-closure=1`, and verifies the manifest and blob digests.

**Import.** `nix-store --import` loads the verified layer, then checks the
imported root and NAR hash against the manifest's signed annotations.

**Daemon.** A localhost HTTP binary cache backed by the Actions cache service
(twirp + Azure Block Blob). A `post-build-hook` enqueues every locally built
path, and uploads stream in the background.

**Drain.** The post step finishes uploads and writes substitution hit rates,
upload volumes, and latency percentiles to the job's step summary.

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
