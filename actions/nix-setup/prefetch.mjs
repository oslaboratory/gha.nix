// Prefetch the gha-cache daemon closure from its OCI artifact on ghcr.io.
//
// This file bootstraps the Rust binary, so it cannot be the Rust binary.
// It is covenant-bound: one hand-authored file, zero npm dependencies, no
// TypeScript, no build step -- node builtins only, on the node >= 20 that
// every fleet image ships.
//
// The wrapper in action.yml spawns us detached and owns the `fail` status
// (written when we exit nonzero); we write `bootstrap` and `ok` ourselves.
// Everything lands under $WORK:
//   status            ok | bootstrap (fail is the wrapper's)
//   log               stdout+stderr, redirected by the wrapper
//   closure.tar       the annotated closure layer blob
//   closure-meta.env  shell-safe KEY='VALUE' identity annotations
//   times.env         GHA_CACHE_T_*=epoch-ms marks (T_FETCH_START is the
//                     wrapper's, written before we start)

import { appendFileSync, createWriteStream, writeFileSync } from "node:fs";
import { spawnSync } from "node:child_process";
import { Readable } from "node:stream";
import { pipeline } from "node:stream/promises";

const fatal = (msg) => {
  console.error(msg);
  process.exit(1);
};

const [major] = process.versions.node.split(".").map(Number);
if (major < 20) {
  fatal(`prefetch.mjs needs node >= 20 for stable fetch, found ${process.versions.node}`);
}

const { IMAGE, FLAKE, GH_TOKEN, GITHUB_ACTOR, PLATFORM, WORK } = process.env;
for (const [key, value] of Object.entries({ IMAGE, GH_TOKEN, GITHUB_ACTOR, PLATFORM, WORK })) {
  if (!value) fatal(`missing required environment variable ${key}`);
}

const mark = (name) => appendFileSync(`${WORK}/times.env`, `GHA_CACHE_T_${name}=${Date.now()}\n`);

// IMAGE is repo[:tag][@sha256:...]; a digest pin wins over a tag.
const { repo, tag, pin } = IMAGE.match(
  /^(?<repo>.+?)(?::(?<tag>[\w][\w.-]*))?(?:@(?<pin>sha256:[0-9a-f]{64}))?$/,
).groups;
const ref = pin ?? tag ?? "latest";
const name = repo.replace(/^ghcr\.io\//, "");
const [os, arch] = PLATFORM.split("/");

// A pull token from the credential the workflow already holds. Token
// trouble is tooling trouble: always fatal, never a bootstrap signal.
const basic = Buffer.from(`${GITHUB_ACTOR}:${GH_TOKEN}`).toString("base64");
const tokenRes = await fetch(`https://ghcr.io/token?service=ghcr.io&scope=repository:${name}:pull`, {
  headers: { Authorization: `Basic ${basic}` },
}).catch((e) => fatal(`ghcr.io token endpoint unreachable: ${e}`));
if (!tokenRes.ok) fatal(`ghcr.io token endpoint returned HTTP ${tokenRes.status}`);
const { token } = await tokenRes.json();
if (!token) fatal("ghcr.io token endpoint returned no token");

const registry = (path, accept) =>
  fetch(`https://ghcr.io/v2/${name}/${path}`, {
    headers: { Authorization: `Bearer ${token}`, Accept: accept },
  }).catch((e) => fatal(`ghcr.io ${path} unreachable: ${e}`));

// Resolve the multi-arch index. A missing artifact -- 404, or the 403
// ghcr.io serves for a never-published private package -- is the only
// outcome allowed to fall back to the bootstrap flake: it means nothing
// has been published yet. Everything else is fatal; this cache is never
// silently rebuilt around.
const indexRes = await registry(`manifests/${ref}`, "application/vnd.oci.image.index.v1+json");
if (!indexRes.ok) {
  console.error(await indexRes.text());
  const missing = indexRes.status === 403 || indexRes.status === 404;
  if (missing && FLAKE) {
    writeFileSync(`${WORK}/status`, "bootstrap\n");
    process.exit(0);
  }
  fatal(
    missing
      ? `nothing published at ${ref} (HTTP ${indexRes.status}) and no bootstrap flake to fall back to`
      : `ghcr.io manifest resolve failed with HTTP ${indexRes.status}`,
  );
}
const index = await indexRes.json();

const digest = index.manifests?.find(
  (entry) => entry.platform?.os === os && entry.platform?.architecture === arch,
)?.digest;
if (!digest) fatal(`index ${ref} has no manifest for platform ${PLATFORM}`);
mark("RESOLVE_DONE");

// Verify provenance before downloading anything: the attestation signs the
// manifest and the manifest pins the layer digests, so nothing fetched past
// this point can be unattested. Verification failure is fatal, never
// bootstrap.
const gh = spawnSync(
  "gh",
  ["attestation", "verify", `oci://${repo}@${digest}`, "--repo", "oslaboratory/gha.nix"],
  { stdio: "inherit" },
);
if (gh.error) fatal(`failed to spawn gh: ${gh.error}`);
if (gh.status !== 0) fatal(`gh attestation verify failed for oci://${repo}@${digest}`);
mark("VERIFY_DONE");

// The closure travels as the layer annotated build.lab.nix-closure=1. Only
// that blob is fetched -- never the runnable image's rootfs layers.
const manifestRes = await registry(`manifests/${digest}`, "application/vnd.oci.image.manifest.v1+json");
if (!manifestRes.ok) {
  fatal(`platform manifest fetch failed with HTTP ${manifestRes.status}\n${await manifestRes.text()}`);
}
const manifest = await manifestRes.json();
const layer = manifest.layers?.find((l) => l.annotations?.["build.lab.nix-closure"] === "1");
if (!layer) fatal(`manifest ${digest} has no layer annotated build.lab.nix-closure=1`);

// Blob-derived identity from the layer descriptor, handed to the import
// step as shell-safe KEY='VALUE' lines to verify the imported store
// against. Older artifacts lack these annotations and simply produce no
// lines, so verification skips there.
const quote = (v) => `'${String(v).replaceAll("'", `'\\''`)}'`;
const identity = {
  CLOSURE_ROOT: "build.lab.nix-closure.root",
  CLOSURE_NAR_HASH: "build.lab.nix-closure.root.nar-hash",
  CLOSURE_PATHS: "build.lab.nix-closure.paths",
  CLOSURE_NAR_SIZE: "build.lab.nix-closure.nar-size",
};
writeFileSync(
  `${WORK}/closure-meta.env`,
  Object.entries(identity)
    .filter(([, key]) => layer.annotations[key] != null)
    .map(([env, key]) => `${env}=${quote(layer.annotations[key])}\n`)
    .join(""),
);

// Stream the closure straight to disk -- it is tens of MB. fetch follows
// ghcr.io's 307 to the signed CDN URL and drops the Authorization header
// across origins, which is exactly right.
const blobRes = await registry(`blobs/${layer.digest}`, "application/octet-stream");
if (!blobRes.ok) fatal(`closure blob download failed with HTTP ${blobRes.status}`);
await pipeline(Readable.fromWeb(blobRes.body), createWriteStream(`${WORK}/closure.tar`));
mark("DOWNLOAD_DONE");

writeFileSync(`${WORK}/status`, "ok\n");
