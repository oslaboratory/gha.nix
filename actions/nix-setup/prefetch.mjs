// Prefetch the gha-nix-cache daemon closure from its OCI artifact on ghcr.io.
//
// This file bootstraps the Rust binary, so it cannot be the Rust binary.
// It is covenant-bound: one hand-authored file, zero npm dependencies, no
// TypeScript, no build step -- node builtins only, on the node >= 20 that
// every fleet image ships.
//
// One file, three modes, so the action step body is a single node
// invocation:
//   launch (default)  the foreground step body: clocks, platform, work
//                     dir, then spawns `wait` detached and exits
//   wait              detached supervisor: runs `run` with the log file as
//                     its stdio and owns the `fail` status. fail is written
//                     by whoever WAITS -- the same contract the old bash
//                     wrapper had -- so a crashed worker fails the import
//                     step fast instead of stalling it to its 120 s
//                     deadline.
//   run               the worker; writes `bootstrap` and `ok` itself
// Everything lands under $WORK:
//   status            ok | bootstrap (fail is the waiter's)
//   log               stdout+stderr of `run`, redirected by `wait`
//   closure.tar       the annotated closure layer blob
//   closure-meta.env  shell-safe KEY='VALUE' identity annotations
//   times.env         GHA_NIX_CACHE_T_*=epoch-ms marks (T_FETCH_START is
//                     launch's, written before the worker starts)

import {
  appendFileSync,
  closeSync,
  createWriteStream,
  mkdtempSync,
  mkdirSync,
  openSync,
  readFileSync,
  statSync,
  renameSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { spawn, spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { Readable, Transform } from "node:stream";
import { pipeline } from "node:stream/promises";

const fatal = (msg) => {
  console.error(msg);
  process.exit(1);
};

const [major, minor] = process.versions.node.split(".").map(Number);
if (major < 20 || (major === 20 && minor < 11)) {
  fatal(`prefetch.mjs needs node >= 20.11, found ${process.versions.node}`);
}

const self = import.meta.filename;
const mode = process.argv[2] ?? "launch";

// Status is the cross-process completion barrier. Publish it by rename so the
// import process can never observe the empty/truncated middle of a write.
const writeStatus = (work, status) => {
  const tmp = `${work}/status.${process.pid}.tmp`;
  writeFileSync(tmp, `${status}\n`);
  renameSync(tmp, `${work}/status`);
};

const SHA = /^[0-9a-f]{40}$/iu;
const REPOSITORY = /^[a-z0-9_.-]+\/[a-z0-9_.-]+$/iu;
const DIGEST = /^sha256:[0-9a-f]{64}$/u;

// The runner downloads `uses:` actions as git archives, and `.gitattributes`
// marks COMMIT (next to this script) export-subst, so GitHub stamps the
// resolved commit into it at download time. That lets a branch ref like
// `@main` self-identify with no API call and no cross-repo token. A plain
// git checkout (`uses: ./`, local dev) leaves the literal `$Format:%H$`
// placeholder, which fails the SHA shape test and falls back to ref
// resolution below.
const archiveStampedSha = () => {
  try {
    const stamped = readFileSync(`${import.meta.dirname}/COMMIT`, "utf8")
      .trim()
      .toLowerCase();
    return SHA.test(stamped) ? stamped : "";
  } catch {
    return "";
  }
};

const resolveSource = async (env) => {
  const repository = env.ACTION_REPOSITORY || env.CALLER_REPOSITORY || "";
  if (!REPOSITORY.test(repository)) fatal(`invalid action repository: ${repository || "<empty>"}`);
  if (env.IMAGE) {
    if (/[\r\n]/u.test(env.IMAGE)) fatal("image reference contains a newline");
    return { image: env.IMAGE, repository, sha: "" };
  }

  const ref = env.ACTION_REF || env.CALLER_SHA;
  if (!ref) fatal("missing action ref and caller SHA");
  let sha = ref.toLowerCase();
  if (!SHA.test(sha) && env.ACTION_REF) sha = archiveStampedSha() || sha;
  if (!SHA.test(sha)) {
    const api = (env.GITHUB_API_URL || "https://api.github.com").replace(/\/+$/u, "");
    const url = `${api}/repos/${repository}/commits/${encodeURIComponent(ref)}`;
    const request = (token) =>
      fetch(url, {
        headers: {
          Accept: "application/vnd.github+json",
          ...(token ? { Authorization: `Bearer ${token}` } : {}),
          "X-GitHub-Api-Version": "2022-11-28",
        },
      }).catch((e) => fatal(`action ref resolution failed: ${e}`));
    let result = await request(env.GH_TOKEN);
    if (env.GH_TOKEN && [401, 403, 404].includes(result.status)) result = await request();
    if (!result.ok) {
      fatal(
        `action ref resolution returned HTTP ${result.status}; pin the action by commit SHA or make ${repository} publicly readable`,
      );
    }
    ({ sha } = await result.json());
    if (!SHA.test(sha)) fatal("action ref resolution returned an invalid commit SHA");
  }

  return { image: `ghcr.io/${repository.toLowerCase()}/cache:sha-${sha}`, repository, sha };
};

if (mode === "launch") {
  const { GITHUB_ENV, RUNNER_TEMP } = process.env;
  for (const [key, value] of Object.entries({ GITHUB_ENV, RUNNER_TEMP })) {
    if (!value) fatal(`missing required environment variable ${key}`);
  }
  // Date.now() is already epoch-ms on both Linux and macOS runners (the
  // bash predecessor needed perl Time::HiRes for this: BSD date has no %N
  // and bash 3.2 no EPOCHREALTIME). action-start reads the same clock.
  appendFileSync(GITHUB_ENV, `GHA_NIX_CACHE_T_START=${Date.now()}\n`);
  const source = await resolveSource(process.env);
  appendFileSync(GITHUB_ENV, `GHA_NIX_CACHE_IMAGE=${source.image}\n`);
  const platform = {
    "linux/x64": "linux/amd64",
    "linux/arm64": "linux/arm64",
    "darwin/arm64": "darwin/arm64",
  }[`${process.platform}/${process.arch}`];
  if (!platform) fatal(`unsupported runner platform: ${process.platform}/${process.arch}`);
  // Each invocation owns its protocol files. A fixed directory can expose a
  // stale `ok` and closure to a second action invocation in the same job.
  const work = mkdtempSync(`${RUNNER_TEMP}/gha-nix-cache-prefetch-`);
  appendFileSync(GITHUB_ENV, `GHA_NIX_CACHE_PREFETCH_DIR=${work}\n`);
  appendFileSync(`${work}/times.env`, `GHA_NIX_CACHE_T_FETCH_START=${Date.now()}\n`);
  // Detached with all stdio closed, so the step exits immediately: the
  // runner would otherwise hold the step open on the inherited pipes.
  spawn(process.execPath, [self, "wait"], {
    detached: true,
    stdio: "ignore",
    env: {
      ...process.env,
      SOURCE_DIGEST: source.sha,
      ATTESTATION_REPOSITORY: source.repository,
      IMAGE: source.image,
      PLATFORM: platform,
      WORK: work,
    },
  }).unref();
  process.exit(0);
}

if (mode === "wait") {
  const { WORK } = process.env;
  if (!WORK) fatal("missing required environment variable WORK");
  const log = openSync(`${WORK}/log`, "w");
  const run = spawnSync(process.execPath, [self, "run"], { stdio: ["ignore", log, log] });
  closeSync(log);
  if (run.status === 0) {
    // The worker writes ok/bootstrap itself; only backstop an empty file.
    let size = 0;
    try {
      size = statSync(`${WORK}/status`).size;
    } catch {}
    if (size === 0) writeStatus(WORK, "ok");
  } else {
    writeStatus(WORK, "fail");
  }
  process.exit(0);
}

// run mode: the worker, detached behind `wait`, logging to $WORK/log.

const {
  SOURCE_DIGEST,
  ATTESTATION_REPOSITORY,
  IMAGE,
  FLAKE,
  GH_TOKEN,
  GITHUB_ACTOR,
  PLATFORM,
  WORK,
} = process.env;
for (const [key, value] of Object.entries({
  ATTESTATION_REPOSITORY,
  IMAGE,
  GH_TOKEN,
  GITHUB_ACTOR,
  PLATFORM,
  WORK,
})) {
  if (!value) fatal(`missing required environment variable ${key}`);
}

const mark = (name) =>
  appendFileSync(`${WORK}/times.env`, `GHA_NIX_CACHE_T_${name}=${Date.now()}\n`);

// Only GHCR references are supported: the token and registry endpoints below
// are deliberately fixed to ghcr.io. A digest pin wins over a tag.
const imageMatch = IMAGE.match(
  /^(?<repo>ghcr\.io\/[a-z0-9_.-]+(?:\/[a-z0-9_.-]+)+)(?::(?<tag>[\w][\w.-]*))?(?:@(?<pin>sha256:[0-9a-f]{64}))?$/u,
);
if (!imageMatch) fatal(`invalid ghcr.io image reference: ${IMAGE}`);
const { repo, tag, pin } = imageMatch.groups;
const ref = pin ?? tag ?? "latest";
const name = repo.replace(/^ghcr\.io\//u, "");
const [os, arch] = PLATFORM.split("/");

// A pull token from the credential the workflow already holds. Token
// trouble is tooling trouble: always fatal, never a bootstrap signal.
const basic = Buffer.from(`${GITHUB_ACTOR}:${GH_TOKEN}`).toString("base64");
const tokenRes = await fetch(
  `https://ghcr.io/token?service=ghcr.io&scope=repository:${name}:pull`,
  {
    headers: { Authorization: `Basic ${basic}` },
  },
).catch((e) => fatal(`ghcr.io token endpoint unreachable: ${e}`));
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
    writeStatus(WORK, "bootstrap");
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
if (!DIGEST.test(digest)) fatal(`index ${ref} has no valid manifest digest for ${PLATFORM}`);
mark("RESOLVE_DONE");

// Verify provenance before downloading anything: the attestation signs the
// manifest and the manifest pins the layer digests, so nothing fetched past
// this point can be unattested. Verification failure is fatal, never
// bootstrap.
const verifyArgs = [
  "attestation",
  "verify",
  `oci://${repo}@${digest}`,
  "--repo",
  ATTESTATION_REPOSITORY,
  "--bundle-from-oci",
];
if (SOURCE_DIGEST) verifyArgs.push("--source-digest", SOURCE_DIGEST);
// gh's OCI client authenticates through the Docker credential store. Keep a
// temporary pull credential inside the invocation-private (0700) work tree.
const dockerConfig = `${WORK}/docker`;
mkdirSync(dockerConfig, { recursive: true });
writeFileSync(
  `${dockerConfig}/config.json`,
  JSON.stringify({ auths: { "ghcr.io": { auth: basic } } }),
  { mode: 0o600 },
);
const gh = spawnSync("gh", verifyArgs, {
  stdio: "inherit",
  env: { ...process.env, DOCKER_CONFIG: dockerConfig },
});
rmSync(dockerConfig, { force: true, recursive: true });
if (gh.error) fatal(`failed to spawn gh: ${gh.error}`);
if (gh.status !== 0) fatal(`gh attestation verify failed for oci://${repo}@${digest}`);
mark("VERIFY_DONE");

// The closure travels as the layer annotated build.lab.nix-closure=1. Only
// that blob is fetched -- never the runnable image's rootfs layers.
const manifestRes = await registry(
  `manifests/${digest}`,
  "application/vnd.oci.image.manifest.v1+json",
);
if (!manifestRes.ok) {
  fatal(
    `platform manifest fetch failed with HTTP ${manifestRes.status}\n${await manifestRes.text()}`,
  );
}
const manifestBytes = Buffer.from(await manifestRes.arrayBuffer());
const manifestDigest = `sha256:${createHash("sha256").update(manifestBytes).digest("hex")}`;
if (manifestDigest !== digest) {
  fatal(`platform manifest digest ${manifestDigest} does not match signed digest ${digest}`);
}
const manifest = JSON.parse(manifestBytes);
const layer = manifest.layers?.find((l) => l.annotations?.["build.lab.nix-closure"] === "1");
if (!layer || !DIGEST.test(layer.digest) || !Number.isSafeInteger(layer.size) || layer.size < 0) {
  fatal(`manifest ${digest} has no valid layer annotated build.lab.nix-closure=1`);
}

// Blob-derived identity from the layer descriptor, handed to the import
// step as shell-safe KEY='VALUE' lines to verify the imported store
// against. Annotation keys must match the ones stamped on the closure
// layer by nix/lib/dist.nix. Older artifacts lack these annotations and
// simply produce no lines, so verification skips there.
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
    .filter(([, key]) => layer.annotations[key] !== undefined && layer.annotations[key] !== null)
    .map(([env, key]) => `${env}=${quote(layer.annotations[key])}\n`)
    .join(""),
);

// Stream the closure straight to disk while verifying the descriptor digest
// and size locally. fetch follows ghcr.io's 307 to the signed CDN URL and
// drops the Authorization header across origins, which is exactly right.
const blobRes = await registry(`blobs/${layer.digest}`, "application/octet-stream");
if (!blobRes.ok) fatal(`closure blob download failed with HTTP ${blobRes.status}`);
const blobHash = createHash("sha256");
let blobSize = 0;
const verifyBlob = new Transform({
  transform(chunk, _encoding, callback) {
    blobHash.update(chunk);
    blobSize += chunk.length;
    callback(null, chunk);
  },
});
await pipeline(
  Readable.fromWeb(blobRes.body),
  verifyBlob,
  createWriteStream(`${WORK}/closure.tar`),
);
const blobDigest = `sha256:${blobHash.digest("hex")}`;
if (blobDigest !== layer.digest || blobSize !== layer.size) {
  fatal(
    `closure blob integrity mismatch: got ${blobDigest} (${blobSize} bytes), expected ${layer.digest} (${layer.size} bytes)`,
  );
}
mark("DOWNLOAD_DONE");

writeStatus(WORK, "ok");
