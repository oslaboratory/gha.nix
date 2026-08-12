// Import the published gha-nix-cache daemon closure the prefetch already
// verified, or build the bootstrap flake when nothing has been published
// yet.
//
// Covenant-bound: one hand-authored file, zero npm dependencies, no
// TypeScript, no build step -- node builtins only, on the node >= 20 that
// every fleet image ships.
//
// Consumes the prefetch protocol under $GHA_NIX_CACHE_PREFETCH_DIR (status,
// log, closure.tar, closure-meta.env, times.env) and hands the imported
// store path to the cache-daemon action via $GITHUB_OUTPUT.

import {
  accessSync,
  appendFileSync,
  constants,
  existsSync,
  mkdirSync,
  readFileSync,
  readdirSync,
  symlinkSync,
} from "node:fs";
import { spawnSync } from "node:child_process";
import { setTimeout as sleep } from "node:timers/promises";

const fatal = (msg) => {
  console.error(msg);
  process.exit(1);
};

const [major] = process.versions.node.split(".").map(Number);
if (major < 20) {
  fatal(`import.mjs needs node >= 20, found ${process.versions.node}`);
}

const {
  FLAKE,
  GHA_NIX_CACHE_IMAGE: IMAGE,
  GITHUB_ENV,
  GITHUB_OUTPUT,
  GITHUB_PATH,
  RUNNER_TEMP,
  GHA_NIX_CACHE_PREFETCH_DIR,
} = process.env;
for (const [key, value] of Object.entries({
  GITHUB_ENV,
  GITHUB_OUTPUT,
  GITHUB_PATH,
  RUNNER_TEMP,
})) {
  if (!value) fatal(`missing required environment variable ${key}`);
}

const envAppend = (line) => appendFileSync(GITHUB_ENV, `${line}\n`);
const catLog = (work) => {
  try {
    process.stdout.write(readFileSync(`${work}/log`, "utf8"));
  } catch {}
};

envAppend(`GHA_NIX_CACHE_T_INSTALLER_DONE=${Date.now()}`);

let tImport;
let daemonPath;

const buildFlake = () => {
  envAppend("GHA_NIX_CACHE_SETUP_MODE=flake");
  tImport = Date.now();
  const build = spawnSync("nix", ["build", FLAKE, "--no-link", "--print-out-paths"], {
    encoding: "utf8",
    stdio: ["ignore", "pipe", "inherit"],
  });
  if (build.status !== 0) process.exit(build.status ?? 1);
  daemonPath = build.stdout.trim().split("\n").at(-1);
};

// Extend the trust chain to the imported store contents: the provenance
// attestation signed the manifest, the manifest pins the closure layer's
// build.lab.nix-closure.* annotations, so an imported reality that
// disagrees with them means a corrupt or tampered artifact -- always
// fatal, never warn-and-continue. Older artifacts carry no annotations:
// no file / unset vars skip verification silently.
const verifyClosureIdentity = (work) => {
  if (!existsSync(`${work}/closure-meta.env`)) return;
  // closure-meta.env is shell-safe KEY='VALUE' lines; unquote the
  // one escape its writer produces ('\'' for a literal quote).
  const meta = {};
  for (const line of readFileSync(`${work}/closure-meta.env`, "utf8").split("\n")) {
    const m = line.match(/^([A-Z_]+)='(.*)'$/u);
    if (m) meta[m[1]] = m[2].replaceAll("'\\''", "'");
  }
  if (meta.CLOSURE_ROOT && meta.CLOSURE_ROOT !== daemonPath) {
    console.log(
      `::error::manifest claims closure root ${meta.CLOSURE_ROOT} but import produced ${daemonPath} (corrupt or tampered artifact)`,
    );
    process.exit(1);
  }
  if (!meta.CLOSURE_NAR_HASH) return;
  // Pin format 1: it is an array of objects on old Nix and an object keyed
  // by path on newer Nix; taking the values covers both while avoiding
  // Nix 2.31's warning about an implicit JSON schema version.
  const info = spawnSync("nix", ["path-info", "--json", "--json-format", "1", daemonPath], {
    encoding: "utf8",
    stdio: ["ignore", "pipe", "inherit"],
  });
  if (info.status !== 0) process.exit(info.status ?? 1);
  const parsed = JSON.parse(info.stdout);
  const entries = Array.isArray(parsed) ? parsed : Object.values(parsed);
  const importedNarHash = String(entries[0]?.narHash ?? null);
  if (importedNarHash !== meta.CLOSURE_NAR_HASH) {
    console.log(
      `::error::imported root narHash ${importedNarHash} does not match manifest annotation ${meta.CLOSURE_NAR_HASH} (corrupt or tampered artifact)`,
    );
    process.exit(1);
  }
};

const importClosure = (work) => {
  appendFileSync(GITHUB_ENV, readFileSync(`${work}/times.env`));
  tImport = Date.now();
  // The import genuinely is a pipeline, so it runs as one, under
  // pipefail so a tar or xz failure is never masked by nix-store
  // exiting zero on the truncated stream.
  const imported = spawnSync(
    "bash",
    [
      "-c",
      'set -euo pipefail; tar -xOf "$1" nix-closure.xz | xz -d | nix-store --import',
      "-",
      `${work}/closure.tar`,
    ],
    { encoding: "utf8", stdio: ["ignore", "pipe", "inherit"] },
  );
  if (imported.status !== 0) process.exit(imported.status ?? 1);
  daemonPath = imported.stdout.trim().split("\n").at(-1);
  verifyClosureIdentity(work);
};

if (IMAGE) {
  envAppend("GHA_NIX_CACHE_SETUP_MODE=image");
  const work = GHA_NIX_CACHE_PREFETCH_DIR;
  if (!work) fatal("missing required environment variable GHA_NIX_CACHE_PREFETCH_DIR");
  const deadline = Date.now() + 120000;
  while (!existsSync(`${work}/status`)) {
    if (Date.now() >= deadline) {
      console.log("::error::closure prefetch did not finish within 120s");
      catLog(work);
      process.exit(1);
    }
    await sleep(20);
  }
  const status = readFileSync(`${work}/status`, "utf8").trim();
  if (status === "ok") {
    importClosure(work);
  } else if (status === "bootstrap") {
    // Nothing published yet: build the bootstrap flake this once. The
    // next run consumes the artifact this run publishes.
    console.log(`::notice::no published cache artifact yet; building ${FLAKE} to bootstrap`);
    catLog(work);
    buildFlake();
  } else {
    console.log("::error::closure prefetch failed");
    catLog(work);
    process.exit(1);
  }
} else {
  buildFlake();
}

envAppend(`GHA_NIX_CACHE_T_IMPORT_START=${tImport}`);
envAppend(`GHA_NIX_CACHE_T_IMPORT_DONE=${Date.now()}`);

// The closure ships exactly one program (dist.nix `shipped`, meta.mainProgram);
// probe for it instead of hardcoding the binary name, so this action revision
// can drive an older, differently-named artifact during a rename transition.
// A canonical `gha-nix-cache` alias on PATH gives workflows a stable name that
// the action code owns, regardless of the artifact's vintage.
const binDir = `${daemonPath}/bin`;
const programs = readdirSync(binDir).filter((name) => {
  try {
    accessSync(`${binDir}/${name}`, constants.X_OK);
    return true;
  } catch {
    return false;
  }
});
if (programs.length !== 1) {
  console.log(
    `::error::expected exactly one program in ${binDir}, found: ${programs.join(", ") || "<none>"}`,
  );
  process.exit(1);
}
const aliasDir = `${RUNNER_TEMP}/gha-nix-cache-bin`;
mkdirSync(aliasDir, { recursive: true });
if (!existsSync(`${aliasDir}/gha-nix-cache`)) {
  symlinkSync(`${binDir}/${programs[0]}`, `${aliasDir}/gha-nix-cache`);
}
appendFileSync(GITHUB_PATH, `${aliasDir}\n`);
appendFileSync(GITHUB_OUTPUT, `daemon-path=${daemonPath}\n`);
