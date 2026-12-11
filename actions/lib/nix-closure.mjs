import { spawn } from "node:child_process";
import { randomUUID } from "node:crypto";
import {
  accessSync,
  constants,
  mkdirSync,
  readdirSync,
  readlinkSync,
  renameSync,
  rmSync,
  statSync,
  symlinkSync,
} from "node:fs";
import { basename, delimiter, isAbsolute, join } from "node:path";
import { CommandError, runNix, runNixStore, waitForExit } from "./process.mjs";
const storePath = /^\/nix\/store\/[0-9abcdfghijklmnpqrsvwxyz]{32}-[A-Za-z0-9+._?=-]+$/u;
const sriNarHash = /^sha256-[A-Za-z0-9+/]{43}=$/u;
const importDeadlineMs = 120_000;
// GitHub-hosted jobs allow up to six hours for a cold build.
const bootstrapDeadlineMs = 6 * 60 * 60 * 1_000;
export const closureArchiveName = "closure.tar";

export function checkClosureIdentity({ root, narHash }) {
  if (
    typeof root !== "string" ||
    !storePath.test(root) ||
    typeof narHash !== "string" ||
    !sriNarHash.test(narHash)
  ) {
    throw new Error("OCI closure layer is missing a valid store path or SRI NAR hash");
  }
}

async function runStore(runner, label, args, deadline) {
  const remainingMs = Math.ceil(deadline - performance.now());
  if (remainingMs <= 0) throw new Error("Nix closure setup timed out");
  const signal = AbortSignal.timeout(remainingMs);
  const result = await runner(args, {
    signal,
    processGroup: true,
    env: { ...process.env, LC_ALL: "C" },
  });
  if (result.status !== 0 && (signal.aborted || performance.now() >= deadline)) {
    throw commandFailure(`${label} timed out during Nix closure setup`, result);
  }
  return result;
}

function commandFailure(label, { status, termination, stderr }) {
  return new CommandError(`${label} (${termination ?? `exit ${status}`})`, stderr, [
    process.env.GH_TOKEN,
    process.env.GITHUB_TOKEN,
  ]);
}

async function queryNarHash(root, deadline) {
  const info = await runStore(
    runNix,
    "nix",
    ["path-info", "--json", "--json-format", "1", "--", root],
    deadline,
  );
  if (info.status !== 0) {
    if (info.stderr.includes(`path '${root}' is not valid`)) return null;
    throw commandFailure("nix path-info failed", info);
  }
  const metadata = JSON.parse(info.stdout);
  const pathInfo = Array.isArray(metadata)
    ? metadata.find((entry) => entry?.path === root)
    : metadata?.[root];
  if (pathInfo === null) return null;
  if (typeof pathInfo?.narHash !== "string")
    throw new TypeError("invalid nix path-info output for the closure root");
  return pathInfo.narHash;
}

const daemonSocketReset =
  /Nix daemon disconnected unexpectedly|(?:reading|writing) (?:from|to) file: (?:Connection reset by peer|Broken pipe)|(?:nix daemon|daemon-socket|nix-daemon|remote store)[^\n]*(?:Connection reset by peer|Broken pipe)/iu;
const maxPipelineBytes = 1024 * 1024;

function captureStream(stream, limit) {
  const chunks = [];
  let size = 0;
  stream.on("data", (chunk) => {
    size += chunk.byteLength;
    if (size > maxPipelineBytes) limit.abort();
    else chunks.push(chunk);
  });
  return () => Buffer.concat(chunks, size).toString("utf8");
}

function ignorePipeError(stream) {
  stream.on("error", (error) => {
    if (error.code !== "EPIPE") throw error;
  });
}

function stageOkOrSigpipe(exit) {
  return exit.status === 0 || exit.status === 141 || exit.termination === "SIGPIPE";
}

function spawnImportStages(archivePath, env) {
  const tar = spawn("tar", ["-xOf", archivePath, "nix-closure.xz"], {
    stdio: ["ignore", "pipe", "pipe"],
    env,
    detached: true,
    shell: false,
  });
  const xz = spawn("xz", ["-d"], {
    stdio: ["pipe", "pipe", "pipe"],
    env,
    detached: true,
    shell: false,
  });
  const store = spawn("nix-store", ["--import"], {
    stdio: ["pipe", "pipe", "pipe"],
    env,
    detached: true,
    shell: false,
  });
  ignorePipeError(xz.stdin);
  ignorePipeError(store.stdin);
  tar.stdout.pipe(xz.stdin);
  xz.stdout.pipe(store.stdin);
  return { tar, xz, store };
}

// Stream tar -> xz -> nix-store directly without a shell so each stage's exit
// code is observed and SIGPIPE from a disconnected daemon is distinguished from
// a corrupt archive.
async function runImportPipeline(archivePath, deadline) {
  const remainingMs = Math.ceil(deadline - performance.now());
  if (remainingMs <= 0) throw new Error("Nix closure setup timed out");
  const timeout = AbortSignal.timeout(remainingMs);
  const limit = new AbortController();
  const signal = AbortSignal.any([timeout, limit.signal]);
  const { tar, xz, store } = spawnImportStages(archivePath, { ...process.env, LC_ALL: "C" });
  const stdout = captureStream(store.stdout, limit);
  const tarErr = captureStream(tar.stderr, limit);
  const xzErr = captureStream(xz.stderr, limit);
  const storeErr = captureStream(store.stderr, limit);
  const [tarExit, xzExit, storeExit] = await Promise.all([
    waitForExit(tar, signal, true),
    waitForExit(xz, signal, true),
    waitForExit(store, signal, true),
  ]);
  if (limit.signal.aborted) throw new Error("nix-store exceeded its output limit");
  const stderr = [tarErr(), xzErr(), storeErr()].filter(Boolean).join("\n");
  const ok = tarExit.status === 0 && xzExit.status === 0 && storeExit.status === 0;
  const result = {
    status: ok ? 0 : (storeExit.status ?? xzExit.status ?? tarExit.status ?? 1),
    termination: storeExit.termination ?? xzExit.termination ?? tarExit.termination,
    stdout: stdout(),
    stderr,
    disconnected:
      !ok &&
      stageOkOrSigpipe(tarExit) &&
      stageOkOrSigpipe(xzExit) &&
      storeExit.status !== 0 &&
      daemonSocketReset.test(stderr),
  };
  if (!ok && (timeout.aborted || performance.now() >= deadline)) {
    throw commandFailure("Nix closure import timed out during Nix closure setup", result);
  }
  return result;
}

async function importArchive(work, identity, deadline) {
  checkClosureIdentity(identity);
  const { root, narHash } = identity;
  const archivePath = join(work, closureArchiveName);
  for (let attempt = 0; ; attempt += 1) {
    const result = await runImportPipeline(archivePath, deadline);
    let importedRoot = root;
    if (result.status === 0) {
      importedRoot = result.stdout.trim().split("\n").at(-1) ?? "";
      if (importedRoot !== root) {
        throw new Error("imported closure root differs from the signed OCI descriptor");
      }
    } else if (!result.disconnected) {
      throw commandFailure("Nix closure import failed", result);
    }

    const importedHash = await queryNarHash(importedRoot, deadline);
    if (importedHash === narHash) return importedRoot;
    if (importedHash !== null)
      throw new Error("imported root NAR hash differs from the signed OCI descriptor");
    if (result.status === 0) throw new Error("imported closure root is absent from the Nix store");
    if (attempt === 1)
      throw commandFailure(
        "Nix daemon disconnected twice before importing the closure root",
        result,
      );
    console.error("Nix daemon disconnected during import; replaying the verified closure once.");
  }
}

async function buildBootstrapFlake(flake, deadline) {
  if (!flake) throw new Error("no bootstrap flake configured for the missing daemon artifact");
  console.log("Published daemon artifact is missing; building the bootstrap flake.");
  const build = await runStore(
    runNix,
    "nix",
    ["build", "--no-link", "--no-write-lock-file", "--print-out-paths", "--", flake],
    deadline,
  );
  if (build.status !== 0) throw commandFailure("bootstrap flake build failed", build);
  const root = build.stdout.trim();
  if (!storePath.test(root)) throw new Error("bootstrap flake must produce one Nix store path");
  return root;
}

export function findDaemonBinary(daemonPath) {
  if (!isAbsolute(daemonPath) || !storePath.test(daemonPath)) {
    throw new Error("daemon-path must be a Nix store path");
  }
  const binDir = join(daemonPath, "bin");
  let binary;
  for (const name of readdirSync(binDir)) {
    const candidate = join(binDir, name);
    if (!statSync(candidate, { throwIfNoEntry: false })?.isFile()) continue;
    try {
      accessSync(candidate, constants.X_OK);
    } catch (error) {
      if (error.code === "EACCES") continue;
      throw error;
    }
    if (binary) throw new Error("daemon closure contains multiple executable files in bin");
    binary = candidate;
  }
  if (!binary) throw new Error("daemon closure contains no executable file in bin");
  return binary;
}

async function registerRoot(root, runnerTemp, deadline) {
  const rootDir = join(runnerTemp, "gha-nix-cache-gcroot");
  mkdirSync(rootDir, { recursive: true });
  const gcRoot = join(rootDir, basename(root));
  const registration = await runStore(
    runNixStore,
    "nix-store",
    ["--add-root", gcRoot, "--indirect", "--realise", "--", root],
    deadline,
  );
  if (registration.status !== 0)
    throw commandFailure("daemon GC root registration failed", registration);
  if (readlinkSync(gcRoot) !== root)
    throw new Error("daemon GC root does not point to the realised closure");
}

const daemonBinDir = (runnerTemp) => join(runnerTemp, "gha-nix-cache-bin");
export const daemonAliasPath = (runnerTemp) => join(daemonBinDir(runnerTemp), "gha-nix-cache");

export function hasDaemonAlias(binary, runnerTemp, path) {
  if (!runnerTemp || !path) return false;
  const binDir = daemonBinDir(runnerTemp);
  if (!path.split(delimiter).includes(binDir)) return false;
  try {
    return readlinkSync(daemonAliasPath(runnerTemp)) === binary;
  } catch (error) {
    if (error.code === "ENOENT" || error.code === "EINVAL") return false;
    throw error;
  }
}

export function linkDaemonAlias(binary, runnerTemp) {
  const binDir = daemonBinDir(runnerTemp);
  mkdirSync(binDir, { recursive: true });
  const alias = daemonAliasPath(runnerTemp);
  const tmp = join(binDir, `.gha-nix-cache-${randomUUID()}`);
  symlinkSync(binary, tmp);
  try {
    renameSync(tmp, alias);
  } finally {
    rmSync(tmp, { force: true });
  }
  return { binDir, alias };
}

export async function importVerifiedClosure(work, receipt, { flake, runnerTemp }) {
  const bootstrap = receipt.status === "bootstrap";
  const deadline = performance.now() + (bootstrap ? bootstrapDeadlineMs : importDeadlineMs);
  const daemonPath = bootstrap
    ? await buildBootstrapFlake(flake, deadline)
    : await importArchive(work, receipt, deadline);
  const binary = findDaemonBinary(daemonPath);
  await registerRoot(daemonPath, runnerTemp, deadline);
  const { binDir, alias } = linkDaemonAlias(binary, runnerTemp);
  return { daemonPath, binary, binDir, alias };
}
