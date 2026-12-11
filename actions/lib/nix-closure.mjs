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
import { CommandError, runCommand } from "./process.mjs";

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

async function runStore(command, args, deadline) {
  const remainingMs = Math.ceil(deadline - performance.now());
  if (remainingMs <= 0) throw new Error("Nix closure setup timed out");
  const signal = AbortSignal.timeout(remainingMs);
  const result = await runCommand(command, args, {
    signal,
    processGroup: true,
    env: { ...process.env, LC_ALL: "C" },
  });
  if (result.status !== 0 && (signal.aborted || performance.now() >= deadline)) {
    throw commandFailure(`${command} timed out during Nix closure setup`, result);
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
  const info = await runStore("nix", ["path-info", "--json", "--json-format", "1", root], deadline);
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

// A disconnected import can stop tar and xz with SIGPIPE. Other tar/xz errors
// mean the archive was not processed intact and must not be retried.
const importPipeline = `
  tar -xOf "$1" nix-closure.xz | xz -d | nix-store --import
  codes=("\${PIPESTATUS[@]}")
  if (( codes[0] || codes[1] || codes[2] )); then
    printf '\nclosure import exit codes: %s %s %s\n' "\${codes[@]}" >&2
    exit 1
  fi
`;
const importerSocketReset = /closure import exit codes: (?:0|141) (?:0|141) [1-9]\d*\s*$/u;
const daemonSocketReset =
  /Nix daemon disconnected unexpectedly|(?:reading|writing) (?:from|to) file: (?:Connection reset by peer|Broken pipe)|(?:nix daemon|daemon-socket|nix-daemon|remote store)[^\n]*(?:Connection reset by peer|Broken pipe)/iu;

async function importArchive(work, identity, deadline) {
  checkClosureIdentity(identity);
  const { root, narHash } = identity;
  const args = ["-c", importPipeline, "-", join(work, closureArchiveName)];
  for (let attempt = 0; ; attempt += 1) {
    const result = await runStore("bash", args, deadline);
    if (result.status === 0) {
      if (result.stdout.trim().split("\n").at(-1) !== root) {
        throw new Error("imported closure root differs from the signed OCI descriptor");
      }
    } else if (!importerSocketReset.test(result.stderr) || !daemonSocketReset.test(result.stderr)) {
      throw commandFailure("Nix closure import failed", result);
    }

    const importedHash = await queryNarHash(root, deadline);
    if (importedHash === narHash) return root;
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
  if (!isAbsolute(daemonPath)) throw new Error("daemon-path must be an absolute path");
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
    "nix-store",
    ["--add-root", gcRoot, "--indirect", "--realise", root],
    deadline,
  );
  if (registration.status !== 0)
    throw commandFailure("daemon GC root registration failed", registration);
  if (readlinkSync(gcRoot) !== root)
    throw new Error("daemon GC root does not point to the realised closure");
}

const daemonBinDir = (runnerTemp) => join(runnerTemp, "gha-nix-cache-bin");
const daemonAliasPath = (binDir) => join(binDir, "gha-nix-cache");

export function hasDaemonAlias(binary, runnerTemp, path) {
  if (!runnerTemp || !path) return false;
  const binDir = daemonBinDir(runnerTemp);
  if (!path.split(delimiter).includes(binDir)) return false;
  try {
    return readlinkSync(daemonAliasPath(binDir)) === binary;
  } catch (error) {
    if (error.code === "ENOENT" || error.code === "EINVAL") return false;
    throw error;
  }
}

function linkDaemonAlias(binary, runnerTemp) {
  const binDir = daemonBinDir(runnerTemp);
  mkdirSync(binDir, { recursive: true });
  const tmp = join(binDir, `.gha-nix-cache-${randomUUID()}`);
  symlinkSync(binary, tmp);
  try {
    renameSync(tmp, daemonAliasPath(binDir));
  } finally {
    rmSync(tmp, { force: true });
  }
  return binDir;
}

export async function importVerifiedClosure(work, receipt, { flake, runnerTemp }) {
  const bootstrap = receipt.status === "bootstrap";
  const deadline = performance.now() + (bootstrap ? bootstrapDeadlineMs : importDeadlineMs);
  const daemonPath = bootstrap
    ? await buildBootstrapFlake(flake, deadline)
    : await importArchive(work, receipt, deadline);
  const binary = findDaemonBinary(daemonPath);
  await registerRoot(daemonPath, runnerTemp, deadline);
  return { daemonPath, binary, binDir: linkDaemonAlias(binary, runnerTemp) };
}
