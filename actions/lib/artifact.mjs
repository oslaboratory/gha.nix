import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { isAbsolute, join } from "node:path";
import { attestManifest } from "./attestation.mjs";
import { authRejected, fetchMetadata, parseJson } from "./http.mjs";
import { checkClosureIdentity, importVerifiedClosure } from "./nix-closure.mjs";
import { CommandError } from "./process.mjs";
import { downloadClosure, pullCredentials, readManifest, registry } from "./registry.mjs";
import { HttpError } from "./retry.mjs";

export { clearArtifactCredentials } from "./attestation.mjs";
export const acquisitionTimeoutMs = 120_000;
export const artifactWorkPrefix = "gha-nix-cache-prefetch-";
export const acquisitionReceiptName = "status";
const indexMediaType = "application/vnd.oci.image.index.v1+json";
const manifestMediaType = "application/vnd.oci.image.manifest.v1+json";
const digestPattern = /^sha256:[0-9a-f]{64}$/u;
const commitPattern = /^[0-9a-f]{40}$/iu;
const repositoryPattern = /^[a-z0-9_.-]+\/[a-z0-9_.-]+$/iu;
const imagePattern =
  /^(?<repo>ghcr\.io\/[a-zA-Z0-9]+(?:[._-]+[a-zA-Z0-9]+)*(?:\/[a-zA-Z0-9]+(?:[._-]+[a-zA-Z0-9]+)*)+)(?::(?<tag>\w[\w.-]{0,127}))?(?:@(?<pin>sha256:[0-9a-f]{64}))?$/u;

export function createArtifactWork(runnerTemp) {
  if (!runnerTemp || !isAbsolute(runnerTemp) || /[\r\n]/u.test(runnerTemp)) {
    throw new Error("RUNNER_TEMP must be an absolute single-line path");
  }
  return mkdtempSync(join(runnerTemp, artifactWorkPrefix));
}

async function resolveCommit(env, repository, token, deadline) {
  const actionRef = env.ACTION_REF || env.GITHUB_ACTION_REF;
  if (actionRef && commitPattern.test(actionRef)) return actionRef.toLowerCase();
  try {
    const stamp = readFileSync(new URL("../nix-setup/COMMIT", import.meta.url), "utf8").trim();
    if (commitPattern.test(stamp)) return stamp.toLowerCase();
  } catch (error) {
    if (error.code !== "ENOENT") throw error;
  }

  // A local uses: ./ action has neither a GitHub action ref nor an archive stamp.
  const actionRepository = env.ACTION_REPOSITORY || env.GITHUB_ACTION_REPOSITORY;
  const ref = actionRef || (!actionRepository && env.GITHUB_SHA);
  if (!ref) throw new Error("missing the action ref needed to resolve its daemon artifact");
  if (commitPattern.test(ref)) return ref.toLowerCase();
  const api = (env.GITHUB_API_URL || "https://api.github.com").replace(/\/+$/u, "");
  const label = "GitHub action ref lookup";
  const lookup = (githubToken) =>
    fetchMetadata(
      `${api}/repos/${repository}/commits/${encodeURIComponent(ref)}`,
      {
        Accept: "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
        ...(githubToken ? { Authorization: `Bearer ${githubToken}` } : {}),
      },
      label,
      "github",
      deadline,
    );
  let bytes;
  try {
    bytes = await lookup(token);
  } catch (error) {
    if (!token || !authRejected(error, [401, 403, 404])) throw error;
    bytes = await lookup();
  }
  const sha = parseJson(bytes, label)?.sha;
  if (typeof sha !== "string" || !commitPattern.test(sha))
    throw new Error("GitHub returned an invalid action commit SHA");
  return sha.toLowerCase();
}

function platformDigest(index) {
  const os = process.platform;
  const arch = process.arch === "x64" ? "amd64" : process.arch;
  if (!/^(linux\/(?:amd64|arm64)|darwin\/arm64)$/u.test(`${os}/${arch}`)) {
    throw new Error(`unsupported daemon platform: ${os}/${arch}`);
  }
  const matches = Array.isArray(index.manifests)
    ? index.manifests.filter(
        (entry) => entry?.platform?.os === os && entry.platform.architecture === arch,
      )
    : [];
  const digest = matches[0]?.digest;
  if (matches.length !== 1 || typeof digest !== "string" || !digestPattern.test(digest)) {
    throw new Error(`OCI index must contain one valid manifest for ${os}/${arch}`);
  }
  return digest;
}

function closureDescriptor(manifest, imageOverride) {
  const layers = Array.isArray(manifest.layers)
    ? manifest.layers.filter((layer) => layer?.annotations?.["build.lab.nix-closure"] === "1")
    : [];
  if (layers.length !== 1) {
    throw new Error("OCI manifest must contain one valid Nix closure layer");
  }
  const { annotations, digest, size } = layers[0];
  if (
    typeof digest !== "string" ||
    !digestPattern.test(digest) ||
    !Number.isSafeInteger(size) ||
    size <= 0
  ) {
    throw new Error("OCI manifest must contain one valid Nix closure layer");
  }
  let root = annotations["build.lab.nix-store-path"];
  let narHash = annotations["build.lab.nix-nar-hash"];
  // An explicit image may name a release from before the annotation rename.
  if (imageOverride && root === undefined && narHash === undefined) {
    root = annotations["build.lab.nix-closure.root"];
    narHash = annotations["build.lab.nix-closure.root.nar-hash"];
  }
  checkClosureIdentity({ root, narHash });
  return { digest, size, root, narHash };
}

function isMissingManifest(error) {
  return (
    error instanceof HttpError &&
    error.status === 404 &&
    error.codes.length > 0 &&
    error.codes.every((code) => code === "MANIFEST_UNKNOWN")
  );
}

export async function acquireDaemon(
  work,
  { env = process.env, image = env.IMAGE, flake = env.FLAKE } = {},
) {
  const deadline = performance.now() + acquisitionTimeoutMs;
  const repository = env.ACTION_REPOSITORY || env.GITHUB_ACTION_REPOSITORY || env.GITHUB_REPOSITORY;
  if (!repository || !repositoryPattern.test(repository))
    throw new Error("missing or invalid GitHub action repository");
  const githubToken = env.GH_TOKEN || env.GITHUB_TOKEN || "";
  const sha = image ? undefined : await resolveCommit(env, repository, githubToken, deadline);
  const imageRef = image || `${registry}/${repository.toLowerCase()}/cache:sha-${sha}`;
  const parsed = imagePattern.exec(imageRef);
  if (!parsed) throw new Error("invalid GHCR daemon image reference");
  const { repo: imageRepository, tag, pin } = parsed.groups;
  const repo = imageRepository.toLowerCase();
  const name = repo.slice(registry.length + 1);
  const base = `https://${registry}/v2/${name}`;
  const { token, basic } = await pullCredentials(name, env, githubToken, deadline);
  let digest;
  let manifest;
  try {
    const index = await readManifest(
      base,
      token,
      pin ?? tag ?? "latest",
      indexMediaType,
      pin,
      deadline,
    );
    digest = platformDigest(index);
    manifest = await readManifest(base, token, digest, manifestMediaType, digest, deadline);
  } catch (error) {
    const missing = isMissingManifest(error);
    // An unpublished fork package can return HTTP 403.
    if (flake && (missing || authRejected(error, [403]))) return { status: "bootstrap" };
    if (!missing) throw error;
    throw new Error("GHCR daemon manifest is missing and no bootstrap flake is set", {
      cause: error,
    });
  }
  const layer = closureDescriptor(manifest, Boolean(image));
  await attestManifest({ repo, digest, repository, sha, basic, githubToken, work, env, deadline });
  await downloadClosure(base, token, layer, work, deadline);
  return { status: "ok", root: layer.root, narHash: layer.narHash };
}

export function importDaemon(work, receipt, options) {
  if (receipt?.status === "fail" && typeof receipt.message === "string")
    return Promise.reject(new CommandError(receipt.message, receipt.stderrTail));
  if (receipt?.status !== "ok" && receipt?.status !== "bootstrap")
    return Promise.reject(new Error("invalid daemon acquisition receipt"));
  return importVerifiedClosure(work, receipt, options);
}

export async function resolveAndImportDaemon({ env, image, flake }) {
  const work = createArtifactWork(env.RUNNER_TEMP);
  try {
    const receipt = await acquireDaemon(work, { env, image, flake });
    return await importDaemon(work, receipt, { flake, runnerTemp: env.RUNNER_TEMP });
  } finally {
    rmSync(work, { force: true, recursive: true });
  }
}
