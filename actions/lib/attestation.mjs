import { mkdirSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { CommandError, runCommand } from "./process.mjs";
import { retry } from "./retry.mjs";
import { TransientError } from "./transient-error.mjs";

const dockerConfigDir = (work) => join(work, "docker");
export function clearArtifactCredentials(work) {
  rmSync(dockerConfigDir(work), { force: true, recursive: true });
}

// gh prints this policy marker after acquiring the image and Sigstore bundle.
const verificationFailure =
  /The following policy criteria will be enforced:|no (?:valid )?attestations found|failed to verify|verification failed|(?:signature|subject|signer|digest|certificate)[^\n]{0,80}(?:mismatch|does not match|did not match|invalid|rejected)|\b(?:DENIED|UNAUTHORIZED)\b/iu;
const transientAcquisition =
  /\b(?:HTTP|status(?: code)?)[: ]+(?:408|429|500|502|503|504)\b|\b(?:TOOMANYREQUESTS|UNAVAILABLE):|\b(?:i\/o timeout|TLS handshake timeout|context deadline exceeded|connection reset by peer|temporary failure in name resolution|no such host|broken pipe|unexpected EOF|secondary rate limit)\b/iu;
const rateLimit =
  /\b(?:HTTP|status(?: code)?)[: ]+429\b|\bTOOMANYREQUESTS\b|secondary rate limit/iu;
const sourceRef = "refs/heads/main";

function verifyArgs(subject, repository, workflow, sha) {
  const args = [
    "attestation",
    "verify",
    subject,
    "--repo",
    repository,
    "--signer-workflow",
    workflow,
    "--source-ref",
    sourceRef,
    "--bundle-from-oci",
    "--format",
    "json",
    "--jq",
    "map(.verificationResult.signature.certificate.subjectAlternativeName)",
  ];
  if (sha) args.push("--source-digest", sha);
  return args;
}

function writeDockerConfig(dockerConfig, basic) {
  mkdirSync(dockerConfig, { mode: 0o700 });
  writeFileSync(
    join(dockerConfig, "config.json"),
    JSON.stringify({ auths: { "ghcr.io": { auth: basic } } }),
    { mode: 0o600 },
  );
}

// Older gh versions match only the beginning of --signer-workflow.
function checkSigners(stdout, expectedSigner) {
  let signers;
  try {
    signers = JSON.parse(stdout);
  } catch (error) {
    if (!(error instanceof SyntaxError)) throw error;
    throw new Error("gh returned invalid signer metadata", { cause: error });
  }
  if (Array.isArray(signers) && signers.includes(expectedSigner)) return;
  throw new Error("verified attestation did not name the main delivery workflow");
}

async function verifyOnce(
  { args, subject, expectedSigner, githubToken, basic, work, env, dockerConfig },
  signal,
) {
  const gh = await runCommand("gh", args, {
    signal,
    // The anonymous path must not reuse ambient Docker or Podman credentials.
    env: {
      ...env,
      GH_TOKEN: githubToken,
      GITHUB_TOKEN: "",
      GH_DEBUG: "",
      GH_PROMPT_DISABLED: "1",
      GH_CONFIG_DIR: work,
      HOME: work,
      XDG_CONFIG_HOME: work,
      XDG_RUNTIME_DIR: work,
      REGISTRY_AUTH_FILE: "",
      DOCKER_CONFIG: dockerConfig,
    },
  });
  if (gh.status === 0) {
    checkSigners(gh.stdout, expectedSigner);
    return;
  }
  const failure = new CommandError(
    `gh attestation verify rejected ${subject}; check the artifact signer and registry access`,
    gh.stderr,
    [githubToken, basic],
  );
  const rejected = verificationFailure.test(gh.stderr) || verificationFailure.test(gh.stdout);
  if (!rejected && (signal.aborted || transientAcquisition.test(gh.stderr))) {
    throw new TransientError(
      "temporary failure acquiring OCI attestation material",
      rateLimit.test(gh.stderr) ? 60_000 : 0,
      { cause: failure },
    );
  }
  throw failure;
}

export async function attestManifest({
  repo,
  digest,
  repository,
  sha,
  basic,
  githubToken,
  work,
  env,
  deadline,
}) {
  const subject = `oci://${repo}@${digest}`;
  const workflow = `${repository}/.github/workflows/delivery.yaml`;
  const server = (env.GITHUB_SERVER_URL || "https://github.com").replace(/\/+$/u, "");
  const expectedSigner = `${server}/${workflow}@${sourceRef}`;
  const args = verifyArgs(subject, repository, workflow, sha);
  const dockerConfig = dockerConfigDir(work);
  const verification = {
    args,
    subject,
    expectedSigner,
    githubToken,
    basic,
    work,
    env,
    dockerConfig,
  };
  try {
    if (basic) writeDockerConfig(dockerConfig, basic);
    await retry((signal) => verifyOnce(verification, signal), { deadline, attemptMs: 30_000 });
  } finally {
    if (basic) clearArtifactCredentials(work);
  }
}
