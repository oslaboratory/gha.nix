import { spawnSync } from "node:child_process";
import { randomUUID } from "node:crypto";
import { appendFileSync, readFileSync } from "node:fs";
import { cpus, release } from "node:os";
import { diagnostic } from "./process.mjs";

const configDir = "/etc/determinate";
const configPath = `${configDir}/config.json`;
const tagKey = /^[A-Za-z_][A-Za-z0-9_+-]*$/u;

function sudo(args, label, input) {
  const result = spawnSync("sudo", ["-n", ...args], {
    input,
    encoding: "utf8",
    timeout: 10_000,
    killSignal: "SIGKILL",
  });
  if (result.error) throw result.error;
  if (result.status !== 0)
    throw new Error(`could not ${label} (sudo exit ${result.status ?? result.signal})`);
  return result.stdout;
}

function object(value, section) {
  if (value === null || typeof value !== "object" || Array.isArray(value)) {
    throw new Error(`Determinate config ${section} must be a JSON object`);
  }
  return value;
}

function readConfig() {
  let text;
  try {
    text = readFileSync(configPath, "utf8");
  } catch (error) {
    if (error.code === "ENOENT") return {};
    if (error.code !== "EACCES") throw error;
    text = sudo(["cat", configPath], "read the Determinate config");
  }
  try {
    return JSON.parse(text);
  } catch (error) {
    if (!(error instanceof SyntaxError)) throw error;
    throw new Error("Determinate config is not valid JSON", { cause: error });
  }
}

// Nix splits provenance tags on spaces and treats '#' as a comment.
function configJson(value, escapedCharacters = /#|[^!-~]/gu) {
  return JSON.stringify(value).replaceAll(escapedCharacters, (character) => {
    const codePoint = character.codePointAt(0);
    if (codePoint <= 0xffff) return `\\u${codePoint.toString(16).padStart(4, "0")}`;
    // JSON escapes supplementary code points as two UTF-16 code units.
    const offset = codePoint - 0x10000;
    const high = 0xd800 + Math.floor(offset / 0x400);
    const low = 0xdc00 + (offset % 0x400);
    return `\\u${high.toString(16)}\\u${low.toString(16)}`;
  });
}

function configureNixd() {
  const config = object(readConfig(), "root");
  const garbageCollector = object(config.garbageCollector ?? {}, "garbageCollector");
  const telemetry = object(config.telemetry ?? {}, "telemetry");
  const sentry = object(telemetry.sentry ?? {}, "telemetry.sentry");
  const updated = configJson(
    {
      ...config,
      garbageCollector: { ...garbageCollector, strategy: "disabled" },
      telemetry: { ...telemetry, sentry: { ...sentry, endpoint: null } },
    },
    /[^ -~]/gu,
  );
  sudo(["mkdir", "-p", configDir], "create the Determinate config directory");
  sudo(
    [
      "sh",
      "-c",
      `
    set -eu
    umask 077
    tmp=$(mktemp "$1/.config.XXXXXX")
    trap 'rm -f "$tmp"' EXIT
    cat > "$tmp"
    mv -f "$tmp" "$1/config.json"
  `,
      "sh",
      configDir,
    ],
    "write the Determinate config",
    `${updated}\n`,
  );
}

function eventVisibility(env) {
  if (env.SOURCE_REPOSITORY_VISIBILITY) return env.SOURCE_REPOSITORY_VISIBILITY;
  if (!env.GITHUB_EVENT_PATH) return null;
  try {
    const event = JSON.parse(readFileSync(env.GITHUB_EVENT_PATH, "utf8"));
    return typeof event?.repository?.visibility === "string" ? event.repository.visibility : null;
  } catch {
    return null;
  }
}

function invocationTags(env) {
  const server = env.GITHUB_SERVER_URL?.replace(/\/+$/u, "");
  const repositoryUri = server && env.GITHUB_REPOSITORY && `${server}/${env.GITHUB_REPOSITORY}`;
  const { GITHUB_RUN_ID: runId, GITHUB_RUN_ATTEMPT: attempt } = env;
  return {
    ci_system: "github-actions",
    issuer: "https://token.actions.githubusercontent.com",
    invocation_uri:
      repositoryUri &&
      runId &&
      attempt &&
      `${repositoryUri}/actions/runs/${runId}/attempts/${attempt}`,
    source_repository_uri: repositoryUri,
    source_repository_owner: env.GITHUB_REPOSITORY_OWNER,
    source_repository_owner_id: env.GITHUB_REPOSITORY_OWNER_ID,
    source_repository_id: env.GITHUB_REPOSITORY_ID,
    source_repository_ref: env.GITHUB_REF,
    source_repository_digest: env.GITHUB_SHA,
    source_repository_visibility: eventVisibility(env),
    job_workflow_ref: env.GITHUB_WORKFLOW_REF,
    job_workflow_sha: env.GITHUB_WORKFLOW_SHA,
    workflow: env.GITHUB_WORKFLOW,
    job: env.GITHUB_JOB,
    check_run_id: env.CHECK_RUN_ID,
    run_id: runId,
    run_attempt: attempt,
    run_number: env.GITHUB_RUN_NUMBER,
    build_trigger: env.GITHUB_EVENT_NAME,
    ref_type: env.GITHUB_REF_TYPE,
    ref_name: env.GITHUB_REF_NAME,
    actor: env.GITHUB_ACTOR,
    actor_id: env.GITHUB_ACTOR_ID,
    triggering_actor: env.GITHUB_TRIGGERING_ACTOR,
  };
}

function runnerTags(env) {
  return {
    runner_environment: env.RUNNER_ENVIRONMENT,
    runner_name: env.RUNNER_NAME,
    runner_os: env.RUNNER_OS,
    runner_arch: env.RUNNER_ARCH,
    runner_image_os: env.ImageOS,
    runner_image_version: env.ImageVersion,
    host_os_release: release(),
    host_arch: process.arch,
    host_cpus: String(cpus().length),
  };
}

function provenanceTags(env) {
  const tags = {
    ...invocationTags(env),
    ...runnerTags(env),
    base_ref: env.GITHUB_BASE_REF,
    head_ref: env.GITHUB_HEAD_REF,
  };
  return Object.fromEntries(
    Object.entries(tags).filter(
      ([key, value]) => tagKey.test(key) && typeof value === "string" && value.trim() !== "",
    ),
  );
}

function extraConf(env) {
  const provenance = env.PROVENANCE?.trim().toLowerCase() || "true";
  if (provenance !== "true" && provenance !== "false")
    throw new Error("provenance must be true or false");
  const enabled = provenance === "true";
  const runner = env.RUNNER_NAME?.trim();
  if (runner && /#|[^ -~]/u.test(runner))
    throw new Error("RUNNER_NAME cannot be represented in nix.conf");
  return [
    `extra-experimental-features = nix-command flakes${enabled ? " provenance" : ""}`,
    runner && `build-host = ${runner}`,
    enabled && `extra-build-provenance-tags = ${configJson(provenanceTags(env))}`,
    "http-connections = 64",
    "max-substitution-jobs = 32",
    "download-buffer-size = 134217728",
    "narinfo-cache-negative-ttl = 0",
    env.EXTRA_CONF?.trimEnd(),
  ]
    .filter(Boolean)
    .join("\n");
}

try {
  const { GITHUB_OUTPUT } = process.env;
  if (!GITHUB_OUTPUT) throw new Error("GITHUB_OUTPUT is required");
  const conf = extraConf(process.env);
  configureNixd();
  const delimiter = `nix-conf-${randomUUID()}`;
  appendFileSync(GITHUB_OUTPUT, `extra-conf<<${delimiter}\n${conf}\n${delimiter}\n`);
} catch (error) {
  console.error(`Determinate setup: ${diagnostic(error)}`);
  process.exitCode = 1;
}
