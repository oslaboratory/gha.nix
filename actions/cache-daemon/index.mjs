import { spawnSync } from "node:child_process";
import { appendFileSync } from "node:fs";
import { dirname } from "node:path";
import { resolveAndImportDaemon } from "../lib/artifact.mjs";
import { findDaemonBinary, hasDaemonAlias } from "../lib/nix-closure.mjs";
import { reportFailure } from "../lib/process.mjs";

async function main(env) {
  if (!env.GITHUB_STATE) throw new Error("GITHUB_STATE is required");
  // The runner invokes post even if setup fails before Rust can save STATE_binary.
  appendFileSync(env.GITHUB_STATE, "cache_daemon_main=1\n");
  const daemonPath = env["INPUT_DAEMON-PATH"];
  const binary = daemonPath && findDaemonBinary(daemonPath);
  if (binary && hasDaemonAlias(binary, env.RUNNER_TEMP, env.PATH)) return binary;
  if (!env.GITHUB_PATH) throw new Error("GITHUB_PATH is required");
  const daemon = binary
    ? { binary, binDir: dirname(binary) }
    : await resolveAndImportDaemon({ env, image: env.INPUT_IMAGE, flake: env.INPUT_FLAKE });
  if (/[\r\n]/u.test(daemon.binDir)) throw new Error("daemon bin path must fit on one line");
  appendFileSync(env.GITHUB_PATH, `${daemon.binDir}\n`);
  return daemon.binary;
}

try {
  const env = process.env;
  // The Node handler exports caller-supplied inputs even when undeclared.
  delete env["INPUT_GITHUB-TOKEN"];
  const post = env.STATE_cache_daemon_main === "1";
  const binary = post ? env.STATE_binary : await main(env);
  if (binary) {
    const { status, error } = spawnSync(binary, [post ? "action-stop" : "action-start"], {
      env,
      stdio: "inherit",
    });
    if (error) throw error;
    process.exitCode = status ?? 1;
  }
} catch (error) {
  reportFailure("Cache daemon", error);
  process.exitCode = 1;
}
