import { appendFileSync, readFileSync, rmSync, watch } from "node:fs";
import { basename, dirname, isAbsolute, join, resolve } from "node:path";
import {
  acquisitionReceiptName,
  acquisitionTimeoutMs,
  artifactWorkPrefix,
  importDaemon,
} from "../lib/artifact.mjs";
import { reportFailure } from "../lib/process.mjs";

function waitForReceipt(work) {
  return new Promise((accept, reject) => {
    const signal = AbortSignal.timeout(acquisitionTimeoutMs);
    const path = join(work, acquisitionReceiptName);
    const watcher = watch(work, { signal }, (_event, filename) => {
      if (!filename || filename === acquisitionReceiptName) read();
    });
    function read() {
      try {
        accept(JSON.parse(readFileSync(path, "utf8")));
        watcher.close();
      } catch (error) {
        if (error.code === "ENOENT") return;
        reject(error);
        watcher.close();
      }
    }
    watcher.once("error", (error) => {
      reject(error);
      watcher.close();
    });
    watcher.once("close", () =>
      reject(new Error("no terminal daemon prefetch receipt before the deadline")),
    );
    read();
  });
}

try {
  const {
    PREFETCH_WORK: work,
    FLAKE: flake,
    RUNNER_TEMP: runnerTemp,
    GITHUB_PATH,
    GITHUB_OUTPUT,
  } = process.env;
  if (
    !runnerTemp ||
    !work ||
    !isAbsolute(work) ||
    dirname(work) !== resolve(runnerTemp) ||
    !basename(work).startsWith(artifactWorkPrefix)
  )
    throw new Error("missing or invalid daemon prefetch directory");
  if (!GITHUB_OUTPUT || !GITHUB_PATH) throw new Error("GITHUB_OUTPUT and GITHUB_PATH are required");
  const receipt = await waitForReceipt(work);
  try {
    const { daemonPath, binDir } = await importDaemon(work, receipt, { flake, runnerTemp });
    appendFileSync(GITHUB_PATH, `${binDir}\n`);
    appendFileSync(GITHUB_OUTPUT, `daemon-path=${daemonPath}\n`);
  } finally {
    rmSync(work, { force: true, recursive: true });
  }
} catch (error) {
  reportFailure("Daemon import", error);
  process.exitCode = 1;
}
