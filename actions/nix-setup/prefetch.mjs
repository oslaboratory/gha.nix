import { spawn } from "node:child_process";
import { once } from "node:events";
import { appendFileSync, readFileSync, renameSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import {
  acquisitionReceiptName,
  acquisitionTimeoutMs,
  acquireDaemon,
  clearArtifactCredentials,
  createArtifactWork,
} from "../lib/artifact.mjs";
import { commandStderr, diagnostic, waitForExit } from "../lib/process.mjs";

const workerReceiptName = "worker-receipt";

function writeReceipt(work, name, receipt) {
  const tmp = join(work, `.receipt-${process.pid}`);
  writeFileSync(tmp, `${JSON.stringify(receipt)}\n`, { flag: "wx", mode: 0o600 });
  renameSync(tmp, join(work, name));
}

async function launch() {
  const { GITHUB_OUTPUT, RUNNER_TEMP } = process.env;
  if (!GITHUB_OUTPUT) throw new Error("GITHUB_OUTPUT is required");
  const work = createArtifactWork(RUNNER_TEMP);
  try {
    appendFileSync(GITHUB_OUTPUT, `work=${work}\n`);
    // The installer runs while the detached supervisor owns the acquisition.
    const supervisor = spawn(process.execPath, [import.meta.filename, "wait", work], {
      detached: true,
      stdio: "ignore",
    });
    await once(supervisor, "spawn");
    supervisor.unref();
  } catch (error) {
    rmSync(work, { force: true, recursive: true });
    throw error;
  }
}

async function supervise(work) {
  const deadline = performance.now() + acquisitionTimeoutMs;
  const signal = AbortSignal.timeout(acquisitionTimeoutMs);
  try {
    const child = spawn(process.execPath, [import.meta.filename, "run", work], {
      detached: true,
      stdio: "ignore",
    });
    const { status, termination } = await waitForExit(child, signal, true);
    if (signal.aborted || performance.now() >= deadline)
      throw new Error("daemon prefetch timed out");
    const receiptPath = join(work, workerReceiptName);
    let receipt;
    try {
      receipt = JSON.parse(readFileSync(receiptPath, "utf8"));
    } catch (error) {
      if (error.code !== "ENOENT") throw error;
      throw new Error(
        `daemon prefetch worker exited without a receipt (${termination ?? `exit ${status}`})`,
        { cause: error },
      );
    }
    if (status !== 0) {
      if (receipt?.status !== "fail")
        throw new Error(`daemon prefetch worker failed (exit ${status})`);
      clearArtifactCredentials(work);
    } else if (receipt?.status !== "ok" && receipt?.status !== "bootstrap") {
      throw new Error("daemon prefetch worker did not write a successful terminal receipt");
    }
    // Only the supervisor can publish a receipt once the worker exits.
    renameSync(receiptPath, join(work, acquisitionReceiptName));
  } catch (error) {
    try {
      clearArtifactCredentials(work);
    } finally {
      writeReceipt(work, acquisitionReceiptName, { status: "fail", message: diagnostic(error) });
    }
  }
}

async function run(work) {
  try {
    writeReceipt(work, workerReceiptName, await acquireDaemon(work));
  } catch (error) {
    writeReceipt(work, workerReceiptName, {
      status: "fail",
      message: diagnostic(error),
      stderrTail: commandStderr(error),
    });
    process.exitCode = 1;
  }
}

try {
  const [, , mode, work] = process.argv;
  if (!mode) await launch();
  else if (mode === "wait" && work) await supervise(work);
  else if (mode === "run" && work) await run(work);
  else throw new Error("invalid daemon prefetch invocation");
} catch (error) {
  console.error(`Daemon prefetch: ${diagnostic(error)}`);
  process.exitCode = 1;
}
