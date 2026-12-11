import { spawn } from "node:child_process";
import { randomUUID } from "node:crypto";

export async function waitForExit(child, signal, processGroup) {
  let failure;
  const onError = (error) => {
    failure = error;
  };
  const stop = () => {
    if (!child.pid) return;
    try {
      if (processGroup) process.kill(-child.pid, "SIGKILL");
      else child.kill("SIGKILL");
    } catch (error) {
      if (error.code !== "ESRCH") failure = error;
    }
  };
  child.once("error", onError);
  const closed = new Promise((resolve) => {
    child.once("close", (status, termination) => resolve({ status, termination }));
  });
  signal.addEventListener("abort", stop, { once: true });
  if (signal.aborted) stop();
  try {
    const exit = await closed;
    if (failure) throw failure;
    return exit;
  } finally {
    signal.removeEventListener("abort", stop);
    child.off("error", onError);
  }
}

// Holds the closure path list and CLI diagnostics, not archive bytes.
const maxOutputBytes = 1024 * 1024;

function capture(stream, limit) {
  const chunks = [];
  let size = 0;
  stream.on("data", (chunk) => {
    if (limit.signal.aborted) return;
    size += chunk.length;
    if (size > maxOutputBytes) limit.abort();
    else chunks.push(chunk);
  });
  return () => Buffer.concat(chunks, size).toString("utf8");
}

export async function runCommand(command, args, { signal, env, processGroup = false }) {
  signal.throwIfAborted();
  const child = spawn(command, args, {
    stdio: ["ignore", "pipe", "pipe"],
    env,
    detached: processGroup,
  });
  const limit = new AbortController();
  const stdout = capture(child.stdout, limit);
  const stderr = capture(child.stderr, limit);
  const exit = await waitForExit(child, AbortSignal.any([signal, limit.signal]), processGroup);
  if (limit.signal.aborted) throw new Error(`${command} exceeded its output limit`);
  return { ...exit, stdout: stdout(), stderr: stderr() };
}

export function diagnostic(error) {
  const message = error instanceof Error ? error.message : String(error);
  return message
    .replaceAll(/\s+/gu, " ")
    .replaceAll(/[^ -~]/gu, "?")
    .replaceAll("##[", "# #[")
    .slice(0, 1_024);
}

const stderrTailBytes = 4_096;

export class CommandError extends Error {
  constructor(message, stderr, secrets = []) {
    super(message);
    let text = typeof stderr === "string" ? stderr : "";
    for (const secret of secrets) {
      if (secret) text = text.replaceAll(secret, "***");
    }
    this.stderrTail = text
      .trimEnd()
      .replaceAll("\r\n", "\n")
      .replaceAll(/[^\n -~]/gu, "?")
      .slice(-stderrTailBytes);
  }
}

export function commandStderr(error) {
  for (let cause = error; cause instanceof Error; cause = cause.cause) {
    if (cause instanceof CommandError) return cause.stderrTail;
  }
  return "";
}

export function reportFailure(label, error) {
  const stderr = commandStderr(error);
  if (stderr) {
    const token = randomUUID();
    console.log(`::stop-commands::${token}\n${stderr}\n::${token}::`);
  }
  console.error(`${label}: ${diagnostic(error)}`);
}
