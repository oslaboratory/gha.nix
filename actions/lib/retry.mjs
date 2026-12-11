import { setTimeout as delay } from "node:timers/promises";
import { TransientError } from "./transient-error.mjs";

const transientStatuses = new Set([408, 429, 500, 502, 503, 504]);
const networkCodes = new Set(["ECONNRESET", "ETIMEDOUT", "EAI_AGAIN", "ENOTFOUND", "EPIPE"]);
const secondaryLimit = /secondary rate limit|abuse detection/iu;
const digits = /^\d+$/u;

function retryAfterMs(value, now) {
  if (!value) return 0;
  if (digits.test(value)) return Number(value) * 1_000;
  const date = Date.parse(value);
  return Number.isNaN(date) ? 0 : Math.max(0, date - now);
}

export class HttpError extends Error {
  constructor(label, response, body, service) {
    const { status, headers } = response;
    super(`${label} returned HTTP ${status}`);
    this.status = status;
    this.codes = [];
    if (service === "registry") {
      try {
        const errors = JSON.parse(body)?.errors;
        if (Array.isArray(errors)) this.codes = errors.map((error) => error?.code);
      } catch (error) {
        if (!(error instanceof SyntaxError)) throw error;
      }
    }

    const retryAfter = headers.get("retry-after");
    const exhausted = headers.get("x-ratelimit-remaining") === "0";
    const githubLimit =
      service === "github" &&
      (status === 429 ||
        (status === 403 && (exhausted || retryAfter !== null || secondaryLimit.test(body))));
    const registryLimit = this.codes.includes("TOOMANYREQUESTS");
    const registryDenial = this.codes.includes("DENIED") || this.codes.includes("UNAUTHORIZED");
    this.retryable =
      githubLimit || registryLimit || (!registryDenial && transientStatuses.has(status));

    const now = Date.now();
    const reset = headers.get("x-ratelimit-reset") ?? "";
    const resetMs =
      githubLimit && digits.test(reset) ? Math.max(0, Number(reset) * 1_000 - now) : 0;
    // GitHub asks clients to wait at least a minute for secondary limits without headers.
    this.retryFloorMs = Math.max(
      retryAfterMs(retryAfter, now),
      resetMs,
      githubLimit && !exhausted && retryAfter === null ? 60_000 : 0,
    );
  }
}

function isTransient(error, depth = 0) {
  if (depth === 5 || !error) return false;
  if (error instanceof HttpError) return error.retryable;
  if (error instanceof TransientError) return true;
  if (error.name === "AbortError" || error.name === "TimeoutError") return true;
  if (networkCodes.has(error.code) || error.code?.startsWith?.("UND_ERR_")) return true;
  return (
    isTransient(error.cause, depth + 1) ||
    (error instanceof AggregateError &&
      error.errors.length > 0 &&
      error.errors.every((cause) => isTransient(cause, depth + 1)))
  );
}

export async function retry(
  operation,
  { deadline, attemptMs = 15_000, baseMs = 250, maxMs = 4_000 },
) {
  for (let attempt = 0; ; attempt += 1) {
    const remainingMs = deadline - performance.now();
    if (remainingMs <= 0) throw new Error("artifact acquisition deadline expired");
    const signal = AbortSignal.timeout(Math.min(attemptMs, Math.ceil(remainingMs)));
    try {
      return await operation(signal);
    } catch (error) {
      if (!isTransient(error)) throw error;
      const backoffMs = Math.random() * Math.min(maxMs, baseMs * 2 ** attempt);
      const waitMs = Math.ceil(Math.max(backoffMs, error.retryFloorMs ?? 0));
      if (waitMs >= deadline - performance.now()) {
        throw new Error(`${error.message}; retry would exceed the acquisition deadline`, {
          cause: error,
        });
      }
      await delay(waitMs);
    }
  }
}
