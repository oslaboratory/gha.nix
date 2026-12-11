import { HttpError, retry } from "./retry.mjs";

export function parseJson(bytes, label) {
  try {
    return JSON.parse(bytes);
  } catch (error) {
    if (!(error instanceof SyntaxError)) throw error;
    throw new Error(`${label} returned invalid JSON`, { cause: error });
  }
}

async function readBytes(response, limit) {
  if (!response.body) return Buffer.alloc(0);
  const chunks = [];
  let size = 0;
  for await (const chunk of response.body) {
    size += chunk.byteLength;
    if (size > limit) throw new Error("HTTP metadata response exceeded its size limit");
    chunks.push(chunk);
  }
  return Buffer.concat(chunks, size);
}

export async function checkResponse(response, label, service) {
  if (response.ok) return response;
  const body = await readBytes(response, 64 * 1024);
  throw new HttpError(label, response, body.toString("utf8"), service);
}

export function fetchMetadata(url, headers, label, service, deadline) {
  return retry(
    async (signal) => {
      const response = await fetch(url, { headers, redirect: "error", signal });
      await checkResponse(response, label, service);
      // The OCI Distribution Specification requires support for 4 MiB manifests.
      return readBytes(response, 4 * 1024 * 1024);
    },
    { deadline },
  );
}

export function authRejected(error, statuses) {
  return error instanceof HttpError && !error.retryable && statuses.includes(error.status);
}
