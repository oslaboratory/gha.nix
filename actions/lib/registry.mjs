import { createHash, randomUUID } from "node:crypto";
import { createWriteStream, renameSync, rmSync } from "node:fs";
import { join } from "node:path";
import { Transform } from "node:stream";
import { pipeline } from "node:stream/promises";
import { authRejected, checkResponse, fetchMetadata, parseJson } from "./http.mjs";
import { closureArchiveName } from "./nix-closure.mjs";
import { retry } from "./retry.mjs";

export const registry = "ghcr.io";

export async function pullCredentials(name, env, githubToken, deadline) {
  const url = new URL(`https://${registry}/token`);
  url.search = new URLSearchParams({
    service: registry,
    scope: `repository:${name}:pull`,
  }).toString();
  const label = "GHCR pull token endpoint";
  const request = async (basic) => {
    const bytes = await fetchMetadata(
      url,
      basic ? { Authorization: `Basic ${basic}` } : {},
      label,
      "registry",
      deadline,
    );
    const token = parseJson(bytes, label)?.token;
    if (typeof token !== "string" || !token.trim()) throw new Error("GHCR returned no pull token");
    return { token, basic };
  };
  if (env.GITHUB_ACTOR && githubToken) {
    const basic = Buffer.from(`${env.GITHUB_ACTOR}:${githubToken}`).toString("base64");
    try {
      return await request(basic);
    } catch (error) {
      if (!authRejected(error, [401, 403])) throw error;
    }
  }
  return request();
}

export function readManifest(base, token, ref, mediaType, expectedDigest, deadline) {
  return fetchMetadata(
    `${base}/manifests/${ref}`,
    {
      Authorization: `Bearer ${token}`,
      Accept: mediaType,
    },
    "GHCR manifest",
    "registry",
    deadline,
  ).then((bytes) => {
    if (
      expectedDigest &&
      `sha256:${createHash("sha256").update(bytes).digest("hex")}` !== expectedDigest
    ) {
      throw new Error("GHCR manifest bytes do not match the expected digest");
    }
    const manifest = parseJson(bytes, "GHCR manifest");
    if (manifest?.schemaVersion !== 2 || manifest.mediaType !== mediaType)
      throw new Error("invalid OCI manifest schema");
    return manifest;
  });
}

const redirects = new Set([301, 302, 303, 307, 308]);
async function fetchBlob(url, token, signal) {
  for (let hop = 0; hop <= 5; hop += 1) {
    const response = await fetch(url, {
      headers: {
        Accept: "application/octet-stream",
        ...(hop === 0 ? { Authorization: `Bearer ${token}` } : {}),
      },
      redirect: "manual",
      signal,
    });
    if (!redirects.has(response.status))
      return checkResponse(response, "GHCR closure download", "registry");
    await response.body?.cancel();
    const location = response.headers.get("location");
    if (!location) throw new Error("closure download redirect is missing a location");
    url = new URL(location, url);
    if (url.protocol !== "https:" || url.username || url.password)
      throw new Error("closure download redirect must use HTTPS without credentials");
  }
  throw new Error("too many closure download redirects");
}

export async function downloadClosure(base, token, layer, work, deadline) {
  await retry(
    async (signal) => {
      const response = await fetchBlob(`${base}/blobs/${layer.digest}`, token, signal);
      if (!response.body) throw new Error("GHCR closure download returned no body");
      const tmp = join(work, `closure-${randomUUID()}.part`);
      const hash = createHash("sha256");
      let remaining = layer.size;
      let mismatch;
      const verify = new Transform({
        transform(chunk, _encoding, callback) {
          remaining -= chunk.length;
          if (remaining < 0) {
            mismatch = new Error("closure download exceeded the signed OCI layer size");
            callback(mismatch);
            return;
          }
          hash.update(chunk);
          callback(null, chunk);
        },
      });
      try {
        await pipeline(
          response.body,
          verify,
          createWriteStream(tmp, { flags: "wx", mode: 0o600 }),
          { signal },
        );
        if (remaining !== 0 || `sha256:${hash.digest("hex")}` !== layer.digest) {
          throw new Error("closure download size or digest differs from the signed OCI descriptor");
        }
        signal.throwIfAborted();
        renameSync(tmp, join(work, closureArchiveName));
      } catch (error) {
        throw mismatch ?? error;
      } finally {
        rmSync(tmp, { force: true });
      }
    },
    { deadline, attemptMs: 45_000 },
  );
}
