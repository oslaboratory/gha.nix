// Prune nix.conf settings the job's Nix rejects.
//
// Covenant-bound: one hand-authored file, zero npm dependencies, no
// TypeScript, no build step -- node builtins only, on the node >= 20 that
// every fleet image ships.
//
// The installer writes vendor-specific settings (build-provenance-tags,
// ...) into the system Nix config; vanilla Nix then warns on EVERY
// invocation, polluting every job log. Ask the running Nix which settings
// it rejects and drop exactly those, from whichever config file actually
// carries them (the installer splits across nix.conf / nix.custom.conf),
// so this hardcodes neither a vendor's setting list nor a file layout.

import { spawnSync } from "node:child_process";

const fatal = (msg) => {
  console.error(msg);
  process.exit(1);
};

const [major] = process.versions.node.split(".").map(Number);
if (major < 20) {
  fatal(`prune.mjs needs node >= 20, found ${process.versions.node}`);
}

const { PROBE_WITH, HOME } = process.env;
if (!HOME) fatal("missing required environment variable HOME");

// Ask one libnix-backed command which settings it rejects. Probe failures stay
// ignored, matching the old `... 2>&1 >/dev/null || true`; only its warnings
// are relevant here.
const probeUnknown = (cmd, args) => {
  const probe = spawnSync(cmd, args, { encoding: "utf8" });
  const found = new Set();
  for (const match of (probe.stderr ?? "").matchAll(/unknown setting '([^']*)'/gu)) {
    found.add(match[1]);
  }
  return [...found].toSorted();
};

// Enumerate once: repeated `find` plus per-setting reads dominated the cheap
// installed-Nix cleanup when an installer emitted several warnings.
const find = spawnSync(
  "sudo",
  ["find", "/etc/nix", `${HOME}/.config/nix`, "-maxdepth", "1", "-name", "*.conf"],
  { encoding: "utf8" },
);
const confFiles = (find.stdout ?? "").split("\n").filter(Boolean);

// Read and rewrite each root-owned config once per warning batch, not once per
// setting. BSD sed portability is why this remains sudo cat/tee.
const dropSettings = (settings) => {
  const assignments = settings.map((setting) => {
    const quoted = setting.replaceAll(/[.*+?^${}()|[\]\\]/gu, "\\$&");
    return [setting, new RegExp(`^\\s*${quoted}\\s*=`, "u")];
  });
  const removed = new Set();

  for (const conf of confFiles) {
    const read = spawnSync("sudo", ["cat", conf], { encoding: "utf8" });
    if (read.status !== 0) continue;
    const lines = read.stdout.split("\n");
    const kept = lines.filter((line) => {
      for (const [setting, assignment] of assignments) {
        if (assignment.test(line)) {
          removed.add(setting);
          return false;
        }
      }
      return true;
    });
    if (kept.length === lines.length) continue;
    const write = spawnSync("sudo", ["tee", conf], {
      input: kept.join("\n"),
      stdio: ["pipe", "ignore", "inherit"],
    });
    if (write.status !== 0) fatal(`failed to rewrite ${conf}`);
  }
  return removed;
};

const failUnknown = (source, settings) => {
  console.log(`::error::${source} reports unknown settings absent from writable nix.conf files:`);
  console.log(settings.join("\n"));
  spawnSync("sudo", ["grep", "-rn", "--", settings[0], "/etc/nix", `${HOME}/.config/nix`], {
    stdio: ["ignore", "inherit", "ignore"],
  });
  process.exit(1);
};

const pruneReported = (source, settings) => {
  if (settings.length === 0) return;
  const removed = dropSettings(settings);
  const missing = settings.filter((setting) => !removed.has(setting));
  if (missing.length > 0) failUnknown(source, missing);
};

// Installed Nix is cheap to rerun, so retain bounded passes in case removing a
// malformed setting exposes another warning batch.
let systemUnknown = [];
for (let pass = 0; pass < 5; pass++) {
  systemUnknown = probeUnknown("nix", ["--version"]);
  if (systemUnknown.length === 0) break;
  pruneReported("nix", systemUnknown);
}
if (systemUnknown.length > 0) {
  systemUnknown = probeUnknown("nix", ["--version"]);
  if (systemUnknown.length > 0) failUnknown("nix", systemUnknown);
}

// A caller-supplied probe may realize a full devshell and cost tens of seconds.
// libstore reports every unknown key at initialization, so run it once after
// installed-Nix cleanup and prove each reported assignment was actually removed.
const customProbe = PROBE_WITH?.match(/\S+/gu);
if (customProbe?.length) {
  const [cmd, ...args] = customProbe;
  pruneReported(cmd, probeUnknown(cmd, args));
}
