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

// Settings unknown to any nix that will read the config in this job. The
// installed nix and the one a devshell pins can disagree, and a setting
// only the latter rejects still warns on every step. Only stderr is
// inspected -- the warnings land there -- and probe failures are ignored,
// matching the old `... 2>&1 >/dev/null || true`.
const unknownSettings = () => {
  const probes = [["nix", ["--version"]]];
  if (PROBE_WITH) {
    const [cmd, ...args] = PROBE_WITH.match(/\S+/gu) ?? [];
    probes.push([cmd, args]);
  }
  const found = new Set();
  for (const [cmd, args] of probes) {
    const probe = spawnSync(cmd, args, { encoding: "utf8" });
    for (const m of (probe.stderr ?? "").matchAll(/unknown setting '([^']*)'/gu)) {
      found.add(m[1]);
    }
  }
  return [...found].toSorted();
};

// Every candidate config is searched because the installer splits settings
// across nix.conf and nix.custom.conf. Through sudo: /etc/nix contents are
// root-written; a missing ~/.config/nix only costs a discarded stderr line.
const confFiles = () => {
  const find = spawnSync(
    "sudo",
    ["find", "/etc/nix", `${HOME}/.config/nix`, "-maxdepth", "1", "-name", "*.conf"],
    { encoding: "utf8" },
  );
  return (find.stdout ?? "").split("\n").filter(Boolean);
};

// Read-modify-write through `sudo cat` / `sudo tee`, never an in-place
// stream edit: the files are root-owned, and BSD sed on macOS runners
// requires an argument to -i, so a GNU-style `sed -i` silently no-ops
// there (the bash predecessor used `perl -ni` for the same reason).
const dropSetting = (conf, setting) => {
  const read = spawnSync("sudo", ["cat", conf], { encoding: "utf8" });
  if (read.status !== 0) return;
  const quoted = setting.replaceAll(/[.*+?^${}()|[\]\\]/gu, "\\$&");
  const assignment = new RegExp(`^\\s*${quoted}\\s*=`, "u");
  const lines = read.stdout.split("\n");
  const kept = lines.filter((line) => !assignment.test(line));
  if (kept.length === lines.length) return;
  const write = spawnSync("sudo", ["tee", conf], {
    input: kept.join("\n"),
    stdio: ["pipe", "ignore", "inherit"],
  });
  if (write.status !== 0) fatal(`failed to rewrite ${conf}`);
};

// Bounded passes: dropping one setting can surface the next warning batch.
for (let pass = 0; pass < 5; pass++) {
  const unknown = unknownSettings();
  if (unknown.length === 0) break;
  for (const setting of unknown) {
    for (const conf of confFiles()) dropSetting(conf, setting);
  }
}

// Fail loudly rather than ship a log full of warnings again.
const remaining = unknownSettings();
if (remaining.length > 0) {
  console.log("::error::nix still reports unknown settings after pruning:");
  console.log(remaining.join("\n"));
  spawnSync("sudo", ["grep", "-rn", remaining[0], "/etc/nix", `${HOME}/.config/nix`], {
    stdio: ["ignore", "inherit", "ignore"],
  });
  process.exit(1);
}
