// GitHub node-action ABI trampoline. It exists only because GitHub hands
// ACTIONS_RUNTIME_TOKEN/ACTIONS_RESULTS_URL exclusively to node and docker
// action steps, and docker actions cannot run on macOS or host Nix. All
// lifecycle, config, and workflow-file logic lives in the Rust binary.
import { spawnSync } from "node:child_process";
import { readdirSync } from "node:fs";

// STATE_main/STATE_binary are saved to GITHUB_STATE by action-start
// (src/action.rs, from current_exe); their presence marks the post phase.
const post = "STATE_main" in process.env;
// The imported closure ships exactly one program (dist.nix `shipped`,
// meta.mainProgram), so probe bin/ instead of hardcoding the binary name.
// This keeps the immutably pinned trampoline valid across binary renames
// and lets new action code drive an older, not-yet-republished artifact.
const findBinary = () => {
  const binDir = `${process.env["INPUT_DAEMON-PATH"]}/bin`;
  const entries = readdirSync(binDir);
  if (entries.length !== 1) {
    throw new Error(
      `expected exactly one program in ${binDir}, found: ${entries.join(", ") || "<none>"}`,
    );
  }
  return `${binDir}/${entries[0]}`;
};
const binary = post ? process.env.STATE_binary : findBinary();
const { status, error } = spawnSync(binary, [post ? "action-stop" : "action-start"], {
  stdio: "inherit",
});
if (error) throw error;
process.exit(status ?? 1);
