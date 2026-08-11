// GitHub node-action ABI trampoline. It exists only because GitHub hands
// ACTIONS_RUNTIME_TOKEN/ACTIONS_RESULTS_URL exclusively to node and docker
// action steps, and docker actions cannot run on macOS or host Nix. All
// lifecycle, config, and workflow-file logic lives in the Rust binary.
import { spawnSync } from "node:child_process";

const post = "STATE_main" in process.env;
const binary = post
  ? process.env.STATE_binary
  : `${process.env["INPUT_DAEMON-PATH"]}/bin/gha-cache`;
const { status, error } = spawnSync(binary, [post ? "action-stop" : "action-start"], {
  stdio: "inherit",
});
if (error) throw error;
process.exit(status ?? 1);
