// Runs `tauri build` with TAURI_SIGNING_PRIVATE_KEY_PASSWORD always defined.
// PowerShell cannot set an empty environment variable (assigning "" deletes it),
// and without the variable Tauri prompts for the password. Our key has none.
const { spawnSync } = require("child_process");

const env = { ...process.env };
if (env.TAURI_SIGNING_PRIVATE_KEY_PASSWORD === undefined) env.TAURI_SIGNING_PRIVATE_KEY_PASSWORD = "";

const r = spawnSync("npx tauri build", { cwd: process.argv[2] || process.cwd(), env, stdio: "inherit", shell: true });
process.exit(r.status ?? 1);
