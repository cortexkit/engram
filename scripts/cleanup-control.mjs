#!/usr/bin/env node
// Look at an account's daily cleanup in the backup cloud, and lift a halt.
// See CLOUD_PLANE_V3.md, "When the sweep halts".
//
//   npm ci --prefix engram-worker --ignore-scripts
//   engram-worker/node_modules/.bin/wrangler login
//   node scripts/cleanup-control.mjs <account id>             show the account
//   node scripts/cleanup-control.mjs <account id> --execute   also lift the halt
//
// The call goes through a remote service binding (cleanup-control.wrangler.toml)
// under your own Wrangler login, so no secret is stored for it. If the login
// covers more than one Cloudflare account, name the Worker's account in
// CLOUDFLARE_ACCOUNT_ID.

import { createRequire } from "node:module";
import { fileURLToPath, pathToFileURL } from "node:url";

const USAGE = "usage: node scripts/cleanup-control.mjs <account id> [--execute]";

const at = (ms) => (ms === null ? "unknown" : new Date(ms).toISOString());
// These two are reported like a halt, but nothing is stopped: they end by
// themselves once their cause is gone.
const isHalt = (found) => found !== null && !["figures_mismatch", "not_completed"].includes(found.reason);
const problem = (found) =>
  found === null ? "no" : `${isHalt(found) ? "" : "no, but "}${found.reason}, since ${at(found.since_ms)}`;

function print(shown, out) {
  out(`halted:            ${problem(shown.cleanup_halted)}`);
  out(`used bytes:        ${shown.used_bytes} of ${shown.quota_bytes}`);
  out(`charged bytes:     ${shown.charged_bytes}`);
  out(`generations:       ${shown.generations}`);
  out(`containers:        ${shown.containers}`);
  out(`open claims:       ${shown.open_claims}`);
  out(`last completed:    ${shown.last_completed_ms === null ? "never" : at(shown.last_completed_ms)}`);
  out(`next due:          ${at(shown.next_due_ms)}`);
}

/** Returns the exit code: 0 done, 1 refused by the account, 2 wrong usage. */
export async function run(args, connect, out) {
  const execute = args.includes("--execute");
  const [account, ...rest] = args.filter((arg) => arg !== "--execute");
  if (!account || rest.length || !/^[0-9A-HJKMNP-TV-Z]{26}$/.test(account)) {
    out(USAGE);
    return 2;
  }
  const control = await connect();
  const shown = await control.show({ account_id: account });
  if (!shown.ok) {
    out(`refused: ${shown.code}`);
    return 1;
  }
  print(shown, out);
  const halted = shown.cleanup_halted;
  if (!isHalt(halted)) {
    out("The cleanup is not halted. Nothing to lift.");
    return 0;
  }
  if (!execute) {
    out("Nothing changed. Run again with --execute to lift the halt.");
    return 0;
  }
  // Lift only the halt printed above: if another one was stored meanwhile,
  // the account refuses.
  const resumed = await control.resume({
    account_id: account,
    expected_reason: halted.reason,
    expected_since_ms: halted.since_ms,
  });
  if (!resumed.ok) {
    out(`refused: ${resumed.code}`);
    if (resumed.cleanup_halted !== undefined) out(`stored now: ${problem(resumed.cleanup_halted)}`);
    return 1;
  }
  out(`Halt lifted. The next cleanup starts from the beginning at ${at(resumed.next_due_ms)}.`);
  return 0;
}

/** Runs a script's `run` with the methods it needs of the deployed service. */
export async function main(name, run, methods) {
  let proxy;
  const connect = async () => {
    const require = createRequire(new URL("../engram-worker/package.json", import.meta.url));
    proxy = await require("wrangler").getPlatformProxy({
      configPath: fileURLToPath(new URL("cleanup-control.wrangler.toml", import.meta.url)),
      persist: false,
    });
    const binding = proxy.env.CLEANUP_CONTROL;
    // Never return the binding itself from an async function: `await` would
    // ask it for `then`, and it takes any name for a method of the service.
    return Object.fromEntries(methods.map((method) => [method, (request) => binding[method](request)]));
  };
  try {
    process.exitCode = await run(process.argv.slice(2), connect, console.log);
  } catch (error) {
    console.error(`${name} failed: ${error?.message ?? error}`);
    process.exitCode = 1;
  } finally {
    await proxy?.dispose();
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  await main("cleanup-control", run, ["show", "resume"]);
}
