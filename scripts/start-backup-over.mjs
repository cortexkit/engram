#!/usr/bin/env node
// Look at an account's cloud backup, and delete it for good so that the person
// can turn on backup again. Only for a backup that nobody can open any more.
// CLOUD_PLANE_V3.md, "When nobody can open a backup any more", says what has to
// be proved first.
//
//   npm ci --prefix engram-worker --ignore-scripts
//   engram-worker/node_modules/.bin/wrangler login
//   node scripts/start-backup-over.mjs <account id>                            show the backup
//   node scripts/start-backup-over.mjs <account id> <first record> --execute   delete it
//
// It isn't deleted while a computer was here in the last 14 days, because that
// one can probably let the person in. If it can't, for example because it is broken,
// add --although-recent <device id> for each such computer.
//
// <first record> is the hash that the first form prints. The account refuses if
// it holds another backup by then. The connection is that of
// scripts/cleanup-control.mjs.

import { pathToFileURL } from "node:url";
import { main } from "./cleanup-control.mjs";

const USAGE =
  "usage: node scripts/start-backup-over.mjs <account id> [<first record> --execute [--although-recent <device id>]...]";
const DAY = 24 * 60 * 60 * 1000;
/** A computer that contacted the cloud this recently is probably still in use. */
const RECENT_DAYS = 14;
const LOOKS = 30;
const PAUSE_MS = 2000;

const at = (ms) => new Date(ms).toISOString();
/** The cloud keeps no older or other sign of a computer than these. */
const seen = (ms) => (ms === null ? "unknown" : at(ms));
const latest = (c) => Math.max(c.newest_backup_at_ms ?? 0, c.last_contact_at_ms ?? 0);
const count = (n) => (n === null ? "unknown (older format)" : n);
const STEPS = {
  objects: "deleting the stored objects",
  usage: "waiting until the account service has taken the last usage, 30 days at most",
  rows: "deleting the records",
  late_uploads: "waiting until no upload that was allowed before can arrive any more",
};

function print(found, recent, out) {
  out(`first record:   ${found.genesis}`);
  out(`began:          ${at(found.began_at_ms)} (by that computer's clock)`);
  out(`backups:        ${count(found.backups)}`);
  out(`sessions:       ${count(found.sessions)}`);
  out(`used bytes:     ${found.used_bytes}`);
  out(`computers:      ${found.computers.length}`);
  for (const computer of found.computers) {
    out(`  ${computer.device}`);
    out(`    newest backup:  ${seen(computer.newest_backup_at_ms)}`);
    out(`    last contact:   ${seen(computer.last_contact_at_ms)}`);
    if (latest(computer) === 0) {
      out("    Nobody can tell from this whether it is still in use. Ask the person.");
    }
  }
  for (const { device } of recent) {
    out(`CAREFUL: ${device} was here in the last ${RECENT_DAYS} days. It can probably still let the person in.`);
  }
}

function printRunning(found, account, out) {
  out(`The backup with the first record ${found.genesis} is being deleted.`);
  out(`Now: ${STEPS[found.step] ?? found.step}.`);
  if (found.late_uploads_until_ms !== null) {
    out(`A new backup can't be started before ${at(found.late_uploads_until_ms)}.`);
  }
  out(`Look again with: node scripts/start-backup-over.mjs ${account}`);
}

const isGone = (found) => !found.ok && found.code === "unknown_account";

/** Returns the exit code: 0 done or running, 1 refused, 2 wrong usage. */
export async function run(
  args,
  connect,
  out,
  { now = Date.now, pause = (ms) => new Promise((resolve) => setTimeout(resolve, ms)) } = {},
) {
  const execute = args.includes("--execute");
  const named = [];
  const others = [];
  for (let i = 0; i < args.length; i += 1) {
    if (args[i] === "--although-recent") named.push(args[(i += 1)] ?? "");
    else if (args[i] !== "--execute") others.push(args[i]);
  }
  const [account, genesis, ...rest] = others;
  if (
    named.some((device) => !/^[0-9a-f]{32}$/.test(device)) ||
    (named.length && !execute) ||
    !/^[0-9A-HJKMNP-TV-Z]{26}$/.test(account ?? "") ||
    rest.length ||
    (execute ? !/^[0-9a-f]{64}$/.test(genesis ?? "") : genesis !== undefined)
  ) {
    out(USAGE);
    return 2;
  }
  const control = await connect();
  const look = () => control.backup({ account_id: account });
  let found = await look();
  if (isGone(found)) {
    out("The cloud holds no backup of this account. A first one can be started.");
    return execute ? 1 : 0;
  }
  if (!found.ok) {
    out(`refused: ${found.code}`);
    if (found.late_uploads_until_ms) {
      out(`A computer deleted all backups. The cloud waits until ${at(found.late_uploads_until_ms)} for`);
      out("uploads that were allowed before. Run this again after that.");
    }
    return 1;
  }
  if (found.state === "running") {
    printRunning(found, account, out);
    return 0;
  }
  const recent = found.computers.filter((c) => latest(c) > now() - RECENT_DAYS * DAY);
  print(found, recent, out);
  if (!execute) {
    out(`Nothing changed. To delete all of this for good, run again with ${found.genesis} --execute.`);
    return 0;
  }
  const unnamed = recent.filter(({ device }) => !named.includes(device));
  if (unnamed.length) {
    out("Nothing was deleted. If a computer above can't let the person in any more, name it:");
    out(`  ${unnamed.map(({ device }) => `--although-recent ${device}`).join(" ")}`);
    return 1;
  }
  // The account compares the shown computers with those that it knows when it deletes.
  const started = await control.start_over({
    account_id: account,
    expected_genesis: genesis,
    shown: found.computers,
    although_recent: named,
  });
  if (!started.ok) {
    out(`refused: ${started.code}`);
    if (started.code === "computers_changed") {
      out(`Since this was printed, somebody used: ${started.computers.join(", ")}`);
    } else if (started.code === "computer_recent") {
      out(`Used in the last ${RECENT_DAYS} days: ${started.computers.join(", ")}`);
    }
    out("Nothing was deleted.");
    return 1;
  }
  found = started;
  for (let looks = 0; looks < LOOKS; looks += 1) {
    // Usage and late uploads take longer than anybody waits here.
    if (found.step === "usage" || (found.late_uploads_until_ms ?? 0) > now() + LOOKS * PAUSE_MS) break;
    await pause(PAUSE_MS);
    found = await look();
    if (isGone(found)) {
      out("Done. The backup is deleted, and a new one can be started.");
      return 0;
    }
    if (!found.ok || found.state !== "running") {
      out(`The deletion was started, but the account now answers: ${found.code ?? found.state}`);
      return 1;
    }
  }
  printRunning(found, account, out);
  return 0;
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  await main("start-backup-over", run, ["backup", "start_over"]);
}
