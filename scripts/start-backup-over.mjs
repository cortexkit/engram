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
// <first record> is the hash that the first form prints. The account refuses if
// it holds another backup by then. The connection is that of
// scripts/cleanup-control.mjs.

import { pathToFileURL } from "node:url";
import { main } from "./cleanup-control.mjs";

const USAGE = "usage: node scripts/start-backup-over.mjs <account id> [<first record> --execute]";
const DAY = 24 * 60 * 60 * 1000;
/** A computer that contacted the cloud this recently is probably still in use. */
const RECENT_DAYS = 14;
const LOOKS = 30;
const PAUSE_MS = 2000;

const at = (ms) => (ms === null ? "never" : new Date(ms).toISOString());
const count = (n) => (n === null ? "unknown (older format)" : n);
const STEPS = {
  objects: "deleting the stored objects",
  usage: "waiting until the account service has taken the last usage, 30 days at most",
  rows: "deleting the records",
  late_uploads: "waiting until no upload that was allowed before can arrive any more",
};

function print(found, out, now) {
  out(`first record:   ${found.genesis}`);
  out(`began:          ${at(found.began_at_ms)} (by that computer's clock)`);
  out(`backups:        ${count(found.backups)}`);
  out(`sessions:       ${count(found.sessions)}`);
  out(`used bytes:     ${found.used_bytes}`);
  out(`computers:      ${found.computers.length}`);
  for (const computer of found.computers) {
    out(`  ${computer.device}`);
    out(`    newest backup:  ${at(computer.newest_backup_at_ms)}`);
    out(`    last contact:   ${at(computer.last_contact_at_ms)}`);
  }
  const recent = found.computers.filter(
    (c) => Math.max(c.newest_backup_at_ms ?? 0, c.last_contact_at_ms ?? 0) > now - RECENT_DAYS * DAY,
  );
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
  const [account, genesis, ...rest] = args.filter((arg) => arg !== "--execute");
  if (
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
  print(found, out, now());
  if (!execute) {
    out(`Nothing changed. To delete all of this for good, run again with ${found.genesis} --execute.`);
    return 0;
  }
  const started = await control.start_over({ account_id: account, expected_genesis: genesis });
  if (!started.ok) {
    out(`refused: ${started.code}`);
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
