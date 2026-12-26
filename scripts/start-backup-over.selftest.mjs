#!/usr/bin/env node
// Runs start-backup-over.mjs against a stand-in service: it must print the
// backup first, delete nothing without --execute and the first record's hash,
// and say when the deletion is done or how to look again. Nothing here contacts
// Cloudflare.
import assert from "node:assert/strict";
import { run } from "./start-backup-over.mjs";

const ACCOUNT = "01JTESTACCT00000000000000N";
const GENESIS = "ab".repeat(32);
const NOW = 1793272860000;
const DAY = 24 * 60 * 60 * 1000;
const LONG_AGO = NOW - 90 * DAY;
const backup = (computer = {}) => ({
  ok: true, state: "present", genesis: GENESIS, began_at_ms: LONG_AGO - DAY,
  computers: [
    { device: "11".repeat(16), newest_backup_at_ms: LONG_AGO, last_contact_at_ms: null, ...computer },
    { device: "22".repeat(16), newest_backup_at_ms: null, last_contact_at_ms: LONG_AGO },
  ],
  backups: 3, sessions: 4, used_bytes: 12345,
});
const running = (step, late_uploads_until_ms = null) => ({
  ok: true, state: "running", genesis: GENESIS, step, late_uploads_until_ms,
});
const refusal = (code) => ({ ok: false, code });

/** `looks` are the answers to the calls of `backup`; the last one repeats. */
async function call(args, looks = [], started) {
  const calls = [];
  const lines = [];
  const service = {
    backup: async (request) => {
      calls.push(["backup", request]);
      return looks.length > 1 ? looks.shift() : looks[0];
    },
    start_over: async (request) => {
      assert.ok(lines.some((line) => line.includes("12345")), "the backup is printed first");
      calls.push(["start_over", request]);
      return started;
    },
  };
  const clock = { now: () => NOW, pause: async () => {} };
  const code = await run(args, async () => service, (line) => lines.push(line), clock);
  return { code, calls, text: lines.join("\n") };
}

const look = ["backup", { account_id: ACCOUNT }];
const deletion = (computer, although_recent = []) => [
  "start_over",
  { account_id: ACCOUNT, expected_genesis: GENESIS, shown: backup(computer).computers, although_recent },
];
const startOver = deletion();
const execute = [ACCOUNT, GENESIS, "--execute"];
const FIRST = "11".repeat(16);
const SECOND = "22".repeat(16);
const although = (device) => ["--although-recent", device];

for (const args of [
  [], ["short"], [ACCOUNT, "--execute"], [ACCOUNT, GENESIS], [ACCOUNT, "ab", "--execute"],
  [ACCOUNT, GENESIS.toUpperCase(), "--execute"], [...execute, "extra"], [ACCOUNT, "--force"],
  [ACCOUNT, ...although(FIRST)], [...execute, "--although-recent"], [...execute, ...although("1111")],
]) {
  const usage = await call(args);
  assert.deepEqual([usage.code, usage.calls], [2, []], `usage: ${args}`);
}

const looked = await call([ACCOUNT], [backup()]);
assert.deepEqual([looked.code, looked.calls], [0, [look]]);
for (const shown of [GENESIS, "1111", "2222", "backups:        3", "sessions:       4", "Nothing changed"]) {
  assert.ok(looked.text.includes(shown), shown);
}
assert.doesNotMatch(looked.text, /CAREFUL/);
for (const seen of [{ newest_backup_at_ms: NOW - DAY }, { last_contact_at_ms: NOW - DAY }]) {
  assert.match((await call([ACCOUNT], [backup(seen)])).text, /CAREFUL: 1111/);
  // A computer that was here lately stops the deletion until it is named.
  for (const args of [execute, [...execute, ...although(SECOND)]]) {
    const stopped = await call(args, [backup(seen)]);
    assert.deepEqual([stopped.code, stopped.calls], [1, [look]]);
    assert.match(stopped.text, /Nothing was deleted/);
    assert.ok(stopped.text.includes(`--although-recent ${FIRST}`));
    assert.ok(!stopped.text.includes(`--although-recent ${SECOND}`));
  }
  const named = await call([...execute, ...although(FIRST)], [backup(seen), refusal("unknown_account")], running("objects"));
  assert.deepEqual([named.code, named.calls], [0, [look, deletion(seen, [FIRST]), look]]);
}
// No known contact is not a long time without contact.
const unknown = (await call([ACCOUNT], [backup({ newest_backup_at_ms: null })])).text;
assert.match(unknown, /newest backup:  unknown\n    last contact:   unknown\n    Nobody can tell/);
assert.doesNotMatch(unknown, /never/);
assert.doesNotMatch(looked.text, /Nobody can tell/);
for (const code of ["computers_changed", "computer_recent"]) {
  const refused = await call(execute, [backup()], { ...refusal(code), computers: [FIRST] });
  assert.deepEqual([refused.code, refused.calls], [1, [look, startOver]]);
  assert.match(refused.text, new RegExp(`${code}\n.*${FIRST}\nNothing was deleted`));
}

const done = await call(execute, [backup(), running("rows"), refusal("unknown_account")], running("objects"));
assert.deepEqual([done.code, done.calls], [0, [look, startOver, look, look]]);
assert.match(done.text, /Done\./);

const later = NOW + DAY;
const waiting = await call(execute, [backup(), running("late_uploads", later)], running("objects"));
assert.deepEqual([waiting.code, waiting.calls], [0, [look, startOver, look]]);
assert.ok(waiting.text.includes(new Date(later).toISOString()));
assert.match(waiting.text, /Look again with/);
assert.doesNotMatch(waiting.text, /Done\./);

const slow = await call(execute, [backup(), running("objects")], running("objects"));
assert.equal(slow.code, 0);
assert.match(slow.text, /Look again with/);

const again = await call(execute, [running("usage")]);
assert.deepEqual([again.code, again.calls], [0, [look]]);
assert.match(again.text, /30 days/);

for (const code of ["account_deleted", "account_purging", "backup_wipe_running"]) {
  const refused = await call(execute, [refusal(code)]);
  assert.deepEqual([refused.code, refused.calls], [1, [look]]);
  assert.ok(refused.text.includes(`refused: ${code}`));
}
const wiped = await call(execute, [{ ...refusal("backup_wipe_running"), late_uploads_until_ms: later }]);
assert.deepEqual([wiped.code, wiped.calls], [1, [look]]);
assert.ok(wiped.text.includes(new Date(later).toISOString()));
const changed = await call(execute, [backup()], refusal("genesis_changed"));
assert.deepEqual([changed.code, changed.calls], [1, [look, startOver]]);
assert.match(changed.text, /genesis_changed\nNothing was deleted/);

const none = refusal("unknown_account");
assert.deepEqual([(await call([ACCOUNT], [none])).code, (await call(execute, [none])).code], [0, 1]);

console.log("selftest: usage=refused look=read-only execute=deleted-or-running refusals=reported");
