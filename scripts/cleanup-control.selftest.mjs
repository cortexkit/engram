#!/usr/bin/env node
// Runs cleanup-control.mjs against a stand-in service: it must print the
// account first, change nothing without --execute, and lift only the halt it
// printed. Nothing here contacts Cloudflare.
import assert from "node:assert/strict";
import { run } from "./cleanup-control.mjs";

const ACCOUNT = "01JTESTACCT00000000000000N";
const HALT = { reason: "set_corrupt", since_ms: 1793272860000 };
const shown = (cleanup_halted) => ({
  ok: true, cleanup_halted, used_bytes: 7, charged_bytes: 6, quota_bytes: 10, generations: 1,
  containers: 2, open_claims: 0, last_completed_ms: null, next_due_ms: 1793359260000,
});

async function call(args, show, resume) {
  const calls = [];
  const lines = [];
  const service = {
    show: async (request) => (calls.push(["show", request]), show),
    resume: async (request) => {
      assert.ok(lines.some((line) => line.includes("7 of 10")), "figures are printed first");
      calls.push(["resume", request]);
      return resume;
    },
  };
  const code = await run(args, async () => service, (line) => lines.push(line));
  return { code, calls, text: lines.join("\n") };
}

const show = ["show", { account_id: ACCOUNT }];
const resume = ["resume", {
  account_id: ACCOUNT, expected_reason: HALT.reason, expected_since_ms: HALT.since_ms,
}];

for (const args of [[], ["short"], [ACCOUNT, "extra"], [ACCOUNT, "--force"]]) {
  const usage = await call(args);
  assert.deepEqual([usage.code, usage.calls], [2, []], `usage: ${args}`);
}
const looked = await call([ACCOUNT], shown(HALT));
assert.deepEqual([looked.code, looked.calls], [0, [show]]);
assert.match(looked.text, /set_corrupt, since 2026-/);

const lifted = await call([ACCOUNT, "--execute"], shown(HALT), shown(null));
assert.deepEqual([lifted.code, lifted.calls], [0, [show, resume]]);
assert.match(lifted.text, /Halt lifted/);

const healthy = await call([ACCOUNT, "--execute"], shown(null));
assert.deepEqual([healthy.code, healthy.calls], [0, [show]]);

for (const reason of ["figures_mismatch", "not_completed"]) {
  const stuck = await call([ACCOUNT, "--execute"], shown({ reason, since_ms: null }));
  assert.deepEqual([stuck.code, stuck.calls], [0, [show]]);
  assert.match(stuck.text, new RegExp(`no, but ${reason}, since unknown`));
}

const refused = await call([ACCOUNT, "--execute"], { ok: false, code: "unknown_account" });
assert.deepEqual([refused.code, refused.calls], [1, [show]]);

const changed = { ok: false, code: "halt_mismatch", cleanup_halted: { reason: "other", since_ms: null } };
const raced = await call([ACCOUNT, "--execute"], shown(HALT), changed);
assert.equal(raced.code, 1);
assert.match(raced.text, /stored now: other, since unknown/);

console.log("selftest: usage=refused look=read-only execute=lifted healthy=untouched refusals=reported");
