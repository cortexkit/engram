// Stand-in for the account service's usage ingest, for the real-Worker suite.
//
// The engram Worker binds `USAGE_INGEST` to the service `cortexkit-account`,
// entrypoint `EngramUsageIngest`. The harness runs this worker under that
// name in the same `wrangler dev` process, so the binding resolves here.
//
// Ingest (any path outside /__stub/): answers each event the way the real
// `ingestUsageBatch` does -- `accepted` the first time a factId is seen,
// `duplicate` when it is seen again with the same quantity, `conflict` with a
// different quantity -- unless a scripted rule for the event's resource says
// otherwise. Every batch is recorded verbatim.
//
// Batch-level fields, answered like the real ledger:
// `meteredSince` must be a second-precision UTC instant or the whole batch is
// refused with 400; it is kept once per account and acknowledged as
// `recorded` (first value), `unchanged` (same value) or `refused` (different
// value), with the stored value. `watermarkThroughHour` must be an hour or the
// batch is refused; it is acknowledged as `applied` or `behind` (the stub
// already held a later hour), with the stored hour.
//
// Every rule and every piece of ledger state belongs to one account. Control
// bodies name it as `account` (its ULID, as batches carry it), and a rule set
// for one account never answers another account's batch. The suite runs many
// scenarios against one runtime, so a refusal scripted by one scenario and
// never cleared would otherwise refuse every later scenario's usage drain.
//
// Control (POST /__stub/<op>, reached through the engram test route):
//   rules    body {"<resource>": "duplicate" | "rejected" | "conflict" | "accepted",
//                  "meteredSince": "refused" | "absent",
//                  "watermark": "behind" | "ahead" | "absent"}
//            `refused` answers with stored REFUSED_SINCE; `absent` omits the
//            acknowledgement, as a ledger predating the field does; `behind`
//            answers with the hour sent plus one hour, `ahead` with the hour
//            sent plus AHEAD_HOURS. `emptyBatch`: `reject` simulates the
//            older ledger's 400 response for batches with no events.
//            `batchStatus`/`batchCode` refuse the whole batch with that status.
//            `credit` sets the credit returned by both ingest and creditState;
//            `creditReadError` overrides just the direct read response.
//            `creditSample` replays a recorded ingest body and creditState reply.
//   received returns every batch this account's events arrived in
//   reset    forgets this account's batches, rules and ledger

import { WorkerEntrypoint } from "cloudflare:workers";

const state = { batches: [], accountStates: [], backupStarts: new Map(), computerChecks: new Map(), creditReads: new Map(), rules: new Map(), ledger: new Map(), since: new Map(), resourceSince: new Map(), watermarks: new Map() };
const REGISTERED_RESOURCES = new Set([
  "r2_storage_byte_hours", "r2_class_a_ops", "r2_class_b_ops", "do_sql_rows_written",
  "do_sql_rows_read", "do_requests", "worker_requests", "egress_bytes",
  "stored_live_byte_hours", "uploaded_bytes", "restore_ops", "restored_bytes",
]);

function registered(accountId, resource) {
  return REGISTERED_RESOURCES.has(resource) && !rulesFor(accountId).unregistered?.includes(resource);
}

function rulesFor(accountId) {
  return state.rules.get(accountId) ?? {};
}

const INSTANT_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/;
const HOUR_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:00:00Z$/;
const REFUSED_SINCE = "2020-01-01T00:00:00Z";
const AHEAD_HOURS = 5;
const HOUR_MS = 60 * 60 * 1000;

function hourPlus(hour, hours) {
  return new Date(Date.parse(hour) + hours * HOUR_MS).toISOString().replace(".000Z", "Z");
}

function meteredSinceAck(accountId, sent) {
  const rule = rulesFor(accountId).meteredSince;
  if (rule === "absent") return undefined;
  if (rule === "refused") return { outcome: "refused", stored: REFUSED_SINCE };
  const stored = state.since.get(accountId);
  if (stored === undefined) {
    state.since.set(accountId, sent);
    return { outcome: "recorded", stored: sent };
  }
  return { outcome: stored === sent ? "unchanged" : "refused", stored };
}

function resourceSinceAck(accountId, resource, sent) {
  const rule = rulesFor(accountId).meteredSinceByResource?.[resource];
  if (rule === "absent") return undefined;
  if (rule === "refused") return { outcome: "refused", stored: REFUSED_SINCE };
  const key = `${accountId}:${resource}`;
  const stored = state.resourceSince.get(key);
  // Resource and service coverage have separate first-write-wins namespaces.
  // A resource cannot assert measurement before its service or in the future.
  if (sent < (state.since.get(accountId) ?? sent) || Date.parse(sent) > Date.now() + 300_000) {
    return { outcome: "refused", stored: stored ?? null };
  }
  if (stored !== undefined) return { outcome: stored === sent ? "unchanged" : "refused", stored };
  state.resourceSince.set(key, sent);
  return { outcome: "recorded", stored: sent, relabeledCompleteHours: rulesFor(accountId).relabeledCompleteHours ?? 0 };
}

function watermarkAck(accountId, sent) {
  const rule = rulesFor(accountId).watermark;
  if (rule === "absent") return undefined;
  if (rule === "behind") return { outcome: "behind", stored: hourPlus(sent, 1) };
  if (rule === "ahead") return { outcome: "behind", stored: hourPlus(sent, AHEAD_HOURS) };
  const stored = state.watermarks.get(accountId);
  if (stored !== undefined && stored > sent) return { outcome: "behind", stored };
  state.watermarks.set(accountId, sent);
  return { outcome: "applied", stored: sent };
}

function json(body, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json" },
  });
}

// The harness routes only this fixture path to the stub's default fetch. The
// actual erase and cleanup calls still use the named service bindings, not
// Engram's fetch handler.
async function eraseFixture(request, env, operation) {
  if (operation === "erase") {
    try {
      return json(await env.ERASE_ENGRAM.erase(await request.json()));
    } catch (error) {
      return json({ type: error.name, code: error.message }, 409);
    }
  }
  if (/^cleanup-(show|resume|backup|start_over)$/.test(operation)) {
    try {
      return json(await env.CLEANUP_CONTROL[operation.slice("cleanup-".length)](await request.json()));
    } catch (error) {
      return json({ type: error.name, code: error.message }, 409);
    }
  }
  if (operation === "bucket") {
    const { prefix } = await request.json();
    const { objects, truncated } = await env.ENGRAM_OBJECTS.list({ prefix });
    return json({ keys: objects.map((object) => object.key), truncated });
  }
  if (operation === "received") return control(operation, request);
  return json({ error: "not found" }, 404);
}

async function control(op, request) {
  const { account, ...body } = (await request.json().catch(() => ({}))) ?? {};
  if (typeof account !== "string" || !account) {
    return json({ error: "stub control needs the account it applies to" }, 400);
  }
  const owns = (batch) => batch.accountId === account;
  if (op === "rules") {
    state.rules.set(account, body);
    return json({ status: "set" });
  }
  if (op === "received") {
    return json({ batches: state.batches.filter(owns), accountStates: state.accountStates.filter((body) => JSON.parse(body).account === account), creditReads: state.creditReads.get(account) ?? 0, backupStarts: state.backupStarts.get(account) ?? [], computerChecks: state.computerChecks.get(account) ?? [] });
  }
  if (op === "ledger") {
    return json({
      meteredSince: state.since.get(account) ?? null,
      meteredSinceByResource: Object.fromEntries([...state.resourceSince].filter(([key]) => key.startsWith(`${account}:`)).map(([key, value]) => [key.slice(account.length + 1), value])),
      facts: Object.fromEntries([...state.ledger].filter(([key]) => key.startsWith(`${account}:`))),
    });
  }
  if (op === "reset") {
    state.batches = state.batches.filter((batch) => !owns(batch));
    state.accountStates = state.accountStates.filter((body) => JSON.parse(body).account !== account);
    state.backupStarts.delete(account);
    state.computerChecks.delete(account);
    state.creditReads.delete(account);
    state.rules.delete(account);
    for (const key of [...state.ledger.keys()]) {
      if (key.startsWith(`${account}:`)) state.ledger.delete(key);
    }
    state.since.delete(account);
    for (const key of [...state.resourceSince.keys()]) {
      if (key.startsWith(`${account}:`)) state.resourceSince.delete(key);
    }
    state.watermarks.delete(account);
    return json({ status: "reset" });
  }
  return json({ error: "unknown stub op" }, 400);
}

function outcomeFor(event) {
  const rule = rulesFor(event.accountId)[event.resource];
  const key = `${event.accountId}:${event.factId}`;
  if (rule === "rejected") {
    return { factId: event.factId, outcome: "rejected", reason: "stub_rejected" };
  }
  if (rule === "duplicate" || rule === "conflict" || rule === "accepted") {
    if (rule !== "conflict") state.ledger.set(key, event.quantity);
    return { factId: event.factId, outcome: rule };
  }
  const prior = state.ledger.get(key);
  if (prior === undefined) {
    state.ledger.set(key, event.quantity);
    return { factId: event.factId, outcome: "accepted" };
  }
  return { factId: event.factId, outcome: prior === event.quantity ? "duplicate" : "conflict" };
}

async function handle(request) {
  const url = new URL(request.url);
  if (url.pathname.startsWith("/__stub/")) {
    return control(url.pathname.slice("/__stub/".length), request);
  }
  const batch = await request.json();
  state.batches.push(batch);
  const rules = rulesFor(batch.accountId);
  if (Number.isInteger(rules.batchStatus) && rules.batchStatus !== 200) {
    return json({ error: "scripted batch refusal", code: rules.batchCode }, rules.batchStatus);
  }
  if (batch.schemaVersion !== "cortexkit-cloud-usage-fact/v1") {
    return json({ error: "unknown schemaVersion", code: "bad_request" }, 400);
  }
  if (!Array.isArray(batch.events) || batch.events.length > 500) {
    return json({ error: "bad batch size", code: "bad_request" }, 400);
  }
  if (batch.events.length === 0 && rules.emptyBatch === "reject") {
    return json({ error: "empty batch", code: "bad_request" }, 400);
  }
  const accountId = batch.accountId;
  if (typeof accountId !== "string" || !accountId ||
      batch.events.some((event) => event.accountId !== accountId)) {
    return json({ error: "accountId mismatch", code: "bad_request" }, 400);
  }
  if (batch.meteredSince !== undefined && !INSTANT_RE.test(batch.meteredSince)) {
    return json({ error: "malformed meteredSince", code: "bad_request" }, 400);
  }
  const starts = batch.meteredSinceByResource;
  if (starts !== undefined && (!starts || typeof starts !== "object" || Array.isArray(starts) ||
      Object.values(starts).some((sent) => typeof sent !== "string" || !INSTANT_RE.test(sent)))) {
    return json({ error: "malformed meteredSinceByResource", code: "bad_request" }, 400);
  }
  // Validate the entire batch before touching facts or either coverage namespace.
  // Telemetry above records attempted batches, not accepted ledger entries.
  if (batch.events.some((event) => !registered(accountId, event.resource)) ||
      Object.keys(starts ?? {}).some((resource) => !registered(accountId, resource))) {
    return json({ error: "unregistered resource", code: "bad_request" }, 400);
  }
  if (batch.watermarkThroughHour && !HOUR_RE.test(batch.watermarkThroughHour)) {
    return json({ error: "malformed watermark", code: "bad_request" }, 400);
  }
  if (rules.creditSample) return json(rules.creditSample.ingest);
  const reply = { outcomes: batch.events.map(outcomeFor) };
  if (rules.credit !== undefined) reply.credit = rules.credit;
  if (batch.watermarkThroughHour) {
    const allRejected = batch.events.length > 0 &&
      reply.outcomes.every(({ outcome }) => outcome === "rejected" || outcome === "conflict");
    const ack = allRejected
      ? { outcome: "not_applied", stored: state.watermarks.get(accountId) ?? null }
      : watermarkAck(accountId, batch.watermarkThroughHour);
    if (ack) reply.watermark = ack;
  }
  if (batch.meteredSince !== undefined) {
    const ack = meteredSinceAck(accountId, batch.meteredSince);
    if (ack) reply.meteredSince = ack;
  }
  if (starts !== undefined) {
    reply.meteredSinceByResource = {};
    for (const [resource, sent] of Object.entries(starts)) {
      const ack = resourceSinceAck(accountId, resource, sent);
      if (ack) reply.meteredSinceByResource[resource] = ack;
    }
  }
  return json(reply);
}

export class UsageIngestWithoutBackupStarted extends WorkerEntrypoint {
  async creditState(accountId) {
    if (typeof accountId !== "string" || !/^[0-9A-HJKMNP-TV-Z]{26}$/.test(accountId)) {
      return { ok: false, status: 400, code: "bad_request" };
    }
    state.creditReads.set(accountId, (state.creditReads.get(accountId) ?? 0) + 1);
    const delay = rulesFor(accountId).creditReadDelayMs;
    if (delay) await new Promise((resolve) => setTimeout(resolve, delay));
    const rules = rulesFor(accountId);
    if (rules.creditReadError) return { ok: false, ...rules.creditReadError };
    if (rules.creditSample) return rules.creditSample.creditState;
    if (rules.credit === undefined) return { ok: false, status: 409, code: "account_not_active" };
    return { ok: true, credit: rules.credit };
  }

  async accountState(body) {
    const refused = { ok: false, status: 400, code: "invalid_account_state" };
    if (typeof body !== "string") return refused;
    let record;
    try { record = JSON.parse(body); } catch { return refused; }
    const keys = (value, expected) => value && typeof value === "object" && !Array.isArray(value) &&
      Object.keys(value).sort().join(",") === [...expected].sort().join(",");
    const number = (value) => Number.isSafeInteger(value) && value >= 0;
    const generation = (value) => keys(value, ["number", "at_ms"]) && number(value.number) && number(value.at_ms);
    const { cleanup_halted: halted, ...rest } = record ?? {};
    if (!keys(rest, ["schema", "account", "at_ms", "used_bytes", "quota_bytes", "objects", "newest_generation", "devices"]) ||
        (halted !== undefined && (!keys(halted, ["reason", "since_ms"]) ||
          !/^[a-z_]{1,64}$/.test(halted.reason) || !number(halted.since_ms))) ||
        record.schema !== "engram-account-state/v1" || !/^[0-9A-HJKMNP-TV-Z]{26}$/.test(record.account) ||
        ![record.at_ms, record.used_bytes, record.quota_bytes].every(number) ||
        !keys(record.objects, ["live", "delete_pending", "claimed"]) || !Object.values(record.objects).every(number) ||
        (record.newest_generation !== null && !generation(record.newest_generation)) ||
        !Array.isArray(record.devices) || record.devices.length > 64 || record.devices.some((device) =>
          !keys(device, ["device_ref", "head_generation", "last_publish_ms"]) || !/^[0-9a-f]{32}$/.test(device.device_ref) ||
          !number(device.head_generation) || !number(device.last_publish_ms))) return refused;
    // Attempts are recorded even when refused, independently of accepted facts.
    state.accountStates.push(body);
    const rules = rulesFor(record.account);
    if (rules.stateDelayMs) await new Promise((resolve) => setTimeout(resolve, rules.stateDelayMs));
    if (rules.stateThrow) throw new Error("scripted accountState RPC failure");
    if (rules.stateStatus) return { ok: false, status: rules.stateStatus, code: rules.stateCode ?? "state_unavailable" };
    return { ok: true };
  }

  async fetch(request) {
    return handle(request);
  }
}

export class EngramUsageIngest extends UsageIngestWithoutBackupStarted {
  async computerCounts(accountId, keyId) {
    const ulid = (s) => typeof s === "string" && /^[0-7][0-9A-HJKMNP-TV-Z]{25}$/.test(s);
    if (!ulid(accountId) || !ulid(keyId)) return { ok: false, status: 400, code: "bad_request" };
    const calls = state.computerChecks.get(accountId) ?? [];
    calls.push(keyId);
    state.computerChecks.set(accountId, calls);
    const rule = rulesFor(accountId).computerCounts;
    if (!rule || rule.keyId !== keyId) return { ok: false, status: 400, code: "bad_request" };
    if (rule.delay) await new Promise((resolve) => setTimeout(resolve, rule.delay));
    if (rule.throw) throw new Error("scripted computerCounts failure");
    return rule.reply;
  }

  async backupStarted(accountId, genesisHash) {
    const calls = state.backupStarts.get(accountId) ?? [];
    const rules = rulesFor(accountId);
    const reply = rules.backupStartedReplies?.[calls.length] ?? { ok: true, known: false };
    calls.push({ args: [accountId, genesisHash], reply });
    state.backupStarts.set(accountId, calls);
    if (rules.backupStartedDelayMs) {
      await new Promise((resolve) => setTimeout(resolve, rules.backupStartedDelayMs));
    }
    return reply;
  }
}

export default {
  async fetch(request, env) {
    const path = new URL(request.url).pathname;
    if (env.ERASE_ENGRAM && path.startsWith("/__account-erase-test/")) {
      return eraseFixture(request, env, path.slice("/__account-erase-test/".length));
    }
    return new Response("usage ingest stub: reachable only through its entrypoint", {
      status: 404,
    });
  },
};
