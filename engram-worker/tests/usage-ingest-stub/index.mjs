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
// Control (POST /__stub/<op>, reached through the engram test route):
//   rules    body {"<resource>": "duplicate" | "rejected" | "conflict" | "accepted",
//                  "meteredSince": "refused" | "absent",
//                  "watermark": "behind" | "ahead" | "absent"}
//            `refused` answers with stored REFUSED_SINCE; `absent` omits the
//            acknowledgement, as a ledger predating the field does; `behind`
//            answers with the hour sent plus one hour, `ahead` with the hour
//            sent plus AHEAD_HOURS. `emptyBatch`: `reject` simulates the
//            older ledger's 400 response for batches with no events.
//   received returns every batch received so far
//   reset    forgets batches, rules and the ledger

import { WorkerEntrypoint } from "cloudflare:workers";

const state = { batches: [], rules: {}, ledger: new Map(), since: new Map(), watermarks: new Map() };

const INSTANT_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/;
const HOUR_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:00:00Z$/;
const REFUSED_SINCE = "2020-01-01T00:00:00Z";
const AHEAD_HOURS = 5;
const HOUR_MS = 60 * 60 * 1000;

function hourPlus(hour, hours) {
  return new Date(Date.parse(hour) + hours * HOUR_MS).toISOString().replace(".000Z", "Z");
}

function meteredSinceAck(accountId, sent) {
  const rule = state.rules.meteredSince;
  if (rule === "absent") return undefined;
  if (rule === "refused") return { outcome: "refused", stored: REFUSED_SINCE };
  const stored = state.since.get(accountId);
  if (stored === undefined) {
    state.since.set(accountId, sent);
    return { outcome: "recorded", stored: sent };
  }
  return { outcome: stored === sent ? "unchanged" : "refused", stored };
}

function watermarkAck(accountId, sent) {
  const rule = state.rules.watermark;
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

async function control(op, request) {
  const body = await request.json().catch(() => ({}));
  if (op === "rules") {
    state.rules = body ?? {};
    return json({ status: "set" });
  }
  if (op === "received") {
    return json({ batches: state.batches });
  }
  if (op === "reset") {
    state.batches = [];
    state.rules = {};
    state.ledger = new Map();
    state.since = new Map();
    state.watermarks = new Map();
    return json({ status: "reset" });
  }
  return json({ error: "unknown stub op" }, 400);
}

function outcomeFor(event) {
  const rule = state.rules[event.resource];
  if (rule === "rejected") {
    return { factId: event.factId, outcome: "rejected", reason: "stub_rejected" };
  }
  if (rule === "duplicate" || rule === "conflict" || rule === "accepted") {
    if (rule !== "conflict") state.ledger.set(event.factId, event.quantity);
    return { factId: event.factId, outcome: rule };
  }
  const prior = state.ledger.get(event.factId);
  if (prior === undefined) {
    state.ledger.set(event.factId, event.quantity);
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
  if (Number.isInteger(state.rules.batchStatus) && state.rules.batchStatus !== 200) {
    return json({ error: "scripted batch refusal", code: state.rules.batchCode }, state.rules.batchStatus);
  }
  if (batch.schemaVersion !== "cortexkit-cloud-usage-fact/v1") {
    return json({ error: "unknown schemaVersion", code: "bad_request" }, 400);
  }
  if (!Array.isArray(batch.events) || batch.events.length > 500) {
    return json({ error: "bad batch size", code: "bad_request" }, 400);
  }
  if (batch.events.length === 0 && state.rules.emptyBatch === "reject") {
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
  if (batch.watermarkThroughHour && !HOUR_RE.test(batch.watermarkThroughHour)) {
    return json({ error: "malformed watermark", code: "bad_request" }, 400);
  }
  const reply = { outcomes: batch.events.map(outcomeFor) };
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
  return json(reply);
}

export class EngramUsageIngest extends WorkerEntrypoint {
  async fetch(request) {
    return handle(request);
  }
}

export default {
  async fetch() {
    return new Response("usage ingest stub: reachable only through its entrypoint", {
      status: 404,
    });
  },
};
