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
// Control (POST /__stub/<op>, reached through the engram test route):
//   rules    body {"<resource>": "duplicate" | "rejected" | "conflict" | "accepted"}
//   received returns every batch received so far
//   reset    forgets batches, rules and the ledger

import { WorkerEntrypoint } from "cloudflare:workers";

const state = { batches: [], rules: {}, ledger: new Map() };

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
  if (batch.schemaVersion !== "cortexkit-cloud-usage-fact/v1") {
    return json({ error: "unknown schemaVersion", code: "bad_request" }, 400);
  }
  if (!Array.isArray(batch.events) || batch.events.length === 0 || batch.events.length > 500) {
    return json({ error: "bad batch size", code: "bad_request" }, 400);
  }
  return json({ outcomes: batch.events.map(outcomeFor) });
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
