import worker from "./entrypoint.mjs";
export { EngramAccountDo, AccountErase, CleanupControl } from "./entrypoint.mjs";

const points = [];

export default {
  scheduled(event, env, ctx) {
    return worker.prototype.scheduled.call({ env, ctx }, event);
  },
  async fetch(req, env, ctx) {
    const url = new URL(req.url);
    if (url.pathname === "/__read-analytics-test/points") return Response.json(points);
    if (url.pathname === "/__read-analytics-test/seed-object") {
      await env.ENGRAM_OBJECTS.put(url.searchParams.get("key"), await req.arrayBuffer());
      return new Response("seeded");
    }
    if (url.pathname === "/__read-analytics-test/count") {
      const account = url.searchParams.get("account");
      const stub = env.ENGRAM_ACCOUNT.get(env.ENGRAM_ACCOUNT.idFromName(account));
      return stub.fetch(new Request("https://do/meter-reads", req));
    }
    // workers-rs generates a WorkerEntrypoint class. Its handler takes the
    // env and context from the instance rather than positional arguments.
    const fakeEnv = {
      ...env,
      ENGRAM_READS: {
        writeDataPoint(point) {
          if (req.headers.has("x-test-fail-analytics")) throw new Error("analytics unavailable");
          points.push(point);
        },
      },
    };
    return worker.prototype.fetch.call({ env: fakeEnv, ctx }, req);
  },
};
