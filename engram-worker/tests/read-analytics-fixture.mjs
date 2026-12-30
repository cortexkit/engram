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
      const key = url.searchParams.get("key");
      if (req.method === "GET") {
        const object = await env.ENGRAM_OBJECTS.head(key);
        return object ? Response.json(object.customMetadata ?? {}) : new Response(null, { status: 404 });
      }
      const customMetadata = JSON.parse(req.headers.get("x-test-r2-custom-metadata") ?? "{}");
      await env.ENGRAM_OBJECTS.put(key, await req.arrayBuffer(), { customMetadata });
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
    let staleHead = req.headers.has("x-test-r2-stale-head");
    const unreadableMetadata = req.headers.has("x-test-r2-unreadable-metadata");
    if (staleHead || unreadableMetadata) {
      fakeEnv.ENGRAM_OBJECTS = new Proxy(env.ENGRAM_OBJECTS, {
        get(bucket, method) {
          if (method === "head" && staleHead) {
            return async () => {
              staleHead = false;
              return null;
            };
          }
          if (method === "get" && unreadableMetadata) {
            return async (...args) => {
              const object = await bucket.get(...args);
              return object && new Proxy(object, {
                get(target, property) {
                  // Fail the SDK's metadata read while leaving the actual R2
                  // response body available.
                  if (property === "customMetadata") {
                    return { get unavailable() { throw new Error("metadata unavailable"); } };
                  }
                  return Reflect.get(target, property, target);
                },
              });
            };
          }
          const value = Reflect.get(bucket, method, bucket);
          return typeof value === "function" && method !== "constructor" ? value.bind(bucket) : value;
        },
      });
    }
    return worker.prototype.fetch.call({ env: fakeEnv, ctx }, req);
  },
};
