// Load the worker-build snapshot named by the first config argument into one
// Miniflare runtime. Unlike `wrangler dev`,
// this has no HTTP forwarding proxy and therefore no proxy-to-worker socket pool.
const { unstable_getMiniflareWorkerOptions } = require("wrangler");
const { Miniflare, convertV4MiniflareOptions, Log, LogLevel } = require("miniflare");
const path = require("node:path");
const fs = require("node:fs");

async function main() {
  const [config, stubConfig, persistence, port, inspectorPort, bindings] = process.argv.slice(2);
  const resolveWorker = (file, rollbackBuild) => {
    const { workerOptions, main, externalWorkers } = unstable_getMiniflareWorkerOptions(file);
    if (externalWorkers.length !== 0) throw new Error("Unexpected external workers in local runtime");
    // Miniflare 5 requires an explicit module manifest, not V4 discovery rules.
    // worker-build emits a shim importing index.js and its adjacent Wasm binary.
    const root = rollbackBuild ?? (file === config ? path.dirname(file) : path.dirname(main));
    const entrypoint = rollbackBuild ? path.join(rollbackBuild, "worker/shim.mjs") : main;
    const modules = [{ type: "ESModule", path: entrypoint }];
    const collect = (directory) => {
      for (const entry of fs.readdirSync(directory, { withFileTypes: true })) {
        const filename = path.join(directory, entry.name);
        if (entry.isDirectory()) collect(filename);
        else if (filename !== entrypoint) {
          const type = /\.(mjs|js)$/.test(filename) ? "ESModule"
            : filename.endsWith(".wasm") ? "CompiledWasm" : undefined;
          if (type) modules.push({ type, path: filename });
        }
      }
    };
    collect(file === config && !rollbackBuild ? path.join(root, "build") : root);
    delete workerOptions.modulesRules;
    return { ...workerOptions, modulesRoot: root, modules };
  };
  const rollbackBuild = fs.existsSync(path.join(persistence, "account-erase-test-rollback"))
    ? process.env.ENGRAM_TEST_ROLLBACK_WORKER_BUILD : undefined;
  const worker = resolveWorker(config, rollbackBuild);
  worker.name = "engram-worker";
  worker.bindings = { ...worker.bindings, ...JSON.parse(bindings) };
  if (!rollbackBuild && fs.existsSync(path.join(persistence, "read-analytics-test"))) {
    // Workerd does not provide a locally queryable Analytics Engine dataset.
    // Use an in-isolate sink to observe the real edge's binding calls.
    worker.modules = [{
      type: "ESModule",
      path: path.join(worker.modulesRoot, "read-analytics-fixture.mjs"),
      contents: fs.readFileSync(path.join(__dirname, "read-analytics-fixture.mjs"), "utf8"),
    }, ...worker.modules];
  }
  // ENGRAM_PRODUCT_METERS is the deploy-ordering switch for the product
  // meters. A scenario stops the runtime, writes `product-meters-enabled`
  // into the persistence directory and restarts it, so the same persisted
  // account, with objects it stored while the switch was off, is served first
  // without and then with product meters. That tests activation on an
  // existing account the way a production deploy does it. The Rust code has
  // no test-only way to turn the meters on, so this binding is the only way.
  // wrangler.toml turns the switch on for production, so the value inherited
  // from it is removed here: every runtime starts with the meters off unless
  // its scenario asked for them.
  delete worker.bindings.ENGRAM_PRODUCT_METERS;
  if (process.env.ENGRAM_MEASURE_CHATS_PRODUCT_METERS === "1" ||
      fs.existsSync(path.join(persistence, "product-meters-enabled"))) {
    worker.bindings.ENGRAM_PRODUCT_METERS = "1";
  }
  // Exercise deployment ordering with the actual binding, not a Rust test override.
  delete worker.bindings.ENGRAM_ACCOUNT_STATE;
  if (fs.existsSync(path.join(persistence, "account-state-enabled"))) {
    worker.bindings.ENGRAM_ACCOUNT_STATE = "1";
  }
  delete worker.bindings.ENGRAM_REPORT_CLEANUP_HALT;
  if (fs.existsSync(path.join(persistence, "cleanup-halt-reported"))) {
    worker.bindings.ENGRAM_REPORT_CLEANUP_HALT = "1";
  }
  // Let a scenario enroll before enforcing attestation, then restart the same
  // account under the production binding to exercise ordinary device traffic.
  if (fs.existsSync(path.join(persistence, "attestation-enforced"))) {
    worker.bindings.ENGRAM_ENFORCE_ATTESTATION = "1";
  }
  // A release that lost the setting.
  if (fs.existsSync(path.join(persistence, "attestation-setting-missing"))) {
    delete worker.bindings.ENGRAM_ENFORCE_ATTESTATION;
  }
  delete worker.bindings.ENGRAM_RESTORE_PREVIEW;
  if (fs.existsSync(path.join(persistence, "restore-preview-enabled"))) {
    worker.bindings.ENGRAM_RESTORE_PREVIEW = "1";
  }
  if (fs.existsSync(path.join(persistence, "restore-token-required"))) {
    worker.bindings.ENGRAM_TEST_RESTORE_TOKEN_REQUIRED = "1";
  }
  const stub = resolveWorker(stubConfig);
  stub.name = "cortexkit-account";
  if (fs.existsSync(path.join(persistence, "usage-ingest-without-backup-started"))) {
    worker.serviceBindings.USAGE_INGEST = {
      name: stub.name,
      entrypoint: "UsageIngestWithoutBackupStarted",
    };
  }
  if (fs.existsSync(path.join(persistence, "usage-ingest-without-computer-counts"))) {
    worker.serviceBindings.USAGE_INGEST = {
      name: stub.name,
      entrypoint: "UsageIngestWithoutBackupStarted",
    };
  }
  if (fs.existsSync(path.join(persistence, "account-erase-test"))) {
    stub.routes = ["*/__account-erase-test/*"];
    stub.serviceBindings = {
      ...stub.serviceBindings,
      ERASE_ENGRAM: { name: worker.name, entrypoint: "AccountErase" },
      CLEANUP_CONTROL: { name: worker.name, entrypoint: "CleanupControl" },
    };
    stub.r2Buckets = worker.r2Buckets;
    // The test starts with an empty erase list, then enables all accounts on restart.
    worker.bindings.ENGRAM_ACCOUNT_ERASE = fs.existsSync(path.join(persistence, "account-erase-enabled"))
      ? "1"
      : "listed";
  }
  const runtime = new Miniflare(convertV4MiniflareOptions({
    host: "127.0.0.1",
    port: Number(port),
    inspectorPort: Number(inspectorPort),
    resourcePersistencePath: path.join(persistence, "v3"),
    log: new Log(LogLevel.DEBUG),
    verbose: true,
    // SQLite fixtures locate Durable Objects by account name using the
    // __miniflare_do_name table; enable its creation as Wrangler dev does.
    unsafeInspectDurableObjects: true,
    workers: [worker, stub],
  }));
  const stop = async () => { await runtime.dispose(); process.exit(0); };
  process.on("SIGTERM", stop);
  process.on("SIGINT", stop);
  console.log(`Direct Miniflare runtime ready: ${await runtime.ready}`);
}
main().catch((error) => { console.error(error); process.exit(1); });
