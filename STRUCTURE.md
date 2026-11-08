# Codebase Structure

A Cargo workspace of five crates. `ARCHITECTURE.md` explains how they connect.

```
engram/
├── engram-core/              pure logic, no I/O (the Worker builds it without `client`)
│   ├── src/                  envelope, control chain, catalogs, capture, manifest, restore,
│   │                         session/cut/agent-sync/device-stream wire formats
│   ├── src/cloud/            row model (AccountRows, MemRows), reclamation, sync, session lease
│   ├── src/commit/           pieced manifest index (pieced.rs), session formats (session_v2.rs)
│   ├── tests/it/             cross-module suites; tests/vectors/ golden vectors
│   └── examples/             probes and diagnostics (catalog_check, head_probe, manifest_probe, …)
├── engram-store/src/         local SQLite store: lib.rs (MIGRATIONS + EngramStore), retention.rs
├── engram-module/            ck-engram daemon
│   ├── src/main.rs           subc frame loop, manifest, management ops, scheduler, health
│   ├── src/cloud.rs          cloud HTTP client and publish driver
│   ├── src/session/          session writer, lease driver, renewal, read cache
│   ├── src/session_door.rs   participant streams; cut_ops.rs moves
│   ├── src/agent_sync.rs     identity log and records; device_streams.rs memory streams
│   ├── tests/it/             daemon E2E (cloud_v2.rs, skeleton_e2e.rs, operator_confirm_e2e.rs, …)
│   └── examples/             fleet_op (operator client for a live daemon) and read-only probes
├── engram-worker/            Cloudflare Worker + Durable Objects (wasm)
│   ├── src/lib.rs            edge router, credential table, body caps
│   ├── src/account_do.rs     account DO; dispatches through routes_v2.rs to *_routes.rs over rows_sql.rs
│   ├── src/session_do.rs     session DO (+ session_sql_state.rs)
│   ├── tests/it/             row, publish, reclamation, session and metering suites
│   ├── tests/real_worker_e2e.rs  scenarios against the real local Worker runtime
│   ├── METERING.md           usage metering and account-state snapshots
│   └── wrangler.toml         DO, R2 and service bindings, production switches
├── engram-worker-harness/    starts the local Worker runtime for real-cloud tests
├── scripts/                  stage-binary.sh, deploy-worker.sh, ci-tests.sh, train and checks
├── .cortexkit/WORKER.md      rules for delegated workers (the rest of .cortexkit/ is untracked)
├── .engram                   paths engram backs up for this repo that git does not hold
└── *.md                      design documents and contracts (top level)
```

`.cargo/config.toml` enables SQLite's `sqlite_dbpage` for PageDb capture and
defines the gates: `cargo gate` (tests with `--locked`), `cargo lint`
(workspace clippy over all targets), `cargo wasm` (worker clippy on
`wasm32-unknown-unknown`) and `cargo wincheck` (workspace clippy for Windows).
A core change can fail only on wasm. Real-cloud tests need the local Worker
runtime (`npm ci --prefix engram-worker`); they fail rather than skip without it
unless `ENGRAM_ALLOW_WORKER_RUNTIME_SKIP=1`. `.cortexkit/WORKER.md` says which
checks a worker runs and which the head runs after merge.

## Where to add new code

- **Crypto, wire formats, pure decisions**: `engram-core`. Anything the Worker
  must not compile goes behind the `client` feature. SQLite capture goes
  behind `capture-db`.
- **A capture mechanism**: add a `CaptureMechanism` variant in
  `engram-core/src/catalog.rs` and its arm in `staging.rs`. Database-backed
  mechanisms go in `capture_db.rs`.
- **A local table or column**: append a new entry to `MIGRATIONS` in
  `engram-store/src/lib.rs`. Never edit an existing migration. Add the access
  methods on `EngramStore`.
- **A management op**: add a `*_OP` constant and its dispatch in
  `engram-module/src/main.rs` and register it in `manifest()`. A destructive or
  secret-bearing op also gets an effect summary in `approval.rs` so it asks for
  operator confirmation.
- **A method on an internal service**: add it to that service's `METHODS` and
  its dispatch (`agent_sync.rs`, `session_door.rs` or `device_streams.rs`), and
  keep its refusals in the service's published set.
- **A cloud row read**: add the method to `AccountRows` in
  `engram-core/src/cloud/rows.rs` and implement it in both `MemRows` and
  `SqlRows` (`engram-worker/src/rows_sql.rs`). Keep it keyed or paged.
- **A cloud row decision**: put it in `engram-core/src/cloud/` as a function
  over `AccountRows` that returns `Effect`s. The worker route applies them in
  one transaction.
- **An account route**: add a `*_routes.rs` file and call it from
  `routes_v2.rs::dispatch`. In `engram-worker/src/lib.rs`, add the path to
  `classify_edge_route`, `account_route_credential_denial` and
  `account_route_content_length_limit`.
- **Tests**: put unit tests in an inline `mod tests` block in the file they
  test, and cross-module suites under the crate's `tests/it/`. Behaviour that
  depends on the real Worker runtime goes in
  `engram-worker/tests/real_worker_e2e.rs`, or in `engram-module/tests/it/`
  when it needs the daemon too.
