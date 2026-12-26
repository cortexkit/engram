# Codebase Structure

A Cargo workspace of five crates. `ARCHITECTURE.md` explains how they connect.

```
engram/
├── engram-core/              pure logic, no I/O (the Worker builds it without `client`)
│   ├── src/                  envelope, control chain, catalogs, capture, manifest, restore,
│   │                         session and cut wire formats
│   ├── src/cloud/            shared account rows (AccountRows, MemRows) and sync
│   │   └── v3/              sets, receipts, pure admission/retention/sweep decisions (Store, Effect)
│   ├── src/commit/           pieced manifest index (pieced.rs), session formats (session_v2.rs)
│   ├── tests/it/             cross-module suites; tests/vectors/ golden vectors
│   └── examples/             probes and diagnostics (catalog_check, head_probe, manifest_probe, …)
├── engram-store/src/         local SQLite store: lib.rs (MIGRATIONS + EngramStore), retention.rs
├── engram-module/            ck-engram daemon
│   ├── src/main.rs           subc frame loop, manifest, management ops, scheduler, health
│   ├── src/logging.rs        starts the log; the rules for log texts and fields
│   ├── doctor-manifest.json  generated list of what `ck doctor --issue` may publish of the log
│   ├── src/cloud.rs          cloud HTTP client and publish driver
│   ├── src/session/          session writer, lease driver, renewal, read cache
│   ├── src/session_door.rs   participant streams; cut_ops.rs and hub_cut_jobs/ move agents
│   ├── tests/it/             daemon E2E (cloud_v2.rs hosts v3 scenarios), session_v3_f1.rs,
│   │                         skeleton_e2e.rs, operator_confirm_e2e.rs, …
│   └── examples/             fleet_op (operator client for a live daemon) and read-only probes
├── engram-worker/            Cloudflare Worker + account Durable Object (wasm)
│   ├── src/lib.rs            edge router, credential table, body caps
│   ├── src/account_do.rs     account DO; routes_v2.rs dispatches shared account and v3 routes
│   ├── src/rows_sql.rs       shared account SQL rows and storage transaction boundary
│   ├── src/v3/              routes.rs registry; store.rs + set_store.rs SQL/BLOB adapters;
│   │                         publish.rs, settlement.rs, retention.rs, sweep.rs,
│   │                         leases.rs, sessions.rs, wipe.rs, retired_agent_sync.rs
│   ├── tests/it/             shared rows, SQLite adapter, usage metering and account state
│   ├── tests/v3_*.rs         publish, quota, retention, sweep, leases, sessions, wipe and purge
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
runtime (`npm ci --prefix engram-worker --ignore-scripts`); they fail rather than skip without it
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
  methods on `EngramStore`. After an undone update the previous released program
  uses the same database: if it can't live with the change, raise
  `RELEASE_STORE_FORMAT` below the list (a test checks this).
- **A management op**: add a `*_OP` constant and its dispatch in
  `engram-module/src/main.rs` and register it in `manifest()`. A destructive or
  secret-bearing op also gets an effect summary in `approval.rs` so it asks for
  operator confirmation.
- **A log line**: use `tracing` in every crate. The text is one plain sentence
  without a value in it; values go into fields. A field name that
  `cortexkit-doctor` knows (`code`, `elapsed_ms`, `n_pages`, `path`,
  `generation_ref`, …) is published by `ck doctor --issue`, so error texts and
  names go into `error` or `detail`, which it doesn't publish. Then run
  `scripts/check-doctor-manifest.sh --write`. Give a line that can repeat for as
  long as a fault lasts an `engram_store::LogLimit`. Clippy refuses `println!`
  and `eprintln!` outside tests, examples and the command line.
- **A method on the session door**: add it to `METHODS` and dispatch in
  `session_door.rs`, and keep its refusals in the door’s published set.
- **A cloud read**: shared account services use `AccountRows` in
  `engram-core/src/cloud/rows.rs`, implemented by `MemRows` and worker
  `SqlRows` (`engram-worker/src/rows_sql.rs`). V3 backup/session state uses
  `Store` in `engram-core/src/cloud/v3/store.rs` and worker `v3/store.rs`, with
  owner/version-keyed chunks in `v3/set_store.rs`. Every DO read must be keyed,
  paged or a bounded number of set chunks; no account-wide per-object scan.
- **A backup/session decision**: put pure decisions in
  `engram-core/src/cloud/v3/decide.rs` over `Store`, returning v3 `Effect`s.
  Worker `v3/` handlers load and apply them inside a storage transaction.
  Shared account services retain their `AccountRows`/`Effect` model.
- **An account route**: dispatch shared account handlers through
  `engram-worker/src/routes_v2.rs`. Register v3 routes in `v3/routes.rs`,
  including the exhaustive `reference_kind` classification, and dispatch to
  the owning `v3/` handler. Keep edge classification, credential and size
  tables in `engram-worker/src/lib.rs` consistent with the served routes.
- **Tests**: put unit tests in an inline `mod tests` block in the file they
  test, and cross-module suites under the crate's `tests/it/`. Behaviour that
  depends on the real Worker runtime goes in
  `engram-worker/tests/real_worker_e2e.rs` and the per-behavior
  `engram-worker/tests/v3_*.rs` integration tests, or in
  `engram-module/tests/it/` when it needs the daemon too.
