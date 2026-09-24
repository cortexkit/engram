# Codebase Structure

A Cargo workspace of five crates. See `ARCHITECTURE.md` for what each piece
does and how the pieces connect.

```
engram/
├── engram-core/            pure logic, no I/O (built without `client` for wasm)
│   ├── src/                envelope, control chain, signed requests, capture, restore
│   ├── src/cloud/          row model (AccountRows/MemRows), reclamation, sync, session
│   ├── tests/              cross-module suites, golden vectors (tests/vectors, fixtures)
│   └── examples/           read-only probes and diagnostics
├── engram-store/src/lib.rs local SQLite store: MIGRATIONS + EngramStore
├── engram-module/          ck-engram daemon
│   ├── src/main.rs         subc handshake, management ops, scheduling
│   ├── src/cloud.rs        cloud HTTP client and publish driver
│   ├── src/session/        session writer and lease driver
│   ├── tests/              module E2E (cloud_v2.rs, skeleton_e2e.rs)
│   └── examples/fleet_op.rs  operator client for a live daemon
├── engram-worker/          Cloudflare Worker + Durable Objects (wasm)
│   ├── src/lib.rs          edge router, credential tables, size caps
│   ├── src/account_do.rs   account DO; mounts routes_v2.rs, *_routes.rs, rows_sql.rs
│   ├── src/session_do.rs   session DO (+ session_sql_state.rs)
│   ├── tests/              row, publish, reclamation, session, real-worker E2E
│   └── wrangler.toml       DO and R2 bindings
├── engram-worker-harness/  local wrangler harness for real_worker_e2e
├── scripts/                release train and CI helpers
└── *.md                    design documents and contracts (top level)
```

`.cargo/config.toml` enables SQLite's `sqlite_dbpage` for PageDb capture and
defines the gates: `cargo gate` (tests with `--locked`), `cargo lint`
(workspace clippy over all targets) and `cargo wasm` (worker clippy on
`wasm32-unknown-unknown`). Run all three before a merge. A core change can
pass on the host and fail only on the wasm target.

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
- **A management op**: add it to `engram-module/src/main.rs` alongside the
  existing `*_OP` constants and register it in the manifest.
- **A cloud row read**: add the method to `AccountRows` in
  `engram-core/src/cloud/rows.rs` and implement it in both `MemRows` and
  `SqlRows` (`engram-worker/src/rows_sql.rs`). Keep it keyed or paged.
- **A cloud row decision**: put it in `engram-core/src/cloud/` as a function
  over `AccountRows` that returns `Effect`s. The worker route applies them in
  one transaction.
- **An account route**: add a `*_routes.rs` file, mount it in `routes_v2.rs`,
  and add the path to `classify_edge_route` and
  `account_route_credential_denial` in `engram-worker/src/lib.rs`.
- **Tests**: put unit tests in an inline `mod tests` block in the file they
  test, and cross-module suites under the crate's `tests/`. Worker behaviour
  that depends on the real runtime goes in
  `engram-worker/tests/real_worker_e2e.rs`.
