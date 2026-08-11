# Codebase Structure

## Directory Layout

```
[project-root]/
├── engram-core/         # Pure-logic deterministic zero-knowledge core crate
├── engram-module/       # Fleet integration daemon/CLI layer crate
├── engram-store/        # SQLite local store interface crate
└── engram-worker/       # Cloud plane worker and Durable Objects crate
```

## Directory Purposes

**engram-core:**
- Purpose: Defines deterministic state machines, envelope serialization formats, cryptography algorithms, scheduler cadences, and cloud models.
- Contains: Pure Rust libraries and E2E simulation suites.
- Key files: `engram-core/src/lib.rs`, `engram-core/src/envelope.rs`, `engram-core/src/control.rs`, `engram-core/src/restore.rs`, `engram-core/src/worker_token.rs`.

**engram-module:**
- Purpose: Serves as the daemon process that coordinates local storage, network operations, subc message exchanges, and filesystem events.
- Contains: CLI adapters, configuration managers, signal samplers, key custodians, and network drivers.
- Key files: `engram-module/src/main.rs`, `engram-module/src/config.rs`, `engram-module/src/keystore.rs`, `engram-module/src/fleet.rs`.

**engram-store:**
- Purpose: Manages local persistence for generations, journals, maps, and database migrations.
- Contains: SQLite schema definitions, parameter parameters, and transaction fences.
- Key files: `engram-store/src/lib.rs`.

**engram-worker:**
- Purpose: Serves as the cloud backend, validating signed requests, tracking object uploads, measuring usage, and maintaining durable account and session state.
- Contains: Cloudflare Worker fetch hooks and account/session Durable Object bindings.
- Key files: `engram-worker/src/lib.rs`, `engram-worker/src/account_do.rs`, `engram-worker/src/session_do.rs`, `engram-worker/src/sql_state.rs`, `engram-worker/src/session_sql_state.rs`, `engram-worker/src/metering.rs`.

## Key File Locations

**Entry Points:**
- `engram-module/src/main.rs`: Daemon CLI runner for fleet commands and `subc` protocol socket listener.
- `engram-worker/src/lib.rs`: Cloud plane HTTP router and Worker edge fetch entry point.

**Configuration:**
- `.cargo/config.toml`: Workspace Cargo configuration enabling the `sqlite_dbpage` virtual table in vendored SQLite defines for PageDb capture.
- `engram-module/src/config.rs`: Parser for comment-stripped module JSONC options (`workerUrl`, `jwtPath`, `meteredUploadOptin`).
- `engram-worker/wrangler.toml`: Cloudflare Wrangler execution environments and bindings deployment.

**Core Logic:**
- `engram-core/src/account.rs`: Account creation, keyset derivation, wrapper sealing/opening, and resumable recovery reset bootstrap identity derivation.
- `engram-core/src/envelope.rs`: AEAD XChaCha20-Poly1305 frame definitions and HKDF key derivation.
- `engram-core/src/control.rs`: Control record serialization and Roster State Machine governance.
- `engram-core/src/signed_req.rs`: Signed request envelope verification and load-bearing head-before-membership check order protecting against replay disclosures.
- `engram-core/src/restore.rs`: State-based file restore transaction coordinator.
- `engram-core/src/staging.rs`: Local CDC chunking, compression, encryption, and staging journal generation.
- `engram-core/src/capture_db.rs`: Staged chunk and manifest fsync durability barrier, PageDb pager-mediated SQLite page capture with slab packing, and companion `-wal` validation.
- `engram-core/src/scheduler.rs`: Cadence and network-metering logic.
- `engram-core/src/ulid.rs`: Strict Crockford-base32 ULID codec mapping CKCRED identities.
- `engram-core/src/catalog.rs`: Catalog descriptors, capture mechanism implementation status (`CaptureMechanism::is_implemented()`, returning true for `WholeDb`/`PageDb`/`Filetree`), and plan validation.
- `engram-core/src/jwt.rs`: JWKS validation (refusing duplicate `kid`), JWT token verification with profile-bound minted lifetime ceiling checks and zero time skew tolerance, and engram-enable attestation decoding.
- `engram-core/src/path_identity.rs`: NFD caseless Unicode folding (`filesystem_path_comparison_key`) for path collision detection.
- `engram-core/src/worker_token.rs`: Standing device-key worker token minting, lifetime management, and claims verification.
- `engram-core/src/cloud/gateway.rs`: Account gateway state machine enforcing signed mutations, CAS head advancement, publication reservation settlement, retention schedules, and paged snapshot generation.
- `engram-module/src/keystore.rs`: Local key custodian storing device keys, BMK, recovery wrappers, and learned account generation for worker token signing, using `KEYSTORE_MUTATION_LOCK` process serialization.
- `engram-core/src/cloud/session_gateway.rs`: Authority for lease, token-CAS, and outbox semantics.
- `engram-module/src/cloud.rs`: Cloud API HTTP client, worker token authorization management, LANDED journal reconciliation, and pending control record witnessing.
- `engram-module/src/session/lease_driver.rs`: Durable driver for the session lease machine.
- `engram-module/src/restore_unit.rs`: Cross-module unit restore participant plan resolution, owner wire isolation, and plaintext cleanup verification.
- `engram-worker/src/objects.rs`: Two-step claim-finalize PUT endpoints, object GET routing, canonical 32 lowercase hex ID validation, and retirement tombstone enforcement.
- `engram-worker/src/auth.rs`: Authentication utilities, URL-only JWKS fetching (with single forced refetch on unknown `kid`), envelope freshness window capping, typ header validation, credential denial rules, and attestation enforcement.
- `engram-worker/src/lib.rs`: Cloud plane HTTP router and worker token capability denial table (denying ops 0, 12, 13, 16, 17, 21, 24..=27, `gc-delete`, `purge`; admitting scheduled `ManifestRetire` op 22 and `ManifestRescue` op 23).
- `engram-worker/src/metering.rs`: Account and worker usage metering buffer and durable SQL persistence.
- `engram-worker/src/sql_state.rs`: SQLite persistence layout for Account Durable Object state, direct SQL query paths for per-object uploads, state views, GC snapshots, and registry projections.
- `engram-worker/METERING.md`: Account-scoped cloud usage metering registry and state specification.
- `RETENTION_TRACEABILITY.md`: Traceability matrix mapping all 23 retention contract obligations to gateway schedule tests and module surfaces.
- `SCHEMAS.stage2.md`: Stage-2 management operation request/response JSON schemas specification.

**Tests:**
- `engram-core/tests/golden_vectors.rs`: Vector assertions matching frozen schema states.
- `engram-core/tests/local_loop_e2e.rs`: Simulation loops of client, scheduler, store, and cloud states.
- `engram-core/tests/ckcred_contract.rs`: CortexKit credentials contract validation.
- `engram-core/tests/stage2_core.rs`: Core token, lease, and session state machine validation.
- `engram-core/tests/suite4_gc.rs`: Integration tests for transactional garbage collection.
- `engram-core/tests/suite4_reseed_ancestry.rs`: Integration tests for post-reseed freeze, recovery, and ancestry tracking.
- `engram-core/tests/suite4_schedules.rs`: Retention schedule and gateway state machine test suite.
- `engram-core/tests/suite4_takeover.rs`: Session takeover and active writer gate transitions.
- `engram-core/tests/device_lifecycle_e2e.rs`: End-to-end device identity lifecycle test suite.
- `engram-core/tests/staging_pipeline.rs`: Stage files and CDC pipeline tests.
- `engram-module/tests/skeleton_e2e.rs`: Handshake loop integration verification.
- `engram-worker/tests/real_worker_e2e.rs`: End-to-end integration test suite running the real Worker against a local Miniflare runtime harness (`support/real_worker.rs`).

**Examples:**
- `engram-core/examples/inventory_count.rs`: Read-only probe reading total count off page 1 of cloud `gc-preview`.
- `engram-core/examples/pagedb_spike.rs`: Diagnostic driver exercising PageDb page capture against a live SQLite database.
- `engram-core/examples/r2_latency_probe.rs`: Read-only probe timing R2 Worker GET route latency without remote subrequests.
- `engram-module/examples/fleet_op.rs`: Sanctioned operator client runner targeting a live daemon's `ManagementSurface` for lifecycle triggers.
- `engram-module/examples/broca_harness.rs`: Interactive E2E pairing harness driving the writer, lease, and cloud integration.
- `engram-module/examples/drill_rig.rs`: Diagnostic stress/performance benchmark for stage2 operations.

## Naming Conventions

**Files:** Snake case for source files and test suites: `client_ops.rs`, `golden_vectors.rs`. Standard lowercase extension formats: `engram-catalog.json`, `engram.jsonc`.
**Directories:** Kebab case for project workspaces and crates: `engram-core`, `engram-module`. Standard snake or kebab case elsewhere.

## Where to Add New Code

**New protocol operation/message type:**
- Define variant in `Operation` in `engram-core/src/signed_req.rs`.
- Add serialized schema to `client_ops.rs` and matching parser branch in `gateway.rs`.

**New database table or query:**
- Append a fresh schema block to the `MIGRATIONS` array in `engram-store/src/lib.rs`.
- Add access and transaction methods to the `EngramStore` impl block.

**New capture mechanism:**
- Register mechanism class variant in `CaptureMechanism` in `engram-core/src/catalog.rs`.
- Implement mechanism capture rules inside `engram-core/src/staging.rs` to feed stage files into the CDC pipeline.

**New cloud routing action:**
- Add request match branches in the Worker routing block in `engram-worker/src/lib.rs`.
- Implement persistence or state mutation logic in Durable Object execution paths inside `engram-worker/src/account_do.rs`.

**Tests:**
- Co-locate unit tests as inline `mod tests` block at the bottom of the relevant file.
- Place cross-module integration tests in the corresponding crate's `tests/` subdirectory.
