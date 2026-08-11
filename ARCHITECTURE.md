# Architecture

## Pattern Overview

**Overall:** Deterministic core with state-machine-driven cloud and local storage layers

**Key Characteristics:**
- Pure-logic deterministic core (`engram-core`): Side-effect-free cryptographically sealed envelope DAG and state machines with zero I/O or transport dependencies.
- Fleet-integrated subc daemon (`engram-module`): Serves as the fleet agent runner, parsing configuration, listening to OS signals, managing catalog discovery, and driving network/IO.
- Lease-fenced local SQLite store (`engram-store`): Single-writer database utilizing migrations and storing encrypted journals and metadata.
- Zero-knowledge cloud plane (`engram-worker`): Cloudflare Worker & Durable Objects managing encrypted object uploads, checking signed request authorization without holding decryption keys.

## Layers

**Core Engine (`engram-core`):**
- Purpose: Implements pure, side-effect-free cryptographic framing, catalog specifications, client operations serialization, Crockford-base32 ULID coding, and cloud plane gateway state machines.
- Location: `engram-core/`
- Contains: Serialization primitives, cryptographic envelope formatting, CDC chunking, control-chain replay logic, Crockford-base32 ULID codec, worker token minting and validation, and scheduling decision-logic.
- Depends on: Crypto libraries (`blake3`, `chacha20poly1305`, `ed25519-dalek`, `hkdf`, `zeroize`), compression (`zstd`), serialization (`serde`).
- Used by: `engram-module`, `engram-worker` (without client-side feature flags).

**Local Store (`engram-store`):**
- Purpose: Manages durable storage of the local state journals, ledger generations (allocating signed generation identities durably via `allocate_generation_id`), deduplication caches, and lease states using a SQLite database.
- Location: `engram-store/`
- Contains: Sqlite migrations, queries, and store wrappers.
- Depends on: `cortexkit-store`, `rusqlite`.
- Used by: `engram-module`.

**Module Daemon (`engram-module`):**
- Purpose: Connects the core logic to OS filesystems, process control, config files, and the fleet control socket using `subc-protocol`.
- Location: `engram-module/`
- Contains: CLI entry points, subc event handlers, local key custodian (keystore), OS signals, cloud API clients.
- Depends on: `engram-core`, `engram-store`, `subc-protocol`, `subc-transport`, `tokio`, `reqwest`.
- Used by: CortexKit fleet environment.

**Cloud Plane Worker (`engram-worker`):**
- Purpose: Coordinates the cloud plane operations, JWT verification, object storage uploads/downloads, usage metering, and Durable Object state persistence.
- Location: `engram-worker/`
- Contains: Cloudflare Worker fetch handlers, Durable Objects (`EngramAccountDo`, `EngramSessionDo`), object storage route endpoints, usage metering buffer (`metering.rs`).
- Depends on: `engram-core` (without client feature), `worker` (Cloudflare Worker framework).
- Used by: `engram-module` (network requests).

## Data Flow

**Capture & Stage:**

1. Discover capture plans by scanning `<data_home>/cortexkit/<module_id>/engram-catalog.json` — `engram-module/src/fleet.rs`
2. Sample power state and network class to determine capture decisions (`Decision::RunFull` vs `RunIncrements`) and upload gates — `engram-core/src/scheduler.rs`. Drain any backlogged unpublished generations (`unpublished_count() >= 1`) newest-first (freshest snapshot) every scheduler tick before capture, self-deleting unpublishable pin-refused generations. Skip capture if 3 or more staged-unpublished generations remain in backpressure (`unpublished_count() >= 3`), reporting status as `degraded` in `backup.status` to name the halted capture loop (with health snapshot refreshed asynchronously on scheduler ticks via the blocking pool) — `engram-module/src/main.rs`. Reset the local `DedupMap` strictly to the published head entries on every capture to reflect cloud-live objects and prevent map poisoning from failed publish attempts — `engram-module/src/main.rs`
3. Walk catalog file trees (refusing symlinks at any cumulative path component of a declared capture path before walking descendants, filtering non-regular files such as FIFOs, failing the generation if a declared `PORTABLE` path is absent or contains entry-id overwrite collisions, while skipping absent `DEVICE_LOCAL` paths). For `WholeDb` capture, copy raw SQLite files into staging. For `PageDb` capture (`CaptureMechanism::PageDb`), execute pager-mediated SQLite page capture via the `sqlite_dbpage` virtual table, deduplicate database pages, pack pages into encrypted slabs (`.slab`), and resolve PageDb slabs across sibling staging directories during restore (refusing WAL database capture if the companion `-wal` file is absent). Perform CDC chunking, compress via Zstd, encrypt under derived keys, write encrypted chunks/slabs to the staging folder, erase temporary WholeDb plaintext snapshots upon completion, and execute a single batch fsync barrier over the staged chunk/slab set, manifest object, and staging directory before writing the staging journal — `engram-core/src/staging.rs` & `engram-core/src/capture_db.rs`
4. Encrypt and write staging metadata to the local staging journal — `engram-core/src/staging.rs`
5. Move the staging journal from the staging folder to the SQLite `staging_journal` table — `engram-store/src/lib.rs`

**Publish (Upload & Commit):**

1. After capture is durably staged, acquire worker token authorization (self-minted using current `account_generation` and re-minted via `bearer()` within 90s of expiry from device credentials prior to bearer-gated control chain reads via `sync_and_mint`, with optional JWT fallback for bootstrap calls) and publish either inline from `backup.run` or later with `backup.publish` without recapturing — `engram-module/src/cloud.rs` & `engram-module/src/main.rs`
2. Initiate the publication request using the cloud HTTP client (utilizing a single pooled `reqwest::blocking::Client` per `CloudTarget`) — `engram-module/src/cloud.rs`
3. Request space reservation on the Account DO using device credentials — `engram-core/src/client_ops.rs` & `engram-worker/src/account_do.rs`
4. Stream ciphertext block wires directly from staging disk immediately before each PUT request (keeping peak memory bounded to a single object), utilizing the two-step claim-finalize PUT handshake (`/put-claim` and `/put-finalize`) via the Worker edge to verify upload bindings with 32 lowercase hex canonical object IDs. The per-claim byte gate bounds its check to the reservation's authorized upload set, and `/put-finalize` verifies the reservation remains open and unexpired before transitioning objects from `UploadPending` to `Live`. Reservation expiry refunds unfinalized bytes and moves unpinned `UploadPending` claims into `DeletePending` atomically, fencing late PUT writes with permanent retirement tombstones. Resumable uploads track confirmed chunks in an `uploaded-{pub_id}-{attempt}.hex` sidecar to skip already transferred blocks — `engram-worker/src/objects.rs`, `engram-module/src/cloud.rs`, `engram-core/src/cloud/gateway.rs`, and `engram-module/src/main.rs`
5. Write a signed `PUB_INTENT` journal record (type `KIND_INTENT`) to the cloud journal before committing the manifest head — `engram-module/src/cloud.rs`
6. Execute the `MANIFEST_HEAD_CAS` request to atomically advance the device's head cell, finalize the reservation, and prune the finalized reservation children — `engram-core/src/cloud/gateway.rs`
7. Perform readback verification to reconcile the head state (Land vs Retry vs Equivocation), processing `KIND_LANDED` journal responses — `engram-module/src/cloud.rs`
8. Write the `KIND_LANDED` journal record if the publish succeeded, mark the generation as published in the local SQLite store, sweep stale staged-unpublished generations whose `expected_head` mismatches the new head (refusing sweep on unreadable published head), and rebuild the local `DedupMap` strictly from the published manifest entries (fetching the published head's manifest from Cloud R2 as canonical source, with local staging fallback, refusing rebuild on unresolved manifests) — `engram-store/src/lib.rs` & `engram-module/src/main.rs`. If reserve fails with pin refusal (409), clear the local dedup map, delete the unpublishable staged generation (database row and staging files), and return a `stale_dedup_plan` error — `engram-module/src/main.rs`

**Restore:**

1. Verify manifest paths are relative and clean of traversal characters, check entry keys and item paths for collisions using NFD caseless Unicode folding (`filesystem_path_comparison_key`), refuse unknown or unreadable live-tree target metadata during restore planning, and optionally filter to an exact subset of requested paths (selective restore) — `engram-core/src/restore.rs`, `engram-core/src/path_identity.rs`, and `engram-module/src/main.rs`
2. If the requested generation is a non-head (historical) generation, label the restore as historical with best-effort durability, authorizing historical manifests at their own historical control head — `engram-module/src/main.rs` & `engram-core/src/signed_req.rs`
3. Transition the restore job through the state machine (Prepared -> Installing -> Installed -> ValidatedOffline -> Committed) inside the SQLite database — `engram-store/src/lib.rs`. Run restore journal crash recovery at startup before processing new requests — `engram-module/src/main.rs`
4. Fetch missing objects from local staging directory or cloud — `engram-module/src/main.rs` (via `StagingSource`). If objects are missing during preparation of an historical restore, abort with a `historical_chunks_collected` error.
5. Verify chunk BLAKE3 digests using each object's envelope key epoch and decrypt data into the temporary target directory, setting permissions to prevent decrypted content from being world-readable (0700 directories, 0600 files), erasing prepared plaintext on any path returning before installation or when sibling steps move on — `engram-core/src/restore.rs`
6. Log the `Installing` state to the restore journal before mutational renames, publish absent-original undo markers atomically, perform final swap installation, run user offline verification, record `Committed` state to the restore journal, and then retire the undo tree as bookkeeping — `engram-core/src/restore.rs`

**Account Genesis & Enrollment:**

1. Enrollment adopts the identity from the `accountJwt` parameter or the `jwtPath` configuration file, or self-mints a random ID when `localOnly: true` (which runs without the cloud plane), reusing derived resumable genesis recovery codes on retry — `engram-module/src/main.rs` & `engram-core/src/account.rs`.
2. Generate BMK, device key, recovery key/code, and recovery wrapper locally — `engram-core/src/account.rs`
3. Seal the recovery wrapper using the recovery key — `engram-core/src/wrapper.rs`
4. Construct `GENESIS_CREATE` signed request and send it along with the wrapper — `engram-core/src/client_ops.rs` & `engram-module/src/cloud.rs`
5. The Worker edge decodes the Crockford-base32 account ULID subject to 32 lowercase hex characters in one place (`auth::account_hex_from_sub`). If attestation enforcement is active, verify the engram-enable attestation from the `x-engram-enable-attestation` request header, requiring the attestation to bind the specific wrapper (locator and content hash match). Forward the verified bootstrap authority details to the Account DO, and store the genesis control record to establish the identity roster — `engram-worker/src/account_do.rs`, `engram-worker/src/auth.rs`, `engram-worker/src/wrapper_routes.rs`, and `engram-core/src/cloud/gateway.rs`
6. Keystore file is written locally with 0600 permissions to persist enrollment — `engram-module/src/keystore.rs`

**Garbage Collection:**

1. Walk the lease-free cloud inventory using paginated `gc_preview` requests across scheduler ticks, storing progress durably in `gc_preview_walk` with boundary cursors, page/row counters, elapsed time, and sweep epoch (using `gc_snapshot` when a lease is held) — `engram-module/src/main.rs`, `engram-module/src/cloud.rs`, `engram-store/src/lib.rs`
2. Resolve the active live set of objects by reading reference object IDs directly from authenticated head manifest plaintext (preserving unreadable or missing referenced objects in the live set) — `engram-module/src/main.rs`
3. Identify candidate dead chunk objects (present in cloud snapshot but absent in the live set) and ensure they are not protected or pinned — `engram-module/src/main.rs`
4. Stage the GC sweep plan locally by writing to the Write-Ahead Log (`gc_plan_wal` table in `engram-store/src/lib.rs`) with state `PREPARED`.
5. Upload the plan preimage to R2 under `{account}/gc-plan/{digest}` (capped at 64 preimages per account, with a 90-day sweep age) and transition WAL to `PreimageStored` — `engram-module/src/main.rs`
6. Append a `GC_PLAN_SUBMIT` record to the control chain (persisting signed control records locally before remote append), and transition WAL to `RecordCommitted` — `engram-module/src/main.rs`. Operations that mutate durable server state enforce the head-reconciliation invariant, reconciling local control head state before returning on all paths including submit errors — `engram-module/src/cloud.rs` & `engram-module/src/main.rs`.
7. Submit the plan to the Account DO, which validates it against the uploaded preimage, moves the candidates to `Quarantined` state (Phase 1) or `DeletePending` queue (Phase 2), and transitions WAL to `Applied` — `engram-core/src/cloud/gateway.rs` & `engram-module/src/main.rs`
8. In Phase 2, quarantined candidates older than the grace period (`GC_GRACE_MS` = 21 days) are added to R2 delete queue (`pending_r2_delete`) and deleted in batches via `/gc-delete` edge endpoint — `engram-worker/src/account_do.rs`
9. Write-Ahead recovery is performed at startup: WAL rows in non-terminal states are replayed/drained to completion or marked `Abandoned` / `Orphaned` — `engram-module/src/main.rs`

**Retention Migration & Registry Retirement:**

1. Before a staged generation can publish, the module walks its durable published-generation ledger oldest-first, authenticates each manifest and checks closure membership against the account's paged object inventory (read once per walk via lease-free `gc_preview`), and submits one `REGISTER_HISTORICAL` attestation batch followed by `REGISTRATION_COMPLETE`. Missing historical objects are reported as honest pre-spec exposure rather than synthesized closure membership — `engram-module/src/main.rs`, `engram-core/src/client_ops.rs`.
2. The module reads `GET /account/<id>/registry-projection?device=<pseudonym>&after=<rank>&limit=<n>`, an authenticated paginated projection of the server registry. It never derives manifest-retirement candidates from the generic GC inventory.
3. `engram.retire` and the scheduler select oldest `retirement_eligible` entries for Q, and grace-complete `quarantined` entries grouped by their Q digest for D. Each claim binds the projected device generation; the Account DO revalidates heads, pins, roots, state, window, grace, lease, and chain anchor at execution time.
4. The management protocol maps `engram.retention_set` `{retentionN}` to `RETENTION_POLICY_SET`, `engram.retire` `{phase:q|d|auto}` to batched `MANIFEST_RETIRE`, and `engram.rescue` `{device,rank,manifestId}` to `MANIFEST_RESCUE`. `backup.status.gc` reports `retentionN`/`retentionWindow`, `retirementEligible`/`eligibleCount`, `retirementQuarantined`/`quarantinedCount`, `retirementDeletesPending`, `retentionMigrationPending`, and `registryIncomplete`.
5. A typed `delete_pending_reuse` or reserve pin refusal is surfaced as `stale_dedup_plan`; the module clears the dedup cache, deletes the staged generation, and recaptures once for `backup.run` (or defers to the scheduler for a staged publish). The generic `Chunk|Slab` GC allowlist remains unchanged — `engram-module/src/main.rs`.
6. The 23 normative retention obligations are covered by the named gateway schedule tests in `engram-core/src/cloud/gateway.rs` and the module manifest/status/scheduler tests; all are run by the workspace Rust gate.

**Reseed & Reconstruction:**

1. Initiate the account recovery or device replacement reseed locally. The new device generates a signed `DoReseed` record.
2. Read the external generation marker `{account}/generation` from R2 to get the minimum generation floor before checking out the gateway — `engram-worker/src/account_do.rs`
3. Load the gateway state and apply `with_generation_floor` to ensure the reseed generation is strictly greater than the recorded floor — `engram-core/src/cloud/gateway.rs`
4. Apply the `DoReseed` record to advance the account generation, insert provisional head cells for all devices, and write the new generation marker to R2 using conditional CAS headers to prevent concurrent reseed races — `engram-worker/src/account_do.rs`
5. Freeze writes until other unrevoked devices confirm their head cell via `RESEED_CONFIRM` (§12.4 REOPEN RULE) or are overridden — `engram-core/src/cloud/gateway.rs`
6. Evict the memory cache and transition the Durable Object to `Reconstructing` state, scheduling alarms to fetch and reconstruct the R2 object inventory — `engram-worker/src/account_do.rs`
7. Reconstruction marks replayed heads as closure-incomplete (erasing old closures to freeze GC on those heads until they are closed by device republishing) — `engram-core/src/cloud/gateway.rs`

## Key Abstractions

**Cryptographic Envelope:**
- Purpose: Enforces zero-knowledge encryption, formats headers, and derives role-specific subkeys (e.g. Chunk, Manifest, Index, Journal).
- Location: `engram-core/src/envelope.rs`
- Pattern: AEAD XChaCha20-Poly1305 with HKDF key derivation.

**Control Chain:**
- Purpose: Serves as a signed hash-chain ledger that tracks account membership, keyset epochs, recovery keys, and GC visibility.
- Location: `engram-core/src/control.rs`, `engram-core/src/signed_req.rs`
- Pattern: Cryptographic signed append-only chain replayed into a Roster State Machine. Refuses `RecoveryReset` operations that reuse an already enrolled device key or pseudonym. Derives bootstrap recovery identities from the recovery seed and public chain position to make recovery reset resumable. Witnesses exact `RECOVERY_RESET`, `ROSTER_REKEY`, and `ROSTER_REVOKE` records in local pending control appends before sending, reconciling responses against chain bytes before completing rotation or revocation. Signed request envelope verification evaluates control head staleness before checking roster membership to prevent unauthenticated callers or replayed envelopes from probing device key enrollment. Control records are persisted locally before remote append, allowing stranded devices to compute a projected head (`projected_head`) over unconfirmed local appends to self-heal worker token minting.

**Gateway / Durable Object State:**
- Purpose: Serves as the cloud-side linearization point enforcing signed mutations, CAS headers, quota verification, and idempotency.
- Location: `engram-core/src/cloud/gateway.rs`, `engram-core/src/cloud/account.rs`, `engram-worker/src/account_do.rs`, `engram-worker/src/sql_state.rs`
- Pattern: State machine utilizing SQLite database storage inside the Cloudflare Durable Object. Enforces canonical 32 lowercase hex object IDs across edge routing and R2 storage. Installs permanent retirement tombstones for expired claims to linearize cleanup against in-flight PUTs. The gateway generates a typed database statement drain after processing a mutation, which is committed transactionally. Executes narrow direct SQL queries over SQLite using the `object_id` index (with `+upload_seq` for GC inventory pagination) for upload operations (`/put-claim`, `/put-finalize`), `/state` reads, `gc-snapshot`, and `registry-projection` without full in-memory account DO state hydration. Enforces the post-reseed freeze (§12.4 REOPEN RULE) where writes are frozen until other unrevoked devices confirm their head cell via `RESEED_CONFIRM`, are overridden by the recovery authority via `RESEED_OVERRIDE`, or the account reconstruction is pending.

**Session Gateway & Lease:**
- Purpose: Enforces exclusive lease acquisition, token Check-And-Set (CAS), and outbox message settlement for a device's session.
- Location: `engram-core/src/cloud/session_gateway.rs`, `engram-worker/src/session_do.rs`, `engram-module/src/session/lease_driver.rs`, `engram-module/src/session/writer.rs`
- Pattern: Leased writer pattern where `LeaseDriver` maintains a pure state machine lease over cloud session Durable Objects (`EngramSessionDo`). Persists authorizations on receipt before session dispatch. Maintains split projection dirty flags to flush only modified projections during settlement. Atomically prunes uploaded session WAL rows and floors the allocator on the watermark. The `WriterLoop` acts as a barrier-first loop flushing state to cloud tails, packing WAL sequences under a 3 MiB budget. The lease transitions from `TakeoverVerify` to `Active` (opening the writer gate) only after completing verification against the roster and verifying remaining quota headroom. Transient lease renewal failures set `RenewalHalfTtl` and state to `Uncertain`, which is reconciled by signed readback. Token CAS requests containing a `FoldMarker` archive prior header intervals append-only in `header_archives` (excluding the fold header to avoid self-referential sealed archives), and clear the interval to start a new one. Burned-handle tombstones are pruned once the underlying credential is dead. Settlements update both the session index and its load-checked recovery records mirror atomically.

**Garbage Collection WAL & Inventory Walk:**
- Purpose: Ensures atomicity and durability of garbage collection phases across local and cloud state transitions, and durably tracks lease-free inventory walk progress across scheduler ticks.
- Location: `engram-store/src/lib.rs`, `engram-module/src/main.rs`
- Pattern: Write-Ahead Log (WAL) tracking GC plan states (`Prepared` -> `PreimageStored` -> `RecordCommitted` -> `Applied` / `Abandoned` / `Orphaned`), alongside the `gc_preview_walk` table persisting boundary cursors, page/row counts, elapsed time, and sweep epoch across ticks.

**Key Rotation WAL:**
- Purpose: Ensures key rotation state machine mutations survive process crashes and network retries without storing plain text BMKs or recovery codes on disk.
- Location: `engram-store/src/lib.rs`, `engram-module/src/main.rs`, `engram-module/src/keystore.rs`
- Pattern: Write-Ahead Log (`rotation_wal` table in `engram-store`) persisting a non-secret PRF derivation seed and signed intent before remote append. Resumed rotation attempts re-derive BMK and recovery material via BLAKE3 PRF keyed by `device_seed` from the local 0600 keystore, guaranteeing atomic resumption without secret exposure on disk. Keystore read-modify-write operations are serialized using `KEYSTORE_MUTATION_LOCK` process mutex.

**Restore Engine:**
- Purpose: Orchestrates filesystem restoration, swap renames, undo-parks, and crash-resilient rollback journaling.
- Location: `engram-core/src/restore.rs`
- Pattern: State-machine-based transaction runner with rollback capability.

**Staging Pipeline:**
- Purpose: Handles local CDC chunking, encryption, and staging journal generation during the capture phase.
- Location: `engram-core/src/staging.rs`
- Pattern: CDC (Content Defined Chunking) using the Gear hashing algorithm, stream sealing.

**Worker Token & Standing Device Auth:**
- Purpose: Provides short-lived, self-refreshing Ed25519 JWS worker tokens minted locally from device credentials for non-bootstrap edge requests without requiring continuous reading of an external JWT file.
- Location: `engram-core/src/worker_token.rs`, `engram-worker/src/auth.rs`, `engram-module/src/cloud.rs`, `engram-worker/src/lib.rs`
- Pattern: Self-refreshing bearer tokens re-minted within 90s of expiry using current `account_generation` learned from `sync_chain`, verifying device pseudonym, account, and control head claims at the Worker edge. Mint responses set `no-store` `Cache-Control` headers. Tokens are structurally discarded on 401s, generation mismatches, or verification/stale/reseed errors. Denied access to destruction and capability-bound operations (`DELETE /purge`, `/gc-delete`, `QuotaAdjust` op 21, `RetentionPolicySet` op 24, migration ops 25..=27, account lifecycle ops 0, 12, 13, and reseed state ops 16, 17); admitted for scheduled retention sweep ops (`ManifestRetire` op 22 and `ManifestRescue` op 23).

**Health Snapshot & Concurrent Dispatch:**
- Purpose: Guarantees supervisor health probes receive responses within 5s deadlines regardless of in-flight operations.
- Location: `engram-module/src/main.rs`
- Pattern: Non-blocking health probe reads from an in-memory `HealthSnapshot` and atomics without touching SQLite, coupled with concurrent management request task spawning and slot-value `RunGuard` acquisition to keep Tokio worker threads and frame loops unblocked.

## Entry Points

**ck-engram Daemon:**
- Location: `engram-module/src/main.rs`
- Triggers: Spawned by fleet process launcher (`subc`).
- Responsibilities: Parses CLI arguments, authenticates with subc, handles Hello handshake, registers management status operations (`backup.status`, `backup.run`, `backup.publish`, `restore.run`, `gc.run`, `engram.retention_set`, `engram.retire`, `engram.rescue`, `engram.quota_set`), dispatches management requests concurrently in dedicated tasks so the frame loop stays unblocked, shares a single `CloudTarget` connection pool and worker token across live status reads in `backup.status`, enumerates per-entry planned entries in `backup.status` using `CaptureMechanism::is_implemented()` (discriminating `WholeDb`/`PageDb`/`Filetree` from unimplemented `OwnerExport`/`LogStream`), flags enrolled 0-byte database files with `emptyDatabase: true`, reports `activeRunKind` run guard ownership, includes inventory walk progress (`previewWalk`) in `backup.status.gc`, and loops TCP stream for inbound control messages.

**Cloud Plane Worker Edge:**
- Location: `engram-worker/src/lib.rs`
- Triggers: Incoming HTTP requests (GET/PUT/POST/DELETE) from engram-module client.
- Responsibilities: Performs JWT authentication, validates payload sizes, routes requests to R2 object storage or delegates mutations to the Account Durable Object.

**Account Durable Object:**
- Location: `engram-worker/src/account_do.rs`
- Triggers: Forwarded POST/GET/DELETE requests from the Worker edge.
- Responsibilities: Processes signed requests (`/op`), reads account state views (`/state`), returns the control chain (`/chain`), and flags account purges (`/purge`).

**Session Durable Object:**
- Location: `engram-worker/src/session_do.rs`
- Triggers: Forwarded POST/GET requests from the Worker edge.
- Responsibilities: Opaque session gateway managing lease terms, token CAS rules, outbox entries, and alarm-based settlements to the account DO.

## Error Handling

**Strategy:** Fail closed. If a catalog is invalid, a schema version is unsupported, or an integrity check fails, the module fails loudly and skips processing (never fallback to defaults). All payloads retrieved from storage (local SQLite or cloud R2) are integrity-checked via BLAKE3 hashes or verified against signature scopes before decryption or installation. Signed request envelope freshness windows are capped at 5 minutes (`MAX_ENVELOPE_WINDOW_MS`) before nonce checking, and envelope verification checks control head staleness before checking roster membership to eliminate replay oracle disclosures. Non-string or unknown `typ` header values are terminal at the edge. JWKS documents are single-sourced from URL (inline `ACCOUNT_JWKS` secrets/vars are disallowed), duplicate `kid` entries are refused (`DuplicateKid`), and unknown `kid` lookups trigger a single forced cache refetch (`cacheTtl` 0). JWT verification (`verify_jwt`) enforces profile-bound minted token lifetime ceilings (`exp - iat <= max_lifetime_secs`, 900s for account JWTs, 300s for `engram-enable` attestations) with required `iat` claims and zero time skew tolerance (refusing future `iat`, present unparseable `nbf`, or expired `exp`), validating issuer (`iss`) and audience (`aud`) prior to time checks. Detailed auth rejection reasons are logged server-side while returning opaque 401 responses. Worker tokens are explicitly denied access on `DELETE /purge`, `/gc-delete`, `QuotaAdjust` (`op 21`), `RetentionPolicySet` (`op 24`), migration operations (`ops 25..=27`), and account lifecycle/reseed endpoints (`ops 0, 12, 13, 16, 17`), but admitted for scheduled retention sweeps (`ManifestRetire` op 22, `ManifestRescue` op 23). Operations mutating durable server state enforce the head-reconciliation invariant, reconciling persisted control head state before returning on all paths including submit errors. `QuotaAdjust` enforces a monotonic floor that refuses lowers below current `used_bytes`. `RecoveryReset` operations that name an enrolled device key or pseudonym are refused (`reset key already enrolled`). `put_finalize` requests on lapsed or expired publication reservations are refused at the `UploadPending` -> `Live` spend point. Expired publication reservations refund only their non-Live share (`reservation.bytes` minus bytes backing `Live` objects in the authorized upload set) to avoid uncounted storage and double subtraction during GC. Session claim aborts (`abort_session_claim`) remove provisional object rows and upload bindings while marking the row dirty for delta drains, refusing repeated aborts to prevent double-refunds and requiring re-claims to pass fresh quota gates. Restore operations write the `Installing` state to SQLite/restore journals BEFORE performing mutating filesystem operations. Upon offline validation, the journal records `Committed` state BEFORE retiring the undo tree; if a crash occurs during retirement, recovery completes the pending undo tree retirement for committed entries or rolls back uncommitted intermediate installations. Local SQLite transactions are lease-fenced (`with_conn_fenced`) to prevent parallel writers or split-brain scenarios. Supervisor health probes answer strictly from an in-memory `HealthSnapshot` and atomics to avoid SQLite lock contention during active runs, reporting `degraded` when captures are halted by backpressure. Stale staged generations with obsolete head references are swept automatically per tick. Backpressure drains backlogged generations (`unpublished_count() >= 1`) oldest-first every tick before capture. Pin refusals (409) clear the local `DedupMap`, delete the unpublishable staged generation (row and staging directory), and report `stale_dedup_plan`.

## Cross-Cutting Concerns

**Logging:** Structured JSON error payloads are reported via the `backup.status` management interface under the `subc` protocol.
**Caching:** Deduplication cache (`DedupMap`) mapped as a single-row sealed blob in SQLite, matching digest to object reference to prevent redundant cloud uploads. Rebuilt strictly from resolved published manifest entries on every capture (and post-publish), refusing rebuild on unresolved manifests, and invalidated automatically on 409 pin refusal.
**Storage:** Local storage uses standard SQLite database file accessed through the lease-based `cortexkit-store` wrapper and the local filesystem staging directory. Cloud storage uses Cloudflare R2 for sealed encrypted objects, and Cloudflare Durable Objects for transaction logging and control state metadata.
