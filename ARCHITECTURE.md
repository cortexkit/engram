# Architecture

Engram is encrypted, zero-knowledge backup for the CortexKit fleet. A local
daemon module (`ck-engram`) captures the stores other modules declare, seals
every object client-side (per-object XChaCha20-Poly1305 keys derived by HKDF
from a backup master key the server never sees), and publishes generations to
a cloud plane: one Cloudflare Worker, two Durable Object classes, and one R2
bucket. The cloud plane holds no keys and has no decryption code. It verifies
structure (signatures, control records, sizes, digests) and keeps the account's
accounting as SQL rows.

## Crates

**engram-core**: pure logic, no I/O. Envelope and key derivation
(`envelope.rs`), the signed control chain and roster fold (`control.rs`),
signed requests (`signed_req.rs`), account ceremonies, the recovery wrapper and
second-device enrollment codec, capture/staging (`staging.rs`, `capture_db.rs`,
`chunker.rs`, `dedup.rs`), restore (`restore.rs`), the publish wire types
(`client_ops.rs`), worker-token and JWT handling, and `cloud/`: the
`AccountRows` trait with its in-memory `MemRows` (`cloud/rows.rs`),
reclamation and reconstruction decisions, sync, session lease/token logic.
The client-only modules are behind the `client` feature, and database capture
is behind `capture-db`. The Worker builds core without them.

**engram-store**: the module's local SQLite store (single file,
`src/lib.rs`): the `MIGRATIONS` array and `EngramStore`. It holds generations,
the staging journal, publication reservations, claim batches and receipts, the
restore journal, and session writer state. It uses `cortexkit-store` for the
lease and the migration mechanics.

**engram-module**: the daemon binary. It connects to subc, registers a
management surface (`backup.*`, `restore.*`, `engram.*`, `session.*` ops in
`main.rs`), discovers catalogs, schedules capture, and drives the cloud HTTP
client (`cloud.rs`). It also runs the session writer and lease driver
(`session/`), cross-module unit restore (`restore_unit.rs`) and the keystore.

**engram-worker**: the cloud plane (wasm). The edge (`lib.rs`) authenticates,
classifies routes, and handles object PUT/GET (`objects.rs`) and wrapper PUT/GET
itself. It forwards everything else to the account Durable Object
(`account_do.rs`), which dispatches by route family (`routes_v2.rs` and the
`*_routes.rs` files) over `SqlRows` (`rows_sql.rs`). The session Durable Object
(`session_do.rs`, `session_sql_state.rs`) owns session leases, token heads and
the settlement outbox.

**engram-worker-harness**: runs the real Worker under local `wrangler`
(Miniflare) for `engram-worker/tests/real_worker_e2e.rs`. It never addresses a
deployed Worker.

## Rules that bite

- **Every Durable Object read is a narrow SQL read.** State is accessed through
  `AccountRows` methods that are keyed or paged (cursor plus a cap of about 256).
  Variable key sets are chunked at 90 bind parameters (`SQL_BIND_PARAM_CAP`).
  Nothing loads the whole account. Work that can exceed one page is a resumable
  task row driven by the account alarm, not a larger transaction.
- **One row or register per fact.** There are rows for each object, pending
  binding, reservation, reservation hold, generation, generation entry, support
  edge, head, pin, journal record and nonce. The account-wide scalars
  (`account_generation`, `used_bytes`, `quota_bytes`, `current_rank`,
  `purging`, retention) are fields of the single registers row. Writes are
  `Effect` batches applied in one storage transaction.
- **Object ids are 16 random bytes minted by the device**, never derived from
  content. On the wire and in R2 they are 32 lowercase hex characters, and the R2
  key is `{account_hex}/{object_hex}`. The edge refuses non-canonical spellings.
  The local `DedupMap` maps a plaintext digest to an id that is already published.
- **Edge ceilings.** An object PUT buffers at most `EDGE_OBJECT_WIRE_LIMIT`: the
  4 MiB `MAX_CHUNK`, plus a 1 MiB guard bucket, plus the 43-byte header. Page-map
  objects are emitted at about 1.25 MiB of ciphertext. Publish and other signed
  bodies are capped at 16 MiB + 64 bytes (`MAX_PUT_BYTES`), sync at 64 KiB, and
  device-auth at 4 KiB. Declared lengths are checked before buffering, and an
  object PUT without `Content-Length` is refused with 411.
- **Capability is the route.** Account JWTs (human, CortexKit identity) are
  accepted only where `account_route_credential_denial` allows them, which
  includes `/lifecycle`. Worker tokens are refused on `/lifecycle`. Publish,
  roster, restore, session, reclamation, chain, generations and purge need a
  device worker token. The edge forwards the device pseudonym header only from
  a verified worker token.
- **A pending row is never evidence of a PUT.** Before admitting an uploaded
  member, the account object runs `R2.head` and checks its size and `b3`
  metadata.
- **Nothing escapes as a bare 500.** The edge, the Durable Objects and each
  route family wrap errors with the route name.
- **Rebuilt requests copy headers only by allowlist.** The edge rebuilds every
  forwarded request, so any authorization header the Durable Object re-checks
  must be listed in `FORWARDED_AUTHZ_HEADERS`.

## Flows

**Capture.** `fleet.rs` walks `<data_home>/cortexkit/*/engram-catalog.json`.
`scheduler.rs` decides cadence from power and network class. `staging.rs`
captures each entry by its `CaptureMechanism`:
- *Filetree*: walks regular files (refusing symlinked roots and reporting
  skipped non-regular entries), then applies CDC chunking, zstd and sealing.
- *WholeDb*: SQLite online-backup snapshot, integrity check, then CDC. The
  plaintext snapshot is deleted before return.
- *PageDb*: reads pages through the SQLite pager (`sqlite_dbpage`, enabled in
  `.cargo/config.toml`) on a read-only connection of a WAL database, and refuses
  when the `-wal` companion is missing. Changed pages are packed into
  encrypted slabs. A page map (a `Base`, or a `Patch` chained by `prev`/`seq`)
  records each page's digest, slab and offset. Page maps are object type
  `PageMap` and are split into chunks under the edge ceiling.

Sealed objects, the manifest and an encrypted staging journal land in a
staging directory behind one fsync barrier. The generation is then recorded in
engram-store.

**Publish** (`cloud.rs::publish`, `rows_sql.rs::process_publish`). Every request
is `POST /a/:id/publish` with a worker token and a JSON `PublishEnvelope` that
carries the expected control head. A mismatch refuses with
`control_head_mismatch`.
1. `Reserve { pub_id, bytes, expires_at }` debits `used_bytes` against the
   quota and inserts a reservation row. The reply is a signed reservation
   token.
2. `ClaimBatch` (≤256 claims of `(id, type, wire_len, wire_b3)`) classifies
   each claim. **Reuse** means the id is already Live with the same binding. An
   **Upload** gets a pending row plus a hold row. The reply is a claim receipt
   signed with `RECEIPT_KEY`. The module persists batches and receipts in
   engram-store, so a retry reuses them rather than minting new ids.
3. `PUT /o/:id` for the Upload set only. Session tails use the same route
   with a session-domain receipt. The edge verifies the receipt and
   batch headers (`x-engram-claim-*`), the length, the digest and the header
   type, then writes create-if-absent with R2 metadata `{b3, len, res}`. No
   Durable Object call is made.
4. `HeadCasBegin` stores the whole `PublicationDeclaration` (entries, closure,
   support edges; validated against caps of 4,096 entries, 65,536 objects and
   2^20 edges) and a staged generation. The request is fenced on the device's
   expected head. `HeadCasPage` replays the declaration in 256-record pages
   that must match exactly; the object records in each page are R2-head
   verified. `HeadCasCommit` requires every page to have been applied. It then
   refunds unspent allotment, marks the generation Retained, upserts the head
   and queues a `PublicationMaterialize` task. That task flips claims to Live,
   or to DeletePending when they are outside the closure.
5. An abandoned publication expires: the account alarm rolls staged rows back
   page by page, and a reservation sweep releases expired reservations.

**Restore.** `restore.rs` plans a generation from its manifest: relative,
collision-free paths under Unicode caseless folding, with optional path
subsets. It fetches objects from staging or the cloud, verifies and decrypts
them into a private temp tree, then installs through the journaled states
`Prepared → Installing → Installed → ValidatedOffline → Committed`, with
rollback. The state is persisted in engram-store and recovered at startup.
Cloud restores hold a pin (`/restore` `pin_set`/`pin_renew`/`pin_release`) on
the generation. `restore.unit` coordinates a multi-module unit restore
(`restore_unit.rs`; contract in `RESTORE_CONTRACT.md`).

**Sync and token mint.** A device learns the current head without any JWT:
`GET /sync-challenge` returns a stateless challenge, and `POST /sync` carries a
device-signed request plus an ephemeral X25519 key. The account object checks
roster membership and consumes the challenge nonce. It answers with
`SyncStateView` (account generation, control head) sealed to that ephemeral
key. Both routes are rate limited per source. The module then calls
`POST /a/:id/auth`, a bearer-less, device-signed `DeviceAuth` fenced on the
exact control head. The account object mints a worker token: an EdDSA JWS of
at most 30 minutes, verified by the edge against `/.well-known/jwks.json`.

**Session plane.** The session writer streams sealed tail slabs and checkpoint
tokens under a lease. `SessionClaimBatch` runs on the account object, because
the quota ledger lives there. Lease, `TokenHeadCas`, roots attestation and the
outbox are forwarded to the session object's rows. `SESSION_WRITER_CONTRACT.md`
fixes the writer's closed error set.

**Reclamation.** Retention and deletion are server-side row policy
(`cloud/reclamation.rs`, `cloud/reconstruction.rs`), exposed on
`POST /a/:id/reclamation` (worker token). The operations are entry demotion,
delete claim/execute, generation delete, and reconstruction
begin/reattest/unfreeze/reclaim. Only row state can authorize a delete; no
client-authored plan exists. The module does not call this route, and the
account alarm does not drive it: the alarm handles only publication expiry,
materialization and reservation sweeps.

**Lifecycle, enrollment, recovery.**
- **Genesis.** Genesis is `POST /a/:id/lifecycle` `genesis_create` under an
  account JWT only. If an engram-enable attestation header is present, the
  account object verifies it. The same route
  carries reseed and its confirm/override, purge request, quota, retention
  policy, entry-floor release and reclaim-unknown.
- **Purge.** `DELETE /a/:id/purge` (worker token) deletes R2 objects in
  resumable 1,000-key slices, and only after a purge request has set
  `purging`.
- **Second device.** A second device enrolls through the three-blob
  REQUEST/CHALLENGE/APPROVE ceremony (`enrollment.rs`, SAS-confirmed). An
  enrolled device then adds it with `ControlHeadCas` on `/roster`, fenced on
  the exact expected head.
- **Recovery.** The recovery code opens the Argon2id-keyed wrapper
  (`wrapper.rs`), which is stored through `PUT/GET /wrapper/:locator`. That
  yields the key material to append a recovery-reset control record.

## Code map

| Area | Owner |
|---|---|
| Object envelope, key derivation, type caps, edge limit | `engram-core/src/envelope.rs` |
| Control chain, roster fold | `engram-core/src/control.rs` |
| Signed requests, operation bytes | `engram-core/src/signed_req.rs` |
| Genesis, recovery wrapper, enrollment | `engram-core/src/{account,wrapper,enrollment}.rs` |
| Catalog and capture mechanisms | `engram-core/src/catalog.rs`, `staging.rs`, `capture_db.rs` |
| Dedup map, chunker | `engram-core/src/{dedup,chunker}.rs` |
| Restore engine | `engram-core/src/restore.rs` |
| Publish wire types, receipts | `engram-core/src/client_ops.rs` |
| Row model, `AccountRows`, `MemRows`, effects | `engram-core/src/cloud/rows.rs` |
| Reclamation, reconstruction | `engram-core/src/cloud/{reclamation,reconstruction}.rs` |
| Sync, device-auth helpers, worker tokens | `engram-core/src/cloud/{sync,gateway}.rs`, `worker_token.rs`, `jwt.rs` |
| Session lease and tokens | `engram-core/src/cloud/{session_lease,session_gateway,token}.rs` |
| Local store and migrations | `engram-store/src/lib.rs` |
| Daemon, management ops, capture scheduling | `engram-module/src/main.rs`, `fleet.rs`, `config.rs` |
| Cloud HTTP client, publish driver | `engram-module/src/cloud.rs` |
| Session writer, lease driver | `engram-module/src/session/` |
| Edge routing, credential tables, size caps | `engram-worker/src/lib.rs`, `auth.rs` |
| Object PUT/GET | `engram-worker/src/objects.rs` |
| Account DO, alarm, route dispatch | `engram-worker/src/account_do.rs`, `routes_v2.rs`, `*_routes.rs` |
| SQL rows, publish processing, sweeps | `engram-worker/src/rows_sql.rs` |
| Session DO | `engram-worker/src/session_do.rs`, `session_sql_state.rs` |

## Deeper documents

- `CLOUD_PLANE_V2.md`: the cloud-plane design (rows, routes, publish, quota,
  sync). `CLOUD_PLANE_V2_PAGEMAP.md` covers page maps, and
  `CLOUD_PLANE_V2_RECLAMATION.md` covers retention, reclamation and
  reconstruction. These are design text; where they differ, the code wins.
- `CUTOVER_RUNBOOK.md`: the operator runbook for moving an account onto this
  plane.
- `RESTORE_CONTRACT.md`: the cross-module unit restore contract.
- `SESSION_WRITER_CONTRACT.md`: session writer error set and wire mapping.
- `RETENTION.md` and `DESTRUCTIVE_AUTH.md`: design drafts, marked not
  implemented.
- `engram-worker/METERING.md` describes an earlier gateway. The edge still
  posts meter deltas to the account object's `/meter` path, which no current
  route handles.
