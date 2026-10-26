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

**engram-core**: pure logic, no I/O. It holds the envelope and key
derivation, the control chain and roster fold, signed requests, account
ceremonies, the recovery wrapper and enrollment codec, capture and staging,
the restore engine, and the publish wire types. Under `cloud/` it holds the
`AccountRows` row model with an in-memory `MemRows`, the reclamation and
reconstruction decisions, sync, and session lease/token logic. Client-only
modules sit behind the `client` feature and database capture behind
`capture-db`; the Worker builds core without either.

**engram-store**: the module's local SQLite store (`MIGRATIONS` plus
`EngramStore` in one file). It holds generations, the staging journal,
publication reservations with their claim batches and receipts, and the
restore journal. Lease and migration mechanics come from `cortexkit-store`.

**engram-module**: the daemon. It speaks subc and registers the management
surface (`backup.*`, `restore.*`, `engram.*`, `session.*`). It discovers
catalogs, schedules capture, drives the cloud client, and runs the session
writer, unit restore and the keystore. Its separate `agent-sync` internal
service exposes identity-log and opaque record operations; Entorhinal owns
checkout-claim semantics in `record.*` bodies, not engram.

**engram-worker**: the cloud plane (wasm). The edge authenticates, classifies
routes, and serves object and wrapper PUT/GET itself. Everything else goes to
the account Durable Object, which dispatches by route family over `SqlRows`.
The agent-sync route families are identity-log and record; there are no
checkout-claim HTTP routes. Existing claim rows in older accounts are preserved
but inert until account purge, and new accounts do not create the retired claim
table. The session Durable Object owns session leases, token heads and the
settlement outbox.

**engram-worker-harness**: runs the real Worker under local `wrangler` for
`real_worker_e2e.rs`. It never addresses a deployed Worker.

## Rules that bite

- **Every Durable Object read is a narrow SQL read.** State is accessed through
  `AccountRows` methods that are keyed or paged (cursor plus a cap of about 256).
  Variable key sets are chunked at 90 bind parameters (`SQL_BIND_PARAM_CAP`).
  Nothing loads the whole account. Work that can exceed one page is split into
  pages whose progress lives in a staged or task row, not in a larger
  transaction.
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
  objects are emitted at about 1.25 MiB of ciphertext. `/publish` bodies
  are capped at 16 MiB + 64 bytes (`MAX_PUT_BYTES`), sync at 64 KiB, and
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
Repo capture separately calls Entorhinal's management `enumerate {}` as the
daemon-attested `reserved:engram` on every capture. Only projects' currently
`bound` root records qualify, never workspace roots or worker worktrees. No
cached/configured list is used. An unavailable, refusing or malformed reply
skips repo backup with a named log/status reason; module backup still proceeds.
Each checkout opts in with a tracked root `.engram` file. Its v1 format is the
UTF-8 include list documented in `engram-core/src/repo_backup.rs`: one relative
file or recursive directory per line, optional trailing `/`, `#` comments and
blank lines. Globs (`*`, `?`, `[`), negation (`!`), absolute paths, `..` segments,
`.git` components and `.engram` itself are refused by name. Invalid lines or
linked roots/listed path components reject only that repo; links inside trees
are skipped and reported. Missing listed paths are per-line notes; missing
registered checkouts are skips, not deletion of prior backups. There is no
`workspaceRoots` config key: old configs refuse with the migration message.
Repo entry IDs encode the absolute checkout path and included relative path.
Journaled original-path restore requires that exact checkout to be a bound root
in a fresh enumeration. Otherwise the caller must give `targetRoot`; mixed
module/repo selections also require it. Undo trees, pre-restore copies and boot
recovery retain their existing safety contract.
`scheduler.rs` decides cadence from power and network class: a full catalog
capture runs on a daily cadence, and a capture past its hard bound runs
whatever the power. No filesystem, session or other event triggers a capture on
any OS: the scheduler's event input is hard-wired off. Accesses, owners,
extended attributes and alternate data streams are not captured on any OS,
which is a blanket limitation rather than a per-item report, and Windows
documents its own gaps in `SCHEMAS.stage2.md`. `staging.rs` captures each entry
by its `CaptureMechanism`:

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

Catalog entries may opt a portable filetree into a later read with
`"capture": "after_databases"`. It is valid only for a filetree entry in the
captured (`portable`) class; unknown values and other mechanisms reject that
module's descriptor. Fleet capture runs the unbudgeted mechanisms, ordinary
filetrees, PageDb entries, and then these late filetrees. Therefore the late
entry's source walk starts only after every WholeDb and PageDb entry in that
generation has finished reading its source. A missing source still follows the
normal carry-forward and skip-report behavior. This field is capture timing,
not a cross-entry restore transaction.

**Publish** (`cloud.rs::publish`, `rows_sql.rs::process_publish`). Every request
is `POST /a/:id/publish` with a worker token and a JSON `PublishEnvelope` that
carries the expected control head. A mismatch refuses with
`control_head_mismatch`.
1. `Reserve { pub_id, bytes, expires_at }` debits `used_bytes` against the
   quota and inserts a reservation row. The reply is a signed reservation
   token.
2. `ClaimBatch` (≤256 claims of `(id, type, wire_len, wire_b3)`) classifies
   each claim. **Reuse** means the id is already Live with the same binding.
   A Reuse claim gets only a hold row. An **Upload** gets a pending row and a
   hold row. The reply is a claim receipt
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
outbox are forwarded to the session object's rows. Each accepted token CAS
stores an outbox entry and arms the session object's alarm. The alarm delivers
each entry to the account object's internal `/account/<id>/session-settle`
route, which the edge never forwards and which is MAC-checked under a key
derived from `RECEIPT_KEY`. There, in one transaction, the account object
makes this session's R2-verified claims `Live` and adds them to the holder's
session roots. It refuses expired and pre-reseed claims without a refund. The
session object deletes the entry once the account has answered; devices
cannot acknowledge entries themselves. A terminal
refusal is instead recorded on the entry and shown by lease reads. A
transient failure retries with backoff. A claim still `Claimed` at its expiry
is retired to `DeletePending` by the account alarm's reservation sweep, and
charged off once at delete-confirm. Roots attestation makes the same R2 size
and `b3` check before a root becomes `Live`. `SESSION_WRITER_CONTRACT.md` fixes the
writer's closed error set and the settlement refusal codes.

**Reclamation.** Retention and deletion are server-side row policy
(`cloud/reclamation.rs`, `cloud/reconstruction.rs`), driven by the account
alarm (`engram-worker/src/reclamation_tasks.rs`): each alarm runs one bounded
page of entry demotion, delete claim/execute, or generation delete, with its
progress in a task row. Only row state can authorize a delete; no
client-authored plan exists, and the module never asks for one. The
`POST /a/:id/reclamation` route exposes the same operations directly, plus
reconstruction begin/reattest/unfreeze/reclaim, but only behind the test-only
binding; production deployments do not serve it.
An object that has lost its last reference waits a reclamation grace of 7 days
(`RECLAMATION_GRACE_DAYS`, server clock) before it can be claimed for deletion.
Retention has already released the data by then; the grace is an undo window
on the cloud's own deletion decision, not extra retention.

**Lifecycle, enrollment, recovery.**
- **Genesis.** Genesis is `POST /a/:id/lifecycle` `genesis_create` under an
  account JWT. With `ENGRAM_ENFORCE_ATTESTATION=1`, an engram-enable attestation
  is required; every supplied attestation is verified and bound to the account,
  genesis record hash (including device and recovery keys), and wrapper locator.
  With enforcement unset, the attestation remains optional. The same route
  carries reseed and its confirm/override, purge request, quota, retention
  policy, entry-floor release and reclaim-unknown.
- **Purge.** `DELETE /a/:id/purge` (worker token) deletes R2 objects in
  resumable 1,000-key slices, and only after a purge request has set
  `purging`. The persisted `purge_followup` checkpoint fences genesis and
  ownership creation from the row wipe through the final R2 sweep, with a
  second check inside ownership transactions. Each sweep page is persisted
  before re-reading object and wrapper ownership, including ownership that
  precedes genesis. After draining admitted wrapper writers, a paged wrapper-only
  pass removes unowned bytes left by failed rollback deletes before clearing the
  checkpoint; the durable phase and cursor preserve that obligation across retries.
- **Second device.** A second device enrolls through the three-blob
  REQUEST/CHALLENGE/APPROVE ceremony (`enrollment.rs`, SAS-confirmed). An
  enrolled device then adds it with `ControlHeadCas` on `/roster`, fenced on
  the exact expected head.
- **Recovery.** The recovery code opens the Argon2id-keyed wrapper
  (`wrapper.rs`), which is stored through `PUT/GET /wrapper/:locator`. That
  yields the key material to append a recovery-reset control record.

## Code map

Paths are relative to each crate's `src/` (core, module, worker).

| Area | Owner |
|---|---|
| Envelope, key derivation, type caps, edge limit | core `envelope.rs` |
| Control chain and roster; signed requests | core `control.rs`, `signed_req.rs` |
| Genesis, recovery wrapper, enrollment | core `account.rs`, `wrapper.rs`, `enrollment.rs` |
| Capture mechanisms, chunking, dedup | core `catalog.rs`, `staging.rs`, `capture_db.rs`, `chunker.rs`, `dedup.rs` |
| Restore engine | core `restore.rs` |
| Publish wire types, receipts | core `client_ops.rs` |
| Row model, effects, `MemRows` | core `cloud/rows.rs` |
| Reclamation, reconstruction | core `cloud/reclamation.rs`, `cloud/reconstruction.rs` |
| Sync, device auth, worker tokens | core `cloud/sync.rs`, `cloud/gateway.rs`, `worker_token.rs`, `jwt.rs` |
| Session lease and tokens | core `cloud/session_lease.rs`, `session_gateway.rs`, `token.rs` |
| Local store, migrations | `engram-store/src/lib.rs` |
| Daemon, management ops, catalogs | module `main.rs`, `fleet.rs`, `config.rs` |
| Cloud client, publish driver; session writer | module `cloud.rs`; `session/` |
| Edge routing, credentials, size caps | worker `lib.rs`, `auth.rs` |
| Object PUT/GET | worker `objects.rs` |
| Account DO, agent-sync and other route families; SQL rows, publish, sweeps | worker `account_do.rs`, `routes_v2.rs`, `*_routes.rs`, `rows_sql.rs` |
| Session DO | worker `session_do.rs`, `session_sql_state.rs` |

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
