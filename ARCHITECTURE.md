# Architecture

Engram is encrypted, zero-knowledge backup for the CortexKit fleet. A local
daemon module (`ck-engram`) captures the stores other modules declare, seals
every object client-side, and publishes generations to a cloud plane: one
Cloudflare Worker, two Durable Object classes and one R2 bucket. Each object
gets its own XChaCha20-Poly1305 key, derived by HKDF-SHA256 from a backup
master key (BMK) the server never sees; the info string binds the role, format,
account, key epoch, object type, object id and encoding (`envelope.rs`
`object_key`). The cloud plane holds no keys and has no decryption code. It
verifies structure (signatures, control records, sizes, digests) and keeps the
account's accounting as SQL rows.

Engram also carries three things that are not backups, over the same keys and
cloud account: session streams (modules' durable conversation logs, used for
backup and for moving an agent between machines), Entorhinal's identity log and
records, and Magic Context's memory streams.

## Crates

**engram-core**: pure logic, no I/O. The envelope and key derivation, the
control chain and roster fold, signed requests, account ceremonies, the
recovery wrapper and enrollment codec, catalogs, capture and staging, the
manifest and its index pieces, the restore engine, the publish wire types, and
the session, cut, agent-sync and device-stream wire formats. Under `cloud/` it
holds the `AccountRows` row model with an in-memory `MemRows`, the reclamation
and reconstruction decisions, sync, session lease and token logic, and the
device-stream append decision. Features: `client` (zstd, MessagePack, file
permissions) and `capture-db` (rusqlite, implies `client`) are on by default;
the Worker builds core with neither.

**engram-store**: the module's local SQLite store (`lib.rs`: `MIGRATIONS` and
`EngramStore`; `retention.rs`: session trim and checkpoint state). It holds
generations and their capture skips, publication reservations, attempts and
claim batches, the restore journal and unit-restore runs, the session WAL,
per-record index, leases, cuts and trim state, enrollment and key-rotation
intents, the dedup map, scheduled verify runs, capture failure and descriptor
rejection latches, PageDb slab death times and the last publish failure. Lease
and migration mechanics come from `cortexkit-store`. The staging journal is a
file in each generation's staging directory, not a table.

**engram-module**: the daemon. It speaks subc and serves four routes:
- a management surface (`backup.*`, `restore.*`, `engram.*`, and operator
  `session.*` ops), concurrency `ModuleManaged`;
- internal service `agent-sync`: `identity_log.*` and `record.*`, admitted only
  for the daemon-attested, unscoped `reserved:entorhinal`;
- internal service `session-door`: participant session streams
  (`session.admit`, `read`, `cover`, `offsets`, `digest`, `checkpoint`,
  `trim`) for any daemon-attested unscoped module, and `cut.*`, admitted only
  for `reserved:entorhinal`;
- internal service `device-streams`: `stream.append`, `read`, `heads`,
  admitted only for `reserved:magic-context`.

It discovers catalogs, schedules capture and verify, drives the cloud client,
runs the session writer and lease driver, unit restore and the keystore, and
writes its own `engram-catalog.json` at startup (its store is class `rebuild`,
so engram does not back itself up).

**engram-worker**: the cloud plane (wasm). The edge authenticates, classifies
routes, enforces body caps, and serves object and wrapper PUT/GET itself.
Everything else goes to the account Durable Object, which dispatches by route
family over `SqlRows`. The session Durable Object owns session leases, token
heads and the settlement outbox. Retired checkout-claim rows in older accounts
are kept but inert; no route reads them and new accounts never create the table.

**engram-worker-harness**: runs the real Worker under a local Worker runtime
(`workerd`/Wrangler) for the real-cloud tests. It never addresses a deployed
Worker.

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
  objects and index pieces are emitted at about 1.25 MiB of ciphertext. No PUT
  or signed-operation body may exceed `MAX_PUT_BYTES` (16 MiB + 64 bytes),
  which also caps `/publish`. `/sync` is capped at 64 KiB, `/auth` at 4 KiB,
  and each agent-sync, cut and stream route has its own cap
  (`account_route_content_length_limit`). Declared lengths are checked before
  buffering, and an object PUT without `Content-Length` is refused with 411.
  The production edge drops request bodies of 6 MiB and more, so no object
  class may grow toward the 16 MiB read caps.
- **Capability is the route** (`account_route_credential_denial`). Worker
  tokens are refused on `/lifecycle` and `/recovery`, which take the account
  JWT (human, CortexKit identity). Account JWTs are refused on publish, roster,
  restore, session, reclamation, generations, purge, identity-log, record,
  session-index, cut, stream and stream-heads, which need a device worker
  token. `/chain` admits both, because a machine recovering after losing every
  device has only the account JWT. The edge forwards the device pseudonym
  header only from a verified worker token, and the account object checks that
  device's roster membership on every POST and DELETE outside agent sync.
- **A pending row is never evidence of a PUT.** Before admitting an uploaded
  member, the account object runs `R2.head` and checks its size and `b3`
  metadata.
- **Nothing escapes as a bare 500.** The edge, the Durable Objects and each
  route family wrap errors with the route name. Agent-sync and stream routes
  answer a typed `unavailable` instead.
- **Rebuilt requests copy headers only by allowlist.** The edge rebuilds every
  forwarded request, so any authorization header the Durable Object re-checks
  must be listed in `FORWARDED_AUTHZ_HEADERS`.
- **Test controls cannot reach production.** The `/test-*` routes, fault
  switches, test clock and row counters need both the `test-hooks` cargo
  feature, which only the harness builds, and the `TEST_ROW_COUNTERS` binding
  (`test_hooks_enabled`). The deploy build compiles them out.
- **Destructive management ops need the person.** Purge, unenroll, retention
  and quota changes, revoke, recovery and its confirmation, enrollment
  approval and completion, export, restore (`restore.run`, `restore.unit`),
  retirement backfill and session force-take or park repair first ask the
  daemon for operator confirmation (`operator_confirm.rs`; the summaries are
  in `approval.rs`). On macOS that is Touch ID; daemons on other systems have
  no confirmation provider yet and refuse.

## Capture

**Discovery.** `fleet.rs` walks `<data_home>/cortexkit/*/engram-catalog.json`.
Entry ids are `<module_id>/<name>` with a non-empty name, and `repo/` is
reserved for engram's own repo entries. A malformed descriptor, or one naming
an absent source, is isolated to its module: that module's entries carry their
previous generation's copies forward, health degrades with a
`descriptorRejection`, and every other module is captured as usual. A declared
portable source that has never been captured and is still absent shows only in
metrics (`absentPortableSources[].everCaptured: false`).

**Classes and mechanisms** (`catalog.rs`). Only `portable` entries are
captured; `device-local`, `rebuild` and `excluded` entries are not, and
`excluded` needs a written reason. Captured mechanisms are `filetree`,
`whole-db` and `page-db`; `owner-export` and `log-stream` are declared but
unimplemented. `writer_interaction` says how capture meets the writer:
`backup-api-live` (the default), `read-transaction-live` (required for
page-db) or `quiesce-required` (engram asks the owner to pause writes over the
capture-hold call, `capture_hold.rs`).

- *Filetree*: walks regular files, refusing symlinked roots and reporting
  skipped non-regular entries. Files up to 1 MiB are concatenated into packs
  (sealed `Slab` objects named by slices, hot and cold packed separately;
  `filetree_pack.rs`, `FILETREE_PACKING.md`); larger files use CDC chunks.
  Everything is zstd-compressed and sealed.
- *WholeDb*: SQLite online-backup snapshot into private staging, integrity
  check, then CDC. The plaintext snapshot is deleted before return.
- *PageDb*: reads pages through the SQLite pager (`sqlite_dbpage`, enabled in
  `.cargo/config.toml`) on a `mode=ro` connection of a WAL database, and
  refuses when the `-wal` companion is missing. Changed pages are packed into
  encrypted slabs. A page map (a `Base`, or a `Patch` chained by `prev`/`seq`)
  records each page's digest, slab and offset. Page maps are object type
  `PageMap`, split into chunks under the edge ceiling. Per-entry slab death
  times are stored with the head map. Besides the liveness and closure-cap
  repack rules, a capture repacks live slabs whose dead slots were first seen
  at least 14 days ago (`PAGE_VERSION_MAX_AGE_MS`); unknown death times start
  at the current capture, so upgrades and restores do not cause mass repacks.
  Status reports the oldest known dead page-version age, or null.

Both database mechanisms back up free leaf pages as zeros, so bytes of deleted
rows that SQLite leaves in freed pages never reach a backup; an inconsistent
freelist zeroes nothing. A page-db entry may name `exclude_tables`: inside the
same read transaction the capture backs up a masked image in which each
excluded table and its indexes are an empty root, their other pages are free
zero pages, and the freelist and page 1 are rebuilt (`page_exclude.rs`). The
masked image is a valid database. Foreign keys from kept tables into excluded
ones are refused; triggers that maintain excluded tables produce warnings in
`catalog_check`.

**Repos.** On every capture engram calls Entorhinal's management
`enumerate {}` as `reserved:engram` (`repos.rs`). Only projects' currently
`bound` root records qualify, never workspace roots or worker worktrees, and no
cached list is used. An unavailable, refusing or malformed reply skips repo
backup with a named reason; module backup still proceeds. Each checkout opts in
with a git-tracked root `.engram` file, a UTF-8 include list documented in
`engram-core/src/repo_backup.rs`: one relative file or recursive directory per
line, optional trailing `/`, `#` comments and blank lines. Globs (`*`, `?`,
`[`), negation (`!`), absolute paths, `..` segments, `.git` components and
`.engram` itself are refused by name. Invalid lines or linked roots or path
components reject only that repo; links inside trees are skipped and reported.
A missing listed path is a per-line note; a missing checkout is a skip, never a
deletion of earlier backups. Repo entry ids encode the absolute checkout path
and the included relative path. Restoring to the original path requires that
checkout to be a bound root in a fresh enumeration; otherwise the caller gives
`targetRoot`, as mixed module and repo selections must.

**Order and cadence.** A fleet capture runs `FLEET_CAPTURE_PASSES`: whole-db
entries, ordinary filetrees, page-db entries, then filetrees marked
`"capture": "after_databases"` (valid only on portable filetrees). So a late
entry's walk starts only after every database entry of the generation has
finished reading its source. Within a pass, a module's entries are captured
serially in its catalog's `entries` order. The scheduler (`scheduler.rs`, a
five-minute sampler) runs a full capture once the last one is 24 hours old, and
at 72 hours whatever the power state. No filesystem or session event triggers a
capture: the event input is hard-wired off. On a metered network capture still
stages locally and upload waits. Capture stops after three staged generations
await publication, and after three consecutive real failures in an unchanged
environment (a new executable, catalog, config or source re-arms it; a
successful run resets the streak). Owners, ACLs, extended attributes and
alternate data streams are not captured on any OS; Windows lists its own gaps
in `SCHEMAS.stage2.md`.

**Object cap.** A generation's closure may hold at most 65,536 objects. The
capture budgets page-db entries to fit and, when repo entries push it over,
leaves out repo entries largest first (ties by entry id), carrying each one's
newest published copy if that still fits. It records `repo_over_backup_limit`
skips, names them in health, and publishes the rest. Module entries are never
left out: if modules alone exceed the cap, the capture refuses
`generation_closure_over_cap`.

**Staging.** Sealed objects, the manifest root, its newly sealed index pieces
and an encrypted staging journal (`staging_journal.rs`, MessagePack, local
only) land in a staging directory behind one fsync barrier. The generation is
then recorded in engram-store. A capture that runs offline still stages; its
reuse is checked against the newest published head at publish time, and a stale
base is recaptured once before claiming.

## Manifest format

`commit.rs`, `commit/pieced.rs`. Every capture writes a pieced index: a small
signed root plus index pieces. No flag selects the old format; readers read
both forever.

- *Root.* One `Manifest` object (sealed zstd) with `{header_len, header, sig,
  body_len, body}` framing, `SignedCommit` and `CommitHeader`. The header sets
  `fmt_features` bit 0 (`PIECED_INDEX`). The body is a layout version, one
  101-byte `ObjRef` row per piece (digest = `piece_digest`, raw length,
  encoding, key epoch, wire length and wire BLAKE3), and an entry table sorted
  by entry id. Each table entry holds the entry's metadata (adapter version,
  class, capture stamp, cursor authority), its item count and its spans
  `(piece index, first item, item count)`. `entries_hash` covers this body, so
  the signature binds every piece row and every entry's metadata. `state_root`
  keeps its definition over the full entries. A root without the bit carries
  the old unpieced entry body. A reader refuses any other feature bit with
  `UnknownFeatureBits`.
- *Pieces.* Object type `IndexPiece` (10), role Index, with PageMap's caps.
  The plaintext is a list of segments, each an entry id, a first item, and
  that entry's items in that range. Pieces never hold capture stamps or other
  entry metadata, so an entry whose items did not change produces the same
  piece bytes in the next capture. `piece_digest` is BLAKE3 over
  `engram/v1/index-piece` and the plaintext.
- *Packing.* Deterministic. Entries are grouped by repo checkout or by module,
  and a piece never mixes groups. The plaintext budget is 1,310,688 bytes, so a
  sealed piece stays at or under 1,310,763 wire bytes. A large entry splits
  across pieces item by item. An entry with no items has no span. An item too
  large for an empty piece refuses the capture with
  `index_item_over_piece_budget`, and a root over the edge ceiling refuses with
  `manifest_exceeds_upload_limit`; neither drops entries.
- *Reuse.* A piece whose digest matches a row in the newest published
  generation's authenticated root reuses that row unchanged (object id, key
  epoch, encoding, lengths, wire BLAKE3), with no re-seal and no upload. A
  reused piece stays in the staging directory of the generation that sealed
  it. An unpieced base seals every piece fresh.
- *Loading.* Readers authenticate the root (header, signature, commit hash,
  key epoch, control head, `entries_hash`, then the root tables, refusing
  `PieceLayoutMismatch`). They then call the one loader, `load_entries`, with
  a piece source and a selection. For each piece it uses, the loader checks, in
  order, fetch success (`PieceFetchFailed`), presence (`PieceMissing`), wire
  length and BLAKE3 (`PieceWireMismatch`), the key for the row's epoch
  (`PieceKeyUnavailable`), envelope open (`PieceOpenFailed`), plaintext length
  and digest (`PieceDigestMismatch`), and segments against spans
  (`PieceLayoutMismatch`). A selection naming every entry also checks
  `state_root`. No caller decodes pieces outside the loader.
- *Sources.* Restore, `restore.unit`, capture reuse and local-source verify
  read pieces from the generation's staging directory, then other staging
  directories, then the cloud. Cloud-source verify reads every piece from the
  cloud. Export reads staging, then the cloud, and writes each piece's
  verified wire beside the root. A local not-found falls through to the next
  source; any other local error, or a cloud transport or auth failure, is a
  fetch failure, never "missing".
- *Rollback is one-way.* A daemon below the build that introduced
  `PIECED_INDEX` fails closed on a pieced generation, which breaks its dedup
  rebuild and PageDb head-map read, so rolling the daemon back past that build
  is not supported. Deploy a Worker that admits `IndexPiece` before placing a
  daemon that writes it.

## Publish

`cloud.rs::publish`, `rows_sql.rs::process_publish`. Every request is
`POST /a/:id/publish` with a worker token and a JSON `PublishEnvelope` that
carries the expected control head; a mismatch refuses with
`control_head_mismatch`.
1. `Reserve { pub_id, bytes, expires_at }` debits `used_bytes` against the
   quota (stored 0 means the 10 GiB default) and inserts a reservation row. The
   reply is a signed reservation token. A full account refuses
   `publish_storage_ceiling_exceeded`, which the module persists as its last
   publish failure and reports in health.
2. `ClaimBatch` (≤256 claims of `(id, type, wire_len, wire_b3)`) classifies
   each claim. **Reuse** means the id is already Live with the same binding and
   gets only a hold row. An **Upload** gets a pending row and a hold row. Index
   pieces are claimed like any other object; the root keeps its own Manifest
   claim. The reply is a claim receipt signed with `RECEIPT_KEY`. The module
   persists batches and receipts, so a retry reuses them rather than minting
   new ids.
3. `PUT /o/:id` for the Upload set only. Session tails use the same route with
   a session-domain receipt. The edge verifies the receipt and batch headers
   (`x-engram-claim-*`), the length, the digest and the header type, then writes
   create-if-absent with R2 metadata `{b3, len, res}`. No Durable Object call is
   made.
4. `HeadCasBegin` stores the `PublicationDeclaration` (entries, closure,
   support edges; caps of 4,096 entries, 65,536 objects and 2^20 edges) and a
   staged generation, fenced on the device's expected head. Index pieces are
   closure members with a support edge from every entry whose items they hold,
   so retention, reclamation and restore pins protect them as they protect
   chunks. `HeadCasPage` replays the declaration in 256-record pages that must
   match exactly; each page's objects are R2-head verified. `HeadCasCommit`
   requires every page. It refunds unspent allotment, marks the generation
   Retained, upserts the head and queues a `PublicationMaterialize` task, which
   flips claims to Live, or to DeletePending when they are outside the closure.
5. An abandoned publication expires: the account alarm rolls staged rows back
   page by page, and a reservation sweep releases expired reservations.

## Restore and verify

`restore.rs` plans a generation from its manifest: relative, collision-free
paths under Unicode caseless folding, with optional subsets; on Windows it
refuses names the filesystem cannot hold. `restore.run` authenticates the root and resolves its
selectors against the entry table first, then loads only the pieces the
selected entries' spans name, so an unselected entry's unavailable piece does
not block it; with no selector it loads everything and checks `state_root`.
`restore.unit` selects by item path and loads every piece. Restore fetches
objects from staging or the cloud, verifies and decrypts them into a private
temp tree under `<targetRoot>/<entry key>/`, then installs through the journaled
states `Prepared → Installing → Installed → ValidatedOffline → Committed`, with
rollback. The journal is in engram-store and boot recovery finishes or rolls
back any unfinished run. A target held open refuses `target_in_use`. Cloud
restores hold a generation pin (`/restore` `pin_set`, `pin_renew`,
`pin_release`). Every restore reply names the generation's signing machine
(`origin {author, thisMachine}`) and warns `restore_from_another_machine`.
A module entry is restored beside the live store, never over it: the owner
module installs it, and `restore.unit` hands the restored tree to the owner's
import (`restore_unit.rs`, `RESTORE_CONTRACT.md`). A repo entry may restore to
its original checkout path, as described under Repos.

`backup.verify` checks a published generation: manifest, every page map, and a
sample of data objects, from staging or the cloud. The scheduler runs a sampled
cloud verify of the newest published generation daily (8 objects per entry).
Failures are classed `integrity` (missing or corrupt) or `cloud_read_error`
(a server error); a run whose failures are all read errors is `inconclusive`,
not failed. Object reads retry server errors, except a typed 503. `engram.export_generation` writes a generation's whole
encrypted closure and the keystore to a private directory.

## Sync and token mint

A device learns the current head without any JWT: `GET /sync-challenge`
returns a stateless challenge, and `POST /sync` carries a device-signed request
plus an ephemeral X25519 key. The account object checks roster membership and
consumes the challenge nonce, then answers with `SyncStateView` (account
generation, control head) sealed to that key. Both routes are rate limited per
source. The module then calls `POST /a/:id/auth`, a bearer-less device-signed
`DeviceAuth` fenced on the exact control head, and the account object mints a
worker token: an EdDSA JWS of at most 30 minutes, verified by the edge against
`/.well-known/jwks.json`. A device the roster no longer lists is refused 403
`device_not_enrolled`.

## Session plane

**Writer.** A session container is identified by an opaque 16-byte
`sessionRef`. Records are appended to a local WAL and indexed with a running
SHA-256 per stream. The writer (`session/writer.rs`) uploads sealed tail slabs
and replaces the session's checkpoint token under a lease, then folds tails
into packed slabs: a fold is a signed commit (ESC1, or ESC2 on plane 3)
stored in a `Slab` envelope. A first copy with at least 4 MiB of unbacked WAL
and nothing uploaded folds directly from the WAL, without uploading tails.
Token CAS updates are spaced at least 250 ms per session.

**Cloud.** `SessionClaimBatch` runs on the account object, where the quota
ledger lives. Lease, `TokenHeadCas`, roots attestation and the outbox are
forwarded to the session object's rows. Each accepted token CAS stores an
outbox entry and arms the session object's alarm, which delivers it to the
account object's internal `/account/<id>/session-settle` route (never forwarded
by the edge, MAC-checked under a key derived from `RECEIPT_KEY`). There, in one
transaction, the account object makes the session's R2-verified claims `Live`
and adds them to the holder's session roots; it refuses expired and pre-reseed
claims without a refund. The session object deletes the entry once the account
has answered; a terminal refusal is recorded on the entry instead. A claim
still `Claimed` at its expiry is retired to `DeletePending`. Each claim records
whether a confirmed state ever named it: an `Abandoned` upload may be deleted
without the reclamation grace, a named one waits the full grace.

**Participant door.** Modules write their own streams through `session-door`.
The stream label is `reserved:<module_id>` from the daemon-attested caller,
never from the request. `session.admit {sessionRef, fromOffset, bytes}` appends
at most 1 MiB raw per call and requires `fromOffset` to equal the stream's
durable end (`offset_mismatch`); it is local work and never waits for an
upload. `session.offsets` reads `{durableOffset, cloudOffset}` locally;
`session.cover` runs the writer until everything admitted is in the cloud;
`session.read` reads flat byte ranges, from the cloud copy when local history
was folded away; `session.digest` answers the stream's SHA-256 from the local
index. Refusals are a closed, classified set (`STREAM_REFUSALS`,
`RETENTION_REFUSALS`).

**Cuts and moves.** Entorhinal moves an agent by sealing a cut: a signed cut
manifest naming each stream's end, published at `/a/:id/cut/:cutId`
(first-write-wins). `cut.seal`, `status`, `read`, `handoff`, `takeover`,
`accept`, `abort` and `release` drive it (`cut_ops.rs`). A cut-bound
`session.read` stops at the cut and returns the stream's SHA-256 from the
verified manifest, with `floor` and `midstate` once the stream is trimmed. An
empty cut (an agent with no sessions) is valid.

**Plane 3 trimming.** With `ENGRAM_CLOUD_PLANE_VERSION=3` (production),
participants may declare checkpoints (`session.checkpoint`) and raise a stream's
floor (`session.trim`); folds then write ESC2 commits and ESI2 indexes that
sign each stream's floor and SHA-256 midstate, and history below the floor is
pruned locally and released in the cloud. Unreleased cuts hold their history
until `cut.release`. Going back to plane 2 is not a safe rollback once plane-3
commits exist. Details: `SESSION_WRITER_CONTRACT.md`.

## Agent sync and device streams

`agent-sync` (`agent_sync.rs`, worker `agent_sync_routes.rs`) gives Entorhinal
an encrypted, signed identity log (`identity_log.append`, `read`) and
versioned opaque records (`record.read`, `read_many`, `cas`). Confirmed
records are kept in private local files, so `record.read` answers offline with
`stale: true`; a cloud version older than the confirmed floor refuses
`verify_failed`.

`device-streams` (`device_streams.rs`, worker `stream_routes.rs`,
`device-streams.md`) gives Magic Context one append-only memory stream per
device. The writer is bound from the device token; appends are fenced on
`seq = head + 1`, optionally on a role version, and debit the quota; an exact
resend returns the original sequence. `stream.read` returns every valid entry
before the first invalid one, and `stream.heads` lists every device's head.

## Reclamation and retention

Retention and deletion are server-side row policy (`cloud/reclamation.rs`,
`cloud/reconstruction.rs`), driven by the account alarm
(`reclamation_tasks.rs`): each alarm runs one bounded page of entry demotion,
delete claim and execute, or generation delete, with its progress in a task
row, about every six hours. Only row state can authorize a delete; there is no
client-authored plan. The account's retention keeps the newest
`keepGenerations` generations and those younger than `keepDays`
(`engram.retention_set`, a signed lifecycle act); an account with no policy
retires nothing. An object that has lost its last reference waits the
reclamation grace of 7 days (`RECLAMATION_GRACE_DAYS`, server clock) before it
can be claimed for deletion. Deletion leaves a small deletion marker
(`<account>/retired/...`) for disaster reconstruction. `POST /a/:id/reclamation`
exposes the same operations and reconstruction directly, but only with the test
controls; production deployments refuse it (`reclamation_owned_by_scheduler`).

## Lifecycle, enrollment, recovery

- **Genesis.** `POST /a/:id/lifecycle` `genesis_create` under an account JWT,
  carrying a device-signed genesis record. With
  `ENGRAM_ENFORCE_ATTESTATION=1` (production) an engram-enable attestation is
  required and bound to the account, genesis record hash and wrapper locator.
- **Signed acts.** Only `genesis_create` and a quota raise run on the account
  JWT alone. Purge, retention, entry-floor release, unknown-object reclaim, the
  reseed family and lowering the quota arrive as `signed_act`: a control-chain
  record (`RecordBody::Lifecycle`) signed by a roster device (the recovery
  authority for reseed override), verified, applied and appended in one
  transaction (`DESTRUCTIVE_AUTH.md`).
- **Purge.** `DELETE /a/:id/purge` (worker token) runs only after a signed
  purge act set `purging`, and deletes R2 objects in resumable 1,000-key
  slices. The persisted `purge_followup` checkpoint fences genesis and
  ownership creation from the row wipe through the final R2 sweep, and a paged
  wrapper-only pass removes unowned wrapper bytes before the checkpoint clears.
  Purging also deletes Entorhinal's records and the roster.
- **Second device.** Enrollment is the three-blob REQUEST, CHALLENGE, APPROVE
  ceremony (`enrollment.rs`, SAS-confirmed). The approving device appends the
  roster record with `ControlHeadCas` on `/roster`; the new device completes
  with sealed sync and its own worker token, so it needs no account JWT.
- **Recovery.** The recovery code opens the Argon2id-keyed wrapper
  (`wrapper.rs`, `PUT/GET /wrapper/:locator`). That yields the key material
  for a recovery-reset control record, which the machine appends through
  `/recovery` under the account JWT after reading `/chain`.
- **Revoke.** `engram.revoke` removes a device and rotates the keyset; the new
  BMK and recovery secret are derived from a journalled non-secret seed, so a
  crash mid-rotation resumes to the same keys.

## Metering

The account object buffers usage per hour (`usage_rows.rs`) and drains it to
the account service's usage ledger over the `USAGE_INGEST` service binding,
including the four product meters (`ENGRAM_PRODUCT_METERS=1`). The edge posts
read egress to the account object's `/meter` route. Independently, an hourly
`engram-account-state/v1` snapshot goes through `USAGE_INGEST.accountState`
when `ENGRAM_ACCOUNT_STATE=1`; its refusals never share or gate usage delivery
(`account_state.rs`, `engram-worker/METERING.md`).

## Code map

Paths are relative to each crate's `src/` (core, module, worker).

| Area | Owner |
|---|---|
| Envelope, key derivation, type caps, edge limit | core `envelope.rs` |
| Manifest root, index pieces, packer, `load_entries` | core `commit.rs`, `commit/pieced.rs` |
| Control chain and roster; signed requests | core `control.rs`, `signed_req.rs` |
| Genesis, recovery wrapper, enrollment | core `account.rs`, `wrapper.rs`, `enrollment.rs` |
| Catalogs, capture passes, staging, dedup | core `catalog.rs`, `staging.rs`, `staging_journal.rs`, `chunker.rs`, `dedup.rs`, `filetree_pack.rs` |
| Database capture, free-page zeroing, table exclusion | core `capture_db.rs`, `page_exclude.rs` |
| Object cap accounting; repo includes | core `reference_budget.rs`; `repo_backup.rs` |
| Restore engine | core `restore.rs`, `restore_fs.rs`, `native_paths.rs` |
| Publish wire types, receipts | core `client_ops.rs`, `publish.rs` |
| Row model, effects, `MemRows` | core `cloud/rows.rs` |
| Reclamation, reconstruction | core `cloud/reclamation.rs`, `cloud/reconstruction.rs` |
| Sync, device auth, worker tokens | core `cloud/sync.rs`, `cloud/gateway.rs`, `worker_token.rs`, `jwt.rs` |
| Session lease, tokens, session formats | core `cloud/session_lease.rs`, `cloud/session_gateway.rs`, `cloud/token.rs`, `commit/session_v2.rs`, `session_index.rs` |
| Agent-sync, cut and device-stream wire | core `agent_sync.rs`, `cut.rs`, `device_stream.rs`, `cloud/device_stream.rs` |
| Local store, migrations, session retention | `engram-store/src/lib.rs`, `retention.rs` |
| Daemon, management ops, scheduler, health | module `main.rs`, `config.rs`, `signals.rs` |
| Fleet discovery, repos, object-cap skips | module `fleet.rs`, `repos.rs`, `repo_budget.rs` |
| Operator confirmation | module `operator_confirm.rs`, `approval.rs` |
| Cloud client, publish driver | module `cloud.rs` |
| Session writer, lease driver, door, cuts | module `session/`, `session_door.rs`, `cut_ops.rs` |
| Agent sync, device streams | module `agent_sync.rs`, `device_streams.rs` |
| Unit restore, export, keystore | module `restore_unit.rs`, `export.rs`, `keystore.rs` |
| Edge routing, credentials, size caps | worker `lib.rs`, `auth.rs` |
| Object and wrapper PUT/GET | worker `objects.rs`, `wrapper_routes.rs` |
| Account DO, route families, SQL rows, publish | worker `account_do.rs`, `routes_v2.rs`, `*_routes.rs`, `rows_sql.rs` |
| Reclamation alarm | worker `reclamation_tasks.rs` |
| Session DO | worker `session_do.rs`, `session_sql_state.rs` |
| Metering, account state | worker `metering.rs`, `usage_rows.rs`, `product_usage.rs`, `account_state.rs` |

## Deeper documents

- `CLOUD_PLANE_V2.md`: the cloud-plane design (rows, routes, publish, quota,
  sync). `CLOUD_PLANE_V2_PAGEMAP.md` covers page maps and
  `CLOUD_PLANE_V2_RECLAMATION.md` retention, reclamation and reconstruction.
  These are design text; where they differ, the code wins.
- `SESSION_WRITER_CONTRACT.md`: session writer, participant door, refusal
  sets and plane-3 formats.
- `RESTORE_CONTRACT.md`: the cross-module unit restore contract.
- `AGENT_SYNC.md`: the agent-move design (draft) and the cut wire shapes.
- `device-streams.md`: the memory-stream wire contract.
- `SCHEMAS.stage2.md`: management operation schemas and reply caps.
- `FILETREE_PACKING.md`, `DECLARATION_PAGING.md`: implemented designs.
- `DESTRUCTIVE_AUTH.md`: signed lifecycle acts (implemented).
- `engram-worker/METERING.md`: usage metering and account-state snapshots.
- `RETENTION.md`, `OBJECT_BUDGET.md`: drafts, not implemented.
- `CUTOVER_RUNBOOK.md`: the runbook used to move the account onto plane v2.
- `CI.md`: CI workflows and gates.
