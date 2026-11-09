# Cloud Plane v2 — design draft 10

Status: DRAFT 10. Nine panels; the second read-back found NO blocker (three text fixes folded). The read-back (sections 5 against 7.3) found
ONE blocker — Reuse claims created no row for `open_holds_on` to see — and
four consistency majors, folded (changelog file). The seventh found no
mechanism blocker. The sixth found the last blocker —
draft 6 assumed a post-abort retry re-presents the same binding, and the
shipped writer does not guarantee it. Nothing is
built. Premise unchanged: unreleased product, wipe is free, no migration.


Reviewers: this file is split for package budgets. Section 7 (retention,
reclamation, invariants, scheduler, reconstruction) is `CLOUD_PLANE_V2_RECLAMATION.md`;
the per-draft changelogs are `CLOUD_PLANE_V2_CHANGELOG.md`. The three files are one
design at one commit; section numbers are shared.

## 0. Why (the incident ledger this design answers)

| Incident class | Occurrences | Root decision |
|---|---|---|
| Durable Object OOM on wide hydration | 10 operations narrowed one at a time; restore pin failed 2026-09-07 | account modelled as in-memory collections, hydrated per request |
| Reclamation could not run | 14 "walls"; the inventory walk takes ~1 day; the migration ceremony took 8.7 h | server treated as blind to closures; GC is a client-authored mark-sweep plus a bolted-on registry |
| Stranded device, human login required | 2 production-dark incidents, purge self-deadlock, projected heads, a 32-caller credential audit | token mint fenced on exact control-head equality |
| Upload throughput 60–120 obj/min regardless of size | every publish | two DO round trips per object |
| Backups halted at quota for days | 3 times | reclamation chained behind a successful publish; no storage floor |

## 1. What is deleted

Client side (engram-module, engram-store):
- The GC sweeper and everything under it: `gc_run`, Q/D phases,
  `gc_preview_pages`, the sliced inventory walk and `gc_preview_walk`,
  live-set resolution from manifests, plan digests, R2 plan preimages,
  `GC_PLAN_SUBMIT` control records, the 6-state `gc_plan_wal`, rescue-by-plan.
- The retention migration: `migrate_retention`, `ensure_historical_registered`,
  `REGISTER_HISTORICAL` / `REGISTRATION_COMPLETE`, the registry projection
  reader, the overage escape.
- `sync_and_mint` projected-head recovery over `pending_control_appends`; the
  account-JWT fallback in `bearer()` for anything except genesis.
- The `uploaded-{pub_id}-{attempt}.hex` sidecar (replaced by receipts, §5).

Server side (engram-core/cloud, engram-worker):
- `GatewayState`/`Hydration` as an in-memory account; `DirtySet`,
  `PreparedDrain`, `CacheState`/`CheckoutEpoch`, the wide/narrow
  `SignedOperationLoadPath` split; `sql_state.rs` as a second gateway.
- Operations 5, 6, 7/8/9 (GC lease), 22, 23, 25, 26, 27 as client-authored
  claims; the single `/op` multiplexer.
- Routes `/gc-snapshot`, `/gc-preview`, `/gc-plan*`, `/gc-delete`,
  `/manifest-retire-preimage`, `/registry-projection`.
- `engram-core/src/cloud/account.rs` (zero production callers) and the suite4
  tests that only it serves; the suites are re-targeted (§8).

NOT deleted, corrected from draft 1:
- Per-object upload bindings survive as rows (`(id, type, wire_len, wire_b3)`
  on pending rows) because the late-PUT tombstone protocol binds `wire_b3`.
- Retired-id evidence survives as server-owned rows written BEFORE any R2
  delete (§7.5), because reconstruction consumes it.
- The mint route survives with its purge exemption (§3).
- The session plane's account-side operations get their own route family (§3)
  and their own claim shape (§5.6).

Kept unchanged: envelope/HKDF/AEAD, `signed_req.rs`, control chain and roster
fold, worker-token JWS, capture, staging, restore engine, the session DO
internals. PageDb REGIONS are not kept: they are replaced by page maps, in
`CLOUD_PLANE_V2_PAGEMAP.md`, which also lists what that deletes.

## 2. Storage model: the gateway is written over rows

One trait, two implementations, one gateway. Bounds are in the TYPES, not in
the implementation's chunking.

```rust
pub struct IdSet<const CAP: usize>(/* ≤ CAP ids, constructor refuses more */);
pub struct Page<T> { rows: Vec<T>, next: Option<Cursor> }   // rows.len() ≤ PAGE_CAP

pub trait AccountRows {
    // keyed reads
    fn object(&self, id: &ObjectId) -> R<Option<ObjectRow>>;
    fn objects(&self, ids: &IdSet<256>) -> R<Vec<Option<ObjectRow>>>;
    fn pending_bindings(&self, ids: &IdSet<256>) -> R<Vec<Option<PendingRow>>>; // (reservation, type, len, b3, state)
    fn generation(&self, dev: &Pseudonym, rank: u64) -> R<Option<GenerationRow>>;
    fn generation_entries(&self, dev: &Pseudonym, rank: u64, after: Option<Cursor>) -> R<Page<GenerationEntryRow>>;
    fn latest_captured_rank(&self, dev: &Pseudonym, entry: &EntryPseudonym) -> R<Option<u64>>; // indexed: the per-(device, entry) floor
    fn floor_release(&self, dev: &Pseudonym, entry: &EntryPseudonym) -> R<Option<FloorRelease>>; // persisted human release (rank, at)
    fn generations_by_manifest(&self, manifest: &ObjectId, after: Option<Cursor>) -> R<Page<(Pseudonym, u64)>>;
    fn object_generations(&self, id: &ObjectId, after: Option<Cursor>) -> R<Page<(Pseudonym, u64)>>; // reverse support index
    fn open_holds_on(&self, id: &ObjectId, after: Option<Cursor>) -> R<Page<PubId>>;   // reverse index over reservation_holds: every open reservation holding this id, Upload OR Reuse
    fn retired(&self, id: &ObjectId) -> R<Option<RetiredRow>>;              // permanent retired-id evidence, keyed
    fn generation_count(&self, dev: &Pseudonym) -> R<u64>;                // materialised counter
    fn head(&self, dev: &Pseudonym) -> R<Option<HeadRow>>;
    fn reservation(&self, pub_id: &PubId) -> R<Option<ReservationRow>>;
    fn reservation_claims(&self, pub_id: &PubId, after: Option<Cursor>) -> R<Page<PendingRow>>; // expiry + staged-hold cleanup
    fn pin(&self, pin_id: &PinId) -> R<Option<PinRow>>;
    fn pins_on(&self, dev: &Pseudonym, rank: u64, after: Option<Cursor>) -> R<Page<PinRow>>;      // live pins over a generation (and its entries)
    fn nonce_seen(&self, nonce: &Nonce) -> R<bool>;
    fn journal_tail(&self, dev: &Pseudonym) -> R<Option<JournalTail>>;        // (seq, object_id, kind) of the last intent record
    fn journal_record(&self, dev: &Pseudonym, seq: u64) -> R<Option<JournalRow>>; // idempotent re-append check
    fn rate_counter(&self, key: &RateKey, window: u64) -> R<u32>;
    fn registers(&self) -> R<Registers>;
    fn roster(&self) -> R<RosterState>;                                     // device roster, materialised
    fn session_reseed_unacked(&self) -> R<bool>;
    fn session_watermark(&self, session_ref: &SessionRef) -> R<Option<SessionWatermark>>;
    fn support(&self, dev: &Pseudonym, rank: u64, ids: &IdSet<256>) -> R<Vec<SupportRow>>;
    fn entry_support(&self, dev: &Pseudonym, rank: u64, entry: &EntryPseudonym, after: Option<Cursor>) -> R<Page<ObjectId>>;
    fn staged_settlement(&self, pub_id: &PubId) -> R<Option<StagedRow>>;   // Begin..Commit progress, survives DO restart
    fn task(&self, kind: TaskKind) -> R<Option<TaskRow>>;                   // §7.4 scheduler + resumable state machines
    // bounded scans: every one paged, every page call carries a cursor
    fn closure_page(&self, dev: &Pseudonym, rank: u64, after: Option<Cursor>) -> R<Page<ObjectId>>;
    fn expired_reservations(&self, now: u64, after: Option<Cursor>) -> R<Page<ReservationRow>>;
    fn expired_pins(&self, now: u64, after: Option<Cursor>) -> R<Page<PinRow>>;
    fn retirement_candidates(&self, dev: &Pseudonym, policy: &Retention, now: u64, after: Option<Cursor>) -> R<Page<GenerationRow>>;
    fn quarantined_entries(&self, dev: &Pseudonym, rank: u64, after: Option<Cursor>) -> R<Page<GenerationEntryRow>>;
    fn unreferenced_objects(&self, older_than: u64, after: Option<Cursor>) -> R<Page<ObjectId>>;
    fn pending_deletes(&self, after: Option<Cursor>) -> R<Page<DeleteRow>>;
    fn expired_nonces(&self, now: u64, after: Option<Cursor>) -> R<Page<Nonce>>;
    // writes — applied inside the impl's transaction
    fn apply(&mut self, effects: &[Effect]) -> R<()>;
}
```

- `SqlRows` (engram-worker): every method is one or a few prepared statements;
  variable key sets are chunked INSIDE the impl at ≤ 90 binds. There is no
  method that returns an unpaged table; `generations_by_manifest` is paged
  rather than relying on an unstated multiplicity bound.
- `MemRows` (engram-core, test + schedule suites): BTreeMaps behind the same
  trait.
- `Gateway::process(op, rows, now, budget) -> Result<Reply, Refusal>` is the
  only entry point. `budget` counts EFFECTS (rows read + rows written +
  R2 heads), not distinct ids: a generation with few objects and many entries
  produces many `entry_support` effects and is budgeted by that number. The
  fences stay pure functions of (request, declared rows).
- Every operation that can exceed one budget is a RESUMABLE STATE MACHINE
  with a `task` row, not a bigger transaction: HeadCas (`Begin`/`Page`/
  `Commit`, §5.4), entry/generation retirement, rescue, `ReattestGenerations`,
  generation deletion. Each page is one transaction under the budget;
  progress is durable in the task row (operation identity, input fences,
  cursor, owner, deadline); the §7.4 scheduler DRIVES every task row to
  completion or abort — no state machine depends on a client coming back.
  Admission limits bound each one to a finite number of pages: ≤ 65,536
  objects and ≤ 4,096 entries per generation, AND ≤ 2^20 `entry_support`
  rows per generation (refused at HeadCasBegin from the roster's declared
  per-entry counts), so no admitted operation is unbounded.
- **Atomic visibility is by STATE, not by transaction.** Draft 3 claimed
  paged operations were "invisible until commit" while also requiring their
  effects in one transaction; both cannot hold. Draft 4: every paged
  operation writes its rows page by page under a TRANSITIONAL state —
  generations `Staged`, entries `Retiring(cursor)` / `Rescuing(cursor)`,
  deletions `Deleting(cursor)` — and a single bounded commit page flips ONE
  row (`generations.state` or `generation_entries.entry_state`) to its
  settled state. The §4 invariants are stated over SETTLED states; rows in a
  transitional state are (a) excluded from every retention and demotion
  scan, (b) counted as PROTECTION by the delete claim — THE PROTECTIVE SET,
  defined here and only here, referenced by name everywhere else:
  generations in {`Staged`, `Retained`}, entries in {`Retained`,
  `Quarantined`, `Retiring(_)`, `Rescuing(_)`}; NOT protective: generations
  in `Deleting(_)` (their objects were already confirmed at refcount 0 by
  §4.2's preconditions, and `PinSet` refuses them) and entries in
  {`Retired`, `Lost`} —
  and (c) counted in refcount incrementally — `support` rows written under
  `Staged` bump `objects.refcount` when written, and an aborted or expired
  staging decrements them page-wise on the way out (§5.5 expiry drives it).
  So a partially settled generation can never be collected, a partially
  rescued entry is protected from the first page, and no commit page has to
  fit an unbounded effect set.
- An abandoned task (client gone, DO restarted) is finished or rolled back
  by the scheduler within its deadline: HeadCas → expiry (§5.5); retirement
  and rescue → driven forward (both are safe to complete without the
  client); reattest → abort to `protected-unknown`; deletion → driven
  forward.
- The kept fences were re-derived against these reads, fence by fence:
  head_cas per-device count → `generation_count`; roster regression and the
  per-entry floor → `generation_entries` (previous rank) and
  `latest_captured_rank`; §10.4 pin promotions/demotions →
  `generations_by_manifest` + `pins_on`; the delete-claim re-check →
  `object_generations` + `pins_on` + `generation_entries` + `open_holds_on`;
  the delete queue → `pending_deletes`; expiry → `reservation_claims` +
  paged `expired_*`; retired-id admission (ClaimBatch, reattest) →
  `retired`; human floor release → `floor_release`; the session route's
  reseed fence → `session_reseed_unacked`; session settlement →
  `session_watermark`; §6 limits → `rate_counter`; staged settlement across
  DO restarts → `staged_settlement` + `task`; JournalAppend's gapless-tail
  and same-binding-repeat fences → `journal_tail` + `journal_record`;
  envelope replay (every signed op) and §6 challenge consumption →
  `nonce_seen`; nonce table bounding → `expired_nonces` (the `expiry_sweep`
  task drains it, which is what keeps the table at ~MAX_ENVELOPE_WINDOW
  rows). A delete candidate shared by
  arbitrarily many generations is re-checked through `object_generations`
  PAGES inside the `Deleting(cursor)` state machine, so reverse fan-out is
  bounded per page rather than per candidate.
- Equivalence between `SqlRows` and `MemRows` is a property test over random
  effect sequences, not per-operation hand-written tests.

## 3. Operation families on separate routes

| Route | Operations | Credential |
|---|---|---|
| `POST /a/:id/lifecycle` | GenesisCreate (carries a device-signed genesis record); raising QuotaSet (JWT alone); every destructive act (PurgeRequest, RetentionPolicySet, ReleaseEntryFloors, ReclaimUnknown, Reseed, ReseedConfirm, ReseedOverride, QuotaLower) as a signed `Lifecycle` control record | account JWT, plus a record signed by a roster device (ReseedOverride: the recovery authority) for every destructive act; see `DESTRUCTIVE_AUTH.md` |
| `POST /a/:id/roster` | ControlHeadCas (add/revoke/rekey/recovery-reset) | device token, exact-head fenced |
| `POST /a/:id/publish` | Reserve, ClaimBatch, HeadCas{Begin,Page,Commit}, JournalAppend, ReattestGenerations, ReattestEntries | device token, exact-head fenced (Reattest ops admitted under the reconstruction freeze) |
| `POST /a/:id/restore` | PinSet, PinRenew, PinRelease | device token |
| `POST /a/:id/session` | SessionClaimBatch, TokenHeadCas (register/retire subtypes), SessionRootsAttest | device token; reseed fence reads `session_reseed_unacked` |
| `POST /a/:id/auth` | DeviceAuth (token mint) | bearer-less, device-signed, exact-head fenced; EXEMPT from the purge fence (a mint confers no authority; purge routes re-check on their own path) |
| `POST /a/:id/sync` | Sync (§6): signed request, response sealed to the request's ephemeral key | bearer-less, device-signed, challenge-bound |
| `GET /a/:id/state`, `/chain`, `/generations` | reads | device token |
| `GET /a/:id/sync-challenge` | stateless challenge | none; bounded per account and per source |
| `PUT /o/:id` | object write | reservation or session receipt (§5) |
| `DELETE /a/:id/purge`, `/a/:id/wrapper` | as today | as today |

Capability is the route. Worker tokens cannot reach `/lifecycle` because the
route does not accept them. Each family is an exhaustive enum.

**SessionClaimBatch placement ruling (draft 10, implementation).** The
`/session` route family is the edge path; `SessionClaimBatch` alone executes on
the ACCOUNT Durable Object, because its Claimed object row and its `+= wire_len`
admission are §5.8's single increment site and that ledger lives in the account
rows. Running it on the session Durable Object would make a second authority for
one ledger, which two concurrent sessions can over-admit. Lease, `TokenHeadCas`,
`SessionRootsAttest` and the settlement outbox stay on the session Durable
Object over its own rows; there is no cross-object forwarding for admission.

## 4. Closures, support, and refcounts (one currency)

```
generations(device, rank, manifest_id, commit_hash, parent_manifest_id,
            published_at, key_epoch, state, retire_after)
generation_entries(device, rank, entry_pseudonym, disposition, object_count,
                   entry_state)          -- §7.1 roster row; entry_state ∈ {Retained, Quarantined(at), Retired}
entry_support(device, rank, entry_pseudonym, object_id)   -- IMMUTABLE membership: written at HeadCas, never deleted until the generation row itself is deleted
support(device, rank, object_id, active_entries)          -- derived: count of entry_support rows for this (generation, object) whose entry_state == Retained
objects(object_id, type, state, wire_len, wire_b3, upload_seq, refcount, unreferenced_since)
object_generations(object_id, device, rank)               -- reverse index of support, for the delete-claim pin/entry re-check
```

Membership and lifecycle are separated on purpose: draft 2 deleted
`entry_support` at retirement and so could not rebuild multiplicity on
rescue (the panel's schedule: retire A, rescue A, retire B → refcount 0 with
A retained). Membership is immutable; only `entry_state` moves.

Rules, all enforced in one transaction:
- **HeadCas** inserts one `entry_support` row per (entry, object), one
  `support` row per closure member with `active_entries` = number of entries
  referencing it, one `object_generations` row per member, and bumps
  `objects.refcount` by exactly 1 per NEW support row.
- **Entry retirement** is a CAS on `generation_entries.entry_state`
  `Retained → Quarantined(now)` for entries that are actually `Retained`
  (others are skipped, not errored). For each `entry_support` row of a
  transitioned entry, `support.active_entries -= 1`; a support row crossing
  1→0 is the ONLY event that decrements `objects.refcount`. Rows are never
  deleted.
- **Generation retirement** is entry retirement over all its `Retained`
  entries in one transaction.
- **Rescue** (`PinSet` on a quarantined generation or entry) is the inverse
  CAS: `Quarantined → Retained` for the named entries that are actually
  `Quarantined`; for each `entry_support` row of a transitioned entry,
  `support.active_entries += 1`; a support row crossing 0→1 is the ONLY event
  that increments `objects.refcount`. Multiplicity is therefore recomputed
  from the immutable membership, never guessed as 1. A second rescue finds
  no `Quarantined` entry and changes nothing.
- **Invariant, asserted after every op in `MemRows` tests**, over SETTLED
  states (rows in `Retiring`/`Rescuing`/`Staged` are excluded from the
  count and included in protection; `Deleting` is excluded from both — the
  protective set is the §2 enumeration):
  `support.active_entries == count(entry_support rows whose entry is Retained)`
  and `objects.refcount == count(support rows with active_entries > 0, in
  generations that are Retained or Staged)`.
  The round-trip property: retire any subset, rescue the same subset, and
  every row equals its pre-retirement state exactly.
- Retirement past grace (`Quarantined → Retired`) is the point after which
  rescue is refused; objects whose refcount reached 0 through that entry's
  retirement are eligible for the §7.3 delete claim only once every entry
  holding them has left `Quarantined`.
- `refcount` reaching 0 stamps `unreferenced_since = now`; a later increment
  clears it. Nothing deletes on refcount alone (§7.3).

### 4.2 Generation deletion (the only time membership rows go away)

A generation row is deleted by a scheduler task (`gc_generation`, §7.4)
without waiting for its ordinary objects to finish `delete_execute`.
Preconditions: not the device's current head; every entry outside the
protective set (`Retired` or `Lost`); `pins_on` empty, including expired pin
rows; every `support` row at `active_entries == 0` and joined to an existing
object in `Live`, `DeletePending`, or `Deleted`, regardless of refcount.
Missing objects, `Claimed`, and `ProtectedUnknown` block deletion; an unknown
object needs its generation association for conservative reclaim routing.
After checking support page-wise, the task rechecks head, entries and pins
in the same transaction as `generations.state → Deleting(cursor)`, which
`PinSet` REFUSES (`generation_deleting`) — a pin cannot be admitted on a
generation whose reverse index is being removed — and the pages remove
`entry_support`, `support`, `object_generations`, `generation_entries`, and
last the generation row. Cascading removal of zero-support rows never
touches `objects.refcount` or `unreferenced_since`: inactive membership
contributes no refcount, but other generations may still contribute. Object
reclamation still checks all remaining protections and waits the object's
full grace. Waiting for zero-refcount objects here would retain an old
generation whenever a later sharer releases an object into a fresh grace
window. An unshared manifest is nominated as `DeletePending` with a fresh
unreferenced timestamp and waits its own grace. Reconstruction (§7.5)
treats a generation found in `Deleting` as deleted.

Restore pins are rows over generations/entries, and pin protection is checked
as a separate predicate at every delete decision — pins never touch refcount.
The delete-claim re-check (§7.3) finds the generations that reference a
candidate through `object_generations` and refuses if any of them is pinned
or still has an entry in the §2 protective set referencing the object.

### 4.3 Privacy residual (stated, not dismissed)

Per-entry rows disclose more than the flat closure: entry cardinality per
generation, per-entry object counts and change cadence, and the pairwise
overlap graph between entry pseudonyms (which entries share objects). Paths,
names and contents are never disclosed. This is inside the RETENTION.md Q0
ruling (pseudonymous entry ids with per-partition volume) but sharper than
draft 1 claimed, and it is the price of server-enforced per-entry retention;
an account that wants the flat closure only sets no per-entry policy and
publishes one entry pseudonym per generation (the "all" entry), which the
client supports as a policy knob.

Pseudonym key: `entry_pseudonym = HMAC(K_entry, entry_id)` where `K_entry` is
derived from the BMK at keyset creation and NOT from `key_epoch`; it rotates
only on recovery reset (a new BMK), at which point the device re-attests its
retained generations' entry rows under the new key in one `ReattestEntries`
operation so per-entry windows keep continuity. `K_entry` is inside the
recovery wrapper, so a recovered device derives the same pseudonyms.

**Implementation rulings (cutover).** `K_entry = HKDF(bmk_epoch0,
info = "engram/entry-pseudonym/v1")`, derived on demand and never stored;
`entry_pseudonym = blake3::keyed_hash(K_entry, entry_id)[..16]` (the wire
and row key are 16 bytes; a keyed-hash prefix is uniform). Reuse claims need
the sealed binding, so `ObjRef` in the manifest carries `wire_len` and
`wire_b3` recorded at seal; the dedup map rebuilt from a published manifest
therefore forms Reuse claims with no object fetch. The flat-closure `all`
knob is not built until a policy surface exists to set it.

## 5. Publish: reserve, authenticated claims, one settlement

1. `Reserve { pub_id, intent_digest, bytes, upload_count }` → reservation row
   (allotment, 24 h expiry). Reply carries a `reservation_token` = server-signed
   `(account, account_generation, pub_id, expiry)`.
2. `ClaimBatch { pub_id, claims: [(id, type, wire_len, wire_b3)] ≤256 }` →
   ONE transaction. PUBLISH OBJECT IDS ARE RANDOM, minted by the device at
   seal time (today's `mint_object_id`; the id is not a function of the
   plaintext, which is what keeps the server from correlating content across
   accounts); the device's local dedup map is what maps a plaintext digest
   to an id it already published. A device that re-plans after a
   `delete_pending_reuse` / `retired_id` refusal clears that map entry and
   MINTS A FRESH ID for the same bytes, so the refused id is never
   re-presented — the publish-side analogue of the session writer advancing
   `claim_seq`. (Session tail ids are the exception and are deterministic
   from the session sequence, §5.8.) Each claim is classified: **Reuse** if the id is already
   `Live` with an exactly matching `(type, wire_len, wire_b3)` (no upload, no
   debit — the bytes are already in `used_bytes`); **Upload** otherwise, which
   inserts a pending row `(id, reservation, type, wire_len, wire_b3,
   state=Claimed)` and debits the allotment by `wire_len`. Refused: a `Live`
   id with a mismatched binding, `DeletePending` reuse, allotment overrun.
   Reply is a `claim_receipt` = server-signed `(account, account_generation,
   reservation_token_digest, batch_seq, blake3(claims), expiry)` plus the
   per-id classification. The client persists receipts (replacing the sidecar)
   and PUTs only the Upload set.
3. `PUT /o/:id` at the edge carries the receipt and the claim batch; the edge
   verifies the receipt signature and expiry — refusing to BEGIN when
   `now + MAX_EDGE_UPLOAD_MS > expiry`, so every admitted write completes
   or fails before `expiry`, and the edge aborts an R2 write still open at
   `expiry + MAX_EDGE_UPLOAD_MS` (§7.3 names the value and sizes it against
   `MAX_PUT_BYTES`) — re-hashes the presented batch
   against the receipt digest, requires a declared `Content-Length ==
   wire_len` (missing or malformed → 411; the precheck is total — today's
   `precheck_content_length` admits a missing length and buffers unbounded),
   reads at most `wire_len + 1` bytes and requires EOF at exactly `wire_len`,
   verifies `blake3(body) == wire_b3` and the parsed header type, then writes
   under the canonical key with create-if-absent, setting R2 custom metadata
   `{b3: wire_b3, len: wire_len, res: reservation_token_digest}`. No DO call.
   A create-if-absent conflict re-reads the existing object's metadata and
   succeeds only on an exact binding match (today's rule).
4. `HeadCas{Begin,Page,Commit}`: for every closure member the DO reads its
   OWN row (keyed): `Live` with matching binding → reuse, admitted; a pending
   row with matching binding → the DO itself performs `R2.head(id)` and
   requires `size == wire_len` and `customMetadata.b3 == wire_b3` — R2 is
   the witness that bytes landed, read by the DO, not attested by the edge or
   the client. Heads are issued in parallel per page (≤256, within the
   subrequest budget). A member with no row, a mismatched binding, or a
   failed head refuses the page (`upload_unverified`, naming the id); nothing
   flips. A pending row is admitted to a generation ONLY if it was claimed
   by THIS reservation's `pub_id` (a provenance fence: session claims and
   another reservation's pending rows are never closure members, even when
   an account holder names their deterministic ids in a closure; pins stay
   generation/entry-scoped). On `Commit` with every page verified, the
   reservation's claims are PARTITIONED: Upload claims in the committed closure are ADOPTED (pending →
   `Live`); Upload claims NOT in the closure are ABANDONED (pending →
   `DeletePending` with the `wire_b3` tombstone, exactly as expiry treats
   them, their bytes still counted until delete-confirm); Reuse claims are
   released holds. Then generation + entry_support + support +
   object_generations rows, refcounts, head advance, reservation finalised.
   Every settlement CAS binds `(pub_id, reservation state = Open, page
   cursor, account generation)`: a page verified before expiry cannot commit
   after expiry has retired the rows (`reservation_expired`). A pending row
   is never evidence of a PUT.
5. Expiry: `Claimed` rows of an unfinalised reservation → `DeletePending`
   with the tombstone bound to `wire_b3` (today's late-PUT fence, unchanged).
   Reuse claims carry no allotment and are untouched. If the reservation had
   a staged settlement in flight (`Staged` generation, support and entry
   rows written page-wise, refcounts bumped), the `expiry_sweep` task rolls
   it back PAGE-WISE in the same state machine: each page decrements the
   refcounts its `Staged` support rows bumped and removes those rows; the
   generation row is removed last. A `Staged` row therefore protects only
   until the reservation's own expiry, never forever. Quota effects in §5.8.
6. Staged settlement hold: from `Begin` to `Commit` the reservation is open,
   and open reservations protect their claimed AND reused ids from the §7.3
   delete claim exactly as open reservations protect pins today
   (`reservation_pins`). THE HOLD IS A ROW, NOT AN INFERENCE: `ClaimBatch`
   inserts one `reservation_holds (pub_id, object_id, kind ∈ {Upload,
   Reuse})` row per admitted member in the same transaction as the claim —
   a Reuse claim creates NO object row (§5.8) and would otherwise be
   invisible to `open_holds_on`, leaving a reused Live object with refcount
   0 claimable between ClaimBatch and Commit. `open_holds_on` reads this
   table. Commit, abort and expiry delete the reservation's hold rows in
   their own transaction (Commit after the support rows exist, so protection
   is continuous). Partially settled objects are never collectible.
7. Session plane: `SessionClaimBatch` on `/session` issues the same receipt
   shape for tail objects (`session_ref`, `claim_seq` in place of `pub_id`).
   The session DO keeps its outbox and alarm (unchanged); its settlement
   delivery to the account DO is an idempotent account transaction keyed by
   `(session_ref, claim_seq, exact binding)` that performs the same R2-head
   verification before `Live`, refuses late settlement of an expired claim
   (`claim_expired`, no second refund), and does not wait on a reseed. A
   claim admitted under an earlier account generation is refused terminally
   (`claim_generation_superseded`): reseed revokes the authority it was
   issued under. Both refusals take a still-`Claimed` row through the
   session-expiry transition (§5.8) and change no quota. Settlement is
   protection, not destruction, so it is not frozen while devices confirm a
   reseed, and it neither reads nor clears `session_reseed_unacked`.
   As built: the outbox entry carries the token's `protected_union` (tails
   are encrypted inside the token blob), so the account decides each id on
   its own row. It requires the row's `session_ref` to be the delivering
   session's, and R2-heads the row's `(wire_len, wire_b3)`. A settled id
   also joins the token holder's `v2_session_roots` set in the same
   transaction; settlement only inserts roots, and the next
   `SessionRootsAttest` replaces that set. The delivery route
   (`/account/<id>/session-settle`) is unreachable from the edge and
   MAC-authenticated under a key derived from `RECEIPT_KEY`. Devices have
   no outbox acknowledgement; only the alarm removes an entry. A session
   claim still `Claimed` at its expiry (never delivered, or refused
   `upload_unverified`) takes the session-expiry transition on the account
   alarm. It shares the reservation sweep's task: a claim arms it, and each
    page re-arms it from the earliest open reservation or claim expiry.
   `SessionRootsAttest` makes the same size-and-`b3` R2 check before a root
   becomes `Live`; a root that fails it refuses the whole attestation
   (`session_root_bytes_unverified`, naming the id). The account
   scheduler is singular for account work; the session DO's alarm is a
   separate, kept scheduler.

Cost: 2 + ⌈N/256⌉ DO transactions per publish plus one R2 head per uploaded
member at settlement (parallel, class B). The quota fence is evaluated before
any byte lands; every byte that lands is bound by length and digest before it
is visible; nothing becomes `Live` without the DO reading R2's own record of
it.

### 5.8 The quota ledger, as one invariant

Draft 3 described quota by narrating four operations and the panel found the
narrations contradicted each other. Draft 4 states the invariant and derives
every operation's effect from it:

```
used_bytes == Σ wire_len over non-refunded objects in {Claimed, Live, DeletePending, ProtectedUnknown}   (quarantine moves entry_state only; a quarantined entry's objects stay Live)
            + Σ unspent_allotment over reservations in state Open
```

`quota_bytes` is the account's hard storage safety ceiling: fixed, set by an
operator, and far above any hosted plan. It is not a plan limit. Plan storage
allowances are soft, evaluated by the account service, and never refuse a
write. Every operation below that would take `used_bytes` past `quota_bytes`
(Reserve, SessionClaimBatch, a charged wrapper upload, GenesisCreate's
bootstrap charge) is refused `409 {"code":"storage_ceiling_exceeded"}`, and
the Worker logs one line naming the account, `quota_bytes`, `used_bytes` and
the requested bytes. Workers deployed before this code was renamed
sent `quota_exceeded` for the same refusal; the daemon accepts both codes.

| Operation | `unspent_allotment` | object rows | `used_bytes` |
|---|---|---|---|
| Reserve(bytes) | += bytes | — | += bytes |
| ClaimBatch Upload(wire_len) | −= wire_len (refused if < 0) | Claimed row, counted | 0 (the allotment already paid) |
| ClaimBatch Reuse | 0 | none | 0 (already counted as Live) |
| Commit | refund: `used_bytes −= unspent_allotment; unspent_allotment = 0` | adopted → Live; abandoned → DeletePending (still counted) | as the refund only |
| Reservation expiry | refund the expired reservation's remaining allotment once; `Open → Expired` after its final claim page | remove each pending binding as its non-Live object becomes DeletePending and is marked refunded; Live objects keep their charge | subtract unspent allotment plus wire lengths of the non-Live objects whose pending bindings were removed in this page |
| delete-confirm | — | DeletePending → Deleted | −= wire_len once unless publication expiry already refunded it; clear an existing refund marker instead |
| Quarantine / rescue | — | entry_state only | 0 |
| SessionClaimBatch(wire_len) | — (no reservation) | Claimed row, counted | += wire_len — the session plane's ONE increment site, charged at claim as today |
| session settlement (session DO → account) | — | Claimed → Live after the R2-head check | 0 |
| session abort / session expiry | — | Claimed → `DeletePending(unclaimed, session)` (today's refund-and-remove is REPLACED; the row stays counted) | 0 |

Publication expiry deliberately refunds claimed bytes before R2 deletion: abandoned
publications once stranded 92 GiB of quota on a live account. Bytes the account can
no longer use stop consuming quota even while R2 cleanup is pending. Durable
refund markers prevent delete-confirm from subtracting those bytes a second time.
Session claims remain charged until delete-confirm.
| SessionClaimBatch RE-CLAIM: same `(session_ref, claim_seq, binding)` over a `DeletePending(unclaimed, session)` row | — | `DeletePending(unclaimed)` → Claimed (the row and its bytes are re-adopted; a mismatched binding is `object_id_bound_differently`) | 0 (already counted) |
| SessionClaimBatch over a row that is `DeletePending` WITH a token, `Deleted`, or `retired` | — | REFUSED, typed: `delete_pending_reuse` / `retired_id` — the session writer advances its `claim_seq` and derives a fresh id (writer-side rule below) | 0 |
| ClaimBatch (publish) over such a row | — | REFUSED, typed: `delete_pending_reuse` / `retired_id` — the publisher re-plans the generation (today's `stale_dedup_plan` self-heal: clear the dedup map entry, recapture — which MINTS A FRESH RANDOM ID for the same bytes, §5.2); publish has no per-attempt sequence, its identity is `pub_id` | 0 |
| reconstruction admission | — | surviving payload → ProtectedUnknown or DeletePending(unclaimed), counted | initialised from surviving payloads only |

Each byte is counted exactly once, at the operation that first admits it
(Reserve for the publish plane, SessionClaimBatch for the session plane,
reconstruction admission after DO loss), and decremented exactly once, at
delete-confirm — there is no other decrement site; session abort no longer
refunds.

**Session writer liveness (fifth and sixth panels).** The shipped writer
derives `tail_object_id` from `(session_ref, claim_seq, first_seq, last_seq)`
and advances `next_claim_seq` only on a successful finalize — but a retry
does NOT reliably present the same binding: `upload_after_barrier` repacks
from `next_upload_seq` to the CURRENT durable watermark with no durable
record of the attempt, so newly durable frames can enlarge `last_seq` (new
id, same `claim_seq`), and the uploader seals under the current
`(key_epoch, bmk)`, which the id excludes, so a rotation keeps the id and
changes `wire_b3`. Therefore, BEFORE the first `SessionClaimBatch` of an
attempt, the writer durably installs a `PendingTailClaim` — `(session_ref,
claim_seq, first_seq, last_seq, object_id, wire_len, wire_b3,
account_generation, key_epoch)` — and every ambiguous PUT/finalize retry
reuses that IMMUTABLE attempt; frames that became durable after it was
installed wait for the next `claim_seq`; a rotation invalidates the attempt
(the terminal set below) rather than re-sealing under it. Three rules then
make a retry a re-claim rather than a wedge: (a) server side, a `SessionClaimBatch` whose
FULL persisted binding `(session_ref, claim_seq, first_seq, last_seq,
object_id, wire_len, wire_b3, key_epoch)` matches a `DeletePending
(unclaimed, session)` row re-adopts it to `Claimed` by CAS AND INSTALLS A
FRESH CLAIM EXPIRY — the bytes are the same bytes, the row was never handed
a delete token, nothing was deleted; (b) writer side, a TERMINAL SET of
machine-readable refusals consumes the pending attempt and advances
`claim_seq`: `delete_pending_reuse` (a token was issued), `retired_id`
(confirmed), `object_id_bound_differently` (same id, different bytes —
rotation or any binding drift), and `claim_seq_conflict` (the session
claim-seq fence refusing the known aborted attempt). None of these is
`WriterError::Upload`; the wire carries a typed code and `UploadError` gains
a variant per code (today it has only `BatchFloor` and a string `Rejected`,
and `upload_cloud_error` erases the type — rule (b) is an implementation
obligation on the module, stated here so it is built). Rebinding the same
R2 id to new bytes is NEVER a substitute: create-if-absent may already hold
the old bytes. (c) Fairness: the liveness property assumes the writer is
not aborted again before its refreshed expiry — under adversarial
abort/expiry after every re-adoption `claim_seq` never advances and `Live`
is never reached; stated, since a cooperating writer is the only writer. Today's `abort_session_claim` REMOVES the row, which
is how the retry self-heals; v2 keeps the row (so bytes stay counted until
confirm) and moves the healing into (a)+(b). Property: for every schedule
of {claim, abort, expiry, delete_claim, delete_confirm} × {writer retry,
writer fold, key rotation} in which the writer is not aborted again within
its refreshed expiry, the writer reaches `Live` for its frames within two
claim_seq values. Plus one refund per reservation for the allotment nobody claimed. A row is never in `DeletePending` without having
been counted, so the executor never needs to ask whether to decrement.
`used_bytes` cannot go negative because every decrement retires a row whose
`wire_len` is a summand of the invariant. Property test: the invariant holds
after every operation in random sequences over `MemRows`, including
expiry-after-page-verified and commit-with-abandoned-claims.

## 6. Sync: a stale device can always learn the head, and nobody else can

No bearer token is minted. The sync read is itself a signed request whose
response is sealed to the requester.

`GET /a/:id/sync-challenge` → a stateless challenge: `HMAC(K_do, account ‖
 expiry ‖ random)` with a 60 s expiry, NO row written. The challenge is
bound to the intended signer: the request carries the device's public key and
the HMAC covers it, so a challenge issued to key K is unusable under any other
key. Issuance is bounded per `(account, source)` pair — not a shared
per-account pool one distributed attacker can drain — and the bound is a
liveness lever only; it discloses nothing.

`POST /a/:id/sync` carries a device-signed envelope over `(account, challenge,
freshness, eph_pk)` where `eph_pk` is a fresh X25519 public key generated by
the device for this request, with NO control-head claim. The gateway, in
order: (0) a per-`(account, source)` POST limit is charged BEFORE any
cryptography, so repeated invalid-signature submissions are bounded without
consuming anything; (1) checks challenge validity, freshness, and that the
challenge's bound key equals the envelope's carried key, WITHOUT mutation;
(2) verifies the signature against the carried key; (3) checks CURRENT
roster membership; (4) ONLY NOW consumes the challenge — written to the
nonce table on first authorised presentation; (5) replies with the chain
tail and the state view ENCRYPTED to `eph_pk` (HPKE, base mode,
single-shot). Nothing usable leaves the server in the clear. "Verification"
in this section means steps 1–3 together: a valid signature under a key
that is not on the roster is a refusal that consumes nothing, so an
unenrolled self-signer cannot burn a challenge that was never issued to
their key in the first place (step 1) and could not consume it even if it
were (step 4 is after step 3).

What each attacker gets:
- Observer with the victim's challenge, no key: the challenge is bound to
  the victim's key, so a self-signed envelope fails step 1; nothing consumed,
  nothing minted. Repeated attempts are bounded by step 0.
- Capture-and-block on-path attacker presenting the victim's envelope first:
  the server answers, but the answer is sealed to the victim's `eph_pk`, whose
  private half never left the device. The attacker holds ciphertext; the
  victim retries with a new challenge and a new ephemeral key. The first-
  presenter theft draft 2 conceded is closed by construction.
- Revoked device: learns it is revoked (refused at step 3, nothing
  consumed). Repeatable only within the step-0 limit.
- Holder of a current device key: reads the chain. They already can.
- The challenge GET names a device key but consults no roster: it answers
  identically for enrolled and unenrolled keys (a stateless HMAC over what
  was presented), so it is not an enumeration oracle; the only party that
  learns the key exists is the server, which holds the roster already.
- Distributed challenge-issuance flood: can exhaust ITS OWN `(account,
  source)` quota, not the victim's. Residual: a flood from the victim's own
  source address starves that source for the window — accepted, stated.

Every mutation and every ordinary mint keep exact-head fencing. What this
deletes: projected heads, `pending_control_appends`, mint-before-sync
ordering, and the account-JWT fallback outside genesis.


## 7. Retention and reclamation — see `CLOUD_PLANE_V2_RECLAMATION.md`

## 8. Tests

- suite4 schedule tests re-targeted at `Gateway` over `MemRows`; every
  obligation in RETENTION_TRACEABILITY.md maps to a `MemRows` test or is
  struck with a reason.
- Property equivalence `SqlRows` (Miniflare) vs `MemRows` over random effect
  sequences; refcount conservation as an invariant: for every object,
  `refcount == count(support rows with active_entries > 0)` after every op.
- Real-worker E2E: no route hydrates the objects table — the poison arm
  becomes structural (no unpaged read in the trait) plus one runtime arm per
  route family; settlement tests plant a claim with a wrong `wire_b3` and a
  PUT with a longer body and assert both are refused at the edge before R2.
- Module tested against an in-process adapter over `Gateway` + `MemRows`
  (SimCloud deleted); fault injection at the adapter.

## 9. Out of scope, named

Session DO internals; space-targeted thinning; manifest-as-tree; keystore
under a Keychain-held key and the baseline schema v1 (same wipe window,
separate change).

## 10. Open questions for the panel (draft 9)

1. §5.8 `PendingTailClaim`: it is installed BEFORE the first claim of an
   attempt and consumed by success or by the terminal set. Is there a crash
   window in which the writer restarts with a pending attempt whose frames
   are no longer the durable prefix (a WAL truncation or fold between
   install and restart), such that the attempt can neither be presented nor
   consumed? If so, the restart rule must be stated (probably: an attempt
   whose `(first_seq, last_seq)` is no longer a durable prefix is consumed
   as `claim_seq_conflict` locally, without a server round trip).
2. §5.3/§7.3: the edge aborts an R2 write still open at `expiry +
   MAX_EDGE_UPLOAD_MS`. Confirm the shipped edge can abort an in-flight
   `R2.put` (the workers runtime streams the body; an abort must not leave a
   partial object under the key) — if it cannot, the fence is the post-
   delete head alone and the wait must exceed the platform's own request
   ceiling.
