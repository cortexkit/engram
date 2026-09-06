# Cloud Plane v2 — design draft 2

Status: DRAFT 2 for adversarial re-review. Draft 1 (a201e5c) went to a
three-family panel; five blockers and six majors are folded here. Nothing is
built. Premise unchanged: the product is unreleased, everything cloud-side and
local can be wiped, there is no migration and no coexistence. v2 replaces the
account gateway, its persistence, and the reclamation protocol; it keeps the
envelope, the signed-request plane, capture, restore, PageDb, and the session
DO (which gains its own route rows, §3).

## Draft 2 changelog (what the panel found, and what changed)

| Finding | Draft 1 defect | Draft 2 |
|---|---|---|
| B1 settlement | ClaimBatch carried ids+bytes only; PUT bound to an existence attestation; expiry tombstones could not bind `wire_b3` | claims carry `(id, type, wire_len, wire_b3)`; the edge enforces length+digest at PUT; pending rows store the binding; HeadCas trusts rows, not the edge (§5) |
| B2 refcounts | +1 per generation-closure member, −1 per entry-closure member over an overlapping cover → zero with a live sibling; rescue double-counts | one currency: support rows per `(generation, object)` with an active-entry multiplicity; global refcount moves only when a generation's support crosses zero; rescue is a compare-and-transition (§4) |
| B3 completeness floor | "object-complete" is publisher-defined; the last copy of an omitted entry is unprotected | an authenticated per-generation entry roster with signed dispositions; a per-`(device, entry)` floor computable from rows; entry-scoped destructive retirement is DISABLED until the roster exists (§7) |
| B4 delete authority across awaits | alarm selects then deletes across R2 I/O; a rescue in between is deleted | claim into `DeletePending` with a delete token atomically before any yield; PinSet/reuse refuse past that boundary; token revalidated at delete time (§7) |
| B5 deletions break kept subsystems | session PUTs, the mint route, and reseed reconstruction all depended on deleted machinery | session route family + session claims (§3, §5); auth route row with the purge exemption (§3); server-owned deletion intent written BEFORE delete, and a reconstruction section (§7.5) |
| M-trait | trait lacked count/reverse-index/queue reads the kept fences need; "bounded" was a bind-parameter fact, not a memory fact | explicit keyed reads, a manifest→generations index, `pending_deletes(limit)`, capped request types, a per-op work budget, staged settlement above a closure size (§2) |
| M-sync replay | nonces are consumed only on success, so a captured-and-blocked envelope mints a read token to a non-holder | server-issued challenge bound into the envelope; nonce consumed on refusal too on this route; per-key rate limit (§6) |
| M-privacy | per-entry closures expose the overlap graph; pseudonym key lifecycle unstated | residual stated; pseudonym key pinned independent of `key_epoch` with a lifecycle (§4.3) |
| M-quota timing | when `used_bytes` drops was unspecified (three prior refund defects) | one rule: bytes leave `used_bytes` only at delete-confirm, atomically with the row transition; unused allotment refunded at HeadCas (§5, §7) |
| M-alarm ownership | retention alarm vs reconstruction alarm | one durable task scheduler; reconstruction/freeze has priority (§7.4) |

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
fold, worker-token JWS, capture, staging, PageDb regions, restore engine, the
session DO internals.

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
    fn pending_binding(&self, id: &ObjectId) -> R<Option<PendingRow>>;    // (reservation, type, len, b3)
    fn generation(&self, dev: &Pseudonym, rank: u64) -> R<Option<GenerationRow>>;
    fn generations_by_manifest(&self, manifest: &ObjectId) -> R<Vec<(Pseudonym, u64)>>; // indexed; a manifest is in ≤ roster generations
    fn generation_count(&self, dev: &Pseudonym) -> R<u64>;                // materialised counter
    fn head(&self, dev: &Pseudonym) -> R<Option<HeadRow>>;
    fn reservation(&self, pub_id: &PubId) -> R<Option<ReservationRow>>;
    fn pin(&self, pin_id: &PinId) -> R<Option<PinRow>>;
    fn nonce_seen(&self, nonce: &Nonce) -> R<bool>;
    fn registers(&self) -> R<Registers>;
    fn roster(&self) -> R<RosterState>;                                     // materialised, not replayed
    fn support(&self, dev: &Pseudonym, rank: u64, ids: &IdSet<256>) -> R<Vec<SupportRow>>; // (generation, object) rows
    // bounded scans: every one paged
    fn closure_page(&self, dev: &Pseudonym, rank: u64, after: Option<Cursor>) -> R<Page<ObjectId>>;
    fn entry_closure_page(&self, dev: &Pseudonym, rank: u64, entry: &EntryPseudonym, after: Option<Cursor>) -> R<Page<ObjectId>>;
    fn expired_reservations(&self, now: u64) -> R<Page<ReservationRow>>;
    fn expired_pins(&self, now: u64) -> R<Page<PinRow>>;
    fn retirement_candidates(&self, dev: &Pseudonym, policy: &Retention, now: u64) -> R<Page<GenerationRow>>;
    fn unreferenced_objects(&self, older_than: u64) -> R<Page<ObjectId>>;
    fn pending_deletes(&self) -> R<Page<DeleteRow>>;
    fn expired_nonces(&self, now: u64) -> R<Page<Nonce>>;
    // writes — applied inside the impl's transaction
    fn apply(&mut self, effects: &[Effect]) -> R<()>;
}
```

- `SqlRows` (engram-worker): every method is one or a few prepared statements;
  variable key sets are chunked INSIDE the impl at ≤ 90 binds. There is no
  method that returns an unpaged table.
- `MemRows` (engram-core, test + schedule suites): BTreeMaps behind the same
  trait.
- `Gateway::process(op, rows, now, budget) -> Result<Reply, Refusal>` is the
  only entry point. `budget` is a per-operation work counter (rows read + rows
  written) with a hard cap; exceeding it is a typed refusal, not a slow
  success. The fences stay pure functions of (request, declared rows).
- Large settlements are STAGED: a HeadCas whose closure exceeds
  `SETTLE_CAP` (4,096 ids) is processed as `HeadCasBegin` + N `HeadCasPage`
  + `HeadCasCommit`, each under the budget, with the generation invisible to
  readers and to retention until commit. A generation with 60k references
  (today's cap) is ~15 pages.
- The kept fences were re-derived against these reads: head_cas's per-device
  registry count → `generation_count`; the §10.4 pin promotions/demotions →
  `generations_by_manifest`; the delete queue → `pending_deletes`; expiry
  sweeps → the paged `expired_*` reads, each alarm tick draining one page.
- Equivalence between `SqlRows` and `MemRows` is a property test over random
  effect sequences, not per-operation hand-written tests.

## 3. Operation families on separate routes

| Route | Operations | Credential |
|---|---|---|
| `POST /a/:id/lifecycle` | GenesisCreate, Reseed, ReseedConfirm/Override, PurgeRequest, QuotaSet, RetentionPolicySet | account JWT only (human) |
| `POST /a/:id/roster` | ControlHeadCas (add/revoke/rekey/recovery-reset) | device token, exact-head fenced |
| `POST /a/:id/publish` | Reserve, ClaimBatch, HeadCas{Begin,Page,Commit}, JournalAppend | device token, exact-head fenced |
| `POST /a/:id/restore` | PinSet, PinRenew, PinRelease | device token |
| `POST /a/:id/session` | SessionClaimBatch, TokenHeadCas (register/retire subtypes), SessionRootsAttest | device token; reseed fence reads `session_reseed_unacked` |
| `POST /a/:id/auth` | DeviceAuth (token mint) | bearer-less, device-signed, exact-head fenced; EXEMPT from the purge fence (a mint confers no authority; purge routes re-check on their own path) |
| `POST /a/:id/sync` | SyncAuth (§6) | bearer-less, device-signed, challenge-bound |
| `GET /a/:id/state`, `/chain`, `/generations`, `/sync-challenge` | reads | device token (challenge: none) |
| `PUT /o/:id` | object write | reservation or session receipt (§5) |
| `DELETE /a/:id/purge`, `/a/:id/wrapper` | as today | as today |

Capability is the route. Worker tokens cannot reach `/lifecycle` because the
route does not accept them. Each family is an exhaustive enum.

## 4. Closures, support, and refcounts (one currency)

```
generations(device, rank, manifest_id, commit_hash, parent_manifest_id,
            published_at, key_epoch, state, retire_after)
generation_entries(device, rank, entry_pseudonym, disposition, object_count)   -- §7.1 roster row
support(device, rank, object_id, active_entries)   -- one row per (generation, object); active_entries = number of this generation's NON-retired entries referencing it (≥1 while any does)
entry_support(device, rank, entry_pseudonym, object_id)                        -- which entries reference it (the overlap, priced in §4.3)
objects(object_id, type, state, wire_len, wire_b3, upload_seq, refcount, unreferenced_since)
```

Rules, all enforced in one transaction:
- **HeadCas** inserts a `support` row per closure member with
  `active_entries` = count of entries referencing it, one `entry_support` row
  per (entry, object), and bumps `objects.refcount` by exactly 1 per NEW
  support row (a generation contributes 1 to an object no matter how many of
  its entries share it).
- **Entry retirement** (§7) deletes that entry's `entry_support` rows and
  decrements `support.active_entries` for each; a support row crossing 1→0
  is the ONLY event that decrements `objects.refcount`, and the row is kept
  with `active_entries = 0` as the record that this generation once referenced
  it (needed for rescue and for reconstruction).
- **Generation retirement** is entry retirement over all its entries in one
  transaction — same rule, no second currency.
- **Rescue** (`PinSet` on a quarantined generation or entry) is a
  compare-and-transition over exactly the `support` rows whose
  `active_entries == 0` for that (generation, entries) set: each restored row
  goes 0→1 and increments refcount once. A second rescue finds nothing at 0
  and changes nothing. This is what makes rescue idempotent by construction.
- `refcount` reaching 0 stamps `unreferenced_since = now`; a later increment
  clears it. Nothing deletes on refcount alone (§7.3).

Restore pins are rows over generations/entries, and pin protection is checked
as a separate predicate at every delete decision — pins never touch refcount.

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

## 5. Publish: reserve, authenticated claims, one settlement

1. `Reserve { pub_id, intent_digest, bytes, upload_count }` → reservation row
   (allotment, 24 h expiry). Reply carries a `reservation_token` = server-signed
   `(account, account_generation, pub_id, expiry)`.
2. `ClaimBatch { pub_id, claims: [(id, type, wire_len, wire_b3)] ≤256 }` →
   ONE transaction: inserts pending rows carrying the full binding, debits the
   allotment by Σ wire_len, refuses any id already `Live` (unless
   `(type, wire_len, wire_b3)` match exactly — dedup reuse, no upload),
   `DeletePending` reuse, or allotment overrun. Reply is a `claim_receipt` =
   server-signed `(reservation_token_digest, batch_seq, blake3(claims))` plus
   the accepted ids. The client persists receipts (this replaces the sidecar).
3. `PUT /o/:id` at the edge carries the receipt and the claim tuple; the edge
   verifies the receipt signature, that the tuple is in the receipt's digest
   set (Merkle-free: the client sends the whole ≤256-tuple batch, the edge
   re-hashes and compares), then streams to R2 with create-if-absent AND
   enforces `Content-Length == wire_len` and `blake3(body) == wire_b3` before
   the write is made visible (write to a temp key, verify, rename — R2 has no
   rename, so: write under the canonical key only after the body digest is
   verified from a buffered ≤ wire cap body, as objects.rs does today). No
   DO call.
4. `HeadCas{...}`: the DO reads its OWN pending rows for the closure members
   under this reservation (keyed), and for each requires the row to exist with
   the binding; the edge is NOT trusted for existence. R2 presence is not
   re-checked at HeadCas: the pending row was written before the PUT was
   allowed, and a pending row whose PUT never happened is caught by step 5
   (expiry) — the same as today. Flips pending → Live, writes generation +
   support + entry rows, bumps refcounts, advances the head, finalises the
   reservation, REFUNDS `allotment − Σ finalised wire_len` in the same
   transaction.
5. Expiry: unfinalised pending rows → `DeletePending` with the tombstone bound
   to `wire_b3` (today's late-PUT fence, unchanged); bytes refunded exactly
   once, gated on the row transition.
6. Session plane: `SessionClaimBatch` on `/session` issues the same receipt
   shape for tail objects (binding `session_ref`, `claim_seq` instead of
   `pub_id`); the session DO's settlement flips them Live. The session plane's
   PUT path is therefore the same edge code with a different receipt issuer.

Cost: 2 + ⌈N/256⌉ DO transactions per publish (plus ⌈closure/4096⌉ pages for
large settlements). The quota fence is evaluated before any byte lands; every
byte that lands is bound by length and digest before it is visible.

## 6. Sync authorization: a stale device can always learn the head

`GET /a/:id/sync-challenge` → a 32-byte server nonce with a 60 s life, stored
in the nonce table as `challenge`. `POST /a/:id/sync` carries a device-signed
envelope over `(account, challenge, freshness)` with NO control-head claim.
The gateway: consumes the challenge (refusal or success — this route consumes
on BOTH), verifies the signature against the carried key, then CURRENT roster
membership, then replies with a `sync_token` scoped to `GET /chain` and
`GET /state` for 60 s. Every mutation and every ordinary mint keep exact-head
fencing.

Why the challenge: nonces are consumed only on handler success today, so a
captured-and-blocked envelope could be replayed within the freshness window to
mint a read token to a non-holder. A server-issued challenge is single-use in
BOTH outcomes and cannot be pre-captured (it is issued to the requester and
consumed by the first presenter), so a captured envelope is worthless after
the victim's own attempt — and if the victim's attempt is blocked, the
attacker's replay consumes the challenge and the victim's retry gets a new
one. Per-key rate limit on `/sync`: 10/min.

Disclosure: membership is checked only for a key whose private half signed a
fresh challenge, so "is this key enrolled" is askable only by its holder; a
revoked device learns it is revoked. The head is disclosed only to current
roster members. Residual: a holder of a current device key can read the chain
— they already can.

What this deletes: projected heads, `pending_control_appends`,
mint-before-sync ordering, and the account-JWT fallback outside genesis.

## 7. Retention and reclamation are server policy over rows

### 7.1 The roster (prerequisite for anything entry-scoped)

`HeadCas` carries, signed, the generation's ENTRY ROSTER: every entry the
device's catalog declared at capture time, as `(entry_pseudonym, disposition)`
with `disposition ∈ {Captured, Skipped(reason), Excluded(class)}` — the
coverage format (`docs/backup-coverage-format.md`) made wire-real. The server
stores it in `generation_entries`. A generation is **complete for entry X**
iff X's disposition is `Captured` and its closure members are all Live at
commit. Completeness is now defined against what the device DECLARED, and
omission is detectable: a roster that drops a pseudonym present in the
previous generation's roster without an `Excluded` disposition is refused at
HeadCas (`roster_regression`), so a hole is a signed act, never silence.

### 7.2 Policy

```
Retention {
  keep_generations: u8,        // ≥1
  keep_days: Option<u32>,
  per_entry: { pseudonym → { keep_generations?, keep_days? } },
  grace_days: u8,              // 21
}
```

### 7.3 Invariants the gateway enforces

- **Per-device floor**: the newest generation of each device is never retired.
- **Per-(device, entry) floor**: the newest generation in which entry X has
  disposition `Captured` is never retired for X — computable from
  `generation_entries` alone. A stopped-capturing entry keeps its last copy
  forever until the operator excludes it explicitly.
- Any generation or entry under a restore pin is never retired.
- Demotion runs on the task scheduler (§7.4), server clock, independent of
  publishes; quota-full is not a deadlock.
- Two-phase on rows: `Retained → Quarantined(at)` decrements support per §4;
  after `grace_days`, objects with `refcount == 0` and
  `unreferenced_since + grace ≤ now` are CLAIMED into `DeletePending` with a
  delete token `(object_id, wire_b3, account_generation, claim_seq)` in ONE
  transaction that also re-checks pins and refcount — only rows past that
  boundary are ever handed to R2. `PinSet`, publish reuse (`ClaimBatch` on a
  `DeletePending` id) and rescue REFUSE ids past the boundary
  (`delete_pending_reuse`, as today). The R2 delete executor revalidates the
  token against the row immediately before each delete (the row is the
  authority; a token that no longer matches is skipped) and marks the row
  `Deleted` + writes the retired-id row (§7.5) in one transaction per batch.
- **Quota**: `used_bytes` decreases ONLY at delete-confirm, in the same
  transaction as the `DeletePending → Deleted` transition, by that row's
  `wire_len`. Quarantine changes nothing in `used_bytes`. Reservation expiry
  refunds only the reservation's own unfinalised allotment (§5.5), never an
  object's bytes. There is exactly one decrement site per object lifetime.
- Entry-scoped DESTRUCTIVE retirement is enabled only for accounts whose every
  retained generation carries a roster (§7.1); until then per-entry policy is
  accepted but evaluates to no-op, and `/state` says so.

### 7.4 One scheduler

A single durable task table drives the DO alarm: `{reconstruction, freeze,
expiry_sweep, demotion, delete_claim, delete_execute}` with priorities in that
order. The alarm handler pops the highest-priority due task, runs one bounded
page of it, reschedules, and sets the alarm to the earliest next due time.
Reconstruction and freeze pre-empt everything; nothing calls `delete_alarm`
unconditionally.

### 7.5 Reconstruction after DO loss

Rows are DO-durable, so this is a disaster path, not a migration. Order:
1. Retired-id evidence is written BEFORE any R2 delete, to a per-account R2
   key `{account}/retired/{claim_seq}` (bounded, append-only), so a crash
   between R2 delete and the row write still leaves the retirement recorded.
2. On DO loss, reconstruction (existing alarm) rebuilds `objects` from the R2
   inventory as today, marks every object `protected-unknown`, replays
   `{account}/retired/*` to re-install tombstones, initialises `used_bytes`
   from surviving payload lengths (no refund replay), and FREEZES reclamation.
3. Each device on its next tick runs `ReattestGenerations`: from its local
   ledger (which is itself rebuilt from its manifests in R2) it re-submits
   `(rank, manifest_id, commit_hash, roster, closure, entries)` for every
   retained generation — the same body as HeadCas minus the head move — under
   the reconstruction freeze; the server rebuilds support/entry rows and
   refcounts from these. Reclamation unfreezes when every roster device has
   re-attested or been revoked (the reseed REOPEN RULE, reused).
Objects that no re-attestation claims stay `protected-unknown` until the
operator runs an explicit `ReclaimUnknown` on `/lifecycle` (human).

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

## 10. Open questions for the panel (draft 2)

1. §5.3: the edge must verify `blake3(body)` before the R2 write becomes
   visible; R2 has no rename. Buffering ≤ wire cap (16 MiB) per PUT at the
   edge is what objects.rs does today — confirm there is no cheaper shape that
   does not reintroduce a DO call.
2. §7.1 `roster_regression`: refusing a roster that drops a pseudonym without
   an `Excluded` disposition makes descriptor removal a two-step act
   (exclude, then remove). Is there a legitimate single-step case this blocks?
3. §7.5 step 3: `ReattestGenerations` requires each device to still hold or
   re-fetch its manifests; a device whose local store is also lost rebuilds
   from R2 manifests it can decrypt — is there a state where no device can
   re-attest and the account's data is stranded `protected-unknown` forever
   (and is the human `ReclaimUnknown` the right escape)?
4. §4 rescue as compare-and-transition over `active_entries == 0` rows: does
   partial per-entry retirement followed by whole-generation rescue leave any
   row in a state the rule does not cover?
