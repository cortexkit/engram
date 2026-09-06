# Cloud Plane v2 — design draft 3

Status: DRAFT 3 for adversarial re-review. Draft 1 (a201e5c) and draft 2
(d05895f) each went to a three-family panel; the second panel closed B4,
M-privacy, M-quota and M-alarm and left two blockers standing plus one new
one. Draft 3 folds those. Nothing is built. Premise unchanged: the product is
unreleased, everything cloud-side and local can be wiped, there is no
migration and no coexistence.

## Draft 3 changelog (second panel)

| Finding | Draft 2 defect | Draft 3 |
|---|---|---|
| B2 rescue multiplicity (still open) | retirement DELETED `entry_support`, so rescue could not rebuild multiplicity: retire A, rescue A, retire B → refcount 0 with A retained | membership is IMMUTABLE; lifecycle is `entry_state` on the roster row; retire/rescue are CAS transitions that recompute `active_entries` from membership; two invariants asserted after every op (§4) |
| B1 settlement existence (regressed) | a pending row was treated as proof of a PUT; HeadCas flipped rows Live with no bytes in R2; expiry cannot catch a finalised row | the DO itself issues `R2.head` per uploaded member at settlement and requires size + custom-metadata digest to match the row; reuse is classified at claim and never debited; `Content-Length` mandatory (411); staged hold protects claimed ids (§5) |
| B3 sync first-presenter | a capture-and-block attacker presenting first got the read token | no token: the signed sync request's RESPONSE is sealed to an ephemeral key carried in the envelope; a replay yields ciphertext for the victim's key; challenge is stateless on issuance and consumed only after signature verification (§6) |
| B-floor authority | device-signed `Excluded` could release a last-copy floor; revocation's effect on floors unstated | `Excluded` is metadata only; `ReleaseEntryFloor` on `/lifecycle` (human) is the only release; floors are retention rows, not roster-derived; revocation moves nothing (§7.1) |
| M-trait | no roster / newest-Captured / reverse-pin / session / staged / rate reads | added, and every kept fence re-derived by name against a declared read (§2) |
| M-budget | budget by distinct ids; retirement of a large generation could fail forever | budget by EFFECTS; retirement, rescue, reattest are resumable state machines; admission limits at Reserve bound page counts (§2) |
| M-edge buffering | claimed `objects.rs` bounds the buffer; it admits a missing `Content-Length` | 411 on missing/malformed length; read ≤ wire_len+1, EOF at exactly wire_len (§5.3) |
| M-dedup quota | reuse claims could be debited and never refunded | Reuse never debits; receipts classify Reuse vs Upload (§5.2) |
| M-session settlement | "the session DO flips them Live" named no cross-DO contract | outbox + alarm kept; idempotent account transaction keyed by `(session_ref, claim_seq, binding)` with R2-head verification and late-settlement refusal (§5.7) |
| B5 residue | reconstruction ops had no route | `ReattestGenerations`/`ReattestEntries` on `/publish` under the freeze; `ReclaimUnknown` on `/lifecycle` (§3) |

## Draft 2 changelog (first panel)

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
    fn pending_bindings(&self, ids: &IdSet<256>) -> R<Vec<Option<PendingRow>>>; // (reservation, type, len, b3, state)
    fn generation(&self, dev: &Pseudonym, rank: u64) -> R<Option<GenerationRow>>;
    fn generation_entries(&self, dev: &Pseudonym, rank: u64) -> R<Page<GenerationEntryRow>>; // roster of one generation
    fn latest_captured_rank(&self, dev: &Pseudonym, entry: &EntryPseudonym) -> R<Option<u64>>; // indexed: the per-(device, entry) floor
    fn generations_by_manifest(&self, manifest: &ObjectId) -> R<Page<(Pseudonym, u64)>>;
    fn object_generations(&self, id: &ObjectId, after: Option<Cursor>) -> R<Page<(Pseudonym, u64)>>; // reverse support index
    fn generation_count(&self, dev: &Pseudonym) -> R<u64>;                // materialised counter
    fn head(&self, dev: &Pseudonym) -> R<Option<HeadRow>>;
    fn reservation(&self, pub_id: &PubId) -> R<Option<ReservationRow>>;
    fn reservation_claims(&self, pub_id: &PubId, after: Option<Cursor>) -> R<Page<PendingRow>>; // expiry + staged-hold cleanup
    fn pin(&self, pin_id: &PinId) -> R<Option<PinRow>>;
    fn pins_on(&self, dev: &Pseudonym, rank: u64) -> R<Page<PinRow>>;      // live pins over a generation (and its entries)
    fn nonce_seen(&self, nonce: &Nonce) -> R<bool>;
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
  `Commit`, §5.4), generation retirement, rescue, `ReattestGenerations`.
  Each page is one transaction under the budget; progress is durable; the
  operation is invisible to readers and to retention until its commit page.
  Admission limits bound each one to a finite number of pages: ≤ 65,536
  objects and ≤ 4,096 entries per generation (both refused at Reserve /
  HeadCasBegin), so retirement of any admitted generation completes in a
  bounded number of pages and cannot leak quota by failing forever.
- The kept fences were re-derived against these reads, fence by fence:
  head_cas per-device count → `generation_count`; roster regression and the
  per-entry floor → `generation_entries` (previous rank) and
  `latest_captured_rank`; §10.4 pin promotions/demotions →
  `generations_by_manifest` + `pins_on`; the delete-claim re-check →
  `object_generations` + `pins_on` + `generation_entries`; the delete queue
  → `pending_deletes`; expiry → `reservation_claims` + paged `expired_*`;
  the session route's reseed fence → `session_reseed_unacked`; session
  settlement → `session_watermark`; §6 limits → `rate_counter`; staged
  settlement across DO restarts → `staged_settlement`.
- Equivalence between `SqlRows` and `MemRows` is a property test over random
  effect sequences, not per-operation hand-written tests.

## 3. Operation families on separate routes

| Route | Operations | Credential |
|---|---|---|
| `POST /a/:id/lifecycle` | GenesisCreate, Reseed, ReseedConfirm/Override, PurgeRequest, QuotaSet, RetentionPolicySet, ReleaseEntryFloor, ReclaimUnknown | account JWT only (human) |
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
- **Invariant, asserted after every op in `MemRows` tests:**
  `support.active_entries == count(entry_support rows whose entry is Retained)`
  and `objects.refcount == count(support rows with active_entries > 0)`.
  The round-trip property: retire any subset, rescue the same subset, and
  every row equals its pre-retirement state exactly.
- Retirement past grace (`Quarantined → Retired`) is the point after which
  rescue is refused; objects whose refcount reached 0 through that entry's
  retirement are eligible for the §7.3 delete claim only once every entry
  holding them has left `Quarantined`.
- `refcount` reaching 0 stamps `unreferenced_since = now`; a later increment
  clears it. Nothing deletes on refcount alone (§7.3).

Restore pins are rows over generations/entries, and pin protection is checked
as a separate predicate at every delete decision — pins never touch refcount.
The delete-claim re-check (§7.3) finds the generations that reference a
candidate through `object_generations` and refuses if any of them is pinned
or still has a `Retained`/`Quarantined` entry referencing the object.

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
   ONE transaction. Each claim is classified: **Reuse** if the id is already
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
   verifies the receipt signature and expiry, re-hashes the presented batch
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
   flips. On `Commit` with every page verified: pending → `Live`, generation +
   entry_support + support + object_generations rows, refcounts, head advance,
   reservation finalised, `allotment − Σ uploaded wire_len` refunded in the
   same transaction. A pending row is never evidence of a PUT.
5. Expiry: `Claimed` rows of an unfinalised reservation → `DeletePending`
   with the tombstone bound to `wire_b3` (today's late-PUT fence, unchanged);
   the reservation's remaining allotment refunded exactly once, gated on the
   reservation row transition. Reuse claims carry no allotment and are
   untouched.
6. Staged settlement hold: from `Begin` to `Commit` the reservation is open,
   and open reservations protect their claimed AND reused ids from the §7.3
   delete claim exactly as open reservations protect pins today
   (`reservation_pins`); an aborted or expired staged settlement releases the
   hold through step 5. Partially settled objects are never collectible.
7. Session plane: `SessionClaimBatch` on `/session` issues the same receipt
   shape for tail objects (`session_ref`, `claim_seq` in place of `pub_id`).
   The session DO keeps its outbox and alarm (unchanged); its settlement
   delivery to the account DO is an idempotent account transaction keyed by
   `(session_ref, claim_seq, exact binding)` that performs the same R2-head
   verification before `Live`, refuses late settlement of an expired claim
   (`claim_expired`, no second refund), and acknowledges reseed as today. The
   account scheduler is singular for account work; the session DO's alarm is
   a separate, kept scheduler.

Cost: 2 + ⌈N/256⌉ DO transactions per publish plus one R2 head per uploaded
member at settlement (parallel, class B). The quota fence is evaluated before
any byte lands; every byte that lands is bound by length and digest before it
is visible; nothing becomes `Live` without the DO reading R2's own record of
it.

## 6. Sync: a stale device can always learn the head, and nobody else can

No bearer token is minted. The sync read is itself a signed request whose
response is sealed to the requester.

`GET /a/:id/sync-challenge` → a stateless challenge: `HMAC(K_do, account ‖
 expiry ‖ random)` with a 60 s expiry, NO row written. Issuance is bounded per
account and per source IP, not per presented key.

`POST /a/:id/sync` carries a device-signed envelope over `(account, challenge,
freshness, eph_pk)` where `eph_pk` is a fresh X25519 public key generated by
the device for this request, with NO control-head claim. The gateway, in
order: (1) checks challenge validity and freshness WITHOUT mutation; (2)
verifies the signature against the carried key; (3) only now consumes the
challenge — written to the nonce table on first presentation, so a
second presentation of the same challenge is refused whether the first
succeeded or was refused for a semantic reason; (4) checks CURRENT roster
membership; (5) replies with the chain tail and the state view ENCRYPTED to
`eph_pk` (HPKE, base mode, single-shot). Nothing usable leaves the server in
the clear. Per-key rate limits are charged only after step 2; unauthenticated
work is bounded by step (0): challenge issuance limits and the signature
verification cost.

What each attacker gets:
- Observer with the victim's challenge, no key: cannot burn it (consumption
  is after signature verification); cannot mint anything.
- Capture-and-block on-path attacker presenting the victim's envelope first:
  the server answers, but the answer is sealed to the victim's `eph_pk`, whose
  private half never left the device. The attacker holds ciphertext; the
  victim retries with a new challenge and a new ephemeral key. The first-
  presenter theft draft 2 conceded is closed by construction.
- Revoked device: learns it is revoked (refused at step 4). Repeatable only
  with a fresh challenge each time, rate-limited after authentication.
- Holder of a current device key: reads the chain. They already can.

Every mutation and every ordinary mint keep exact-head fencing. What this
deletes: projected heads, `pending_control_appends`, mint-before-sync
ordering, and the account-JWT fallback outside genesis.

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

`Excluded` is CAPTURE METADATA ONLY. It records that the device stopped
capturing X; it does not release anything. Dispositions are device-signed on
a device-token route, so letting them move a last-copy floor would let the
publisher authorise deletion of the last copy itself (the panel's schedule:
`Captured X` at g1, `Excluded X` at g2, floor released by the same key).
The only thing that releases a per-(device, entry) floor is
`ReleaseEntryFloor { device, entry_pseudonym, acknowledged_rank }` on
`/lifecycle` (account JWT, human), which names the exact rank being given up
and is refused if that rank is no longer the newest `Captured` one — an
auditable destructive decision, never a side effect of a capture.

Floors are properties of the RETENTION rows, not of the current auth roster:
revoking device D removes D's key from the roster and nothing else; D's
generations, entries and floors stay exactly as they were until
`ReleaseEntryFloor` names them. A second device E that never declared X
neither protects nor releases D's X. Cross-device sharing of objects is
handled by refcount (§4); cross-device sharing of FLOORS does not exist,
which is what makes the floor computable from `latest_captured_rank`
alone.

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
  disposition `Captured` is never retired for X — `latest_captured_rank`.
  A stopped-capturing entry keeps its last copy until a human runs
  `ReleaseEntryFloor` (§7.1); `Excluded` does not move it; revocation does
  not move it.
- Any generation or entry under a restore pin is never retired.
- Demotion runs on the task scheduler (§7.4), server clock, independent of
  publishes; quota-full is not a deadlock.
- Two-phase on rows: `Retained → Quarantined(at)` decrements support per §4;
  after `grace_days`, objects with `refcount == 0` and
  `unreferenced_since + grace ≤ now` are CLAIMED into `DeletePending` with a
  delete token `(object_id, wire_b3, account_generation, claim_seq)` in ONE
  transaction that re-checks, through `object_generations`, every generation
  referencing the candidate: none pinned (`pins_on`), none with a `Retained`
  or `Quarantined` entry referencing it, no open reservation holding it
  (§5.6) — only rows past that boundary are ever handed to R2. `PinSet`, publish reuse (`ClaimBatch` on a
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

## 10. Open questions for the panel (draft 3)

1. §5.4: the DO issues one `R2.head` per uploaded member at settlement,
   parallel per page of ≤256. Is there a subrequest or CPU ceiling on a DO
   alarm/request that a 65,536-object generation (256 pages) would hit even
   when paged, and is `customMetadata` on `R2.head` a durable enough witness
   (it is written by the edge at PUT after digest verification)?
2. §6: HPKE-sealing the response to an ephemeral key in the signed envelope —
   is there a downgrade where the server is induced to answer in the clear,
   or a way for a capture-and-block attacker to substitute their own
   `eph_pk` into a victim's envelope without breaking the Ed25519 signature
   over it?
3. §7.1: `ReleaseEntryFloor` is human-only. On a single-device account whose
   only device is lost, the human can still run it (account JWT) — but can a
   floor be released for a device whose generations are the only copies and
   the human has NOT restored from them? Should release require a completed
   restore pin on that rank first?
4. §4: with immutable membership, generation deletion (after every entry is
   `Retired` and past grace) is the only time `entry_support` rows go away.
   Is there any read path that still needs them after that point
   (reconstruction §7.5 re-attests from the device, so it should not)?
