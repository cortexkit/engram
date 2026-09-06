# Cloud Plane v2 — design draft 7

Status: DRAFT 7. Six panels (a201e5c, d05895f, 26cf265, 74f1874, 94419b4,
0d49ce1). The sixth (two surviving seats) found ONE blocker — draft 6
assumed a post-abort retry re-presents the same binding, and the shipped
writer does not guarantee it — plus four majors, all folded here. Nothing is
built. Premise unchanged: unreleased product, wipe is free, no migration.

## Draft 7 changelog (sixth panel)

| Finding | Draft 6 defect | Draft 7 |
|---|---|---|
| B-binding drift | rule (a) assumed the retry presents the same `(claim_seq, id, binding)`; the writer repacks to the current watermark (new `last_seq`, new id) and seals under the current key (same id, new `wire_b3`); rule (b) named two refusals and the shipped `UploadError` cannot carry any | durable immutable `PendingTailClaim` per attempt; rule (a) is a CAS on the FULL binding with a fresh expiry; the terminal set adds `object_id_bound_differently` and `claim_seq_conflict`; typed wire codes and `UploadError` variants are named as build obligations (§5.8) |
| M-expiry refresh | re-adoption did not refresh the claim expiry, so a stale row was immediately expirable again | re-adoption installs a fresh expiry; liveness property carries its fairness qualification (§5.8) |
| M-late PUT vs confirm | an edge PUT admitted at expiry−ε could land after the executor's delete and be hidden by `Deleted` | confirm waits `expiry + MAX_EDGE_UPLOAD_MS` and the executor heads R2 after its delete; edge refuses receipts that would outlive the bound (§7.3, §5.3) |
| M-provenance | HeadCas admitted any pending row with a matching binding, so a session tail could be named into a publish closure | pending rows are admitted only when claimed by the committing `pub_id`; session claims are never closure members (§5.4) |
| M-stale intent | an unclaimed row returning to Live left its `DeleteIntent` in R2 for a later reconstruction to re-apply | leaving `DeletePending` queues an idempotent intent revoke; step 1 treats an absent intent object as never written (§7.3, §7.5) |

## Draft 6 changelog (fifth panel)

| Finding | Draft 5 defect | Draft 6 |
|---|---|---|
| B-session wedge | abort → `DeletePending`; the writer's retry reuses `(claim_seq, id)` and hits `delete_pending_reuse` forever; today `abort_session_claim` removes the row and that is the healing path | matching `(session_ref, claim_seq, binding)` RE-ADOPTS an unclaimed session row to `Claimed`; `delete_pending_reuse`/`retired_id` are typed refusals the writer answers by advancing `claim_seq`; liveness property stated (§5.8) |
| M-unclaimed exit | `DeletePending(unclaimed)` rows had no execution path to confirm and no exit to Live | `delete_claim` walks them totally, driven by §7.4: token past grace, else back to Live/ProtectedUnknown; session rows eligible at claim expiry (§7.3) |
| M-step-4 Lost | reattest recorded pending-delete members as `Lost`, so restored pins had nothing to attach to — defeating the pin-window fix | only CONFIRMED-deleted members are Lost; unclaimed members get support and pins like Live, and the post-unfreeze re-claim decides them (§7.5) |
| M-ProtectedUnknown | refcount-0 `ProtectedUnknown` objects never re-entered candidacy after a pin release | `ProtectedUnknown` with a known binding re-enters §7.3 automatically on protection lapse; `ReclaimUnknown` only for objects no surviving device attests to (§7.3) |
| Minor idempotent re-claim | no table row for the same-binding session retry | added (§5.8) |

## Draft 5 changelog (fourth panel)

| Finding | Draft 4 defect | Draft 5 |
|---|---|---|
| B-reconstruction pin window | step 2 queued a fenced `delete_execute` before step 4 rebuilt pins; the executor checked token equality only | surviving-payload-with-intent → `DeletePending(unclaimed)`, no token, not executable; freeze set before any step-2 task is schedulable; RE-CLAIMED after unfreeze through the full §7.3 predicate against rebuilt rows; the executor re-runs the protective predicate before every delete (§7.3, §7.5) |
| M-session rows | §5.8's table omitted the session family; "one increment site (Reserve)" false for session claims; session abort refunded and removed the row (a second decrement site) | session rows added; session abort/expiry redefined as `Claimed → DeletePending` (no refund); the counting rule restated as first-admission increments once, delete-confirm decrements once (§5.8) |
| M-protective set | §7.3 re-check enumerated `Retained`/`Quarantined` only, omitting the transitional states §2 promised were protective | the protective set is defined once in §2 and referenced by name; only `Retired`, `Lost`, `Deleting` are non-protective (§7.3, §4) |
| M-staged rollback | an aborted multi-page staging held refcounts and protection forever | `expiry_sweep` rolls a `Staged` settlement back page-wise (§5.5) |
| M-trait journal reads | JournalAppend's fences had no declared read | `journal_tail`, `journal_record`; `nonce_seen`/`expired_nonces` named to their fences (§2) |
| Minor §6 q4 | resolved in the draft's favour but unstated | stated: the GET consults no roster, so no enumeration oracle (§6) |
| ProtectedUnknown | reconstruction-admitted objects were outside the §5.8 state set | added to the counted set (§5.8) |

## Draft 4 changelog (third panel)

| Finding | Draft 3 defect | Draft 4 |
|---|---|---|
| B-quota | allotment debited at claim AND at commit; expiry tombstones decremented `used_bytes` for never-counted rows; abandoned Upload claims on a finalised reservation had no transition | ONE invariant (§5.8) with every operation's effect derived from it; Commit partitions claims into adopted/abandoned/released; every `DeletePending` row was counted, so delete-confirm always decrements |
| B-reconstruction | write-before-delete evidence + surviving payload = a cut the kept code refuses; reattest of a generation with pre-crash-deleted objects deadlocked the freeze | `DeleteIntent` vs `DeleteConfirmed`; evidence replayed BEFORE inventory admission; surviving-payload-with-intent → fenced `DeletePending`; reattest records `Lost` entries and completes; human revoke is the named escape (§7.5) |
| B-visibility | "invisible until commit" vs "one transaction" cannot both hold for 2^28 membership rows | atomic visibility by STATE: transitional states `Staged`/`Retiring`/`Rescuing`/`Deleting` written page-wise, protecting from the first page, excluded from scans, one bounded flip at commit; invariants over settled states; scheduler drives abandoned tasks (§2) |
| M-generation deletion | unspecified; could remove the reverse index a pin lookup needs | `gc_generation` task after `delete_execute`; CAS into `Deleting` that `PinSet` refuses; ordered preconditions (§4.2) |
| M-trait | `pins_on`/`generation_entries`/`generations_by_manifest` unpaged; no object→open-hold read; no release/retired reads | cursors everywhere; `open_holds_on`, `retired`, `floor_release` added and named in the fence list (§2) |
| M-device floor | no release for a stranded device's newest generation | the per-device floor blocks whole-generation retirement only; per-entry release empties it entry by entry; no single-op device release by design (§7.3) |
| M-sync burn / pre-crypto work | an unenrolled self-signer could consume a captured challenge; invalid-signature floods were unbounded | challenge bound to the intended signer's key at issuance; consumed only after roster membership; per-`(account, source)` limit charged before any cryptography (§6) |
| M-scheduler kinds | rescue/reattest had no driver | task kinds enumerated for every resumable machine (§7.4) |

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
    fn generation_entries(&self, dev: &Pseudonym, rank: u64, after: Option<Cursor>) -> R<Page<GenerationEntryRow>>;
    fn latest_captured_rank(&self, dev: &Pseudonym, entry: &EntryPseudonym) -> R<Option<u64>>; // indexed: the per-(device, entry) floor
    fn floor_release(&self, dev: &Pseudonym, entry: &EntryPseudonym) -> R<Option<FloorRelease>>; // persisted human release (rank, at)
    fn generations_by_manifest(&self, manifest: &ObjectId, after: Option<Cursor>) -> R<Page<(Pseudonym, u64)>>;
    fn object_generations(&self, id: &ObjectId, after: Option<Cursor>) -> R<Page<(Pseudonym, u64)>>; // reverse support index
    fn open_holds_on(&self, id: &ObjectId, after: Option<Cursor>) -> R<Page<(PubId, ClaimSeq)>>;   // reverse index over pending rows: open reservations holding this id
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
  scan, (b) counted as PROTECTION by the delete claim (a `Staged` support row
  or a `Retiring` entry protects its objects exactly as `Retained` does),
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
- **Invariant, asserted after every op in `MemRows` tests**, over SETTLED
  states (rows in `Retiring`/`Rescuing`/`Staged`/`Deleting` are excluded
  from the count and included in protection, §2):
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
that runs strictly AFTER `delete_execute` has confirmed every object whose
refcount reached zero through that generation and written its retired-id
evidence. Preconditions, all CAS'd in the first page: every entry `Retired`
and past grace; `pins_on` empty; no `task` row (staged/rescue/reattest)
names the generation; every `support` row at `active_entries == 0`; no
`object_generations` row of this generation points at an object still in
`DeletePending`. Then `generations.state → Deleting(cursor)`, which
`PinSet` REFUSES (`generation_deleting`) — a pin cannot be admitted on a
generation whose reverse index is being removed — and the pages remove
`entry_support`, `support`, `object_generations`, `generation_entries`, and
last the generation row. Cascading removal of zero-support rows never
touches `objects.refcount` (it is already zero for them). Reconstruction
(§7.5) treats a generation found in `Deleting` as deleted.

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

### 5.8 The quota ledger, as one invariant

Draft 3 described quota by narrating four operations and the panel found the
narrations contradicted each other. Draft 4 states the invariant and derives
every operation's effect from it:

```
used_bytes == Σ wire_len over objects in {Claimed, Live, Quarantined-referenced, DeletePending, ProtectedUnknown}
            + Σ unspent_allotment over reservations in state Open
```

| Operation | `unspent_allotment` | object rows | `used_bytes` |
|---|---|---|---|
| Reserve(bytes) | += bytes | — | += bytes |
| ClaimBatch Upload(wire_len) | −= wire_len (refused if < 0) | Claimed row, counted | 0 (the allotment already paid) |
| ClaimBatch Reuse | 0 | none | 0 (already counted as Live) |
| Commit | refund: `used_bytes −= unspent_allotment; unspent_allotment = 0` | adopted → Live; abandoned → DeletePending (still counted) | as the refund only |
| Expiry | same refund, exactly once, gated on `Open → Expired` | Claimed → DeletePending (still counted) | as the refund only |
| delete-confirm | — | DeletePending → Deleted | −= wire_len, once, in the same transaction, for EVERY DeletePending row — they were all counted (Claimed via allotment, Live via Claimed) |
| Quarantine / rescue | — | entry_state only | 0 |
| SessionClaimBatch(wire_len) | — (no reservation) | Claimed row, counted | += wire_len — the session plane's ONE increment site, charged at claim as today |
| session settlement (session DO → account) | — | Claimed → Live after the R2-head check | 0 |
| session abort / session expiry | — | Claimed → `DeletePending(unclaimed, session)` (today's refund-and-remove is REPLACED; the row stays counted) | 0 |
| SessionClaimBatch RE-CLAIM: same `(session_ref, claim_seq, binding)` over a `DeletePending(unclaimed, session)` row | — | `DeletePending(unclaimed)` → Claimed (the row and its bytes are re-adopted; a mismatched binding is `object_id_bound_differently`) | 0 (already counted) |
| SessionClaimBatch / ClaimBatch over a row that is `DeletePending` WITH a token, `Deleted`, or `retired` | — | REFUSED, typed: `delete_pending_reuse` / `retired_id` — the writer advances `claim_seq` and derives a fresh id (writer-side rule below) | 0 |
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

- **Per-device floor**: the newest generation of each device is never
  retired AS A WHOLE. It blocks whole-generation retirement only; per-entry
  retirement of that generation proceeds entry by entry once each entry's
  own floor has been released by `ReleaseEntryFloor`. So a stranded or
  revoked device's last generation is reclaimable without a purge — one
  human release per entry, each naming the rank it gives up — and there is
  deliberately NO `ReleaseDeviceFloor`: releasing a device's history is
  N auditable decisions, not one.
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
  referencing the candidate: none pinned (`pins_on`), none with an entry in
  the PROTECTIVE SET referencing it — the protective set is defined once, in
  §2: every transitional state (`Staged`, `Retiring`, `Rescuing`) plus
  `Retained` and `Quarantined`; only `Retired`, `Lost` and `Deleting` are
  non-protective — and no open reservation holding it (§5.6, `open_holds_on`).
  The executor re-runs the SAME predicate immediately before each R2 delete,
  in addition to token equality; a row that regained protection between
  claim and execute is skipped and its token voided. Only rows past that
  boundary are ever handed to R2. `PinSet`, publish reuse (`ClaimBatch` on a
  `DeletePending` id) and rescue REFUSE ids past the boundary
  (`delete_pending_reuse`, as today). **Unclaimed rows exit by the same
  task.** `DeletePending(unclaimed)` — reached by session abort/expiry,
  abandoned reservation claims, reconstruction admission, or a token voided
  when protection was regained — carries `unreferenced_since = the moment it
  entered` and is walked by the `delete_claim` task like any candidate: past
  grace and unprotected → token issued (→ execute → confirm); protected by a
  pin or a protective entry → `Live` if any entry in the protective set
  references it, else `ProtectedUnknown`. The walk is TOTAL over unclaimed
  rows and driven to completion by §7.4; no row waits for a client. Session
  rows are the one exception to grace: an unclaimed SESSION row is eligible
  for a token as soon as its claim expiry has passed, because nothing but
  the writer's own re-claim (§5.8) can ever reference it — with one fence:
  an edge receipt admitted before expiry may still be WRITING. Delete-
  confirm for any row therefore waits until `expiry + MAX_EDGE_UPLOAD_MS`
  (the edge refuses to begin a PUT whose receipt would outlive that bound,
  §5.3) AND the executor performs an R2 head after its delete: a payload
  that landed late is deleted again before confirm, so `Deleted` is never
  written over bytes still in R2. The same rule closes the corresponding
  publish-plane race for abandoned reservation claims.
- **A row that leaves `DeletePending` revokes its intent.** When a re-claim
  returns an unclaimed row to `Live` or `ProtectedUnknown`, the same
  transaction queues a `DeleteIntentRevoke` for `{account}/retired/
  {account_generation}/{claim_seq}` (an R2 delete of the intent object,
  idempotent by key); §7.5 step 1 treats an intent whose object is absent
  as never written. Otherwise a later reconstruction would re-read the
  stale intent and re-demote a payload the executor had already spared.
- **`ProtectedUnknown` is a candidacy class, not a parking lot.** An object
  whose binding is KNOWN (row present, `wire_b3` present) and whose
  protection later lapses — a pin released, its last protective entry
  retired — re-enters §7.3 candidacy automatically from `unreferenced_since`
  = the lapse. `ReclaimUnknown` (human) is needed ONLY for objects with NO
  referencing generation at all after reconstruction completes (a payload no
  surviving device attests to), which is the only case where the server
  cannot tell a lost generation from an orphan. The R2 delete executor revalidates the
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
rescue, retire, expiry_sweep, demotion, delete_claim, delete_execute,
gc_generation, reattest_abort}` with priorities in that order. The alarm
handler pops the highest-priority due task, runs one bounded page of it,
reschedules, and sets the alarm to the earliest next due time. Every §2
resumable state machine is a task kind here: a `PinSet` that yields a
multi-page rescue leaves a `rescue` task the alarm drives to its commit page
without the client; a retirement or generation deletion the same. Deadlines
are on the task row; an expired HeadCas staging is handed to `expiry_sweep`,
an expired reattest to `reattest_abort`. Reconstruction and freeze pre-empt
everything; nothing calls `delete_alarm` unconditionally.

### 7.5 Reconstruction after DO loss

Rows are DO-durable, so this is a disaster path, not a migration. Deletion
has two durable marks, and the cut between them is the state reconstruction
must expect:
- `DeleteIntent`: written to R2 at `{account}/retired/{account_generation}/
  {claim_seq}` — `(object_id, wire_b3, claim_seq)` — BEFORE the R2 delete.
- `DeleteConfirmed`: the row transition + retired-id row, after the delete.

Order on DO loss:
1. Replay `{account}/retired/*` FIRST, before admitting any inventory object.
2. Rebuild `objects` from the R2 inventory. For each surviving payload:
   if a `DeleteIntent` names it with a matching `wire_b3` → it is a
   surviving-payload-with-intent (the crash landed between intent and
   delete): install it as `DeletePending(unclaimed)` — counted in
   `used_bytes`, NO delete token, NOT executable — and NOT as
   `protected-unknown`, and NOT refused (today's `reseed_register_retired`
   refuses an id already in `objects`; v2's replay runs first and the
   inventory admission consults `retired`). If no intent names it →
   `protected-unknown`. `used_bytes` is initialised from surviving payloads
   only; no refund is replayed.
3. FREEZE reclamation. The freeze is set in the same transaction as step 1
   begins, before any task from step 2 is schedulable: `delete_execute`
   refuses to run while frozen, and `DeletePending(unclaimed)` rows have no
   token to execute anyway. A pre-crash delete claim is NOT re-executed; it
   is RE-CLAIMED after the unfreeze (step 5) through the full §7.3 predicate
   — pins, protective entries, open holds — against the rows reattestation
   rebuilt. A pin that the crash lost and step 4 restored therefore refuses
   the re-claim exactly as it would have refused the original.
4. Each device on its next tick runs `ReattestGenerations`: from its local
   ledger (rebuilt from its manifests in R2) it re-submits `(rank,
   manifest_id, commit_hash, roster, closure, entries)` per retained
   generation. The server checks every closure member against `retired` and
   `DeleteConfirmed` evidence FIRST: a member that is CONFIRMED deleted (its
   payload is gone) is a PRE-DISASTER RETIREMENT, not an error — the entries
   referencing it are recorded `entry_state = Lost`, the generation is
   admitted with its surviving support only, and the device's tick
   completes. Reattestation never installs support for a confirmed-deleted
   id, so it cannot resurrect one. A member that is `DeletePending
   (unclaimed)` — payload PRESENT, intent written, delete never ran — is
   NOT lost: support and pins are installed for it exactly as for a Live
   member, because the crash cut the delete before it happened and the
   re-claim after unfreeze (step 3) is what decides it, against the rows
   this step rebuilt. That ordering is the pin-window fix: had step 4 marked
   such members Lost, the restored pin would have had nothing to attach to
   and the re-claim would have found nothing to refuse it. A `Lost` entry is not restorable and reads as such on
   `/generations`; it does not hold a floor.
5. Reclamation unfreezes when every roster device has re-attested (with or
   without `Lost` entries) or been revoked (the reseed REOPEN RULE, reused).
   A device that cannot re-attest (its ledger and its manifests both gone)
   is revoked by the human, which is the named escape; its generations stay
   `protected-unknown` until `ReclaimUnknown` on `/lifecycle` (human).
Idempotent at every cut: intent-write / R2-delete / confirm-row are each
safe to repeat, keyed by `(account_generation, claim_seq)`.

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

## 10. Open questions for the panel (draft 7)

1. §5.8 `PendingTailClaim`: it is installed BEFORE the first claim of an
   attempt and consumed by success or by the terminal set. Is there a crash
   window in which the writer restarts with a pending attempt whose frames
   are no longer the durable prefix (a WAL truncation or fold between
   install and restart), such that the attempt can neither be presented nor
   consumed? If so, the restart rule must be stated (probably: an attempt
   whose `(first_seq, last_seq)` is no longer a durable prefix is consumed
   as `claim_seq_conflict` locally, without a server round trip).
2. §7.3 `expiry + MAX_EDGE_UPLOAD_MS`: name a value and check it against the
   shipped edge's largest object (5 MiB tail) on a slow link; a bound the
   edge must refuse to exceed is a product limit on upload duration.
