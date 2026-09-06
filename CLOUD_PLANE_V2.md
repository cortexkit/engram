# Cloud Plane v2 — design draft 1

Status: DRAFT for adversarial review. Nothing here is built.
Premise: the product is unreleased; every backup, every Cloudflare row, and
every local store can be deleted. There is no migration, no compatibility
layer, no coexistence. v2 replaces the account gateway, its persistence, and
the reclamation protocol; it does not touch the cryptographic envelope, the
signed-request plane, capture, restore, or PageDb.

## 0. Why (the incident ledger this design answers)

| Incident class | Occurrences | Root decision |
|---|---|---|
| Durable Object OOM on wide hydration | 10 operations narrowed one at a time; the restore pin failed today | account modelled as in-memory collections, hydrated per request |
| Reclamation could not run | 14 "walls" over three weeks; the GC inventory walk takes ~1 day; the migration ceremony took 8.7 h and 500'd | server treated as blind to closures, so GC is a client-authored mark-sweep plus a bolted-on registry |
| Stranded device, human login required | 2 production-dark incidents, purge self-deadlock, projected-head machinery, a 32-caller credential audit | token mint fenced on exact control-head equality |
| Upload throughput 60–120 obj/min regardless of size | every publish | two DO round trips per object |
| Backups halted at quota for days | 3 times | reclamation chained behind a successful publish; no storage floor |

## 1. What is deleted (read this first)

Client side (engram-module, engram-store):
- The GC sweeper: `gc_run`, Q and D phases, `gc_preview_pages`, the sliced
  inventory walk and its `gc_preview_walk` table, live-set resolution from
  manifests, plan digests, R2 plan preimages, `GC_PLAN_SUBMIT` control
  records, the 6-state `gc_plan_wal` and its crash recovery, rescue.
- The retention migration: `migrate_retention`, `ensure_historical_registered`,
  `REGISTER_HISTORICAL` / `REGISTRATION_COMPLETE` batching, the registry
  projection reader, the overage escape.
- `sync_and_mint` projected-head recovery over `pending_control_appends`, and
  the account-JWT fallback in `bearer()` for anything except genesis.
- The `uploaded-{pub_id}-{attempt}.hex` per-object progress sidecar (replaced
  by batch receipts, §5).

Server side (engram-core/cloud, engram-worker):
- `GatewayState`/`Hydration` as an in-memory account; `DirtySet`,
  `PreparedDrain`, `CacheState`/`CheckoutEpoch`, the wide/narrow
  `SignedOperationLoadPath` split, `sql_state.rs` as a second gateway.
- Operations: `GcPlanSubmit` (5), `GcUnquarantine` (6), `LeaseAcquire` /
  `LeaseRenew` / `LeaseRelease` for GC (7/8/9), `RegisterHistorical` (25),
  `RegistrationComplete` (26), `MigrationExclude` (27), `ManifestRetire` (22)
  and `ManifestRescue` (23) as client-authored claims.
- Routes: `/gc-snapshot`, `/gc-preview`, `/gc-plan*`, `/gc-delete`,
  `/manifest-retire-preimage`, `/registry-projection`.
- The single `/op` multiplexer carrying 28 operation bytes.
- `engram-core/src/cloud/account.rs` (the zero-caller schedule model) and the
  suite4 tests that only it serves; the suites are re-targeted (§8).

Kept unchanged: envelope/HKDF/AEAD, `signed_req.rs` (body-digest binding,
freshness, nonce), control chain and roster fold, worker-token JWS, capture,
staging, PageDb regions, restore engine, session plane (its own DO, untouched
in this pass — see §9).

## 2. Storage model: the gateway is written over rows

One trait, two implementations, one gateway.

```rust
pub trait AccountRows {
    // keyed reads
    fn object(&self, id: &ObjectId) -> Result<Option<ObjectRow>>;
    fn objects(&self, ids: &[ObjectId]) -> Result<Vec<Option<ObjectRow>>>; // chunked by impl
    fn generation(&self, device: &Pseudonym, rank: u64) -> Result<Option<GenerationRow>>;
    fn head(&self, device: &Pseudonym) -> Result<Option<HeadRow>>;
    fn reservation(&self, pub_id: &PubId) -> Result<Option<ReservationRow>>;
    fn registers(&self) -> Result<Registers>;
    fn roster(&self) -> Result<RosterState>;          // materialised, not replayed
    // bounded scans, every one with an explicit bound in its signature
    fn expired_reservations(&self, now: u64, limit: u32) -> Result<Vec<ReservationRow>>;
    fn expired_pins(&self, now: u64, limit: u32) -> Result<Vec<PinRow>>;
    fn retirement_candidates(&self, device: &Pseudonym, policy: &Retention, now: u64, limit: u32) -> Result<Vec<GenerationRow>>;
    fn unreferenced_objects(&self, older_than: u64, limit: u32) -> Result<Vec<ObjectId>>;
    // writes — applied inside the impl's transaction
    fn apply(&mut self, effects: &[Effect]) -> Result<()>;
}
```

- `SqlRows` (engram-worker): every method is one or a few prepared statements
  against DO SQLite. Variable-length key sets are chunked INSIDE the impl at
  `KEYED_LOOKUP_CAPACITY` (≤ 90, under the platform's 100-bound-parameter cap)
  so no operation author can re-discover that ceiling. There is no
  "hydrate everything" method; the trait cannot express it.
- `MemRows` (engram-core, `cfg(test)` + the schedule suites): BTreeMaps behind
  the same trait. The existing suite4 schedule tests run against it unchanged
  in intent; they are the executable spec of the gateway's semantics.
- `Gateway::process(op, rows: &mut impl AccountRows, now) -> Result<Reply, Refusal>`
  is the only entry point. Fences (`verify_*`) stay pure functions of
  (request, the rows the op declared it needs). An operation that needs a
  table scan must ask for a bounded scan; unbounded scans do not exist.
- Equivalence tests between SQL and memory impls are property tests over the
  trait (same effect sequence → same row state), not per-operation
  hand-written equivalence — the shape that today needs a new test per
  narrowing.

Memory bound: an operation's working set is its declared reads plus its
effects. Account age does not appear in any operation's cost.

## 3. Operation families on separate routes

Capability policy attaches to the route, not to an integer.

| Route | Operations | Credential |
|---|---|---|
| `POST /a/:id/lifecycle` | GenesisCreate, Reseed, ReseedConfirm/Override, PurgeRequest, QuotaSet, RetentionPolicySet | account JWT only (human) |
| `POST /a/:id/roster` | ControlHeadCas (roster add/revoke/rekey/recovery-reset) | device token, exact-head fenced |
| `POST /a/:id/publish` | Reserve, ClaimBatch, HeadCas, JournalAppend | device token, exact-head fenced |
| `POST /a/:id/restore` | PinSet, PinRenew, PinRelease | device token |
| `POST /a/:id/sync` | SyncAuth (§6) | bearer-less, device-signed |
| `GET  /a/:id/state`, `/chain`, `/generations` | reads | device token |
| `DELETE /a/:id/purge`, `/a/:id/wrapper` | as today | as today |

The deny table becomes structural: a worker token cannot reach `/lifecycle`
because the route does not accept it, and a new operation cannot be born into
the wrong authority class by choosing an integer. The exhaustive `Operation`
match survives as an exhaustive match over each family's enum.

## 4. Closures and generations are server rows from the first publish

The server already sees every object id at PUT and every head at CAS; object
ids were never secret. v2 records what it sees:

```
generations(device, rank, manifest_id, commit_hash, parent_manifest_id,
            published_at, key_epoch, state, retire_after)
generation_closures(device, rank, object_id)            -- pins ∪ uploads at HeadCas
generation_entries(device, rank, entry_pseudonym, entry_object_count)  -- per-entry, HMAC'd id
entry_closures(device, rank, entry_pseudonym, object_id) -- per-entry closure
objects(object_id, type, state, bytes, upload_seq, refcount, unreferenced_since)
```

- `HeadCas` carries, in its signed body, the closure it already carries today
  PLUS the per-entry split under pseudonymous entry ids (the RETENTION.md
  privacy ruling: HMAC of entry id under an account-held key; the server learns
  "this generation has 15 entries and entry X references these 340 objects",
  never a path). The device signs it; the server stores it; nothing is
  derived server-side that the device did not attest.
- `objects.refcount` is maintained by the gateway on HeadCas (+1 per closure
  member) and on generation retirement (−1). Reaching zero stamps
  `unreferenced_since = now`. There is no mark phase; there is no sweep the
  client authors.
- Restore pins are rows over `generation_closures` (pin a generation, or an
  entry of one), not per-object counts.

## 5. Publish: reserve, batched claims, one settlement

1. `Reserve { pub_id, intent_digest, bytes, upload_count }` → reservation row
   with a byte allotment and a 24 h expiry, signed by the device, replied with
   a `reservation_token` (server-signed, short) the edge can verify without the
   DO.
2. `ClaimBatch { pub_id, object_ids[≤256], bytes[] }` → ONE DO transaction
   inserts ≤256 `UploadPending` rows and debits the allotment; refuses any id
   already `Live` under a different type, any `DeletePending` reuse, and any
   batch exceeding the allotment. Reply is a receipt naming the accepted ids —
   the client persists the receipt (this replaces the hex sidecar).
3. `PUT /o/:id` at the edge: verifies the reservation token, checks the id is
   in the token's claim receipt digest set, streams to R2. No DO call.
4. `HeadCas { pub_id, manifest_id, closure, entries }`: ONE DO transaction
   verifies every closure member is either already `Live` or `UploadPending`
   under this reservation AND present in R2 (a bounded `head()` of the R2 keys
   for pending ids — the edge does this check before forwarding, the DO
   trusts the edge's attestation header exactly as it trusts the edge's
   canonical-id check today), flips pending → `Live`, writes the generation
   and closure rows, bumps refcounts, advances the head, finalises the
   reservation.
5. Reservation expiry: unfinalised `UploadPending` rows → `DeletePending`
   with a tombstone (today's late-PUT fence, unchanged), bytes refunded.

Cost: 2 + ceil(N/256) DO transactions per publish instead of 2N + 2. The
quota fence is evaluated before any byte lands, as today. The full-A4 variant
(no claim calls, R2 lifecycle for orphans) is expressible later by raising the
batch size to "all" and is NOT taken now because it moves byte accounting to
after the upload.

## 6. Sync authorization: a stale device can always learn the head

`POST /a/:id/sync` accepts a device-signed envelope with freshness and nonce
but WITHOUT a control-head claim. The gateway verifies the signature against
the key carried, then checks CURRENT roster membership, then replies with a
`sync_token` scoped to `GET /chain` and `GET /state` for 60 s. Every mutation
and every ordinary token mint keep exact-head fencing exactly as today.

Disclosure analysis (this reverses a recorded position): the signature is
verified first, so a caller can only ask "is this key enrolled" about a key
whose private half it holds. The only party that learns something new is a
revoked device learning it is revoked — which it learns on its next fenced
request anyway. The head is not disclosed to anyone the current roster does
not admit. Replay: a captured sync envelope replayed within its freshness
window yields a 60 s read token to someone who already had one; the nonce
table refuses exact replays. Residual: an attacker holding a *current* device
key can read the chain — they already could.

What this deletes: projected heads, `pending_control_appends`, the
mint-before-sync ordering rule, and the account-JWT fallback outside genesis.

## 7. Retention and reclamation are server policy over rows

Policy (set by the human on `/lifecycle`), per account with per-entry
overrides keyed by entry pseudonym:

```
Retention {
  keep_generations: u8,          // rank window, ≥1
  keep_days: Option<u32>,        // time window on published_at
  per_entry: { pseudonym → { keep_generations?, keep_days? } },
  grace_days: u8,                // quarantine floor before bytes leave R2 (21)
}
```

Invariants the gateway enforces, not the client:
- The most recent object-complete generation of every device is never
  retired (safety floor beats every window).
- A generation under any restore pin is never retired.
- Demotion runs on a DO alarm (server clock), not only on publish — the
  "keep 7 days" during a publish drought problem from the RETENTION.md audit.
- Retirement is two-phase on rows: `Retained → Quarantined(at)` (refcounts
  decremented; objects reaching zero get `unreferenced_since`) →
  after `grace_days`, `unreferenced_objects(older_than, limit)` feeds a
  bounded R2 delete batch from a DO alarm. No client involvement. Rescue is
  `PinSet` on a quarantined generation, which re-increments.
- Per-entry retirement retires an entry's closure rows, never the manifest:
  the manifest stays restorable for its other entries; the retired entry's
  objects lose that generation's references. Restore of a retired entry from
  that generation is refused by row state, not discovered by a missing object.
- Reclamation runs whether or not publishes succeed. Quota-full is not a
  deadlock: the alarm reclaims, publish retries.

Storage floor surfaced on `/state`: `Σ(live bytes) + Σ(quarantined bytes)`,
plus a projected floor from the last 7 days' ingress × grace — so a capture
cadence that cannot fit the quota is visible before it fills.

## 8. Tests

- Schedule suites (suite4_*) re-targeted at `Gateway` over `MemRows`; the
  legacy `account.rs` model is deleted with them. Every named obligation in
  RETENTION_TRACEABILITY.md maps to a test over `MemRows` or is struck with a
  reason.
- Property equivalence: for random effect sequences, `SqlRows` (under
  Miniflare) and `MemRows` reach identical row states.
- Real-worker E2E keeps its poison discipline: any route that hydrates the
  objects table fails under poison — and in v2 there is no such route, so the
  precondition arm becomes "the trait has no unbounded read" (a compile-time
  property) plus one runtime arm per family.
- The module is tested against an in-process adapter over the real `Gateway`
  + `MemRows` (the SimCloud replacement); fault injection is "drop this reply"
  / "refuse this op" at the adapter.

## 9. Out of scope for this pass, named

- Session plane (lease/token-CAS/outbox DO): untouched; its own module pair
  is a later split.
- Space-targeted thinning (Time-Machine style): layers on §7 rows later;
  needs a cost model nobody has under dedup.
- Manifest-as-tree: §4 rows make it possible; not taken now.
- Keystore under a Keychain-held key; baseline schema v1: done in the same
  wipe window, separate change.

## 10. Open questions for the panel

1. §5 step 4: the DO trusts an edge attestation that pending ids exist in R2.
   Is that a new trust edge, or the same one as canonical-id checking today?
2. §6: is there a disclosure I have missed in membership-before-head on a
   bearer-less route, given the signature is verified first?
3. §7: per-entry retirement decrements refcounts for objects shared with
   other entries of the same generation — the entry closure rows make this
   exact, but is the safety floor ("most recent object-complete generation")
   still well-defined per entry?
4. §4: does storing per-entry object counts and closure sizes leak anything
   the flat closure did not?
