# Cloud Plane v2 — section 7: retention and reclamation are server policy over rows

Part of the draft in `CLOUD_PLANE_V2.md` (same commit, shared section numbers; §2 defines
the rows and the protective set this section references, §5.8 the quota ledger).


### 7.1 The roster (prerequisite for anything entry-scoped)

`HeadCas` carries, signed, the generation's ENTRY ROSTER: every entry the
device's catalog declared at capture time, as `(entry_pseudonym, disposition)`
with `disposition ∈ {Captured, Skipped(reason), Excluded(class)}` — the
coverage format (`.cortexkit/internal-docs/designs/backup-coverage-format.md`) made wire-real. The server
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
  grace_days: u8,              // 7 (RECLAMATION_GRACE_DAYS)
}
```

`grace_days = 7`. Retention decides what to keep; once it has released a
generation, its unreferenced objects wait `grace_days` on the server clock
before any delete claim. The grace is an undo window on the cloud's own
deletion decision, not a second retention period: it leaves time to notice
and stop a wrong reclamation before R2 bytes are gone. It is set once in the
core (`engram-core/src/cloud/reclamation.rs`), and every scheduler deadline
and SQL cutoff derives from it.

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
- Generation GC (§4.2) removes a non-head generation only after every entry
  is `Retired` or `Lost` and there are no pin rows at all, including expired
  ones. Each support row must have `active_entries == 0` and an existing
  object in `Live`, `DeletePending`, or `Deleted`, regardless of refcount or
  remaining object grace. Missing, `Claimed`, and `ProtectedUnknown` objects
  block GC; unknown objects retain their association for conservative reclaim
  routing. Head, entry and pin eligibility is rechecked before `Deleting`,
  which refuses new pins. Removing inactive membership changes neither object
  refcount nor `unreferenced_since`, so object reclamation still checks all
  remaining protections and waits its full grace. Waiting for the objects
  here would strand old generations whenever later sharers release objects
  into a new grace window. The unshared manifest starts its own grace when
  generation deletion nominates it as `DeletePending`.
- Two-phase on rows: `Retained → Quarantined(at)` decrements support per §4;
  after `grace_days`, objects with `refcount == 0` and
  `unreferenced_since + grace ≤ now` are CLAIMED into `DeletePending` with a
  delete token `(object_id, wire_b3, account_generation, episode_seq)` in ONE
  transaction that re-checks, through `object_generations`, every generation
  referencing the candidate: none pinned (`pins_on`), none with an entry in
  the PROTECTIVE SET referencing it (the §2 enumeration, referenced by
  name; `Deleting` generations and `Retired`/`Lost` entries are outside it)
  — and no open reservation holding it (`open_holds_on` over
  `reservation_holds`, which covers Reuse as well as Upload claims, §5.6).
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
  rows are the one exception to grace: an unclaimed SESSION row the
  session-expiry sweep ABANDONED is eligible for a token as soon as its claim
  expiry has passed, because no session head ever named it and nothing but
  the writer's own re-claim (§5.8) can ever reference it — with one fence:
  an edge receipt admitted before expiry may still be WRITING. Delete-
  confirm for any row therefore waits until `expiry + MAX_EDGE_UPLOAD_MS`
  AND the executor performs an R2 head after its delete. `MAX_EDGE_UPLOAD_MS
  = 180_000`: the shipped client's total request timeout is 120 s, which
  caps a writer's upload duration, plus the edge-to-R2 write window and
  clock margin — sized against the LARGEST admitted body, 16 MiB + 64
  (`MAX_PUT_BYTES`; the manifest class, not the 5 MiB session tail), and
  restated as an invariant: `MAX_EDGE_UPLOAD_MS ≥ client_timeout + edge
  write window`. The admission predicate lives in §5.3 (refuse to begin when
  `now + MAX_EDGE_UPLOAD_MS > expiry`; abort a write still open at `expiry +
  MAX_EDGE_UPLOAD_MS`), so every admitted PUT lands, or fails, before
  confirm can run. After the delete, the executor heads R2: a payload
  that landed late is deleted again before confirm, so `Deleted` is never
  written over bytes still in R2. The same rule closes the corresponding
  publish-plane race for abandoned reservation claims.
  The `delete_claim` walk selects these session rows (`DeletePending`, session
  provenance, `session_claim_fate = Abandoned`, `refcount == 0`,
  `claim_expiry ≤ now`) in a lane of their own with no grace cutoff, merged in
  `unreferenced_since` order with the past-grace lane; the session-expiry sweep
  that makes such a row wakes `delete_claim` at once instead of leaving it
  armed for a later grace end. Both lanes only nominate: every candidate is
  still decided by the one `claim_delete` predicate, which alone issues a
  token. A settled (`Live`) session row waits out the grace like any other.
  So does a claim a superseded head named. Every session reader resolves
  bytes through the CURRENT head, but a reader that fetched head N just
  before head N+1 committed still fetches head N's objects afterwards. When
  a settlement hold is replaced because the head moved past one of its
  tokens (`replace_session_settle_hold`), every still-`Claimed` object that
  token covered (directly or through a finalized index) and the remaining
  tokens do not cover is recorded `HeadNamed`. A claim is also recorded
  `HeadNamed` when settling a committed token that names it is refused
  because the claim has expired. The sweep records `Abandoned`
  only on a claim with no record, and only `Abandoned` waives grace; rows that
  reach `DeletePending` any other way (a human `ReclaimUnknown`) wait for
  grace from their stamp, and a voided token
  leaves the row's record as it was. A
  provisional token the session object proved never committed (a durable
  cancellation or an occupied sequence) leaves no record, since no reader
  saw it. A token whose settlement landed has no roots left, so ordinary head
  movement writes nothing. `InsertObject` starts a row with no record; the
  writer's re-claim of an object carries a `HeadNamed` record forward. An
  account older than the record gains it with every existing row unrecorded,
  except its still-`Claimed` session rows, which are recorded `HeadNamed`
  once, in the same schema step: whether a superseded head named them was
  never kept, so they wait out the grace if they lapse.
- **Delete episodes never share a sequence.** The `episode_seq` in a delete
  token and in the intent key `{account}/retired/{account_generation}/
  {episode_seq}` is allocated from a per-account MONOTONE, NEVER-REUSED
  counter in `Registers` (`delete_episode_seq`), disjoint across episodes
  and across objects; it is not the session or publish claim sequence. An
  object deleted, rescued, and deleted again has two intents under two
  keys, so an earlier episode's queued revoke can never erase a later
  episode's intent.
- **A row that leaves `DeletePending` revokes its intent.** When a re-claim
  returns an unclaimed row to `Live` or `ProtectedUnknown`, the same
  transaction queues a `DeleteIntentRevoke` for `{account}/retired/
  {account_generation}/{episode_seq}` (an R2 delete of the intent object,
  idempotent by key) — a durable row in `pending_revokes`, drained by the
  `intent_revoke` task kind (§7.4), bounded per page, never by a client; §7.5 step 1 treats an intent whose object is absent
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
intent_revoke, gc_generation, reattest_abort}` with priorities in that order
(`intent_revoke` drains `pending_revokes`; it runs AFTER `delete_execute` so
a revoke for an episode can never precede that episode's own R2 delete).

Ownership, exhaustively — one owner per machine AND per phase:

| machine | normal progress | deadline / abandonment |
|---|---|---|
| HeadCas staging (§5.4) | the CLIENT drives Begin/Page/Commit; each page is one bounded transaction | `expiry_sweep` rolls back page-wise at reservation expiry |
| entry/generation retirement (§4) | `retire` | `retire` (no client involvement after the policy set) |
| rescue (§4) | `rescue` | `rescue` |
| demotion by rank/time (§7.2) | `demotion` | — |
| delete claim / execute / confirm (§7.3) | `delete_claim`, `delete_execute` | `delete_execute` (token re-validated per page) |
| intent revoke (§7.3) | `intent_revoke` | `intent_revoke` |
| generation deletion (§4.2) | `gc_generation` | `gc_generation` |
| reattest generations / entries (§7.5) | the DEVICE drives pages; `ReattestEntries` is bounded by the roster limits and pages by entry | `reattest_abort` → protected-unknown at deadline |
| reconstruction, freeze (§7.5) | `reconstruction`, `freeze` | pre-empt everything |
| session lease / outbox | the SESSION DO's own alarm (§5 step 7) — not this scheduler | its own |

The two client-driven machines (HeadCas staging, reattest) are the ones that
can be abandoned; each has a named deadline owner above. The alarm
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
  {episode_seq}` — `(object_id, wire_b3, episode_seq)` — BEFORE the R2 delete.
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
safe to repeat, keyed by `(account_generation, episode_seq)`.
