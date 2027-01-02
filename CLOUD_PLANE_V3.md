# Cloud plane v3

This is the implementation guide for the cloud plane at integration commit
`dea8b96a5e6fba7702f114edd29e7c4a4408f936`. It replaces the retired v2
cloud-plane, reclamation, page-map, citation and changelog guides, and the
separate declaration-paging guide. Source links below describe the built
system, not proposed extensions.

The cloud plane stores generation closures as sets, claims only new uploads,
proves reuse against a retained generation, and reclaims unreferenced data by
mark and sweep. Session containers share their account Durable Object (DO) and
use device leases rather than a DO per session.

**Terminology:** cloud plane v3 is the backup bookkeeping implementation.
A session's `plane_version` is a separate data-format discriminator. A fold
packs a session's uploaded pieces into slabs plus a signed index commit, so
later reads need few objects. Format 2 is used for ordinary folds; format 3 is
the retention format used by
checkpoints, trims and compaction. Format-2 folds remain valid; they are not
compatibility with the retired cloud plane.

## Contents

1. [Boundaries and storage](#boundaries-and-storage)
2. [Sets and closures](#sets-and-closures)
3. [Publish and quota](#publish-and-quota)
4. [Retention, entry floors and restore pins](#retention-entry-floors-and-restore-pins)
5. [Mark and sweep](#mark-and-sweep)
6. [Device-leased sessions](#device-leased-sessions)
7. [PageDb capture and restore](#pagedb-capture-and-restore)
8. [Clean start and account purge](#clean-start-and-account-purge)
9. [Metering and operational state](#metering-and-operational-state)
10. [Implementation boundaries](#implementation-boundaries)
11. [Restore preview before enrollment](#restore-preview-before-enrollment)

## Boundaries and storage

The edge Worker authenticates requests and handles object I/O in R2. The
account DO owns transactional cloud metadata. Pure admissions and sweep
decisions live in [`cloud/v3/decide.rs`](engram-core/src/cloud/v3/decide.rs),
over the [`Store`/`Effect` interface](engram-core/src/cloud/v3/store.rs);
[`v3/store.rs`](engram-worker/src/v3/store.rs) is the SQL adapter.

The authoritative route registry is
[`v3/routes.rs`](engram-worker/src/v3/routes.rs#L106-L332). Publish and session
requests use distinct `v3.*` operation names on `/a/{account}/publish` and
`/a/{account}/session`; binary commit pages use `x-engram-operation:
v3.commit_page`. Restore pin operations retain their `pin_set`, `pin_renew`
and `pin_release` names. `reference_kind` classifies each route's ability to
create references. Dispatch is in
[`routes_v2.rs`](engram-worker/src/routes_v2.rs#L513-L556): that filename is
not evidence of a second backup protocol. Legacy publish/settlement, row
reclamation and session-DO/outbox implementations are not the current plane.

R2 stores ciphertext at `{account}/{object_id}`, generation mirrors under
`{account}/gen/`, and batched deletion intents under
`{account}/retired/v3/`. Wrapper keys remain separate under `wrapper/`.
See [`objects.rs`](engram-worker/src/objects.rs), the mirror write in
[`v3/publish.rs`](engram-worker/src/v3/publish.rs#L738-L806), the intent key in
[`v3/sweep.rs`](engram-worker/src/v3/sweep.rs#L1007-L1013), and
[`v3/wipe.rs`](engram-worker/src/v3/wipe.rs). Agent identity and move state
are not in this account or its wipe inventory.

## Sets and closures

An **IdSet** is a strictly sorted, duplicate-free list of 16-byte object ids.
`EIS1` chunks hold at most 32,768 ids plus a 92-byte header. The header binds
owner, kind, chunk index/count, bounds and a domain-separated content digest.
Even an empty set has one explicit chunk: a missing chunk cannot mean empty.
`idset::read` validates every chunk and the whole-set digest, returning
`set_corrupt` with the offending owner/chunk on failure. See
[`idset.rs`](engram-core/src/cloud/v3/idset.rs#L1-L179).

Sets are keyed by **owner and version**, not by content hash. Owners distinguish
generations `(device, rank)`, container set versions, indexes and sweep marks.
Equal sets owned by different generations are separate. The only built set
backend is DO SQL BLOB rows in `v3_set_chunks`, implemented by
[`SetStore`](engram-worker/src/v3/set_store.rs#L7-L69); this is not an R2
set-object backend.

A **GenSet** contains the full sorted closure and sections expressed as
positions in it. Section zero contains the manifest alone; ordered entry
sections have Captured, Skipped or Excluded dispositions. Only Captured
sections have members, and all full-set positions must be covered. See
[`genset.rs`](engram-core/src/cloud/v3/genset.rs#L13-L70).

A session's raw protected set is not its closure: closure also includes the
token object and members reached through finalized leaf/super indexes.
[`closure.rs`](engram-core/src/cloud/v3/closure.rs) computes that expansion;
admission and sweep use the expanded closure, not just the raw set.

## Publish and quota

The daemon persists its reservation, exact claim replies and per-object upload
receipts, so interruption can resume the same publication. Its sender is
[`cloud/publish.rs`](engram-module/src/cloud/publish.rs); the Worker
implementation is [`v3/publish.rs`](engram-worker/src/v3/publish.rs).

Current Workers report `backup_object_limit: 131072` in the plane-3 `/health`
reply. A valid plane-3 reply without that member reports the original limit of
65,536. A client checks this before uploading a larger staged backup; if the
service cannot accept it, the backup and its progress stay local under the same
ordering and supersession rules as an ordinary backup. The client uses its own
object limit during capture; the public cloud must support it before release.

1. **Reserve** (`v3.reserve`) names the publication, byte allotment, expiry and
   source generations. Sources must be `Retained` at admission. A reservation
   charges the allotment against quota and refuses an expiry beyond 48 hours
   with `reservation_too_long`. The daemon asks for 48 hours less ten minutes,
   so that a computer whose clock runs ahead isn't refused. Exact retries are
   idempotent.

   The same request with a later expiry **extends** an Open reservation that
   hasn't ended, each time to at most 48 hours from then. Publication, device,
   bytes and sources must be the same, and every claim batch still Open;
   anything else is `claim_batch_conflict`. The reservation, its claim batches
   and `claim_expiry_high_water` move in one transaction. An older request that
   arrives late shortens nothing. The number of extensions has no limit: the
   bytes count against the account's storage limit the whole time, and the
   reserved sources stay retained. Upload receipts carry no expiry and stay
   valid. Claim receipts carry one, so the daemon repeats `v3.claim_batch`,
   which answers with receipts for the new expiry. A Worker without extensions
   answers `claim_batch_conflict`. See
   `source_admission` and `reserve` in
   [`decide.rs`](engram-core/src/cloud/v3/decide.rs#L152-L184).
2. **Claim new objects** (`v3.claim_batch`). A batch is keyed by
   `(domain, owner, seq_key)`: publish uses the publication id and batch
   sequence; sessions use the container id and client key. The random
   `batch_id` is separate. `v3_open_batches` is a singleton directory of Open
   and Resolving batches, updated atomically with state changes, so overlap
   checks do not scan retained historical batches. Claim admission refuses
   conflicting batches, ids in overlapping open batches or the uncharged-id
   list, and ids being deleted. It moves
   publish bytes from unspent allotment to claimed/pending bytes without
   charging them twice. See `claim_admission` and `batch_effect` in
   [`decide.rs`](engram-core/src/cloud/v3/decide.rs#L62-L301).
3. **PUT ciphertext** to `/o/{id}` with `x-engram-claim-v3`. The edge verifies
   the MAC against the verified account generation, object id/type, wire length,
   digest, batch and expiry; it checks the body before a conditional R2 write.
   Metadata binds the key to that admission. An identical binding can replay;
   another binding returns `object_exists`, never an overwrite. An upload
   receipt is returned only after accepted storage or an identical stored bind.
   The daemon sends up to 8 PUTs of one claim batch at once and starts the next
   batch when all of them have receipts; completion order never reaches the
   declaration. See
   [`upload_lanes.rs`](engram-module/src/cloud/upload_lanes.rs),
   [`claim.rs`](engram-core/src/cloud/v3/claim.rs) and
   [`put_object_v3`](engram-worker/src/objects.rs#L73-L212).
4. **Declare and commit** (`v3.commit_begin`, binary `v3.commit_page`,
   `v3.commit`). The declaration carries entry membership, support and upload
   proofs, with page order/counts and a commitment checked before admission.
   It is separate from the encrypted manifest. See
   [`publication.rs`](engram-core/src/cloud/v3/publication.rs),
   [`publish_wire.rs`](engram-core/src/cloud/v3/publish_wire.rs), and
   [`prepare`](engram-worker/src/v3/publish.rs#L474-L609).
5. **Install the generation** only after rechecking the reservation, expected
   device head, sections, receipts and reuse. Every closure id must be either
   an uploaded claim of this publication or a member of a reserved source still
   `Retained` at commit. Stale reuse returns `reuse_not_in_source`; active
   deletion also blocks reuse. The manifest itself must be uploaded as a
   Manifest claim. Naming claims, advancing the head, installing the generation
   and refunding remaining allotment are one transaction. See
   [`decide.rs::commit`](engram-core/src/cloud/v3/decide.rs#L384-L488).

Before SQL commit, the Worker PUTs an `EGM1` generation mirror to R2 and then
rechecks admission before installing SQL state. The mirror format includes
generation metadata, the GenSet and full IdSet chunks:
[`mirror.rs`](engram-core/src/cloud/v3/mirror.rs) and
[`v3/publish.rs`](engram-worker/src/v3/publish.rs#L738-L806). A refused commit
can therefore leave an orphan mirror; there is no built orphan-mirror scan.

### Settlement and the quota ledger

```text
used_bytes = unspent_allotment + claimed_bytes + wrapper_bytes
```

Claimed bytes stay charged until confirmed deleted or proven absent/foreign
during resolution. Reservation expiry refunds only unused allotment. Unnamed
claims resolve after expiry plus the 180-second edge-upload window: R2 HEAD
observations refund absent/foreign bindings, while an own-bound upload becomes
an abandoned, still-charged deletion candidate. An absence refund leaves an
uncharged-id record so a late PUT is not refunded again by the sweep. See
`expire_reservation` and `settle` in
[`decide.rs`](engram-core/src/cloud/v3/decide.rs#L490-L595) and the alarm-driven
[`v3/settlement.rs`](engram-worker/src/v3/settlement.rs). The longest
claim receipt (48 hours) plus the edge-upload window (3 minutes) is shorter
than the second-sighting grace by 5 minutes. An extended reservation can last
longer than that grace; its objects are protected by the open claim batches,
which every mark and every deletion claim reads. This invariant does not apply to
the separate quarantine grace ([constants](engram-core/src/cloud/v3/decide.rs#L17-L20)).

Settlement also finds due open session and journal claims through the indexed
state, domain and expiry columns. It moves a bounded page into resolution, then
rearms for the next expiry if there is one. New session and journal claims arm
only the shared expiry task, and naming their uploads does not modify it. A
legacy per-claim task can still run, but does not settle a batch again if the indexed page got there
first. Session index declarations keep their own expiry tasks.

Once the Worker admits claims without per-claim tasks, do not roll back past
the Worker that introduced indexed session expiry. Earlier Workers can run
the shared publication task but cannot find those open session claims.

Wrapper bytes are a separate register, not backup-object rows. The value
survives a backup wipe by recomputation from kept rows; metering derives object
Live totals from registers rather than walking objects. When a `KEY_ROTATE`
commits, the account deletes every wrapper that no current control record
names and refunds its bytes. A refund clamps at zero and logs a counter
mismatch rather than refusing the key change.

## Retention, entry floors and restore pins

Generation states move forward only:

```text
Retained -> Quarantined -> Retired -> Removing -> removed
```

The retention pass evaluates per-device keep-count and optional age policy.
Heads and open reservation sources are excluded from quarantine; retirement
waits through two days of quarantine and respects live pins and heads.
An eligible retired generation enters Removing only after its floors no longer
hold it and no pin/head blocks it. This pass never touches a head, also not that
of a device that left the roster. Only a signed `DeleteGenerations` act can
delete the head of a removed device: it clears the stored head in the same
transaction, and releases the floors if it names all generations that the device
has left
([the act and its checks](DESTRUCTIVE_AUTH.md#deletegenerations-act-and-refusals)).
A device without a stored head reads as one that never published. See `retention` in
[`v3/retention.rs`](engram-worker/src/v3/retention.rs#L524-L684).

Entry floors preserve the last captured section even when newer generations
skip or exclude that entry. Only Captured advances the floor. The signed
`ReleaseEntryFloors` act releases a particular captured rank; a stale rank
returns `floor_rank_stale`, so an old confirmation cannot release a newer
capture. See `record_commit_floors` and `release_floor` in
[`v3/retention.rs`](engram-worker/src/v3/retention.rs#L285-L339).

`GET /a/:id/generations?floors=1` serves active retired floors under an enrolled
device's worker token. Each page reads one device's keyed floor row, returns at
most 32 retired entries with their generation's manifest reference, and uses an
opaque `after` cursor to resume within or after that device. An empty page can
still have a `next` cursor. `device` and `entry` (hex pseudonyms) select one
floor instead. Neither view exposes any manifest plaintext. A roster device's
entry is live if it appears in that device's newest generation; a removed
device has no live entries. The signed release transaction uses the same rule
and refuses a live entry with `floor_entry_live`.

New restore pins have these scopes, materialized as exact object ids:

| Generation at admission | Pin scope |
| --- | --- |
| Retained | Full GenSet |
| Quarantined, still within quarantine grace | Full GenSet |
| Retired with floors | Generation section plus the floor entry sections |
| Otherwise, or scope intersects active deletion | `generation_not_restorable` |

See [`closure_live` and `pin_scope`](engram-core/src/cloud/v3/decide.rs#L824-L850).
The quarantine row uses the same `closure_live` rule that makes such a closure
a C1 contributor below, so a closure that can still be pinned is never swept.
A pin does not reverse the generation's state. Renewing/replaying a live pin
keeps its exact scope rather than recalculating moving floors; expired pins
need fresh admission. Pins expire at most 24 hours ahead and the account limit
is 64. Every deadline decision in a pin request (admission, renewal, expiry
and the quarantine window) uses a clock read inside the ownership
transaction, not the request's start time, which precedes the body and
transaction awaits. See
[`restore_routes.rs`](engram-worker/src/restore_routes.rs#L20-L31),
`TransactionClock` and
[`pin_effects`](engram-worker/src/v3/retention.rs#L742-L875), and its caller
[`handle`](engram-worker/src/v3/retention.rs#L1041-L1082).

Generation-record removal is separate from object deletion: the retention
implementation removes generation metadata, set chunks and its mirror only
after a completed scan strictly later than entry into Removing, and after the
watermark has consumed relevant pin events. It deletes the mirror before
atomically deleting the set/payload and generation row. That transaction is
fenced on the account incarnation, a random id per account life, so a removal
that started before a purge and re-creation cannot delete rows of the new
account. See `remove_generations` in
[`retention.rs`](engram-worker/src/v3/retention.rs#L1089-L1138). Losing a
generation reference does not directly delete each member; the sweep below
makes that decision.

## Mark and sweep

Contributors are defined once, by
[`live_contributors`](engram-core/src/cloud/v3/decide.rs#L893-L981), which
materializes every kind for in-memory decisions and differential tests. The
Worker never materializes them: `Store::visit_live` streams the same kinds
from SQL in
[`stream_live`](engram-worker/src/v3/store/stream.rs#L574-L645), with
generation rows decided by
[`visit_generation`](engram-worker/src/v3/store/stream.rs#L249-L325). Both the
mark and every deletion-claim check read that stream.

| Kind | Protection |
| --- | --- |
| C1 | Full closure of each generation `closure_live` accepts: Retained, or Quarantined less than two days ago, while a restore pin may still be admitted on it |
| C2 | Generation section and floor sections of other non-Removing generations with floors |
| C3 | Exact scopes of unexpired pins |
| C4 | Pending claims in Open/Resolving batches; upload protection, not reader references |
| C5 | Container protected set and current token object |
| C6 | Finalized index descendants reached by containers |
| C7 | Reconstruction protection; always empty in this build |
| C8 | Journal objects named by chat tails, including tails of set-aside copies and tails with no matching container |
| E1 | Named claims in batches whose `named_seq` is after the event watermark |
| E2 | Pin-event scopes after that watermark |

The Worker persists epoch, phase, listing position and deletion progress in
[`v3/sweep.rs`](engram-worker/src/v3/sweep.rs). It schedules daily sweeps
(11:00 UTC), bounds each run to 30 steps and each sweep to 20 deletion batches.
A sweep whose mark is a day old is abandoned rather than acting on a stale
mark. The deadline is checked when an alarm starts, before every step
([`abandon_stale` in `run_inner`](engram-worker/src/v3/sweep.rs#L613-L688)),
and after every R2 await, where
[`current`](engram-worker/src/v3/sweep.rs#L198-L210) compares a freshly read
clock with the epoch together with the ready, purge, halt, account-incarnation
and progress fences. A step that finds itself stale writes nothing; the next
step abandons the sweep.

The daemon warns without degrading health if the last one-pass orphaned-set
cleanup saw more than 100,000 live owner keys or took more than 10 seconds on
the Worker clock.

1. **Mark:** stream the contributor union through fixed-size sorted windows
   ([`sorted_windows_in`](engram-core/src/cloud/v3/decide.rs#L1020-L1059)) and
   store it with the event sequence, in one transaction. Missing or invalid
   set chunks and a container closure-digest mismatch halt the sweep; they
   never become an empty live set. See
   [`stream_mark`](engram-worker/src/v3/store/stream.rs#L688-L771) and
   [`begin`](engram-worker/src/v3/sweep.rs#L521-L551). `mark` in
   [`decide.rs`](engram-core/src/cloud/v3/decide.rs#L983-L1004) is the
   whole-set reference the streamed mark is tested against.
2. **Scan:** list direct 32-hex object keys under the account prefix, at most
   1,000 per page, using R2 size and upload time. Only `truncated == false`
   ends the listing: a short page is not completion. The implementation
   advances a `start_after` key across objects and delimited prefixes; it does
   not descend into wrapper, mirror or intent subdirectories. Each page's
   merge, its retry check and its cursor are one transaction with no await.
   See `scan_step` and
   [`merge_page`](engram-worker/src/v3/sweep.rs#L708-L994).
3. **Age candidates:** outside-mark keys retain their first-seen time across
   completed scans. New candidates inside the 180-second upload exclusion
   window are skipped. Ordinary candidates need at least 48 hours and 8 minutes
   since first seen (`MAX_RESERVATION_MS + MAX_EDGE_UPLOAD_MS` plus 5 minutes);
   resolved abandoned uploads need no additional grace because they were never
   reader references. Only completed scans advance the event watermark and
   prune consumed events. See
   [`scan_merge` and `complete_scan`](engram-core/src/cloud/v3/decide.rs#L1089-L1250).
   Candidates are read in key ranges of at most `CLEANUP_WINDOW` (32,768),
   never as a whole set; see
   [`candidate_range`](engram-worker/src/v3/store/cleanup.rs#L501-L547).
4. **Confirm missing entries:** a candidate absent from a completed listing is
   HEADed one range at a time
   ([`missing_candidates_page` and `missing_from`](engram-core/src/cloud/v3/decide.rs#L1260-L1286)).
   The HEAD runs outside the transaction, so
   [`confirm_missing`](engram-core/src/cloud/v3/decide.rs#L1288-L1333) records
   nothing when an open claim batch names the id or any current contributor
   holds it: the id may have been claimed and uploaded since the HEAD. An
   accepted absence releases the candidate's quota once and is recorded as a
   `Deleted` batch with no `deleted_at`, which names no R2 upload, so no later
   listing can ever be retried against it.
5. **Claim deletion:** for each candidate range, atomically re-enumerate the
   current contributors of that range and claim at most 1,000 candidates. A
   hit on E1/C1/C2/C5/C6/C7/C8 halts the sweep with no partial batch. A hit on
   C3/E2 drops the candidate. A C4 hit drops it and logs an anomaly. A second
   pass over every later range halts on any halt-class hit before the batch is
   stored. See [`deletion_claim_check` and `claim_deletion_range`](engram-core/src/cloud/v3/decide.rs#L1371-L1502)
   and [`claim`](engram-worker/src/v3/sweep.rs#L1014-L1100).
6. **Delete and verify:** write/verify a conditional batched R2 intent, then
   delete the member keys. After R2 acknowledgement, decrement quota once,
   guarded by the durable batch flag. Pending batches resume after a crash.
   Admission blocks ids in batches not yet Deleted, not ids in Deleted
   history. See [`delete_step`](engram-worker/src/v3/sweep.rs#L1101-L1204),
   [`confirm_delete`](engram-core/src/cloud/v3/decide.rs#L1511-L1549) and
   [`SqlStore::active_deletion`](engram-worker/src/v3/store.rs#L905-L945).
7. **Deletion history:** each member records the R2 upload time its listing
   reported; see
   [`Deletion::incarnation`](engram-core/src/cloud/v3/store.rs#L221-L226).
   [`verify_deletion`](engram-core/src/cloud/v3/decide.rs#L1335-L1362) drops a
   batch once every member is absent or listed with a different upload time.
   No R2 time is compared with the DO clock. A later scan that lists the very
   upload a Deleted batch recorded, outside the mark, retries it only if
   `deletion_claim_check` passes against contributors read in that page's
   transaction, and only by moving it into a new Claimed batch, created
   already decremented, so the fence and the delete phase apply exactly as
   for an ordinary claim. A halt-class hit halts the sweep; a pin or claim
   keeps the object and its history. Projections of history are paged by
   batch; see
   [`history_projection`](engram-worker/src/v3/store/cleanup.rs#L352-L377).
   A history step checks up to 250 members of one batch, with at most six
   HEADs in flight. It records observations in member order only after
   rechecking the sweep fences. The last page also finishes the batch; if
   interrupted during the intent delete, the next wake can finish from the
   saved observations without reissuing those HEADs.

Safety depends on the second-sighting grace and reference admission: reuse
requires a Retained source at commit, so the reused object stays protected
as the new generation takes over the reference. Claims and pins produce
events. The claim check closes the gap after mark; the active deletion fence
closes the gap from claim to R2 delete. No R2 delete is issued for an object
that has not passed the claim check in the transaction that installed its
fence. There is no permanent per-object retired-id tombstone.

With daily backups and a 7-generation / 7-day retention policy, an object
referenced by its last backup on day 0 and replaced on day 1 is typically
deleted about 12 days after that last reference. The old generation enters
quarantine on day 7. After two days its closure no longer contributes to the
mark, so the first sighting is on day 9 if the backup ran before the 11:00 UTC
sweep, or on day 10 if it ran after. The first daily sweep past the
second-sighting grace is on day 12 or 13 (11 or 12 days after replacement),
assuming no other references or delays.

**Rolling back after the first deletions is not a free undo.** The stored
`quarantined_at` has not changed format. A Worker with the old seven-day
quarantine recomputes `closure_live` with that longer grace and may admit a
full restore pin on a still-Quarantined generation whose objects were already
deleted. After deletions under the new grace, roll forward with a fix or
coordinate rollback with a one-off retention pass that retires affected
generations.

The scan also performs a quota audit when its reservation/batch fence permits
a coherent comparison. It compares charged listed bytes to
`used_bytes - wrapper_bytes`, emits `engram_quota_audit`, and
reports `quota_audit_mismatch` as a health reason without halting deletion for
that mismatch alone. Corruption and unsafe claim-check hits do halt it. See
`scan_step` in [`sweep.rs`](engram-worker/src/v3/sweep.rs#L752-L994).

### When the sweep halts

A halt sets `halted` in the account's registers and stores the reason and time
in the sweep's task row. Backups continue, but nothing is deleted any more, so
the account's storage only grows. The halt stays until a person lifts it;
neither a new deploy nor the next day does. The reasons, with the code that
`/state` shows and the word used in reports and by `CleanupControl`:

| Stored code | Word | What was found |
| --- | --- | --- |
| `set_corrupt` | `set_corrupt` | A stored set or record is missing, unreadable or contradicts itself |
| `closure_digest_mismatch` | `closure_digest_mismatch` | A session's objects don't match its stored digest |
| `intent_mismatch` | `intent_mismatch` | The intent in R2 for a deletion batch has other contents than the batch |
| `invalid_input` | `invalid_input` | A stored record was refused while the mark was built |
| `C1` | `candidate_in_generation` | An object about to be deleted belongs to a kept backup |
| `C2` | `candidate_in_entry_floor` | … to a backup section that a floor protects |
| `C5` | `candidate_in_session` | … to a session |
| `C6` | `candidate_in_session_index` | … to a session's index |
| `C7` | `candidate_in_reconstruction` | … to a reconstruction (never in this build) |
| `C8` | `candidate_in_chat_tail` | … to the unsaved end of a conversation |
| `E1` | `candidate_in_recent_claim` | … to an upload named since the last completed scan |

Any other code has the word `other`. The hourly account snapshot carries the
halt once `ENGRAM_REPORT_CLEANUP_HALT` is on; see
[METERING.md](engram-worker/METERING.md#account-storage-snapshots).
Two more words are reported the same way although nothing is halted:
`figures_mismatch`, the account's stored figures contradict each other, and
`not_completed`, no sweep got through all its phases for 72 hours. There is
nothing to lift for them; they end when a sweep completes or the figures add up.

`CleanupControl` is a named service entrypoint without a public route. Whoever
can bind a service in the Worker's Cloudflare account can call it; there is no
further switch or secret. Two of its methods are for a halt; the other two are
described in [the next section](#when-nobody-can-open-a-backup-any-more).

- `show({account_id})` only reads. It answers with the halt or one of the two
  other words (or null), used and charged bytes, the quota, the number of
  generations, containers and open claims, the last completed sweep and the next
  due one. The figures are the
  stored ones, unchecked, because on a halted account they may not add up. It
  reads the register and task rows and counts generations and containers, never
  objects.
- `resume({account_id, expected_reason, expected_since_ms})` lifts the halt only
  if both values are the stored ones. Otherwise it changes nothing and answers
  `halt_mismatch` with what `show` would answer.

Both refuse an account that is unknown, erased, being purged or wiped, or not
ready for this cloud plane (`{ok: false, code}`).

A resume deletes nothing and repairs nothing. It clears the halt and marks the
stopped sweep finished, so the next daily sweep begins with a new mark, which
replaces the stopped sweep's mark and unfinished scan. Candidates from completed
scans and stored deletion batches stay. If the fault is still there, the new
sweep halts again before it deletes the affected objects.

From a developer's computer that is signed in to Wrangler,
`node scripts/cleanup-control.mjs <account id>` shows the account, and
`--execute` also lifts the halt it has just shown.

### When nobody can open a backup any more

A person whose computers are all gone and who has no recovery key can't open
the backup of their account, and can't start a new one either: a new computer
shows `needs_approval`, and no computer is left that could agree. A maintainer
can delete that backup by hand, so that the account can begin again.

**What gets lost**, for good: everything in the account's cloud backup, with the
conversations and the recovery copy. Nobody can bring it back.

**What has to be proved first:**

1. The person signs in to the account and asks for the deletion in writing.
2. The number of computers and the times of their last backups match what the
   person says. The cloud can't read the names of the computers. Their ids are
   what `devicePseudonym` in `engram.status` shows on a computer.
3. No computer of the list has made a backup or been in contact in the last
   days. Otherwise that computer is the way in: it can approve the new one. If
   the cloud knows no contact of a computer, that isn't a long time without one: ask
   the person about it.
4. The person has looked for the recovery key. With it, `engram.recover` opens
   the backup and nothing has to be deleted.

**How:** from a developer's computer that is signed in to Wrangler,
`node scripts/start-backup-over.mjs <account id>` shows the backup and changes
nothing. `node scripts/start-backup-over.mjs <account id> <first record>
--execute` deletes it, where `<first record>` is the hash that the first call
printed. While a computer was here in the last 14 days, nothing is deleted. A
computer that can't let the person in any more has to be named with
`--although-recent <device id>`. The script waits up to a minute and then says
how to look again.

Two methods of `CleanupControl` do this:

- `backup({account_id})` only reads. It answers with the hash of the first
  record (`genesis`) and its time by the clock of the computer that made it, the
  number of backups and sessions (null for an account in the older format), the
  used bytes, and the computers on the signed list. Each has its id, the time of
  its newest backup, and the time of its last session lease. That lease is the
  only contact stored per computer; one that never opened a conversation has
  none.
- `start_over({account_id, expected_genesis, shown, although_recent})` deletes that
  backup and no other. It answers `genesis_changed` if the account has another
  first record, so a repeated call can't delete the backup that the person has
  started since. `shown` is the `computers` list from the answer of `backup`, and
  `although_recent` has the ids of the computers that shall not stop the deletion.
  The transaction that starts the deletion reads the computers once more. For
  each one that isn't in `although_recent`, it refuses with `computers_changed`
  if it wasn't shown or has a newer backup or contact than was shown, and with
  `computer_recent` if one of them is less than 14 days old. Both name the ids in
  `computers`, and nothing is deleted.

`start_over` commits what a signed purge commits: the `purging` flag and the time
until which an upload that was allowed before can still arrive. The account's
alarm does the rest, on the path that finishes
[a signed purge](#full-account-purge-is-different) whose computer is gone. Until
it is done, both methods answer `running` with the current step: `objects`,
`usage`, `rows` or `late_uploads`. Then they answer `unknown_account`, every
other request gets `account not found`, and a new first record is accepted.
Nothing permanent is left behind, unlike after an account erasure.

It mostly takes seconds. The `usage` step waits until the account service has
taken the last usage, 30 days at most. The `late_uploads` step ends
three minutes after the last upload permission has expired. After that, a new
computer can go on showing `needs_approval` for up to three hours, because the
account service counts on the cloud's last hourly report for that long.

Both methods refuse an account that is erased or being erased
(`account_deleted`), one with a purge that a computer signed
(`account_purging`), and one with a backup wipe that hasn't finished
(`backup_wipe_running`). Once the wipe has deleted everything, it only waits for
uploads that were allowed before, and the refusal says until when
(`late_uploads_until_ms`, two days at most).

**What other computers of the account see:** one that turns up later stops
backing up, and nothing on it is deleted. The cloud answers it `account not
found`, and `device_not_enrolled` once a new backup exists. It can join that one
with a person's yes, as any computer that was removed. Its earlier backups are
gone all the same, which is one more reason for the third check above.

## Device-leased sessions

Session state is in the account DO, not a session DO. One device lease fences
all its container writes by `(device, term, instance_id)` on the server clock.
The lease lasts 60 seconds. Another live daemon instance on the same device
gets `device_lease_other_instance`; acquisition after expiry advances the term.
Mutations check the fence before container-specific decisions, with no await
between the fence and synchronous transaction. Traffic opportunistically
renews after a third of the lease duration; explicit renewal is also available.
See [`v3/leases.rs`](engram-worker/src/v3/leases.rs#L27-L190) and
[`device_fence`](engram-core/src/cloud/v3/decide.rs#L79-L96).

### Binding, first creation and takeover

- `container_bind` is the sole creation operation. An absent row needs
  `expected_bind_gen = 0` and the empty head, and is created bound at generation
  1 with empty set/closure. Claim and CAS cannot create it implicitly.
- A bind retry that finds the same current term, expected head and generation
  already advanced by one succeeds unchanged, covering a lost reply.
- Binding an existing container from a different device returns `taken_over`.
  `container_take` checks expected sequence/bind generation and the former
  holder's live lease (or explicit force). `container_release` also fences
  sequence/bind generation and increments `bind_gen`, so a delayed release
  cannot release a newer binding.
- `container_release` with `moved: true` also marks the container as given to
  another computer (`v3_containers.moved`, empty in rows from before). Without
  the mark, a container whose receiver never wrote to the cloud looks like any
  quiet one of the old holder. The last holder may set the mark on a container
  that is already released, or bound at an older term of its own, because a
  conversation is usually quiet when it moves. It still needs a live device lease
  and names the sequence and bind generation. If another device took the
  container first, it gets `taken_over`. Marking again is success without a
  write. The next bind or take clears the mark.

  `container_read` returns `moved` only to a request with `with_moved: true`,
  because older daemons refuse a reply with a member they don't know. A Worker
  from before the mark refuses both members with `invalid_input`. The daemon then
  uses the ordinary release and the plain read, and asks that Worker again after
  six hours.

  The daemon sets the mark after a hub handoff and an archive, also if the row is
  repaired later (`session/device_lease/moved.rs`). A receiver whose take names
  the row from before the mark is refused once and reads again.
- The Worker doesn't stop a take of a marked container. The daemon does: without a
  local history or an accepted cut it takes nothing that was moved or that
  belongs to a computer still in use (`session_door/place.rs`). It names the
  container that it looked at, so a change in between refuses the take. See
  [where a conversation lives](SESSION_WRITER_CONTRACT.md#where-a-conversation-lives).
- `container_remove` deletes a container instead of releasing it. It has the
  fence of a CAS (live device lease, holder and term, not released, not handed
  off) and also names the bind generation and the complete head. The head is
  compared whole because a container created later starts again at generation 1
  and sequence 0: the same numbers can return, a token id and header hash can't,
  so a delayed duplicate never removes a newer container. An open or resolving
  claim batch refuses it (`claim_batch_conflict`). An absent container is
  success without a write, which covers a lost reply.

  One transaction deletes the container row, its set chunks, the index sets its
  head reaches with their chunks and declarations, and its header interval. It
  touches no R2 object, no quota register and no event sequence: dropping
  references needs no protection from a running sweep, only naming new ids does.
  A mark taken before the removal still protects the old head. The objects stay
  charged until a sweep deletes them, like those a CAS leaves behind: the next
  completed scan drops the committed claim batches, the one after it first sees
  the objects unreferenced, and the usual grace follows. Index sets that the
  head no longer reached go with the next completed scan.

  The Worker can't tell that a session was discarded, because heads are
  encrypted. The bound writer gains no power by it: it could already replace the
  head with an empty one. A Worker without this operation answers it like an
  unknown path, `404` with the text `not found`; every refusal of a known
  operation is a JSON `code`, except that `ENGRAM_REFUSE_CONTAINER_REMOVE=1`
  makes `container_remove` answer that same `404` before changing anything,
  including lease renewal. An unset value or any other value leaves the route
  enabled. If it names the unfinished copy during replacement, it returns the
  set-aside copy as released instead of deleting the chat.

See [`container_bind`](engram-core/src/cloud/v3/decide.rs#L105-L150),
[`leases.rs`](engram-worker/src/v3/leases.rs#L192-L288), and the daemon's
[`device_lease.rs`](engram-module/src/session/device_lease.rs#L286-L363).
The daemon clears cached bindings when its term/liveness changes and binds
before admitting new local writes; restarting does not inherit an old daemon
instance's authority. Lease acquisition/lapse appears at the participant door
as `lease_acquiring`, not writable authority inferred from local state. The
participant API remains the contract in `SESSION_WRITER_CONTRACT.md`.

### Replacing a container without deleting its backup

These are device-authenticated `POST /session` operations. All three take
`session_ref`, `term`, `instance_id`, `expected_bind_gen`, the complete
`expected_head`, and a random 16-byte hex `attempt_id`:

| `operation` | Successful reply (`ok`) and effect |
| --- | --- |
| `v3.container_replace` | `container_replacing` with `head` and `bind_gen`. Set the old container and its headers aside; bind an empty one to the same writer with a higher bind generation and set version. Refuse an open or resolving session claim batch or an outstanding handoff. |
| `v3.container_replaced` | `container_replaced`. Use the replacement's existing attempt ID and the exact committed head of the new copy. Drop the set-aside row, headers and indexes the new copy doesn't need. |
| `v3.container_discard` | `container_discarded`. Drop both copies and their headers and indexes. An absent container is already success. Otherwise use the exact current head and generation; use a fresh attempt ID for a committed head, or the open replacement's attempt ID if the unfinished head is still empty. A plain empty binding has nothing to discard and returns `head_conflict`. Only use discard for a chat the writer intentionally emptied. |

A successful `container_replace` or `container_replaced` can be repeated by
the same device with the same operation, session, attempt ID and expected head
to get its saved reply without another effect. The request must present a live
lease, but its term, instance and expected bind generation may differ from the
original. For a known receipt a different device or expected head gets
`claim_batch_conflict`. The saved reply records what succeeded; after replaying
`container_replace`, read the container again for its current generation.
Daily sweep prunes receipts older than 30 days in bounded pages, but not while
the session has an open replacement. `container_discard` leaves no receipt;
its ordinary head and generation fences decide whether it can still act.

A writer whose finished upload failed its own check starts again with
`container_replace` and `previous_attempt`, the open attempt's ID. The expected
head and generation are then those of the unfinished copy. It is dropped, the
set-aside copy stays, and the writer is bound to a new empty container under the
new attempt ID. `taken_over` says that this attempt isn't open any more.

The Worker cannot see cut reservations or intentional discards inside
encrypted heads. The client must check those preconditions; adding a
reservation changes the exact head. The Worker independently checks the lease,
binding and head before applying a new operation.

The replacing device reads the new copy, including after rebinding under a
new lease term. Other devices read only the old copy, including its own headers.
`container_read` with `with_replacement: true` includes `replacement_attempt`
(the 16-byte hex ID) in the container only for the replacing device while the
old copy is set aside. Without the opt-in the field is omitted.
A different device still cannot bind. A take (including forced take) compares
the sequence and generation shown to the taker and checks permission against
the actual unfinished binding. On success it drops that copy and acquires the
old one with a bind generation above both. A moved release is allowed; a cut
handoff is refused with `head_conflict` until replacement ends. Daily
sweep pages return the old copy as released after 14 days without a successful
CAS on the unfinished copy, counting from the start until the first CAS.

The set-aside SQL key is the sixteen-byte session reference followed by a zero
byte. The payload retains the original session reference and chunk owner; the
same daily mark, index cleanup, wipe, purge and erase protect or remove both
copies. Neither dropping nor returning a copy touches R2 or refunds bytes:
objects stay charged until a sweep deletes them. The oldest safe rollback is
the Worker of 0.1.7, whose clean-up keeps a container's set also when its row lies
under another key.
Before going further back, stop starting replacements and check every account's
DO: `SELECT COUNT(*) FROM v3_containers WHERE length(session_ref)=17` must be zero.

### Claims, indexes, token CAS and reads

Session claims are idempotent batches keyed by container and client key, with
a 15-minute expiry. They require an active bound writer and charge quota
directly, without a publish reservation. Uploads use the same claim-bound edge
PUT as publication. See
[`claim_admission`](engram-core/src/cloud/v3/decide.rs#L196-L301) and
[`sessions.rs`](engram-worker/src/v3/sessions.rs#L392-L457).

`session_cas` advances exactly one token sequence from the expected head. It
checks the raw-set digest and expanded-closure digest. Every id newly entering
the closure, including the token and index descendants, needs a valid uploaded
claim owned by that session/writer; an id kept from the old closure is a
handover. Claim naming, quota-register transitions, container head and a new
set version are installed atomically. The Worker also verifies the signed
header's device, term, account generation, control head and predecessor hash.
CAS optionally carries `note`, up to 4 KiB of opaque bytes in lowercase hex.
The bytes belong to that exact head; a successful CAS without a note clears the
previous note. `container_read` includes the selected copy's `note` only when
the request sets `with_note: true` and that head has one.
See [`decide.rs::session_cas`](engram-core/src/cloud/v3/decide.rs#L655-L704)
and [`sessions.rs::cas`](engram-worker/src/v3/sessions.rs#L241-L390).

Indexes are staged by declare/chunk/finalize. Finalization validates membership,
count/digest, receipts, session ownership and the leaf/super relationship.
Staging an index alone does not make its members reader-live; the CAS attaching
it does. Closure expansion admits at most super -> leaf -> object, refusing
unfinished, wrong-container or malformed graphs. See
[`sessions.rs`](engram-worker/src/v3/sessions.rs#L459-L647),
[`decide.rs`](engram-core/src/cloud/v3/decide.rs#L718-L815) and
[`closure.rs`](engram-core/src/cloud/v3/closure.rs#L33-L86).

`container_read` returns server time, holder/lease/bind metadata, head, set and
closure digest, plus header interval, cumulative archive index, last-fold and
handoff information. It does not acquire writer authority. See
[`read_container`](engram-worker/src/v3/sessions.rs#L202-L239). The daemon's
[`lease_driver.rs`](engram-module/src/session/lease_driver.rs#L1152-L1319)
persists CAS intent and reads the current head back after a lost response
instead of assuming failure or inventing a new head.

### Journals and chat tails

A conversation's backup is its container head plus its tail. A journal is
one sealed, zstd-encoded Slab with the unsaved ends of up to 64 chats. Its
signed `ESJ1` plaintext is at most 4 MiB, with up to 256 KiB for each chat.
Each entry identifies the copy and the exact head it extends, and has
contiguous packed records from that head to the entry's last sequence. The
signature covers the whole journal. A reader verifies the signer at the
journal's control head, then checks the chosen chat's entry against its
authenticated base and stream prefix hashes before reading any records.

`v3_chat_tails` keeps a copy ID for every new container and every new empty
replacement. The IDs are random; deleting a chat and starting again under the
same reference does not reuse an ID. A container made by an older Worker has
no row until its first append and keeps a null copy ID. A row can have an
object and its last record sequence or no object at all. The row follows the
container under the 17-byte set-aside key and comes back with it. Wipe, purge
and account erasure delete both keys.

`POST /session` `v3.journal_claim` needs a live device lease, current control
head and account generation, a `client_key` and one Slab claim, at most 5 MiB
on the wire. The batch owner is the device, not a chat; the reply is the
ordinary `claimed` reply. A new claim answers `tail_readers_pending` (409)
unless every active device has reported control reader 4 or higher. The check
runs inside the claim transaction and does not apply to a repeat of an admitted
claim. Credit and quota apply, and its open batch takes one
of the same 64 places as publication and session claims. Its PUT presents the
claim receipt, binding the upload to the claimed object ID, type, length and
hash. If the device leaves it unnamed, settlement releases the
charge when it proves absence, or keeps the charge for an abandoned upload
until sweep deletes it.

`POST /session` `v3.tail_append` is unrelated to the publication route
registered as `v3.journal_append`. It checks the device lease, control head,
generation and the journal claim's upload receipt. The object ID, type, wire
length and wire hash are bound to that receipt. The Worker requires zstd in the
request but records the supplied encoding and key epoch without checking them
against the sealed object; the reader checks them when opening it.

The ordered entries name the session, copy ID, bind generation, exact head,
`base_last_seq`, previous tail object or null, and proposed `last_seq`. A chat
is accepted only while bound to this writer and term, neither released nor
handed off, and not in a replacement. The copy, binding, head and previous
tail must still match. The new sequence must be higher than both the base
sequence and the current tail's. For a nonempty head, append does not load
the signed header to compare `base_last_seq`; the reader checks it against the
authenticated base. A chat that has not read its tail is also left out. A
refusal of one entry does not stop the rest. The Worker writes the accepted
rows, names the claim with its event sequence and updates quota registers in
one transaction. If none are accepted the claim is not named. A repeat answers
`tail_appended` with the requested chats whose current tail is that object, in
request order; it does not save an append receipt or install another pointer.

The daemon's five-minute pass cuts each eligible chat at its locally durable
end, using the local index for the stream boundaries. It releases all session
lanes before any journal claim, object PUT or append. It sends at most one
journal at a time; large, urgent or unaccepted chats use the ordinary writer
instead. The limit is 200 MB of journal object uploads per device per day.
The daemon records each exact tail candidate before sending its append and
repeats the same request if the response is lost. After restart it can trust
its own note when the cloud names the exact object, copy and last sequence,
without downloading the journal or adding a history walk to normal head
verification. Other tails go through verification and comparison as usual.
Reader admission or an unrecognized journal operation puts the daemon back
on ordinary five-minute container saves for an hour. Pause, metered network,
credit and storage limits apply just as for other uploads.

The signed header's `last_seq` (not the token sequence) tells `session_cas`
whether a save covers its own copy's tail. A bounded save can leave the tail
in place; a reader uses only the portion beyond the new head. This also applies
to saves from an older writer. A cut handoff with a tail answers `head_conflict`
until a save covers it.

`with_tail: true` includes `tail` inside the selected container in a read,
and alongside the ordinary reply members on bind, take, cut takeover and
replacement start. An older copy with no row returns `tail: null`. Without
the opt-in the reply omits the member. A replacement replay can return the
tail view only if that attempt is still open; read the container again for
the current binding. Take and cut takeover compare `tail` (object ID or null)
with the copy being taken. An opted-in take must name the comparison even
when the tail is empty. Take, cut takeover, discard, remove and replacement
start answer `tail_changed` if the expected object differs, including an
omitted `tail` where there is an object to compare. For a remove that returns
the saved copy, the comparison is with the unfinished copy that is being
dropped. During discard of a replacement both copies go, and only the
set-aside copy can have a tail. A read with both `with_tail` and
`with_replacement` gives the owner of the unfinished replacement a separate
`set_aside_tail` (object ID or null), solely for naming it in that discard.
This member is omitted from other replies. A chat with a tail and an empty
head can be discarded by naming its tail.

A new replacement must name the tail it compared before setting the old copy
aside. The old copy cannot acquire another tail while set aside. Finish drops
its tail with its head after the client reads back the new copy. Record
sequences are not compared across copies: a copy that lost its beginning can
start numbering again. Releases, and returns of a copy without a new reader,
do not clear the pointer.

An opted-in bind, take or cut takeover returning an object marks it unread
for that binding. Only `tail_read` naming that object acknowledges it: the
session claim or CAS otherwise answers `tail_unread`, and the journal append
leaves the entry out. A bind or take can instead explicitly name a lost object
with `tail_given_up`. The name must match. This drops the pointer in the same
transaction without changing the copy ID, and logs that a tail was given up.
It does not delete the object. The client must establish the loss before
sending this request; a failed fetch is not evidence that a tail is missing.

Tails contribute their own live roots to mark, the fresh deletion check,
history retries and missing-candidate confirmation. `ENGRAM_REFUSE_JOURNAL=1`
makes `v3.tail_append` answer like an unknown route (`404 not found`). It does
not disable claims, reads, saves or tail protection. Once a row names an
object, this Worker is the oldest safe rollback. Before going further back,
stop journal writers, refuse appends and wait for every tail object to be
covered or removed. Let the new Worker settle and prune all Journal claim
rows as well: older Workers cannot decode that claim domain. Clear the empty
tail rows before rolling back further. An older Worker would not remove them
when a container is deleted, so otherwise an old copy ID could survive the
creation of a different copy under the same reference.

### Cadence and session formats

Pending data normally becomes flush-due at five minutes, with explicit flush
and backlog overrides. The scheduler skips sessions not due for work; waking
the daemon is not itself a network request. See
[`session_flush_due`](engram-module/src/session_runtime/fold.rs#L108-L115), the
[scheduler](engram-module/src/session_runtime/scheduler.rs#L1652-L1666), and
these expedited paths:

- `session.cover` directly drives one bounded writer pass under the session
  lane before returning, unless uploads wait (`upload_gate.rs`); an idle-released container can return local offsets
  without reacquiring. It is not an unbounded drain promise. See
  [`session_door.rs`](engram-module/src/session_door.rs#L877-L898).
- `session.handoff` drives final fold/coverage before releasing an active
  container. See [`session_handoff_in_store`](engram-module/src/session_runtime/lease.rs#L135-L220).
- Checkpoint and trim persist a flush request and wake the writer; they do not
  upload inline merely because the API returned. A hub seal does not request
  a cloud flush.
- A successful bounded pass with remaining WAL or trim work records backlog
  and wakes another pass without another five-minute wait. Normal retry/CAS
  spacing still applies. See
  [`finish_session_writer_pass`](engram-module/src/session_runtime/writer.rs#L510-L537).

After 30 quiet minutes, idle release requires no pending upload, fold,
compaction, trim or cut work, plus verified cloud coverage and a folded head.
The daemon stops renewing when no eligible busy container remains. A released
container needs no per-container polling traffic: the isolated idle test drives
a day's writer/renewal ticks with zero requests. This does not stop the process
scheduler or traffic for other busy containers. See idle release/renewal in
[`scheduler.rs`](engram-module/src/session_runtime/scheduler.rs#L906-L1180) and
[`f2_tests.rs`](engram-module/src/session/f2_tests.rs#L724-L761).

The same pass deletes the container instead of releasing it if nothing is left
in it: in the confirmed signed head every stream's floor equals its end, both
agree with the local streams, and no record, upload, compaction, cut, handoff or
receiver fence needs it. The daemon first asks the Worker once per process
whether it knows the operation, by removing a random reference that doesn't
exist; only an unknown operation counts as an older Worker, which gets the
ordinary release and is asked again after six hours. It then records the removal
and clears the lease and all cloud records of that session in one store
transaction, and only after that sends the request. Whatever happens to the
request, the next bind starts from what the cloud has, as after a backup wipe.
A request that failed is sent again with growing pauses of up to six hours,
unless the session has a lease again by then. Removed sessions have no lease
row, so neither a start nor an idle tick asks the cloud about them.

A container can also have been released although nothing was left in it, by an
older daemon or because the Worker didn't know the operation then. No idle pass
comes back to it. The scheduler therefore looks once through the inactive leases
after each start, and once more when an older Worker's answer expires. The look
is one indexed local query if there is nothing to remove, and only an idle
release qualifies: a session that was handed off or lost its lease is left alone.
A tick starts at most four removals.

Another computer of the account can still have records of a head that is gone
with its container, and so can an old copy of this computer's disk. The check
after a bind notices it: the container is bound here and has no head, but the
local records name a confirmed one. It clears the cloud records of that session
as a backup wipe does, and the scheduler binds it again and uploads everything
that is kept here. A part that was dropped here after its upload, and that no
module discarded or trimmed, is lost then. The log says so in a warning with the
number of bytes; otherwise there is one line at info. A failed or refused read
never counts as a missing head. See
[`container_removal.rs`](engram-store/src/container_removal.rs) in the store and
[`container_removal.rs`](engram-module/src/session_runtime/container_removal.rs)
in the daemon.

A takeover also asks the cloud to remove a container that has less of a session
than this computer. The floors of a container never go down, so a history that
starts earlier can't go into it. The removal names exactly the head that was
compared, and it is recorded in the same store transaction that forgets the
cloud records of the session. The session stays held here, and nobody binds it before the
request was answered: a failure is tried again within a minute, because nobody
can write to the session meanwhile. The next bind makes the first copy. The
Worker checks credit and storage limit on claims, not on `container_remove`, so
the daemon reads the account state first and sends no removal unless the credit
isn't exhausted and the limit has room for the whole new copy. See
[The most complete copy wins](SESSION_WRITER_CONTRACT.md#the-most-complete-copy-wins),
[`container_replacement.rs`](engram-store/src/container_replacement.rs) in the
store and
[`container_replacement.rs`](engram-module/src/session_runtime/container_replacement.rs)
in the daemon.

Session `plane_version` 2 is the ordinary fold format (`ESC1`/`ESI1`);
`plane_version` 3 enables retention-format writes (`ESC2`/`ESI2`) for checkpoint,
trim and compaction. These are session data formats/capabilities, not a
selection between current and deleted cloud bookkeeping. Ordinary format-2
folds stay valid. Retention writes refuse an insufficient capability, and an
existing retention commit cannot be silently downgraded. See
[`session_plane.rs`](engram-core/src/session_plane.rs),
[`commit/session_v2.rs`](engram-core/src/commit/session_v2.rs), and the format
selection in
[`state/retention.rs`](engram-module/src/session/state/retention.rs#L95-L205).
The format-2 fold / retention refusal distinction is tested in
[`state/retention/tests.rs`](engram-module/src/session/state/retention/tests.rs#L475-L506).

## PageDb capture and restore

PageDb changes storage granularity, not the v3 publication protocol. A database
item names one PageMap tip. Its complete support includes the map chain, any
map-row chunks and all live slabs, even though those indirect objects are not
listed as item data in the manifest. `StagedItem::closure_only`,
`entry_closure` and `validate_page_db_closure` in
[`staging.rs`](engram-core/src/staging.rs#L145-L211) preserve that support;
[`publish.rs`](engram-core/src/publish.rs#L112-L275) keeps typed PageMap and
Slab identities when building publication support.

- Capture uses a SQLite read transaction over the WAL-aware pager, checks page
  digests against the previous materialized map, reuses eligible old slab
  slots, and seals new slabs for pages that cannot be reused. Repacking can
  replace old slabs. See `capture_page_db_excluding_with_age` in
  [`capture_db.rs`](engram-core/src/capture_db.rs#L2711-L3103).
- A Base map has no predecessor and sequence 0. A Patch points to the previous
  tip and records changed rows and tombstones; an unchanged map can reuse its
  tip. The current map format is a length-prefixed JSON header followed by
  56-byte binary rows containing page index, page digest, slab id and offset.
  This **PageMap format version** is independent of both cloud-plane and
  session-format versions. See `PageMapHeader`, `PageMapRowWire` and
  `PageMap::encode`/`decode` in
  [`capture_db.rs`](engram-core/src/capture_db.rs#L39-L400).
- Materialization walks Patch-to-Base references, rejects cycles and invalid
  chains, and requires complete page coverage. `materialize_page_map_onto`
  can stop at a matching cached ancestor. See
  [`capture_db.rs`](engram-core/src/capture_db.rs#L975-L1165).
- Restore recognizes a Db item's single whole reference as a PageMap tip,
  materializes it, fetches slabs, checks each used page's digest and bounds,
  writes pages in order, flushes and verifies the database. See
  `page_map_tip`, `fetch_page_map` and `restore_page_db_with_mode` in
  [`restore.rs`](engram-core/src/restore.rs#L597-L733), and `verify_page_row`
  in [`capture_db.rs`](engram-core/src/capture_db.rs#L909-L932).

Capture's decision to reuse a slab or map is not server-side permission to
reuse it. The publish client's reuse-aware upload plan omits those ids from
PUTs, but commit still has to prove their membership in the retained source
closure. See `publication_upload_plan` and the declaration construction in
[`cloud.rs`](engram-module/src/cloud.rs#L3095-L3126) and
[`cloud.rs`](engram-module/src/cloud.rs#L3950-L4045).

The object envelope and manifest remain separate from cloud bookkeeping:
[`envelope.rs`](engram-core/src/envelope.rs) binds typed object identity to
the sealing context; [`commit.rs`](engram-core/src/commit.rs#L307-L365) defines
the manifest's items and references. V3 commit pages are declarations of
support and uploads, not a replacement manifest plaintext.

## Clean start and account purge

This is a destructive clean start of backup/session history, not a migration of
that history. The deployment sequence is:

1. Deploy the v3 Worker first. Its config binds only `EngramAccountDo` and has
   the `deleted_classes = ["EngramSessionDo"]` migration. The platform deletes
   the former session DO storage; the backup wipe does not call those DOs.
   See [`wrangler.toml`](engram-worker/wrangler.toml#L29-L45).
2. Install the v3 daemon on one device and run the operator-confirmed
   `engram.backup_wipe`. It appends a signed `BackupWipe` lifecycle act; an
   account login alone is not the destructive authority. The act and wipe
   checkpoint are installed with the control-chain append. See
   [`backup_wipe.rs`](engram-module/src/backup_wipe.rs#L45-L133) and
   [`lifecycle_routes.rs`](engram-worker/src/lifecycle_routes.rs#L120-L149).
3. Install the v3 daemon on the other device. Coordinate the end of old session
   streams with participants; new streams begin from new session references.
   There is no compatibility interval in which old daemons keep publishing.

Pre-v3 accounts start unready: gated publish/claim/session and restore routes
return `backup_wipe_required` until completion. New-account genesis sets
`v3_ready` directly. While a wipe is running, the account request fence returns
`backup_wipe_in_progress` before dispatch/schema preparation. See
[`readiness_refusal`](engram-worker/src/v3/routes.rs#L52-L88),
[`apply_genesis`](engram-worker/src/lifecycle_routes.rs#L184-L204), and
[`account_do.rs`](engram-worker/src/account_do.rs#L657-L669).

### What the Worker clears and preserves

[`v3/wipe.rs`](engram-worker/src/v3/wipe.rs) checkpoints SQL/task/byte-total and
R2 positions and rearms its alarm before doing a page. Retries resume the work.
Its inventories, not a `v2_*` prefix match, decide backup-only erasure:

- The retired device-stream cleanup commits each deletion page, quota refund
  and cursor together. Independently, the retired agent-sync cleanup empties
   and drops the former identity-log, record, claims and cut receipt tables
   without touching quota or usage history; those rows were not charged. A
   failure on that page is logged and retried without stopping the wipe or
   other alarm work.
- Clear the named legacy backup/session table inventory and all current v3
  tables derived from production DDL. The paged helper empties existing tables;
   it does not migrate their rows into new structures. Separately empty the
   still-used `v2_journal` and `v2_pins`. The wipe also retains its checkpoint
   slot for the retired cut receipt table so an interrupted wipe can resume.
- Delete obsolete and current backup/pin/session task kinds, retain usage
  drain/seal tasks and the two cleanup tasks, and refuse unknown task kinds
  before committing the act or deleting anything. Retired task-kind IDs are
  0–99 except usage 20/22 and cleanup 98/99. Alarm scheduling ignores tasks
  without a live executor, including malformed cleanup rows whose key is not
  empty. Backup wipe erases those malformed rows, not the live checkpoints.
- Preserve control chain, roster/keys, enrollment, incarnation/wrappers,
  authentication metadata, reseed confirmation state and usage history. The
  `v2_` prefix on these shared tables is not a retired cloud-plane implementation.
- Delete every R2 key under `{account}/` except `wrapper/`, including data,
  generation mirrors and `retired/` intents.
- Recompute `wrapper_bytes` from kept rows. Set `used_bytes` to that value,
  rank to 0 and v3 accounting/event/sweep registers to empty;
  clear the wipe checkpoint and set `v3_ready = 1`. Keep quota, account
  generation, deletion episode, purge and retention settings; do not rewrite
  usage history.

See the inventory/task classification and SQL/R2 pages in
[`wipe.rs`](engram-worker/src/v3/wipe.rs#L13-L439), and composite-key-safe
[`empty_page`](engram-worker/src/purge_rows.rs#L97-L124).

### What the daemon clears

Store migration 58 schedules a one-time local wipe at open. The same
`wipe_backup_plane_rows` routine runs after an explicit cloud wipe completes.
It empties published/staged generation and publication state, dedup and PageDb
head-support state, journal cursor, session WAL/authority/lease/fold state and
cut coordination. The generation allocator resets so the next generation is
rank 1 and the journal restarts from its empty cursor. Enrollment/key-rotation
intents, restore journals, verify history and other explicitly kept state are
not erased. An unclassified non-session table refuses the wipe rather than
silently discarding it. See the inventories, migration and open/wipe routines
in [`engram-store/src/lib.rs`](engram-store/src/lib.rs#L205-L260),
[`migration 58`](engram-store/src/lib.rs#L1375-L1388) and
[`wipe_backup_plane_rows`](engram-store/src/lib.rs#L2807-L2948).

Migration 88 adds `restored_module_authors` (whose backup each module's data was
restored from, written once the restore has succeeded) and
`lost_computers` (which other computers the account listed when this one
recovered it). A backup wipe and a new place in the account keep both; unenroll
and purge clear them.

Migration 60 adds `backup_wipe_journal`, explicitly kept by the backup wipe and
cleared on unenroll or account purge. Before sending, the management op saves
the exact signed act. A device without a journal joins a running wipe without
sending an act: it saves a join marker while the chain is fenced and binds the
verified wipe identity when the account answers again. A ready account with
no local journal requires `fresh:true`, so another device cannot infer a new
wipe from readiness. Its durable phases record cloud completion, local SQL
clearing (atomically with that clearing), and the final result after staging
cleanup and control-chain synchronization. While the op runs, its shared run
guard excludes concurrent capture, publish and restore work on this device.
Once the cloud has taken the act in, the journal moves from `prepared` to
`joining`, the state of a computer that waits for a wipe it didn't send. A rerun
in `prepared` asks the person again, because it may still send the act and delete
what other computers have backed up since. Later phases ask nothing.
Reruns without `fresh` resume the saved act, even after cloud
completion; a fully completed rerun returns the saved result and does nothing
destructive. An act whose place in the history another record took can no longer
land: a rerun replaces it with a wipe that is in the history at or after that
place, or else with the same wipe signed for the current head. A deletion for
lack of credit leaves no record in the history. The op notes one before it saves
an act, and marks the act (migration 92), so one that a rerun finds unnoted is
newer than the saved act. It removed what the person agreed to lose, so the rerun
sends no act, completes the journal and keeps the backups made since. Without the
mark, which an older version doesn't set, the order of the two is unknown: the
rerun refuses with `backup_wipe_fresh_required` and changes nothing. A join marker
is removed after a deletion for lack of credit. Only
`fresh:true`, with operator confirmation, requests another wipe, and it refuses
while the saved operation can still be resumed. Cloud readiness
alone is not evidence of a new request. See
[`backup_wipe.rs`](engram-module/src/backup_wipe.rs#L45-L133). The next backup
uses the normal no-source publication path and uploads its whole closure.

### Full account purge is different

Backup wipe preserves the account. Full purge instead freezes/seals usage,
waits up to 30 days for ledger acknowledgement, and removes account state,
including every current v3 table and wrappers. The computer that signed the
purge asks for each page of objects with `DELETE /purge`. If it stops for a minute, the Worker's
alarm deletes the remaining pages by itself, and the account stays open for
signing in until the last object is gone. Every step sets its next alarm before
it touches storage, so an outage only delays it. The purge has its own resumable late-upload follow-up;
key ownership is checked against the new incarnation's v3 claims/generations
and wrapper rows, not deleted object-row bookkeeping. See
[`purge_rows.rs`](engram-worker/src/purge_rows.rs),
[`purge_lifecycle.rs`](engram-worker/src/purge_lifecycle.rs#L175-L410) and its
[`follow-up`](engram-worker/src/purge_lifecycle.rs#L472-L600). Neither path
calls a session DO.

Account-service erasure uses the same resumable object and row cleanup, but
discards unsent usage instead of waiting for the ledger to acknowledge it. It
leaves a permanent refusal record outside the tables that purge wipes. It is
not a signed lifecycle act. The account service calls
`ERASE_ENGRAM.erase({account_id, deletion_id, orgs, started_at_ms})`
(`AccountErase` entrypoint). Engram validates the IDs and the non-negative
integer start time but keeps only whether erasure has finished for that account.
An account with nothing stored is refused permanently and answers `erased`
in the same call. Once complete, every retry answers `erased` with that call's
`erased_at_ms`; the account service records the first answer. With
`ENGRAM_ACCOUNT_ERASE` at `1` every order is carried out. `listed` holds erasing
back: then only the accounts in the secret `ENGRAM_ACCOUNT_ERASE_LIST` can be
erased, and none without it. Pre-erase Worker builds can still open the
database, but cannot enforce the refusal record;
do not roll back to those builds after accepting erase orders. Workers
Analytics Engine retains `engram_reads` points (account ID, read count and body
bytes) for up to three months. Engram cannot delete these points; the account
object refuses their delayed counts after erasure.

## Metering and operational state

The four product resources remain `stored_live_byte_hours`, `uploaded_bytes`,
`restore_ops` and `restored_bytes`; they are not the raw R2/DO cost counters.
The resource registry is [`metering.rs`](engram-worker/src/metering.rs#L24-L75).

```text
live_bytes = used_bytes - wrapper_bytes
             - unspent_allotment - pending_claim_bytes
             - abandoned_kept_bytes - deleting_bytes
live_objects = claimed_objects - pending_claim_objects
               - abandoned_kept_objects - deleting_objects
```

These checked derivations are
[`Registers::live_bytes`/`live_objects`](engram-core/src/cloud/v3/store.rs#L142-L180).
Live is an accounting level, not a direct sum of currently referenced objects:
losing the last reference does not itself remove bytes from Live; entering a
deletion batch does. Stream/wrapper bytes count against quota but not this
object-storage gauge. Unknown-byte/object registers are constrained to zero,
not additional populated contributors in this build. Product storage starts
at level zero until readiness; an invalid Live derivation appears as null in
account state rather than a fabricated zero. See
[`product_usage.rs`](engram-worker/src/product_usage.rs#L78-L121),
[`rows_sql.rs`](engram-worker/src/rows_sql.rs#L1095-L1117) and the
[`zero-unknown constraints`](engram-worker/src/rows_sql.rs#L1640-L1645).

| Product input | Built source |
| --- | --- |
| Stored-live byte-hours | Integrate the register-derived Live-byte level over time, including the final partial interval on purge |
| Uploaded bytes | Count claim transitions to Named once, not PUT attempts or reservation size |
| Restore operations | Count creation of a new pin, not live-pin renewals/replays |
| Restored bytes | Attribute successful object response body bytes to a syntactically valid, currently active pin on the authenticated account |

See [`product_usage.rs`](engram-worker/src/product_usage.rs#L90-L267),
[`SqlStore` effect application](engram-worker/src/v3/store.rs#L1139-L1182), and
[`pin_effects`](engram-worker/src/v3/retention.rs#L823-L850).

An ordinary **unpinned object GET sends no `/meter` request to the account
DO**. A GET carrying a restore-pin header queues the edge report, and the DO
validates the pin for product attribution. Wrapper GET reporting remains
separate. The coalesced edge report is best-effort through `wait_until`, never
a gate on the user's read response; report loss can undercount. Ordinary
unpinned GET request counts must come from Cloudflare analytics, not this DO
meter path. See [`objects.rs`](engram-worker/src/objects.rs#L232-L305),
[`wrapper_routes.rs`](engram-worker/src/wrapper_routes.rs#L138-L182) and
[`lib.rs`](engram-worker/src/lib.rs#L1326-L1385).

`/state` exposes register-derived object counts and sweep epoch/phase, halt and
health information; it is not a per-object reclamation listing. See
[`state_fields`](engram-worker/src/v3/sweep.rs#L291-L340) and
[`rows_sql.rs`](engram-worker/src/rows_sql.rs#L1095-L1117).

`/state` includes `max_quota_bytes` alongside the stored `quota_bytes`. The
Worker caps a new quota or an increase at 100,000,000,000 bytes by default;
the `ENGRAM_ACCOUNT_LIMITS` secret can replace that cap per account. A refusal
is HTTP 409 `quota_above_account_limit`, with `detail.maxQuotaBytes` and the
requested `detail.quotaBytes`. An existing quota above the cap is unchanged
and still governs upload admission.

## Implementation boundaries

The built system does **not** reconstruct an account from generation mirrors,
import containers, freeze an account for reconstruction, re-attest devices, or
populate `v3_unknown`. C7 remains empty and `unknown_bytes` is zero. Generation
mirrors are written on commit and removed with their generation, but orphan
mirrors from refused commits have no daily cleanup listing yet. See
[`live_contributors`](engram-core/src/cloud/v3/decide.rs#L865-L967),
[`Route::ALL`](engram-worker/src/v3/routes.rs#L106-L183), and
[`v3/retention.rs`](engram-worker/src/v3/retention.rs).

There is no `container_import`, `move_fence`, legacy lease/outbox/settlement
operation or `/reclamation` route in the served cloud-plane registry. See
[`served_route`](engram-worker/src/v3/routes.rs#L298-L332), the current
[`edge allowlist`](engram-worker/src/lib.rs#L1131-L1157) and
[`account dispatch`](engram-worker/src/routes_v2.rs#L217-L307). Local pure
lease reducers and session-format readers are still used by v3; neither is a
session DO or a second cloud protocol. The set backend is DO-BLOB only; no R2
SetStore, paged mark or device cross-check audit is claimed here.

## Account membership at worker-token mint

`POST /a/:id/auth` still requires a device-signed request from the backup
roster, without an `Authorization` bearer. The optional
`x-engram-account-token` header carries an account-issued token with audience
`cortexkit-engram:backup`. A verified token for another account or a negative
`computerCounts` answer refuses the mint with 403 `computer_left_account`.
Invalid or expired tokens are ignored. Without a verified token or a saved key
ID, there is no account-service call. No answer within two seconds does not
stop backups, and a waiting account deletion with `counts: true` does not stop
them either. See [Sync and token mint](ARCHITECTURE.md#sync-and-token-mint).

## Restore preview before enrollment

With `ENGRAM_RESTORE_PREVIEW=1`, a computer let into the account can list
restorable backups and fetch encrypted manifests and index pieces before it
enrolls in Engram. The edge verifies an account-issued restore token. The
account Durable Object checks a current recovery-key signature binding the
account, control head and token ID on every read, including before the edge
fetches an object from R2. Erasure, purge, wipe and a moved head refuse reads.
The deployment configuration sets it.

Preview does not write the control history, pin backups or report product
restore bytes. The recovery copy and signed recovery reset can use the same
token. The reset additionally requires the account service to confirm live
computer-key status, and checks the parent again in the write. Account JWTs
remain accepted on those two routes until a client using restore tokens ships;
that transition precedes the first release of this flow in the CLI (`ck restore`).
The chain stays available on account sign-in. Confirmation is a decision in the
local program, not a guarantee imposed by the cloud. See the
[wire contract and examples](engram-worker/contract-samples/engram-restore-preview-v1/README.md).
