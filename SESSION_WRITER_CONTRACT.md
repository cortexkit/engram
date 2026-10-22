# Session Writer Contract

This file is the review gate for the Cloud Plane v2 session writer. The Rust enum, HTTP decoder, and Broca harness scenario matrix must change together.

## Closed `UploadError` set

`engram-module/src/session/writer.rs` defines exactly these variants:

```rust
pub enum UploadError {
    BatchFloor { retry_after_do_ms: u64 },
    DeletePendingReuse,
    RetiredId,
    ObjectIdBoundDifferently,
    ClaimSeqConflict { watermark: u64 },
    SessionRootDeletePending,
    SessionUnionForeignObject,
    CloudPlaneVersionMismatch,
    StorageCeiling,
    Rejected(String),
}
```

`Rejected(String)` survives for failures that are not members of the terminal set, including transport failures, malformed error responses, and unknown server codes. It is not a terminal refusal and never consumes a pending tail claim. The terminal set remains enforceable because every known terminal wire code has an explicit enum variant, the decoder matches those codes before the catch-all, and `session_upload_refusals_keep_the_closed_typed_contract` checks that each known terminal wire code decodes to its own variant. The scenario table below describes how the writer schedules retries and handles each upload refusal.

`cloud_plane_version_mismatch` is a member of this closed typed set. The module-side version preflight produces it; its wire and writer contract is fixed here.

## Status and body mapping

An error body is JSON with a required string field named `code`. The writer decodes status and body together; status alone is never enough to identify a typed refusal.

| HTTP status | body fields | `UploadError` |
|---|---|---|
| `429` | `{"code":"batch_floor","retryAfterDoMs":N}` | `BatchFloor { retry_after_do_ms: N }` |
| `409` | `{"code":"delete_pending_reuse"}` | `DeletePendingReuse` |
| `409` | `{"code":"retired_id"}` | `RetiredId` |
| `409` | `{"code":"object_id_bound_differently"}` | `ObjectIdBoundDifferently` |
| `409` | `{"code":"claim_seq_conflict","watermark":N}` | `ClaimSeqConflict { watermark: N }` |
| `409` | `{"code":"session_root_delete_pending"}` | `SessionRootDeletePending` |
| `409` | `{"code":"session_union_foreign_object","object_id":<hex>}` | `SessionUnionForeignObject` |
| `426` | `{"code":"cloud_plane_version_mismatch"}` | `CloudPlaneVersionMismatch` |
| `409` | `{"code":"storage_ceiling_exceeded"}` or the older `{"code":"quota_exceeded"}` | `StorageCeiling` |
| any other status/body pair, including a known code under the wrong status | arbitrary | `Rejected(String)` |

A `429` `batch_floor` body without a positive integer `retryAfterDoMs` is malformed and maps to `Rejected(String)`; there is no guessed retry delay. Each typed refusal test observes both the wire status/body and the resulting enum variant.

A `claim_seq_conflict` without an unsigned integer `watermark` is malformed.
The writer persists `max(local, watermark)` and rebuilds with fresh immutable
object ids, retrying the session operation once. A second conflict is an error,
not a loop. This lets a newly enrolled device continue a session without a
cross-object watermark read on every lease observation.

The four v2 terminal claim variants (`DeletePendingReuse`, `RetiredId`, `ObjectIdBoundDifferently`, and `ClaimSeqConflict`) consume `PendingTailClaim` and advance `claim_seq`, forcing the next attempt to derive a fresh object id. `CloudPlaneVersionMismatch` also stops the current attempt but does not advance `claim_seq`: the client must upgrade before retrying. `StorageCeiling` (the account's fixed storage safety ceiling, `quota_bytes`, refused the claim) admits nothing and does not consume the pending claim, so the claim is retried once the ceiling is raised or space is reclaimed. A Worker deployed before the code was renamed still sends `quota_exceeded`, so both codes decode to it. `BatchFloor` and `Rejected` preserve the pending attempt for retry.

## Settlement refusals

`SessionRootDeletePending` is the single deletion-family refusal on token CAS
and roots attestation. A root or index descendant is delete-claimed,
DeletePending, Deleted, or missing. The account returns
`409 {"code":"session_root_delete_pending","detail":<original cause>}` so the
writer rebuilds rather than retrying condemned bindings. A refused token CAS
does not commit its head or settlement outbox. The writer verifies the confirmed
head, removes only provably uncommitted upload/fold bindings, and rebuilds once
with fresh claims from durable WAL/fallback bytes. It keeps claim watermarks
and all local bytes. The local protected union is cleared only when its token
object id and sequence match the exact refused pending fold; a different union
is refused as `root_rebuild_union_binding_mismatch` and left intact.
The fold-recovery journal records `root_rebuild_pending` in the same store
transaction that drops the refused attempt's uncommitted upload and fold
bindings: a restart resumes the fresh publication rather than the refused plan,
and another root refusal stops instead of granting a second rebuild.

A second refusal on the rebuilt publication stops that session's writer with
`session_history_unrepairable`. Status and `ck health engram` name the session
and report degraded health. Renewal and automatic writer/takeover ticks stop;
the lease is not released and is left to lapse for operator intervention.
The settlement hold protects every union object and finalized index descendant
named by an accepted head until settlement transfers that protection to roots,
and claim expiry and delete claims both honour it. An object a committed head
names therefore cannot become DeletePending while that head stands. Reaching
this stop means a bug, or data written before holds existed, not a normal
handoff. All local data is retained.

The cloud keeps whatever a committed session head names until a later head
replaces it or the account is purged. Before forwarding a token CAS, the account
records a settlement hold on its claimed union and its finalized index children
and grandchildren. Claim expiry and delete confirmation honor that hold; quota
stays charged. Settlement replaces the hold with roots in the same transaction.
A terminal refusal retains the hold, and ending the writer's lease does not
release the committed head's data.

Settlement and its acknowledgement carry the random account incarnation minted
at genesis and the exact `(seq, blob_b3)` candidate. The account rechecks both
inside its ownership transaction before any claim or root effects. A stale
incarnation or candidate is terminally refused without changing rows. Session
purge clears stored outboxes but cannot retract reverse deliveries already in
flight. Re-enrollment mints a new incarnation, so comparing the delivered id
with the current account register rejects those old calls.
Acknowledgement applies only to the matching incarnation and candidate still
stored in the session outbox, never a reused sequence.

Holds have no time limit, just like session roots. Each session/holder keeps one
committed set of at most 512 union ids and at most one provisional forward of
the same size (1,024 ids during an uncertain forward). These are union-root
bounds; finalized index membership also protects descendants. A holder that
never returns retains its hold indefinitely, including its quota charge. Lease
expiry is not abandonment proof and cannot release an accepted head's data.
Account purge wipes both hold tables along with the account's other row families.

An identical retry does not create another hold. The session recognizes an
exact committed-head replay before lease or pacing checks, even after the lease
expires. A refusal carries its current head: a matching `(seq, blob_b3)` promotes
the provisional; an occupied or later sequence with a different blob proves it
cannot commit and releases only that provisional. A lower or absent head, or a
refusal status alone, cannot prove that an earlier forward will not arrive.

Before admitting a different candidate while a provisional remains unresolved,
the account asks the session to `cancel_candidate` for that exact sequence and
blob and its account-assigned, per-session candidate generation. The session
transaction reports `committed`, `superseded`, or advances a durable
`cancelled_through` generation fence and reports `cancelled`. Late delivery of
an uncommitted candidate at or below that fence cannot commit. The fence is a
single monotone register, not a sequence/blob tombstone set; a fresh candidate
at the same sequence receives a higher generation and can commit normally.
The account promotes a committed candidate or releases a superseded/cancelled
provisional before preparing the new one. Failed or malformed cancellation
replies retain both sets and return retryable `session_hold_head_unresolved`.

Claim-expiry scans examine at most 90 candidates per page in `(claim_expiry,
object_id)` order. Held candidates consume that budget and advance the persisted
cursor. A completed held pass schedules a 15-minute recheck, rather than spinning
on the same expired prefix; released claims are reconsidered in later passes.
Purge persists its ownership fence before awaiting session purges, drains
session references until a fresh query is empty, and only then wipes account
rows. Genesis and other ownership writes return `purge_followup_pending` until
the final late-upload sweep completes.

After a token CAS, the session object's alarm delivers the CAS to the account object, which settles the session's claimed tails (`Claimed` to `Live`). No writer request returns the outcome, so these codes are NOT members of the `UploadError` set above. The session object records them on the refused outbox entry, and every `lease_read` returns them under `outboxRefused` (`[{seq, refusals: [{objectId, code}]}]`, oldest first). A refused entry is never delivered again. This set is closed:

| code | meaning | row effect |
|---|---|---|
| `claim_expired` | an unheld claim's expiry passed before settlement, or the row already left `Claimed` (`DeletePending`/`Deleted`) | an unheld still-`Claimed` row moves to `DeletePending`; no refund, and delete-confirm charges its bytes off once |
| `claim_generation_superseded` | an account key reset increments `account_generation`; an unheld claim whose stored generation differs from that counter is no longer authorized | as `claim_expired` |
| `upload_unverified` | R2 holds no object with the claim's exact size and `b3` | no root is added through that object; the row stays `Claimed`, and any accepted-head hold remains in force |
| `session_claim_missing` | the token protects an id with no account row | none |
| `outbox_payload_malformed` | the stored CAS body does not decode (`objectId` is null) | none |
| `outbox_session_mismatch` | the stored CAS names another session (`objectId` is null) | none |
| `session_settle_incarnation_mismatch` | the delivery belongs to an earlier account enrollment (`objectId` is null) | none; terminal refusal |
| `session_settle_candidate_mismatch` | the delivery does not match the holder's exact held `(seq, blob_b3)` candidate (`objectId` is null) | none; terminal refusal. If this session's committed token head already has a higher sequence than the refused entry, that entry can never settle: its update was superseded. So the session object deletes the entry instead of keeping it; it is not listed under `outboxRefused` and does not advance `lastSettledTokenSeq` |

A claim that no delivery ever settles (for example, the writer stopped before its token CAS) is retired the same way when its claim expiry passes.

Expiry after an accepted CAS no longer produces `claim_expired` while its hold
is intact. Settlement still reports that terminal code for unheld legacy
deliveries or rows already DeletePending/Deleted; core row tests retain that
defensive path. The pre-CAS expired-claim scenario now expects the named early
CAS refusal, remains charged while DeletePending, and refunds only at deletion.

A TokenHeadCas whose union names a still-`Claimed` object (directly or through
a finalized index) whose claim expiry has passed, or whose claim predates the
last account key reset, is refused with `409 {"code":"session_root_delete_pending",
"detail":"claim_expired"}` or `"detail":"claim_generation_superseded"`, unless
some settlement hold already covers that object. Nothing is recorded or
forwarded; the writer rebuilds with fresh object ids as for any
`session_root_delete_pending`.

A SessionRootsAttest is bound to the account enrollment that admitted it. If
the account is purged and created again under the same id while the request
waits on its R2 checks, it is refused with
`409 {"code":"session_attestation_incarnation_mismatch"}` and records nothing.
The hold updates a TokenHeadCas makes after its forward returns are bound the
same way and refuse with `409 {"code":"session_hold_incarnation_mismatch"}`.
So is the hold update after a `cancel_candidate` reply, and so is every forward
itself: the account checks, after the purge fence and before sending, that its
incarnation still equals the one the request recorded its hold (or, for an
attestation, its roots) under, and otherwise refuses without forwarding.
Lease, lease-read and outbox-read requests are bound to the enrollment that
admitted them and refuse with
`409 {"code":"session_forward_incarnation_mismatch"}`; an index declaration or
finalization is bound to the enrollment that recorded it and refuses with
`409 {"code":"session_index_incarnation_mismatch"}`.

The session object delivers each holder's outbox entries in sequence order.
When one holder's entry fails transiently, that holder's later entries wait,
but other holders' entries are still delivered; the retry delay keeps
doubling, up to five minutes, while any holder keeps failing. Each delivery
run continues after the entries the previous run looked at, so a holder with
many waiting entries cannot keep other holders' later entries from being
reached. Other holders' entries are reached however many holders are
failing at once: the session object stores each holder a delivery run has to
hold back as its own row, so one pass reaches every holder's oldest waiting
entry. An entry written before
entries carried the account incarnation is refused with
`session_settle_incarnation_mismatch` without being delivered, which is the
answer the account gives to every such delivery.

`SessionRootsAttest` carries the confirmed `token_seq`. The account checks the
holder's committed hold sequence and its per-device attestation watermark in
the same transaction that replaces roots; an older request is refused with
`session_attestation_stale`. The session DO also stores the per-device sequence
with its root set. A session token may name only objects whose account row
has this session's provenance, including every finalized index descendant.
TokenHeadCas checks the whole union in the ownership transaction before
recording a hold or forwarding. SessionRootsAttest applies the same admission
rule before checking bytes and again when committing roots. A foreign id
refuses the whole request with `409 {"code":"session_union_foreign_object",
"object_id":<hex>}`; no protection is recorded and previous roots stay intact.
The writer treats this refusal as a contract violation: it stops the session
with degraded health, keeps all local data, and does not release its lease.
All valid ids with this session's provenance are retained.
Settlement may accumulate at most 1,024 roots per holder between attestations.
Attestation replaces that accumulated set with its at-most-512-id union; its new
union is validated without adding the old set against replacement capacity, so
even a disjoint attestation can shrink a full set. Repeated attestations do not
accumulate roots.

Finalized index registrations are immutable and survive unfinished-index TTL
cleanup; only purge wipes them, after fencing settlement and purging session
stores. `index_membership_unrecorded` during settlement therefore remains a
retryable storage/admission inconsistency, not a normal terminal data refusal.
Logical registration batches use the 256-row page cap; SqlRows splits them into
at most 90 bound ids per statement. Child reads use separate 30-row pages.

`SessionRootsAttest` first admits the union's row ownership and deletion state. A deleted, delete-claimed, or missing root or index child returns `session_root_delete_pending`, even if its bytes are also absent. Only an admissible row whose R2 size or `b3` does not match returns `409 {"code":"session_root_bytes_unverified","object_id":<hex>}`. Admission is rechecked inside the transaction after HEAD awaits and before any byte refusal. Nothing is recorded on refusal; the device's previous root set stays in force.

The shipped writer does not read `outboxRefused` yet. What it should do about a refused tail is not yet part of this contract.

`lastSettledTokenSeq` is the greatest successfully acknowledged outbox sequence,
not a contiguous prefix: a later successful entry can pass an earlier parked
refusal. Consumers needing proof that every entry settled must also inspect the
pending and refused entries rather than relying on this scalar alone.

## Durable pending claim

Before the first `SessionClaimBatch`, the writer durably installs one immutable value:

```rust
pub struct PendingTailClaim {
    pub session_ref: [u8; 16],
    pub claim_seq: u64,
    pub first_seq: u64,
    pub last_seq: u64,
    pub object_id: [u8; 16],
    pub wire_len: u64,
    pub wire_b3: [u8; 32],
    pub account_generation: u64,
    pub key_epoch: u64,
}
```

The historical pending-row names `wire_len` and `wire_b3` hold the immutable
WAL plaintext length and digest. `TailUploader::wire_metadata` derives the exact
sealed-wire length and digest under the persisted generation and key epoch;
those sealed values go into the account claim and the token's `ObjRef`.

Ambiguous PUT and finalize retries reuse all nine fields byte-for-byte. Frames made durable after installation wait for the next claim. A key rotation invalidates the attempt through `ObjectIdBoundDifferently`; it never reseals new bytes under the old object id.

## Broca scenario matrix

The scenario is the owner of the named variant and must assert the status, `code` field, decoded variant, and scheduling effect. No variant may lack a scenario and no scenario may name an unlisted variant.

| variant | `broca_harness` scenario | required schedule/assertion |
|---|---|---|
| `BatchFloor` | S1 | `429` plus retry delay preserves the pending claim and schedules retry after the server delay, capped at 30 seconds before re-observation. |
| `Rejected` | S2 | an unknown refusal remains retryable and preserves the immutable pending claim across restart. |
| `ClaimSeqConflict` | S3 | abort followed by retry consumes the stale pending claim, advances `claim_seq`, and reaches `Live` within the second sequence. |
| `ObjectIdBoundDifferently` | S4 | rotation between claim and retry consumes the pending claim and derives a fresh object id before resealing. |
| `DeletePendingReuse` | S5 | a token-bearing delete-pending id is terminal, advances `claim_seq`, and is not reused by the fold retry. |
| `RetiredId` | S6 | a delete-confirmed id is terminal, advances `claim_seq`, and restart derives a fresh id. |
| `CloudPlaneVersionMismatch` | S7 | `426` plus the typed code stops handoff without advancing `claim_seq` and requires an upgrade. |
| `SessionRootDeletePending` | S8 | `409` rejects the token's condemned object references; replace only uncommitted references with fresh claims from the confirmed head once, or persist `session_history_unrepairable` and stop without releasing the lease. |
| `SessionUnionForeignObject` | `session_foreign_union_stops_degraded_and_keeps_local_data_real_worker` | `409` names a foreign id and stops the session with degraded health; preserve local bytes and the lease. |

The deterministic schedule test additionally pins abort/retry (S3), key rotation/retry (S4), and delete-claim/delete-confirm/retry (S5/S6). The writer reaches `Live` within two `claim_seq` values whenever it is not aborted again before the refreshed expiry.

## CI gate

The contract and scenario matrix stay green under:

```text
cargo gate -p engram-module --bin ck-engram session
```

The real-Worker lifecycle test admits records on two streams, `host` (the host
harness's transcript) and `mc` (Magic Context's session state), and checks that
both replay byte for byte without engram interpreting either payload:

```text
ENGRAM_REQUIRE_WORKER_RUNTIME=1 cargo gate -p engram-module --test it session_two_streams_fold_past_256_turns_handoff_and_replay_from_real_worker
```

## Opaque producer records and cloud replay

Two surfaces append session records: engram's operator surface and the
participant door. Both advance the same per-stream cursor
(`session_stream_offsets`), so a stream label belongs to exactly one of them:
labels beginning with `reserved:` belong to the door.

### Operator surface

`session.admit` retains `walBytes` (hexadecimal bytes) and accepts an optional
`stream` label (1–64 UTF-8 bytes, default `host`). One admission is one record.
Engram length-frames the label, stream byte offset, and payload; neither packing
nor folding relies on a producer's bytes being self-delimiting. `durableOffset`
is the stream's locally durable byte end. An optional `fromOffset` must equal
that end; `offset_mismatch` returns `expectedOffset` and `stream` without appending.
A record is oversized when, with engram's framing, it exceeds the 3 MiB slab
plaintext ceiling (which leaves room under the 4 MiB sealed-wire cap); it is
refused before claim allocation or network I/O. A `stream` label beginning with
`reserved:` is refused `invalid_request`, naming the label; nothing is appended
and the stream's end is unchanged. The operator surface keeps its own labels
(`host`, `mc`) for this contract's tests.

The operator surface's `session.read` reads the authenticated cloud copy, not
local admission state. It returns ordered `{stream, offset, walBytes}` records
and `durableOffsets`, optionally filtered by `stream`. Takeover verifies the
token, signed folds, and every referenced object before importing the records
to the new device's WAL. Local records that disagree with the cloud prefix
refuse takeover.

### Participant door

The participant door is the `session-door` internal service (route target
`{kind: internal_service, module_id: engram, service_id: session-door}`), a
separate route from the operator surface. It admits only daemon-attested module
callers; `direct`, session-scoped and flow-scoped callers are refused
`caller_forbidden`. The caller's stream label is `reserved:<module_id>`, taken
from the principal the daemon set on the route bind, never from the request,
so each caller reads and writes only its own stream in a container. A label
longer than 64 bytes is refused `stream_label_too_long` (`cap: 64`) before any
row is written. Door refusals carry their extra fields in the error's `detail`.
Every `invalid_request` says why: a missing or malformed parameter names it as
`detail.field` (for example `{"field":"cutId"}`; a bad cut item adds its
`index`, as in `{"field":"items.stream","index":0}`), and a method the door does
not serve is named with the service as `{"method":"<name>","service":"session-door"}`,
before any parameter is read. The error's `message` repeats the reason in prose.
The `agent-sync` and `device-streams` services name an unknown method the same
way, with their own service id, so a call sent to the wrong service (such as
`cut.seal` to `agent-sync`) says so.

Door `session.admit {sessionRef, fromOffset, bytes}` appends one record of
opaque hexadecimal `bytes` and returns `{durableOffset, cloudOffset}`. Each
call admits at most **1,048,576 raw bytes (1 MiB)**, independent of stream label.
Hex encoding doubles the bytes in JSON; this cap leaves room for fields within
the daemon's 4 MiB frame (4,194,283 JSON body bytes). A larger payload is refused
`record_too_large` with `cap: 1048576`, before decoding, lease work or network I/O.
The independent stored-record ceiling remains 3 MiB including engram's framing
(17 bytes plus the label's length); it does not set the door's wire budget.
`fromOffset` must equal the stream's durable end; otherwise the admission is
refused `offset_mismatch` with the current end as `expectedOffset`, and nothing
is appended.

Admission is local work. On an `Active` or `Uncertain` lease an admit never
waits for the session's writer: a writer pass, including one uploading tens of
megabytes for the same session, holds the per-session upload lane, and the
admit does not take that lane. The cut fence, the `fromOffset` check and the
writable lease state are checked in the same store transaction that appends
the record, so an admit refused by any of them appends nothing. The writer
uploads and folds only through the WAL end it read before it started
uploading; a record admitted during an upload is left for the next pass, which
uploads it once and in order. Only an admit whose lease must first be acquired
or resumed from the cloud (`Inactive`, `LocalOnly`, `AcquireAmbiguous`) takes
the upload lane, since that is cloud work on the lease. An operator
`session.handoff` holds a per-session handoff fence from its last read of the
local WAL end until its lease release has persisted `Handoff`; an admit
arriving then waits for that one release step and is then refused, because
the lease is no longer writable. An admit that lands before that read and is
not yet in the cloud makes the handoff refuse `handoff_not_covered` instead of
releasing.

Door `session.cover {sessionRef}` flushes and waits: it drives one writer pass
for the session, queuing behind any pass already holding the upload lane, and
then returns `{durableOffset, cloudOffset}` for the caller's stream. Its
latency is cloud upload time, which can exceed a minute for a large backlog.
The pass it drives continues from what the earlier pass uploaded and does not
upload those records again.

Door `session.offsets {sessionRef}` returns the same
`{durableOffset, cloudOffset}` for the caller's stream from local store reads
only. It never runs the writer and never takes the upload lane, so it answers
at once while an upload of the session is in flight; it does not flush, and
`cloudOffset` is whatever coverage this device has confirmed so far. Use it to
read offsets, and `session.cover` only when the caller must wait for cloud
coverage. Its callers are admitted and refused exactly as for the other door
methods.

Door `session.read {sessionRef, fromOffset, limit, cutId?}` returns
`{bytes, fromOffset, endOffset, streamEnd}`: a flat byte range of the caller's
own stream, not a list of records. A read may start or stop inside a record,
record boundaries are not reproduced, and other streams in the container are
never returned. `limit` counts raw payload bytes; its ceiling is also
**1,048,576 (1 MiB)** for every stream, so a hex reply fits the same frame as an
admission. A larger `limit` is refused `record_too_large` with `cap: 1048576`.
`fromOffset` equal to
`streamEnd` returns empty `bytes`; a `fromOffset` past it is refused
`offset_out_of_range` with `streamEnd`. With `cutId`, `streamEnd` is that
cut's `endOffset` for the caller's stream and the read never returns bytes past
it; a local pending, aborted or failed cut is refused `cut_not_published`.
As with `cut.read`, a cut with no cloud manifest is refused `not_found` and a
manifest that fails authentication is refused `verify_failed`; a cut with no item for the caller's stream
is refused `cut_item_missing`. A local seal or publication flag never replaces
the signed cloud manifest (including its historical roster and cutId binding).
For a cut, the local WAL is used only when the per-record index's SHA-256 at
the exact cut end equals the manifest digest. Otherwise the read verifies the
current cloud token and hashes the stream's cloud prefix through the cut end;
a missing or mismatched prefix is refused `unavailable`. Cut reads never stitch
an unverified local suffix onto cloud bytes. Unbound reads may extend the cloud
prefix with local records admitted offline. Verified slab ciphertext is cached on disk in the
module's `session-read-cache` directory, keyed by account, container and
object id, bounded at 64 MiB with least-recently-used eviction; takeover
verification clears a container's entries once it has imported them. A range
that cannot be produced in full is refused `unavailable`, never returned
partially. Reads never acquire, check or wait on a lease.

### Per-record index

Every path that appends a session WAL record writes that record's row in
`session_record_index` in the same store transaction as the append: operator
and door admission, and takeover verification, which appends the records it
decodes from the cloud through `append_session_wal`. A row holds the WAL
sequence number, the stream, the record's byte range
`[start_offset, end_offset)`, and the stream's SHA-256 running state at the
record's end: the 32-byte chaining value and the unprocessed tail (fewer than
64 bytes). The running state is carried forward from the stream's previous row,
so the hashed byte count equals `end_offset`. A stream is indexed only from
offset 0: a record that does not continue the stream's last indexed end gets no
row, so a stream whose earlier records predate the index has an unknown digest
rather than a wrong one. Pruning uploaded WAL payloads never removes index
rows.

Two readers rely on the index instead of payload bytes. `cloudOffset` is the
largest indexed `end_offset` of the caller's stream among rows whose sequence
is at most the `last_seq` of the token this device has confirmed, and `0` when
no such row exists; it never infers coverage from pruned payloads or another
stream. `cut.seal` finishes each item's SHA-256 prefix digest from the row of
the first record ending at that item's `endOffset`, and publish coverage
compares the confirmed token's `last_seq` with that row's sequence, so sealing
reads no WAL payload and fetches no cloud object. When no row ends exactly at
an item's `endOffset` (for example, a stream whose earlier records predate the
index), the seal refuses that item `cut_item_unknown` rather than guessing a
digest.

Cloud durability is a separate position from the locally fsynced watermark.
The checkpoint's `last_seq` advances only through uploaded records, including
when batch-floor backpressure interrupts a backlog. An admission containing a
new record cannot report that record already covered by the preceding token.
Unknown cloud observations never prove durability.

## Checkpoints, folds, and bounded roots

The writer uploads the token object before replacing its cloud head. Tail
references retain both plaintext digest/length and sealed-wire digest/length.
Claim sequences are consumed durably before clearing successful or terminal
upload intent, independently of token replacement. A lost replacement response
is reconciled from the cloud head before local WAL replay.

A fold is a signed commit whose items are opaque `WalSegment` data references.
It is stored in a **Slab envelope**, not a generation Manifest, and referenced
by `TokenBody::folded_commit`. The module repacks records into new data slabs,
clears the token's individual tails, and protects the complete fold closure.
This does not interpret transcript kinds or snapshot contents. The signed
ancestry-header archive remains a separate `TokenHeaderArchive` object.

The Worker stores live signed headers and archived signed headers as per-fact
rows, bounded by the core model's interval and cumulative archive limits.
`lease_read` returns `headerInterval`, `cumulativeArchiveIndex`, and
`lastCasWasFold`; a fold archives only prior headers and starts the live interval
with its own header. Archives omitted by a new cumulative index are removed
from both the model and SQL persistence. After every confirmed token replacement,
the writer re-attests the current full protected set, replacing obsolete roots.

The v2 HTTP plane has no execution ledger, no single-use authorization handles,
and no acknowledgement ledger. Edge-verified enrolled-device authentication
(`session_routes::dispatch`) and the holder, term, expiry, sequence and exact-head
CAS fence (`session_sql_state::process_session_request`) protect mutations against
replay. The persisted settlement outbox (`outbox_plan` / `drain_outbox`) and the
account's claim rows and watermarks (`session_routes::apply_claim_batch` /
`rows::session_claim` / `rows::session_settle`)
retain the data needed for crash-safe settlement instead of an execution ledger.

Token CAS updates have a 250 ms minimum spacing per session. The session DO
commits its last accepted update time with the head and outbox. Exact-head retries
are idempotent and do not consume another interval. Requests inside the interval
return the positive remaining duration as `retryAfterDoMs`; the writer persists
its retry deadline across reconstruction and restart. A successful retry resets
the debounce to 250 ms.

Lease renewal runs independently of the capture/publication guard and the
session upload lock. It mints credentials once with a five-second deadline and
uses server time for lease expiry; it does not replay the control chain or
re-attest roots on each tick. Slow uploads run in a separate job. Released leases
retain their fencing term, and the next acquire advances it.

### Backup publication isolation

Backup generation claims and closure pages refuse any object with session
provenance with HTTP `409 {"code":"publication_session_object"}`, including
exact-Live reuse. Slab is a valid backup object type, but session slabs belong
to session reclamation and must never be named by a backup generation. A
refused closure page aborts the staged publication, like other closure admission
failures; a refused claim batch changes no reservation or object accounting.
