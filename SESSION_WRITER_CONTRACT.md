# Session Writer Contract

This file is the review gate for the session writer, including the plane-3 opt-in retention extension to Cloud Plane v2. The Rust enum, HTTP decoder, and Broca harness scenario matrix must change together.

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
and all local bytes. A fold's planned union stays in its durable publication
payload until signed ancestry proves its token committed, including after a lost
reply or restart. Only then does it replace the local protected union used for
attestation. Rebuilding a refused fold preserves an older confirmed union. A
legacy speculative union is cleared only when its token object id and sequence
match the exact refused pending fold; a different union at that sequence or
later is refused as `root_rebuild_union_binding_mismatch` and left intact.
When authenticated ancestry confirms a new fold, its proven union may replace
an orphaned legacy binding at the same or a later sequence. This repair fences
the exact observed row and completing plan in one store transaction; another
pending plan or local confirmation watermarks prevent overwriting a live or
confirmed binding. Ordinary union writes keep their monotonic binding checks.
The tail/checkpoint publisher uses the same repair after an authenticated
`lease_read` matches the accepted token's sequence, object id, blob hash and
header hash. That exact tuple proves acceptance of the candidate bytes and
signed header, rather than relying on the CAS response alone. Tail repair has
no completing fold plan and refuses if any fold plan is pending; the same
snapshot and confirmation-watermark fences protect live and confirmed unions.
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

Settlement also maintains a per-session monotonic max-settled-seq register.
When an attestation's `token_seq` equals that register, the same Account DO
transaction replaces the attester's roots, removes other devices' roots with
lower attested seqs, and raises those devices' attestation watermarks to fence
late requests (`session_attestation_stale`). An attestation below the register
removes no other holder's roots. Handoff alone releases no roots: the new
holder must first attest the full inherited union. Objects no current head
reaches receive `unreferenced_since` when their last protection is removed,
then follow the existing seven-day reclamation grace and rechecks.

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

The separate [device-streams contract](device-streams.md) describes Magic
Context's memory streams. `stream.heads` returns `{account, device, devices}`:
the top-level account ID and this device's pseudonym are lowercase 32-hex
keystore values, and `device` equals the `self: true` row's device. `stream.read`
returns `{entries, head, invalid?: {seq, reason}}`. For every device-streams
method, missing or unreadable keys refuse `key_unavailable`. For worker-token
minting, only an HTTP 403 response with JSON `{"code":"device_not_enrolled"}`
maps to `not_member`. The stale-head recovery routes `/sync-challenge`
and `/sync` use the same HTTP 403 `device_not_enrolled` refusal. Other mint or
sealed-sync refusals, including HTTP 403 with a different or missing `code`,
remain `unavailable`, as do network/transport failures and HTTP 5xx.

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

An idle session releases its cloud writer lease after its WAL end has stayed
unchanged for at least the writer's 30-minute idle-fold window, and only once
the cloud confirms every durable record and the head is folded. Pending
uploads, claims, fold publications, unreleased cuts, handoff/takeover work,
trim requests and compaction sweeps keep the lease held. The daemon persists
the release purpose and term and reconciles a lost release reply before
allowing writes; the completed lease is `Inactive`, not lost data. Session
roots and data remain protected and readable. `session.read`, `session.digest`
and cut-bound reads do not acquire a writer lease.
An otherwise eligible non-fold head gets an on-demand final fold, confirmed on
a later scheduler tick. Other negative cloud checks restart the quiet window
instead of polling for release on every tick.

The next admit, or another operation that needs the writer, acquires normally
without force. If the session already has a cloud head, acquisition can answer
`lease_acquiring` while the scheduler verifies and imports that head; retry
with the current stream offset after verification. A live foreign holder is
still refused `lease_held_elsewhere`. The new term fences publications from
the released term, so releasing an idle stream never permits two writers to
interleave. Sealing a cut remains local; its background coverage acquires the
lease when necessary.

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

Door `session.digest {sessionRef, end?}` returns
`{end, digest, floor, midstate: {chaining, tail}}` for the daemon-attested
caller's own stream. `end` defaults to the local durable end reported by
`session.offsets`. `digest` is lowercase hex SHA-256 of the original stream
bytes `[0, end)`, taken from the running-hash index row ending exactly there,
not computed by reading payloads. At a nonzero `end == floor`, the authenticated
running state at the signed floor supplies the digest even after prefix index
rows have been pruned. `floor` is the committed trim floor, and
`midstate` is the SHA-256 state at that floor in the same hex encoding as a
cut-bound `session.read`. This call uses only the local store: it makes no cloud
call and never acquires a lease or the upload lane. An unknown session returns
end and floor zero, the SHA-256 of empty bytes and the fresh SHA-256 midstate.

An `end` above the durable end refuses `offset_out_of_range` with
`detail.streamEnd`; one below the floor refuses `below_floor` with
`detail.floor`. A nonzero end without an exact indexed record end, including
an unknown running-hash chain, refuses `digest_unindexed`: stop, because
verification is impossible, rather than retrying later. Malformed parameters
refuse `invalid_request` with `detail.field`, unauthorized callers refuse
`caller_forbidden`, and local store failures refuse `unavailable` (retry).
The shared stream-label limit also applies (`stream_label_too_long`, stop).

After restoring its store, a session writer that lost local state recovers by
calling `session.offsets`, then `session.digest` at that `durableOffset`, then
`session.read` from `floor` through `end`. Resume SHA-256 from `midstate` at
`floor` and verify the retained bytes against `digest` before admitting new
records at `durableOffset`. Recovery verifies the stream in place without
sealing a cut for moving the agent's session. The writer must keep
its own stream stable during recovery; these calls do not reserve a snapshot
against concurrent admission or trim.

Door `session.read {sessionRef, fromOffset, limit, cutId?}` returns
`{bytes, fromOffset, endOffset, streamEnd}` without `cutId`, and
`{bytes, fromOffset, endOffset, streamEnd, digest, floor, midstate: {chaining, tail}}`
with `cutId`, whether or not retention is enabled. `bytes` is lowercase hex
encoding of a flat byte range of the caller's own stream, not a list of records.
A read may start or stop inside a record,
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
On every cut-bound reply, `digest` is the lowercase hex encoding of the 32-byte
SHA-256 digest of the caller's original stream bytes `[0, streamEnd)`, taken
from that cloud-verified signed manifest, never recomputed from the bytes in
the reply. `floor` is the committed trim floor. `midstate` is the SHA-256
running state after `[0, floor)`: `chaining` is the lowercase hex encoding of
the 32-byte chaining value (eight big-endian 32-bit words), and `tail` is the
lowercase hex encoding of the unprocessed bytes after the last full 64-byte
block (fewer than 64 bytes). For an untrimmed stream, `floor` is `0` and
`midstate` is the fresh SHA-256 state (the initial chaining value and an empty
`tail`). These fields are present even on empty cut-bound pages.

An importer must read pages contiguously from `floor` to `streamEnd`, using the
same `cutId` and each reply's `endOffset` as the next `fromOffset`. Check the
page offsets and decoded byte lengths, and keep `streamEnd`, `digest`, `floor`
and `midstate` consistent across pages. Resume SHA-256 from `midstate`
with an already-hashed byte count of `floor`, feed the decoded bytes in order,
and finalize at `streamEnd`. Compare the resulting digest with `digest` before
accepting the stream, including when `floor == streamEnd` and no bytes remain.

While the cut remains unreleased, its reservation makes trim on the container
refuse `trim_cut_reserved`, so trim cannot commit a higher floor during the
import. A newly committed higher floor therefore means the cut was released.
A reader can also observe an already committed floor when authenticated cloud
state supersedes a stale local mirror; that change does not imply a new trim.
If a successful page reports a changed `floor`, discard all buffered pages and
the in-progress hash. Read again from the new `floor` using its new `midstate`
and an already-hashed byte count of that floor, then read contiguous pages
through `streamEnd` and verify again. Keep the same `cutId`, `digest` and
`streamEnd`: the latter two remain fixed for that cut. If a cut-bound read
instead refuses `below_floor`, stop the import: the requested cut bytes are
below the retained floor and are no longer available through the door, even if
a device still physically holds old WAL records.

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

With retention enabled, every read below its stream's committed floor refuses
`below_floor`, carrying `floor` in `detail`. Local reads use the confirmed-state
mirror; cloud reads take floor, midstate and replay from one authenticated
commit snapshot, never a possibly missing or stale local mirror. Cut-bound
SHA-256 prefix verification resumes from that state at the floor, so the digest
remains over the original `[0, cut end)`, not just the retained suffix. Missing
local WAL sequences contribute no bytes and do not themselves cause an error.
Reads use held local bytes where present and the cloud prefix otherwise,
subject to the cut-verification rules above: a cut read never adds an unverified
local suffix to verified cloud bytes.

Door `session.checkpoint {sessionRef, start, end}` and `session.trim
{sessionRef, floor}` are participant opt-ins on the caller's principal-named
stream. Checkpoint ranges are declared locally, not inferred or transferred by
takeover; `start` must be a record start, `end` a record end, and a nonzero
start needs an indexed digest state there (`checkpoint_unindexed` otherwise).
Trim accepts only a declared start with a cloud-covered checkpoint end and no
reserving cut anywhere in the container. Its `{requestedFloor, committedFloor}`
reply distinguishes the local request from the signed floor. The API's
refusals, explicit `cut.release` protocol and participant obligations are in
`AGENT_SYNC.md`, "Checkpoints and opt-in trim" and "Explicit reservation
release". The closed method-specific refusal tables below include common
validation failures as well as method-specific codes. They mirror
`STREAM_REFUSALS` and `RETENTION_REFUSALS` in `session_door.rs`. The stream table
is separate because `cut_pending_handoff` stops a writer, whereas trim can wait
for the pending cut handoff to be abandoned. Errors from underlying store or
cloud calls not listed for a method surface as `unavailable`, not as new refusal codes. An
unknown method name is refused `invalid_request` before parameter validation,
with `detail.method` and `detail.service`; it is not a refusal from one of the
named methods.

An empty published cut can be released with `cut.release {cutId}` on any member
machine. After the plane-version probe, a member with no local cut row, recorded
release outcome or confirmed container commit listing the cut reads and verifies
the published manifest, then returns
`{"outcome":"published","reservationDropped":false}` without writing local or
cloud state. An empty cut names no containers and therefore reserves nothing;
there is no reservation-dropping fold to wait for. Local serving conditions are
checked first, so ordinary releases make no extra cloud request and keep their
existing replies. A nonempty manifest, or an unpublished, aborted or unknown cut,
still refuses `cut_release_unknown` on a member holding nothing; a cloud read or
verification failure is retryable `unavailable`.

### Stream method refusals

`Retry` means the unchanged request may succeed after the stated condition
clears. `Stop` means stop that request or writer as directed, rather than
retrying unchanged while the condition holds. Extra refusal fields such as
`expectedOffset`, `streamEnd`, `floor`, `cap`, `cutId` and lease `state` are
carried in the protocol error's `detail` object.

| code | methods | meaning | next |
| --- | --- | --- | --- |
| `invalid_request` | `session.admit`, `session.cover`, `session.read`, `session.offsets` | A parameter is missing, malformed or out of range; fix `detail.field` before resending. | Stop |
| `caller_forbidden` | `session.admit`, `session.cover`, `session.read`, `session.offsets` | The caller needs a current, unscoped door binding with a daemon-attested module principal. | Stop |
| `stream_label_too_long` | `session.admit`, `session.cover`, `session.read`, `session.offsets` | The caller's module ID makes a stream label longer than 64 bytes; use a shorter module ID. | Stop |
| `unavailable` | `session.admit`, `session.cover`, `session.read`, `session.offsets` | Storage, cloud access, authentication or complete range verification failed; retry after service or verified data is available. | Retry |
| `record_too_large` | `session.admit`, `session.read` | The payload or read limit exceeds `detail.cap`; send a smaller admission or page. | Stop |
| `response_too_large` | `session.admit`, `session.cover`, `session.read`, `session.offsets` | The serialized reply exceeds `detail.cap`; the operation may have completed. Check offsets or state before a narrower request or repairing the oversized error source. | Stop |
| `offset_mismatch` | `session.admit` | The admission does not start at the current durable end; resend from `detail.expectedOffset`. | Stop |
| `lease_acquiring` | `session.admit` | Lease acquisition is ambiguous or takeover verification is pending; clears after acquisition and import finish. | Retry |
| `lease_unavailable` | `session.admit`, `session.cover`, `session.read` | Cloud work needs enrollment, a cloud target or a successful cloud exchange; retry once those are available (reads do not acquire a lease). | Retry |
| `lease_held_elsewhere` | `session.admit` | Another device holds an unexpired lease; stop this writer and use the holder or arrange a handoff. | Stop |
| `lease_not_writable` | `session.admit` | The local lease is in a non-writable terminal or handoff state; stop this writer and recover on the rightful holder. | Stop |
| `container_handed_off` | `session.admit` | This device handed off the container; stop this writer and continue on the receiver. | Stop |
| `cut_pending_handoff` | `session.admit` | A cut fences admission while awaiting handoff; stop this writer. Before handoff starts, the device holding the local cut record can abandon the handoff with `cut.abort` and clear the fence. | Stop |
| `offset_out_of_range` | `session.read` | The read starts past the stream or cut end; resend at or below `detail.streamEnd`. | Stop |
| `below_floor` | `session.read` | The read starts below the committed trim floor; stop a cut-bound import because the requested bytes are no longer available through the door. For an unbound read, restart at `detail.floor` using its authenticated midstate. | Stop |
| `cut_not_published` | `session.read` | The local cut is pending, aborted or failed; use a cut with a published, verified cloud manifest. | Stop |
| `not_found` | `session.read` | The cut has no cloud manifest; stop this import and obtain a published cut. | Stop |
| `verify_failed` | `session.read` | The cut manifest fails authentication, historical roster or cutId binding checks; do not import it. | Stop |
| `cut_item_missing` | `session.read` | The verified manifest has no item for this session and caller's stream; use a cut that includes it. | Stop |

### Retention method refusals

`NoOp` means retention is disabled on this cloud; treat the call as a no-op.
`session.digest` remains a local-only call even when cloud retention is disabled.

| code | methods | meaning | next |
| --- | --- | --- | --- |
| `invalid_request` | `session.checkpoint`, `session.trim`, `cut.release`, `session.digest` | A parameter is missing, malformed or out of range; `detail.field` names it. | Stop |
| `caller_forbidden` | `session.checkpoint`, `session.trim`, `cut.release`, `session.digest` | The caller is not a daemon-attested module on an unscoped door binding (cut.release additionally admits only Entorhinal). | Stop |
| `stream_label_too_long` | `session.checkpoint`, `session.trim`, `session.digest` | The caller's module ID makes a stream label longer than 64 bytes. | Stop |
| `unavailable` | `session.checkpoint`, `session.trim`, `cut.release`, `session.digest` | Local storage failed, or, for cloud-backed retention methods, the cloud is unreachable and nothing local proves the retention plane is enabled. For `cut.release`, a cloud receipt write or manifest read/verification failed. | Retry |
| `offset_out_of_range` | `session.digest` | The requested end exceeds the durable end; `detail.streamEnd` names it. | Stop |
| `below_floor` | `session.digest` | The requested end precedes the committed trim floor; `detail.floor` names it. | Stop |
| `digest_unindexed` | `session.digest` | No running-hash index row ends at the requested end, or its hash chain is unknown; verification is impossible. | Stop |
| `plane_version_unsupported` | `session.checkpoint`, `session.trim`, `cut.release` | The cloud plane version is below the one that enables retention; the operator has not switched it on. | NoOp |
| `checkpoint_invalid_offsets` | `session.checkpoint` | `start` is not a record start or `end` not a record end of the caller's stream, `start >= end`, `end` is above the durable end, or `start` is below the committed floor. | Stop |
| `checkpoint_unindexed` | `session.checkpoint` | No record index row (or signed floor) ends exactly at a nonzero `start`, so the SHA-256 state there is unknown; declare a later checkpoint. | Stop |
| `trim_checkpoint_unknown` | `session.trim` | `floor` is not the `start` of a checkpoint declared on this device; declare it with session.checkpoint first (declarations do not move with the session). | Stop |
| `trim_cut_reserved` | `session.trim` | An unreleased cut names this container, whatever its end offset; clears once the device holding the cut releases it with `cut.release`. | Retry |
| `trim_checkpoint_uncovered` | `session.trim` | The checkpoint's `end` is above `cloudOffset`; clears once session.cover reports a `cloudOffset` at or above it. | Retry |
| `cut_pending_handoff` | `session.trim` | A cut of this container awaits handoff; before handoff starts, the device holding the local cut record can abandon the handoff with `cut.abort` and clear the fence. | Retry |
| `container_handed_off` | `session.trim` | This device handed the container to another device; trim on the new holder. | Stop |
| `lease_not_active` | `session.trim`, `cut.release` | `session.trim`: This device's lease for the container is not Active; retry once it becomes Active or call the current lease holder. `cut.release`: A confirmed container commit lists the cut, but this device has no Active lease for any such container, no local cut record and no recorded `cut.release` outcome; reacquire an Active lease or call a device holding the Active lease or the local cut record. | Retry |
| `trim_unavailable_legacy` | `session.trim` | The confirmed head does not carry this stream in a retention-aware commit; can clear after a later fold, but a session whose history predates the record index stays untrimmable. | Retry |
| `cut_release_unknown` | `cut.release` | This device has no local cut record, no recorded `cut.release` outcome and no locally confirmed container commit listing the cut, and the cloud has no verified empty published manifest for it; call a device holding the local cut record or the Active lease of a container whose confirmed commit lists the cut. | Stop |

### Per-record index

Every path that appends a session WAL record writes that record's row in
`session_record_index` in the same store transaction as the append: operator
and door admission, and takeover verification. ESC1 takeover uses
`append_session_wal`; ESC2 import inserts at the original visited cloud seq,
accepting gaps instead of renumbering. A row holds the WAL
sequence number, the stream, the record's byte range
`[start_offset, end_offset)`, and the stream's SHA-256 running state at the
record's end: the 32-byte chaining value and the unprocessed tail (fewer than
64 bytes). The running state is carried forward from the stream's previous row,
so the hashed byte count equals `end_offset`. A stream is indexed only from
offset 0 or its authenticated floor: a record that does not continue the
stream's last indexed end gets no row, so an untrimmed stream whose earlier
records predate the index has an unknown digest rather than a wrong one.
Ordinary uploaded-WAL pruning preserves index rows; retention-specific pruning
below the committed floor waits for settlement and re-attestation.

Two readers rely on the index instead of payload bytes. `cloudOffset` is the
largest indexed `end_offset` of the caller's stream among rows whose sequence
is at most the `last_seq` of the token this device has confirmed, and `0` when
no such row or floor row exists; it never infers coverage from pruned payloads
or another stream. `cut.seal` finishes each item's SHA-256 prefix digest from
the indexed or floor row ending at that item's `endOffset`, and publish coverage
compares the confirmed token's `last_seq` with that row's sequence, so sealing
reads no WAL payload and fetches no cloud object. When no row ends exactly at
an item's `endOffset` (for example, a stream whose earlier records predate the
index), the seal refuses that item `cut_item_unknown` rather than guessing a
digest.

Synthetic floor rows live separately from `session_record_index`, keyed by
`(session_ref, stream)`, with `{floor, sha_chaining, sha_tail}`. They are written
from the signed commit with the confirmed-state mirror, before takeover imports
retained records and when the compacting holder settles. A floor row counts as
covered and supplies the digest at the floor; seal and digest lookup refuse
ends below it. It is authoritative even on a returning holder: ignore ordinary
rows ending at or below the floor, including a conflicting row ending exactly
there, and always chain a record beginning at the floor from the floor row.
The pruning path never removes floor rows.

Cloud durability is a separate position from the locally fsynced watermark.
The checkpoint's `last_seq` advances only through uploaded records, including
when batch-floor backpressure interrupts a backlog. An admission containing a
new record cannot report that record already covered by the preceding token.
Unknown cloud observations never prove durability.

## Checkpoints, folds, and bounded roots

Here "checkpoint" in the writer's upload state means a confirmed cloud
position. A participant's `session.checkpoint` declaration is a separate,
device-local assertion about how that participant rebuilds its own stream.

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

## Plane-3 retention formats and replay

### Plane-3 activation

The ordinary cloud preflight still requires plane version 2. Retention has a
separate **worker-wide plane version 3** gate: no ESC2 commit or ESI2 leaf may
be written and `session.checkpoint`, `session.trim` and `cut.release` refuse
`plane_version_unsupported` until the version switch is set to 3. Entorhinal
treats that release refusal as a no-op, not a failed move. Reader support can
therefore ship before the operator enables new writers.

The deployment switch is `ENGRAM_CLOUD_PLANE_VERSION=3` on the Worker. An unset
binding or `"2"` serves plane 2; `"3"` serves plane 3, and any other value fails
closed with `invalid_cloud_plane_version`. `/health` advertises that version.
The module probes it before retention calls; if the cloud is unreachable, an
existing retention-aware confirmed mirror is local proof of plane 3, but a
reported version below 3 always refuses. Without either proof the call returns
`unavailable`. Do not confuse the retention refusal
`plane_version_unsupported` with the ordinary upload preflight's
`CloudPlaneVersionMismatch` / `cloud_plane_version_mismatch` contract above.

The operator may raise the plane only after confirming both:

1. Every roster device runs a binary that reads ESC2 and ESI2.
2. No cut sealed at plane 2 belongs to an unfinished move; Entorhinal reports
   no open move.

These are operator preconditions, not facts engram can check. Raising the plane
is the explicit release declaration for every plane-2 cut no longer Pending.
Those old Published rows must not enter the first ESC2 reservation table;
Pending cuts still reserve. An older binary encountering ESC2 fails closed at
decode. Plane 3 permits retention; it does not make a legacy or incomplete
stream index trimmable, nor does it make an offset-0 importer checkpoint-aware.

### ESC2 commits and ESI2 indexes

ESC1 remains readable and contains no per-stream retention data. ESC2 adds a
signed stream table, capped at **32**, of `{label, floor, sha_chaining,
sha_tail, end}`. The chaining value and tail are the SHA-256 state after
`[0, floor)`; `end` is the authenticated stream end at `folded_seq`. Slots are
append-only and stable for the session's life: a new stream gets the next
slot, never a label-sorted insertion. Entries are never removed or reordered.
ESC2 also signs the container's `{cutId}` reservation table, capped at **16**.

The first ESC2 fold requires every stream in `session_stream_offsets`, even
streams predating the record index, to have an index chain complete from 0 to
its durable end. For that fold each signed end comes from the latest indexed
row at `seq <= folded_seq` (0 if none), not the current durable end. Initial
floors are 0 with empty midstates. An incomplete chain, over 32 streams or
over 16 reserving cuts keeps the fold ESC1 and trim unavailable. Later folds
derive signed ends from the previous table and their own records. Adding a
33rd stream to ESC2 refuses `stream_table_full` in the append transaction;
seal refuses `cut_reservations_full` before making a 17th reservation.

ESI2 slab entries extend `{kind, ObjRef}` with `{first_seq, last_seq, ranges}`,
where each range is `(stream_slot, start, end)` and each stream occurs at most
once. An ESC2 fold writes ESI2 leaves; an ESC1 fold writes ESI1 leaves. ESC2
may still reference old ESI1 leaves or summary-less slab entries. HeaderArchive
entries keep their position and order; compaction must not reduce a leaf to
Slab entries alone.

### Original sequence identities

Local admission still allocates dense session-wide WAL seqs. Compaction never
renumbers retained records or lowers `last_seq`. For ESC2 replay:

- A summarized closed entry supplies its original `first_seq` and `last_seq`;
  its decoded count must be `last_seq - first_seq + 1`.
- A summary-less entry continues densely from the previous visited seq. A gap
  is legal only before an explicit `first_seq` or before the open slab. Dropping
  an entry therefore requires a summary on the next kept closed entry, writing
  one in-plan if necessary.
- The open slab starts at `retention_floor` and ends at `folded_seq`; tails
  begin at `folded_seq + 1`. The last visited seq must equal `token.last_seq`.
  The incremental-fold record count check remains unchanged.

Each stream is contiguous from its signed floor through its signed end. Kept
mixed or unverified slabs may still contain records ending at or below the
floor with holes between them: those records are exempt from contiguity and
are not passed to read callbacks or indexed by takeover. Any record straddling
its floor fails replay. Missing kept slabs, an omitted stream or a truncated
suffix fail authentication/replay; per-stream signed-end checks remain required
even when the session-wide last seq matches.

Takeover imports at original visited seqs, with byte-for-byte comparison for
already held seqs, writes the signed floor rows, and installs the confirmed
stream/reservation mirror before making the lease Active. It ignores stale
prefix index rows on a returning holder. Imported records above the floor
chain from the authenticated floor row, not an old local midstate. Both fresh
and returning holders can seal at the floor or retained end and report coverage
there without possessing the removed prefix.

## Compaction plans and publication fencing

A reserving cut is any local Pending row (either locality) or any reservation
in the confirmed mirror, minus the persisted released set. A Published row
alone never reserves: its reservation had to land before publication, and
release must survive a move back to its sealer. Omitting a previously mirrored
cut records its release outcome; omitting a cut the mirror never listed does
not release a newly sealed Pending cut. All trim decisions use that mirror,
including offline immediately after takeover. There is no offset exemption
for a reservation.

Compaction is a separate persisted `WriterFoldPlan` kind. Its immutable payload
includes the floors/midstates it signs, dropped entries, new summaries and
verified-byte evidence, so resume publishes identical bytes. In one fenced
transaction planning rechecks reservations, lease, handoff and checkpoint
conditions and inserts both the journal publication and the plan row. A
continuation signing no new floor rechecks reservation/lease/handoff fences,
not device-local checkpoint declarations. Seal cancels only unplanned floor
requests; while a compaction plan exists it refuses `cut_trim_in_flight`.

`cas_sent` is a durable **separate column on the plan row**, not part of the
serialized `WriterFoldPlan`: recovery finds the journal publication by
whole-plan equality. It is set in a fenced write **before** the first
`token_head_cas` transport call, including when a restart occurs before sending.
On a failed resume recheck:

- Before `cas_sent`, discard the plan and journal without sending.
- After `cas_sent`, while the original lease is still held, an absent header
  does not prove a delayed CAS cannot land. Neither resend nor discard; keep
  seal fenced until reconciliation finds the header (complete) or a different
  header at seq >= `token_seq` that supersedes its `expected_seq` (discard).
- Once term, holder, expiry or account generation proves the lease no longer
  held, discard plan and journal. The Session DO accepts an exact committed
  replay before other checks and refuses an uncommitted stale-lease request.
- `header_interval_requires_fold` discards even a sent plan: that refusal
  proves the unchanged expected head, and shrinking the interval requires a
  fold that supersedes the delayed CAS.

### Bounded closed-history sweep

Compaction never rewrites the open slab, open leaf or tails and never repacks
records. It drops only whole closed slabs whose summaries show **every**
stream range below the floor signed by that plan, or whose authenticated bytes
were downloaded and decoded in that plan to prove the same. An untrimmed
stream in a mixed slab prevents a drop. Unverified ESI1 entries remain
reachable. Changed leaves and their supers are rewritten; unchanged indexes
are carried by reference. Empty leaves and then empty supers are removed,
never declared with zero children. Every top-level index in the resulting
commit, including every fresh super, must appear in CAS `index_ids`; the client
checks closure completeness because the cloud cannot interpret encrypted ranges.

A step rewrites at most `MAX_COMPACTION_LEAVES = 4` leaves under one super and
downloads at most `MAX_COMPACTION_VERIFY_BYTES = 192 MiB` of legacy slabs. The
persisted cursor is the **first seq of the first undecided closed entry**, not
a leaf position. It resets to 1 for a raised floor and on takeover when any
signed floor is positive. Decided summary-less entries receive ESI2 summaries
whether kept or dropped, so later steps locate the cursor without downloading
those slabs again. Reaching the byte budget midway through a leaf leaves the
cursor at the next entry. Discard leaves it unchanged. Successful compaction
advances it atomically with completion; a no-drop, already-summarized step can
advance it in a fenced write without CAS. Clear it only when the sweep ends.

Compaction carries no fold marker and is planned only below
`HEADER_INTERVAL_LIMIT = 64`. Completing a step increments persisted
`barrier_count` rather than resetting it: ordinary folds take precedence and
archive the interval even with no new appends, then idle steps resume. The
30-second scheduler drives idle lease holders, so one trim request can sweep
the entire closed history across many steps, and takeover needs no new local
checkpoint declaration to finish it. Compaction is not subject to ordinary
fold index-object caps; claim-batch and protected-union caps still apply.

Completing a compaction CAS does **not** prune local WAL or index rows. Local
pruning below committed floors waits until that head is settled and roots are
re-attested, preserving all WAL/fallback bytes needed by root rebuild. Floor
rows remain. Dropped cloud objects use existing root reclamation and the
seven-day grace; trim adds no cloud delete route or early refund.

## Backup publication isolation

Backup generation claims and closure pages refuse any object with session
provenance with HTTP `409 {"code":"publication_session_object"}`, including
exact-Live reuse. Slab is a valid backup object type, but session slabs belong
to session reclamation and must never be named by a backup generation. A
refused closure page aborts the staged publication, like other closure admission
failures; a refused claim batch changes no reservation or object accounting.
