# Session Writer Contract

This file defines the session writer on [Cloud Plane v3](CLOUD_PLANE_V3.md). The Rust enum, HTTP decoder, and writer scenarios must change together. The participant methods, door refusals, byte limits and opt-in retention rule remain unchanged.

The session `plane_version` is a data-format version, not the cloud bookkeeping
version: 2 is the ordinary-fold format and 3 is the retention format used by
checkpoints, trims and compaction. Plane-2 folds remain valid on Cloud Plane v3.

The cloud authority is the account Durable Object (DO). The writer publishes
from its local write-ahead log (WAL) with compare-and-swap (CAS) updates.

## Closed `UploadError` set

`engram-module/src/session/writer.rs` defines exactly these variants:

```rust
pub enum UploadError {
    BatchFloor { retry_after_do_ms: u64 },
    DeviceLeaseNotActive,
    DeviceLeaseOtherInstance,
    ContainerNotBound,
    TakenOver,
    ContainerHandedOff,
    ObjectExists,
    ObjectBeingDeleted,
    ClaimExpired,
    SetDigestMismatch,
    ClosureDigestMismatch,
    AdditionWithoutClaim,
    ClaimBatchConflict,
    TooManyOpenClaims,
    StaleControlHead,
    StaleAccountGeneration,
    IndexExpired,
    InvalidInput(String),
    CloudPlaneVersionMismatch,
    StorageCeiling,
    CreditExhausted(credit::Exhausted),
    SteppedAside,
    BackupWipePending,
    Rejected(String),
}
```

`SteppedAside` is no answer of the cloud: the pass stopped itself because
[uploads wait](#session-uploads-that-wait).

`Rejected(String)` carries transport failures, malformed error responses and
codes without a typed writer variant. It never consumes a pending tail claim.
A known code under the wrong HTTP status also becomes `Rejected`; status alone
is not enough to identify a refusal. The decoder and
`documented_upload_refusal_pairs_match_the_decoder` pin these typed pairs.

`ObjectExists`, `ObjectBeingDeleted` and `ClaimExpired` retire refused tail
claims. Persist the advanced `claim_seq` before clearing a pending row, then
mint a fresh random object id from the retained WAL. Never retry these refusals
with the same tail id. `InvalidInput` and the four digest/claim-consistency
variants are writer defects, not retry hints.
`CloudPlaneVersionMismatch` stops the attempt until the deployment is upgraded;
it does not consume the claim. `StorageCeiling` admits nothing and preserves the
claim until the account's fixed storage safety ceiling is raised or space is
reclaimed. When recovery replaces a candidate, it still retains the WAL;
preserving bytes is not permission to write under an inactive or foreign binding.

## Status, writer action and door mapping

An error body is JSON with a required string `code`. These are the typed
status/body pairs. The door column describes `session.admit` when a refusal
prevents admission; a successfully recovered writer operation returns normally.
The method-specific refusal tables remain authoritative: `session.cover` does
not expose admission-only lease codes, and internal codes not listed for a
stream method become `unavailable`. Operator errors may retain a more specific
internal code, such as `storage_ceiling_exceeded` or `batch_floor`.

| HTTP | body `code` | `UploadError` | writer action | door code if surfaced |
|---|---|---|---|---|
| `429` | `batch_floor` with positive integer `retryAfterDoMs` | `BatchFloor { retry_after_do_ms }` | Preserve the pending claim and persist a retry deadline across restart; wait at most 30 seconds before re-observing. A successful retry resets the debounce to 250 ms. | `unavailable` |
| `409` | `device_lease_not_active` | `DeviceLeaseNotActive` | Acquire the device lease and bind the container in its current term before any local write. | `lease_acquiring` |
| `409` | `device_lease_other_instance` | `DeviceLeaseOtherInstance` | Wait for the other daemon instance's lease to lapse, then acquire and bind. A restart within the five-minute device lease does not authorize two instances. | `lease_acquiring` |
| `409` | `container_not_bound` | `ContainerNotBound` | Complete `container_bind` before admitting bytes or claiming/CASing; claim and CAS never create a container. A bind in progress also answers `lease_acquiring`. | `lease_acquiring` |
| `409` | `taken_over` | `TakenOver` | Verify the takeover (read the container's cloud head and history and check they extend what this device holds) before making the local lease writable; if another device holds the container, stop this writer and use that holder or arrange handoff. | `lease_held_elsewhere` |
| `409` | `container_handed_off` | `ContainerHandedOff` | Keep the container non-writable here and continue on the receiver. | `container_handed_off` |
| `409` | `object_exists` | `ObjectExists` | Consume the refused pending claim, mint a fresh id and claim again; replan uncommitted fold objects when necessary. Never retry the same id. | `unavailable` |
| `409` | `object_being_deleted` | `ObjectBeingDeleted` | Consume the refused pending claim, mint a fresh id and claim again. Do not wait for deletion and reuse the condemned id. | `unavailable` |
| `409` | `claim_expired` | `ClaimExpired` | Retire the expired tail claim and claim fresh tail ids from retained WAL. Re-mint a checkpoint token if its PUT expires before CAS. Reconcile an expired CAS publication against the head before preparing fresh claims. | `unavailable` |
| `409` | `set_digest_mismatch` | `SetDigestMismatch` | Log a writer defect, persist the writer stop and keep all local data; no automatic retry. | `unavailable` |
| `409` | `closure_digest_mismatch` | `ClosureDigestMismatch` | Log a writer defect, persist the writer stop and keep all local data; no automatic retry. | `unavailable` |
| `409` | `addition_without_claim` | `AdditionWithoutClaim` | Log a writer defect, persist the writer stop and keep all local data; no automatic retry. | `unavailable` |
| `409` | `claim_batch_conflict` | `ClaimBatchConflict` | Log a writer defect, persist the writer stop and keep all local data; no automatic retry. | `unavailable` |
| `409` | `too_many_open_claims` | `TooManyOpenClaims` | The session writer has hit the account-wide limit of 64 open or resolving claim batches. The separate limit of 32 applies only to batches for one backup publication. Preserve pending claims and records and retry on the writer's next pass. A slot frees when another batch's objects are committed (by a publish commit or a session CAS), or when an expired batch finishes resolving; a session claim batch expires 15 minutes after it is issued. A preserved claim that expired meanwhile is answered `claim_expired` and handled as in that row. | `unavailable` |
| `409` | `stale_control_head` | `StaleControlHead` | Verify current account context and reconcile the refused CAS against the cloud head before preparing a fresh token. | `unavailable` |
| `409` | `stale_account_generation` | `StaleAccountGeneration` | Verify current account context and reconcile the refused CAS against the cloud head before re-minting the token with the current generation. | `unavailable` |
| `409` | `index_expired` | `IndexExpired` | An unfinished index declaration is missing. Retire the unsent publication and replan with fresh object ids from retained input. | `unavailable` |
| `400` | `invalid_input` | `InvalidInput(String)` | A rejected CAS is a writer defect, including a wrong predecessor header hash or overflowing the header interval. Persist the writer stop and retain all local data. | `unavailable` |
| `426` | `cloud_plane_version_mismatch` | `CloudPlaneVersionMismatch` | Stop the attempt without advancing `claim_seq`; upgrade the deployment before retrying. This is not the retention opt-in refusal. | `unavailable` |
| `409` | `storage_ceiling_exceeded` or `quota_exceeded` | `StorageCeiling` | Preserve the pending claim; retry only after the account's storage safety ceiling permits it. | `unavailable` |
| `409` | `backup_wipe_required` or `backup_wipe_in_progress` | `BackupWipePending` | Keep the local WAL and wait for the operator-confirmed backup wipe to finish before resuming uploads. | `unavailable` |
| any other status/body pair | unknown, malformed, or wrong-status code | `Rejected(String)` | Preserve immutable pending state across retry/restart; reconcile an ambiguous CAS from the cloud head before changing its candidate. No terminal consumption is inferred from an unknown code. | `unavailable` |

A `429` `batch_floor` without a positive unsigned integer `retryAfterDoMs` is
malformed and becomes `Rejected`; the writer never guesses a delay. The
`quota_exceeded` spelling is a decoder alias, not an additional enum variant.
Local `lease_not_writable` remains the refusal for a non-writable terminal lease
state; the v3 wire vocabulary adds no new participant-door refusal.

If Backup and Restore cannot open its damaged local database, session-door and
`cut.*` methods still refuse with `unavailable`. The wire error has
`detail.cause: "store_damaged"` for diagnosis, not a new refusal code: installed
chat modules treat an unknown refusal as final and would stop saving until they
restart. Management operations can use the separate `store_damaged` code.

### Other v3 operation refusals

The closed v3 operation vocabulary in `engram-core/src/cloud/v3/refusal.rs`
also contains the following codes. They do not add `UploadError` variants.
Except for the explicit head-conflict reconciliation, they reach the writer as
`Rejected` with no typed automatic recovery; pending bytes and claims remain
intact. Their source operation must be repaired rather than treating them as an
instruction to consume a claim. All surface as `unavailable` at a stream door.
This includes refusals intended for backup or retention operations, not normally
issued to a session writer.

| HTTP | v3 refusal | writer action | door code |
|---|---|---|---|
| `409` | `head_conflict` | Read the authenticated container head. Confirm an exact accepted candidate, or prepare a fresh token against the observed head without dropping local WAL. | `unavailable` |
| `500` | `set_corrupt` | Keep local data and report the cloud set failure; do not infer an accepted head or discard pending bytes. | `unavailable` |
| `403` | `receipt_invalid` | Preserve pending state and diagnose the receipt/authentication failure; no typed claim recovery. | `unavailable` |
| `400` | `reservation_too_long` | Repair the backup reservation expiry; no session claim-consumption action. | `unavailable` |
| `409` | `too_many_open_reservations` | Keep the staged backup publication and retry after settlement frees a reservation slot; no session claim-consumption action. | `unavailable` |
| `409` | `floor_rank_stale` | Reconcile the retention operation's rank; no session claim-consumption action. | `unavailable` |
| `409` | `generation_not_restorable` | Select a restorable generation for the pin operation; no session claim-consumption action. | `unavailable` |
| `400` | `too_many_sources` | Replan the backup reservation with at most 32 sources; no session claim-consumption action. | `unavailable` |
| `400` | `duplicate_source` | Remove duplicate generation keys from the backup reservation; no session claim-consumption action. | `unavailable` |
| `409` | `source_not_retained` | Replan the backup publication with an admissible source; no session claim-consumption action. | `unavailable` |
| `409` | `reuse_not_in_source` | Replan backup reuse against the selected source; no session claim-consumption action. | `unavailable` |
| `409` | `reuse_being_deleted` | Replan the backup publication without the deleting reuse id; no session claim-consumption action. | `unavailable` |
| `409` | `publish_storage_ceiling_exceeded` | Wait for the backup reservation's storage ceiling to permit publication; no typed session recovery. | `unavailable` |
| `409` | `account_purging` | Wait for the account operation to finish; no typed session recovery. | `unavailable` |

### Local writer refusals

Local upload planning can stop even though WAL admission and historical decryption remain available.

| local writer refusal | affected planning | writer action |
|---|---|---|
| `keys_out_of_date` | Tail, fold and checkpoint uploads, including replanning after a stale CAS refusal and sync | Keep local data and resume sealing only once all backup keys up to and including the epoch named by the verified control chain are installed. |

## Claims and atomic publication

Session containers, device leases, claim batches and CAS state live in the
account DO. A device lease is fenced by device, daemon `instance_id` and term;
a container binding additionally uses `bind_gen`. A successful bind is required
before local admission. Binding with expected generation 0 and an empty head is
the only way to create a new container; replay of a lost successful bind is
idempotent. A delayed release cannot release a newer binding.
The container's cut id and sender describe only a pending handoff; taking the
binding clears them without changing the head. A successful holder CAS clears
any remaining legacy handoff metadata when no handoff is pending.

`session_claim_batch` uses a durable `client_key` for idempotent retry and gives
new uploads a 15-minute claim window. The writer seals and PUTs the claimed
bytes, retains their upload receipts, and sends `session_cas` with the proposed
set, closure and digests. The account validates the binding, expected head,
claims and receipts, then commits the head, sets and claim settlement in one
transaction. There is no session DO, cross-DO settlement outbox, asynchronous
settlement acknowledgement or separate roots attestation.
The account cap of 64 active batches is shared by session and publish batches.
Both Open and Resolving batches count; their ids block overlapping claims until
settlement. Replaying an existing batch does not consume another slot. An
ordinary checkpoint seals the new tails and token first and claims them in one
batch. Folds, including the first cloud copy of a previously local history,
also claim their frozen objects and token together.
Recovery of a previously claimed tail can issue a separate claim for a fresh
token without claiming the tail again.

A lost CAS reply is not a refusal. Read `container_read` and compare the exact
candidate sequence, token object id, token digest and signed-header hash before
recording success. If it did not commit, retain the WAL and publication journal
needed for reconciliation or a fresh attempt. Claim expiry requires fresh
claims, not replay of expired receipts. The fold's planned closure becomes the
confirmed local closure only after the candidate is proven accepted. Committed
head and closure membership protect objects independently of lease expiry;
releasing or handing off a container does not delete its data. The legacy
writer sends `container_discard` for a container in which every stream was
intentionally discarded. A writer with a [more complete copy](#the-most-complete-copy-wins)
sets the old copy aside instead of discarding it.

### Cloud contract for a replacement-capable writer

A writer using the replacement protocol never sends `container_remove`. It
first verifies the exact cloud head
and checks its decrypted token has no cut reservations. It persists a fresh
attempt ID and uses `container_replace` with the exact head and bind generation.
If the Worker doesn't support replacement, keep the cloud copy; do not fall
back to deletion. While replacement is unfinished only that device sees the
new copy. Ordinary uploads can advance it, but it does not count as a backup
until the writer has read it back without local caches and confirmed it with
`container_replaced` using the same attempt ID and the exact new head. Other
devices read the complete old copy. An authorized take or daily expiry after
14 idle days can return that copy while a writer is offline; a returned head has
a higher bind generation and does not inherit the unfinished writer's authority.
After a restart, read with `with_replacement: true`. Only the replacing device
gets `replacement_attempt`, and only while a copy remains set aside. To
recover a lost start or confirmation reply, send the same operation, attempt
ID and expected head for that session, with the current live lease. The term,
instance and bind generation can change. A replayed start's reply is historical:
read again for the current head and generation before writing. Receipt replay
is retained while replacement is open; after it closes, receipts older than 30
days may be removed by daily cleanup. Both copies count toward quota.

If the copy doesn't pass that check, don't confirm it. Start again with
`container_replace`, a new attempt ID and `previous_attempt`; the old copy stays
set aside meanwhile.

Use `container_discard` only if the chat was intentionally emptied. Pass a
fresh attempt ID for a committed head, or the open replacement's attempt ID to
discard a still-empty unfinished head and its set-aside copy. A plain empty
binding has nothing to discard. Discarding an absent container succeeds and
leaves no receipt. If a repeat is refused by the head or binding fence, reread
to see which container is now there; do not retry deletion against a newer
head that was not intentionally emptied. A writer may attach up to 4 KiB of
opaque `note` bytes to a CAS; readers must opt in with `with_note`, and a later
head without a note carries no proof from an earlier head.

## Durable pending claim

Before the first `session_claim_batch`, the writer durably installs one
immutable value:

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

Ambiguous PUT and local upload-completion retries reuse all nine fields
byte-for-byte. Frames made durable after installation wait for the next claim.
A changed account generation or key epoch invalidates the pending attempt
locally: advance and persist `claim_seq`, clear that attempt and report
`ClaimExpired` before allocating a fresh id. Never reseal changed bytes under an
old object id. Successful upload completion durably stores the plaintext/wire
bindings and receipt before clearing pending state; token replacement is a
separate step.

A checkpoint journals the sealed token and exact tail bindings before claiming
them together. It saves the batch grants before the first PUT and saves each
upload receipt separately, so a failed PUT does not repeat one already proven.
The compare-and-swap intent becomes visible in the same store transaction as
all of its upload receipts. Until then, a released writer that does not support
claiming a checkpoint's objects together sees only the retained WAL and
confirmed head and may send a new proposal with fresh IDs. Once that transaction
is durable, either writer can finish the saved CAS or identify an already-committed
head by readback.
A term change or a token PUT collision can leave the slabs valid while requiring
a replacement token. A refused whole claim or an expired batch cannot prove
either upload.

## Writer scenario matrix

S1 to S8 name the writer scenarios, not additional refusal variants. Every
variant above belongs to one row; grouped variants each require their own
assertions. A wire refusal must assert HTTP status, `code`, decoded variant and
writer/door action. Local preflight and transport failures instead assert their
local error path. The matrix describes the v3 contract, not the removed v2
`broca_harness` executable.

| scenario | variants | required schedule/assertion |
|---|---|---|
| S1 — pacing | `BatchFloor` | A positive server delay preserves the pending claim and survives restart, with a 30-second cap before re-observation; malformed delays decode to `Rejected`. |
| S2 — retryable/ceiling failure | `Rejected`, `StorageCeiling`, `TooManyOpenClaims`, `BackupWipePending`, `StaleControlHead`, `StaleAccountGeneration`, `IndexExpired` | Unknown codes, wrong statuses and transport ambiguity preserve the immutable pending claim across restart. Keep pending work while capacity or a pending backup wipe prevents publication. A stale CAS verifies the current account and cloud head before re-minting; expire an unfinished index and verify the writer replans with fresh ids. Stream-door failures remain `unavailable`. |
| S3 — acquire and bind | `DeviceLeaseNotActive`, `DeviceLeaseOtherInstance`, `ContainerNotBound` | The first admit after restart or lease lapse answers `lease_acquiring` before any local write. A missing or expired persisted deadline or a wall-clock step also refuses without appending and forces recovery on the next call. Two daemons on one device cannot both write; a lost first-bind reply retries idempotently, and claim/CAS cannot create a container. |
| S4 — ownership change | `TakenOver`, `ContainerHandedOff` | Verify that the cloud head and history extend the local history before making the writer Active. A foreign holder answers `lease_held_elsewhere`; a pending handoff answers `container_handed_off`. Old cut id and sender fields alone are not a handoff. A stale release cannot undo a newer `bind_gen`. |
| S5 — immutable-id collision | `ObjectExists`, `ObjectBeingDeleted` | Persist the consumed sequence, clear the refused pending claim and claim a fresh random id. Restart and fold recovery never reuse the refused identity or drop confirmed data. |
| S6 — expired claim | `ClaimExpired` | Claim again without replaying expired receipts. Replan a refused tail from retained WAL and re-mint a refused checkpoint token before CAS; both use fresh object ids. For an expired CAS or fold publication, first check whether the candidate became the cloud head; if not, prepare fresh claims or a fresh publication. An account generation or key epoch change retires the old claim before the writer reseals the retained WAL records. |
| S7 — format preflight | `CloudPlaneVersionMismatch` | The typed `426` mismatch stops the attempt without advancing `claim_seq` and requires an upgrade. Plane-2 ordinary folds remain valid; the separate plane-3 retention opt-in and its no-op refusal remain unchanged. |
| S8 — writer defects | `SetDigestMismatch`, `ClosureDigestMismatch`, `AdditionWithoutClaim`, `ClaimBatchConflict`, `InvalidInput` | Each defect persists the session's stopped/degraded state, retains all local data, answers `unavailable` and does not retry automatically. The digest and claim defects are `409`; `invalid_input` is `400`. |

Current coverage includes the typed-contract and pending-claim tests in
`session::writer::tests`,
`session_v3_f1_refusals_reach_door_codes_and_writer_defects_stop`, and the v3
session/claim/fold integration tests. The matrix is a contract inventory, not a
claim that one harness test alone exercises every wire and scheduling path.

## Focused verification

Run the typed-contract and writer-state checks without a full daemon suite:

```text
cargo test --locked -p engram-module --bin ck-engram -- session::writer::tests
cargo test --locked -p engram-module --bin ck-engram -- session_v3_f1_refusals_reach_door_codes_and_writer_defects_stop
```

The participant-door and real-Worker session tests remain the behavioral gate
for unchanged admission, cover, read and cut-bound replay. Install the local
Worker runtime and use the shared per-job build cache when running those tests,
as required by the repository worker guide.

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
If omitted, the append transaction chooses the current end.
A record is oversized when, with engram's framing, it exceeds the 3 MiB slab
plaintext ceiling (which leaves room under the 4 MiB sealed-wire cap); it is
refused before claim allocation or network I/O. A `stream` label beginning with
`reserved:` is refused `invalid_request`, naming the label; nothing is appended
and the stream's end is unchanged. The operator surface keeps its own labels
(`host`, `mc`) for this contract's tests.

The operator and participant surfaces check the same conditions when appending a
record. The append transaction checks whether a session move blocks writes and,
for an enrolled writer, checks the lease state, persisted renewal deadline and
live device grant. A move still awaiting handoff or receiver acceptance refuses
with `cut_pending_handoff`. A lapsed deadline or a lease awaiting takeover
verification refuses with `lease_acquiring`. These refusals append nothing and
do not advance the stream end. A call without `walBytes` remains a writer poll.

The operator surface's `session.read` reads the authenticated cloud copy, not
local admission state. It returns ordered `{stream, offset, walBytes}` records
and `durableOffsets`. An optional `stream` filter narrows only `records`, not
the offset map. Takeover verifies the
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
so each caller reads and writes only its own stream in a container. The only
cross-module retention call is `cut.discard_waiting`, described below. A label
longer than 64 bytes is refused `stream_label_too_long` (`cap: 64`) before any
row is written. Door refusals carry their extra fields in the error's `detail`.
A body that cannot be decoded into a request envelope is refused
`caller_forbidden`; the door has no method or parameters to validate in it.
Every `invalid_request` says why: a missing or malformed parameter names it as
`detail.field` (for example `{"field":"cutId"}`; a bad cut item adds its
`index`, as in `{"field":"items.stream","index":0}`), and a method the door does
not serve is named with the service as `{"method":"<name>","service":"session-door"}`,
before any parameter is read. The error's `message` repeats the reason in prose.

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
is appended. If there is no local history but the conversation is free and has
cloud history, an admission above zero queues lease acquisition and history
verification instead of reporting a zero end. Retry `lease_acquiring`; once the
history is local the ordinary offset check applies. `session.offsets` still
reads only local offsets and does not start or wait for cloud work.
After the route binding and session ID are checked, malformed admission fields
and an oversized payload are refused before checking whether the session is
verifying history. A valid admission can still get `lease_acquiring` during
verification.

The door chooses writer authority from `enrollment_checked()` at admission.
No enrollment, or an enrollment marked `cloud_purged`, means local authority:
the admit writes the same WAL, record index and running SHA-256, and records
local authority for the container in the same transaction. It needs no device
lease, keystore key or cloud call. An unreadable enrollment is not the same as
no enrollment: the admit refuses `unavailable` (Retry). Cut fences, handoff
latches and the offset check still apply under local authority.
An admit racing an enrollment change either saves the record before the change
or checks the new authority; retry an `unavailable` refusal after the change.

On an `Active` or `Uncertain` lease an admit never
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

Cloud-backed admission requires a persisted renewal deadline strictly later
than the current wall time, both before and inside the WAL append
transaction. It also invalidates the in-process grant when wall-clock and
monotonic elapsed time since the grant differ by more than five seconds in
either direction. Both failures answer `lease_acquiring` and append nothing;
an in-transaction refusal rolls back the append. The next call starts lease
recovery, which re-verifies with the Worker before admitting. The refusal
does not persist a new flag or set `restart_resume`.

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

A session whose lease lapsed with nothing to upload can also be released. The
writer waits until it has been locally quiet for the idle window, then attempts
at most one such non-forced recovery a minute, starting with the most recently
used eligible session. A live foreign holder keeps the lease. Once the history
is verified, the normal idle-release checks still apply; admitting another
record restarts the quiet window. The writer does not start these idle
recoveries while uploads wait for pause, credit or metering.

If the reply to an idle release is unclear, admission answers `lease_acquiring`
and wakes the scheduler to reconcile the release without waiting for its usual
backoff. A real handoff continues to refuse `lease_not_writable`.

A session whose signed cloud history fails its check is parked: a record was
signed by a computer that wasn't in the account at that point, or the records
contradict each other. A record stays good after its computer was removed from
the account later. The daemon checks a parked session again by itself, once
after each start and once whenever the account's history has grown. While that
check is due, an admit answers `lease_acquiring`; after it has failed,
`lease_not_writable` with `detail.state: "Parked"`. A read that fails, or an
account history that this computer couldn't read yet, parks nothing.

The next admit, or another operation that needs the writer, acquires normally
without force. If the session already has a cloud head, acquisition can answer
`lease_acquiring` while the scheduler verifies and imports that head; retry
with the current stream offset after verification. A live foreign holder is
still refused `lease_held_elsewhere`. The new term fences publications from
the released term, so releasing an idle stream never permits two writers to
interleave. Sealing a cut remains local; its background coverage acquires the
lease when necessary.

Door `session.cover {sessionRef}` returns `{durableOffset, cloudOffset,
cloudBackup}` for the caller's stream. When enrolled it flushes and waits: it
drives one writer pass for the session, queuing behind any pass already holding
the upload lane. Its latency is cloud upload time, which can exceed a minute
for a large backlog. The pass it drives continues from what the earlier pass
uploaded and does not upload those records again. An unknown session returns
both offsets at zero with no cloud call.

While [session uploads wait](#session-uploads-that-wait), `session.cover` runs no pass, waits for
nothing and refuses nothing for that reason: it returns the coverage reached so
far, so `cloudOffset` can be below `durableOffset`. Modules call it by
themselves, so it follows the same rule as the periodic upload. A pass that it
drives stops, and answers the same way, when that rule begins to hold.

Door `session.offsets {sessionRef}` returns the same fields without running the
writer or taking the upload lane, so it answers at once while an upload of the
session is in flight. `cloudOffset` is the coverage this device has confirmed so
far: the larger of the container's saved end and the end in an acknowledged
chat journal. Neither a local-only floor nor an upload awaiting the journal
append reply is cloud coverage. After a restart a persisted note counts again
only once the cloud names that same tail. Use `session.cover` when the caller
must wait for a container save; during an upload hold it returns what is
already backed up, which can include a journal without a new container save.

`cloudOffset` can go back to zero. When another device of the account wipes the
cloud backups, this device reports zero for every session from the moment it
reads the wipe in the signed control history until it has compared its records
with the emptied cloud. After that, only the sessions the wipe removed stay at
zero until they are uploaded again. An active device reads the history when it
renews its token; an idle one reads it at start-up and once a day. A device that
wiped the backups itself with an older build goes through the same check once,
after its update.

`cloudBackup` is true when enrolled and false when unenrolled or purged, or when
this chat's backup is not being continued after an accept. In that case
`cloudOffset` is zero, even if an older copy is still in the backup. It is
the only way to distinguish backup being off from having uploaded nothing yet.
When backup is off, `cloudOffset` is zero and `session.cover` returns immediately
without uploading. An unreadable enrollment makes both methods refuse
`unavailable` (Retry).

Management Query `session.offsets_watch {sessionRef}` has watch delivery, while
`session.offsets` remains on session-door. Only a daemon-attested, unscoped module
caller may open the watch; operator connections and scoped callers are refused
`caller_forbidden`. As on session-door, the caller's module ID determines
`reserved:<module_id>`; request fields cannot select another stream.

Opening sends one notice whose body is `{durableOffset, cloudOffset,
cloudBackup}`. An unknown session opens with both offsets at zero and stays open.
An unreadable enrollment refuses `unavailable` (Retry). Subsequent notices
carry the current values whenever any of them changes: admission advances the
durable offset, confirmed uploads, folds and checkpoints advance cloud coverage,
and enrollment changes can flip `cloudBackup` even if the offsets stay the same.
Bursts coalesce, so retain only the newest notice, never sum notices. The watch
makes no cloud calls and does not poll.
Keep a slow `session.offsets` read as a backstop, and reopen a lost watch.

Handing off the container or releasing it for a move ends the watch with
`container_handed_off` (Stop); continue on the receiver. An idle lease release
does not end it. The watch reports current state: a handoff undone or cleared
before the watch observes it may not end the watch. Participants must still act
on admit and read refusals, never on the watch's silence.
Unenroll, backup wipe and purge leave the watch open. A clear keeps the
`durableOffset` and reports the cleared `cloudOffset` (zero), with the current
`cloudBackup` status. The floor can rise over a prefix whose payload was already
pruned locally. Reads below that floor still refuse `below_floor`. A backup
wipe leaves this computer enrolled: engram rebinds and re-uploads its locally
held sessions to the emptied account without waiting for another admission.
This is the same whether this device or another one ran the wipe.
After any of the three, history below the local floor is gone from this computer.
A hub or archive `cut.seal` that includes such a stream refuses
`cut_history_lost`, unless the module had trimmed or discarded that part itself.
After an unenroll the cloud still has that part: once this computer is back in
the same account, its first history check lowers the floor again, and reads and
seals include the part as before. A wipe or a purge deletes it for good.

Door `session.digest {sessionRef, end?}` returns
`{end, digest, floor, midstate: {chaining, tail}}` for the daemon-attested
caller's own stream. `end` defaults to the local durable end reported by
`session.offsets`. `digest` is lowercase hex SHA-256 of the original stream
bytes `[0, end)`, taken from the running-hash index row ending exactly there,
not computed by reading payloads. At a nonzero `end == floor`, the authenticated
running state at the signed floor supplies the digest even after prefix index
rows have been pruned. `floor` is the local read floor (which may not yet be
confirmed in the cloud), and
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
it. The receiver reads the imported cut locally. On the receiver a stream
that has not been imported refuses `cut_import_pending`
while takeover can still complete, or `cut_takeover_closed` after a terminal
failure. The source reads held records from its WAL and verifies any pruned
records it reads from its confirmed cloud history against the local index.
History unavailable in both places refuses `cut_range_not_local`; temporary
cloud failures refuse `unavailable`, cloud history that failed its signature
check refuses `cut_history_untrusted`, and a record that disagrees with the
index refuses `cut_digest_mismatch`. If the local source or receiver aborted or
released the cut, the read refuses `cut_takeover_closed`. This also applies to
archive restore receivers.

An unknown cut ID or a source cut that is not yet sealed and recorded refuses
`cut_not_published`, not `not_found`. The caller sets its own retry budget. A
readable cut without an item for the caller's stream refuses `cut_item_missing`.
On every cut-bound reply, `digest` is the lowercase hex encoding of the 32-byte
SHA-256 digest of the caller's original stream bytes `[0, streamEnd)`, taken
from the frozen cut item, never recomputed from the bytes in the reply.
`floor` is the cut's retained floor. `midstate` is the SHA-256
running state after `[0, floor)`: `chaining` is the lowercase hex encoding of
the 32-byte chaining value (eight big-endian 32-bit words), and `tail` is the
lowercase hex encoding of the unprocessed bytes after the last full 64-byte
block (fewer than 64 bytes). A cut can have a nonzero floor even for an
untrimmed stream if the cut was shortened. At floor `0`, `midstate` is the fresh
SHA-256 state (the initial chaining value and an empty `tail`). These fields are
present even on empty cut-bound pages.

A restore-cut reply also carries `sourceCutId`, the 32-digit lowercase hex ID
from the verified archive header. It is not the fresh restore `cutId` sent in
the request. Hub-cut replies do not carry `sourceCutId`.

An importer must read pages contiguously from `floor` to `streamEnd`, using the
same `cutId` and each reply's `endOffset` as the next `fromOffset`. Check the
page offsets and decoded byte lengths, and keep `streamEnd`, `digest`, `floor`
and `midstate` consistent across pages. Resume SHA-256 from `midstate`
with an already-hashed byte count of `floor`, feed the decoded bytes in order,
and finalize at `streamEnd`. Compare the resulting digest with `digest` before
accepting the stream, including when `floor == streamEnd` and no bytes remain.

While the cut remains unreleased, its reservation makes trim on the container
refuse `trim_cut_reserved`. A cut-bound read below the cut's floor refuses
`below_floor`; import from the cut's floor, even if the device physically holds
older WAL records.

Unbound reads may extend the cloud prefix with local records admitted offline.
Verified slab ciphertext is cached on disk in the
module's `session-read-cache` directory, keyed by account, container and
object id, bounded at 64 MiB with least-recently-used eviction; takeover
verification clears a container's entries once it has imported them. A range
that cannot be produced in full is refused `unavailable`, never returned
partially. Reads never acquire, check or wait on a lease.

With retention enabled, an unbound read below its stream's committed floor
refuses `below_floor`, carrying `floor` in `detail`. Local reads use the
confirmed-state mirror; cloud reads take the floor and the records from one
authenticated commit snapshot, never a possibly missing or stale local mirror.
A cloud read fetches the commit, its indexes, the slabs that the signed index
places in the range, and every tail. Only a range in slabs whose index entries
carry no summary still replays the whole history.
Missing local WAL sequences contribute no bytes and do not themselves cause
an error.

Door `session.checkpoint {sessionRef, start, end}` and `session.trim
{sessionRef, floor}` are participant opt-ins on the caller's principal-named
stream. Checkpoint ranges are declared locally, not inferred or transferred by
takeover; `start` must be a record start, `end` a record end, and a nonzero
start needs an indexed digest state there (`checkpoint_unindexed` otherwise).
If the live history has a known gap, its indexed boundaries can still be used
to declare a trim inside that gap.
Checkpoint replies `{start, end}`. Repeating a declaration with the same
`start` keeps and returns the largest end declared for that start.
Trim accepts only a declared start with a cloud-covered checkpoint end and no
reserving cut anywhere in the container. Its `{requestedFloor, committedFloor}`
reply distinguishes the local request from the signed floor. See
[Checkpoints and opt-in trim](AGENT_MOVES.md#checkpoints-and-opt-in-trim) for
participant obligations. The closed method-specific refusal tables below include
common validation failures as well as method-specific codes. They mirror
`STREAM_REFUSALS`, `RETENTION_REFUSALS` and `CUT_REFUSALS` in `session_door.rs`. The stream table
is separate because `cut_pending_handoff` stops a writer, whereas trim can wait
for the fence to clear. Stream methods and retention store operations map
unclassified dependency errors to `unavailable`. An
unknown method name is refused `invalid_request` before parameter validation,
with `detail.method` and `detail.service`; it is not a refusal from one of the
named methods.

`session.discard {sessionRef}` immediately moves the caller's own stream's
local read floor to its durable end without a checkpoint. The `{floor}` reply
reports that locally recorded floor, not a cloud confirmation. An empty or
unknown stream returns floor zero; repeating a discard at the same end succeeds.
If the computer is in cloud backup but has no local history of the conversation,
it checks where the conversation lives before reporting success. A conversation
that has moved away, is on another computer, or has no cloud history returns
floor zero. If it is free and has cloud history, the writer acquires and verifies
it in the background and discard returns `lease_acquiring`. Retry to discard
from the imported end (or receive floor zero if the caller's stream is absent).
If the cloud cannot answer, discard returns `lease_acquiring`, not floor zero.
Offsets do not reset: a later `session.admit` continues at the durable end,
and the running SHA-256 chain resumes from the indexed state saved at the floor.
No other stream's floor is changed. Pinned requests and replies are in
[`contract-samples/session-discard-v1/`](contract-samples/session-discard-v1/).

`cut.discard_waiting {sessionRef, module}` is available only to
`reserved:entorhinal`. It discards the `reserved:<module>` stream left waiting
on a receiver, for example when the named module is not installed there.
`sessionRef` uses the ordinary session reference format. `module` is a module
ID, without the `reserved:` prefix; the resulting label must fit in 64 bytes.
Agents and Projects must use `session.discard` for its own stream. A malformed field,
including `module: "entorhinal"`, is `invalid_request` with `detail.field`;
an oversized label is `stream_label_too_long` with `detail.cap: 64`.

If the stream still has retained bytes, the receiver must have imported it in
an accepted or released hub move or archive restore, and the local durable end
must still equal the end from the most recent such import. If the end has since
advanced, or there is no such import, the call refuses `not_waiting` (Stop).
A stream already discarded through its durable end can be discarded again.
The call uses the same fences and `{floor}` reply as `session.discard`; in
particular, an accepted move can still reserve the stream until `cut.release`.
Pinned requests and replies are in
[`cut-discard-waiting-v1`](engram-module/contract-samples/cut-discard-waiting-v1/).

A discard without backup or on a closed handed-off source stays local. A
handed-off source respects its local hub reservations; it does not wait for
another holder to update its old signed cloud mirror. With backup, an active,
inactive, local-only or parked writer queues a cloud discard. It signs the floor in a
format-3 retention fold once it holds the lease. If the history is already
local, the call does not take a lease, wait for the cloud or probe its format
version. Replaying at the same end
repairs a missing cloud request for a prior local discard when the lease state
allows it and no cut reserves the container; it does not reset local pruning.
A new discard while lease authority is uncertain still refuses `lease_acquiring`.
Signing waits until format 3 is available. A waiting discard brings a lapsed
lease back without waiting for the idle window or the idle recovery cadence.
At startup the writer requeues older unqueued discards in backed-up sessions in
bounded batches. The local prune also runs in bounded batches and resumes after
restart.

The queued cloud discard can wait for days while another computer holds the
session. If that computer goes on with the stream, the discard loses. When this
computer takes the session over, and the verified cloud history of the stream
ends after the durable end here, the takeover forgets the discard in the
transaction that begins the import of the newer records. The stream then starts
where the signed cloud history starts, and all of it is readable here. The other
computer may have only the end of the conversation left, so signing the old
floor would delete the last copy of the rest. The discard stays in every other
case:

- The cloud has nothing newer. Records that were admitted here after the discard
  don't count, because the durable end here covers them.
- The cloud has already confirmed the discard, also if another computer has made
  a new container since then.
- The discard was never queued for the cloud. It hides the stream here and
  deletes nothing there.

A queued discard can be ahead of the cloud because some discarded records had
not uploaded. Takeover may continue if the local index proves the same running
hash at the cloud end and the unsent WAL suffix is intact. If an earlier
unqueued discard already pruned that history, takeover refuses when the proof
or the suffix is missing; it does not guess about what the cloud should delete.
Once uploaded tails cover a discard beyond the folded end, the writer folds
them without waiting for its usual fold timer, then signs the floor in
compaction. Both steps still obey the upload holds.

A `session.trim` above the discarded end stays requested. One below it was
replaced by the discard and isn't requested again. The replies of
`session.discard` don't change; a module sees the older part again in
`session.read`.

Cloud retention releases an entire payload object once every stream sharing
that object in the session has discarded or trimmed past its ranges. This
includes open slabs. Mixed slabs with a live range are never rewritten to
remove a discarded stream; required header archives remain protected. Local
reads cannot see the discarded prefix even if a mixed open slab still needs
its WAL rebuild suffix. The writer prunes that suffix after the slab closes
or is released.

Once every stream of a session was discarded to its end and the cloud confirmed
that, the idle pass deletes the session's container instead of releasing it.
Nothing about it is visible at the door. On this computer `session.offsets`,
`session.cover`, `session.digest` and `session.read` answer exactly as before,
without a cloud call: the durable end and the floor stay, and `cloudOffset`
stays at the end that the cloud had confirmed, because no byte is missing there.
A backup wipe leaves that answer as it is, since it has nothing of this session
to remove; while backup is off, `cloudOffset` is zero as always. A later
`session.admit` at the durable end answers `lease_acquiring` once while a fresh
container is bound, as after any idle release. Offsets, sequence numbers and the
running SHA-256 go on, and the first upload signs the old end as its floor. A
computer that never held the session finds nothing in the account: the session
is unknown there, like any reference that never existed.

If the request can't be confirmed, the old container may still exist. The
session is then in the same state on this computer; the next bind verifies the
old head and takes it up again without uploading anything, and otherwise the
removal is tried again later. With a Worker that doesn't know the operation, the
container is released, and removed once the Worker knows it.

A container that another computer wrote to is never removed this way. Locally, a
removal needs a confirmed head in which the signed floor of every stream is its
end, and no discard that is still waiting. The request names that head and the
binding of this computer. If the container has another head or another holder by
then, it stays, and the removal is called off.

A module that gets its own older data back, for example on a computer restored
from a backup, can admit such a session again. Engram's own store is not part of
a backup, so the session is unknown there: it starts at offset zero and is
uploaded as a new one.

A computer that held the session before another one discarded it keeps its own
records of the stream. A new admission there goes on at its own durable end, and
everything it still holds is uploaded into a fresh container. A part that it no
longer holds, and that its module never discarded or trimmed, counts as lost as
after a backup wipe: reads below that point answer `below_floor`.

#### The most complete copy wins

A floor in the cloud can also mean that the computer which made the first copy
of a new container had dropped the older part after an earlier upload. A floor
alone does not say whether those records can be restored. A takeover compares
the two copies once their common records have been found equal, before the lease
opens for writing.

The container is replaced by a new one, and everything that is here is uploaded
as its first copy, if all of this is true:

- For every stream, the floor here is not above the cloud's, the end here is not
  below the cloud's, and the payload of every record in between is here. Records
  that only the cloud has are imported first. A stream whose waiting discard
  loses against newer records counts as starting at the cloud's floor.
- At least one stream has records here below the cloud's floor, and no module on
  this computer asked to trim or discard that far.
- Every such stream has proof on the exact cloud head. The proof covers the
  interval from the deliberate floor through the cloud's start, and the running
  hash at the deliberate floor matches the local history.
- The cloud's head reserves no cut.

A stream starts no earlier than the deliberate floor in its proof or the floor
its module set here. The proof is in a sealed, versioned note bound to the
account, key epoch, session and token object. A shortened first copy can attest
to local payload loss, not an unexplained floor adopted from the cloud. A writer
carries verified intervals forward, narrowing or dropping them on deliberate
trim or discard. The sealed note is at most 4 KiB; a stream omitted for space,
a note that cannot be authenticated, and a commit from an older writer without
a note all mean unknown, not recoverable. A retry of the same commit sends the
same note bytes. A note read without an answer, or one that returns a different
head, retries the attempt instead of treating the prefix as unknown. If the
Worker does not yet support notes, the writer can publish the same commit without
one; the writer can still carry its own verified provenance forward when the
Worker supports notes again.
During comparison and binding, `session.admit` answers `lease_acquiring` and
local reads go on. A move or an archive that already needs the unchanged
conversation makes the takeover wait. The computer checks that both copies fit
before it asks to set the old one aside. With no credit, room, or account state,
it checks again every two minutes, with at most one account read a minute for
all sessions, and compares again only once an hour. Health does not count this
wait as a failure. A Worker that does not know replacement keeps the old cloud
copy and the local records; the writer asks again at most once a day and after a
restart.

Once the new container is bound, the ordinary writer can admit and upload more
messages. The old copy remains available to other computers. The open attempt
does not authorize pruning, cloud coverage, a committed cloud trim, or cloud
handoff. When the uploaded head covers the local record sequence captured at
the start, the writer independently reads the new cloud history and compares
stream floors, records, and running hashes before confirming the exact head.
A comparison failure keeps both copies, is reported in health, and retries with
a new attempt after a delay starting at one hour and capped at a day. Another
computer's take restores the old copy; the local writer forgets its unfinished
cloud records, keeps its local history, and compares again after reacquiring.
Once after accepting a chat over the hub and binding its container, the receiver
can replace a short cloud copy under the same proof rule without releasing its
lease. If there is no proof, the earlier records from the move remain readable
on the receiving computer and are not added to the cloud copy.
Accepting an archive restore is itself proof for the stream ranges in the file,
through their archived ends, even if the first cloud head compared already
includes a signed deletion. This proof survives a restart and is spent when the
comparison finishes or records a replacement; while replacement waits, an
append alone does not spend it, but a later trim, deletion, or replacement of
the compared cloud copy does.
Once bound, a deferred restore does not ask to take the lease: a handoff, loss
to another computer, discard of the whole chat, or a new import ends its proof,
and unenrollment or a backup wipe ends a proof only if it already compared a
cloud head.
If uploads are paused or there is not room for the replacement, the receiver
admits new messages and defers the comparison against the same cloud head. An
already recorded replacement can start during a pause; the start sends no
conversation content.

If the copies can't be joined, each one lacks something, or there is no proof,
the cloud's copy stays. Earlier local payload hidden by the new floor is held
apart in the same transaction. It is not read, uploaded, moved, archived, or
counted as coverage. A hub or archive `cut.seal` still refuses an incomplete
live history with `cut_history_lost`. The log warns that the earlier records
are held apart, not lost. They are removed on a deliberate trim or discard of
that range, deletion of the chat, or verified restoration of the same records.

Another computer that knew the old container finds one whose signed headers don't
lead to the head in its records, or whose floors or ends went down. The floors
and ends also show it to a computer whose first import of the session stopped.
It forgets its cloud records of that session and compares its history with the
new container. A part that was lost there is readable again if the new container has
it, but not what a module on that computer had trimmed or discarded. A deliberate
trim on another computer is not undone by a replacement.

#### A durable end that goes back

A durable end can be lower than one that Engram reported earlier. That happens
when Engram's own database was damaged and had to be repaired, or when somebody
put an older copy of it back. It concerns single conversations, and the lower
end is always the end of a record. `session.digest` answers for what is left.
Giving up an irrecoverable journal tail can also lower the durable end to the
last checked record; it does not create a hole or advance a stream's offsets.

- A module that still holds the bytes from there on sends them again at the same
  offsets.
- A module whose stream is a row of whole snapshots, and which can't send the
  missing part of one, calls `session.discard` for its stream and starts a new
  snapshot at that end. Offsets never go back after a discard, and a later cut
  covers only what lies above it.
- A module that can do neither keeps going as it is and says so.

If the conversation has a copy in the cloud, `session.offsets` can say zero at
first. The first `session.admit` then answers `lease_acquiring`, and
`offset_mismatch` names the end of the cloud's copy afterwards, as for every
conversation that lies only in the cloud.

#### Where a conversation lives

A session is written on one computer. Data that a module gets back from a backup
can name sessions that live elsewhere by now, so a module asks before it goes on
with one that it finds there:

`session.status {sessionRef}` returns `{sessionRef, place, inUse?, computerName?}`.
When a received chat is not continuing its backup here, the reply includes
`cloudBackup: false` and `olderCopyInBackup`. The latter is true once the older
copy has been set aside or is awaiting removal.
It takes no lease, binds nothing and changes nothing. If this computer has a
history of the session, the answer comes from the local store. Otherwise it costs
one read of the container, and sometimes the account's list of computers.

| `place` | Meaning | What the module does |
| --- | --- | --- |
| `this_computer` | The history is here, or it is arriving with a move. | Go on. |
| `free` | The account has the session, and nobody else goes on with it. | Go on. While `inUse` is true, a write is refused with `lease_held_elsewhere`. |
| `another_computer` | Another computer of the account has it. | Leave it alone. |
| `moved_away` | It was moved to another computer or into an archive. | Leave it alone. |
| `none` | No history here and nothing in the account, or cloud backup is off. | The session is new to Engram. |

A session is `free` if the computer that has it in the cloud is

- this one,
- no longer listed in the account,
- the one whose backup the calling module's data was restored from here, or
- one that was listed when this computer recovered the account with the recovery
  key, and that hasn't renewed its device lease since. The comparison allows an
  hour for a wrong clock.

So the answer can differ between modules. `inUse` comes with `free` and
`another_computer`: the computer that has the session holds it right now.
`computerName` comes with `another_computer` if the account knows the name.
`unavailable` means that the question has no answer now. It is never a `none` or
a `free`.

The same rule guards writing. For a session without a history here that is
`moved_away` or on `another_computer`, `session.admit` answers
`container_handed_off`, also at a wrong offset, and the cloud isn't changed. If the
container changes between the look and the take, the take is refused and the next
call looks again. A session with a history on this computer is never refused by
this rule, whoever the cloud names. A person can still take a session over with
`session.force_take`. After a recovery that is also the only way to a session
that was marked as moved.

The recorded replies are in the
[session status samples](engram-module/contract-samples/engram-session-status-v1/README.md).

### Session uploads that wait

The periodic upload of a session waits while backups are paused, while the
network is metered and `meteredUploadOptin` is off, and for 60 seconds after
the cloud refused an upload for lack of credit. A pass that is running stops
within about a minute; its journals let the next one go on from there. That is
no failure and isn't counted as one. Everything local works meanwhile:
`session.admit`, reads, checkpoints and trims are accepted, and a trim is signed
with the next upload. What ends or protects something still reaches the cloud:
binding a container before a write, renewing the device lease while a session
has records that aren't uploaded, releasing an idle one, and `session.handoff`
with the last fold it needs. Only an idle release that would need another
upload first waits as well. After a refusal for lack of credit, one session at
a time finds out whether there is credit again.

After startup, session uploads give Connected Devices up to one minute to say
which account this computer is in. If it says the computer left the backup
account, the current upload stops as at a pause, but the device lease is not
renewed and expires within five minutes. Conversations continue locally. An
explicit return to the backup account resumes uploads without setting up again;
no answer or an older report from Connected Devices changes nothing.

### Private shortened transfers

`session.transfer_start {cutId, sessionRef, start, end, digest}` is available
only in private trial builds. Released builds do not advertise it and refuse it
as an unknown method. A daemon-attested participant on an unscoped route may
register only for its own stream; do not send `stream`. `cutId` and `sessionRef`
are 32 lowercase hex digits. The byte offsets satisfy `0 < start < end`, and
`digest` is the 64-digit lowercase hex SHA-256 of `[0, end)`. `end` must be the
exact durable end, and `start` the beginning of a retained record, at or above
the live floor. Registration answers `{"registered":true}` without acquiring a
lease, calling the cloud, changing the live stream, or granting a right to seal.
A busy session lane or a full hint registry answers `unavailable`.

Before registering, the participant must have checked with its own importer
that `[start, end)` is an independent whole snapshot. The participant and move
driver must also establish that the reader supports that snapshot format and
a nonzero floor. If either is unknown or unsupported, do not register. Engram
adds no format field or cloud-format condition to the method. Roll out support
for reading shortened cuts everywhere before enabling registration.
Do not open a store with an unfinished or readable shortened cut using a
build without that reader support: it refuses the shortened floor.

Each hint is local to the daemon, expires one hour after first registration,
and is lost on restart. A repeat does not renew it. Even after a successful
registration, `cut.seal` can fall back to the whole retained range, for
example after a newer append, expiry, loss of eligibility, or a daemon restart.
The participant must support both ranges. `transfer_start_refused` means only
that this request was not accepted. It does not cancel an earlier hint or
promise the whole range; any already frozen range stays in force. Use a fresh
cut ID for a fresh choice, never `session.trim` or `session.discard`. The first
successful seal commit freezes the floor; replay, upload, archive writing,
restart and abort cannot recalculate it.

With backup on, a start above the live floor needs the confirmed container
end to reach `start` at registration and at seal. A journal can make the
reported `cloudOffset` higher without satisfying this check. If coverage is missing,
the move can still use the whole retained range without waiting for backup.
With backup off, the source cannot know whether the receiver's backup account
already has a copy ending below `start`. If it does, takeover verification
refuses writing and backup there without changing the local history. If the
account has no copy, its first backup of a shortened stream keeps the original
sequence numbers and signs the nonzero floor; it waits for cloud format 3.

The omitted prefix is not sent to the receiver. The receiver keeps the
incoming records apart from its own copy of the chat and switches to them only
in `cut.accept`. A move that fails or is aborted before that leaves its own copy
as it was. If its own copy reaches the new floor and agrees with the incoming
records, its earlier part stays readable after the switch. If its own copy ends
below the floor, nobody can tell what lies between: the door then reads only
from the floor on, and the earlier records stay in the store until the module
discards the stream. No call exports them yet. A receiver job that a version
without this separation had already begun still imports in place and can replace
such records.

### Shared pre-dispatch refusals

Restore recovery can refuse any participant-door call, including cut methods,
or the opening of a management `session.offsets_watch`, before method dispatch.
No operation has run. These refusals are separate from the method tables below.

| Code | Condition | Caller action |
| --- | --- | --- |
| `busy` | Boot recovery is still running. | Retry after boot recovery. |
| `restore_recovery_pending` | Restore recovery needs operator action. | Stop until the operator repairs the restore and restarts Engram. Check health for affected run IDs and follow the [restore recovery instructions](RESTORE_CONTRACT.md#restore-install-and-recovery). |

### Stream method refusals

`Retry` means the unchanged request may succeed after the stated condition
clears. `Stop` means stop that request or writer as directed, rather than
retrying unchanged while the condition holds. Extra refusal fields such as
`expectedOffset`, `streamEnd`, `floor`, `cap`, `cutId` and lease `state` are
carried in the protocol error's `detail` object.

The `session.admit` rows for `lease_acquiring`, `lease_not_writable`,
`container_handed_off` and `cut_pending_handoff` apply to record admission on
both surfaces.

| code | methods | meaning | next |
| --- | --- | --- | --- |
| `invalid_request` | `session.admit`, `session.cover`, `session.read`, `session.offsets`, `session.offsets_watch`, `session.status`, `session.transfer_start` | A parameter is missing, malformed or out of range; fix `detail.field` before resending. | Stop |
| `caller_forbidden` | `session.admit`, `session.cover`, `session.read`, `session.offsets`, `session.offsets_watch`, `session.status`, `session.transfer_start` | The caller needs a current, unscoped route binding with a daemon-attested module principal. | Stop |
| `stream_label_too_long` | `session.admit`, `session.cover`, `session.read`, `session.offsets`, `session.offsets_watch`, `session.status`, `session.transfer_start` | The caller's module ID makes a stream label longer than 64 bytes; use a shorter module ID. | Stop |
| `unavailable` | `session.admit`, `session.cover`, `session.read`, `session.offsets`, `session.offsets_watch`, `session.status`, `session.transfer_start` | Storage, cloud access, authentication or complete range verification failed; retry after service or verified data is available. | Retry |
| `record_too_large` | `session.admit`, `session.read` | The payload or read limit exceeds `detail.cap`; send a smaller admission or page. | Stop |
| `response_too_large` | `session.admit`, `session.cover`, `session.read`, `session.offsets`, `session.offsets_watch`, `session.status`, `session.transfer_start` | The serialized reply exceeds `detail.cap`; the operation may have completed. Check offsets or state before a narrower request or repairing the oversized error source. | Stop |
| `transfer_start_refused` | `session.transfer_start` | This start was not accepted; carry on without relying on it. An earlier hint or frozen range is unchanged; use a fresh cut ID for a fresh choice. | Stop |
| `offset_mismatch` | `session.admit` | The admission does not start at the current durable end; resend from `detail.expectedOffset`. | Stop |
| `lease_acquiring` | `session.admit`, `session.cover` | A valid lease grant is not yet available, or takeover verification is pending. For admission, an expired or missing persisted deadline or a clock step can also invalidate the grant; retry to start recovery. | Retry |
| `lease_unavailable` | `session.admit`, `session.cover`, `session.read` | Cloud work needs enrollment, a cloud target or a successful cloud exchange; retry once those are available (reads do not acquire a lease). | Retry |
| `lease_held_elsewhere` | `session.admit` | Another device holds an unexpired lease; stop this writer and use the holder or arrange a handoff. | Stop |
| `lease_not_writable` | `session.admit` | The local lease is in a non-writable terminal or handoff state, or the session's signed cloud history failed its check (`detail.state: "Parked"`); stop this writer and recover on the rightful holder. | Stop |
| `container_handed_off` | `session.admit`, `session.offsets_watch` | This device handed off the container, or it has no history of the session and another computer has it (see `session.status`); stop this writer and continue on the computer that has the session. | Stop |
| `cut_pending_handoff` | `session.admit` | A source cut awaiting handoff or a verified receiver cut awaiting acceptance fences admission; stop this writer. A source can clear the fence with `cut.abort` before handoff starts; on the receiver it clears on `cut.accept` or `cut.abort`. | Stop |
| `offset_out_of_range` | `session.read` | The read starts past the stream or cut end; resend at or below `detail.streamEnd`. | Stop |
| `below_floor` | `session.read` | The read starts below the committed trim floor; stop a cut-bound import because the requested bytes are no longer available through the door. For an unbound read, restart at `detail.floor` using its authenticated midstate. | Stop |
| `cut_not_published` | `session.read` | This computer has no record of the cut yet, or the source is still preparing it. Retry within the caller's own limit; the door cannot tell an unknown cut from one that has not arrived. | Retry |
| `cut_import_pending` | `session.read` | The receiver has not imported this stream yet, including after a retryable failure such as `receiver_disk_full`. | Retry |
| `cut_takeover_closed` | `session.read` | The cut is closed on this computer: the takeover failed for good, or the cut was aborted or released; do not retry this cut. | Stop |
| `cut_range_not_local` | `session.read` | The frozen history is missing from this computer's WAL and eligible cloud history; use the receiver once it has imported the cut. | Stop |
| `cut_history_untrusted` | `session.read` | The signed cloud history that holds part of the frozen range failed its check; do not retry the read. | Stop |
| `cut_digest_mismatch` | `session.read` | A source record does not match the verified index for the frozen range; do not retry the read. | Stop |
| `cut_item_missing` | `session.read` | The verified manifest has no item for this session and caller's stream; use a cut that includes it. | Stop |

### Retention method refusals

`NoOp` means retention is disabled on this cloud; treat the call as a no-op.
`session.digest` remains a local-only call even when cloud retention is disabled.

| code | methods | meaning | next |
| --- | --- | --- | --- |
| `invalid_request` | `session.checkpoint`, `session.trim`, `session.discard`, `session.digest` | A parameter is missing, malformed or out of range; `detail.field` names it. | Stop |
| `caller_forbidden` | `session.checkpoint`, `session.trim`, `session.discard`, `session.digest` | The caller is not a daemon-attested module on an unscoped door binding. | Stop |
| `stream_label_too_long` | `session.checkpoint`, `session.trim`, `session.discard`, `session.digest` | The caller's module ID makes a stream label longer than 64 bytes. | Stop |
| `unavailable` | `session.checkpoint`, `session.trim`, `session.discard`, `session.digest` | Local storage failed; discard also uses this code if enrollment is unreadable or the stream end has no indexed SHA-256 state. For checkpoint and trim, enrollment is unreadable or the cloud is unreachable and no local confirmed commit proves cloud-backed retention is enabled. | Retry |
| `cloud_backup_off` | `session.checkpoint`, `session.trim` | This computer has no cloud backup (unenrolled or purged), or it is not continuing this chat's backup. Nothing is trimmed; keep writing with `session.admit` and skip retention until `session.offsets` reports `cloudBackup: true`. | NoOp |
| `offset_out_of_range` | `session.digest` | The requested end exceeds the durable end; `detail.streamEnd` names it. | Stop |
| `below_floor` | `session.digest` | The requested end precedes the committed trim floor; `detail.floor` names it. | Stop |
| `digest_unindexed` | `session.digest` | No running-hash index row ends at the requested end, or its hash chain is unknown; verification is impossible. | Stop |
| `plane_version_unsupported` | `session.checkpoint`, `session.trim` | The session data-format capability is below 3, which enables retention; the operator has not switched it on. | NoOp |
| `checkpoint_invalid_offsets` | `session.checkpoint` | `start` is not a record start or `end` not a record end of the caller's stream, `start >= end`, `end` is above the durable end, or `start` is below the committed floor. | Stop |
| `checkpoint_unindexed` | `session.checkpoint` | No record index row (or signed floor) ends exactly at a nonzero `start`, so the SHA-256 state there is unknown; declare a later checkpoint. | Stop |
| `trim_checkpoint_unknown` | `session.trim` | `floor` is not the `start` of a checkpoint declared on this device; declare it with session.checkpoint first (declarations do not move with the session). | Stop |
| `trim_cut_reserved` | `session.trim`, `session.discard` | An unreleased cut names this container, whatever its end offset; clears once the device holding the cut releases it with `cut.release`. | Retry |
| `trim_checkpoint_uncovered` | `session.trim` | The checkpoint's `end` is above the confirmed container's end. An acknowledged journal does not qualify; an ordinary `session.cover` pass can save the container first. | Retry |
| `cut_pending_handoff` | `session.trim` | A source cut awaiting handoff or a verified receiver cut awaiting acceptance fences this container; clears on source abort before handoff or on receiver accept or abort. An unreleased reservation may still block trim. | Retry |
| `container_handed_off` | `session.trim` | This device handed the container to another device; trim on the new holder. | Stop |
| `lease_acquiring` | `session.checkpoint`, `session.trim`, `session.discard` | History verification is pending; retry after the scheduler finishes. Discard also retries if it cannot check the cloud for a conversation with no local history. | Retry |
| `lease_not_active` | `session.trim` | This device's lease for the container is not Active; retry once it becomes Active or call the current lease holder. | Retry |
| `trim_unavailable_legacy` | `session.trim` | The confirmed head does not carry this stream in a retention-aware commit; can clear after a later fold, but a session whose history predates the record index stays untrimmable. | Retry |

### Hub cut path

The hub transfers a cut between computers independently of engram cloud backup.
It works with or without enrollment. On the source, `cut.seal {cutId, items,
receiver}` requires `receiver`, the destination's box ID (32 lowercase hex
digits). Items have `{sessionRef, stream, endOffset, digest}` and must name every
stream in each listed container. A cut can name at most 1,024 items, and a
container can have at most 16 reserving cuts. The source verifies the retained
WAL bytes while sealing and reserves the containers locally. Before reading
those bytes, it uses the local stream index to check that the encrypted streams
and manifest can fit in the provisioned 4 GiB hub store, with room for the chunk
messages and object descriptions. It uploads encrypted objects to the hub in the
background, without uploading the local WAL to the cloud or folding it into a
cloud backup.

An object on the hub belongs to one sender and one receiver. Its chunks are
messages under `$O.cuts.C.<sender>.<receiver>.<id>`, and one description,
`{"chunks":…,"sha256":"<64 hex>","size":…}`, follows them under
`$O.cuts.M.<sender>.<receiver>.<id>`. Both box IDs are 32 lowercase hex
digits. Both computers compute the 22-character `id` from the cut ID, the
sealed key and the object's index, so it is in no request or reply. Every
upload attempt seals a new key and therefore writes under new names. Only the
sender writes an object, and only the hub removes it: a computer releases it
with a request to `hubcuts.release.<own box ID>.<sender>.<receiver>.<id>`.
Items are canonicalized by `(sessionRef, stream)`; submission order does not
affect the seal identity. An identical seal returns saved progress;
changing its items or receiver under the same ID refuses `id_reused`.
When Engram advertises `engram-cut-owner/v1`, Agents and Projects may also send
`agentId` and `claimEpoch` on a hub or archive seal. Send both or neither.
`agentId` is the Agents and Projects ID, unchanged, from 1 to 128 bytes;
`claimEpoch` is a nonnegative integer. A repeated seal does not change the
saved owner or epoch.
A terminal cut id cannot be used to start another seal; a matching replay
reads the saved outcome rather than restarting upload. An agent with no
sessions seals `items: []`; the source uploads only the manifest and the cut
names no container to fence or reserve.

The hub source's `cut.seal` returns the current `cut.status` shape plus
`cancelledFloors`, listing `{sessionRef, stream, cancelledFloor, committedFloor}`
for each trim request the seal cancelled. Source `cut.status {cutId}` returns:

| `state` | Other fields |
| --- | --- |
| `pending` | `handoff`, `upload: {state, objects, objectCount, bytes}`, where `upload.state` is `queued` or `uploading`. Once an attempt was interrupted, `upload.detail` names the step that stopped the last one, until the cut is sealed. |
| `failed` | `handoff`, the upload counters with `upload.state: "failed"`, and `failure: {code, detail?, message?}`. The failed `upload` carries the same `code`, `detail` and `message` for readers that look there; new readers use `failure`. If stored, `failure.detail` names the step that failed, or is `not in the backup` for a `cut_history_lost` that ends once this computer is back in the backup. Abort can clean up the cut without changing this shape. |
| `sealed` | `handoff`, `manifestSha256` (64 lowercase hex digits), `sealedKey` (lowercase hex encoding of a one-byte scheme followed by its payload), `objectCount`, `bytes` |
| `aborted` / `released` | `handoff` only |

`objects` counts completed objects, `objectCount` is the number of items plus
the manifest, and `bytes` counts encrypted wire bytes written.

An upload that loses the hub starts again by itself, from the beginning and with
new objects: after one second at first, then less often, up to every five
minutes. The same happens while the receiver's key or the source's cloud history
can't be read, and after a restart of the module, which starts again at once.
Until the next attempt sends something, `state` is `pending`, `upload.state` is
`queued`, `objects` and `bytes` are `0`, and `upload.detail` names what stopped the
last attempt: `hub connect`, `stream info`, `object write`, `receiver key`,
`source read`, `stream capacity` or `restart recovery`. While it waits because the
hub can't be reached, `upload.code` is `hub_unavailable`, so that an app can say so.
There is no `failure`. So counters that fall back to `0` and a code in a `queued`
upload are not a failure: keep polling while `state` is `pending`. `cut.abort` works at once during such a pause, and the objects of the
earlier attempts are still released. Repeating the identical `cut.seal` starts the
next attempt without the pause.

An upload waits for the hub without an end. Only `cut.abort` or `cut.release` ends
that wait, also while an attempt gets no answer.

The sealed manifest hash and key are stable across retries and restarts while
the cut is sealed. The key is sealed for the named receiver. Scheme `0x01` uses Hybrid
Public Key Encryption (HPKE) in base mode (X25519/HKDF-SHA256/ChaCha20-Poly1305).
Its payload is the 32-byte `enc`
followed by the 48-byte ciphertext. That is 162 hex digits including the
scheme byte; later schemes can be longer, up to 4,096 decoded bytes. HPKE
authenticates `engram-cut-key/v1` followed by the scheme byte as additional data.

On the destination, Agents and Projects first calls `cut.takeover {cutId, author,
manifestSha256, sealedKey}` with the source's box ID as `author` and the pair
from `sealed`. An unknown scheme or a legacy 80-byte unprefixed key is refused
with `invalid_request` (`detail.field: "sealedKey"`) and a message to update this
computer. The refusal is a Stop: retrying the same move can't succeed until
this computer runs a build that knows the scheme. A valid call records the receiver row. Using
`sealedKey` on this computer's own source cut refuses
`hub_cut_step_unavailable` before any hub lookup. Repeat the same four fields
on a retry. The reply is `{takeover, index,
code, detail}`: `takeover` is `in_progress`, `taken`, `failed` or `aborted`;
the other fields are null except when reporting a failure. The receiver
verifies the manifest before installing reservations and admit fences. It
then verifies and imports each stream's retained range from the hub.
If installing the manifest is deferred, the running job keeps the verified
manifest and opened key in memory across ticks rather than reopening them.

Receiver `cut.status` has top-level `state: "pending"` before manifest
verification and `state: "sealed"` after it. The `takeover` object always
carries `state` and `manifestVerified`:

| `takeover.state` | Other takeover fields |
| --- | --- |
| `in_progress` | `streams: [{index, state}]`, empty before verification; each stream is `pending` or `imported` |
| `taken` | The same `streams` array with all entries `imported`; stays `taken` after accept and release |
| `failed` | `index`, `code`, `detail`; `index` is null for a failure not tied to one stream |
| `aborted` | No additional fields |

Resolve takeover progress and failure indexes against the receiving computer's
`cut.read` item order after manifest verification, not the request's item order.

On either computer, the local row routes `cut.status`, `cut.read` and
`session.read {cutId}` without a cloud call. On a readable hub row, `cut.read`
returns `{author, items}` from the locally frozen or verified manifest. Each
item is `{sessionRef, stream, endOffset, digest, floor}`. `floor` is the integer
byte offset at which the retained range starts on the answering computer, as
reported by a cut-bound `session.read`. The source reports the sealed floor.
A receiver reports the manifest floor before and after it imports a stream:
the import gives the module exactly what was sealed, also if this computer had
trimmed, deleted or only partly kept that stream, and also if the cloud has
signed that floor. Only an import that an older version finished can still
report a higher floor. An accepted import that brought back a part below the
floor of the signed cloud commit drops this computer's cloud records of the
session, so that the next bind compares the two copies before anything is
written. Clients reading an older reply with no `floor` treat it as `0`.
If the copies agree and only the cloud copy starts later, a staged hub receiver
without proof continues that backup with its signed start unchanged. The earlier records
stay readable on this computer and go into a later move or archive from here,
but folds and lease reacquisition do not put them back in the cloud. A trim
here up to that signed start removes the local records without another cloud
trim; a trim beyond it follows the normal signed trim path.
If the floor has already moved past an accepted cut's end, holding that stream in
a later accept does not make the older `cut.read` readable: it still answers
`unavailable`.
Participant reads on the receiver use only imported streams, and even an
empty stream waits for its imported mark. After staging and activation,
`cut.accept` lifts the receiver's fence and any old handoff latches, returning
`{lifted: [sessionRef]}`. Accept requires `taken`; it does not force-take a
cloud lease. Agents and Projects must complete receiver `cut.accept` before starting
source `cut.handoff`; Engram does not coordinate that ordering between hosts.
Accepting a later cut that lifts an old source latch settles that source
handoff as `released`. Before accept, receiver `cut.abort` clears the fence
and keeps already imported data. A session that the import extended does not
become writable: a stream was imported, or begun, that was not here before or
ended earlier than in the cut. Only accepting a later cut or restore of the
session lifts that. A session whose begun streams were all here up to the cut's
end keeps the state it had before the takeover. So a chat that was in use here
can still be written after an aborted restore, also if the import refused
`cut_import_conflict` because the chat went on, and one that was handed off
before stays handed off. Source abort is available
before handoff; once latched, the source remains handed off.

Source `cut.handoff` durably latches the containers before returning the
`handoff` object. On a hub receiver row it refuses `hub_cut_step_unavailable`.
Before a new handoff, the cut must still name every nonempty live stream with
its current end and digest. A staged incoming cut on any of its sessions
blocks the entire handoff until that cut is accepted or aborted. A refusal
does not latch any session or change its write authority.
Handoff releases only the recorded cloud lease, if any, without publishing
another folded checkpoint or checking cloud coverage. A session with a record
of an old container reports `released` immediately without sending a cloud
request for that container.
`handoff.state` is `not_started`, `in_progress`,
`released`, `taken_over`, `expiring`, or `failed` with `sessionRef` and `code`.
`taken_over` records another device holding the lease; it does not identify
that device as the receiver. `expiring` is terminal for handoff: unenroll,
purge or a backup wipe removed the recorded local lease before the job could
confirm release.
The source cannot release it now; it expires in the cloud. An enrolled
receiver does not bypass a live lease and `session.admit` can refuse
`lease_acquiring` until unforced acquisition and verification complete.

A restored store can still show the handoff after its owner has come back.
When `session.admit` meets that mark on a cut with a saved owner, Engram asks
Agents and Projects in the background where the owner is. It does not wait in
the admit call: it answers `lease_acquiring` while the check is pending. One
question at a time per cut is allowed, with up to five seconds to answer.
Only a fresh `held_here` answer, with no move in progress and an epoch higher
than the sealed epoch, lifts the mark. Engram rechecks the mark and the owner
before lifting the marks that still belong to that cut. A chat with records
of a cloud copy compares with the cloud before taking another write. Other
chats can be written locally again. Without a saved owner, the mark stays and
no question is sent. A negative answer keeps the mark and admits are refused
with `container_handed_off` for ten minutes before the next check. If Agents
and Projects cannot be reached, admits keep answering `lease_acquiring` and
Engram waits at least a minute before asking again.

After activation Agents and Projects calls `cut.release {cutId}` on both computers.
For a hub cut it returns `{outcome, reservationDropped: true}` and records
the result locally without writing a cloud receipt or forcing a writer fold
to remove the reservation from a signed commit. The receiver must accept
before releasing a successful cut. On the sealed source, including a late
source, Agents and Projects starts `cut.handoff` after
receiver accept and before release. For an abandoned move it instead calls
`cut.abort` on the sealed source before release. Until handoff or abort
succeeds, release refuses `cut_handoff_required` without lifting the fence
or dropping the reservation. The handoff job can continue after release;
the source can still release an unsealed cut as `aborted`.
Release durably queues a release request to the hub for each object of the cut.
Both computers send theirs; the second one for the same object succeeds as well.
Unenroll, purge and backup wipe leave hub cuts, their latches, transfer jobs and outstanding releases intact.
Hub `cut.abort` also replies `{outcome, reservationDropped: true}` on success:
`aborted`, or `failed` when cleaning up a failed source upload. Old hub
rows remain available for replay, but only cuts with pending uploads or releases
are selected by those background
loops. Releases remain queued after an abort reply and across restart until the
hub answers. A pass that gets no answer backs off from one second to five
minutes, resetting on success. No cut method waits for the hub's answer, so a
move also completes on a hub that doesn't answer releases yet. The hub removes
any object seven days after it was written, released or not.

After retiring an agent whose moved data is still waiting for a module on this
computer, Agents and Projects can use [`cut.discard_waiting`](#participant-door) without
installing the module.

### Archive cuts and restores

Before freezing an agent for an archive requested from another computer,
Agents and Projects calls `archive.protection {}` on the source's session door. Only
the daemon-attested `reserved:entorhinal` caller is admitted. No parameters
are accepted. The reply is `{protection: "account_keys"}` when the source has
cloud backup and its current backup keys, or
`{protection: "password_required"}` when it has no cloud backup or its backup
account was purged: the purge removed the cloud's recovery copy of the account's
keys, so a file under them would be lost with this computer. A remote
archive requires `account_keys`. This check only reads local enrollment and
key state; it makes no cloud calls and does not change the store. The answer
is point-in-time: `cut.seal` checks again, and its own
`archive_protection_unavailable` refusal remains authoritative.

Agents and Projects uses `cut.seal {cutId, items, archive: {ticket?, label}}` to seal
to a local `.ckagent` file instead of a receiver. Do not send `receiver` with
`archive`. The item and freeze rules are the same as for a hub seal. The
label is `{agentId, name, computerName, avatarFingerprint?, participants:
[{module, format}]}` and is stored in the encrypted manifest. A computer
with cloud backup must omit `ticket` to write under its account keys. A
computer without backup must supply a local password archive ticket.

An identical seal replays its current answer, even after Engram drops the
ticket; a different label, items or ticket under the same ID refuses
`id_reused`. The seal reply is the archive form of `cut.status` plus
`cancelledFloors`. Status is `{state, archive: {state, code?, detail?}, handoff}`
without a hub `sealedKey` or `manifestSha256`. Top-level `state` is `pending`
while writing or after a write failure, `sealed` once the file passes read-back,
and `released` or `aborted` after those steps. The nested archive state is
`writing`, `written` or `failed`. The file is not visible to archive operations
before it reaches `written`. A temporary read failure in the source's cloud
history leaves the job `writing` and is retried by the writer. After a restart, a write
under account keys goes on. One with a password fails as `interrupted`, because
its key was only in memory.

| Archive write failure | Meaning and caller action |
| --- | --- |
| `disk_full` | There is no space to write the archive. Abort, free space and start a fresh cut. |
| `verify_failed` | The write or read-back failed; `detail` names `write`, `fsync`, `publish` or `read_back`. Abort the cut. |
| `interrupted` | A restart lost the password ticket, or the account-key job no longer has the admitting account (`detail: "account"`). Abort the cut. |
| `cut_range_not_local` | The frozen range is unavailable from both the WAL and eligible cloud history. Abort the cut. |
| `cut_history_lost` | The older part of a stream is only in the cloud backup, and that ended on this computer after the seal, or the cloud refuses this computer for good: its account was deleted, or it was removed from the account. After a removal, `detail` is `not in the backup`, and a new cut works once this computer is back in the backup. `message` is the sentence to show the person and says which of the two it is. Abort the cut. |
| `cut_history_untrusted` | The signed cloud history that holds part of the frozen range failed its check; `message` is the sentence to show the person. Abort the cut. |
| `cut_digest_mismatch` | A source record disagrees with the verified index for the frozen range. Abort the cut. |

Release a `written` archive directly with `cut.release {cutId}`. It applies
the same whole-cut checks as a hub handoff. A staged incoming cut can block
release but does not stop the archive file from being written. A successful
release blocks further source writes to the archived containers, drops the
reservation and queues any cloud lease releases that are needed while keeping
the file. The reply is `{outcome: "published",
reservationDropped: true}` and repeats on replay. Before `written`, release
refuses `archive_not_written`. `cut.abort` before release unfreezes the cut
and removes its file and record; after release the source stays handed off.
`cut.handoff` is unavailable on archive and restore cuts.

When `engram-cut-owner/v1` is available, `cut.release {cutId, keepCopy: true}`
can end a written archive whose normal release refuses `cut_end_mismatch`,
`cut_digest_mismatch` or `cut_pending_handoff`. It returns the same published
reply and keeps the file, but lifts the cut's fences and drops its
reservations without marking any chat as handed over or releasing its writer
lease. The file can then be restored here. Repeating the release returns the
saved reply.
With no such refusal it acts like a normal archive release. `keepCopy: true`
is `invalid_request` for a hub cut.
An archive cannot replace a chat that went on beyond it on this computer;
the file stays usable on another computer.

To restore, call `cut.takeover {cutId, archive: {archiveId, ticket?}}` with a
fresh restore `cutId`, not the original archive ID. Do not send hub takeover
credentials. An identical replay returns current progress even after the
ticket is dropped; a changed archive ID or ticket refuses `id_reused`. For
new admission, the file must exist, and a local writing cut must have released.
Engram checks the header, then the ticket and protection kind, then opens the
manifest and checks object lengths, then checks free disk space. Account-key
archives take no ticket; password archives require a local restore ticket for
that file. Refusals do not bind tickets.

The takeover reply has the hub `{takeover, index, code, detail}` fields and
top-level `agentId` and `participants` from the label. The receiver uses the
local archive for verification and imports, with no hub objects to delete on
release or abort. `cut.status`, `cut.read`, `cut.accept`, `cut.abort` and
`cut.release` otherwise follow the receiver lifecycle above, including the
`floor` in each `cut.read` item. Acceptance marks the archive `spent`; this is
informational and does not prevent another restore.
During an admitted restore, a missing archive fails verification; other errors
opening the file wait for a later attempt.
Account-key jobs can resume after a restart. Password tickets do not survive a
restart: an interrupted password restore reports `archive_ticket_unknown` in
status and refuses it on `cut.accept` and `cut.read`. Abort and obtain a fresh
ticket before starting a new restore.

See [archive management operations](SCHEMAS.stage2.md#agent-archives) and the
[v1 reply samples](contract-samples/engram-archive-v1/).

### Cut method refusals

ID-only methods refuse `not_found` if the hub cut is unknown on this computer.
On methods that need a readable cut, a known cut that is not sealed, not yet
verified, or no longer readable is `cut_not_published`. A known cut can still
report its progress through `cut.status`. Agents and Projects drops a move-inbox entry
for good only on `not_found`, not on `cut_not_published` or an outage.
`session.read {cutId}` maps a miss or a source still being prepared to
`cut_not_published` (bounded retry), but refuses a locally aborted or released
cut with `cut_takeover_closed` (stop). A seal without `receiver` refuses
`invalid_request` naming `detail.field: "receiver"`.
A hub takeover of an unknown cut without `sealedKey` likewise names
`sealedKey`. These requirements do not apply to the `archive` forms.

| Code | Methods | Meaning | Caller action |
| --- | --- | --- | --- |
| `invalid_request` | `cut.seal`, `cut.handoff`, `cut.takeover`, `cut.abort`, `cut.accept`, `cut.release`, `cut.read`, `cut.status`, `cut.discard_waiting` | A parameter is missing, malformed or inconsistent with the caller's role; check `detail.field` and, for cut items, `detail.index` if present. | Stop |
| `caller_forbidden` | `cut.seal`, `cut.handoff`, `cut.takeover`, `cut.abort`, `cut.accept`, `cut.release`, `cut.read`, `cut.status`, `cut.discard_waiting` | The caller must be Agents and Projects (`reserved:entorhinal`) on an unscoped route with a daemon-attested module principal. | Stop |
| `stream_label_too_long` | `cut.seal`, `cut.handoff`, `cut.takeover`, `cut.abort`, `cut.accept`, `cut.release`, `cut.read`, `cut.status`, `cut.discard_waiting` | The route's module ID, or `module` on `cut.discard_waiting`, makes a stream label longer than 64 bytes. | Stop |
| `response_too_large` | `cut.seal`, `cut.handoff`, `cut.takeover`, `cut.abort`, `cut.accept`, `cut.release`, `cut.read`, `cut.status`, `cut.discard_waiting` | The serialized reply exceeds `detail.cap`; the operation may have completed. Check state before resending. | Stop |
| `unavailable` | `cut.seal`, `cut.handoff`, `cut.takeover`, `cut.abort`, `cut.accept`, `cut.release`, `cut.read`, `cut.status`, `cut.discard_waiting` | A dependency such as local storage, local box identity, enrollment or the cloud could not serve the call; retry when it recovers. Seal also retries while cloud-only history is imported. | Retry |
| `not_waiting` | `cut.discard_waiting` | The stream did not arrive in an accepted receiver import, or its durable end has changed since that import. Leave it to its owning module. | Stop |
| `trim_cut_reserved` | `cut.discard_waiting` | A cut or an in-progress handoff still protects the container; wait until the protection clears as for `session.discard`. | Retry |
| `lease_acquiring` | `cut.discard_waiting` | History verification is pending or lease authority is uncertain; retry when authority is established. | Retry |
| `too_large` | `cut.seal` | The item list exceeds the cut's size limit. | Stop |
| `hub_move_too_large` | `cut.seal` | The hub move exceeds the entire store's capacity; `detail.sizeBytes` is the estimated storage size and `detail.limitBytes` is the cap. | Stop |
| `cut_item_duplicate` | `cut.seal` | The items repeat a container and stream pair; list each pair once. | Stop |
| `id_reused` | `cut.seal`, `cut.takeover` | This ID already identifies a different request. Reuse the original request or choose a new cut ID. | Stop |
| `cut_item_unknown` | `cut.seal` | The item names an unknown stream. | Stop |
| `cut_end_mismatch` | `cut.seal`, `cut.handoff`, `cut.release` | The requested end differs from the local durable end, or a live stream is missing from the cut. Refresh the items before sealing. End a refused hub handoff with `cut.abort` and then `cut.release`; this computer keeps its copy. If Agents and Projects has already ended the move into the archive, use `keepCopy: true` instead of aborting it. | Stop |
| `cut_digest_mismatch` | `cut.seal`, `cut.handoff`, `cut.release` | The digest does not match the live stream state at the requested end. Do not seal these items. End a refused hub handoff as above. If Agents and Projects has already ended the move into the archive, use `keepCopy: true` instead of aborting it. | Stop |
| `cut_container_incomplete` | `cut.seal` | A container has a stream not listed in the hub cut's `items`; include every stream. | Stop |
| `container_handed_off` | `cut.seal` | A container named in a hub seal is latched or handed off on this device; do not seal it here. | Stop |
| `cut_pending_handoff` | `cut.seal`, `cut.handoff`, `cut.release` | An incoming cut fences a container. Accept or abort that cut before sealing or handing off. End a refused hub handoff as above. If Agents and Projects has already ended the move into the archive, use `keepCopy: true` instead of aborting it. | Stop |
| `cut_range_not_local` | `cut.seal` | The source lacks the frozen range in both its WAL and eligible confirmed cloud history. | Stop |
| `cut_history_lost` | `cut.seal` | The older part of a stream was only in the cloud backup, and that has ended on this computer. Nothing was sealed, and the session goes on here. `message` is the sentence to show the person. | Stop |
| `cut_trim_in_flight` | `cut.seal` | A persisted compaction plan has frozen a new floor for a named container; retry after the plan clears. | Retry |
| `cut_reservations_full` | `cut.seal` | A named container has reached its cut reservation limit; retry after a reservation is dropped. | Retry |
| `not_found` | `cut.handoff`, `cut.abort`, `cut.accept`, `cut.release`, `cut.read`, `cut.status` | This computer has no hub cut with that ID. | Stop |
| `cut_not_published` | `cut.handoff`, `cut.takeover`, `cut.accept`, `cut.read` | The cut is known locally but is not sealed, not yet verified, or no longer readable. Check status; retry only if the cut is still becoming ready. | Retry |
| `hub_cut_step_unavailable` | `cut.handoff`, `cut.takeover`, `cut.abort`, `cut.accept`, `cut.release` | The call omitted the takeover credentials for a known cut or used a step that belongs on the other computer. | Stop |
| `cut_handoff_started` | `cut.handoff`, `cut.abort` | The source handoff already started, or the archive was released. The source cannot abandon it. | Stop |
| `cut_handoff_required` | `cut.release` | The hub source is sealed and has neither started handoff nor aborted. Call `cut.handoff` for an activated move or `cut.abort` for an abandoned move before releasing. | Stop |
| `cut_takeover_incomplete` | `cut.accept`, `cut.release` | The receiver has not reached the phase this call requires, including after `receiver_disk_full`. Wait for `taken` before accepting, and accept before releasing. | Retry |
| `cut_import_conflict` | `cut.accept` | The receiver changed after the cut was staged. Stop and call `cut.abort`. | Stop |
| `cut_takeover_closed` | `cut.abort`, `cut.accept`, `cut.release` | The receiver phase cannot satisfy this call: accept is closed after abort or a terminal failure, release is closed after a terminal failure, and abort is closed after accept or release. | Stop |
| `archive_not_found` | `cut.takeover` | The archive has no published record or file, or its local writing cut has not released. | Stop |
| `archive_unreadable` | `cut.takeover` | The archive cannot be opened; `detail.reason` is `password`, `account` or `damaged`. | Stop |
| `archive_protection_unavailable` | `cut.seal`, `cut.takeover` | The archive operation requires a protection kind this computer cannot use for the request. | Stop |
| `archive_ticket_unknown` | `cut.seal`, `cut.takeover`, `cut.accept`, `cut.read` | The password ticket is missing, expired, dropped or does not match the operation or archive. A restart loses all tickets. | Stop |
| `archive_not_written` | `cut.release` | The archive has not been written. Wait for `written`; if writing failed, abort the cut instead. | Retry |
| `receiver_disk_full` | `cut.takeover` | The receiver has insufficient disk space. Free space and retry the same request. | Retry |

### Archive protection refusals

| Code | Methods | Meaning | Caller action |
| --- | --- | --- | --- |
| `invalid_request` | `archive.protection` | The parameters must be an empty object (`detail.field: "params"`). | Stop |
| `caller_forbidden` | `archive.protection` | Only Agents and Projects (`reserved:entorhinal`) may call this method, using the route binding described in [Participant door](#participant-door). | Stop |
| `unavailable` | `archive.protection` | Enrollment or current backup keys cannot be read or verified locally. This does not mean a password is required. | Retry |

### Archive management refusals

These archive-specific refusals belong to management operations, not the cut methods.
A relayed `archive.ticket` request refuses `caller_forbidden` before looking
up the file or checking the password. Stop the relayed request and ask on the
local route opened by the trusted CortexKit desktop app instead.
If the desktop app itself receives `operator_carrier_required`, trust its
build with `ck app trust`, then reconnect and open a new route.

After the trusted desktop check and archive ID validation, `archive.delete`
requires one fresh daemon operator confirmation for that archive, even if it
was previously restored (`spent`). An untrusted caller is refused without a
prompt. Declining or not completing confirmation leaves both the file and its
record untouched. See [Operator approval](SCHEMAS.stage2.md#operator-approval)
for the confirmation refusal codes and their `detail.daemonCode` values.

| Code | Methods | Meaning | Caller action |
| --- | --- | --- | --- |
| `operator_carrier_required` | `archive.ticket`, `archive.list`, `archive.read`, `archive.delete`, `archive.import_begin`, `archive.import_append`, `archive.import_status`, `archive.import_commit` | The caller is not the trusted desktop app. | Stop |
| `unavailable` | `archive.ticket`, `archive.delete`, `archive.import_begin`, `archive.import_append`, `archive.import_commit` | Files left over from an interrupted archive aren't cleaned up yet. The daemon keeps trying. | Retry |
| `archive_not_found` | `archive.ticket`, `archive.read`, `archive.delete` | The archive is absent or not yet available to the requested operation. | Stop |
| `archive_unreadable` | `archive.ticket`, `archive.read`, `archive.import_commit` | The archive cannot be opened; `detail.reason` is `password`, `account` or `damaged`. A read whose file size differs from the archive record refuses `damaged`. | Stop |
| `archive_protection_unavailable` | `archive.ticket` | A computer with backup cannot request a password archive ticket; a computer without backup cannot open an account-key archive. | Stop |
| `archive_in_use` | `archive.delete` | A live writing or restore cut references the archive. Retry after the cut releases or aborts. | Retry |
| `id_reused` | `archive.import_begin`, `archive.import_commit` | The caller key is bound to another size, or the final archive ID has a different owner. | Stop |
| `not_found` | `archive.import_append`, `archive.import_status`, `archive.import_commit` | The upload ID is unknown or has expired. | Stop |
| `receiver_disk_full` | `archive.import_begin`, `archive.import_append` | There is not enough space to stage the archive. Free space and retry. | Retry |
| `invalid_request` | `archive.import_begin`, `archive.import_append`, `archive.import_status`, `archive.import_commit` | Invalid arguments, or an import failed the check named in `detail.reason`: `too_large`, `past_size`, `gap`, `conflict`, `committed`, `incomplete` or `digest`. | Stop |

The daemon cleans up after an interrupted archive when it starts. If a leftover
file can't be removed or read, the daemon starts anyway, health says so, and it
tries again after one second, then less often, up to every five minutes. Until
that works, the operations in the `unavailable` row refuse, and so do `cut.seal`
and `cut.takeover` with an `archive`. Everything else goes on, including
`archive.list` and `archive.read` and the cuts that already exist.

The table lists archive-specific errors. `archive.read`, `archive.delete` and
`archive.ticket` also return `invalid_request` for bad arguments (Stop; fix the
parameter named in the message). For example an out-of-range `archive.read`
does not carry an import `detail.reason`. An unexpected local storage error
can return `internal_error`, including a permission error opening a recorded
archive. Restore access before retrying and check the recorded state before
retrying a mutation.

### Cut job outcomes

These are **job outcomes**, not refusals of the call that started the job.
In `cut.status`, an upload with `upload.state: "failed"` has a top-level
`failure: {code}`, with a `message` for the person if the code is
`cut_history_lost` or `cut_history_untrusted`, and `upload` repeats its members;
a failed handoff has `handoff: {state, sessionRef, code}`;
a failed receiver import has `takeover: {state, manifestVerified, index, code, detail}`.
On a receiver job failure, `index` and `detail` may be null; a vault refusal
can include its original code as `detail.vaultCode`.

| Job | Code | Class | Meaning | Caller action |
| --- | --- | --- | --- | --- |
| Source upload | `cut_range_not_local` | Stop | The frozen range is unavailable from both the WAL and eligible cloud history. | Call `cut.abort`; do not reseal. |
| Source upload | `cut_history_lost` | Stop | The older part of a stream is only in the cloud backup, and that ended on this computer after the seal, or the cloud refuses this computer for good: its account was deleted, or it was removed from the account. After a removal, `failure.detail` is `not in the backup`, and a move under a new cut ID works once this computer is back in the backup. `failure.message` is the sentence to show the person and says which of the two it is. | Call `cut.abort`; do not reseal. |
| Source upload | `cut_history_untrusted` | Stop | The signed cloud history that holds part of the frozen range failed its check. | Call `cut.abort`; do not reseal. |
| Source upload | `cut_digest_mismatch` | Stop | A source record disagrees with the verified index for the frozen range. | Call `cut.abort`; do not reseal. |
| Source upload | `cut_store_full` | Retry | The cut fits in the hub store by itself but the store does not have enough free space now. If files of the cut's own earlier attempt are still on the hub, the upload waits about a minute for them before it fails. | Call `cut.abort`, then wait before sealing with a new cut ID. |
| Source upload | `hub_move_too_large` | Stop | The cut exceeds the live hub store's whole capacity, even if it is empty. | Call `cut.abort`; do not reseal. |
| Source upload | `hub_message_too_large` | Stop | A hub or stream message-size limit rejected the upload. | Call `cut.abort`; do not reseal. |
| Source upload | `cut_upload_interrupted` | Retry | A restart ended the upload in an older version of Engram. This version goes on with it instead. | Call `cut.abort`, then seal with a new cut ID. |
| Source upload | `hub_unavailable` | Retry | An older version of Engram ended the upload when it lost the hub. This version waits for the hub instead, without an end. | Call `cut.abort`, then wait before sealing with a new cut ID. |
| Source upload | `hub_not_granted` | Stop | The bus denies engram a hub credential. | Call `cut.abort`; do not reseal. |
| Source upload | `receiver_key_unavailable` | Stop | No usable bus sealing public key is published for the receiver. | Call `cut.abort`; do not reseal. |
| Source upload | `unavailable` | Retry | The local upload journal, framing or key lookup failed. | Call `cut.abort`, then seal with a new cut ID. |
| Source handoff | `unavailable` | Retry | The job could not read enrollment, reach the cloud, or confirm lease release. | No action required; the job retries. Resend `cut.handoff` to retry at once. |
| Receiver takeover | `hub_unavailable` | Retry | The hub is still unavailable after the receiver's own transport retries. | Repeat the identical `cut.takeover` request. |
| Receiver takeover | `receiver_disk_full` | Retry | The receiver has insufficient disk space. The receiver remains blocked from admitting writes to the containers in the cut, and the job reports the failure until the stream can be imported. | Free space on the receiver and repeat the identical `cut.takeover` request. |
| Receiver takeover | `hub_not_granted` | Stop | The bus denies engram a hub credential. | Call `cut.abort` on both computers. |
| Receiver takeover | `receiver_key_unavailable` | Stop | The receiver does not have the bus sealing key in its vault. | Call `cut.abort` on both computers. |
| Receiver takeover | `unavailable` | Retry | A dependency such as the Credential Vault or the shared hub could not service the request. | Repeat the identical `cut.takeover` request. |
| Receiver takeover | `cut_object_missing` | Stop | The manifest or an object it names is absent, including after hub expiry. | Call `cut.abort` on both computers. |
| Receiver takeover | `verify_failed` | Stop | Key open, decryption, hash, length, object metadata or manifest validation failed. | Call `cut.abort` on both computers. |
| Receiver takeover | `cut_import_conflict` | Stop | The cut conflicts with receiver data or a container fenced by another takeover. | Call `cut.abort` on both computers. |
| Receiver takeover | `archive_ticket_unknown` | Stop | A restart interrupted a password restore and discarded its ticket. | Call `cut.abort`, then obtain a new password ticket to restore with a new cut ID. |

When the receiver's history for a stream ends at or before the manifest floor,
the import drops that stream's obsolete local records and installs the source
floor. Reads before the installed floor answer `below_floor`. If local history
continues past the manifest floor, the import verifies the overlapping history
and its boundary checkpoint (SHA-256 chaining value and tail). The checkpoint
is at the manifest floor or the receiver's floor, whichever is higher. A
missing or mismatching checkpoint in the overlap is `cut_import_conflict`.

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
below the committed floor waits for confirmed atomic CAS settlement and the
matching local confirmation metadata.

Two readers rely on the index instead of payload bytes. The container's
contribution to `cloudOffset` is the largest indexed `end_offset` of the
caller's stream among rows whose sequence is at most the `last_seq` of the
token this device has confirmed, and `0` when no such row or floor row exists.
An acknowledged journal can raise the reported offset for that same stream;
neither source infers coverage from pruned payloads or another stream.
Hub and archive `cut.seal` check the indexed digest when
available and that every record of the retained range is indexed and either in
the WAL or, on a computer with cloud backup, below its confirmed fold's
retention floor. For conversations with local history, seal needs no lease or
cloud call: the upload or archive writer reads the pruned records from the cloud
afterwards and checks each against the index. If a conversation has no local
history but is free and has a cloud copy, seal queues lease acquisition and
verification, returning `unavailable` without reserving or marking any item.
Retry to check the imported index. A nonzero end on an unknown stream refuses
`cut_item_unknown`; an indexed digest that disagrees refuses
`cut_digest_mismatch`. A retained range with a record in neither place refuses
`cut_range_not_local`. A stream whose floor was raised because cloud backup
ended, not because its module trimmed it, refuses `cut_history_lost`.

Synthetic floor rows live separately from `session_record_index`, keyed by
`(session_ref, stream)`, with `{floor, sha_chaining, sha_tail}`. They are written
from the signed commit with the confirmed-state mirror, before takeover imports
retained records and when the compacting holder confirms its CAS. A floor row
counts as covered and supplies the digest at the floor; seal and digest lookup refuse
ends below it. It is authoritative even on a returning holder: ignore ordinary
rows ending at or below the floor, including a conflicting row ending exactly
there, and always chain a record beginning at the floor from the floor row.
The pruning path never removes floor rows.

Cloud durability is a separate position from the locally fsynced watermark.
The checkpoint's `last_seq` advances only through uploaded records, including
when batch-floor backpressure interrupts a backlog. An admission containing a
new record cannot report that record already covered by the preceding token.
Unknown cloud observations never prove durability.

## Held session fragments

When Engram advertises `session-fragments/v1`, a participant can inspect its
own stream's held parts through the session door. Use a route without a project
scope; Engram takes the caller's module ID from the daemon, not the request.
The calls do not require a lease or cloud backup and do not contact cloud
backup. They do not merge a part into live history. The participant decodes
the opaque records and writes the readable file; it must verify the listed
digest before making the file visible and abandon the file on any refusal.

- `session.fragment_bind {sessionRef, lifetime, header, alive_since_ms}` →
  `{accepted: true}`. `lifetime` is 1–64 ASCII characters from `[a-z0-9_-]`;
  keep it over moves, restores and upgrades. `header` is an opaque JSON object
  of at most 4 KiB when serialized. `alive_since_ms` is the chat's start time
  in Unix milliseconds. It can claim unbound parts held at or after that time;
  it never claims an undated part or detaches a part already bound. A new
  header affects future holds, not the header of a part already bound. A new
  lifetime does not rename or delete older parts. A bind of a deleted lifetime
  cannot claim another part or change the current binding.
- `session.fragment_delete {sessionRef, lifetime}` → `{accepted: true}` even
  for an unknown lifetime or a repeat. The local deletion is durable before
  the call returns; publication to the hub can wait. A late repeat does not
  touch a newer lifetime in the same container.
- `session.fragments {after?}` → `{rows, nextAfter}`. Omit `after` or pass
  `null` on the first page; pass `nextAfter` unchanged for the next page, even
  if `rows` is empty. `nextAfter: null` marks the end. Each row has `sessionRef`, `part`,
  `lifetime`, `header`, `start`, `end`, `digest`, `missing: {from, to}`,
  `reason`, `held_since_ms`, and `readable`. `part` is a stable 32-character
  lowercase hex ID. Offsets describe the half-open range `[start, end)` and
  the gap that follows it (`to: null` means the far edge isn't known). `digest`
  is the lowercase hex SHA-256 of exactly that range. The part is only the
  consecutive run of records from its beginning, starting at offset zero or
  at a checkpoint declared by the participant by the time the part was held
  or selected by a later trim. The reasons are `unproven_gap` and
  `unexplained_start_in_cloud`. Unbound rows have `lifetime: null`,
  `header: null` and `readable: {code: "not_bound"}`; the hold time can also be
  `null` on older rows. For a bound row, `readable` is `true` or
  `{code: "deletion_unknown"}`. Deleted parts aren't listed.
- `session.fragment_read {sessionRef, part, start, limit}` →
  `{bytes, fromOffset, endOffset, streamEnd}`. Use a stream offset from
  `start` through `end` in the selected row, and a positive limit of at most
  1 MiB. Like `session.read`, `bytes` is hex. `streamEnd` is the end of the
  part, not the live stream. The check runs on every page, including a retry.
- `session.fragment_drop {sessionRef, part}` → `{dropped: bool}`. Drop just
  this local part, including an unbound part. No chat lifetime is deleted and
  nothing is written to the hub.

Read refusals include `deletion_unknown` (retry later), `not_bound` (the chat's
lifetime has not claimed this part), `fragment_gone` (discard the incomplete
file), and `offset_out_of_range` (`detail.streamEnd` bounds the read). The
other refusals are `invalid_request`, `caller_forbidden`,
`stream_label_too_long` and `unavailable`. Trim, discard, removal of the chat
and verified return of its records can also make a held part disappear. A
part does not expire merely because it was held for a long time.

If Connected Devices confirms that the account has no other computer and none
was removed, the permanent local deletion list decides, even if this computer
once used a hub. A paired computer of another account doesn't count. Otherwise,
an absent deletion only counts once every current or known removed computer has
a known box ID and has seeded the current hub; an unreachable hub or unknown
membership makes the read return `deletion_unknown`. Connected Devices
reports only removed computers that were paired with this computer. A read
can only know what the current hub knows. A deletion made offline counts on
other computers from the moment the deleting computer reaches the hub.

Hub subjects are in the `engram-deletions` bucket: `s.<box id>` records a
computer's seed and `d.<64 hex>` records a deletion. The deletion key is
SHA-256 of `engram/fragment-delete/v1` followed by the attested module ID
(UTF-8), raw 16-byte session reference, and lifetime (ASCII), each preceded
by its unsigned 32-bit big-endian byte length. It is not scoped to the
chosen hub or backup account. See the [recorded replies](contract-samples/engram-fragments-v1/).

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

`container_read` returns the live signed-header interval, cumulative archive
index and whether the last CAS was a fold. A fold archives prior headers and
starts the live interval with its own signed header. Verification begins in
that interval and follows authenticated archive references only when needed.
The account DO stores the container's head, set and closure; each accepted CAS
replaces their protection atomically, without a second attestation request.

Enrolled-device authentication, the active device lease's instance and term,
the container binding, and expected-head/sequence checks fence mutations.
Durable claim batches, receipts and the local publication journal support
crash-safe retry. There is no cross-DO forwarding or acknowledgement ledger.

The daemon retains 250 ms minimum spacing between CAS publications, including
synchronous triggers and back-to-back backlog cycles. It persists retry
deadlines across reconstruction and restart, and bounds a `batch_floor` wait to
30 seconds before re-observation. This pacing is separate from the ordinary
five-minute flush cycle while bytes are pending. When journals are available,
ordinary flushes share one journal across conversations. Containers are saved
separately after about two hours of unsaved records, or earlier when an
ordinary save is needed. Cover, session handoff, trim and checkpoint still
request a container pass without waiting for the journal. Container coverage
alone controls folds, pruning, retention, move ranges and idle release. A
container cycle ends at the last record admitted when it began: if one pass
can't upload that far, the next starts without waiting five minutes. Records
admitted meanwhile wait for the next cycle.

Device-lease renewal runs independently of the capture/publication guard and
session upload lock. While any container is busy, the daemon renews the
shared five-minute device lease every two minutes unless session traffic has
already extended it. It schedules from the server's granted lifetime: a
legacy Worker issues a one-minute grant, renewed every twenty seconds. Older
daemons can still use the same acquire and renew messages and keep their
shorter local schedule. The server alone decides when a holder's lease has
expired; the waiting device's own grant length does not affect that decision.
Do not roll the Worker back while live five-minute grants may still be cached:
an older Worker can shorten an already-issued grant on ordinary session traffic
without reporting the new deadline to its holder.

Slow uploads run in a separate job. With no busy container the daemon sends
no renewal; an idle released or removed container makes no cloud requests. At orderly
shutdown the daemon closes local admission and makes a bounded, best-effort
`v3.device_lease_release` with its exact term and instance. The Worker expires
that grant without deleting the device row or releasing individual bindings.
A crash or failed release can leave the grant live until its original expiry.
The next acquisition advances the device term and requires a container bind
before writes.

## Plane-3 retention formats and replay

### Plane-3 activation

The ordinary cloud preflight accepts a reported version of at least 2.
This version advertises the session data-format capability, not a choice of
cloud bookkeeping protocol. Plane 2 keeps ordinary ESC1/ESI1 folds valid on the
v3 routes. Retention has a separate **worker-wide plane version 3** gate: no
ESC2 commit or ESI2 leaf may be written and `session.checkpoint` and
`session.trim` refuse `plane_version_unsupported` until the version switch is
set to 3. Reader support can ship before the operator enables new writers.

The deployment switch is `ENGRAM_CLOUD_PLANE_VERSION=3` on the Worker. An unset
binding or `"2"` advertises session format capability 2; `"3"` enables retention
format writes, and any other value fails closed with
`invalid_cloud_plane_version`. `/health` advertises that version. Both settings
use Cloud Plane v3 bookkeeping; neither restores the retired cloud protocol.
The module probes it before retention calls; if the cloud is unreachable, an
existing retention-aware confirmed mirror is local proof of plane 3, but a
reported version below 3 always refuses. Without either proof the call returns
`unavailable`. Do not confuse the retention refusal
`plane_version_unsupported` with the ordinary upload preflight's
`CloudPlaneVersionMismatch` / `cloud_plane_version_mismatch` contract above.

Only raise the plane after every roster device runs a binary that reads ESC2
and ESI2. An older binary encountering ESC2 fails closed at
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

Installing the mirror raises the durable end of each stream to its signed end
before the records are there. If the program stops during the import, the next
verification counts a stream only as far as its records have arrived and imports
the rest again. The lease stays in takeover verification until then, so nothing
is signed. A record that did arrive is still compared, and a different one
refuses the takeover.

If the records about the cloud's copy are cleared before that, for example by a
backup wipe, the durable end goes back to what has arrived. `session.offsets`
then reports that lower end with a `cloudOffset` of zero, and a new admission
goes on there. The next takeover brings in the rest if the cloud has a copy
again and nothing was written here meanwhile. A record that was written here takes
the place of the first missing one. If another computer has uploaded that one again,
the two histories differ, and the takeover here is refused. Both computers keep the
records that they have. A version without this rule left the higher end behind. A computer on
which that has already happened still refuses to take the session over.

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
Seal does not cancel a discard floor already recorded locally.

`cas_sent` is a durable **separate column on the plan row**, not part of the
serialized `WriterFoldPlan`: recovery finds the journal publication by
whole-plan equality. It is set in a fenced write **before** the first
`session_cas` transport call, including when a restart occurs before sending.
On a failed resume recheck:

- Before `cas_sent`, discard the plan and journal without sending.
- After `cas_sent`, while the original lease is still held, an absent header
  does not prove a delayed CAS cannot land. Neither resend nor discard; keep
  seal fenced until reconciliation finds the header (complete) or a different
  header at seq >= `token_seq` that supersedes its `expected_seq` (discard).
- Once term, holder, expiry or account generation proves the lease no longer
  held, discard the uncommitted plan and journal. A candidate proven committed
  by signed ancestry completes locally instead. Expired claims also fence an
  uncommitted delayed CAS and allow replanning from retained bytes.

### Bounded closed-history sweep

Trim compaction does not touch the open slab, open leaf or tails. Discard can
drop whole open slabs and update open leaf membership, but never touches tails
or repacks records. Compaction drops only whole slabs whose summaries show **every**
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
persisted cursor is the **first seq of the first undecided entry**, not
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

Sending a compaction CAS does **not** prune local WAL or index rows. After signed
ancestry confirms the atomic CAS, completion records the local protected union,
root confirmation and fold watermarks before attempting local pruning. The
store still checks the completed/settled sequence, matching local root
confirmation, unreleased cuts and the retained suffix; WAL/fallback bytes
needed for recovery and floor rows remain. The account's mark-and-sweep must
see a dropped cloud object unreferenced, wait at least 48 hours and 8 minutes
from that sighting, and recheck references before deletion. Trim adds no cloud
delete route or early refund.

## Backup publication isolation

Backup publications use their own claim batches and retained-source membership
checks; session publications use container-scoped claims and the container's
existing closure. A session reference is not proof of admissible backup reuse.
The account's mark-and-sweep includes retained backup generations and container
closures as separate live contributors. See [Cloud Plane v3](CLOUD_PLANE_V3.md)
for publication admission and deletion checks.
