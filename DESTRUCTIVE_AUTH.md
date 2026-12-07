# Device co-signature for destructive lifecycle operations

Status: draft 2, implemented (mechanism below). Shipped: `RecordBody::Lifecycle`
(record tag 7) with the lifecycle acts and signer rules below, batches capped at
`LIFECYCLE_BATCH_MAX` (1,024) and refused when empty or repeating an entry;
the lifecycle route's `signed_act` operation, which verifies, applies and
appends in one transaction and refuses the old JSON operations with
`lifecycle_record_required`; per-device reseed confirmation
(`v2_reseed_pending`); the roster CAS refusing lifecycle records; the publish
head re-check inside its commit transaction; and the module's
`engram.retention_set`, `engram.release_entry_floors`, `engram.purge`, `engram.backup_wipe` and
`engram.quota_set` (lowering with `QuotaLower`, raising with `QuotaRaise`) and
`backup.delete_restore_points` (with `DeleteGenerations`)
signing their records. Signed acts no longer need the account JWT: see
"No login for signed acts" below. No module operation sends `Reseed`, `ReseedConfirm`,
`ReseedOverride` or `ReclaimUnknown`; those are left to
tooling. Rollout condition 2 below is not enforced by code. Decision owner:
Ufuk. His ruling on 2026-09-23: destroying cloud backups must require a
signature from an enrolled device, not a GitHub login alone.

## No login for signed acts

The account service never required a human login for engram's actions; the
15-minute account JWT on top of a device-signed act was a rule engram added.
It made one clean start of the cloud cost four GitHub logins: every act, chain
read and wipe poll fell back to the JWT, and a backup wipe outlived it. Ufuk's
ruling: an enrolled machine never needs a GitHub login for engram actions, and
every destructive action is confirmed by exactly one Touch ID per operation,
never again on a retry or a resume.

So `signed_act` is admitted under a device worker token as well as the account
JWT. The device signature was always the authority; the JWT added nothing a
stolen login could not supply. Under a worker token the account object also
requires the record's signer to be the token's own device
(`lifecycle_signer_not_token_device` otherwise), so one device's token cannot
carry another key's record. The act must otherwise pass the verifier
unchanged: parent equals head, seq is next, signer authorised for the act. The
edge admits a worker token on `/lifecycle` only for `signed_act`
(`lifecycle_operation_credential_denial`). `genesis_create`, the unsigned
`quota_set` raise and `/recovery` stay account-JWT only: enabling backup and
recovering after every device is lost are the human bootstrap.

The threat this design closed is unchanged: an account JWT alone still cannot
destroy anything. What changed is that an enrolled device no longer needs one.
Presence (Touch ID) is asked once when an operation starts; resuming the
operation's recorded act (a backup wipe journal, a purge intent) does not ask
again, because the person approved that exact act.

While a backup wipe runs, the account still serves token mint (`/auth`),
sealed sync, `GET /chain` and `GET /roster`. They touch only rows the wipe
keeps (nonces, roster and key bindings, the control chain and head,
registers), and a device needs them to re-mint after its own wipe act moved
the head, so a wipe that outlives any token finishes on resume.

Draft 2 folds in an adversarial review (three models) and checks each of its
load-bearing claims against the code. Two defects it found were live
regardless of this design and are already fixed (see "Shipped alongside").

## The gap, at source

`POST /a/<account>/lifecycle` (`engram-worker/src/lifecycle_routes.rs`)
accepts a plain JSON body under an account JWT. The edge refuses worker tokens
on this route (`account_route_credential_denial`, `lib.rs`), and the handler
refuses any request carrying the device pseudonym header. So every lifecycle
operation runs on the 900 s account JWT alone, with no device signature and no
replay protection beyond the JWT's lifetime:

| Operation | Effect | Needs a device signature? |
|---|---|---|
| `GenesisCreate` | first control record, roster, quota | No. It already carries a device-signed genesis record, verified against the chain, and is refused once genesis exists. |
| `PurgeRequest` | sets `purging`; the device-token sweep then deletes every object | Yes. It destroys the account. |
| `RetentionPolicySet` | sets `keep_generations` / `keep_days` | Yes, in both directions (see below). |
| `ReleaseEntryFloor` | releases the "never retire the last object-complete copy" floor for one entry | Yes. It removes the last-copy safeguard. |
| `ReclaimUnknown` | moves a `ProtectedUnknown` object to `DeletePending` | Yes. It queues an object for deletion. |
| `Reseed` | advances `account_generation`, sets `session_reseed_unacked` | Yes. It invalidates every device's tokens and freezes session writes. |
| `ReseedConfirm` | today: clears `session_reseed_unacked` | Yes, per device (see "Reseed family"). |
| `ReseedOverride` | today: the same effect as Confirm | Yes, by the recovery authority. |
| `QuotaSet` | sets `quota_bytes`, floored at `used_bytes` | Only when lowering: lowering to `used_bytes` stops every publish. The unsigned raise stays on the account JWT; an enrolled device raises with the signed `QuotaRaise` instead. |

Every other route that can destroy or loosen anything is already
device-credential gated, and was checked for this draft: restore, session and
roster check the device pseudonym in the DO as well as at the edge;
reclamation and `DELETE /purge` refuse account JWTs at the edge (reclamation
now checks in the DO too); `DELETE /purge` only continues a `PurgeRequest`.
`PUT /wrapper` is account-JWT reachable, but cannot replace an existing
wrapper: both the R2 write and the DO bind refuse a locator already bound to
different bytes, and which locator counts is set only by device-signed
`Genesis` / `KeyRotate` records. `POST test-retain-row` is edge-classified but
does nothing in production: the DO serves it only in a build with the
`test-hooks` feature running with the test-only `TEST_ROW_COUNTERS` binding,
and otherwise returns 404. The deploy build never has that feature.

Threat closed: whoever holds a valid account JWT (a stolen 15-minute token, a
compromised GitHub account, a compromised account service) can destroy every
backup, or strip the protections that make destruction slow, without touching
an enrolled device. Zero-knowledge encryption protects backup contents from
that party; nothing today protects their existence.

Out of scope: an operator with Cloudflare API access can delete R2 objects
directly. That is infrastructure break-glass, not an application credential.

## Design: lifecycle acts become typed control-chain records

Each signed operation becomes a control record,
`RecordBody::Lifecycle(LifecycleAct)`, whose `parent` is the current control
head. The act carries its arguments as typed, fixed-order fields in the
existing `encode_record` style. There is no JSON digest: the DO derives the
effect from the decoded record, so there is nothing to canonicalize and no gap
between what was signed and what is applied. Every device replaying the chain
can read what was done, with which arguments, by which key.

    LifecycleAct::PurgeRequest
    LifecycleAct::RetentionPolicySet { keep_generations: u64, keep_days: Option<u32> }
    LifecycleAct::ReleaseEntryFloors { floors: Vec<(device [16], entry [16], rank u64)> }   // batched
    LifecycleAct::ReclaimUnknown { objects: Vec<[u8; 16]> }                                  // batched
    LifecycleAct::Reseed { account_generation: u32 }
    LifecycleAct::ReseedConfirm { account_generation: u32 }
    LifecycleAct::ReseedOverride { account_generation: u32, devices: Vec<[u8; 16]> }
    LifecycleAct::QuotaLower { quota_bytes: u64 }
    LifecycleAct::BackupWipe                                                                 // tag 8
    LifecycleAct::QuotaRaise { quota_bytes: u64 }                                            // tag 9
    LifecycleAct::DeleteGenerations { device: [u8; 16], ranks: Vec<(u64, [u8; 16])> }         // tag 10

The two per-object acts are batched because every record counts against the
chain's 4,096-record cap.

The request to `/lifecycle` carries a credential (the account JWT, or the
signing device's own worker token; see "No login for signed acts") and the
record wire (proof that an enrolled device or the recovery authority agreed).
The DO, in ONE storage transaction:

1. decodes the record and verifies it with the existing chain verifier: signer
   authorised for this act, `parent` equals the current head, `seq` is next;
2. re-checks the head inside the transaction (not before an await);
3. applies the effect derived from the record;
4. appends the record and moves the head.

An exact replay of a committed record does not apply its effects or append again.

Signer rules:
- `Reseed`, `PurgeRequest`, `RetentionPolicySet`, `ReleaseEntryFloors`,
  `ReclaimUnknown`, `QuotaLower`, `BackupWipe`, `QuotaRaise`, `DeleteGenerations`:
  any active roster device. Under a worker token, only the token's own device.
- `ReseedConfirm`: the confirming device itself. It confirms only itself.
- `ReseedOverride`: the current recovery authority key, as projected from the
  chain (Genesis, updated by `KeyRotate` and `RecoveryReset`). The chain
  verifier already enforces this signer rule for `RecoveryReset`.

`RetentionPolicySet` is signed in both directions. "Widening" is a partial
order over two fields (with `keep_days: None` meaning unbounded) that is easy
to get wrong in the DO, and a very large window starves quota, the same
availability harm as lowering quota. It is a rare act, so one signature costs
nothing.

### DeleteGenerations act and refusals

Each pair in `ranks` is `(rank, manifest_id)`. The decoder rejects an empty
list, repeated ranks, or more than 256 ranks. The target `device` may be a
revoked computer that still has restore points. The act is an ordinary append
and cannot use the chain's last eight reserved slots.

| Check | Refusal code | `detail` shape |
|---|---|---|
| An active roster device has never reported `controlReader` or its latest report is below the required version | `delete_not_supported_by_all_computers` | `{computers: [hex pseudonym, ...]}` |
| The generation is missing or its manifest ID differs | `restore_point_changed` | `{ranks: [{generation, reason}, ...]}`; reason `changed` |
| The generation is already Removing | `restore_point_deleted` | `{ranks: [{generation, reason}, ...]}`; reason `removing` |
| The generation is the computer's head | `restore_point_is_newest` | `{ranks: [{generation, reason}, ...]}`; reason `newest` |
| A live restore pin or an open reservation protects the generation, or the open reservation scan exceeds its cap | `restore_point_in_use` | `{ranks: [{generation, reason}, ...]}`; reason `in_use` |
| An active entry floor protects the generation | `restore_point_holds_last_copy` | `{ranks: [{generation, reason}, ...]}`; reason `holds_last_copy` |

The Worker checks reader compatibility before the rank checks. Among the rank
checks, the first match in table order determines each rank's reason. The
earliest matching check across all ranks supplies the code, and `detail.ranks`
lists every failing rank, including those with a different reason. Nothing
changes on refusal. On success the Worker atomically moves the named rows to
Removing, stamps `quarantined_at` with the completed-scan counter, arms the
retention task, and appends the record. The act does not delete objects
directly. Removing rows no longer contribute to a new sweep mark; a mark
taken before the act still protects them until the next daily mark. Object
deletion still requires a second sighting and a claim-time check for live
contributors.

### Reseed family

Today `ReseedConfirm` and `ReseedOverride` are the same match arm: either one
clears a single global flag. So one account-JWT call named "confirm" reopens
writes over every device that never confirmed, which is the full override
authority. The design replaces the flag with state:

- `Reseed` records the new generation and the set of devices that must
  confirm (every unrevoked roster device except the signer).
- `ReseedConfirm { generation }` removes its own signer from that set, and only
  for the current generation.
- Writes reopen when the set is empty.
- `ReseedOverride { generation, devices }` removes named devices without their
  signature. Only the recovery authority can sign it.

Human cost, stated plainly: the recovery private key exists only inside the
sealed recovery wrapper, so an Override needs the user's recovery code. That is
deliberate: overriding a device that never came back is the step a thief most
wants.

## Shipped alongside (independent of this design)

- `Reseed` accepted any generation greater than the current one, but token mint
  and verification narrow the generation to u32 and no operation can lower it.
  One account-JWT request with 2^32 would have stopped every device minting a
  token for good, including the device-token purge sweep. Fixed in `e2485c8`:
  the DO requires exactly current+1, within u32.
- Reclamation relied only on the edge deny table. The DO now also requires
  the device pseudonym header (`e2485c8`).
- Recovery must work before any of this can be enforced, because "lost every
  device" is recovered by re-enrolling one through `RecoveryReset` and then
  signing with it. The review found the module's `control_append` computes the
  new head as BLAKE3 of the record wire, while the Worker requires
  `control::record_hash`. If that holds, every control append (second-device
  enroll, revoke, key rotation, recovery) is refused today. A fix with a
  real-Worker recovery trial is in progress. This design ships only after that
  trial passes.

## Rollout conditions

1. Recovery works end to end against the real Worker (the item above).
2. Every enrolled device runs a module that decodes `RecordBody::Lifecycle`
   before the DO accepts the first one. An unknown record tag fails closed in
   every chain reader, so an old module could not sync past it and could never
   mint again. On the single-device account today this is one placement; it
   must be a checked gate before there is a second device.
3. The roster CAS route (`ControlHeadCas`) refuses `Lifecycle` records. They
   enter only through the lifecycle executor, so a signed record can never
   exist without its effect.
4. Publish re-checks the control head inside its commit transaction. Today the
   head is compared before awaited R2 checks, so a head move during those awaits
   is not seen. Roster changes already open this window, and every lifecycle
   act would add another.

In signed device authentication, each device reports `controlReader`, the
version of its control-chain decoder. The Worker accepts `DeleteGenerations`
only when every active roster device's latest report is at least `1`, the
first version that decodes the act. A lower later report replaces a higher
one. Once an account has used the act, rolling the Worker back to a build that
cannot decode `DeleteGenerations`, or enrolling or downgrading an Engram
client to such a build, is unsupported. Those builds cannot read the account's
control chain after the act is appended.

## What a head move costs other devices, checked at source

Every publish begins with a sealed sync (`publish_generation`, `main.rs`,
around line 9181), which is JWT-free and moves the local head forward. A
device whose publish is refused mid-commit with `control_head_mismatch`
therefore recovers on its next scheduler tick: it syncs, re-mints, and resumes
the publish from its stored reservation, with uploaded batches preserved. The
cost is one failed attempt. The purge flow syncs before minting too, and the
mint is exempt from the purge fence, so a device can still run the purge sweep
after its own `PurgeRequest` moves the head.

## Client side

The module already holds the device key, so the management operations that
send these acts (`engram.retention_set`, `engram.release_entry_floors`, `engram.purge`,
`engram.quota_set`, `engram.backup_wipe`, `backup.delete_restore_points`, and the
cutover tooling for reseed) build and sign the record and send it under the
device's own worker token, reading `/chain` with
that token too. A configured account JWT is used only when no worker token can
be minted; it is never needed. Device signatures are not evidence of current
operator approval: the module holds those keys even when a local program is
the caller. Destructive and secret-bearing management operations therefore
also require a fresh daemon-mediated presence approval (Touch ID on macOS)
when the operation starts. Every refusal fails closed, and a new operation
asks again; resuming a recorded backup wipe or purge does not, because the
person approved that exact recorded act. See
`SCHEMAS.stage2.md`, "Operator approval", for the methods, named refusals and
caller timeout. `ReseedOverride` tooling still requires the recovery code as
well.

For Engram, the daemon may answer `operator.confirm` without prompting only on
a trusted route from the Alfonso desktop app (`alfonso-desktop`), and only for
the routine requests identified in `SCHEMAS.stage2.md`. Neither a quota lowering
nor a restore-point deletion can use that path. If the daemon cannot prompt
when presence is required, it refuses with
`operator_presence_unavailable` and a reason in `detail.daemonCode`, such as
`no_presence`. An older daemon that does not advertise
`operator.confirm` refuses with `operator_confirm_failed` and
`detail.daemonCode` `unsupported_control_frame`. Every branch refuses before
the operation is entered, and every refusal fails closed.

## Open item not settled here

Reclamation requests carry a client-supplied `now_ms`
(`reclamation_routes.rs`: `Demote`, `ReconstructionReclaim`). A device could
supply a future time. Whether grace windows are enforced against the DO clock
or this value needs checking. It is device-gated, so it is outside this design's
threat model (a JWT holder), but a compromised device is the next one.
