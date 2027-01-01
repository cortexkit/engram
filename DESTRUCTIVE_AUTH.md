# Device co-signature for destructive lifecycle operations

`RecordBody::Lifecycle` (record tag 7) uses the lifecycle acts and signer rules
below. Batches are capped at `LIFECYCLE_BATCH_MAX` (1,024) and refused when
empty or repeating an entry. The lifecycle route's `signed_act` verifies,
applies and appends in one transaction. It refuses the old JSON operations
with `lifecycle_record_required`. Reseed confirmation is per device
(`v2_reseed_pending`); roster CAS refuses lifecycle records, and publish
rechecks the control head inside its commit transaction. The module operations
`engram.retention_set`, `engram.release_entry_floors`, `engram.purge`, `engram.backup_wipe` and
`engram.quota_set` (lowering with `QuotaLower`, raising with `QuotaRaise`) and
`backup.delete_restore_points` (with `DeleteGenerations`)
sign their records. Signed acts do not need the account JWT: see
"No login for signed acts" below. No module operation sends `Reseed`, `ReseedConfirm`,
`ReseedOverride` or `ReclaimUnknown`; those are left to
tooling. The rollout requirement that all readers understand lifecycle records
is not enforced by code. Destroying cloud backups requires a signature from an
enrolled device; a GitHub login alone does not authorize destruction.

## No login for signed acts

An enrolled machine does not need a GitHub login for signed actions. Each
destructive operation requires one approval (Touch ID on macOS), not another
approval when resuming an operation that the cloud has already taken in.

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
Presence (Touch ID) is asked when an operation starts. Resuming an act that the
cloud has taken in (a backup wipe journal past `prepared`, a purge intent) does
not ask again, because nothing more is sent. A backup wipe that may not have
reached the cloud asks again: until it is sent, the other computers go on backing
up, and the wipe would delete that, too.

While a backup wipe runs, the account still serves token mint (`/auth`),
sealed sync, `GET /chain` and `GET /roster`. They touch only rows the wipe
keeps (nonces, roster and key bindings, the control chain and head,
registers), and a device needs them to re-mint after its own wipe act moved
the head, so a wipe that outlives any token finishes on resume.

## Which operations require a device signature

The lifecycle route distinguishes `signed_act` from the account-JWT-only
bootstrap operations. The following table describes when the operation needs
a separate device co-signature:

| Operation | Effect | Needs a device signature? |
|---|---|---|
| `GenesisCreate` | first control record, roster, quota, the starting retention policy (7 backups, 7 days) | No. It already carries a device-signed genesis record, verified against the chain, and is refused once genesis exists. |
| `PurgeRequest` | sets `purging`; the device-token sweep then deletes every object, and the Worker finishes alone if the device stops asking | Yes. It destroys the account. |
| `RetentionPolicySet` | sets `keep_generations` / `keep_days` | Yes, in both directions (see below). |
| `ReleaseEntryFloor` | releases the "never retire the last object-complete copy" floor for one entry | Yes. It removes the last-copy safeguard. |
| `ReclaimUnknown` | moves a `ProtectedUnknown` object to `DeletePending` | Yes. It queues an object for deletion. |
| `Reseed` | advances `account_generation`, sets `session_reseed_unacked` | Yes. It invalidates every device's tokens and freezes session writes. |
| `ReseedConfirm` | removes the signer from the set of devices that must confirm | Yes, per device (see "Reseed family"). |
| `ReseedOverride` | removes named devices from that set | Yes, by the recovery authority. |
| `QuotaSet` | sets `quota_bytes`, floored at `used_bytes` | Only when lowering: lowering to `used_bytes` stops every publish. The unsigned raise stays on the account JWT; an enrolled device raises with the signed `QuotaRaise` instead. |

Other destructive routes are also device-credential gated: restore, session
and roster check the device pseudonym in the DO as well as at the edge;
reclamation and `DELETE /purge` refuse account JWTs at the edge (reclamation
now checks in the DO too); `DELETE /purge` only continues a `PurgeRequest`.
`PUT /wrapper` is account-JWT reachable, but cannot replace an existing
wrapper: both the R2 write and the DO bind refuse a locator already bound to
different bytes, and which locator counts is set only by device-signed
`Genesis` / `KeyRotate` records. `POST test-retain-row` is edge-classified but
does nothing in production: the DO serves it only in a build with the
`test-hooks` feature running with the test-only `TEST_ROW_COUNTERS` binding,
and otherwise returns 404. The deploy build never has that feature.

Out of scope: an operator with Cloudflare API access can delete R2 objects
directly. That is infrastructure break-glass, not an application credential.

## Lifecycle acts are typed control-chain records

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
| The generation is the head of a computer on the roster | `restore_point_is_newest` | `{ranks: [{generation, reason}, ...]}`; reason `newest` |
| A live restore pin or an open reservation protects the generation, or the open reservation scan exceeds its cap | `restore_point_in_use` | `{ranks: [{generation, reason}, ...]}`; reason `in_use` |
| An active entry floor protects the generation, and its computer is on the roster or keeps another generation | `restore_point_holds_last_copy` | `{ranks: [{generation, reason}, ...]}`; reason `holds_last_copy` |

The Worker checks reader compatibility before the rank checks. Among the rank
checks, the first match in table order determines each rank's reason. The
earliest matching check across all ranks supplies the code, and `detail.ranks`
lists every failing rank, including those with a different reason. Nothing
changes on refusal. On success the Worker atomically moves the named rows to
Removing, stamps `quarantined_at` with the completed-scan counter, arms the
retention task, and appends the record. The act does not delete objects
directly.

A computer that was taken off the account gets no newer backup, so its head and
its entry floors would hold its last backups for good. For a target device that
isn't on the roster, the head check therefore doesn't apply. The entry floor check
doesn't apply if the act names every generation of that device that isn't Removing
yet: a last copy may go with everything, but not unnoticed with one old backup.
The act also releases the entry floors at the named ranks and clears the stored
head if a named generation is the head. The roster is read in the transaction that takes
in the act, whatever the signer saw before. Generations that the act doesn't
name stay and age by the retention policy. Only the signed act does this:
leaving the roster alone changes no protection.

Removing rows no longer contribute to a new sweep mark; a mark
taken before the act still protects them until the next daily mark. Object
deletion still requires a second sighting and a claim-time check for live
contributors.

### Reseed family

Reseed confirmation is tracked per device:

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

`Reseed` requires exactly the current generation plus one, within `u32`.

## Rollout conditions

1. Verify recovery end to end against the real Worker: re-enroll a device
   through `RecoveryReset`, then use that device to sign an operation.
2. Every enrolled device runs a module that decodes `RecordBody::Lifecycle`
   before the DO accepts the first one. An unknown record tag fails closed in
   every chain reader, so an old module cannot sync past it or mint a new token.
3. The roster CAS route (`ControlHeadCas`) refuses `Lifecycle` records. They
   enter only through the lifecycle executor, so a signed record can never
   exist without its effect.
4. Publish re-checks the control head inside its commit transaction, after
   awaited R2 checks, so a head move during those checks is not missed.

In signed device authentication, each device reports `controlReader`, the
version of its control-chain decoder. The Worker accepts `DeleteGenerations`
only when every active roster device's latest report is at least `1`, the
first version that decodes the act. A lower later report replaces a higher
one. Once an account has used the act, rolling the Worker back to a build that
cannot decode `DeleteGenerations`, or enrolling or downgrading an Engram
client to such a build, is unsupported. Those builds cannot read the account's
control chain after the act is appended.

On the roster route, the signed `controlReader` report gates `RecoveryRenew`
at reader 2 and `RecoveryLock` at reader 3. Version 0.1.9 reads `RecoveryLock`
without writing it, so that undoing the update to 0.1.10 leaves a program that
can read the account's history.

## What a head move costs other devices

Every publish begins with a sealed sync, which is JWT-free and moves the
local head forward. A device refused mid-commit with `control_head_mismatch`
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
asks again; resuming a backup wipe or purge that the cloud has taken in does
not, because it sends nothing more. See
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
