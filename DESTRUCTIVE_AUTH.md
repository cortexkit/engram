# Device co-signature for destructive lifecycle operations

Status: design draft, not implemented. Decision owner: Ufuk, who ruled on
2026-09-23 that destroying cloud backups must require a signature from an
enrolled device, not a GitHub login alone.

## The gap, at source

`POST /a/<account>/lifecycle` (`engram-worker/src/lifecycle_routes.rs`)
accepts a plain JSON body under an account JWT. The edge refuses worker
tokens on this route (`account_route_credential_denial`, `lib.rs`), and the
handler refuses any request carrying a device pseudonym header. So every
lifecycle operation runs on the 900 s account JWT alone, with no
device signature and no replay protection beyond the JWT's own lifetime:

| Operation | Effect | Destructive or authority-reducing? |
|---|---|---|
| `GenesisCreate` | first control record, roster, quota | No: already carries a device-signed genesis control record, verified against the chain. Refused once genesis exists. |
| `PurgeRequest` | sets `purging`; every mutation is then refused and the device-token sweep deletes every object | Yes: destroys the account. |
| `RetentionPolicySet` | sets `keep_generations` / `keep_days` | Yes when it shrinks: it is the bound retirement destroys to. |
| `ReleaseEntryFloor` | releases the "never retire the last object-complete copy" floor for one entry | Yes: removes the last-copy safeguard. |
| `ReclaimUnknown` | moves a `ProtectedUnknown` object to `DeletePending` | Yes: queues an object for deletion. |
| `Reseed` | advances `account_generation`, sets `session_reseed_unacked` | Yes: invalidates every device's worker tokens (they carry the generation) and freezes session writes. |
| `ReseedConfirm`, `ReseedOverride` | clear `session_reseed_unacked` | Override is authority: it reopens writes over devices that never confirmed. |
| `QuotaSet` | sets `quota_bytes`, floored at `used_bytes` | Lowering it to `used_bytes` stops every publish (availability, not data loss). Raising it is harmless. |

`DELETE /purge` (the sweep) is admitted only to device worker tokens, but it
only continues a `PurgeRequest`; the decision itself is JWT-only.

Threat this closes: whoever holds a valid account JWT (a stolen 15-minute
token, a compromised GitHub account, or a compromised account service that
mints JWTs) can destroy every backup, or strip the protections that make
destruction slow, without ever touching an enrolled device. The zero-knowledge
design protects backup *contents* from such a party; it does not today protect
their *existence*.

Out of scope: an operator with Cloudflare API access can delete R2 objects
directly. That is infrastructure break-glass and is not an application
credential.

## Requirement

Each destructive operation above needs BOTH:
1. the account JWT (a human proved account ownership), and
2. an Ed25519 signature by a key currently in the account's roster, over the
   exact operation, bound so it cannot be replayed or reused for a different
   operation or account.

Recovery when every device is lost: the user first runs recovery (the
recovery code re-enrols a new device through `RecoveryReset`), then signs with
that device. The two reseed-reopen operations are the exception: `ReseedOverride`
exists for devices that will never return, so it is signed by the recovery
authority key recorded in genesis / the latest `KeyRotate`, not by a roster
device.

Raising quota stays JWT-only (it destroys nothing); lowering needs the device
signature. `GenesisCreate` is unchanged.

## Two mechanisms

### A. Lifecycle acts become control-chain records

Add `RecordBody::Lifecycle { operation: u8, body_digest: [u8; 32], ts }`.
The client signs a record whose `parent` is the current control head and whose
`body_digest` is BLAKE3 over a canonical encoding of the operation's
arguments. The DO verifies it with the existing chain verifier (signer in
roster, or the recovery authority for `ReseedOverride`; parent equals head;
seq is next), checks the digest against the JSON arguments it is about to
apply, and appends the record and applies the effect in one transaction.

- Replay: impossible by construction; the record's parent is the head it
  moves.
- Audit: the account keeps a signed, ordered record of who destroyed or
  loosened what, readable by every device.
- Cost: every destructive act moves the control head. The worker-token mint
  (`auth_routes.rs:75`) and every publish (`routes_v2.rs:295`) fence on head
  EQUALITY, so each other device is refused until it syncs. Sealed sync is
  JWT-less, so a stale device can recover on its own, but a head move on
  a live multi-device account is a real event. Purge is terminal anyway.

### B. Signed request envelope, head unchanged

The request carries `{operation, args, lifecycle_seq, control_head, ts,
signer_pubkey, sig}` where the signature covers a domain-separated encoding
of account id and every other field. The DO checks the signer is in the roster
(or is the recovery authority, for `ReseedOverride`), `control_head` equals the
current head, `ts` is within `MAX_ENVELOPE_WINDOW_MS`, and `lifecycle_seq`
equals a new register plus one, then increments the register in the same
transaction as the effect.

- Replay: the monotonic `lifecycle_seq` register makes each signature
  single-use without a nonce table.
- Audit: none unless we also write a row. Nothing a second device can
  verify later.
- Cost: no head movement, so no other device is disturbed.

### Recommendation

A. The operations in question are rare, deliberate and user-initiated, and
"who deleted my backups, signed by which device" is exactly what a user needs
to be able to answer afterwards. The head move is the same event a roster
change already causes, and sealed sync is the designed recovery. B's
advantage (no head move) matters for frequent operations, and these are not
frequent.

## Client side

The module already holds the device key. The management ops that send these
(`engram.retention_set`, `engram.purge`, `engram.quota_set`, and the cutover
tooling that sends `Reseed*`) build and sign the record and send it with the
JWT they already require. There are no new human steps: the tap that produces
the JWT is still the only human act.

## Questions for review

1. Is the operation classification complete? Is there any other
   JWT-only path to destruction (for example `/wrapper` PUT replacing the
   recovery wrapper, `/restore`, or `/reclamation`)?
2. A vs B: does the head move in A create a stranding or ordering hazard
   the sealed-sync recovery does not cover? Consider a destructive record
   landing while another device's publish is mid-commit.
3. Is canonicalising the JSON arguments into `body_digest` sound, or should
   the arguments move into the record body itself?
4. Should `RetentionPolicySet` that only widens the window stay JWT-only, like
   raising quota?
5. `ReseedOverride` signed by the recovery authority: is that key reachable
   on the path where it is needed, and is anything else in the reseed family
   exploitable by a JWT holder today (for example `Reseed` alone, which
   invalidates every device's tokens)?
