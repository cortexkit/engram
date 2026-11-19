# Stage-2 management operation schemas

All requests are `{ "method": string, "params": object }` on the module
management route. Responses are `{ "result": object }`; a rejected request
is a typed route error. Hex strings are lowercase and fixed-width.

All management, `agent-sync`, and `session-door` replies are capped at
**4,194,283 serialized JSON body bytes**, including `result` wrappers and JSON
escaping, to fit a 4 MiB daemon frame with its 21-byte header. An oversized
success or error is replaced with the typed error `response_too_large`, with
`detail.cap` and `detail.serializedBytes`. No lists or payloads are silently
truncated. This is a reply refusal, not rollback: a mutating operation may
already have completed. Narrow a query (for example by session or generation,
or a smaller page) before retrying; do not blindly repeat a mutation.

## Operator approval

Destructive and secret-bearing management requests require a fresh approval
from the person at the machine through the daemon's operator confirmation
(Touch ID on macOS). Arguments
are validated before confirmation, and a refusal never enters the operation.
`confirm:true` and confirmation phrases remain required where documented;
they do not replace operator presence. Callers must allow **at least 300 s**
for a gated call (the confirmation exchange alone may take 290 s).

Presence is macOS-only today, but the locked daemon advertises
`operator.confirm` on every system. On Windows its provider reports no
presence, so every gated method below refuses before it enters the operation
with `operator_presence_unavailable`. On Linux it refuses the same way,
because polkit agents may show only a fixed message and a person must
see what they approve. Both refusals carry `detail.daemonCode` with a reason
such as `no_presence`. These operations stay refused on both systems until the
daemon ships a presence provider there. An older daemon that does not
advertise `operator.confirm` refuses with `operator_confirm_failed` and
`detail.daemonCode` `unsupported_control_frame`. Every branch refuses before
the operation is entered.

Gated methods: `engram.purge`, `engram.backup_wipe`, `engram.unenroll`, `engram.retention_set`,
`engram.quota_set`, `engram.enroll`, `engram.recover`,
`engram.recovery_confirm`, `engram.revoke`, `engram.enroll_approve`,
`engram.enroll_complete` when installing `approveBlob`,
`engram.export_generation`, `engram.generation_retirement_backfill`,
`restore.run` except `dryRun:true`, `restore.unit`, `session.force_take`,
and `session.park_repair`. Read-only status, capture, verify, ordinary backups
and coordinated session writes/handoff do not require presence.

`engram.backup_wipe` accepts optional boolean `fresh` (default `false`), plus
`workerUrl` and an optional `accountJwt`. The first call durably
records its signed wipe act before sending it. Without a local journal, a
default call may start only the first clean start of an unready account. A
ready account refuses with `backup_wipe_fresh_required`; a running wipe is
joined without signing another act. The join intent is durable while the
cloud wipe runs, and is bound to the verified act after completion.
Calls without `fresh` resume
that same act, including local clearing and control-chain synchronization;
after completion they return its recorded result without another cloud wipe.
One call waits up to ten minutes for the cloud wipe; a longer wipe finishes on
a later call. When the resume finds this device already has a publication
head on the wiped account, it records the wipe complete without clearing local
backup state, which now describes that publication.
`fresh:true` explicitly requests another destructive wipe and still requires
operator confirmation. It refuses while any phase of the recorded wipe is
incomplete. A ready cloud account alone never requests a fresh wipe. While a
recorded wipe is incomplete, captures still stage, but publication and session
uploads wait (`publish_backup_wipe_pending`, not a capture failure).

An enrolled device needs no account JWT for `engram.backup_wipe`,
`engram.purge`, `engram.retention_set` or `engram.quota_set` (raising or
lowering): each sends a record signed by this device, under this device's
own worker token, and reads `/chain` with that token. Account credentials are
never read from disk: settings supply `workerUrl` alone, including for session
renewal and uploads. Enrollment (`engram.enroll`), unsigned quota changes and
total-loss recovery (`engram.recover`) take a fresh `accountJwt` in the call.
Cloud enrollment without it refuses with `account_jwt_required`;
`localOnly:true` enrolls without an account token.

| Refusal code | Meaning |
| --- | --- |
| `operator_declined` | The person declined, the daemon withdrew the request, or decline backoff refused it. |
| `operator_presence_unavailable` | Presence could not be established, the connection/deadline failed, the reply was malformed, or the daemon returned an unknown code. |
| `operator_confirm_failed` | The daemon lacks `operator.confirm`, rejected the summary, or does not permit this module/caller route to request confirmation. |

These errors include `detail.daemonCode` with the daemon's refusal code (or
a local diagnostic such as `unsupported_control_frame` for an older daemon).
Every failure refuses the operation. Approval authorizes only that one
in-flight operation: recovery-code redisplays and idempotent sets ask again,
and no approval is cached. One operation asks once: a call without `fresh`
that resumes this device's recorded, unfinished `engram.backup_wipe`, and an
`engram.purge` call that resumes this device's recorded purge, ask nothing,
because the person already approved that exact recorded act and the resume
sends no new one. A fresh operation asks again. Long or unsafe summaries
are refused with `invalid_request`, never truncated. Caller-provided values
are quoted and control, invisible and non-ASCII characters are escaped.

## Engram settings

The daemon-managed declaration uses the user layer of
`cortexkit/engram.jsonc` under `$XDG_CONFIG_HOME`, or `$HOME/.config` when XDG
is unset. Those are the daemon's only accepted locations; managed startup never
declares an APPDATA or USERPROFILE fallback. All settings apply live; none are
workspace or project settings. Activation remains disabled.
While disabled, Engram reads the file whenever work needs settings using its
legacy resolver (`$XDG_CONFIG_HOME`, then on Windows `%APPDATA%` or
`%USERPROFILE%\AppData\Roaming`, then `$HOME/.config`), so edits take effect
without a restart.

When activation is enabled, startup converts a recognized old file before
sending the daemon declaration: comments stay in place, the old map and retired
keys are replaced, and the original bytes are saved owner-only in Engram's
module data directory with a UTC-stamped
`engram.jsonc.pre-settings-conversion-*` name. Replacement is atomic and keeps
the user file's permissions. If only the old Windows fallback file exists, the
converted document is written at the canonical path before the fallback is
removed. When both exist, only the canonical file is converted and the fallback
is ignored. An unrecognized or unwritable file is left alone and reported in
health without preventing startup. After activation, Engram uses the daemon's
snapshot, or reads once at startup on older daemons that do not support settings
delivery.

| Setting | Default | Meaning |
| --- | --- | --- |
| `workerUrl` | `""` | No cloud worker when empty. Use HTTPS, or HTTP with exactly `localhost`, `127.0.0.1` or `[::1]`. Queries and fragments are refused; trailing slashes are removed when used. |
| `meteredUploadOptin` | `false` | Allow scheduled uploads on metered networks. |
| `restoreKinds` | `[]` | Ordered array of `{ "kind": "session", "participants": [{ "module": "broca", "paths": ["wal/{id}.wal"], "source": "wal/{id}.wal" }] }` entries. Kind names are unique and nonempty, participants are nonempty and run in order, and each module name is nonempty. `paths` and `source` may be omitted; templates must be relative without traversal. |

Managed settings refuse unknown keys, `null`, and the old map form of
`restoreKinds`. The fallback still accepts that map and warns that `jwtPath`
is ignored and the token file can be deleted. `workspaceRoots` was replaced by
tracked `.engram` files; neither retired key belongs in the managed document.
An invalid delivery is reported by Engram without replacing the last usable
settings. The daemon reports invalid edits it does not deliver.

## Restore refusals

### `target_in_use`

Another program holds a restore target open in a way that forbids deleting
or renaming it (a Windows sharing conflict). The error carries `detail.path`,
the target that is in use, and means that target is unchanged. Close what
holds it open and call the method again; there is no automatic retry and no
resume.

- `restore.run` installs entries one after another, each committed before the
  next starts. The refused entry's live target is unchanged, entries committed
  earlier in the same call stay committed and are listed in the message, and
  later entries are not installed. Before the reply, the prepared temporary
  trees of every entry that had not begun installing are removed, so a retry
  is a fresh `restore.run` that prepares again (use `paths` to name only the
  entries still to restore). If a sharing conflict appears during the swap
  itself, the entry is first rolled back to its original; if that rollback
  fails, the reply is `restore_failed` instead and boot recovery finishes it.
  A permission failure (access denied) keeps its existing error code unless
  probing the target again finds it held open.
- `restore.unit` never installs into a live target itself; the owners import
  from a private handoff tree. It returns `target_in_use` only when the
  handoff tree left by an earlier attempt of the same run cannot be removed
  because an owner still holds it open; `detail.path` names that tree.
  Nothing has been materialized or imported by the refused call, and owners
  that already imported in earlier attempts keep their import and are listed
  in the message. A handoff tree that cannot be removed after an owner's
  import returns `cleanup_failed`, as before.

## What capture does not record

Capture does not record every kind of file metadata on any OS:

- Access-control lists, owner and group, extended attributes and extended ACLs
  are not captured, and alternate data streams are not captured on any OS: a
  Windows file carrying a zone marker or a class id is stored as its unnamed
  stream only. Neither loss is detected per item or reported by name.
- Windows records no executable bit: a captured file is `0o444` when it is
  read-only and `0o644` otherwise, and a restored file is only as writable as
  its recorded owner-write bit says.

## Private data on Windows

Engram's data directory, its per-run `staging`, `restore`, `restore-backups`
and `restore-unconsented` directories, the target-local restore scratch
directories, the keystore, exports, `records/`, the session read cache and
the `restore.unit` handoff tree are created owner-only: owned by the current
user with a protected DACL that grants only that user. At startup engram
reapplies that DACL to each of them that an older version left wider and
logs each changed path. It never follows a symlink, junction or mount point
and never descends into restored payload or moved-aside originals. An entry
it cannot repair makes keystore load refuse, so `backup.status` and health
report it in `keystoreError` with the path and the remedy.

Windows gaps of restore:

- Moved-aside originals (the undo tree, `restore-backups` and
  `restore-unconsented`) keep their own DACL, so they stay readable by exactly
  the principals that could read them before the restore.
- A symlink item is restored as a placeholder file and reported, never as a
  real link.
- An entry holding a name Windows cannot hold (an alternate data stream, a
  reserved device name, a trailing dot or space, or one of `<>:"|?*`) cannot
  be restored on Windows, and there is no per-item exclusion: restore the other
  entries with the `paths` filter. Capture of such a name on Windows is skipped
  and reported as unrepresentable, never read under a normalized name.
- A restore whose prepared parent and live target share no volume identity (a
  UNC path, an SMB share, a mapped network drive or a `subst` drive) is
  refused, because same-volume cannot be proven there.
- Capture treats every reparse point as a link. Files that are reparse points
  for another reason, such as OneDrive or other cloud-storage placeholders,
  are skipped and never followed or read; the capture report does not list
  them.
- Windows restores under paths longer than about 248 characters fail until
  the shared library supports long paths.

## Session lifecycle

### `session.admit`

Request: `{ "sessionRef": "<32 hex>" }`

Response:
`{ "sessionRef": "<32 hex>", "classification": { "term": u64,
"baseTokenHash": "<64 hex>", "cloudDurable": bool },
"durableWatermark": u64|null, "tokenSeq": u64 }`.
The classification is committed to the store before the response is sent.

The separate `session-door` internal service uses
`session.admit {sessionRef, fromOffset, bytes}` (hex payload) and
`session.read {sessionRef, fromOffset, limit, cutId?}` (raw-byte limit).
Both are capped at **1,048,576 raw bytes (1 MiB)** per call, independent of
the caller's stream label. Oversized calls return `record_too_large` with
`detail.cap: 1048576`; admission checks before decoding. This wire cap leaves
room for doubled hex bytes and JSON fields in the daemon's 4 MiB frame,
separately from the writer's 3 MiB stored-record ceiling including framing.
See `SESSION_WRITER_CONTRACT.md`, "Participant door", for the full contract.

### `session.stop_eval`

Request: `{ "sessionRef": "<32 hex>" }`

Response: `{ "sessionRef": "<32 hex>", "evaluated": true,
"leaseState": string }`.

### `session.seed_fence`

Request: `{ "sessionRef": "<32 hex>", "tokenFenceEpoch": u64 }`

Response: `{ "sessionRef": "<32 hex>", "fenceEpoch": u64,
"cloudTerm": u64 }`.

### `session.status`

Request: `{}` or `{ "sessionRef": "<32 hex>" }`

Response: `{ "sessions": [{ "sessionRef": "<32 hex>", "leaseState":
string, "pubOk": string, "term": u64, "tokenLastSeq": u64,
"tokenLastHash": "<64 hex>"|null, "durableWatermark": u64|null,
"ackThroughSeq": u64, "acquireId": "<32 hex>"|null }] }`.

### `session.register`

Request: `{ "sessionRef": "<32 hex>" }`

Response: `{ "sessionRef": "<32 hex>", "registered": true,
"publication": "pending_cloud_registration" }`.

### `session.handoff`

Request: `{ "sessionRef": "<32 hex>" }`

Response: `{ "sessionRef": "<32 hex>", "leaseState": "handoff",
"finalFoldRequired": true }`.

### `session.force_take`

Request: `{ "sessionRef": "<32 hex>", "confirm": true }`

Response: `{ "sessionRef": "<32 hex>", "leaseState": "takeover_verify",
"acquireId": "<32 hex>", "force": true }`.
`confirm` must be exactly boolean `true`.

### `session.park_repair`

Request: `{ "sessionRef": "<32 hex>", "retryGeneration": u64 }` or
`{ "sessionRef": "<32 hex>", "abandon": true }`

Response: `{ "sessionRef": "<32 hex>", "leaseState": string,
"retryGeneration": u64|null, "abandoned": bool }`.

### `session.fork_publish`

Request: `{ "sessionRef": "<32 hex>", "baseTokenHash": "<64 hex>" }`

Response: `{ "sessionRef": "<32 hex>", "forkSessionRef": "<32 hex>",
"forkNonce": "<32 hex>", "registered": bool,
"publication": string }`. The nonce is stored before any publication side
 effect, so retrying the same base returns the same identity.

### `session.retire`

Request: `{ "sessionRef": "<32 hex>" }`

Response: `{ "sessionRef": "<32 hex>", "retired": true,
"terminalRootPreserved": true }`.

## Root gossip

### `engram.roots`

Request: `{}` to read the persisted root set, or
`{ "peerRoots": "<hex encoded canonical root set>" }` to validate a peer
set monotonically before returning local roots.

Response: `{ "version": 1, "encoded": "<hex>", "live": [{ "sessionRef":
"<32 hex>", "tokenHash": "<64 hex>", "tokenSeq": u64 }], "retired":
[{ "sessionRef": "<32 hex>", "terminalHeaderHash": "<64 hex>",
"terminalTokenSeq": u64 }] }`. The retired root is derived by the session
DO from its current ancestry-header hash and terminal token sequence; clients
cannot supply or replace it. Its canonical 48-byte form is the 32-byte
header hash, eight zero bytes, and the terminal sequence as a big-endian u64.
A regression or continuation past a retired root returns
`root_equivocation`.


## `backup.status` signals

`backup.status` reports `signals`, the scheduler's most recent power and
network sample. It is `null` before the first sample, which happens on the
scheduler's first tick; otherwise it is:

```json
{ "sampledAt": <unix seconds>,
  "power": { "value": "ac" | "battery" | "unknown", "source": "<provider>" },
  "networkCost": { "value": "unmetered" | "metered" | "unknown", "source": "<provider>" } }
```

The status call reads the stored sample and never probes; a probe can block
for its whole timeout, and a status read must not wait on one.

| OS | `power.source` | `networkCost.source` |
| --- | --- | --- |
| macOS | `pmset` (unknown when it fails, times out or is unparsable) | `none` |
| Linux | `power_supply_class` (unknown when unreadable or empty) | `networkmanager` (unknown when busctl fails, or `Metered` is 0 or malformed) |
| Windows | `GetSystemPowerStatus` (unknown on `ACLineStatus` 255 or an API failure) | `none` |

`source` names the provider the OS attempted, whatever the outcome; `none`
appears only where the OS has no provider, and then `value` is always
`unknown`. An unknown network class is still treated as unmetered for
uploading, so a missing answer never stops a scheduled upload on its own.

## Agent-sync internal service

The internal `agent-sync` service exposes `identity_log.append`, `identity_log.read`, `record.read`, `record.read_many` and `record.cas`. Entorhinal, the module that owns agent identities and moves, keeps checkout and move semantics in opaque `record.*` bodies; the service does not expose `claim.read`, `claim.move` or `claim.force`. A request using one of those retired method names is refused with `invalid_request` like any other unknown method.

The Worker has no checkout-claim HTTP routes. Rows already stored in existing accounts remain so this release does not rewrite or delete customer data; no route reads or changes them, and account purge removes them with the other account rows. New accounts do not create the retired claim table.
