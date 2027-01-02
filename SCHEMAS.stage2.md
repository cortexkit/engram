# Stage-2 management operation schemas

All requests are `{ "method": string, "params": object }` on the module
management route. Responses are `{ "result": object }`; a rejected request
is a typed route error. Hex strings are lowercase and fixed-width.

A request on a connection that the daemon hasn't bound refuses with
`caller_forbidden`. If Engram can't tell whose connection it is, because of an earlier
internal failure, every request refuses with `internal_error` until Engram is
restarted.

## Common reply limit

All management and `session-door` replies are capped at
**4,194,283 serialized JSON body bytes**, including `result` wrappers and JSON
escaping, to fit a 4 MiB daemon frame with its 21-byte header. An oversized
success or error is replaced with the typed error `response_too_large`, with
`detail.cap` and `detail.serializedBytes`. No lists or payloads are silently
truncated. This is a reply refusal, not rollback: a mutating operation may
already have completed. Narrow a query (for example by session or generation,
or a smaller page) before retrying; do not blindly repeat a mutation.

## Operator approval

Destructive and secret-bearing management requests require a fresh approval
from the person at the machine through the daemon's operator confirmation.
Arguments are validated before confirmation, and a refusal never enters the
operation.
`confirm:true` and confirmation phrases remain required where documented;
they do not replace operator presence. `engram.revoke` doesn't need `confirm`
(see [Removing a computer and recovery](#removing-a-computer-and-recovery)). Callers must allow **at least 300 s**
for a gated call (the confirmation exchange alone may take 290 s).

The daemon uses Touch ID on macOS, Windows Hello (or a secure-desktop
credential prompt) on Windows, and polkit on Linux. Engram sends the operation
summary to the daemon and uses its confirmation result. When the daemon
cannot ask for operator presence, the method refuses with
`operator_presence_unavailable` and a `detail.daemonCode` such as
`no_presence`. An older daemon that does not advertise `operator.confirm`
refuses with `operator_confirm_failed` and `detail.daemonCode`
`unsupported_control_frame`.

The manifest's `confirm_operations` lists `engram.quota_set`,
`engram.generation_retirement_backfill`, `session.park_repair`, `backup.pause`,
and `backup.resume`. For these
routine requests, Engram adds `"kind":"operation"` and `"operation":"<method>"`
to `operator.confirm`; the daemon skips the prompt only on trusted routes from
CortexKit's Alfonso desktop app (`alfonso-desktop`). For `engram.quota_set`,
Engram sends those fields only when an authenticated cloud read shows the
requested limit is strictly higher, and the call can then only submit a signed
quota raise. A quota lowering, an unchanged or unknown quota, and other gated
requests omit those fields and still require a prompt even in the desktop app.
The terminal and agent shells cannot skip prompts.

Gated methods: `engram.purge`, `engram.backup_wipe`, `engram.unenroll`, `engram.retention_set`,
`engram.release_entry_floors`,
`engram.quota_set`, `engram.enroll`, `engram.recover`,
`engram.recovery_confirm` (legacy), `engram.recovery_move` when a move is needed,
`engram.revoke`, `engram.enroll_approve`,
`engram.enroll_complete` when installing `approveBlob`,
`engram.export_generation`, `engram.generation_retirement_backfill`,
`restore.run` except `dryRun:true`, `session.force_take`,
`session.park_repair`, `backup.pause`, `backup.resume`, `restore.start`,
`export.start`, `archive.delete`, and `backup.delete_restore_points` on a real
call with a nonempty plan to confirm. Read-only status, capture, verify, ordinary
backups and coordinated session writes/handoff do not require presence.

`engram.backup_wipe` accepts optional boolean `fresh` (default `false`), plus
an optional `accountJwt`. The first call durably
records its signed wipe act before sending it. Without a local journal, a
default call may start only the first clean start of an unready account. A
ready account refuses with `backup_wipe_fresh_required`; a running wipe is
joined without signing another act. The join intent is durable while the
cloud wipe runs, and is bound to the verified act after completion. If the
running wipe was a deletion for lack of credit, there is no such act, and the
join intent is removed instead.
Calls without `fresh` resume
that same act, including local clearing and control-chain synchronization;
after completion they return its recorded result without another cloud wipe.
As long as this computer doesn't know that the cloud has taken the act in, such
a call asks the person again before it does anything, because the other computers
may have backed up since. The question says that the wipe takes the backups and
conversation copies of all computers up to now. After a no (`operator_declined`)
nothing has changed: the wipe is still recorded, and this computer's uploads go on
waiting for it. Once the cloud has taken the act in, later calls ask nothing.
If another record took the act's place in the account's history before it
landed, a resume signs the same wipe for the new end of the history. If that history already has another wipe at or after this place,
the resume joins it instead. A deletion for lack of credit since then counts as
the recorded wipe, too: the resume sends no act, completes the record and keeps
what was backed up after that deletion. Only `fresh:true` can wipe that. If a
version that couldn't tell the order recorded the wipe, the resume refuses with
`backup_wipe_fresh_required` instead and deletes nothing.
One call waits up to ten minutes for the cloud wipe; a longer wipe finishes on
a later call. When the resume finds this device already has a publication
head on the wiped account, it records the wipe complete without clearing local
backup state, which now describes that publication.
`fresh:true` explicitly requests another destructive wipe and still requires
operator confirmation. It refuses while any phase of the recorded wipe is
incomplete, unless that wipe was never accepted and either another record took
its place in the history or the cloud has deleted the backups for lack of
credit since. A ready cloud account alone never requests a fresh wipe. While a
recorded wipe is incomplete, captures still stage, but publication and session
uploads wait (`publish_backup_wipe_pending`, not a capture failure).

An enrolled device needs no account JWT for `engram.backup_wipe`,
`engram.purge`, `engram.retention_set`, `engram.release_entry_floors`,
`backup.delete_restore_points`, or `engram.quota_set` (raising or lowering):
each sends a record signed by this device, under this device's own worker
token, and reads `/chain` with that token. Account credentials are
never read from disk: every call, including session renewal and uploads, goes
to the built-in cloud address (see [Cloud address](#cloud-address)). Unsigned
quota changes and total-loss recovery (`engram.recover`) take a fresh
`accountJwt` in the call. First-computer setup uses [`engram.backup_enable`](#first-computer-backup-setup)
and takes no caller credential. `engram.enroll` is development-only; release
builds refuse it with `backup_enable_required`, including `localOnly:true`.
In development it takes `accountJwt` and requires a Credential Vault recovery
key when enrolling for cloud backup, seals a format-2 recovery copy, and returns
no code. `localOnly:true` in development does not need an account token or
cloud recovery copy. Older local-only enrollments keep working.

A removed device cannot mint its own worker token. `engram.purge` on it refuses
with `device_not_enrolled` and records nothing, because the account and its
backups go on without that device. To erase that device's
local enrollment without purging the live account, call `engram.unenroll`
with `confirmPhrase:"delete my local engram enrollment"`, a fresh
`accountJwt`, and no `workerUrl`. Before
confirmation Engram verifies matching account history, including that the
device was enrolled and is no longer active. Without a usable sign-in or if
the device is still active, the refusal is `account_still_live`. This proof is
not needed when the local enrollment already records that the account was
purged or the call is finishing local key erasure. Engram records the account
and keyset before deleting secrets so a later call can finish that erasure.

Neither this proof nor a sign-in is needed when the cloud answers this computer
that the account was deleted or doesn't exist. As after a purge, the
question then says how many archive files here can't be opened afterwards: the
call also erases the backup keys that were kept from earlier setups. As long as
the account lives, it keeps those.

| Refusal code | Meaning |
| --- | --- |
| `operator_declined` | The person declined, the daemon withdrew the request, or decline backoff refused it. |
| `operator_presence_unavailable` | Presence could not be established, the connection/deadline failed, the reply was malformed, or the daemon returned an unknown code. |
| `operator_confirm_failed` | The daemon lacks `operator.confirm`, rejected the summary, or does not permit this module/caller route to request confirmation. |

A yes counts only for the account that the question was about. If this computer
left that account or joined another one while the question was open, the
operation refuses with `account_changed`, and nothing was done.

An operation asks nothing only if it is on Engram's list of those that don't have
to. One that has neither a question nor a place on that list refuses with
`internal_error`. Only the trusted desktop app may call `archive.delete`. The
app's press-and-hold does not replace the daemon's operator confirmation.

These errors include `detail.daemonCode` with the daemon's refusal code (or
a local diagnostic such as `unsupported_control_frame` for an older daemon).
If the daemon supplies a reason, it is reported separately as `detail.reason`.
Every failure refuses the operation. Approval authorizes only that one
in-flight operation: legacy recovery-code redisplays and idempotent sets ask again,
and no approval is cached. A call without `fresh` that goes on with an
`engram.backup_wipe` that the cloud has taken in, and an `engram.purge` call that
resumes this device's recorded purge, ask nothing, because they send no
new act. A wipe that may not have reached the cloud asks again, and so does a
fresh operation. A question holds at most
200 characters. A long folder path or name loses its middle, shown as `...`,
and a long list of restored parts becomes a complete count. Anything else that
is too long is refused with `invalid_request`, never cut off. Values from the
caller stand in quotation marks; a quotation mark, a control character or an
invisible one inside them shows as its code, such as `\u{22}`.

## First-computer backup setup

Capability: `engram-backup-enable/v1`. The two setup calls are for the trusted
CortexKit app on this computer, a paired CortexKit app, and, from 0.1.13 on, a
direct local program of the account, such as `ck` in a terminal. Modules may not
make them. The Credential Vault opens and withdraws the confirmation; the module
never requests an operator prompt or accepts credentials from the caller. If a
program in a terminal asked, the token request names its route in `asked_over
{route_channel, route_epoch}`, so that the question can appear in that terminal
(only to a vault that declares `backup-enable-asked-over/v1`; others refuse it).
The program has to keep the route open until the person has answered.

- `engram.backup_enable {requestKey, quotaBytes}` starts setup asynchronously.
  `requestKey` is a string of 1–128 characters; `quotaBytes` is an integer from
  1,000,000,000 through 50,000,000,000 inclusive. The same key and limit replay
  without opening another question, including after a lost reply and restart.
  Use a new key after a refusal, a timeout or cancellation. If backup is
  already on, the call succeeds without changing it.
- `engram.backup_enable_cancel {requestKey?}` cancels before the first upload.
  Omit the key to cancel the current attempt. If the key names a different
  attempt or no attempt is running, the call succeeds without changing setup.
  During the upload or its reconciliation, the call refuses `too_late`.

Both success bodies are `{setup}` inside the management `result`. An
`invalid_request` includes bad parameters or reuse of a key with a different
limit. `already_running` and `too_late` include `detail.setup` with the current
setup. `local_only_enrollment` refuses to replace an existing local-only
enrollment. `busy` means a recovery or join is already pending on this computer;
retry after it finishes. `no_storage` means no managed store is available, and
`internal` can mean the target's machine identity is unavailable. Unauthorized callers receive
`caller_forbidden`.

`backup.overview` and `backup.overview_watch` are also available to paired apps
when backup is off; their top-level `state` is then `off`. Their `setup` is the
same object. It is omitted for a local-only enrollment and is just
`{state:"on"}` for a cloud enrollment, including existing ones, unless the
computer is `removed`, has its `keys_lost` or is `copied`.

**When the backup account is gone**, because this computer purged it or the cloud
says that it was deleted or doesn't exist, top level is `failing` with
`account_gone` and "The backup account of this computer was deleted, and its
cloud backups with it. Turn on backup to start again." There are no numbers about
backups or storage beside it. `setup` is exactly that of a computer without
backup: `off` with `checking` first, then `off`, `needs_approval` and so on for
the account that the person is signed in to now, which may be another one.
`engram.backup_enable` and `engram.backup_join` work as on such a computer. What
is left of the old setup makes room only after the person's yes to turning backup
on, or for a join before the other computer is asked, and only if the cloud
confirms it once more; until then nothing changes. If the attempt ends after
that, backup is simply off, and top level is `off`. Conversations go on, and
archive files of the old account still open here.

**When this computer is no longer in the backup account**, top level is also
`failing`, with `account_changed` and this sentence: "This computer isn't in the
account of its backups any more, so it stopped backing up. The backups made
before stay in that account. You can turn on backup in the account it's in now."
When it is in no account, the last sentence is "To back it up again, add it to an
account first." `backup.status` and health report the same code and sentence in
`backupProblem`. `cloudPurged` does not mean that this computer left.

Setup uses the account the computer is in now, even if the setup in the old
account was `removed`, `keys_lost` or `copied`. If only the backup service says
the computer left, the sentence ends with "The backups made before stay in
that account." Before setting the old setup aside, Engram rechecks the departure with
whichever source reported it, preferring Connected Devices. It leaves the old
backups alone and keeps their keys for archive files.

A missing or unanswered Connected Devices report does not change its previous
verdict. If Connected Devices says the computer is back but the backup service
still refuses it, uploads remain stopped, `setup.state` stays `on`, and the top
level is `failing` with `account_not_confirmed`. The sentence is: "This computer
is back in its account, but the account doesn't let it back up yet. If it waits
for approval, approve it on another computer or phone of the account." Health
and `backup.status` report that same problem. When the service grants a key
again, backup resumes without a setup question.
See the [account change samples](engram-module/contract-samples/engram-backup-enable-v1/account-changed.json).

| `setup.state` | Meaning |
| --- | --- |
| `off` | Backup is off. While `setup` also has `checking: true`, Engram is still asking the account service whether the account has a backup already, so do not offer to turn one on. `checking` is left out once that is known, or when the service could not be asked. |
| `needs_credit` | The account needs credit. |
| `needs_account` | Sign in to CortexKit on the target computer. This is also the state while that computer is still signed in with an account that was deleted: nothing but another sign-in helps then. |
| `needs_recovery_key` | Create the target computer's Credential Vault recovery key. |
| `waiting_for_person` | The vault is asking for confirmation. `confirmByMs` is when its question closes, in Unix milliseconds: two minutes after it was asked, or later if another question was open on this computer. |
| `setting_up` | Checking the prerequisites, uploading, or resolving the outcome of an upload. |
| `on` | Backup is enabled; a newly enabled computer starts its first backup immediately, except during a pause that a computer kept while it got back in. |
| `needs_approval` | Another computer started the account's backup. Use approval or total-loss recovery rather than creating a new first record. `firstComputer` may contain `name`, `sinceMs` (Unix milliseconds), and the computer's Connected Devices `fingerprint` (32 lowercase hex characters); omit unknown values. |
| `removed` | This computer was in the backup and the account no longer lists it. Top level stays `failing` with `publish_device_not_enrolled`. `engram.backup_join` gets it back in. |
| `keys_lost` | This computer is in the backup, and its Credential Vault answers that it has no backup keys. A vault that is locked, silent or just starting never leads here. Top level is `failing` with `keys_missing`. `engram.backup_join` gets it back in. `alone: true` means that the account lists no other computer, so only the recovery key helps (`engram.recover`). An earlier entry of this same computer doesn't count as another one. |
| `copied` | Another computer backs up under this one's entry in the account, after a copied disk or a restored copy, so this one stopped. Top level is `failing` with `cloud_equivocation_detected` or `publish_cloud_equivocation_detected`. `engram.backup_join` gives this computer an entry of its own. |
| `failed` | Setup could not finish. |

Beside `removed`, `keys_lost` and `copied`, `waitingBackups: {count, newestAtMs}`
says that this many backups still wait on this computer for their upload, and when
the newest of them was made (Unix milliseconds). Getting back in deletes them and
makes a new backup, so a page can say beside its button: "A backup from 9:14 that
wasn't uploaded yet is replaced by a new one." The member is left out if none waits.
The uploaded backups stay.

`requestKey` and `quotaBytes` identify the running or last attempt when known.
`off` can carry `reason`: `declined`, `timed_out`, `nobody_can_confirm`,
`cancelled` or `interrupted`. `failed` can carry `update_required`,
`account_not_active`, `old_backup_cleanup`, `vault_unavailable`,
`cloud_unavailable`, `cloud_proxy_unreachable`, `cloud_proxy_refused`,
`cloud_proxy_sign_in`, `clock_wrong`, `cloud_certificate_date` (see
[Refusal and health codes](#refusal-and-health-codes)), `old_keys_unreadable` or
`internal`. `old_keys_unreadable` means that this computer's Credential Vault
holds backup keys of an earlier setup in a form that this version can't read.
Archive files may need them, so they are never deleted, and the setup ends before
a person confirms anything. A page can say: "The Credential Vault holds backup
keys from an earlier setup that this version can't read. Update CortexKit and try
again. If that doesn't help, report it with `ck doctor --issue`." A locked vault is
`vault_unavailable`. `old_backup_cleanup` means the account's
backup was deleted a short time ago and the cloud still removes it. Trying again
after `cleanupUntilMs` (Unix milliseconds) usually works; `cleanupUntilMs` is
missing if the cloud didn't name a time. No other computer is involved, so the page must
not ask for an approval. Other values should use a general message. Before enrollment the target reads
eligibility in the background when a page reads or watches the overview:
at most every five minutes while `off`, or every 15 seconds while showing a
prerequisite or failure. Pressing Turn on backup rechecks the prerequisites.
An attempt's outcome remains on the page until another press, unless a
background check finds a prerequisite that now needs attention.

While backup is off, `invitation` says whether the account may turn it on:
`invited`, `not_invited` or `unknown`, which means that the service hasn't been
asked or didn't answer. Cloud backup is opened for accounts step by step, so offer
to turn it on only for `invited`. The member is missing if it doesn't matter, for
example beside `needs_approval` or `removed`.

`offer`, when prices are available, is `{currency:"USD", storagePerGbMonthNanos,
creditNanos?}`. Amounts are decimal strings in billionths of a dollar. The
storage price uses the current account service price, including markup, for
one billion bytes stored for 730 hours; usage charges are additional.
`creditNanos` is shown only for prepaid credit and may be zero or negative.

## Add a second computer from the app

Capability: `engram-backup-join/v1`. `engram.backup_join {requestKey,
computer?}` uses the same admission, request-key replay and `{setup}` reply
as `engram.backup_enable`. It starts in `needs_approval`, `removed` or
`keys_lost`, or in `off` when the app names a paired computer by its machine id.
Without an id, Engram picks the first `ready` computer. If the list has none,
the call looks for the computers itself, for at most 12 seconds, and then
refuses `computer_away` without starting. `engram.backup_enable_cancel
{requestKey?}` also cancels a join. It tries to withdraw the request for at most
10 seconds. If the other computer confirms that it started the enrollment
ceremony, it refuses cancellation with `too_late`. Otherwise the target erases
the attempt's keys, returns `needs_approval` with `cancelled`, and allows
another attempt immediately. An unconfirmed withdrawal is retried in the
background without blocking setup.

While `needs_approval`, `removed` or `keys_lost`, `setup.computers` lists paired
same-account computers: `[{id, name, state, lastSeenMs?}]`. A computer counts as
paired if a person verified it (`verified_by_person`) or if another of the
person's computers introduced it (`introduced_by`), as Connected Devices reports
it. A missing list means the computers are not known yet; an empty list means no
eligible computer was found. `ready` means the computer answered that it is
enrolled; `away` means it is not connected; `unavailable` means it is paired but
could not answer about backup. Only `away` includes a known `lastSeenMs`. The
list refreshes in the background; overview does not wait for it. An active join
shows `setting_up`, then `waiting_for_person` with `waitingFor: {name, fingerprint?}` and
`confirmByMs` from the card, then `setting_up` again after approval while keys
are installed. `waitingFor.fingerprint` is the approving computer's Connected Devices
fingerprint (32 lowercase hex characters), omitted if unknown. As long as the card is open, this computer asks for the answer
every five seconds. While it is `setting_up`, setup may carry the reason it is
waiting: `computer_away` for the other computer, `vault_unavailable` for this
computer's vault, for example because it is locked, `cloud_proxy_unreachable`,
`cloud_proxy_refused` or `cloud_proxy_sign_in` for the proxy in this computer's
network settings, `clock_wrong` or `cloud_certificate_date` for its clock (as in `failed` when backup is
turned on), or `asked_too_often`,
because the other computer takes only three requests per hour that nobody
allows. The proxy can be in the way before the other computer is asked, if an old
setup has to make room first, and after the approval. `asked_too_often` comes with `retryAtMs`, the time (Unix milliseconds) at which
this computer asks again. It asks nobody before that. Setup goes on by itself
when the wait is over, and can be cancelled meanwhile. On success setup becomes
`on`. Otherwise it returns to `needs_approval` with a reason: `declined`,
`timed_out`, `cancelled`, `not_paired`, `interrupted`, `update_required`,
`cloud_unavailable`, `vault_unavailable`, `old_keys_unreadable` (as in `failed`,
and before the other computer is asked, except as said below) or `internal`.
Once the request was sent, a failed read by itself does not return setup to
`needs_approval`. Setup keeps checking for the other computer's answer while
that answer can still be kept there.

**A computer that fell out of the backup** joins in the same way, with a new
device key. An attempt that ends without success returns to `removed` or
`keys_lost`, with the same reasons beside it, and one more:
`computers_disagree`. The account's signed history from the other computer
doesn't continue the one this computer knows, or still lists its old key, so
this computer kept its old setup. A backup that was deleted and started again in the same
account is no such case: a computer of the old one shows `removed` and joins the
new one, and archive files from before still open on it. For that the vault has
to keep the old keys beside those of earlier setups. If it can't read these, the
attempt ends with `old_keys_unreadable` after the other computer has answered, and
the new entry stays in the list of computers until a person removes it.
After `computers_disagree`, a person can try it with another computer of the
account and can't do more about it on their own: turning backup off here
(`engram.unenroll`) makes the same check and refuses, too. If the disagreement
persists, a person can report it with `ck doctor --issue`. The old enrollment stays until the answer is
checked. Then it is replaced in steps that survive a crash. If the vault locks in
the middle, setup shows `setting_up` with `vault_unavailable` and goes on by
itself. Uploaded backups stay in the cloud under the computer's old id, and its
new backups start a new series. A backup that still waited here for its upload is
deleted. As long as one waits, `waitingBackups` says so beside `removed` and
`keys_lost`.

After lost keys the account still lists the old id beside the new one, so
`backup.computers` shows this computer twice for a while. The old one goes by
itself after this computer has looked on 30 days, by the cloud's clock, and found
nobody who used it. If somebody backs up or opens a conversation under it, it
belongs to another computer, for example the one whose disk was copied to set up
this one, and stays. Until then its row has `replacedBy` on this computer.

**A computer that shares its entry with another one** (`copied`) gets an entry of
its own with the same call, `engram.backup_join {requestKey}`, without `computer`.
Only an app on that computer can start it; an app that is paired from elsewhere
gets `caller_forbidden`. The daemon asks the person there ("Verify it's you")
while the call is open. Meanwhile setup is `waiting_for_person` with
`onlyHere: true`, because no other computer and no phone can answer. `waitingFor`
is missing, and so is `confirmByMs`: the daemon ends the question after a while,
but doesn't say when. After a yes the call returns with `setting_up`, and the rest
goes on in the background, also if the app closes.

The new entry can't upload a backup that was made under the old one. If any wait
here for their upload, the question says how many will be deleted. The uploaded
ones stay.

Without a yes nothing is recorded or changed, and setup is `copied` again with
`reason`: `declined`, `timed_out`, `cancelled`, `interrupted` (the app closed),
`backup_added` or `nobody_can_confirm`. The same request key can ask again. For 30 seconds after a
person's no the daemon asks nothing, and a call returns with `declined` at once.
After a yes, setup can end in `copied` with `computers_disagree`, `backup_added` or `internal`, or
in `removed` with `interrupted` if another computer removed the shared entry.

`backup_added` means that another backup was made here before the new entry was,
either while the question was open or after the yes. The person hasn't agreed to
lose that one, so nothing was deleted. The new entry may be in the account by
then, and the next yes goes on with it for seven days after it was added. A later
yes ends in `copied` with `internal`, and the one after that makes another entry.
The first one stays in the list of computers then until a person removes it. Nothing
is deleted by that. A page can say: "Another backup was made since you agreed.
Nothing was deleted. Try again."

The entry that both used stays as it is, with its key and its uploaded backups. The other
computer goes on with it and never shows `copied` because of this: only a
computer whose backup was refused stops. This one starts a new series.

A conversation that both have stays with the one that has it open in the cloud:
the other one gets `lease_held_elsewhere`, as for any conversation of another
computer. The new entry asks by itself only for conversations with something from
here that isn't uploaded yet, and for any other when somebody writes to it here.
The conversations that this computer had open under the shared entry are released
in the same step, so that either computer can go on with them at once.

`copied` means that the newest backup under this computer's entry is one that it
didn't make. A computer that was put back from its own older copy is in the same
place, also if no second one exists, and the same call helps it. It loses no
uploaded backup.
It ends when the cloud names a newest backup that this computer knows, with an
entry of its own, or when a wipe or a deletion for lack of credit has removed all
backups. If such a wipe still waits to be finished, that is what the page has to
say. A backup that is only made here, or that can't reach the cloud,
leaves it as it is.
So two computers can show `copied` at the same time, for example a copied one and
the original after it was put back. Each needs its own press: an entry for one of
them changes nothing for the other.

The paired-computer share `backup-join` exposes only these operations. They
require a Connected Devices federated `computer` stamp with origin
`reserved:engram`, no carried claim, and a fresh roster entry of a paired computer
on the same account, by the rule above. No app, phone or local module uses these
operations.

The approval card for an introduced computer has one more fact right after
`Computer`: `Paired through`, with the introducer's name, or
`Another of your computers` if it has none. If another paired computer on the same
account or this computer has the same name after trimming and ignoring case, the
card shows `Name · 28dd3344` using the named computer's own fingerprint, if known.
The displayed names are stored with the request, so a card that is filed again
stays the same. The approver checks the pairing
again after the yes. Losing the introducer meanwhile changes nothing.
`introduced-card.json` in `engram-module/contract-samples/engram-backup-join-v1`
records how Engram files such a card.

| Operation | Reply (`result`) |
| --- | --- |
| `engram.join_request {request, requestBlob}` | Records one request and files or resumes its card. Returns `waiting_for_person` with `expiresAtMs`, `approved` without blobs, or the terminal state. A new request withdraws the computer's older open card. More than three new cards per hour that nobody allows returns `too_many_requests` with `detail.retryAfterMs`; a request that a person allowed doesn't count. |
| `engram.join_request {request, refreshBlob}` | For a computer that is in the backup and lacks changed backup keys. Returns `{state: "keys", refreshBlob}` with every backup key sealed for that computer, without a card and without storing the request. Refusals: `not_in_backup` (the asking computer is not on the account's list, or is being removed, or its join ended on the asked computer before it got its answer), `history_mismatch` (the two know different account histories), `not_enrolled` (the asked computer isn't in the backup or lacks keys itself), `account_mismatch`, `too_many_requests` with `detail.retryAfterMs` (once a minute per computer) and `unavailable`, for example while the cloud or the vault can't be reached. An older Engram refuses it with `invalid_request`. |
| `engram.join_request {request, withdraw:true}` | Returns the resulting state. `approved` means the requester already started collecting the sealed answer; `unavailable` means the withdrawal was not confirmed. |
| `engram.join_status {}` | Returns `{inBackup: boolean}`. |
| `engram.join_status {request}` | Returns the original computer's request state, after a look at the answers in Approvals. `waiting_for_person` includes `expiresAtMs`. The first `approved` read starts the ceremony; after it finishes, reads include `challengeBlob` and `approveBlob`. An approval no computer collects within a day becomes `timed_out`. Other states are `declined`, `withdrawn`, `not_found` and `failed` with `code`. A completed answer is retained for seven days. If the request ends before the answer was read, the approver takes the computer off the account list again without changing the keys. If that doesn't work for a week, the health of the approver names the computer and asks to remove it from the list by hand. |

## Join completion

`engram.enroll_complete` with an `approveBlob` verifies the approval against
the live control chain before installing it. If the approval is out of date,
the request stays pending. Ask the approver to run `engram.enroll_approve`
again for the same challenge, then retry completion with the new `approveBlob`.

| Refusal code | Meaning |
| --- | --- |
| `approval_out_of_date` | The approval does not provide a backup key for every committed epoch. No enrollment is installed. |

`engram.enroll_approve` can refuse `enrollment_conflict` when verified history
shows that another record took the confirmed roster add's place. Engram then
retires the displaced approval intent; start a new challenge and compare its
new short code. In contrast, an out-of-date approval can be replaced with a
fresh approval blob for the same challenge. An ambiguous append does not prove
the intent can be retired; follow the returned message.

## Worker roster and recovery appends

`POST /a/:id/roster` takes an enrolled device's worker token and appends only
`RosterAdd`, `RosterRevoke`, `KeyRotate`, `RosterRekey`, `RecoveryRenew` and
`RecoveryLock`. A recovery-authority
signature does not authorize a `RecoveryReset` on this route. Send the reset
to `POST /a/:id/recovery` with the account JWT, then use `/roster` with the
bootstrap device's worker token to append a `RosterRekey`.

`GET /a/:id/roster` with the same token returns `{devices, head, generation}` and
`names` if there are any. With `?contact=<device id>`, 32 lowercase hex characters, it
also has `contact: {device, now_ms, renewed_at_ms}`: the same id, the cloud's
clock, and when that computer last renewed its session lease or gave it back.
`renewed_at_ms` is `null` if it has no lease, because it never opened a
conversation or the backups were wiped since. An id that isn't on the list, is
spelled otherwise or comes twice refuses with `400 invalid_roster_query`. An
older Worker ignores the question and answers without `contact`, which says
nothing about the computer.

`RecoveryRenew` changes only the recovery authority and the current copy
locator. Its active roster signer names a different locator, the current key
epoch (`wrapper_epoch`), and the BLAKE3 ciphertext hash (`new_wrapper_ct_hash`)
of a stored format-2 copy. A refusal leaves the prior copy in place; a commit
retires and refunds it. All active roster computers must report control reader
2 or later; an older, unreported or unbound reader blocks the append. The record
uses ordinary capacity, not the recovery or rotation reserve.

`RecoveryLock` (kind 9) carries an opaque vault entry: little-endian `number`
(`u32`), `ts` (`u64`), entry length (`u32`), then exactly that many entry bytes
(1–8,192). The active roster signer uses consecutive numbers starting at 1 in
each history. The record leaves the roster, recovery authority, copy, and backup
keys unchanged and uses ordinary capacity. Every active roster computer must
report control reader 3 or later before it can be appended.

`GET /a/:id/state` lists the blocking computers separately in
`recovery_renew_readers_pending` and `recovery_lock_readers_pending`. For the
latter, an empty array means no blockers; an absent field means the Worker
does not report readiness for `RecoveryLock`.

| HTTP | Refusal code | Meaning |
| --- | --- | --- |
| 403 | `record_kind_not_allowed` | `/roster` does not accept `RecoveryReset` or `GcPlan`; recovery resets require the account JWT on `/recovery`. |
| 409 | `control_chain_full` | The append has no eligible slot. The last eight of 4,096 slots are reserved for resets, rekeys, and rotations finishing a revoke by the same active signer. A reset needs two free slots; if a reset awaits confirmation, only a rekey of a pending bootstrap key can take the final slot. The refused append does not change the chain or roster. |
| 409 | `readers_not_ready` | An active computer does not yet report a reader that understands the proposed `RecoveryRenew` or `RecoveryLock`. `detail` is `{computers: [hex pseudonym, ...]}`. |

## Removing a computer and recovery

`engram.revoke {devicePseudonym, declineRotation?}` removes a computer from the
account's backup, or finishes a removal that has begun.

- `devicePseudonym` is the computer's ID, 32 hex characters, as in the `computer`
  member of `backup.computers`. While a removal is pending on this computer, it
  can be left out, and another ID is refused with `revoke_target_mismatch`.
- `declineRotation` is an optional boolean, `false` by default (see below).
- The person at this computer is always asked, also when the desktop app sends
  the call. Older callers also send `confirm:true`. It is still accepted and
  changes nothing. `confirm` with any other value is refused with
  `confirmation_required`, before anybody is asked.

Once the keys have changed, the reply is
`{revoked:true, rotation:"landed", keyEpoch, complete:true}`, with
`recoveryCode` in the one case described below. The recorded samples in
`engram-module/contract-samples/engram-backup-app-v5` hold the request and its
reply as `computer-removal`, and the list of computers afterwards as
`computers-removed-computer`.

By default, `engram.revoke` uploads the next epoch's recovery copy before it
appends the revoke, so the key rotation that follows never waits for a free copy slot.
The rotation's own upload is then a byte-identical retry. The Worker accepts a
rotation only while it holds the copy that the record names. When the rotation
commits, it deletes every other recovery copy, whether a record ever named it or
not, and refunds their bytes, clamping at zero and logging any mismatch. A
renewal deletes only copies that an earlier record named, because another
computer's copy for the next rotation may be waiting.

An account holds at most 64 copies. An upload to a full account first makes room
from copies that no record names: those of past key epochs, then those of the
current one. A copy for the next epoch always stays. One upload reads at most 16
stored headers, starting at a random copy, so a full account can need several
uploads until one fits.

Rotation seals format 2 under the vault's recovery key and returns no code. On
an unmoved account, approving a vault-key rotation also moves backup recovery;
the old backup code stops working when rotation commits. Only when an unmoved
account has no vault recovery key does rotation retain format 1 and return a
replacement legacy code. `declineRotation:true` removes the device without
changing the keys or recovery copy. A successful reply for that choice
includes `revoked:true`, `rotationDeclined:true` and `complete:true`; the
removed device may still hold the old keys. A retry of a recorded revoke uses
the choice saved in its journal, even if the request supplies a different one.
`recovery_key_outdated` refuses this choice, too.

The question names the computer if this process has read its name from the
cloud, and otherwise shows the first 8 characters of its ID. It also says that
the removed computer's backups stay until the person deletes them. It doesn't
mention further computers of the account: they get the changed keys by
themselves.

A removal is refused as `recovery_key_outdated` while this computer's vault
holds a recovery key the account has moved on from: it differs from the key on
the current recovery copy and this computer's key never matched that copy. This
holds with `declineRotation:true` as well, because the removed computer would keep
keys that open every backup. The startup and daily check runs once more before the
refusal. If this computer's own record of the copy already shows it, the refusal
comes before the person is asked. A computer whose key matched the copy and was
replaced since holds the newer key, and is not refused. Neither is a removal with
`declineRotation:true` that is in the account's history already: it goes on. So does
a new one from a vault that has no recovery key at all, because then none is
outdated. If the vault doesn't answer or the current copy can't be read, nobody can
tell, and the removal is refused as one with a key change is.

The vault's recovery key can also change while a revoke waits for its rotation.
The confirmation then says so, and the confirmed call finishes the rotation that
was already prepared, using the recovery copy uploaded for it. It then renews
the copy to the new key at once. If that renewal can't run, the reply is still
`complete:true`, health says that backup recovery uses an old recovery key, and
the startup or daily check renews it without asking again. If no copy was
uploaded yet, the rotation is prepared again under the new key.

An account can move to the vault's recovery key while a revoke that started
with the old recovery code waits for its rotation. The confirmation then says
so, and the confirmed call prepares the rotation again under the vault key. The
old rotation is dropped only once it can no longer reach the account. Until
then the call is refused as `rotation_unsettled`. If another computer moved the
account and this one has not read the new copy yet, the first call is refused
as `revoke_changed`, and the next confirmation says what changed. If the old
rotation had already landed before the move, the call finishes it and returns
no `recoveryCode`, because that code no longer opens anything.

### A key change that broke off

The removal and the key change are two records in the account's signed history.
If the second one doesn't get through, the account owes the key change: its
history has a removal that isn't marked as "the keys stay" (`reasonClass` 255),
and no rotation after it. Only `declineRotation:true` and a computer that takes
its own earlier entry off write that mark; a `reasonClass` of 255 in the request
is lowered to 254. A removal that an earlier version wrote with
`declineRotation:true` has no mark. The computer that wrote it knows, but for
every other one it is an owed change.

The change finishes without another question:

- The computer that began goes on at its next start, and then at the schedule's
  looks every five minutes. After a failure it waits 30 seconds, doubled each
  time up to six hours. It does so only if the removal is in the history and the
  question would still be the same. It waits for a person if the vault has
  another recovery key by now, or if the removal began with the old recovery
  code, because only the reply shows the new one. A removal that never reached
  the history isn't repeated without a person.
- Every other computer on the list changes the keys once 24 hours have passed
  since it first saw the removal, by its own clock. It needs all current backup
  keys, and its vault's recovery key has to be the one that locks the account's
  recovery copy. From 4,088 entries in the history on, only the computer that
  signed the removal still has room for the change.

While a change is owed, every computer that isn't at work on it signs in to the
cloud once an hour, to learn that another one has made it.

The cloud takes the first key change. A computer that was slower gets the new
keys from another one, as after any removal. A pause doesn't hold the change
back. After a purge nothing starts.

`engram.revoke` for a computer that is off the list, while its key change is
owed, finishes that instead of refusing `device_not_found`. The question then
begins with "finish removing computer".

An installed legacy rotation that still awaits confirmation reports
`rotation:"landed"`, `complete:false` and `recoveryConfirmationRequired:true`.
`engram.recovery_confirm` takes `recoveryCode` only for pending legacy state;
new flows do not call it.

`engram.recovery_move` asks the computer's check once the reader gate is open
and this vault has a recovery key. It uses `RecoveryRenew`, so the backup keys,
key epoch and roster do not change. If another computer already moved the
account, it returns `moved:true` without another prompt. A format-1 copy does
not renew silently. For format 2, the startup and daily checks renew only
when this computer's vault key changed from the key that matched the copy.

`engram.recover` takes `accountId`, `accountJwt` and exactly one of `derivedKey`
(32 bytes, unpadded base64url) or `recoveryCode` (unmoved format 1 only).
Recovery uses the built-in cloud address. After the computer's check it opens
the verified chain's current copy, appends the reset and rekey, and returns
`complete:true` only after installing this computer's operational key. If the
reply is lost, retry with the same input. It never stores the derived key. On a
computer that is enrolled already it refuses `already_enrolled`, except in three
cases, all in the same account. If the vault has lost the keys, it replaces the
enrollment. While the vault may still be starting it answers `busy`. If the
account no longer lists this computer, because it was removed or because the
backup was deleted and started again, it replaces the enrollment, too. For that
the cloud has to say so during the call, the signed history has to fit, and the
credential has to open the current copy; otherwise nothing changes. The old
backup keys are kept for archive files if the backup started again. If the
enrollment lacks changed backup keys, the call adds the missing keys and changes
nothing else. There is no new device key and no entry in the account's history,
and `recoveredEpochs` lists only the added keys. The call refuses
`history_mismatch` if the cloud's history doesn't fit the one this computer
knows. See the [vault recovery
samples](engram-module/contract-samples/engram-recover-vault-key-v1/README.md).

| Refusal code | Operation | Meaning |
| --- | --- | --- |
| `recovery_copy_limit` | `engram.revoke` | The account has no free recovery copy slot (the Worker answered `wrapper_count_limit`). The revoke was not appended and its journal entry is dropped, so nothing is left half done. |
| `recovery_key_outdated` | `engram.revoke` | This computer's vault does not have the recovery key that protects the backups now. Nothing changed. Import the current recovery key on this computer and try again. `declineRotation:true` is refused in the same way. |
| `recovery_key_changed` | `engram.revoke` | The vault's recovery key changed again while the confirmed call ran. Ask for a new confirmation. |
| `revoke_changed` | `engram.revoke` | The removal, or the recovery key it would use, is no longer what the person confirmed. Ask for a new confirmation. |
| `rotation_unsettled` | `engram.revoke` | The key rotation prepared for this removal may still reach the account, so it was kept. Nothing changed. Try again later. |
| `wrapper_count_limit` | recovery copy upload | The Worker refuses a recovery copy PUT with this code when the account already holds the maximum number of copies and this upload found none to give up. |
| `wrapper_missing` | rotation or renewal append | The Worker does not hold the recovery copy that the record names. Nothing landed. The daemon uploads the copy again and sends the same record once more; a later call or check goes on from there. |
| `wrapper_hash_mismatch` | rotation or renewal append | The stored copy is not the one the record was signed for. Nothing landed. |
| `old_keys_unreadable` | `engram.recover`, `engram.enroll_request`, `engram.enroll_complete` | The Credential Vault holds backup keys of an earlier setup that this version can't read, and the new keys need their place. Nothing is written. Update CortexKit and try again. |
| `recovery_input_mismatch` | `engram.recover` | The credential kind does not match the current copy's format. Nothing is written. |
| `recovery_changed` | `engram.recover` | The question named a new device key, and the computer now only lacks keys, or the other way round, for example because it was removed meanwhile. Nothing changed. Ask for a new confirmation. |
| `recovery_key_wrong` | `engram.recover` | The supplied credential did not open the current copy. Nothing is written. |
| `recovery_epoch_advanced` | `engram.recover` | Another computer changed the account keys while recovery ran. Recovery stops before it installs older keys under the newer roster. Add this computer from that computer through normal enrollment; the unfinished recovery entry can be removed from there. |
| `recovery_reset_conflict` | `engram.recover` | Another record occupied the sequence saved for the proposed reset, or the reset landed but its bootstrap device is no longer active. If verified history proves the proposed reset did not land and another record took its place, Engram can retire its saved reset request. An ambiguous read is not proof. |

## Retired entry floors

`engram.retained_entries {}` lists active cloud floors for entries that no
longer appear in **their capturing device's** newest published generation.
It includes other devices on the account; every floor of a removed device is
retired. No operator confirmation or account JWT is needed.

The response is `{entries, sizeNote}`. Each entry has `entryId`, `device`
(capturing device pseudonym), `deviceStatus` (`thisDevice`, `enrolledDevice`,
or `removedDevice`), `rank`, `manifestId` (32 hex characters that name that
backup for good), `capturedAtMs` (when the entry's data was read, in Unix
milliseconds), `objectCount`, and `logicalBytes`. The daemon authenticates the generation's encrypted
manifest and reads the selected entry: `objectCount` counts distinct objects
directly referenced by its items (not indirect support), and `logicalBytes`
is the sum of item lengths before compression. Neither measures stored bytes;
shared objects may make the space actually freed smaller.

`engram.release_entry_floors {entries:[{device, entryId, rank, manifestId?}]}`
releases exactly the listed floors. Use the values from the list. A caller should
send `manifestId`: numbers start over after a backup wipe, so the rank alone can
mean a later backup of the same entry.
The selectors must be nonempty and unique by device and entry ID; one act
allows at most 1,024 selectors. A live entry refuses with
`floor_entry_live`; a missing, already released or changed floor refuses with
`floor_rank_stale`. A refusal does not release any floors. The daemon asks
once for operator confirmation summarizing the number of selected entries and
their total logical size. It groups by device status and includes module names
when they fit; it does not list exact entry IDs or device pseudonyms. The
initiating UI should show the full selection before asking for confirmation.
Engram then submits a single device-signed `ReleaseEntryFloors` act
under its own worker token. The Worker checks that each entry is still retired
in the same transaction that applies the act.

The response is `{released, logicalBytes, sizeNote, deletionNote}`. `released`
contains the approved entry rows. Release removes only the floor. Unreferenced
objects are deleted only after the normal retention and deletion grace; other
references can continue to keep an object.

## Engram settings

Engram's user settings file is `cortexkit/engram.jsonc` under one config-home
ladder: `$XDG_CONFIG_HOME`; then, on Windows only, `%APPDATA%` or
`%USERPROFILE%\AppData\Roaming`; then `$HOME/.config`. Empty variables count as
unset. The daemon refuses a relative managed declaration path with
`path_invalid`, and Engram reports that the settings need attention. All
settings apply live; none are workspace or project settings. Engram uses the
daemon's settings snapshot and applies new deliveries without a restart. On
older daemons that do not support settings delivery, Engram reads the file
once at startup.

Engram never writes or replaces the settings file and keeps no backup copies of
it. With settings delivery, Engram declares the file path to the daemon and
applies the daemon's reviewed snapshot; without settings delivery, Engram
reads the file once at startup. A malformed or invalid file is left unchanged
and reported without preventing startup.

| Setting | Default | Meaning |
| --- | --- | --- |
| `meteredUploadOptin` | `false` | Allow scheduled backups and chats to upload on metered networks. |
| `backupHour` | unset | Preferred local hour (`0`–`23`) to start a scheduled backup; unset runs every 24 hours. |

Only `meteredUploadOptin` and `backupHour` are settings. Managed settings
refuse unknown keys and `null`; the startup file reader refuses unknown keys.
Both refuse the file rather than dropping a key from it, and name the key.
An invalid delivery is reported by Engram without replacing the last usable
settings. The daemon reports invalid edits it does not deliver.

## Cloud address

There is no cloud address setting. Release builds talk only to
`https://backup.cortexkit.io`. Whether a computer uses it is decided by its
enrollment: a cloud enrollment (created with a cloud quota, or joined to an
account the cloud holds) does, a local-only enrollment makes no cloud
requests, and a computer with no enrollment reaches it only for the
ceremonies that join or recover an account. `backup.status` and health report
`cloudConfigured: true` only for a cloud enrollment.

A release build refuses any management request that carries `workerUrl` with
`invalid_request` and `detail: {"field": "workerUrl"}`, rather than sending it
to a different server than the caller named. Development builds accept
`workerUrl` per request and take their default address from the
`ENGRAM_DEV_CLOUD_URL` environment variable (empty means no cloud address);
release builds compile both out.

A request can carry an `accountJwt` without naming a `workerUrl`. Engram sends
the token to its configured cloud address only for that call. The first
`backup.run` after creating a cloud account needs that sign-in for the recovery
copy upload and to write the account's first control record. Later backups use
the enrolled device's worker token.
An `accountJwt` does not enable cloud calls for a local-only enrollment.

## Restore replies and refusals

After vault-key recovery, `ck auth recover` calls `restore.run` with
`privateTarget:true`, `targetRoot` and `paths` selecting the vault's entries.
The caller supplies an existing empty directory outside the vault's data root.
It must be owned by the daemon user, have mode exactly 0700, and not be a symlink.
On Windows, it must instead have a protected access list that admits only its
owner, and not be a reparse point.
Engram pins the directory by descriptor and verifies all selected files before
reporting success. `dryRun:true` previews without writing the target and does
not ask for confirmation. An unsafe target refuses `restore_target_unsafe`;
an unfinished recovery rekey refuses `restore_recovery_pending`.

A successful `restore.run` reply lists the committed entry IDs in `restored`.
If undo retirement fails after a commit, the entry is still in `restored` and
also appears in `cleanupPending` (an array of entry IDs). This field is absent
when every entry's retirement succeeded. Startup recovery retries the cleanup;
the restored entry does not need to be installed again.

### `readAtMs`: an entry that is older than its backup

If a backup doesn't read an entry, it takes the entry over from the backup before
it. The entry keeps the time at which its data was read, also when it is taken over
several times. The reasons are:

- The entry's data is missing or can't be read, or the module's list was rejected.
- Nobody could say which projects there are, or a project is over the size limit.
- The backup is of a single project (`backup.project_run`). It takes over
  everything outside that project, so this is normal there and no sign of a fault.

`readAtMs: {"<entry ID>": <Unix milliseconds>}`

`restore.run` names each entry it touches whose data was read earlier than the
backup, in a dry run as well as in a real one. The `result` of a finished
`restore.start` job has the same member. A job that ended while the program was
stopped (`recovered:true`) has no `result` and doesn't name them. In `backup.browse` the time is a number
on the entry's row. `readAtMs` is absent when there is nothing to name.

- A missing time means that the entry was read with this backup, that the
  backup was made by a program that didn't note it, or that the noted time was
  later than the backup because the clock was put back since.
- The signed table has a time for each entry and none for the backup, so the
  newest time in the whole table counts as the backup's. A backup that read no
  entry at all therefore names none.
- An entry that was read counts as read even if all its bytes were already backed
  up.
- An entry that was read can still hold parts from an earlier backup: single files
  that couldn't be read, or in `engram/settings` the whole folder of a module whose
  list was rejected. Only `lastGeneration.skips` on the computer that made the
  backup names these parts. The backup itself doesn't, so another computer can't
  tell.

### `damaged`: a database that was damaged when it was backed up

Every restored database is checked with SQLite's `integrity_check`, after every
object, digest and length proved right. If only that check objects, the database
is byte for byte what was backed up. It is restored as it is, the other entries
go on, and the reply names it:

`damaged: [{"entryId", "path", "sentence", "detail", "checked"?}]`

`sentence` is for the person, for example "The database of Approvals was already
damaged when it was backed up. It was restored as it is." `detail` is SQLite's
first words, cut at 200 characters; it names tables and indexes, never the
contents of rows. `checked: false` means that the check itself couldn't run, for
example because of a missing extension or collation, so nothing is known about
the database; otherwise the member is absent. `damaged` is absent when there is
nothing to name. A finished `restore.start` job has `damaged` in its `result`
and beside it. A job that finished after a restart has no `result` but still has
`damaged`. A failed job also names damaged databases in the entries already
committed before it stopped, including after a daemon restart. A wrong digest,
length or signature fails the restore as before.

With `privateTarget:true` such a database is refused instead, with
`restored_database_damaged` and the same list in `detail.damaged`, and nothing
is written: the caller imports what it gets and could take a damaged database
for a good one. `allowDamaged:true` takes it, and the reply then has `damaged`.
`allowDamaged` without `privateTarget` is `invalid_request`.

On Windows, `target_unsupported_reparse_point` refuses a plan containing a
reparse point that is not a link, such as a cloud-file placeholder. The error
names the node in `detail.path`.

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
  itself, the entry is first rolled back to its original and its prepared tree
  is removed; if that rollback fails, the reply is `restore_failed` instead and
  boot recovery finishes it.
  A permission failure (access denied) keeps its existing error code unless
  probing the target again finds it held open.

### `cloud_read_error` and `local_read_error`

`restore.run` returns these codes when an object it needs
(an index piece, page-map object or data object) could not be read: a cloud
transport, auth or restore-pin failure is `cloud_read_error`, and a local
staging I/O failure is `local_read_error`. A data object of a published
generation is kept only in the cloud, so needing one while the cloud can't be
reached or isn't set up is `cloud_read_error` too. The backup is not known to be
damaged. `detail.object` names the object (32 hex) and `detail.retryable` is
`true`: run the same call again once the source is reachable. A
`restore.run` refused this way has changed no live target. If this computer's
proxy or an unverified certificate was the reason, the code names that instead
([Refusal and health codes](#refusal-and-health-codes)); `detail` stays the same
for the proxy.

While a backup wipe deletes the account's backups, restores, exports, lists and
project files refuse with `backup_wipe_in_progress` and a sentence that says
when new backups start.

Once the backup account is gone, after a purge here or a deletion elsewhere, the
data of uploaded backups is gone from this computer, too. Restores, exports and
lists then refuse with `cloud_purged` and a sentence that says so. `backup.run`
refuses with `publish_cloud_purged` before it reads anything, and nothing is
scheduled any more. Only `captureOnly` still makes a backup here; it reuses what
is in staging and nothing else.

An object that no source holds, or whose bytes fail authentication, is still
reported as damage: `object_corrupt` for index pieces and `restore_failed`
from `restore.run` for data objects. `restore_failed` mentions the target parent only when writing the
scratch tree beside the target failed.

### Restore preview

Only a direct local program of the account or the trusted local desktop app can
use these calls. CortexKit decides when it offers a whole restore.

`engram.restore_sources` lists computers or, with a `device` selector, that
device's backup history. It does not choose a backup. A computer that no longer
belongs to the backup has `removed: true`; its backups can still be restored.
If the key is missing, preview can spend up to five seconds checking the
signed-in account, including getting its read token. If the account already
has a backup, `needs_recovery_key` can include `detail.backup` with `startedBy`
and `sinceMs` (Unix milliseconds). Unknown values are left out. `startedBy`
is omitted if the computer's name is empty, longer than 64 characters, or
contains a control character. A definite absence of a backup returns
`no_backup` instead. If the account service doesn't answer, or says only that
the account can't turn on a new backup (not invited, no credit), Engram asks the
backup service for up to five more seconds. That one knows whether there is a
backup and since when, but not who started it. If neither answers, or the answer
is for a different account, the refusal is unchanged.

`engram.restore_inventory`
reads the exact `device`, `manifest_id` and `commit_hash`, and takes an optional
`cursor` from the last page for that selection.

On the first page, `plan_facts` can carry one JSON object per module, keyed by
module id. The backup stores it in the module's portable filetree entry
`<module>/plan-facts`, as one regular file named `plan-facts.json` of at most
1,024 bytes. Engram checks the file against the signed index but does not
interpret the object. If a file is absent, invalid or cannot be read in time,
that module's facts are left out. The field is absent if none are available.
The preview cloud route can return packed file data and older single-file
chunks up to 8,192 bytes plus the object header, using the same authorization
and limits as index reads.
The reserved entry is not listed, counted or handed over as data to restore.
Facts are a hint, not proof: the file can be a moment older or newer than the
database in the same backup. A module checks its real data again later.

Before answering each dated inventory page, Backup and Restore verifies the
signed root and its index pieces, then tells CortexKit `restore.backup_seen`
over its registered connection. The report carries the same account, device,
manifest, commit hash and date as the page. It includes `machine_id` and
`fingerprint` only when the authenticated backup's source record supplies
them. Both are 32 lowercase hexadecimal characters. Lists, undated inventories
and `engram.restore_ready` do not send this report.

An older CortexKit that doesn't know the report still gets an inventory. If
CortexKit is unavailable or answers unexpectedly, inventory refuses with
`restore_service_unavailable`. If CortexKit answers `restore_unavailable`,
inventory refuses with that code. Neither refusal returns contents or clears
the preview session. See the [recorded preview calls](engram-module/tests/vectors/engram-restore-preview-calls-v1/README.md).

### Confirmed restore run

Only a direct local program of the account or the trusted local desktop app can
use these calls. CortexKit itself asks the person before a run; Backup and
Restore never asks again. Requests cannot supply an account, a backup
selection, a path, a digest, or key material.

The [recorded restore run answers](engram-module/tests/vectors/engram-restore-run-v1/README.md)
include management replies and the service exchanges from the local Worker
test. The fixture IDs, paths and sizes are not inputs for a real restore.

- `engram.restore_ready {restore_run}` returns `{"ready":true}` after the
  service verifies the running plan and acknowledges `restore.backup_ready`.
  Readiness proves the exact backup's structure (its signed root, index pieces
  and page maps for the plan), that removal is blocked for all data the plan
  needs, and that the required local keys are available. It does not prove
  that every stored payload byte is readable.
  An enrolled computer uses its own keys and token. If this computer must
  join the backup or recover changed keys, the Vault supplies a restore token
  and a key bound to this run and its exact backup. Before enrollment, Engram
  opens the selected root and index pieces and checks room for the reset and
  rekey. Only then does it join and acquire the hold with its new device key.
  A caller that stops waiting does not cancel the operation. If the run ends
  after enrollment but before pinning, the computer stays enrolled and the
  call refuses with `run_unknown`.
- `engram.restore_prepare {restore_run,module,check_only?}` starts or returns
  the job for the service's current prepare step. It verifies payloads and
  publishes to the service's path without replacing an existing folder.
  For a file destination, it puts one verified file directly in the handoff
  entry directory under the destination's basename. Folder destinations keep
  their nested paths. A `filetree` entry has a file destination if the backup
  holds one file for it by itself: a regular file stands at the destination
  here, or nothing does and the backed-up file has the destination's name.
  The step's undo folder may be absent; if it's there, it has to be private
  and empty. It replies with `phase`, `bytes_done` and `bytes_total`
  and adds `document_sha256` when prepared. A preparing reply can include SQLite
  `progress` once SQLite has reported a check callback; this count is not a
  completion fraction. A read or
  integrity failure is a refusal for that module, not a lost run pin.
  `check_only:true` starts no job and returns `prepared_bytes` for this
  module's complete, verified folder, including after a restart. It counts
  zero when there is no verified folder, including an incomplete folder, and
  does not change it. It reports `phase:"prepared"` and `document_sha256`
  for a reusable folder or `phase:"preparing"` otherwise. With a saved
  receipt, checking space or polling a completed job rechecks the document,
  names, types and sizes without rereading payload bytes. A new preparation
  job after a restart still verifies the payload before reusing a folder.
- `engram.restore_finish {restore_run}` returns `{"released":true}` on a
  service-confirmed terminal run. It releases the run pin and forgets the
  local record, but removes no prepared, installed, or undo folders. A
  stopped run retains its pin. A lost pin stops preparation with
  `restore_pin_lost`; only an explicit ready retry can reverify and hold the
  exact same backup again.
  Background cleanup also releases a forgotten run's pin if the service
  explicitly answers `run_unknown` more than eight days after it last knew
  the run. An unanswered request does not count.

`run_unknown` may carry `detail: {reason:"no_such_run"}` or
`detail: {reason:"not_running", state}` with the service's state word.
Missing detail means the reason is not known, not that the run does not exist.
`restore_ready` can also refuse `needs_recovery_key` when the recovery key
must be re-entered, `restore_other_backup` for an enrollment in another
account (also refused by `restore_sources`), `restore_account_full` when the
history cannot hold another device, or `restore_account_busy` after repeated
concurrent history changes. A different run or backup in the Vault answer
is `plan_changed`. Recovery-copy and availability refusals keep the preview's
`recovery_uses_old_code`, `recovery_other_key` (with the required public key ID
in `detail.needs_key_id`) and `recovery_incomplete`, or
return `restore_cloud_unavailable` or `restore_vault_unavailable`.
`folder_unreadable` carries `detail.reason`: `not_ours` if Engram cannot
establish that this run published the folder, `changed` if the published
contents no longer verify, or `io` if the folder cannot be read.

Neither the schedule nor `backup.run` starts a capture during an active run.
An older service without the restore activity query behaves as before.

## What capture does not record

The `damaged-store/` directory beside Engram's database never becomes part of a
backup, including when a project folder rule would otherwise include it.

Capture does not record every kind of file metadata on any OS:

- Access-control lists, owner and group, extended attributes and extended ACLs
  are not captured, and alternate data streams are not captured on any OS: a
  Windows file carrying a zone marker or a class id is stored as its unnamed
  stream only. Neither loss is detected per item or reported by name.
- Windows records no executable bit: a captured file is `0o444` when it is
  read-only and `0o644` otherwise, and a restored file is only as writable as
  its recorded owner-write bit says.

## Local database repair

`store.corrupt` is a risky doctor finding that requires Engram to stop. A
quick check can read `store-damage.json`, a private note left when startup,
a regular SQLite call, or a daily check found damage. A full check can also
find damage directly. A passed check or completed repair clears the note; it never decides
whether the repair may change the database. Applying the fix requires the
doctor's confirmation and the store's exclusive lease. The repair uses
`keystore.json` and `newest-backup.json` without opening the vault. If either is
present but cannot be read, it does not start. Startup can report lost commits
without refusing to open the store: health has the `storeLostCommits` metric and
no problem, because nobody has to do anything. Kept copies are local and expire
after 30 days.

## Private data on Windows

Engram's data directory, its per-run `staging`, `restore`, `restore-backups`
and `restore-unconsented` directories, the target-local restore scratch
directories, the keystore, exports, `records/` and the session read cache are created
owner-only: owned by the current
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

`session.admit`, `session.read`, `session.stop_eval`, `session.seed_fence`,
`session.register`, `session.handoff` and `session.fork_publish` on the
management surface are for tests and diagnosis. Only development builds serve
them; a released program refuses them with `caller_forbidden`. Modules read
and write conversations through the `session-door` service.
`session.status` works in every build, and `session.force_take` and
`session.park_repair` ask the person first.

### `session.admit`

Request: `{ "sessionRef": "<32 hex>", "walBytes"?: "<hex>",
"stream"?: string, "fromOffset"?: u64 }`. With no `walBytes` the call polls
the writer. The operator stream defaults to `host` and cannot use a label
starting with `reserved:`. When appending, an omitted `fromOffset` uses the
stream's current end.

Response:
`{ "sessionRef": "<32 hex>", "classification": { "term": u64,
"baseTokenHash": "<64 hex>", "cloudDurable": bool },
"durableWatermark": u64|null, "tokenSeq": u64, "admittedWalSeq": u64|null,
"stream": string, "durableOffset": u64, "writerUpload": object }`.
The classification is committed before the response is sent. `admittedWalSeq`
identifies an appended record and is null on a poll. `durableOffset` is the
local end. `writerUpload` reports upload progress, deferral or an `error`
separately from local admission. An upload that is due but has to wait is
`{deferred: "paused" | "out_of_credit" | "network_metered"}`. Do not append again to retry an upload.

The separate `session-door` internal service uses
`session.admit {sessionRef, fromOffset, bytes}` (hex payload) and
`session.read {sessionRef, fromOffset, limit, cutId?}` (raw-byte limit).
Both are capped at **1,048,576 raw bytes (1 MiB)** per call, independent of
the caller's stream label. Oversized calls return `record_too_large` with
`detail.cap: 1048576`; admission checks before decoding. This wire cap leaves
room for doubled hex bytes and JSON fields in the daemon's 4 MiB frame,
separately from the writer's 3 MiB stored-record ceiling including framing.
See `SESSION_WRITER_CONTRACT.md`, "Participant door", for the full contract.

### `session.read`

Management request: `{ "sessionRef": "<32 hex>", "stream"?: string }`.
Response: `{sessionRef, durableOffsets, records: [{stream, offset, walBytes}]}`
from the authenticated cloud copy. The optional stream filter applies only
to the records; `durableOffsets` describes all streams in the copy.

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

A conversation stopped by this version can report `writerError: {code, message}`.
A different version gives a recorded stop another try. A failed cloud version
read, a cloud version that's too old for the first copy, or full reservations
leave the upload waiting to retry rather than recording a stop.

### `session.register`

Request: `{ "sessionRef": "<32 hex>" }`

Response: `{ "sessionRef": "<32 hex>", "registered": true,
"publication": "local_registered" }`.

### `session.handoff`

Request: `{ "sessionRef": "<32 hex>" }`

Response: `{ "sessionRef": "<32 hex>", "leaseState": "handoff",
"finalFoldRequired": true }`.

### `session.force_take`

Request: `{ "sessionRef": "<32 hex>", "confirm": true }`

Without a cloud target the response is `{ "sessionRef": "<32 hex>",
"leaseState": "takeover_verify", "acquireId": "<32 hex>", "force": true,
"publication": "pending_cloud_takeover" }`. With a usable target, the
operation runs takeover verification and replies `{ "sessionRef": "<32 hex>",
"leaseState": string, "term": u64, "force": true }` with the resulting
local lease state and no `acquireId`.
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

## Root gossip

### `engram.roots`

Request: `{}` to read the persisted root set, or
`{ "peerRoots": "<hex encoded canonical root set>" }` to validate a peer
set monotonically before returning local roots.

Response: `{ "version": 1, "encoded": "<hex>", "live": [{ "sessionRef":
"<32 hex>", "tokenHash": "<64 hex>", "tokenSeq": u64 }], "retired":
[{ "sessionRef": "<32 hex>", "terminalHeaderHash": "<64 hex>",
"terminalTokenSeq": u64 }] }`. The retired-root representation is retained
for compatibility; this build never creates retired-root entries, so newly
computed local roots list only live sessions.
The canonical 48-byte form is the 32-byte
header hash, eight zero bytes, and the terminal sequence as a big-endian u64.
A regression or continuation past a retired root returns
`root_equivocation`.


## Cloud backup publication

`v3.reserve` accepts at most 32 source generations, each identified by a
distinct `(device, rank)` pair. The Worker checks the count before checking for
duplicates, and checks both before looking up any generation. For a new
reservation, each source must be `Retained`; only its retention metadata is
read. Source closures are read at commit, when reuse is checked.

| HTTP | v3 refusal | Meaning |
| --- | --- | --- |
| `400` | `too_many_sources` | The reservation names more than 32 sources. |
| `400` | `duplicate_source` | The same `(device, rank)` appears more than once. |
| `409` | `source_not_retained` | A source is missing or is no longer retained. |

An exact `v3.commit` replay still returns `head_cas_committed` with the
original manifest id and rank after the reservation has been pruned, as long
as the generation records the matching commit hash. Without the reservation,
a non-matching commit still returns `claim_expired`.

## `backup.status` signals

`backup.status` reports `signals`, the most recent power and network sample.
The scheduler takes one when it looks for work. While something uploads or
waits for another network, a new one is taken when the last is 50 seconds old;
everything that decides about uploads shares it. It is `null` before the first
sample; otherwise it is:

```json
{ "sampledAt": <unix seconds>,
  "power": { "value": "ac" | "battery" | "unknown", "source": "<provider>" },
  "networkCost": { "value": "unmetered" | "metered" | "unknown", "source": "<provider>" } }
```

The status call reads the stored sample and never probes; a probe can block
for its whole timeout, and a status read must not wait on one.

| OS | `power.source` | `networkCost.source` |
| --- | --- | --- |
| macOS | `pmset` (unknown when it fails, times out or is unparsable) | `Network.framework` (metered for an expensive path or Low Data Mode; unknown until a path is reported) |
| Linux | `power_supply_class` (unknown when unreadable or empty) | `networkmanager` (unknown when busctl fails, or `Metered` is 0 or malformed) |
| Windows | `GetSystemPowerStatus` (unknown on `ACLineStatus` 255 or an API failure) | `NetworkInformation` (metered for fixed or variable cost or roaming; unknown without an Internet profile or network-cost determination) |

`source` names the provider the OS attempted, whatever the outcome; `none`
appears only where the OS has no provider, and then `value` is always
`unknown`. An unknown network class is still treated as unmetered for
uploading, so a missing answer never stops a scheduled upload on its own.

## Exporting a generation

`engram.export_generation {generationSeq, dir, manifestId?, accountJwt?, device?}`
exports this device's generation to a new directory and requires operator
confirmation. The device can use its own worker token without an account JWT. Success is `{objects, bytes,
missing, wrapperEpoch, wrapperSource}` with an empty `missing` array. The
export contains encrypted objects, secret-free enrollment state and an
encrypted recovery copy. `wrapperSource` is `cloud` when using the recovery
copy named by the verified current account history, or `localFallback` when
cloud access is unavailable and a local copy covers the selected generation.
`wrapperEpoch` identifies that copy, not the generation's epoch. A credential
refusal is not a reason to fall back. `export_incomplete` means the output
directory was retained for inspection but is not a complete export. Its message
names the objects that are missing or invalid. If the cloud doesn't answer at all
for about a minute, or for up to about 15 minutes if each request has to run into
its timeout, the export stops asking it, copies what is on this computer,
and gives only the number of the objects it left out for that.

## Backup app (`engram-backup-app-v5`)

The [v5 reply samples](engram-module/contract-samples/engram-backup-app-v5/replies.json)
are the complete current set of management frame bodies generated by the
production handlers against a local Worker. The historical [v1 samples](engram-module/contract-samples/engram-backup-app-v1/replies.json),
[v2 samples](engram-module/contract-samples/engram-backup-app-v2/replies.json),
[v3 samples](engram-module/contract-samples/engram-backup-app-v3/replies.json), and
[v4 samples](engram-module/contract-samples/engram-backup-app-v4/replies.json)
are frozen and pinned by hash. Request parameters are described below. Samples are keyed by
scenario and label the `method`, frame type (`response`, `error`, `stream_data`,
or `stream_end`), and `reply` body. IDs, local paths, the hostname, cursors and
wall-clock timestamps use fixture values in the recorded bodies; they are not
inputs to replay against a live account. Quota scenarios also record the
request parameters in `request`.

After installing the local Worker runtime, run the sample test to compare
fresh replies byte-for-byte with the checked-in `engram-backup-app-v5/replies.json` and verify the sample
checksums. To regenerate the current set, set `ENGRAM_BACKUP_APP_SAMPLE_OUTPUT`
to an absolute path to a new file and run the same test. Review the output
before replacing the current `replies.json` and updating its `SHA256SUMS` with
`shasum -a 256 replies.json > SHA256SUMS` in its directory. Leave the historical
`engram-backup-app-v1` through `engram-backup-app-v4` samples unchanged.

```sh
cargo test --locked -p engram-module --bin ck-engram -- backup_app_contract_samples_match_production_replies
```

On new replies, unknown or inapplicable members are omitted, not `null`,
except where a field explicitly uses `null` (such as `deletableReason`).
Times such as `startedAt`, `until`, and `fullBy` are Unix epoch milliseconds;
byte sizes and counts are integers and `etaSeconds` is in seconds. A computer
is a 32-character hex pseudonym; a generation is a positive per-computer
number. The new API uses `computer` and `generation` except where start
operations take the legacy parameters described below. Existing replies,
including `backup.status`, retain their legacy time units and nullable
members. So does a synchronous reply embedded in a terminal job's `result`.

**Paging.** `backup.list`, `backup.browse`, and `backup.history` take optional
`cursor` and `limit` (default 50, range 1–100). Success is `{items, nextCursor?}`.
Pass the opaque cursor back with the same query parameters, including the
limit. A malformed cursor or one from a different query refuses
`invalid_cursor`. These are keyset positions, not row offsets.

**Request keys.** `backup.pause`, `backup.resume`, `backup.delete_restore_points`,
`restore.start`, `restore.cancel`, `export.start`, and `export.cancel` require a
`requestKey` string of 1–128 characters; missing or invalid keys refuse `invalid_request`.
Records are local to the account and scoped to the operation and key (7 days,
at most 1,000). A matching repeat gets the first recorded answer, including a
recorded refusal, without repeating the action. In-flight duplicates wait for
the first call. Using the same key with changed parameters refuses
`request_key_reused`. Use a new key for a new attempt; a committed pause
replayed after a resume does not pause again. Start records its key and job
together before replying. An operator confirmation refusal does not record an
action result.

### Overview, usage, and progress

- **`backup.overview {}`** returns `state`. On a computer where backup is not
  turned on it is `off`, with a `sentence` and the
  [`setup`](#first-computer-backup-setup) object, unless an unfinished restore
  makes it `failing`. Otherwise the first applicable state wins:
  `backing_up` while a capture or upload runs (including a manual one that was
  started while paused); `paused` while a run goes on that was working when
  backups were paused; `failing` for a degraded backup check; `out_of_credit` for a prepaid
  account that ran out of credit; `paused` for an active local pause;
  `behind` when no full backup has published in the last 36 hours; otherwise
  `up_to_date`. `failing` has `code` and `sentence` from backup health, while
  `paused` has `code: "paused"` and a plain pause sentence. If a backup waits
  for the end of the pause, a second sentence says so: "The backup that was
  uploading goes on after that.", or "The newest backup is uploaded after
  that." if none of it has been uploaded. `out_of_credit` has
  `code: "out_of_credit"` and a notice (not a health error) with the deletion
  date in local time. While that date is still to come, `out_of_credit` wins
  over `failing`, and the sentence of the other problem follows the notice. If the cloud has already deleted the backups, the notice
  gives the deletion date until this computer next publishes successfully.
  `behind` and `up_to_date` have `code: "network_metered"` and a notice (not a
  health error) while a backup or a conversation waits to upload only because
  the latest network sample is metered and `meteredUploadOptin` is off. Once three
  backups wait, or the latest published full backup is old enough to degrade
  health, the state is `failing` as for any other cause, with its usual code
  and the same sentence. While a backup wipe is finishing, the account has no
  backup: the state is `behind` with `code: "publish_backup_wipe_draining"` and
  a sentence that says when backups resume, without `lastBackupAt`.
  `lastSavedAt` accompanies a `sentence` that names exactly one project folder,
  file or project and says that it didn't fit into the last backup: the time at
  which it was last read for a published backup that can still be restored. A
  backup that took it over from an earlier one doesn't move the time. The member
  is missing when no such backup is known, when somebody
  [gave up the last copy](#retired-entry-floors), so that the cloud may delete it
  at any time, or when this computer can't tell the time.
  `paused: {until?}`
  can also accompany other states. `lastBackupAt` is this computer's latest
  published full backup, if any. A full backup covers every module and every
  listed project folder; a project backup or a one-module `backup.run` is not
  one and moves neither time. `nextBackupAt` is the projected next full
  capture and is
  omitted while paused, out of credit, or failing. `usedBytes`, `limitBytes` and `fullBy` are
  available only after a successful cloud usage read for this account, and
  `fullBy` only when the forecast can compute it. A usage reading less than
  ten minutes old can be reused. An older one is read again, but the reply waits
  at most a second for that and then carries the earlier reading, if there is one.
  The new reading arrives as a change of a watch, or in a later read. `progress` is present while backing up, and
  beside `paused` until the running backup has stopped.
  `backing_up`, `behind` and `up_to_date` can come without a `sentence`; every
  other state has one, and so will states added later, so an app can show it
  for a state it does not know.
  After two uploads in a row have to start over because they ran out of time,
  `sentence` also asks the person to keep this computer on and online until
  the backup finishes, and reports how far the last upload got when known.
  This notice does not change `state` or `code`. A completed upload clears it.
  `recoveryKey` is `{set:true, id}` for a format-2 recovery copy, with its
  32-character lowercase hexadecimal id from the current copy's frame.
  Format 1 and local-only accounts report `{set:false, id:null}`. If the
  cached frame cannot be read or does not match the recovery copy identified
  by the last verified control chain, the member is omitted. Offline, the last
  verified value still applies when the cache matches. `recoveryMove` can
  accompany a format-1 cloud copy and reports whether it can be resealed with
  the vault's recovery key (`ready`, `waiting`, or `declined`); `waitingFor`
  names blocking computers when known.
  `recovery_key_none` is a warning for a computer in cloud backup whose latest
  completed check found no local vault recovery key for a format-2 copy. A
  locked or unreachable vault makes no new observation. The warning supplies
  `code` and `sentence` if there is no other reason, or adds to the other
  reason's `sentence`; paired apps also get it in `causes` on overview and its
  watch. It doesn't change the backup state or the next scheduled backup.
  A vault that names a recovery key that opens its own backup suppresses
  `recovery_key_none`, even without a key on this computer. If it names the
  key of the current copy, health doesn't mention either that this computer's
  own key is a different one.
  `recovery_lock_wrong` takes precedence when the vault reports a lock that
  does not belong to the recovery key named in the history. It also makes
  health `degraded` and is a warning in `ck doctor`, but it doesn't change the
  backup state or the backup schedule.
  `credit` mirrors account status when present: `{mode, state, sinceMs,
  deleteAfterMs, deletedForCreditAtMs?, neverFunded?}`. `mode` is `not_billed` or `prepaid`;
  its `state` is `ok` or `out_of_credit`. The grace period dates are integer
  milliseconds or `null` (both `null` when state is `ok`).
  `neverFunded: true` appears only for exhausted prepaid accounts that have
  never had credit. Their overview and health say “Your CortexKit account has
  no credit yet. Add credit to start backing up.” Enabling cloud backup then
  refuses `credit_exhausted` with “Your CortexKit account has no credit yet.
  Add credit to turn on cloud backup.” Other credit-exhaustion replies omit the marker.
- **`backup.overview_watch {}`** uses a management subscription like
  `session.offsets_watch`. The first `StreamData` body is the current overview
  object without a `result` wrapper; further events send the changed object.
  Progress events are rate-limited, with capture boundaries delivered
  separately. Cloud usage has its own ten-minute refresh cadence, not one
  read per event. Send `Cancel` on the subscription correlation to end it
  with `StreamEnd {}`. The watch does not keep sending an old account's data
  when enrollment changes.
- **`backup.usage {}`** returns `usedBytes`, `limitBytes`, `maxQuotaBytes`
  (the account's maximum for new quotas, omitted when the cloud doesn't
  report it), plus the available
  top-level registers `liveBytes`, `deletingBytes`, `claimedBytes` (pending
  claim bytes), `abandonedKeptBytes`, and `recoveryCopyBytes` (wrapper bytes).
  The registers need not sum to `usedBytes`. `forecast` has signed
  `bytesPerDay` and optional `fullBy`. It uses the earliest and latest samples
  of the trailing seven UTC days (one sample per day, retained for 90 days),
  rounding the daily growth down. When already full, `fullBy` is the last
  reading's time; otherwise it is that time plus the whole days of positive
  growth needed to reach the limit, rounded up. Growth of zero or less has no
  `fullBy` unless already full. With too few samples, `forecast` is absent and
  `forecastUnavailable` is `too_few_samples`. There is no scheduled-deletion
  adjustment or free-up schedule.
- **`backup.status` additions.** `progress` is `{phase: "idle"}` when inactive.
  Active `phase` is `reading`, `uploading`, or `finishing`, with `startedAt`
  and the applicable counters: `entriesDone`, `entriesTotal`, `bytesUploaded`,
  `bytesToUpload`, `objectsUploaded`, `objectsToUpload`, `etaSeconds`.
  `waitingBackup: true` appears only while an earlier full backup uploads ahead
  of a project backup or a one-module backup. Publish
  totals are wire bytes and objects in the upload plan; retries do not count
   twice. `recoveryKey` has the same shape as in overview; an unenrolled
   computer reports `{set:false, id:null}` and an unreadable keystore omits the
   member. `gc.signinCodes` is `{oldestSeenAt, expiryCutoff}` in Unix
   milliseconds. The daemon estimates `expiryCutoff` by subtracting the Worker's
   pruning window from its own clock. If `oldestSeenAt` is below `expiryCutoff`,
   expired sign-in codes remain; at or above the cutoff, the backlog has
   drained. The member is `null` when the table is empty, the Worker does not
   report it, or `gc` is unknown. The additions do not change legacy `enrolled`,
   `skippedEntries`, `lastVerify`, or `capturedUnix`. `staleness`,
   `lastPublishUnix`, `publishAgeSeconds` and `publishStaleness` describe the
   latest full backup, as do `absentPortableSources`,
   `unreadablePortableSources` and `refusedTableExclusions`. `lastGeneration`
   is the newest published restore point, full or partial.
- **What a full backup left out.** `backup.run`'s `skipped` and
  `lastGeneration.skips` name each omission with a `cause` and a `reason`; treat
  an unknown `cause` as a new one. `portable_source_unreadable`: a module's data
  was there but could not be read (it is damaged, this account may not read it,
  or the module opened a closed database while it was read). Only that entry
  is left out, its last good copy takes its place in the new backup, and the run
  counts as a full backup. `unreadablePortableSources` lists these entries as
  `{entryId, reason, everCaptured}`; `everCaptured:false` means there is no copy
  yet. Health is degraded and names the module, and the overview is `failing`
  with the same sentence. `restore_unfinished`: `entry` names a module whose data
  and settings weren't read because its restore or undo did not finish, or has not
  begun in a restore that is unfinished as a whole; `settings` stands for the
  CortexKit settings folder. The full
  backup keeps that module's earlier entries when available; the skip degrades
  health but is not a capture failure. `file_unreadable`: single files in a project
  folder or in the CortexKit settings folder, or in a folder that its module declares as
  filled by people, could not be read; the rest of the folder was
  backed up, together with the earlier copies of these files. Health names the
  first ones without being degraded. These causes only occur for a folder that
  people fill: `files_over_backup_limit`: the largest
  files didn't fit under the object limit; `files_over_disk_space`: files that
  didn't fit on this computer's disk; `name_pair_left_out`: files whose
  names a computer that ignores upper and lower case can't tell from those of
  other files or folders there. For these, `reason` names the left-out files (up
  to 16 KiB, then the number of the others), the rest of the folder was backed
  up, and health names the first ones without being degraded.
  `folder_over_backup_limit` and `folder_over_disk_space`: there was no room
  for anything new of the folder under the object limit or on this computer's disk.
  `reason` ends with what became of the last copy, health is degraded, and the
  overview is `failing`. `non_portable_path_pruned`: a path wasn't read.
Either a module's list keeps it out of backups, or it is the settings folder of a
module whose list was rejected, so that nobody knows what the module keeps on this
computer. An earlier copy of that folder is kept. The two have the same `cause`;
only the `reason` tells them apart, so don't show every such skip as a module's
wish. If no backup has anything of a module's settings folder, the `reason` ends
with `; no backup has a copy of it`, and health names the module in one sentence
without being degraded for it. `git_unavailable` and `repo_git_refused`: a
  project was left out because Git isn't installed or refused its folder. Health
  is degraded for every project folder that was listed but left out, and
  `repoBackup.skips` has it until the next full backup. When Agents and Projects
  gives no list, the last copies of all projects are carried; the cause of that
  skip starts with `entorhinal_`. A
  run that names one
  module (`descriptorPath`) still fails when that module can't be read, and a
  fault on engram's side, such as a full disk, still fails every run.

### Restore points and computers

- **`backup.list {computer?, cursor?, limit?}`** returns restore points in
  Worker key order (computer, then generation ascending), optionally filtered
  to a computer. Each row has `computer`, `thisComputer`, `generation`,
  `manifestId`, `capturedAt`, `state`, `deletable`, and `deletableReason`. A deletable row
  has `deletableReason:null`. Otherwise the reason is `newest`, `in_use`,
  `holds_last_copy`, or `removing`; `not_available` means the Worker did not
  report deletion eligibility. `deletable` is about this point alone. `newest`
  applies only to a computer that is on the account. For a removed computer,
  `holds_last_copy` means that the point goes only together with all others of that
  computer that aren't `removing` yet: `backup.delete_restore_points` for all of
  them, or with a later `olderThan`, deletes them. The only point that such a
  computer has left is `deletable`. Use `deletable`, not `state`, for selection.
  `retained` maps to `kept`, `quarantined` to `restorable_until`, and both
  `retired` and `removing` to `removing` (no longer restorable). Removed rows
  are not listed. `restorableUntil` requires a quarantined row and a deadline
  or quarantine time from the Worker. `objects` and `newBytes` are present
  when known (local data can also supply `newBytes` for matching own rows).
  `sizeBytes` is the full logical data size (the sum of the entry sizes from
  `backup.browse`, excluding tombstones), not the bytes newly uploaded. New
  publications record it at commit; older rows and rows from older Workers
  omit it. Listing does not download the manifest or its pieces to fill it in.
  Own rows can add `stagedBytes`, `uploadedBytes`, `entries`, `kind`
  (`scheduled` or `manual`), and `covers` (entry IDs). `covers:[]` means no
  entries, not unknown. Old data and other computers' rows omit unavailable
  local members.
- **`backup.browse {generation, computer?, entry?, path?, cursor?, limit?}`**
  defaults to this computer. Without `entry`, rows have `entry`, `kind`
  (`module_database`, `folder`, `repo`, or `settings`), `size`, `items` (count),
  `restoreOptions`, and `readAtMs` if the entry is older than the backup (see
  [`readAtMs`](#readatms-an-entry-that-is-older-than-its-backup)). With `entry`, the rows describe immediate children of
  the entry root or of a relative `/`-separated `path`, in name byte order:
  `name`, `kind` (`file`, `folder`, or `symlink`), `restoreOptions`, and `size`
  for files. `modifiedAt` is omitted because the signed index does not carry
  modification times.
  Browsing uses the published index, not staging or file content.
  To group rows by module, use `entry`, not `kind`: `repo/…` is part of a
  project, `engram/settings` is the CortexKit settings, and every other entry
  belongs to the module named before its first slash. A database that is copied
  whole has `kind: folder`.
- **`restoreOptions`** refer to the entry or child in the row.
  Each is `{kind, title, overwrites, operation, params}`. The `to_folder`
  recipe calls `restore.start` with `{device: computer, generation, manifestId,
  entry, paths:[entry], targetRoot:"<chosen>"}`. `to_original` omits `targetRoot` and
  is offered for a repo in a bound checkout on this computer. Substitute the
  chosen destination, and add a fresh `requestKey` when calling
  `restore.start`. Child rows use the selector
  `<entry ID>/<relative child path>`. Both
  `restore.start` and `restore.run` look for `paths` only in `entry`, so a file
  is never taken for another entry whose ID is the same text. Without `entry`
  they resolve the longest matching entry ID. An unmatched entry or child is
  refused. A child file restore only writes
  that file. The exception is a module's database whose recorded file name isn't
  the one that the module uses now, as is usual for a paged database: its path
  selects the whole entry, and `overwrite:true` then also deletes the other files
  in its folder. If an old database log (`-wal` or `-journal`) lies
  beside the place where the file would go, and isn't restored with it, the call is refused with
  `restore_whole_entry_required`, because the log could change the restored file.
  A restore of the whole entry moves the log away. A project can also have a
  single file as an entry, and restoring that entry moves nothing else away. It is
  refused with `restore_database_log_present`, also when the whole entry or
  everything is restored. The person has to close the program and move the log. The
  same two codes refuse the log of a database if that database is at the target and
  isn't restored with it: the log would change a database that it doesn't belong to.
  All these checks run when the restore starts, in a dry run too, and again right before
  each file is replaced. A folder restore mirrors the chosen subtree, including removing
  files added within it since capture, subject to overwrite consent. Siblings
  outside the selected path are untouched. A link inside a restore point is
  restored with its folder, not on its own; its `restoreOptions` is empty.
- **`manifestId`** is optional in the parameters of `restore.start`,
  `restore.run`, `backup.verify`, `export.start` and `engram.export_generation`:
  32 hex characters that name one backup for good, together with `generation`
  (`generationSeq` for an export). `backup.list` gives it for each row. A number
  can go to another backup, because numbers start over after a backup wipe, and
  two computers can share one entry after a disk was copied. If the number means
  another backup now, the call is refused with `restore_point_changed`. Read the
  list again then. Without `manifestId` the number alone decides.
- **`backup.computers {includeRemoved?}`** returns `{items}` from the locally verified roster
  on the ordinary local operator route or to a desktop app using a paired
  connection from another computer.
  Each row has `computer` and `thisComputer`, plus `addedAt` when the signed
  addition time is known. Any row can have an optional `name` (up to 64 Unicode
  scalar values) and has `machine`, the daemon's 32-character lowercase hex
  machine ID or `null` when unknown. Each enrolled computer seals its own name
  and machine ID with a key derived from the account backup key. It uses its
  name in Connected Devices when available, otherwise its OS name. If Connected
  Devices doesn't answer, an already published name is kept. Other computers
  open it locally when they hold that key epoch. When no name is available,
  `name` is omitted and the app can fall back to `addedAt`. Each other computer still in the backup
  has `leavesWithAccount`. It is `true` when this computer knows the other's
  account registration and its pairing, so an account removal also takes it
  out of the backup automatically. `false` means it may have to be removed
  from the backup separately. A row with `true` also has `fingerprint`, the
  same 32 lowercase hex characters as in `callosum.devices_read`, so that an app
  can tell which computer of the account it is; go by it, not by the name. The
  rest of the registration is never returned.
  `lastBackupAt`, `lastGeneration`, and
  `state` come from local data for this computer and from a bounded cloud read
  for the others. `restorePoints` counts the restore points the cloud keeps,
  without those being deleted or about to expire. It always comes from the
  cloud read, for this computer too. Unknown summaries are
  omitted. A removed computer is no member of the backup any more. With
  `includeRemoved:true`, and as long as the
  cloud holds a backup of it, the list has the row
  `{computer, thisComputer:false, machine:null, removed:true, name}`, with the
  summary members except `state`. Its restore points are in `backup.list`, whose
  rows carry the same `computer`. The row goes with its last backup. The cloud
  deleted the names of computers that were removed before it could keep them, so
  such a computer ordinarily has no row. The computer that took it out of the
  backup because of an account removal keeps a row and marks it
  `removedBecause:"account"`; a missing mark means the reason is not known
  here. An older Worker keeps no name either. `replacedBy`,
  with the ID of this computer's own row, marks the earlier entry of this computer,
  which lost its keys and got a new entry. A page can say: "Old entry of this
  computer, goes away by itself". Only that computer knows it, so no other one has
  the mark. It is gone once the entry is, or once somebody else backs up under it. A removal
  that a person has to repeat, because the backup keys haven't changed for ten
  minutes and this computer can't finish that by itself, has a row in any case,
  also with `keyChangeOwed:true`, and with `name` if it is known.
  `engram.revoke` for it finishes the removal, and the row is gone once the keys
  have changed. If the unfinished removal is of a computer that is still on the
  list, its ordinary row has `keyChangeOwed:true`. For a known summary, `state` is `up_to_date` if the last backup
  is under 36 hours old, otherwise `behind` (including no backup). For this
  computer, `lastBackupAt` and `state` count only full backups. The cloud does
  not record which backups are full, so another computer's row counts any.

### Backing up a project's folders now

**`backup.project_run {projectId, requestKey}`** is a mutation for the trusted
local desktop app or a paired desktop app routed by Connected Devices. It does
not prompt for operator confirmation. It reads only this computer's bound
folders for the project, publishes one restore point, and carries every entry
outside those folders forward from this computer's newest published generation.
Git checkouts still require a tracked `.engram` list. A folder outside Git uses
its `.engram` list if present and otherwise backs up the whole folder. Only this
on-request backup captures an unlisted folder outside Git; the nightly backup
takes a folder, Git or not, only through its `.engram` list. Both capture the
valid list itself in a plain folder, even when it selects no paths. The list is
skipped if the captured bytes differ from the list that selected the paths.
Once the backup account is gone, the request is refused with `account_gone`
and says the same as
`backup.overview` with that code.

If this computer's last full backup is still waiting to upload, it uploads
first and the project backup then builds on it. Both appear in `backup.history`:
the waiting backup as a `retry` row, then the project backup as a `manual` row.
If the cloud can never take the waiting backup, for example because a computer
was removed since and the keys changed, a new full backup is made and uploaded
in its place, also while backups are paused. Its row stands between the two.
While the waiting backup uploads, `progress` carries `waitingBackup: true`. If
it can't upload, the request refuses `waiting_backup_not_uploaded` and captures
nothing. That includes a metered network while `meteredUploadOptin` is off,
judged by the latest network sample; the message names the network and the
setting. If somebody pauses backups meanwhile, the waiting backup stops as any
upload does, and the message says so. `backup.publish` still uploads
the waiting backup on a metered network, as any upload a person asks for does.

The reply is `{computer: {id, name}, generation, folders: [{path, files, bytes,
skipped: [{path, reason}]}]}`. The computer id matches `backup.computers`;
its name is `null` if unknown. Counts describe the files captured now and
their original byte lengths. Skip paths name the declared capture path; the
reason identifies skipped descendants when applicable. Repeating a recorded
`requestKey` with the same parameters returns the same outcome, including the
original generation. Different parameters refuse `request_key_reused`. A
project backup does not count as the nightly backup: it does not move the
schedule, and it clears no warning that a full backup raised.

| Refusal | Meaning |
| --- | --- |
| `not_enrolled` | This computer has no cloud backup account. |
| `project_not_here` | This computer has no bound folder for the project. |
| `nothing_listed` | All bound folders are Git checkouts without tracked `.engram` lists. |
| `busy` | Another run holds the capture/publish slot. Retry with the same key. |
| `waiting_backup_not_uploaded` | The last full backup had to upload first and could not. Nothing changed. `detail.message` is a sentence to show, and `detail.retryable` is `true`. Retry with the same key. |
| `unavailable` | Discovery, capture, or publication could not complete. |
| `operator_carrier_required` | The route is not an admitted desktop app. |

### Bringing a project's backed-up files into a local folder

**`project_files.preview {projectId, from: {computer, path}, targetRoot, generation?}`**
and **`project_files.bring {projectId, from: {computer, path}, targetRoot, generation?, requestKey}`**
admit the trusted local desktop or a paired desktop app. `from.computer` is the
backup computer id and `from.path` is the absolute folder path reported by that
computer. Omit `generation` to use the newest published backup containing that
folder. `targetRoot` must be a folder bound to `projectId` here. Bring requires
operator confirmation and pins the generation while running. A completed key
replays its original answer; using it with different parameters refuses
`request_key_reused`.

Both return `generation` plus `newFiles`, `updated`, `unchanged`, `keptLocal`,
`conflicts`, `removedOnSource`, and `skipped`, with a `Count` field for each
list (for example `conflictsCount`). Items are relative paths, except conflicts
which are `{path, copy}`. A conflict leaves the destination alone and puts the
incoming content beside it. A file changed on both sides is a conflict. So is a
file that differs from the incoming one and was last brought from another
computer, even if nobody edited it here: the incoming one may be older. The
computer it came from can still update it. Some files belong together by their
names: SQLite keeps the log of the database `x.db` in `x.db-wal` or
`x.db-journal`, and an old log would change a new database. So a file isn't
replaced or added beside such a log that this bring doesn't replace as well, and
a log isn't put beside a file that stays as it is. Both are conflicts, also for
ordinary files with such names. A database is replaced only once its logs are
downloaded, too, and they then follow it at once. If this computer stops in between,
the new database lies beside the old log until the next bring. No program should open
it before that. `removedOnSource` lists only files
last brought from this same computer. `skipped` lists links, the root
`.engram` captured with a plain folder when the destination is inside Git, and
on Windows also files whose name or folder name Windows can't hold; the rest is
brought.
An existing copy is replaced only if an earlier bring recorded it, its bytes
are unchanged, no log lies beside it, and it came from this same computer. A copy from another computer
with the same name, or from one that wasn't recorded, stays, and the new one
gets the next free name. A computer that got back into the backup with a new id
counts as the same one, by its machine id. It doesn't if another computer on the
account has that machine id, too, as after copying a disk: then either of them
can have had the old id. This computer remembers that for the time after one of the
two left the account, but it only notices it if files are brought here, from any
computer, while both are on the account. If a crash completed a copy's rename but not its
record, the next bring leaves that copy alone and may add another at the next
suffix. Source removals never delete local files. If a preview or a bring stops
at a file, the message starts with that file's relative path. Files before it
are brought and recorded, so the next bring goes on from there. A file marked
read-only here is replaced and stays read-only. Preview does not modify files
or take a restore pin. Preview also accepts `list` (any category except
`unchanged`), `after` (a relative path), and `limit` (1–100). This returns
`generation`, just the named list in path order after `after`, and `next` (the
last returned path if more remain, otherwise `null`).

Bring and preview refuse `not_enrolled`, `source_not_backed_up`, or
`target_not_project_folder` when their prerequisites are missing. Bring
refuses `generation_unavailable` when a selected generation is gone, `busy`
with `detail.retryable: true` when another run holds the restore slot,
`operator_declined` for a decline, and `operator_presence_unavailable` with
`detail.reason` when confirmation is unavailable and the daemon supplies a reason.

**`project_files.sources {projectId}`** returns an array with the last completed
bring per target folder: `{targetRoot, from: {computer, machine, name, path},
generation, broughtAtMs, lastBring: {at, conflicts: {count, items: [{path, copy}]},
newFiles, updated}}`. The conflict items are capped; `newFiles` and `updated`
are counts. Local daemon-attested modules can also call this query.

**`project_files.watch {afterSeq?}`** is a watch query for local daemon-attested
modules only. The first message is `{gap}`. An explicit cursor replays kept
events after it; omitting it starts at the current head. Each completed bring
emits `{seq, projectId, targetRoot, generation, from: {computer, machine, name},
conflicts, newFiles, updated, at}` with counts but no per-file paths. `seq`
increases on this computer; keep up to 1,000 events no older than 30 days.
`gap: true` means that events after the supplied cursor are missing: they are no
longer kept, or the cursor is beyond the newest event because this computer's
database was replaced by an earlier copy. The numbers can then be lower than the
supplied cursor, so go on from the `seq` of the next event. The replacement is
noticed only while the new numbers are still below the cursor. If they have passed
it before the reader connects again, the events that took the same numbers again
are missing without `gap:true`. So don't rely on having seen every event;
`project_files.sources` always has the last bring of each folder.

### Changing the quota

**`engram.quota_set {quotaBytes}`** sets the account's data quota. A raise or
an allowed lower returns `{ok:true, quotaBytes, detail}`. A lower that would
leave the account over quota refuses `quota_below_used`, with
`detail: {usedBytes, quotaBytes}`. `quotaBytes` is the proposed limit, not the
unchanged current limit. Older Workers may omit either detail member.
A raise above the account's maximum refuses `quota_above_account_limit`,
with `detail: {maxQuotaBytes, quotaBytes}`.
If the maximum and current quota are known before confirmation, the daemon
refuses without asking. An existing quota above the maximum can still be
kept or lowered.

### Deleting restore points

**`backup.delete_restore_points {computer, generations?, olderThan?, dryRun?, viewDigest?, requestKey}`**
takes exactly one selector. `generations` must contain 1–256 distinct positive
generation numbers. `olderThan` selects rows whose `capturedAt` is strictly
before the given Unix epoch millisecond timestamp. It selects the oldest 256
deletable rows, with ties broken by generation, and counts any further
deletable rows in `remaining`.

Success is `{computer, delete: [{generation, manifestId, newBytes?}], keep:
[{generation, reason}], remaining, freesAboutBytes?}`. `keep` lists the
selected rows that cannot be deleted, using their deletion blocker as the
reason. An explicit generation missing from the list has reason `changed`.
`freesAboutBytes` is an upper limit (display it as “up to X GB”), because other
backups can still use some of the data: the sum of
`newBytes` for the selected `delete` rows, omitted if any value is unknown.
Storage is reclaimed later by the sweep, not by this call.

- Preview with `dryRun:true`, which does not prompt or sign a record. The
  preview adds `viewDigest`, a 64-character lowercase
  hex string binding the account and the exact computer, generation, and
  manifest ID pairs in `delete`. Show those pairs for approval, then send the
  same selector and digest with a new `requestKey` and `dryRun:false` (the
  default). Treat the digest as opaque.
  `removesLast:true` says that nothing of that computer stays in the cloud
  after exactly this selection. It is judged by all of the computer's points as
  the Worker lists them, and otherwise left out. Only then does `delete` have the
  points of a removed computer that hold a last copy. In every other selection they
  are in `keep` with `holds_last_copy`. One call takes at most 256 points, so for a
  computer with more of them, first the points without a last copy go. Once the rest
  fits into one call, it goes as a whole. An older daemon keeps those points and
  refuses with `restore_point_holds_last_copy` if they are named.
- A real call with explicit `generations` refuses if any of them would be
  kept. With `olderThan`, it skips the `keep` rows. If there is nothing to
  delete it returns `deleted:false` without a prompt or control record.
- A nonempty real call requires the preview digest and prompts for presence
  even on trusted desktop routes. The presence prompt summarizes the
  selection; the daemon signs one `DeleteGenerations` record with the exact
  pairs and rechecks them before posting. Before returning `deleted:true`,
  it verifies and reconciles the new control head so `backup.list` can report
  the points as removing at once. `landed_unreconciled` means the deletion
  landed but that local sync failed.
  If the selection is all that is left of a removed computer, the prompt says
  that nothing of that computer stays in the cloud. The prompt names another
  computer by its name. If that can't be read, it shows the ID, or the start of
  it.
  The act is all or nothing. Retry a lost reply with the same `requestKey`
  and parameters to get the first answer without signing a second deletion.
  For a new attempt after a rank refusal, preview again with a new key.

The verified control chain records which points were deleted. A subsequent
restore (`restore.run`, including dry run, or `restore.start`),
export (`engram.export_generation` or `export.start`), or `backup.verify` of
such a point refuses `restore_point_deleted` even after retention has purged
the row. This preflight does not cancel already running reads on other
computers.

Once an account has used `DeleteGenerations`, rolling the Worker back to a
build that cannot decode the act, or enrolling or downgrading an Engram client
to such a build, is unsupported. See [the signed act and rank check order](DESTRUCTIVE_AUTH.md#deletegenerations-act-and-refusals).

### Restore and export jobs

- **`restore.start`** takes `requestKey` and the `restore.run` parameters,
  including `device?`, `generation?`, `paths?`, `entry?`, `targetRoot?`,
  `overwrite?`, `keepBackup?`, and an optional `accountJwt`. `device` is the computer from the backup
  reads. Specify `generation` when restoring another computer's point.
  `dryRun:true` refuses `invalid_request`; preview through `restore.run`
  instead.
- **`export.start {requestKey, generationSeq, dir, manifestId?, device?, accountJwt?}`**
  takes the `engram.export_generation` parameters: use the restore point's
  `generation` as `generationSeq`, and its `manifestId`. Only local generations may be exported;
  another computer's point refuses `device_not_local`. `dir` must be a new
  directory outside module staging.
- Both starts validate the request and perform operator confirmation before
  starting a job. Success is `{jobId}` (a 32-character hex string), not a
  completion result. Only one job may hold the shared run slot. A competing
  job start refuses `busy` with the active `detail.jobId` when applicable;
  a synchronous run can cause the same guard refusal without a job id.
- **An upload makes way.** `restore.run`, `restore.start`, both exports,
  bringing project files, deleting restore points, `engram.revoke`,
  `engram.unenroll`, `engram.purge` and a backup wipe don't have to wait for the
  end of an upload. The upload starts nothing new and stops. Objects in flight
  have 30 seconds to finish and are then cut off, so the reply can take up to a
  minute; after that the request refuses `busy`.
  A scheduled upload also stops this way when the computer changes to a metered
  network while `meteredUploadOptin` is off, within about a minute; the `reason`
  in the history then names the network. It continues when the network is no
  longer metered.
  Any other run refuses `busy` at once: a backup that is still reading the
  modules, a `backup.project_run`, and another of these requests. The stopped
  upload continues on the scheduler's next look without sending a confirmed
  object again. Its run is no failure: `backup.run` and `backup.publish` reply
  `published:false` with `uploadSteppedAside:true`, and the history has a
  `staged` row with the code `upload_stepped_aside`. After `engram.revoke` the
  stopped backup can't continue under the old key, so a new one is made instead.
- **`restore.status {jobId}`** and **`export.status {jobId}`** return `phase`,
  `startedAt`, `bytesDone`, and `objectsDone`. Known totals are `bytesTotal`
  and `objectsTotal`; `etaSeconds` is optional. Totals refer to unique planned
  wire objects, including objects satisfied locally. Phases are `planning`,
  `downloading`, `installing` (restore only), `done`, `failed`, and `cancelled`.
  A successful job's `result` is the unchanged `restore.run` or
  `engram.export_generation` result. A failed job has `refusal: {code, detail}`
  instead. A restore recovered to completion after restart can report `done`
  with `recovered:true` and no `result`. Jobs are account-scoped and capped
  at 20. Status is available for 7 days from the start; if an unfinished job
  was already older than that at restart, its recovered status is available
  for 7 days from recovery without changing `startedAt`. A restart before
  install records `interrupted_by_restart`; during restore install the journal determines the
  final status, including the refusal code if recovery fails.
- **`restore.cancel {jobId, requestKey}`** and **`export.cancel {jobId,
  requestKey}`** return the current status. Cancellation is cooperative at
  object boundaries, and a failed read of an object isn't tried again after it;
  an accepted response may still show the active phase.
  Restore cancellation cannot interrupt install; once the installing journal
  step is recorded, it refuses `restore_installing`. Export cancellation
  removes the unfinished output directory when cleanup succeeds. Its
  terminal `cancelled` status includes `detail.message` about cleanup. A
  cancel on a terminal job returns that status unchanged.
- **`job.watch {jobId}`** takes a management subscription frame. It emits the
  current status directly in `StreamData`, then changed status (nonterminal
  progress at most once per second). A terminal event is always sent before
  `StreamEnd {}`, including when the job was already terminal at open. A
  subscriber can also send `Cancel` to close just the watch. Unknown or
  expired jobs refuse `unknown_job` in status, cancel, and watch. The typed
  status/cancel methods also refuse that code for the other job kind.

### Pause, schedule, and run history

- **`backup.pause {requestKey, until?}`** returns `{paused:{until?}}`.
  Omit `until` to pause until resumed; a given time must be in the next 30 days
  or the request refuses `invalid_request`. A pause survives restart and
  blocks scheduled captures, staged uploads and scheduled verification.
  Pausing also stops the upload that runs at that moment, scheduled or manual,
  that of a `backup.project_run` and the waiting full backup before it included,
  within a minute, the same way as for a restore: confirmed objects stay
  confirmed, and an object that was cut off is sent again later, which the edge
  answers with the receipt it already has if the first one arrived. A backup
  that still reads the modules finishes reading and stays staged. The stopped
  run is no failure (see "An upload makes way" above); its `detail` and the
  `reason` in the history say that it goes on when the pause ends.
  Pausing is an event: it doesn't stop a `backup.run` or `backup.publish` that
  somebody starts during the pause, unless they pause again. A stopped
  `backup.project_run` refuses `unavailable` with the same sentence as `message`;
  its capture stays staged and uploads after the pause. If the full backup before
  it was stopped, it refuses `waiting_backup_not_uploaded`. Conversations are
  saved on this computer as usual and upload after the pause (see "Session
  uploads that wait" in `SESSION_WRITER_CONTRACT.md`). During the pause the scheduler keeps the
  cloud's place for the stopped upload. When the pause ends, by time or by
  `backup.resume`, the scheduler looks at once and goes on with the upload. It
  clears an expired pause then. Re-pausing retains
  the original pause start. Health reports the local-time pause sentence and
  degrades after seven days with the number of days paused.
- **`backup.resume {requestKey}`** clears the pause and returns `{}`.
  Pause and resume use routine confirmation; terminal requests still prompt.
- **`backupHour`** is an optional live-reloaded setting (integer 0–23 in local
  time). Without it, use the normal 24-hour cadence. With it, a full capture
  becomes due at the first sample in that hour once at least 12 hours have
  passed since the last full capture, or at the next sample after 36 hours
  even on a skipped-DST day. Existing safety gates stay in effect.
- **`backup.history {cursor?, limit?}`** lists the latest 100 runs of this
  computer, newest first by start time and row id. Rows have `startedAt`,
  `endedAt`, `trigger` (`scheduled`, `manual`, `retry`, or `skipped`),
  `outcome` (`published`, `staged`, `skipped`, or `failed`), `bytesUploaded`,
  and `objectsUploaded`, with `generation`, `code`, and `reason` when known.
  A staged run and its later upload are separate rows; identical consecutive
  skips can extend one row. Not-due or paused scheduler samples and samples
  waiting on the run guard are not runs. A scheduled run that staged, or was
  skipped with a full backlog, because of a metered network gives that as its
  `reason`. A project backup or one-module backup
  that a waiting full backup held up adds two rows: a `retry` row for that
  upload, and its own row. If the upload failed, its own row is `failed` with
  code `waiting_backup_not_uploaded`. On a metered network only that second row
  appears.

### Refusal and health codes

Refused requests use an error frame with `code`, `message`, and a `detail`
object. Use the code for branching and the message or sentence for display.
Read refusals may have an empty `detail`. A terminal failure reported by a
job is a status with `refusal: {code, detail}`, not a failed status request.

| Code | Where it applies |
| --- | --- |
| `invalid_request` | Invalid parameters, including a bad page limit, request key, job id, restore start with `dryRun:true`, an out-of-range pause time, or a watch without a subscription frame or available correlation. |
| `invalid_cursor` | `backup.list`, `backup.browse`, or `backup.history`: invalid cursor or mismatched query. |
| `not_enrolled` | Backup is not turned on for this computer. The overview and its watch don't refuse with it; they answer `state: "off"`. |
| `not_in_backup` | `backup.list`, `backup.browse`, and a restore or export, also as a job's refusal: another computer took this one off the account, so the cloud answers none of its reads. The message is "This computer was removed from your backups." |
| `cloud_purged` | The same reads, when they need the cloud and the backup account of this computer is gone, here or by a deletion elsewhere. The message says that the backups were deleted. A backup whose data is still on this computer can be restored. |
| `no_storage`, `store_error` | Required local storage is unavailable or a local read/write failed. |
| `cloud_config_invalid`, `publish_cloud_not_configured`, `cloud_read_error` | Invalid cloud settings, absent Worker configuration, or failed usage/generation reads. Overview reports cloud configuration problems as a failing value. An unreadable keystore also yields a failing overview; usage then returns `{}`. Missing peer summaries do not by themselves refuse `backup.computers`. |
| `cloud_proxy_unreachable`, `cloud_proxy_refused`, `cloud_proxy_sign_in` | The proxy in this computer's network settings doesn't answer, doesn't connect to the backup service, or wants a sign-in. They take the place of any code that says no more than that the cloud can't be reached, such as `cloud_unreachable`, `cloud_read_error` or `publish_upload_transient`, in refusals, job refusals, history and overview, and of `cloud_unavailable` as the reason of a failed setup. They pass when the network changes, and everything is retried as for an unreachable cloud. |
| `clock_wrong` | This computer's clock is minutes or more ahead of the cloud's or behind it, so the cloud refuses to sign it in. It takes the place of the same codes as the proxy codes do, and of `gateway_refused`. It passes when the clock is set, and everything is retried as for an unreachable cloud. |
| `cloud_certificate_date` | By this computer's clock, the certificate of the backup service has expired or isn't valid yet. As a rule the clock is off by months, because a smaller error leads to `clock_wrong`. It takes the place of the same codes and is retried in the same way. Every other certificate that can't be verified stays `cloud_certificate_unverified`. |
| `not_found`, `objects_unavailable`, `object_corrupt`, `browse_signer_unverified` | Browse could not find a restorable generation, fetch a needed object, validate the index, or verify its signer, respectively. Key and keystore failures keep their existing classifications. |
| `browse_path_not_found`, `browse_not_directory` | Browse could not resolve an entry/directory path (including a path to a file), or was asked for children of a database entry. |
| `request_key_reused` | Same operation and key, different parameters. |
| `waiting_backup_not_uploaded` | `backup.project_run`, or `backup.run` for one module (`descriptorPath` with `sourceRoot`, which only development builds take): the last full backup is still waiting and could not upload first. Nothing was captured. `detail.retryable` is `true`. |
| `restore_point_changed` | DeleteGenerations: the point is missing or no longer matches the preview. `detail` is `{ranks: [{generation, reason}, ...]}`; the triggering reason is `changed`. |
| `restore_point_deleted` | DeleteGenerations: the point is already Removing. `detail` is `{ranks: [{generation, reason}, ...]}`; the triggering reason is `removing`. A restore, export, or verify refused because of a signed deletion has no `detail.ranks`. |
| `restore_point_is_newest` | DeleteGenerations: the point is the head of a computer on the account. `detail` is `{ranks: [{generation, reason}, ...]}`; the triggering reason is `newest`. |
| `restore_point_in_use` | DeleteGenerations: a restore pin, open upload reservation, or local restore, export, or verify protects the point, or the reservation scan cannot rule out a source. `detail` is `{ranks: [{generation, reason}, ...]}`; the triggering reason is `in_use`. |
| `restore_point_holds_last_copy` | DeleteGenerations: the point holds an active entry floor. A removed computer's point is refused only as long as another point of that computer would stay. `detail` is `{ranks: [{generation, reason}, ...]}`; the triggering reason is `holds_last_copy`. |
| `delete_not_supported_by_all_computers` | DeleteGenerations: at least one active computer has not reported a control-chain decoder version (`controlReader`), or its latest signed device-auth report gives a value below `1`, the first version that decodes the act. `detail` is `{computers: [hex pseudonym, ...]}`. |
| `generation_required`, `restore_paths_unmatched` | Restore of another computer's point without a generation, or a requested restore path that matches no entry or item. |
| `device_not_local`, `export_failed`, `export_cloud_not_configured` | Export from another computer, invalid/failed export (e.g. unknown generation or existing destination), or no cloud configured for export. |
| `busy`, `restore_recovery_pending` | Start could not take the run slot or cannot run until restore recovery is resolved. `detail.jobId` is present when a job for this account holds the slot. |
| `operator_declined`, `operator_presence_unavailable`, `operator_confirm_failed` | Confirmation was declined, presence could not be obtained, or confirmation failed. Pause/resume also report `detail.daemonCode` when confirmation refuses. |
| `unknown_job` | Unknown, expired, wrong-account, or wrong-kind job id. |
| `restore_point_changed` | The `manifestId` of a restore, an export or a check isn't the backup that has this number now. Nothing was written. Read the list again. |
| `restore_point_conflict` | Restore, export or check of a backup by its number: one waits here for its upload, and the cloud has a different backup with that number, from another computer that uses the same entry. Nothing was written. Send the `manifestId` of the waiting one to restore, export or check that. The one in the cloud can be restored once this computer has an entry of its own, which deletes the waiting one. |
| `restore_whole_entry_required` | Restore of a single file with an old database log beside it at the target. The file wasn't replaced. Restore the whole entry instead, which also replaces or deletes the other files in its folder. Also the restore of a single log beside a database that isn't restored with it: the message then asks to restore both. |
| `restore_database_log_present` | Restore of a file that a project lists by itself, with an old database log (`-wal` or `-journal`) beside it at the target. The log could change the restored file. The message is a sentence to show: it names the log and asks to close the program, move the log to another folder if it is still there, and restore again. Also the restore of such a log beside a database that isn't restored with it: the sentence then asks to restore both. The file wasn't replaced. If other entries were restored before it, the sentence names them. |
| `restored_database_damaged` | `restore.run` with `privateTarget` and without `allowDamaged`: a database was already damaged when it was backed up, or couldn't be checked. `detail.damaged` names it. Nothing was written. |
| `restore_installing` | Restore cancellation is too late to interrupt installation. |
| `interrupted_by_restart` | Terminal job refusal when restart interrupted work before install. Other background refusals keep the existing restore/export classifications (for example `target_in_use`, `restore_failed`, or `export_incomplete`). |
| `internal_error`, `response_too_large` | Request or delivery failed internally, or the encoded body exceeds the common reply cap. |

When ranks fail different checks, `detail.ranks` can contain different reasons
in one refusal. The code names the highest-priority failure: `changed`,
`removing`, `newest`, `in_use`, then `holds_last_copy`.

Overview health codes are distinct from request refusals. `paused` is the
only code in a `paused` state; it also appears with `failing` after a long
pause degrades health. `failing` copies the selected health code and plain
sentence. Named health codes include `cloud_config_invalid`,
`publish_cloud_not_configured`, `restore_recovery_pending`,
`keystore_unreadable`, `keys_unavailable`, `keystore_vault_conflict`,
`keys_missing`, `keys_out_of_date`, `publish_device_not_enrolled` (this computer
was removed from the account), `key_change_owed`, `capture_halted`, `paused`,
`publish_stale`, `verify_failed`, `store_failed`, and
`backup_health_degraded`. Publish and capture failures can instead retain
their classified codes, such as `publish_storage_ceiling_exceeded`,
`publish_cloud_unreachable`, `cloud_proxy_unreachable`, `cloud_proxy_refused`,
`cloud_proxy_sign_in`, `clock_wrong`, `cloud_certificate_date`,
`publish_cloud_publish_terminal`,
`stale_publication_base`, or `capture_failed`. With `keys_out_of_date`, `setup`
stays `on` and there is nothing to press: the computer gets the changed keys from
another one by itself, and the sentence names the computer to turn on or to
update, if one is needed. With `key_change_owed`, a computer was removed more
than ten minutes ago and the backup keys haven't changed since. Backups go on.
The sentence says whether that finishes by itself or which computer to remove
once more; in the second case `backup.computers` has a row for it. The set is open: display the
supplied `sentence` even if the app does not recognize the code.

Reading or watching the overview also makes this computer ask the cloud in the
background whether it is still in the account, at most every five minutes. The
answer arrives as a change of a watch, or in a later read.

### Backup-app gap coverage

Each row pairs a user need of the backup app with the management API that
covers it, and notes what is not covered yet.

| User need | Current contract |
| --- | --- |
| Storage and forecast | `backup.usage`, `backup.overview`, `backup.overview_watch`; no free-up schedule or deletion-adjusted forecast. |
| Restore-point list | `backup.list`; total size and entry count for other computers' points are deferred. |
| Browse a restore point | `backup.browse`; child restore is out of scope. |
| Restore progress | `restore.start`, `restore.status`, `restore.cancel`, `job.watch`. |
| Backup progress | `backup.status.progress`, `backup.overview`, `backup.overview_watch`; `backup.run` is unchanged. |
| Pause and schedule | `backup.pause`, `backup.resume`, the `backupHour` setting, and overview/watch pause and schedule state. |
| Included and skipped items | Existing `backup.status` fields; no additional fields are added. |
| Run history | `backup.history` (up to 100 rows). |
| Delete restore points | `backup.delete_restore_points`; preview, confirm, then delete eligible restore points. |
| Computers | `backup.computers` with optional names for all computers; last backup size for other computers is deferred. |
| Export progress | `export.start`, `export.status`, `export.cancel`, `job.watch`. |
| Recovery key status | `recoveryKey` in `backup.status` and overview/watch reports the key id from the current recovery copy. |

## Agent archives

These management operations require a local operator route whose bind carries
the daemon's `operator_app` stamp for `alfonso-desktop`. An unstamped local
route or a stamp for another app is refused with `operator_carrier_required`
before the operation runs. Relayed requests still receive `caller_forbidden`.
Archive IDs are 32 lowercase hex digits. The archive folder is
excluded from cloud backup, so use the read and import operations to make
and transfer a separate copy. See the [v1 reply samples](contract-samples/engram-archive-v1/)
and [archive refusals](SESSION_WRITER_CONTRACT.md#archive-management-refusals).

| Method | Parameters | Result |
| --- | --- | --- |
| `archive.ticket` | `{purpose: "archive", password}` or `{purpose: "restore", archiveId, password}` | `{ticket}` when saving; `{ticket, label}` when restoring |
| `archive.list` | `{}` | `{protection, archives: [{archiveId, createdAt, size, protection, spent, locked, label?, reason?}]}` |
| `archive.read` | `{archiveId, offset, length}` | `{bytes, totalSize, sha256}` |
| `archive.import_begin` | `{callerKey, size}` | `{uploadId}` |
| `archive.import_append` | `{uploadId, offset, bytes}` | `{landed}` |
| `archive.import_status` | `{uploadId}` | `{landed, size, state}` |
| `archive.import_commit` | `{uploadId, sha256}` | `{archiveId}` |
| `archive.delete` | `{archiveId}` | `{}` |

An unfinished archive import is deleted only after two checks at least a day
apart both find that it has been idle for at least a day.

An archive ticket is a bearer secret (64 lowercase hex digits). It binds on
its first admitted cut, expires after 15 minutes unused and is dropped when
the cut releases or aborts, or when Engram restarts. A computer with backup
uses account keys to save an archive and cannot request a password archive
ticket. A restore ticket is for a specific password archive and returns the
decrypted label `{agentId, name, computerName, avatarFingerprint?,
participants: [{module, format}]}`. Supplying the wrong password refuses
`archive_unreadable` with `detail.reason: "password"`.

In `archive.list`, the envelope's `protection` is the kind this computer
would write (`account_keys` or `password`; after a purge `password`, although
older account-key files still open here). Rows are ordered by `createdAt`
(Unix milliseconds) descending and then by `archiveId` ascending. Only a
published archive has a row. A file in the archive folder that the local
database doesn't know, because it was copied there or the database was replaced
or put back, gets its row soon after the next start. It gets none if it can't be
read, was cut off or isn't named after its own archive ID, but it stays in the
folder. A readable account-key row has `locked: false`
and `label`; a locked row has no label and a `reason` of `password`,
`protection_unavailable`, `account` or `damaged`. Missing files and size
mismatches list as `damaged`. Listing checks the header and, for an unlocked
row, its manifest; it does not verify stream frames. `spent` marks a prior
restore acceptance, not a prohibition on restoring again.

After the trusted desktop app is admitted and the archive ID is validated,
`archive.delete` asks for one fresh [operator confirmation](#operator-approval).
The prompt names that exact archive ID and warns that it may be the only copy.
Previously restored (`spent`) archives also require confirmation. If the person
declines or presence cannot be verified, neither the file nor its row changes.

After confirmation, `archive.delete` checks under the archive's lock that any
writing or restore cut using the archive has been released or aborted. Only then
does it remove the file and its row. If the file can't be removed, for example
because another program on Windows has it open, the call fails and the row stays.
If the program ends after removing the file but before removing the row, the row
stays: it lists as `damaged`, a read refuses `archive_not_found`, and another
confirmed `archive.delete` removes the row.

Offsets and lengths count raw bytes; `bytes` is lowercase hex. A read returns
at most 1 MiB per call, clamps at the file end and returns empty `bytes` for
`offset == totalSize`. An offset past the end or a length above the cap is
invalid. Check the reassembled file against `sha256` (64 lowercase hex digits
over the entire ciphertext file).

Begin an import with a caller-chosen idempotency key and the full byte size.
Repeating that key and size returns the same `uploadId` (32 lowercase hex
digits); changing the size refuses `id_reused`. Append up to 1 MiB of raw bytes
per call. Appending at `landed` or overlapping with matching bytes can extend
the landed prefix; an exact replay does not duplicate bytes. Status reports
`open`, `publishing` or `committed`. Commit verifies the declared size,
ciphertext hash and header, then publishes the file. For a `publishing` or
`committed` upload, the commit retry must use the saved hash; a different hash
refuses `invalid_request` with `detail.reason:"digest"`. A matching commit
resumes publication if needed or returns the recorded archive ID without
publishing again. To repair a missing or damaged published file, begin a new
upload with a new caller key and the original ciphertext. An identical
re-import repairs the file even when the damage did not change its size, and
keeps the existing record and `spent` flag. A different file under the same
archive ID refuses `id_reused`. Idle open uploads expire after 24 hours; committed
uploads do not expire. Delete refuses `archive_in_use` while a write or restore
still references the archive and the agent move or archive operation using it
(its cut) has not been aborted or released.

## Agent identity and records

Agents and Projects (`entorhinal`) owns agent identity and checkout. Engram
does not expose `agent-sync`, `identity_log.*`, `record.*` or checkout-claim
methods, and the Worker does not route them. The [session-door and cut
contracts](AGENT_MOVES.md#the-transport-engram-provides) still apply.
