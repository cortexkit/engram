# Engram causes on the wire

Engram may add a `causes` array to an existing reply or event. Causes are
additional facts for presentation. They do not replace the existing `code`,
`message`, `detail`, `summary`, `state`, or `phase`, and do not change the
operation's outcome. Readers that do not use causes can ignore the new members.
Read the legacy code and fields for the existing decision, even if a more
specific cause has a different code.

## Entries

Each cause has a `code` and `group`, and can have `module`, `started`, and
`values`. When `module` is absent, the entry is Engram's own. A forwarded
shared TLS cause identifies its own module; Engram does not add a host, port,
or proxy name. Legacy diagnostic text and persisted TLS codes alone do not
prove a TLS or clock cause.

`causes-engram.json` defines Engram's codes, groups and optional typed values.
The release publishes the registry and its SHA-256 sidecar beside the
archives. `ck-engram --causes` prints the same registry bytes offline. Retired
codes stay in the registry but are not emitted. Values are omitted when not
known or safe. For example, timestamps in values use Unix milliseconds, disk
estimates are in bytes, and a damaged database cause can name its owning
module without including the database path or diagnostic text.

## Where to look

Paths below are relative to the frame's JSON body. Brackets indicate an array
element.

| Reply or event | Cause location |
| --- | --- |
| Management refusal | `detail.causes` |
| `restore.run` | `result.warnings[].causes` and `result.damaged[].causes`. A damaged-database refusal can also include `detail.damaged[].causes` in addition to the aggregate `detail.causes`. |
| Restore or export status | `result.causes` on a failed job. For restore findings, `result.damaged[].causes`, `result.result.damaged[].causes`, and `result.result.warnings[].causes`. |
| `job.watch` event | `causes` on a failed job. For restore findings, `damaged[].causes`, `result.damaged[].causes`, and `result.warnings[].causes`. |
| Stopped upload (`backup.run`, `backup.publish`) | `result.causes` when an upload steps aside, with the specific reason if known. |
| `backup.overview` | `result.causes` for the displayed problem, and `result.setup.causes` for a mapped setup reason. |
| `backup.overview_watch` event | `causes` and `setup.causes` as in the overview, without the `result` wrapper. |
| Control health answer | `causes` beside `summary` when health is not Ok and the selected problem has a mapped cause. |

On errors, absent or null `detail` may become an object holding `causes`.
Existing detail fields remain. A non-object detail or an invalid existing
cause list prevents enrichment. A validated list on that same refusal can be
kept after the local entries; a locally constructed TLS entry goes first and
replaces a duplicate without inheriting its stage. Lists are limited to eight
entries. In a damaged-database refusal, the aggregate covers the first eight
database rows, in row order, and each row still has its own finding when the
enriched reply fits. A legacy `restore_origin_unknown` warning stays unchanged
and has no additive cause. Without typed database findings, a legacy aggregate
damage refusal is unchanged. Successful cancel replies have no causes,
including in any warning or finding they carry.

Management enrichment is for admitted unrestricted operator and paired
desktop bindings. Session routes, the offsets watch, backup join request and
status, and local-module routes are excluded. Health is the control-channel
exception. Signed content and recovery or join secrets are not enriched.
These details are not strict: no `causes/v1` capability is required.

## What `started` means

On a locally attached operation cause, `started` describes the operation, not
just the component that reported the error. `no` means the operation was
provably refused before any effect; `yes`
means the operation is known to have started, as with a recorded failed job;
`unknown` means it might have started. This is not a retry instruction or a
guarantee that work finished. Read refusals, refused cancels and replays whose
original stage cannot be proved omit `started`. It is also absent from health,
overview, restore warnings, and individual database rows. A failed job's
proven facts are rendered at delivery, not added to the stored job or answer.

## Size and watches

The encoded frame still has the same size limit (4 MiB including the 21-byte
header). If the original fits but enrichment would exceed the limit, Engram
sends the original frame without any additive causes. An original that was
already too large is handled as before.

Job and overview watches compare the old payload fields, not causes. A change
only in causes (including only a value changing) does not send an event; a
watch can show the previous cause until another field changes. The next event
then carries the causes current at delivery.
