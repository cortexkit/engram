# Restore contract

Engram restores verified bytes beside live data; the module that owns them
imports them. Engram is content-blind: it never opens an artifact, never
installs module data over a live store, and has no operation that calls an
owner's import.

## Selective restore

`restore.run {generation, paths: [...], targetRoot, dryRun?}` (and its
background form, `restore.start`) materializes only the named manifest entries
into `targetRoot`, digest-verified, with the restore pin scoped to exactly
those entries' objects. Engram's contract stops at verified bytes in that
folder.

For a unit that spans modules, select every part from the same generation
and ask each owner to import its part. The generation is the coherence
anchor. Each owner defines its import operation, refusals and conflict policy.

Once a generation is published, this computer keeps its index but not its data
objects, so restoring one needs the cloud. A `dryRun` of the newest generation
can still run without it. Without `generation`, a restore takes this computer's
newest published generation, or its newest one if none is published yet: one
that still waits to upload shares data with published ones. If such a
waiting generation is restored by number, the cloud can't pin it, so the pin
holds the published generation before it, whose data it reuses. If the cloud
answers that this number belongs to a different backup, because another computer
uses the same entry, a call that has only the number is refused with
`restore_point_conflict`. A call without a number, or with the `manifestId` of
the waiting generation, can only mean that one and restores it. A caller
that shows a list can send the `manifestId` of the chosen backup, so that a
number that has gone to another backup since is refused with
`restore_point_changed`.

If Engram cannot read an object it needs from staging or the cloud, the call
fails with `cloud_read_error` or `local_read_error`, with `detail.object` and
`detail.retryable: true`. Neither code claims the backup is damaged; a missing
or unauthenticated object still is (see [Restore replies and refusals](SCHEMAS.stage2.md#restore-replies-and-refusals)).

**Look at `damaged` before you import.** A database can be damaged before it is
backed up. Its backup is then a faithful copy, and `restore.run` gives it back
with every other entry and names it in
[`damaged`](SCHEMAS.stage2.md#damaged-a-database-that-was-damaged-when-it-was-backed-up).
Success alone therefore doesn't mean that a database is sound. An owner that
imports restored data must read `damaged` first, and either refuse a database
named there or salvage what it can read from it. `checked: false` means that
SQLite couldn't check the database here; the owner, which has the extensions and
collations it uses, checks it itself. A restore with `privateTarget` refuses
with `restored_database_damaged` unless the call says `allowDamaged: true`.

**Look at `readAtMs` if the age of the data matters.** If a backup doesn't read an
entry, it takes the entry over from the backup before it. The reason can be a
fault, such as data that can't be read or a rejected list. It is also normal: a
backup of a single project takes over everything outside that project. Such an
entry can be older than the others of the same generation. `restore.run`, its dry run and
`backup.browse` name it with the time at which it was read, in
[`readAtMs`](SCHEMAS.stage2.md#readatms-an-entry-that-is-older-than-its-backup).
Engram restores it as usual and refuses nothing because of its age. The owner
decides.

An entry without a time was read with this backup, or the backup was made by a
program that didn't note it. A backup that read no entry at all names none
either, because the newest time in its signed table counts as the backup's own.
A missing time proves nothing in a backup made by an earlier version.

An entry that was read can still hold older parts from an earlier backup: single
files that couldn't be read, or in `engram/settings` the whole folder of a module
whose list was rejected. It has no `readAtMs`. Only `lastGeneration.skips` on the
computer that made the backup names these parts.

## Origin diagnostics

Every successful `restore.run` reply, including `dryRun` plans, includes
`origin: {"author": "<32 lowercase hex>", "thisMachine": true | false | null}`.
`author` is the pseudonym bound to the manifest signer's key when resolved;
otherwise it preserves the manifest's unverified claim. `thisMachine` is
`true` when that signer is this daemon's enrolled member identity, `false`
when it is another enrolled member, and `null` when neither the verified chain
nor persisted keystore bindings can resolve the signer.

A restore from another member adds
`{"code":"restore_from_another_machine","author":"<32 lowercase hex>"}`
to `warnings` and logs the selected entry IDs. This warning is informational:
restoring another machine's generation with `restore.run` is a supported recovery path. It is
reported whether the restore writes to the original paths or a separate
target folder. An unresolved signer adds
`{"code":"restore_origin_unknown","author":"<32 lowercase hex>"}`
to `warnings`; the `author` value preserves the manifest's claimed roster
pseudonym, but is not treated as verified identity. Engram never assumes
that an unresolved origin is local.

## Non-goals

- Engram learning domain semantics (violates zero-knowledge design).
- Catalog-entry unit tagging (cannot reach rows inside SQLite files).
- Multi-master or partial-generation joins (same-generation only).

## Module import rules

A consistent database snapshot is not permission to replace a live store.
The owner alone imports the restored data. Before serving it, the owner
must validate the deployment path, schema and ownership, and stage and
validate any parts that must be installed as one unit. Machine-local state
such as lease files must not be captured as portable data. A writer on a
different computer (or one that lost its lease files) must establish a new
lease epoch above the restored writer fence before writing.

An import must not re-arm expired or revoked authority, resume stale work
under an old identity, or reuse externally visible sequence numbers. Scrub
transient authority and execution state, preserve or reconcile high-water
marks, and keep deduplication evidence where replay could repeat an effect.
Rebuild derived data rather than installing a stale projection.

A snapshot taken before a deletion does not record that deletion. Keep a
durable removal record outside the data being replaced and reapply it at
import, before serving. A journal captured with the database declares a
filetree entry with `"capture": "after_databases"`, so it is captured no
earlier than the snapshot it must describe. Use the newest applicable
journal, and refuse rather than silently restoring removed data if required
evidence is missing, older than the snapshot, or cannot be verified. After
total machine loss, a journal from the same old generation cannot prove
removals that happened after that generation.

Use an SQLite mechanism (`whole-db` or `page-db`) for a live SQLite
database, not a bytewise `filetree` copy. Catalog entries classified as
`rebuild` or `device-local` are declared but never captured.

## Settings and SQLite restore placement

**CortexKit settings.** Nightly backups include `engram/settings` from the
CortexKit settings folder (`~/.config/cortexkit` by default) when it is present.
If the folder is absent or engram cannot locate the config home, the rest of
the backup still runs. Like other module entries, settings require an explicit
`targetRoot` and restore to their own directory under it (`engram_settings/`),
not to the live settings folder. Review the recovered files before moving any
of them into use.

**SQLite companions at placement.** Engram restores a `whole-db` or `page-db`
entry into that entry's own directory (`<targetRoot>/<entry key>/`), never over
a module's live path. Install swaps the whole entry directory, so any `-wal`,
`-shm` or `-journal` already beside the old database is parked in undo with it
and comes back with it on rollback. The restored file is the only file restore
writes: its header declares WAL (bytes 18-19 are 2, copied from the WAL source)
and it is a complete database on its own, so it opens without any `-wal`.
A module that then places that file over its own live store must, with the
module stopped, delete the live `-wal` and `-shm` (and `-journal`) in the same
install step that replaces the database. Otherwise SQLite replays the old WAL
onto the restored file: nothing in a WAL ties it to the database file's
contents, so the restore is silently undone or leaves a mix of both states.
A clean module stop often leaves those files behind, because read-only
connections that close after the writer cannot checkpoint or delete the WAL.
Engram does not stop modules before a `restore.run` install; stopping the
owner is the caller's job.

## What a backup leaves behind on every OS

- **Only file bytes, modes and structure.** Engram records each file's
  contents, its read-only state and the directory tree. Access-control lists,
  owner and group, extended attributes and extended ACLs are never captured.
  Alternate data streams are never captured either, on any OS: a Windows file
  with a zone marker or a class id is stored as its unnamed stream alone, and a
  stream that is not its file's main data is invisible to capture. Windows has
  no executable bit, so a restored file is never marked executable there. This
  is one blanket limitation, not a per-item report: nothing detects a lost ACL
  or stream and nothing names the item it was lost from.
- **Windows cannot hold every name another machine can.** An entry is a whole
  filetree or database, not a list of files, so one name in it that Windows
  refuses makes that entry unrestorable on Windows: no alternate data stream
  (`dir/a:stream`), no reserved device name (`CON`, `nul.txt`, `COM1`), no name
  ending in a dot or a space, and none of `<>:"|?*`. Names from the device
  namespace hold a trailing dot, a trailing space or a device name that
  ordinary Windows APIs cannot open, so capture skips them and reports them as
  unrepresentable rather than reading them under their normalized name. Windows
  also refuses a restore whose entry key is such a name, and one whose volume
  cannot be named (a UNC path, an SMB share, a mapped network drive or a
  `subst` drive), because it cannot prove the restore stays on one volume.
  Every other entry still restores with the `paths` filter.
  Symlinked files also restore differently there: a symlink in a manifest is
  restored as a reported placeholder file, and no real Windows link is created.

## Restore install and recovery

`restore.run` with `dryRun: true` reads the signed manifest root and selected
index pieces if needed, but no file payload or database page data (the
page maps and the slabs that hold the pages). It
does not create scratch or write the target. An equal-length existing PageDb
file appears as `replace` with `page_db_preview_identity_unconfirmed`: the
manifest stores a page-map digest, not a file digest. An actual restore
compares the verified assembled database byte-for-byte by digest.

`restore.run` (including `dryRun`) identifies a `page-db` or
`whole-db` entry by its entry id. If a current catalog still declares that id
with a database mechanism, restore uses the catalog path's final file name
under the entry's restore root. Fleet discovery rejects unsafe catalog paths,
such as absolute paths and paths containing `..`. If no valid current catalog
declares the database, restore uses the name recorded in the generation.
Page-db capture records the entry id as the item path, so the fallback for
such a generation places the database at that path under its restore root
(for example, `example-module/state-db`, not `state.db`).
Folder entries (`filetree` and `repo`) and exports keep their recorded paths.

For a renamed database, either spelling of the path selects the same
database. In `restore.run`, both `entry-id/recorded-name` and
`entry-id/current-name` select the database entry. The dry-run plan
and journal use the name that will actually be written, and `restore.run`
reports `entry-id/current-name` in `restored` for a renamed database. The
database snapshot does not contain `-wal` or `-shm` companions. A database
entry swap parks the old directory, including any live companions, together.

A backup doesn't always record whether a file is a database. SQLite would replay
an old log over a restored one. So a file that is restored on its own is refused
if a `-wal` or `-journal` file lies beside it at the target. A log is refused as well
if the database it would lie beside stays as it is, because it isn't the log of that
one. A database and its log that the same request restores are fine, and so is a log
without a database at the target.

- For a file out of a folder, the refusal is `restore_whole_entry_required`. A
  restore of the whole entry moves the log away. It also replaces or deletes the
  other files in that folder.
- For a file that a project lists by itself, it is
  `restore_database_log_present`, also if the whole entry is named. That entry
  is only the file, so its restore can't move the log away. The person closes the
  program, moves the log to another folder if it is still there, and restores
  again.

If the file is the log, the codes are the same, and the message asks to restore the
database together with it.

A database and its log that are restored as single files are installed one right after
the other, and only if neither has changed at the target since the restore was planned.
The log is looked at again once the database is in place. If it has changed, or another
log has appeared there, the database is put back, and the refusal says so. A single file
is put back in the same way if a log appears beside it. The log stays. If a program made
it for the restored database in that moment, it doesn't fit the one that is back, so close
the program and move such a log away before the database is opened again. If the
installed database itself has changed, Engram refuses the rollback, preserves the
database, the log, and the parked original, and requires inspection as described below.
Each file is still committed on
its own, so a short moment remains between the commit of the database and the swap of
the log. With `keepBackup: false`, it is longer, because the original database is then
read again before it is deleted. If the program writes to the log then, or this computer stops, the restored database lies
beside the old log. A refusal names the database among the entries that are already
committed. Run the restore again before a program opens the database.

When supplied to `restore.run`, `targetRoot` must be an
absolute path; a relative root is `invalid_request` and names `targetRoot`.
Windows planning treats name-surrogate reparse points (such as symlinks and
junctions) as links. Other reparse points, including cloud-file placeholders,
refuse the plan with `target_unsupported_reparse_point` and the path; the
planner does not read through them.

On Unix, a restored directory inherits the mode of its counterpart in the
parked original if there was one. A new directory of a module's entry is private
(`0700`), because modules keep secrets and chats there. One of a project
(`repo/...`) uses `0755` masked by the startup umask. Files keep their manifest
modes. Windows keeps inherited
permissions. Because install keeps an existing directory's mode, a plan and a
`dryRun` preview report a live directory where the backup has one as
`unchanged`; a file or link in its place is `replace`, and live-only children
are `delete`. After `restore.run` commits an entry, an undo cleanup failure
does not undo the restore: the optional reply field `cleanupPending` lists its
entry id alongside the ordinary `restored` list. Boot retries that cleanup.

`Prepared` means nothing of that entry is installed. Engram records its
scratch location before writing so that boot can reclaim even a partial
first entry. Only the separate evidence recorded after materialization proves
the replacement is verified; a `Prepared` row without it cannot be installed.
A prepared tree matches the journal only when it has exactly the recorded
files and links, with their kinds, lengths and digests. Link targets are
checked without following them. Unexpected directories, even empty ones,
and missing paths also prevent a match. If a post-swap journal write fails,
Engram rolls back only while live still matches the prepared tree. It moves
that tree back to temp before restoring the parked original or leaving a
previously absent target absent. The call fails with `restore_journal_failed`.
If live has changed or rollback cannot finish, the daemon stops recovery
for that run and refuses further restore work, capture and owner use until
recovery. It does not delete a changed live tree.

At boot, a journaled entry is recovered only where its state and the live,
undo and temp trees prove a safe action. An ambiguous entry in `Installing`,
`Installed` or `ValidatedOffline` stays unresolved; unrelated entries can
still recover. `restore_recovery_pending` fences install targets and capture
sources that overlap the unresolved path or name the affected entry. An
all-entry restore also checks entries under its target root. The global
refusal for an in-run unrecovered run or a boot recovery error takes
precedence. Boot also removes plaintext an older build left under
`staging/restore-unit/<run>`, once that run is no longer pending and all its
journal entries are `Prepared`, `RolledBack` or `Committed` with undo retired.

When an install fails and Engram rolls the entry back, proving that live holds
the original again, it removes that entry's prepared temp tree before the
reply; a retry is a fresh restore that prepares again. If rollback cannot be
proven, every tree is kept for recovery.

If installation stopped before parking the original, recovery can leave the
verified temp tree in place for an immediate retry. Boot recovery abandons that
retry: it retires staging that matches the durable preparation after a proven
rollback, and reclaims empty scratch for finished runs. A discarded copy that
cannot be verified is kept and named in health instead of being deleted.

**Ambiguous restore recovery.** If boot cannot prove which tree to restore, it
leaves live, undo, temp and any discarded copies unchanged. Health and the
scoped `restore_recovery_pending` refusal name the entry and paths. Keep the owner
stopped, and move any content you want to keep out of
those paths into safe storage. Put the original, unchanged pre-restore tree
back at the live path. If the path was absent before the restore, leave it
absent rather than creating an empty directory. A new journal records when the
original was an empty directory; put back a real empty directory, not a link.
An older journal without that evidence still cannot verify an empty original.
Remove the undo, temp and discarded
copies once their contents are safe. Restart Engram. If it can verify the original at
live, it records `RolledBack` and allows the owner to start. If health still
reports the entry as ambiguous, leave the owner stopped. Do not edit the journal.
The journal describes files on this computer, not the backup account. It stays
when the computer leaves the backup or gets a new entry in it, and so does this
protection.
