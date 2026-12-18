<!-- Tracked copy of the restore contract. docs/ is a gitignored nested repo that peers cannot read; module rows are OWNER-STATED and this file is the one other seats build against. -->

# Restore contract

Engram restores verified bytes beside live data; the module that owns them
imports them. Engram is content-blind: it never opens an artifact, never
installs module data over a live store, and has no operation that calls an
owner's import.

## Selective restore

`restore.run {generation, paths: [...], targetRoot, dryRun?}` (and its
background form, `restore.start`) materializes only the named manifest entries
into `targetRoot`, digest-verified, with the restore pin scoped to exactly
those entries' objects. For Broca a session is one WAL file; for Magic Context
it is the whole store file. Engram's contract stops at verified bytes in that
folder.

A unit that spans modules, such as one Fonso's session held by Broca and Magic
Context, is restored by selecting each module's entries from the SAME
generation and asking each owner to import its part. The generation is the
coherence anchor: one capture pass holds every module's state from the same
moment. Each owner's import verb, its refusals and its conflict posture are
that owner's contract.

If Engram cannot read an object it needs from staging or the cloud, the call
fails with `cloud_read_error` or `local_read_error`, with `detail.object` and
`detail.retryable: true`. Neither code claims the backup is damaged; a missing
or unauthenticated object still is (see `SCHEMAS.stage2.md`, Restore replies
and refusals).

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

## Per-module restore pins (fleet channel, 2026-09-06)

Removal evidence journals beside a database declare a filetree catalog entry
with `"capture": "after_databases"`. This keeps the journal's capture no
earlier than the database snapshot it must describe.

Capture is `whole-db` for every store below: the online backup API is what
makes the snapshot consistent, and that stays. RESTORE is not whole-file
placement for any of them. The owner's import handler is the ONLY writer at
the module's CANONICAL data dir, reading from a folder Engram restored to;
a whole-file placement of a pinned store is a refusal, not a default. A
whole-db drill of any of these would SUCCEED, place valid rows, and quietly
re-arm expired authority or license past mutations under a stale incarnation —
the flattering-direction pass, on the surface that only runs during an incident.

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
THALAMUS reproduced this in its own install. Engram does not stop modules
before a `restore.run` install; stopping the owner is the caller's job.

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
(for example, `magic-context/context-db`, not `context.db`).
Folder entries (`filetree` and `repo`) and exports keep their recorded paths.

For a renamed database, either spelling of the path selects the same
database. In `restore.run`, both `entry-id/recorded-name` and
`entry-id/current-name` select the database entry. The dry-run plan
and journal use the name that will actually be written, and `restore.run`
reports `entry-id/current-name` in `restored` for a renamed database. The
database snapshot does not contain `-wal` or `-shm` companions. A database
entry swap parks the old directory, including any live companions, together.

When supplied to `restore.run`, `targetRoot` must be an
absolute path; a relative root is `invalid_request` and names `targetRoot`.
Windows planning treats name-surrogate reparse points (such as symlinks and
junctions) as links. Other reparse points, including cloud-file placeholders,
refuse the plan with `target_unsupported_reparse_point` and the path; the
planner does not read through them.

On Unix, a restored directory inherits the mode of its counterpart in the
parked original if there was one, otherwise it uses `0755` masked by the
startup umask. Files keep their manifest modes. Windows keeps inherited
permissions. Because install keeps an existing directory's mode, a plan and a
`dryRun` preview report a live directory where the backup has one as
`unchanged`; a file or link in its place is `replace`, and live-only children
are `delete`. After `restore.run` commits an entry, an undo cleanup failure
does not undo the restore: the optional reply field `cleanupPending` lists its
entry id alongside the ordinary `restored` list. Boot retries that cleanup.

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
absent rather than creating an empty directory. Remove the undo, temp and discarded
copies once their contents are safe. Restart Engram. If it can verify the original at
live, it records `RolledBack` and allows the owner to start. If health still
reports the entry as ambiguous, leave the owner stopped. Do not edit the journal.

## Store placement notes

**Fenced stores on another machine.** A module whose store uses
cortexkit-store fenced writes must be built with cortexkit-store 0.2.5 or
later on the 0.2 line, or 0.3.3 or later on the 0.3 line (both with
cortexkit-lease 0.1.4), before its store is restored onto another machine, or
onto the same machine after its `.lease` files were lost. Lease files are
machine-local and engram never captures them. On older versions the new
lease starts at epoch 1 while the database still records the old writer's
higher epoch, so every fenced write is refused. From those versions on, the
first exclusive open raises the lease epoch above the database's before any
write.

**Rule for every row (WERNI, 2026-09-06): absence is not carried by a snapshot taken before the removal.** A never-restore set answers "what must not come back"; each row must also answer WHERE THE EVIDENCE OF REMOVAL LIVES, and whether it sits in the file the restore replaces. A ledger row is either in the snapshot or not; a fact whose whole content is that something was removed has nothing in a pre-removal snapshot to distinguish it from "never existed". Evidence that must survive a restore lives BESIDE the store (append-only journal, module data dir), never inside it. Total machine loss restores the journal with the same gap; that limit is stated, not engineered around. Sharper form (PLEX, 2026-09-06): not only "where is the evidence of removal" but DOES MY OWN SCRUB LIST DELETE THAT EVIDENCE — a scrub list reasons about rows that are present, and a deletion is not a row; plexus's revoke_grant leaves only an audit row, and the contract scrubs the audit journal to empty, so a restore from an older generation resurrects a revoked grant as live authority with no witness anywhere. And the third question (CKCRED): WHAT DOES REMOVING IT STOP ME FROM LEARNING — an append-only chain can verify perfectly while the rows it points at are gone. Integrity and interpretability are different properties and only one has a check; prefer a scrub that neutralises (revoke, mark) over one that deletes when a chain joins to the row. And a fourth (CKCRED, after getting it wrong twice in one hour): WHICH OPENER DID I MEASURE WITH — a file has no behaviour on its own; every claim about what a store does is a claim about a specific library plus a specific open path (the sqlite3 CLI and the store's own opener disagree here about both mode=ro and a missing fence table). And for any journal beside a store (WERNI): A JOURNAL MUST BE RE-APPLICABLE WITHOUT THE CONFIGURATION THAT PRODUCED IT — every line carries its own scope, or it is a note rather than a record; both of WERNI's journal defects were invisible from the writer's side and obvious the moment the reader was written. Method for the opener question (FUSI): the path in the descriptor and the path the process HOLDS are two claims; `lsof -p <pid>` is the check and costs one command. And (BROCA): A COUNT OF A SYNTACTIC SHAPE IS NOT A COUNT OF A BEHAVIOUR — a proxy measurement must name what it is a proxy FOR, out loud, so the gap between the two is visible while both are still in hand. And a sixth (FUSI, folding WERNI): A RECORD OF A REMOVAL CANNOT LIVE IN THE ARTEFACT IT DESCRIBES. For every PORTABLE whole-db entry (PLEX/CALLO/ASTRO/SYNAPSE/CKCRED, 2026-09-06): the owner states MEASURED COPY DURATION against the serving store (the same backup API the capture uses) and the WRITE GAP at the capture window — size is only a proxy (synapse: 350 MB of which 99.8% is free pages). WAL PROTECTS READERS FROM WRITERS; IT DOES NOT PROTECT THE BACKUP API FROM RESTART-ON-MODIFY (measured by PLEX with a control). Today's protection is engram's bounded busy-retry; a whole-db entry that exhausts it FAILS THE GENERATION for every module (`staging.rs:697`, deliberate — a portable entry is a completeness promise; THE RELIEF VALVE IS CLASS, NOT TOLERANCE). Engram is removing the restart class itself (single-step backup under one read transaction, in flight) so the owner-measured margin becomes documentation rather than the fence. THE TERM THAT DECIDES IT (PLEX, measured on the pre-cutover plexus store: 176k writes/day, mean gap 472 ms, MEDIAN gap 0 ms, max quiet window 440 s): copy duration versus the LONGEST QUIET WINDOW at capture time — a restart-on-modify copy completes only if it fits inside one quiet window, so a bursty store with a short mean gap survives on its idle windows while a STEADY writer with a comfortable mean gap and no quiet windows never completes (a 1 write/s daemon against a 2 s copy). Every number in this table is a rate; none measures that shape. The single-step fix makes the question disappear rather than answerable. Every measured cell states HOW IT WAS TAKEN: a range with its run count, and the COLD sample named separately (BROCA: a first traversal of 32,925 dentries read 2.13 s against 0.12-0.14 s steady — 16x, in the direction that favoured the argument; CALLO: 3.5 s cold vs 0.40-0.92 s warm on 156 MB; a warm single sample and a cold one are both unrepresentative and only one looks suspicious). For FILETREE entries the question is not the quiet window but DOES THE TREE CONTAIN A PAIR — two files that must be captured at the same instant (BROCA: 32,920 WALs, zero pairs, per-file torn tail discarded by the format's contract; CEREB: database + hot rollback journal, a pair; CALLO: store + journal are NOT a pair — a newer journal is the correct combination, a torn line refuses the restore by number). `filetree` names how the bytes are taken, not whether the set has internal structure. Also (CKCRED): WHAT DOES MY OWN REPORT TOLERATE THAT THE WRITE PATH DOES NOT — a reporting surface more tolerant than the surface it reports on shows a clean read of a state the real path treats differently.

| module    | placement                                              | import handler keeps                              | must never come back                                                                  |
|-----------|--------------------------------------------------------|---------------------------------------------------|---------------------------------------------------------------------------------------|
| engram | engram/store (own bookkeeping; declared out of capture, class rebuild) | NOT RESTORED FROM BACKUP: nothing in store.db is authoritative — the published head and control chain are; a fresh machine re-derives the ledger, dedup map, journals and walk cursors from the cloud. Operational keys and pending ceremony secrets are vault items, not backup artifacts; the recovery code opens the recovery wrapper. Removal decisions live server-side: v3 generation retention state and sweep deletion claims are outside the files a local restore replaces. The Worker writes generation mirrors at commit and batched deletion intents before R2 deletes. After deletion is verified, it removes the intent before the batch row; the daily sweep pages through old orphan intents. See [reclamation](ARCHITECTURE.md#reclamation-and-retention). Rebuilding cloud state from R2 storage alone is **not implemented**; mirrors are not consumed by a server reconstruction path (see [v3 implementation boundaries](CLOUD_PLANE_V3.md#implementation-boundaries)). Client restore still needs cloud generation metadata and restore pins; it is not reconstruction of the account DO. |






| subconscious (daemon) | Owns NO store: writes only under `run/` (connection file, logs, start-lock), minted fresh on every start and WRONG if restored (a restored connection file names a dead port and key). Nothing to capture, restore, or scrub. Its relation to this contract is placement ORDERING: `ck module stop` → owner restores at the canonical path → start — a runbook line, not a descriptor. |








Owner-stated (CALLO [#283], PLEX [#284], CKCRED by peer message); the
descriptor schema has no field for these, so this table is the record until
the coverage format grows one. Drills for callosum and plexus run through
their import handlers when those exist, not before.

Facts read from `catalog::plan` while pinning: `rebuild` and `device-local`
rows are EXCLUDED classes (declared, never captured), so the retired
`filetree` copies several modules keep beside their live store are not backed
up and carry no stale-copy hazard; the hazard is only a `filetree` row over a
SQLite file in a captured class, and the fleet has none today.
