<!-- Tracked copy of the restore-unit contract. docs/ is a gitignored nested repo that peers cannot read; module rows are OWNER-STATED and this file is the one other seats build against. -->

# Proposal: cross-module unit restore ("give me session X as of Tuesday")

Status: RATIFIED by SUBC 2026-07-17 (pm_d40a790c) WITH ONE STRUCTURAL
COUNTER, ACCEPTED: the orchestrator lives in ENGRAM (restore.unit
management op), not in subc — a fleet.restore_unit daemon verb would
put module business logic (generations, kind semantics, join ordering)
inside subc-core, violating the thin-core invariant (subc knows modules
only by HELLO + config). Engram already holds every ingredient: it is
the generation authority (the same-generation rule is engram's own
invariant to enforce), owns manifest knowledge + selective
materialization + temp lifecycle, and consumes owners' import_unit
verbs over the established reserved-principal module-to-module
transport (owner-export pattern, opposite direction). Content-blindness
survives: kind/id are opaque pass-through strings; engram never opens
an artifact; owners do all merging. The kind→participating-modules
mapping comes from the `restoreKinds` array in `engram.jsonc`, not the caller
or backup contents. CLI reach: none of its own; `restore.unit` is a management
operation, with no `ck` command.
Broca + MC halves relayed by SUBC from the ratifying seat.

## Problem

A user-facing unit (a session) spans modules: broca holds the
transcript (one `wal/<session-id>.wal` per session), MC holds the
session-scoped context that makes it usable. Restoring one without the
other yields a dead session. No single module can own the join:
engram is content-blind by design (it cannot know what a session is),
and neither broca nor MC can see the other's data.

## Shape (three small pieces, one per party)

1. ENGRAM — selective materialization (SHIPPED, d063216):
   `restore.run {generation, paths: [...], targetRoot: <temp>, dryRun?}`
   materializes only the named manifest entries into a temp tree,
   digest-verified, with the restore-pin closure scoped to exactly
   those entries' chunks. For broca that is one WAL file (seconds, a
   few MB); for MC it is their whole store file (rows are not
   file-addressable — WholeDb restore of a deduped SQLite file is
   cheap). Engram's contract stops at verified bytes in a temp dir.
   The GENERATION is the coherence anchor: one fleet-wide capture pass
   contains both modules' state at the same moment (minutes of skew).

2. OWNERS — a selective import verb, common shape:
   `<module>.import_unit {kind: "session", id: <session-id>, source: <temp path>}`
   - broca: WAL ADOPTION, not a ck-import wrapper (BROCA correction,
     accepted 2026-07-17): ck-import is a foreign-harness converter
     that flattens to one synthetic episode — running it on a
     same-generation native WAL would lose episode structure, frozen
     run configs, usage history, and origin stamps, and a post-restore
     resume would render from the wrong config. Adoption: digest
     verify → file placement → structural validation via broca's
     normal open path (record digests + torn-tail truncation already
     handle crash-cut captures) → replay() lineage classification →
     LOUD refusal if the lineage already exists or a live lease holds
     the session → serves exactly as pre-loss, derived accelerators
     rebuild lazily. Cross-harness restores may compose with the
     converter later; the primary path is lossless adoption.
   - MC: NEW — sized Small-Medium (~1-2 days, the nine-table fenced
     session-copy core exists from their broca-import lane; new code
     is attach/projection + conflict posture). Owner-contract pins
     (MC, accepted 2026-07-17):
     (a) source = a temp-tree path ENGRAM owns and deletes after the
     op returns; MC retains no handle; same-machine only.
     (b) SCHEMA: read-only attach cannot migrate, so MC first opens
     the temp store STANDALONE WRITABLE, migrates the temp copy to
     today's schema, then re-opens read-only for the fenced copy —
     the orchestrator must tolerate the temp artifact being mutated
     before the copy. An artifact NEWER than the running module =
     typed schema_fence reject.
     (c) SCOPE: session-keyed rows ONLY; project-scoped tables
     (memories, workspaces) are OUT — those ride the memory-sync
     lane with merge-on-read; a session restore must not smuggle
     memory-pool time travel through the side door.
     CONFLICT POSTURE: session state is single-writer, so live rows
     present = a REVERT question, not a merge. Default: typed refusal
     {live_rows, live_coverage, artifact_coverage}. Explicit
     mode:"replace" deletes live session rows + installs the restored
     generation in ONE fenced transaction, bumping row_version + the
     revert epoch so the next transform self-coordinates against the
     restored basis. No silent merge, ever. The orchestrator surfaces
     the refusal and REQUIRES the explicit replace flag — never
     defaults it.
   An owner that does not support a kind refuses loudly. No central
   kind registry; session id is the fleet-common key.

3. ENGRAM — the orchestrating verb (revised per SUBC counter):
   `restore.unit {kind: "session", id, generation, runId?, mode?, device?, targetRoot?}` on engram's own
   management surface: materialize every participating module's
   artifacts FROM THE SAME GENERATION → invoke each owner's
   import_unit over the reserved-principal consumer connection → clean
   the temp. The same-generation rule lives where the generation
   authority lives. Participating modules per kind come from
   the effective `restoreKinds` setting, in configured order. An unconfigured
   kind refuses `unknown_kind`; there is no request-level participant override.
   The supported owner envelopes are those of Broca and Magic Context (see
   below). The generation number refers to this device's ledger. An explicit
   `device` other than this device refuses `device_not_local`; use `restore.run`
   to recover files from another device's generation. `targetRoot`, if supplied,
   must not overlap a path blocked by an unresolved restore; it does not
   relocate the private handoff.
   A participant module `M` owns exactly the manifest entries whose ids start
   with `M/`: absent `paths`, restore selects all its entries and refuses if
   none exist; explicit paths may select only items in its own entries. Engram
    selects those entries before fetching their manifest pieces. Missing pieces
    belonging only to nonparticipants do not stop the unit restore.
   A retry reads pieces only for owners without a terminal outcome. A retained
   completed `runId` replay with the same kind, ID, generation, resolved
   participant plan and mode reads the signed manifest root for `origin`, then
   returns the recorded outcomes without invoking owners. Engram retains the
   100 newest completed run records (ordered by creation time, then ID), and
   does not evict pending runs through that limit. An evicted `runId` starts a
   new run with a new owner `commandId`; do not replay an old ID assuming it is
   still an idempotency key. A changed plan for an ID still present refuses
   `run_mismatch`. Without `runId`, Engram resumes a matching pending run or
   allocates a new ID.

A successful management reply carries `{generation, kind, id, runId,
commandId, owners, origin, warnings}` under `result`. `runId` identifies the
Engram run; `commandId` is the distinct owner idempotency key reused for that
run. Each `owners` row includes `module`, `status` and `retryable`. `imported`
is terminal; `refused` carries `refusal` and is retryable for `session_live`;
`transport_error` carries `error` and is retryable. A successful response
envelope can therefore report that one or more owners did not import.

If Engram cannot read an object it needs from staging or the cloud, the call
fails with `cloud_read_error` or `local_read_error` before any further owner
module is asked to import, with `detail.object` and `detail.retryable: true`. The run stays
pending, so a retry resumes it. `restore.run` uses the same two codes. Neither
code claims the backup is damaged; a missing or unauthenticated object still
is (see `SCHEMAS.stage2.md`, Restore replies and refusals).

With a reachable cloud and at least one owner still to import, `restore.unit`
holds a generation restore pin, as `restore.run` does, from before its first
object read until the call returns; a pin the cloud refuses fails the call
with `restore_pin_failed` before anything is materialized. If the control
chain cannot be reached, the unit is served from staged objects alone,
verified against the current roster.

## Wire-draft pins (channel rm_toolu_01QTW6ihcxHX8b5MU5UbFzBa, 2026-07-17)

Recorded early by the three seats for the orchestrator draft:

- BROCA [#9]: live-lease refusal is REGISTRY-level (a session with a
  live actor refuses adoption even when the WAL file is absent
  post-loss) — the orchestrator treats `session_live` as
  RETRY-AFTER-IDLE, not an escalating error. Typed refusal codes:
  `lineage_exists | session_live | digest_mismatch |
  structurally_invalid`. Source path: plain file path inside the temp
  tree, no symlink traversal, placement is a COPY; the temp tree must
  survive until broca's ack returns (engram's deletion is
  unconditional after).
- Daemon routing: Engram opens each owner's management route. The daemon stamps
  Engram's reserved principal on the bind; the owner checks it. The exact
  Request and reply bodies are shown below.
- MC [#11]: import_unit carries a command_id (modeled on their
  state.import) — idempotent retry; a same-command replay returns the
  recorded outcome, never re-copies (response loss is safe). The
  typed refusal carries {live_rows, live_coverage_ordinal,
  artifact_coverage_ordinal, live_last_activity_ms} so the CLI
  renders an honest replace-confirm without a second round trip;
  replace stays an explicit re-invoke with mode:"replace", never an
  interactive escalation inside the op.
- BROCA [#12]: idempotency adopted for adoption too — import_unit
  takes an idempotency key, outcome recorded through the same durable
  path as session.import (content digest + recorded outcome):
  same-key replay returns the recorded outcome without re-placement;
  mismatched-content replay fails loud (ImportIdReuse semantics). A
  blind retry after a lost response is safe — `lineage_exists` then
  means genuinely occupied by DIFFERENT content, distinguished by
  digest.

### Owner frames on the management route

The Request body is `{"method":"import_unit","params":{"kind":"session",
"id":"s-1","source":"/private/handoff/wal/s-1.wal","commandId":"<32 hex>"}}`.
Engram forwards `mode` inside `params` only when it was supplied to
`restore.unit` (for example `"mode":"replace"`). The following are complete
JSON body shapes; the outer `result` belongs to the management route:

| Owner | Frame | JSON body |
| --- | --- | --- |
| Broca | Response, import accepted | `{"result":{"result":{}}}` (the inner object may carry owner fields) |
| Broca | Response, import refused | `{"result":{"result":{"refusal":{"code":"session_live"}}}}` (also accepts an inner object with `"status":"refused"`) |
| Magic Context | Response, import accepted | `{"result":{"ok":true}}` |
| Magic Context | Response, import refused | `{"result":{"ok":false,"conflict":{"live_rows":3}}}` (also accepts `refusal` or fields next to `ok`) |
| Broca | Error, writer still live | `{"code":"session_live","message":"the session has a live writer"}` |
| Magic Context | Error, live rows conflict | `{"code":"state_conflict","message":"live rows conflict","detail":{"live_rows":3,"live_coverage_ordinal":10,"artifact_coverage_ordinal":7}}` |

For typed Error frames the wire `code` determines the refusal classification;
any wire `detail` is preserved under `owners[].refusal.detail`. Legacy JSON
refusal fields in the message are still accepted, but cannot override the
frame's code or structured detail. A missing success envelope or an
unrecognized Error code is reported as an owner `transport_error`.

## Origin diagnostics

Every successful `restore.run` reply, including `dryRun` plans, and every
`restore.unit` reply includes `origin: {"author": "<32 lowercase hex>",
"thisMachine": true | false | null}`. `author` is the pseudonym bound to the
manifest signer's key when resolved; otherwise it preserves the manifest's
unverified claim. `thisMachine` is `true` when that signer is this daemon's
enrolled member identity, `false` when it is another enrolled member, and
`null` when neither the verified chain nor persisted keystore bindings can
resolve the signer.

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

## Stage-2 relationship

Stage-2 makes sessions addressable encrypted streams (and carries MC's
memory sync on the same machinery, keyed by the same session ids), so
"session X as of T" becomes a checkpoint-token query. This proposal is
deliberately thin so it remains worth having afterward: it is the
offline/disaster path; stage-2 is the live path.

## Asks (updated post-ratification)

- BROCA: thin import_unit wrapper over ck-import (relayed by SUBC).
- MC: size `import_unit {kind: "session"}` (attach + row-copy + merge)
  — relayed by SUBC; MC now on engram's peer registry for direct
  follow-up.
- ENGRAM (next slice, after stage-2 spec freeze): restore.unit
  orchestration op + restore_kinds config + consumer-direction
  module-to-module calls.

## Per-module restore pins (fleet channel, 2026-09-06)

Removal evidence journals beside a database declare a filetree catalog entry
with `"capture": "after_databases"`. This keeps the journal's capture no
earlier than the database snapshot it must describe.

Capture is `whole-db` for every store below: the online backup API is what
makes the snapshot consistent, and that stays. RESTORE is not whole-file
placement for any of them. The orchestrator places the unit at the module's
CANONICAL data dir, and the owner's `import_unit` handler is the ONLY writer;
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

`restore.run` (including `dryRun`) and `restore.unit` identify a `page-db` or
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
`entry-id/current-name` select the database entry; `restore.unit` also accepts
either spelling in an owner's configured `paths` or `source`. The dry-run plan
and journal use the name that will actually be written, and `restore.run`
reports `entry-id/current-name` in `restored` for a renamed database. The
database snapshot does not contain `-wal` or `-shm` companions. A database
entry swap parks the old directory, including any live companions, together.

When supplied to `restore.run` or `restore.unit`, `targetRoot` must be an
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
`restore.unit` hands private staged artifacts to owners and has no swap or
undo of its own.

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
still recover. `restore_recovery_pending` fences install targets, capture
sources and owner handoffs that overlap the unresolved path or name the
affected entry. An all-entry restore also checks entries under its target
root; unit restore checks its explicit target, handoff entries and staging
path, not the owner's private destination. The global refusal for an in-run
unrecovered run or a boot recovery error takes precedence. Boot only reclaims
`staging/restore-unit/<run>` when the run is no longer pending and all its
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
