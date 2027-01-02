# Architecture

Engram is encrypted, zero-knowledge backup for the CortexKit fleet. A local
daemon module (`ck-engram`) captures the stores other modules declare, seals
every object client-side, and publishes generations to a cloud plane: one
Cloudflare Worker, one account Durable Object class and one R2 bucket. Each object
gets its own XChaCha20-Poly1305 key, derived by HKDF-SHA256 from a backup
master key (BMK) the server never sees; the info string binds the role, format,
account, key epoch, object type, object id and encoding (`envelope.rs`
`object_key`). The cloud plane holds no keys and has no decryption code. It
verifies structure (signatures, control records, sizes, digests) and keeps the
account's accounting as SQL rows.

Engram also carries session streams over the same keys and cloud account.
Modules use these durable conversation logs for backup and to move an agent
between machines. Agents and Projects (`entorhinal`) manages moves through the
shared hub, independently of Engram's backup account.

## Crates

**engram-core**: pure logic, no I/O. The envelope and key derivation, the
control chain and roster fold, signed requests, account ceremonies, the
recovery wrapper and enrollment codec, catalogs, capture and staging, the
manifest and its index pieces, the restore engine, the publish wire types, and
the session and cut wire formats. Under `cloud/` it
holds the `AccountRows` row model with an in-memory `MemRows` for shared account
services, and `cloud/v3/` contains set codecs, publish and session admissions,
retention and sweep decisions over a `Store`/`Effect` interface. Core also owns
sync and session token formats. Features:
`client` (zstd, MessagePack, file permissions) and `capture-db` (rusqlite,
implies `client`) are on by default; the Worker builds core with neither.

**engram-store**: the module's local SQLite store (`lib.rs`: `MIGRATIONS` and
`EngramStore`; `retention.rs`: session trim and checkpoint state). It holds
generations and their capture skips, publication reservations, attempts and
claim batches, the restore journal and unit-restore runs, the session WAL,
per-record index, leases, cuts and trim state, enrollment and key-rotation
intents, the dedup map, scheduled verify runs, capture failure and descriptor
rejection latches, PageDb slab death times and the last publish failure. Lease
and migration mechanics come from `cortexkit-store`. The staging journal is a
file in each generation's staging directory, not a table.

**engram-module**: the backup module. It speaks the CortexKit daemon protocol and serves two routes:
- a management surface (`backup.*`, `restore.*`, `engram.*`, and operator
  `session.*` ops), concurrency `ModuleManaged`;
- internal service `session-door`: participant session streams
  (`session.admit`, `read`, `cover`, `offsets`, `digest`, `checkpoint`,
  `trim`) for any daemon-attested unscoped module, and `cut.*`, admitted only
  for `reserved:entorhinal`;

It discovers catalogs, schedules capture and verify, drives the cloud client,
runs the session writer and lease driver, unit restore and the keystore, and
writes its own `engram-catalog.json` at startup (its store is class `rebuild`,
so engram does not back itself up).

**engram-worker**: the cloud plane (wasm). The edge authenticates, classifies
routes, enforces body caps, and serves object PUT/GET and wrapper GET itself.
Wrapper PUT goes to the account Durable Object so it can check the roster and
serialize admission with other wrapper writes. The account object dispatches
shared services over `SqlRows` and backup/session operations through `v3/`.
The account object owns generation sets, claims, sweep state, device leases and
session containers. There is no session DO class or settlement outbox: session
CAS and claim settlement share one account storage transaction.

**engram-worker-harness**: runs the real Worker under a local Worker runtime
(`workerd`/Wrangler) for the real-cloud tests. It never addresses a deployed
Worker.

## Rules that bite

- **Every Durable Object read is keyed, paged or a bounded number of set
  chunks.** Shared account services use narrow `AccountRows` reads; v3 uses
  keyed metadata and owner/version-keyed DO BLOB sets. Set chunks hold at most
  32,768 ids; owner/version metadata bounds the number of chunks to read, and
  chunk addresses and digests are validated. Variable SQL key sets respect
  `SQL_BIND_PARAM_CAP`. Mark may union the live sets in memory within the
  measured DO limits; it does not load an account-wide per-object table. Work
  that spans pages persists its cursor in task or sweep
  state so another invocation can resume it.
- **Sets replace per-object backup rows.** Generation closures, entry sections
  and container/index membership live in set chunks, not object, hold or support
  rows. A separate keyed lookup tracks object ids in Open and Resolving claims,
  not historical membership. Metadata rows describe reservations, claim batches,
  generations, containers, leases, pins, journal records and nonces.
  Account-wide scalars (`account_generation`, `used_bytes`, `quota_bytes`,
  `current_rank`, `purging`, retention) are fields of the single registers row. Writes are
  `Effect` batches applied in one storage transaction.
- **Object ids are 16 random bytes minted by the device**, never derived from
  content. On the wire and in R2 they are 32 lowercase hex characters, and the R2
  key is `{account_hex}/{object_hex}`. The edge refuses non-canonical spellings.
  The local `DedupMap` maps a plaintext digest to an id that is already published.
- **Edge ceilings.** An object PUT buffers at most `EDGE_OBJECT_WIRE_LIMIT`: the
  4 MiB `MAX_CHUNK`, plus a 1 MiB guard bucket, plus the 43-byte header. Page-map
  objects and index pieces are emitted at about 1.25 MiB of ciphertext. No PUT
  or signed-operation body may exceed `MAX_PUT_BYTES` (16 MiB + 64 bytes),
  which also caps `/publish`. `/sync` is capped at 64 KiB and `/auth` at
  4 KiB. Declared lengths are checked before buffering, and an object PUT
  without `Content-Length` is refused with 411.
  The production edge drops request bodies of 6 MiB and more, so no object
  class may grow toward the 16 MiB read caps.
- **Capability is the route** (`account_route_credential_denial`). Worker
  tokens are refused on `/recovery`, which takes the account JWT (human,
  CortexKit identity). On `/lifecycle` a worker token is admitted only for
  `signed_act` (`lifecycle_operation_credential_denial`), and the account
  object requires the record's signer to be the token's own device;
  an enrolled machine never needs a login for its own signed acts. An
  engram-enable attestation without Authorization is a separate credential:
  it admits only `PUT /wrapper/:locator` and `POST /a/:id/lifecycle`
  `genesis_create`. It authorizes no reads or other operations. Account JWTs
   are refused on publish, roster, restore, session, generations, purge,
   session-index and object GET, which need a device worker token. `/chain` admits
   both, because a machine recovering after losing every device has only the
   account JWT. The edge forwards the device pseudonym only from a verified
   worker token. The account object checks that device’s roster membership on
   every request that carries it, reads included, so a removed device's
   unexpired token is refused there with `device_not_enrolled`. The edge-only
   routes never reach the account object: object GET and PUT and wrapper GET
   check the token, not the roster, so a removed device keeps them until its
   token expires (at most 30 minutes). An object PUT also needs a claim
   receipt, and one obtained before removal stays usable until it expires.
   A wrapper PUT does reach the account object, which requires an active
   signer.
  The cloud address is built in (`cloud_address.rs`, `https://backup.cortexkit.io`),
  not a setting. A cloud enrollment uses it; a local-only enrollment makes no
  cloud requests. Development builds may override it with the
  `ENGRAM_DEV_CLOUD_URL` environment variable and accept a per-request
  `workerUrl`; release builds compile both out and refuse a request that names
  `workerUrl` as `invalid_request` (`detail.field: "workerUrl"`). Session
  renewal and uploads mint short-lived worker tokens from the enrolled device
  key. Human-present enrollment, unsigned quota changes and recovery receive a
  fresh `accountJwt` per call. Enrollment with `localOnly:true` uses neither a
  cloud account nor an account token. Engram never writes its settings file.
  Managed settings and the startup file reader used without settings delivery
  both refuse unknown setting names, naming the key, rather than dropping them.
- **Internet clients follow the computer's network settings.** The backup and
  account clients accept certificates from the built-in list and, when that one
  doesn't know the issuer, from the computer's; they take the proxy from the
  variables or the computer's settings for each new connection and never go around
  it, while the daemon and the hub are reached without it (`https.rs`). A proxy's
  fault counts as an unreachable cloud everywhere inside: retries, schedule and
  offline reads. Only what people read names it.
- **Bulk uploads give way to interactive traffic.** Backup objects and publish
  pages, and chat object batches from 1 MiB, use a separate HTTP/1.1 pool with
  the same proxy and TLS rules. These requests don't follow redirects. macOS
  selects the system background socket class, Windows selects outbound Low
  Extra Delay Background Transport (LEDBAT), and Linux adjusts one pacing
  budget for the open upload sockets using their own TCP round-trip times.
  Unsupported systems keep uploading with at most two simultaneous transfers.
  Smaller chat saves and other cloud requests remain on the ordinary client.
- **Reference admission uses edge upload receipts, not per-object R2 HEADs.**
  A claim receipt permits a PUT; the upload receipt returned after storage or
  verification of an identical stored binding proves that upload to commit or
  session CAS. Reuse must belong to a Retained source generation. The edge
  still checks existing R2 bindings on PUT, and expired-claim resolution and
  sweep verification still use HEAD; commit and CAS admit by receipt.
- **Nothing escapes as a bare 500.** The edge, the Durable Objects and each
   route family wrap errors with the route name. Cut routes answer a typed
   `unavailable` instead.
- **Rebuilt requests copy headers only by allowlist.** The edge rebuilds every
  forwarded request, so any authorization header the Durable Object re-checks
  must be listed in `FORWARDED_AUTHZ_HEADERS`.
- **Test controls cannot reach production.** All require the `test-hooks`
  Cargo feature, which the deploy build does not enable. The `/test-*` routes,
  fault switches and row counters also require `TEST_ROW_COUNTERS`; the test
  clock requires `TEST_CLOCK`. Setting the clock binding alone cannot enable a
  request time override.
- **A log text never holds a value.** All crates log through `tracing`, and the
  daemon writes the events with `cortexkit-log`, to one file a day in `logs` in
  its data folder. Stderr keeps only the command line, what happens before the
  log is open, and the error that ends the process. `ck doctor --issue` publishes
  the texts and the harmless fields listed in the generated
  `engram-module/doctor-manifest.json`, so a value inside a text would either
  hide the line or leak. `logging.rs` has the rules for field names.
- **Destructive management ops need the person.** Purge, unenroll, retention
   and quota changes, release of retired entry floors, revoke, recovery and its
   confirmation, enrollment approval and completion, export, restore
   (`restore.run`),
  retirement backfill and session force-take or park repair first ask the
  daemon for operator confirmation (`operator_confirm.rs`; the summaries are
  in `approval.rs`). Only CortexKit's trusted Alfonso desktop app skips the
  prompt for `engram.quota_set` when raising the limit,
  `engram.generation_retirement_backfill`, and `session.park_repair`.
  One operation asks once: resuming a recorded backup wipe or purge does not
  ask again.

## Capture

**Discovery.** `fleet.rs` walks `<data_home>/cortexkit/*/engram-catalog.json`.
Entry ids are `<module_id>/<name>` with a non-empty name, and `repo/` is
reserved for engram's own repo entries. A malformed descriptor, or one naming
an absent source, is isolated to its module: that module's entries carry their
previous generation's copies forward, health degrades with a
`descriptorRejection`, and every other module is captured as usual. If the list
lies in the folder of another module, the copies of the module it names are
carried, too, unless that one is captured from its own folder: the folder can have
been renamed, and the earlier copies still have the old name. An entry
whose data is there but can't be read is isolated the same way
(`staging_faults.rs`, `capture/set_aside.rs`): only faults of the source are set
aside, while a fault of staging, the store or the object cap still fails the
generation. What is carried forward comes from the staging journal of the
backup the capture builds on. If that is an uploaded backup whose journal is
missing or damaged, `capture/published_base.rs` rebuilds it from the signed
manifest in the cloud and the page maps it names. A copy of these that is damaged
here is read from the cloud, too. If one page map can't be read there, either, a full
backup only leaves out that database if it isn't captured itself, and the skip says
so. A backup of one project takes over everything else, so it refuses. If the
cloud gives no verdict, the run ends with `dedup_cloud_read_unavailable`, which
doesn't count as a failure. It does count once the run has read the modules' data,
because the schedule would otherwise repeat that every few minutes. An entry carried forward keeps
the time at which its data was read (`capture_stamp` in the signed root).
`CarriedTimes` in `capture/manifest.rs` takes it from the signed root of the
backup the entry comes from, or that backup's capture time in the ledger if the
root can't be read here or in the cloud. The staging journal doesn't
store these times, because a program put back by an undone update refuses a
journal with a field it doesn't know. The same goes for the cause of a skip: the
journal names every cause that the first released version doesn't know
`file_unreadable`, and the generation's row in the store has the exact one. A declared
portable source that has never been captured and is still absent shows only in
metrics (`absentPortableSources[].everCaptured: false`).
Before walking the fleet, backup admission asks `restore.active` for modules whose
data a restore or undo has begun to replace (`half_placed`), and for those that an
unfinished restore still has to bring back (`waiting`). A backup leaves their
catalogs, data and settings unread, carries their earlier copies when available, and
records `restore_unfinished` for each one; every other module is backed up as usual.
Retries on a new base in the same backup use the same set of modules.

**CortexKit settings.** Nightly backups include the CortexKit settings folder
(`~/.config/cortexkit` by default) as `engram/settings` for every user. If the
folder is absent or its config home cannot be resolved, engram reports
`settings_source_absent` and backs up the rest without degrading health. A
symlink in the folder is skipped and reported, as is a file this account can't
read or, on Windows, another program holds open; if the folder itself is a symlink, the whole entry is set aside.
A module keeps a part of its settings out of backups by declaring the path with
`"root": "config-home"` and any class but `portable`. That counts only inside
its own folder there, `cortexkit/<module id>`. Such a path is left out of new
full backups, and of an earlier copy that stands in there for something that isn't
read. A backup of a single project reads no module lists and takes the settings
over as they are in the backup before it. Backups made before keep the path. While a module's list is rejected, nobody knows which
paths these are, so its whole folder there isn't read and is reported. The items of
the folder in the earlier backup are carried unchanged. A file beside the folder,
such as `cortexkit/<module id>.jsonc`, is always backed up. A list that lies in the
folder of another module is rejected, too. It then counts as rejected for the module
it names as well, unless that one has a usable list in its own folder. A module
without any list never said what it keeps back, so its settings folder is backed up
whole. That is also so after its data folder was deleted, until it writes its list
again.
Engram's own `store.db` is rebuildable and is not backed up.
The capture plan also prunes the adjacent `damaged-store/` directory, even
when a project folder rule would include it. It can hold deleted chats.

The doctor offers a confirmed, stopped repair for a damaged local store.
`engram-store::repair` judges what can be recovered; `cortexkit-store` holds
the lease, copies the damaged files and exchanges the verified replacement.
The next writable open can finish an interrupted database replacement. A normal open looks for
lost commits before SQLite replays the log, counts a loss in health, and
records a finished repair by counts before acknowledging it. Neither report
logs a chat, a file path or a row. The daemon expires kept copies daily,
independently of the read-only database check.

**Classes and mechanisms** (`catalog.rs`). Only `portable` entries are
captured; `device-local`, `rebuild` and `excluded` entries are not, and
`excluded` needs a written reason. Captured mechanisms are `filetree`,
`whole-db` and `page-db`; `owner-export` and `log-stream` are declared but
unimplemented. `writer_interaction` says how capture meets the writer:
`backup-api-live` (the default), `read-transaction-live` (required for
page-db) or `quiesce-required` (engram asks the owner to pause writes over the
capture-hold call, `capture_hold.rs`).

- *Filetree*: walks regular files, refusing symlinked roots and reporting
  skipped non-regular entries. Files up to 1 MiB are concatenated into packs
  (sealed `Slab` objects named by slices, hot and cold packed separately;
  `filetree_pack.rs`, `FILETREE_PACKING.md`); larger files use CDC chunks.
  Filetree and repo capture skip and report plain files larger than 2 GiB.
  Everything is zstd-compressed and sealed.
- *WholeDb*: SQLite online-backup snapshot into private staging, integrity
  check, then CDC. The plaintext snapshot is deleted before return.
- *PageDb*: reads pages through the SQLite pager (`sqlite_dbpage`, enabled in
  `.cargo/config.toml`) on a `mode=ro` connection of a WAL database. Both
  database mechanisms refuse a WAL database when only the `-wal` companion is
  missing, because its newest commits are missing with it. If the module closed the
  database, neither companion exists and the file is complete: both
  mechanisms then read it `immutable` and refuse it if the module opened it
  meanwhile (`capture_db/closed.rs`). Changed pages are packed into
  encrypted slabs. A page map (a `Base`, or a `Patch` chained by `prev`/`seq`)
  records each page's digest, slab and offset. Page maps are object type
  `PageMap`, split into chunks under the edge ceiling. A row chunk is filled up
  to that ceiling: about 22,000 rows in a large, fragmented database, and never
  fewer than 2,048 unless it is the last. Per-entry slab death
  times are stored with the head map. Besides the liveness and closure-cap
  repack rules, a capture repacks live slabs whose dead slots were first seen
  at least 14 days ago (`PAGE_VERSION_MAX_AGE_MS`); unknown death times start
  at the current capture, so upgrades and restores do not cause mass repacks.
  An entry over its closure share either takes a new `Base`, which drops the
  predecessor maps and moves pages only if that is not enough, or stays a
  `Patch` and moves pages, whichever uploads less.
  The published map of each database is cached, assembled, in
  `page-map-cache/`, so the next capture needs no map objects. The file is
  rewritten only when the published map changed. After a publish
  and at startup, a cached map is deleted when neither the last two full
  published backups nor any current catalog names its entry. One unreadable
  catalog stops that cleanup. A lost cache file only costs a rebuild.
  Status reports the oldest known dead page-version age, or null.

Both database mechanisms back up free leaf pages as zeros, so bytes of deleted
rows that SQLite leaves in freed pages never reach a backup; an inconsistent
freelist zeroes nothing. A page-db entry may name `exclude_tables`: inside the
same read transaction the capture backs up a masked image in which each
excluded table and its indexes are an empty root, their other pages are free
zero pages, and the freelist and page 1 are rebuilt (`page_exclude.rs`). The
masked image is a valid database. Foreign keys from kept tables into excluded
ones are refused; triggers that maintain excluded tables produce warnings in
`catalog_check`.

**Repos.** On every capture Engram calls the Agents and Projects management
`enumerate {}` as `reserved:engram` (`repos.rs`). Only projects' currently
`bound` root records qualify, never workspace roots or worker worktrees, and no
cached list is used. An unavailable, refusing or malformed reply skips repo
backup with a named reason; module backup still proceeds. Each bound folder opts
in to nightly capture with a root `.engram` file (Git must track it in a
checkout), a UTF-8 include list documented in
`engram-core/src/repo_backup.rs`: one relative file or recursive directory per
line, optional trailing `/`, `#` comments and blank lines. Globs (`*`, `?`,
`[`), negation (`!`), absolute paths, `..` segments, `.git` components and
an explicit declaration of the root `.engram` are refused by name. Invalid
lines, links at the root and links in listed paths reject only that repo;
links inside trees are skipped and reported.
A missing listed path is a per-line note; a missing checkout is a skip, never a
deletion of earlier backups. Repo entry ids encode the absolute checkout path
and the included relative path. In a plain folder the validated `.engram` is
also captured as a file entry, even for an empty list. The in-memory plan binds
it to the digest of the bytes used to select paths; a mismatched capture is
skipped without substituting a previous list. Restoring to the original path
requires a bound root in a fresh enumeration. If that root is now in Git,
Engram refuses to put a plain folder's list back there. The caller can give
`targetRoot` to restore to a separate destination, as mixed module and repo
selections must.

**Order and cadence.** A fleet capture runs `FLEET_CAPTURE_PASSES`: whole-db
entries, ordinary filetrees (project folders among them), page-db entries,
filetrees marked `"capture": "after_databases"` (valid only on portable
filetrees), then folders that people fill. So a late
entry's walk starts only after every database entry of the generation has
finished reading its source. Within a pass, a module's entries are captured
serially in its catalog's `entries` order; the folders that people fill are in
order of their entry ids instead. The scheduler (`scheduler.rs`, a
five-minute sampler) runs a full capture once the last one is 24 hours old, and
at 72 hours whatever the power state. No filesystem or session event triggers a
capture: the event input is hard-wired off. On a metered network capture still
stages locally and upload waits; `upload_gate.rs` is the one place that says
whether Engram may upload by itself (a pause, missing credit or a metered
network), for backups and session uploads alike. Capture stops after three staged generations
await publication, and after three consecutive real failures in an unchanged
environment (a new executable, catalog, config or source re-arms it; a
successful run resets the streak). A run that failed only because the cloud gave
no verdict (no network, a proxy that refuses, a server error, a sign-in that
couldn't be renewed) isn't a real failure: it neither adds to the streak nor
resets it, and what it staged is uploaded by a later tick. A generation that
covers one project or one named module is partial
(`generations.full_backup = 0`). It moves no nightly clock or freshness, and it
may not overtake a staged full generation, which uploads first (`publication/waiting.rs`). Owners, ACLs,
extended attributes and alternate data streams are not captured on any OS;
Windows lists its own gaps in `SCHEMAS.stage2.md`.

**Object cap.** Capture creates generations of at most 131,072 objects, the
same limit that publication, read and cleanup paths have accepted since 0.1.4.
The cloud must accept at least as many objects as the newest public program can
make, so the cloud is always updated first.
Capture budgets page-db entries to fit and, when repo entries push it over,
leaves out repo entries largest first (ties by entry id), carrying each one's
newest published copy if that still fits. It records `repo_over_backup_limit`
skips, names them in health, and publishes the rest. Module entries are never
left out: if modules alone exceed the cap, the capture refuses
`generation_closure_over_cap`. The one exception is a folder that
people fill.

**Folders that people fill.** A portable filetree entry with
`"filled_by_people": true` is a folder in which the module doesn't decide what
lies. Nothing in it may cost another entry its backup (`staging_filled.rs`):

- It is captured last, so every other count is exact by then, and it has no
  part in the estimates that steer the others. It gets what is left of the
  object cap, minus 64 objects for index pieces. Small files (packs) come first,
  then the large ones from the smallest to the largest. The first that doesn't
  fit ends it, and it and all larger ones are left out. Skip
  `files_over_backup_limit`; an older copy of such a file isn't carried.
- The disk estimate doesn't count these folders. They can stage only what
  still fits while keeping the same disk reserve as the rest of the backup.
  Reused objects don't need that space. Files left out for this reason are
  reported separately as `files_over_disk_space`.
- If not even the packs fit, or none of the files that have any content, nothing
  new is taken and the last copy is carried if it fits. Skip
  `folder_over_backup_limit`. The copies of such a folder that is missing or
  can't be read wait for the same room. A folder that can't stage anything new
  because of disk space keeps its last copy by the same rule and reports
  `folder_over_disk_space`.
- If the packed index still needs more objects than the cap has, the largest
  files of the folder that was captured last go first
  (`repo_budget/filled.rs`), before any project folder is looked at.
- Restore refuses two paths that a computer that ignores case can't tell apart.
  In any other module folder such a pair sets the whole entry aside. Here the
  first path in byte order stays, by the same rule of restore, and the others are
  left out. Skip `name_pair_left_out`.
- Files that can't be read are left out alone and links are reported, as in
  project folders.

Left-out files are only a note in health. A folder of which nothing new was
backed up degrades it. In two cases capture can't tell such a folder from
others and carries its last copy before anything is captured, like that of any
module: in the backup of a single project, which reads no catalogs, and when the
catalog of its module was rejected.

**Staging.** Sealed objects, the manifest root, its newly sealed index pieces
and an encrypted staging journal (`staging_journal.rs`, MessagePack, local
only) land in a staging directory behind one fsync barrier. The generation is
then recorded in engram-store. A capture that runs offline still stages; its
reuse is checked against the newest published head at publish time, and a stale
base is recaptured once before claiming.

Until the cloud confirms the commit, staging is the only copy and stays whole.
Once the ledger says published, the generation's chunks and slabs are deleted
from its directory (`publication/uploaded_staging.rs`). The root, the index
pieces, the page maps and the journal stay, because the next capture and
`backup.status` read them. An object missing from a published generation's
staging therefore means "ask the cloud", never damage: without a cloud to ask,
restore and local-source verify report `cloud_read_error`. A pass after startup
finishes an interrupted deletion. It lists the files first and deletes them in
short claims of the run guard. A computer without cloud backup deletes nothing.

## Manifest format

`commit.rs`, `commit/pieced.rs`. Every capture writes a pieced index: a small
signed root plus index pieces. No flag selects the old format; readers read
both forever.

- *Root.* One `Manifest` object (sealed zstd) with `{header_len, header, sig,
  body_len, body}` framing, `SignedCommit` and `CommitHeader`. The header sets
  `fmt_features` bit 0 (`PIECED_INDEX`). The body is a layout version, one
  101-byte `ObjRef` row per piece (digest = `piece_digest`, raw length,
  encoding, key epoch, wire length and wire BLAKE3), and an entry table sorted
  by entry id. Each table entry holds the entry's metadata (adapter version,
  class, capture stamp, cursor authority), its item count and its spans
  `(piece index, first item, item count)`. `entries_hash` covers this body, so
  the signature binds every piece row and every entry's metadata. `state_root`
  keeps its definition over the full entries. A root without the bit carries
  the old unpieced entry body. A reader refuses any other feature bit with
  `UnknownFeatureBits`.
- *Pieces.* Object type `IndexPiece` (10), role Index, with PageMap's caps.
  The plaintext is a list of segments, each an entry id, a first item, and
  that entry's items in that range. Pieces never hold capture stamps or other
  entry metadata, so an entry whose items did not change produces the same
  piece bytes in the next capture. `piece_digest` is BLAKE3 over
  `engram/v1/index-piece` and the plaintext.
- *Packing.* Deterministic. Entries are grouped by repo checkout or by module,
  and a piece never mixes groups. The plaintext budget is 1,310,688 bytes, so a
  sealed piece stays at or under 1,310,763 wire bytes. A large entry splits
  across pieces item by item. An entry with no items has no span. An item too
  large for an empty piece refuses the capture with
  `index_item_over_piece_budget`, and a root over the edge ceiling refuses with
  `manifest_exceeds_upload_limit`; neither drops entries.
- *Reuse.* A piece whose digest matches a row in the newest published
  generation's authenticated root reuses that row unchanged (object id, key
  epoch, encoding, lengths, wire BLAKE3), with no re-seal and no upload. After
  publication, verified piece bytes are kept in the new head's staging
  directory before older staging is removed, so the next capture can read its
  full index offline. They stay there when the generation's data objects are
  deleted. An unpieced base seals every piece fresh.
- *Loading.* Readers authenticate the root (header, signature, commit hash,
  key epoch, control head, `entries_hash`, then the root tables, refusing
  `PieceLayoutMismatch`). They then call the one loader, `load_entries`, with
  a piece source and a selection. For each piece it uses, the loader checks, in
  order, fetch success (`PieceFetchFailed`), presence (`PieceMissing`), wire
  length and BLAKE3 (`PieceWireMismatch`), the key for the row's epoch
  (`PieceKeyUnavailable`), envelope open (`PieceOpenFailed`), plaintext length
  and digest (`PieceDigestMismatch`), and segments against spans
  (`PieceLayoutMismatch`). A missing or damaged piece is named in its refusal,
  and the daily check then looks at the pieces after it too, so that the next
  backup reuses none of the damaged ones. A selection naming every entry also
  checks `state_root`. Cloud reads of selected pieces use ordered windows of at most
  eight. Export and the post-publish index cache retain verified ciphertext.
  No caller decodes pieces outside the loader.
- *Sources.* Restore, capture reuse and local-source verify
  read pieces from the generation's staging directory, then other staging
  directories, then the cloud. Cloud-source verify reads every piece from the
  cloud. Export reads staging, then the cloud, and writes each piece's
  verified wire beside the root. A local not-found falls through to the next
  source; any other local error, or a cloud transport or auth failure, is a
  fetch failure, never "missing".
- *First backup after a restore.* Admission records the verified backup's
  immutable identity alongside the restore run. Until this computer uploads
  a full backup, capture can reuse digests, database page maps and index pieces
  from that source. It reads the signed root and index from the cloud and names
  the retained source in its reservation, alongside its own head if it has one.
  The local head alone supplies carried entries and the predecessor for commit.
  If cloud storage cannot answer whether the source is available, capture retries
  instead of uploading everything. A missing or damaged source is forgotten; a
  staged upload that still needs it is captured again.
  The first full backup waits rather than staging a full copy while the network
  is metered and uploads are not allowed on it.
- *Rollback is one-way.* A daemon below the build that introduced
  `PIECED_INDEX` fails closed on a pieced generation, which breaks its dedup
  rebuild and PageDb head-map read, so rolling the daemon back past that build
  is not supported. Deploy a Worker that admits `IndexPiece` before placing a
  daemon that writes it.

An optional backup source record is separate from the manifest bytes. At
capture, the writer attests that the module's registered machine id is the
source of this exact backup. It also attests to the account fingerprint if
Connected Devices confirmed it for the same machine at capture time. Only
the account fingerprint can match an account device; neither value derives
from the other, from a name or from the backup writer pseudonym. The writer
signs the record against the manifest's identity with the same device key
that signed the root, and seals it using a key derived from the manifest's
backup key epoch. This is a backup attestation, not authority to act on the
account. An absent or unverifiable record leaves the backup readable without
a source identity.

## Publish

`engram-module/src/cloud/publish.rs` drives worker `v3/publish.rs`.
Requests use `/a/:id/publish`, a device worker token and the expected
control-head fence; commit pages have a binary body.

1. `v3.reserve` names a publication, byte allotment, expiry and Retained source
   generations. It charges the allotment against quota and refuses an expiry
   beyond 48 hours (`reservation_too_long`). The same request with a later expiry
   extends the reservation, which the daemon does for as long as an upload runs
   or waits. At 32 Open reservations, the Worker
   refuses a new one with `too_many_open_reservations`; the publisher waits
   rather than replanning.
2. `v3.claim_batch` claims only new objects. Batches are keyed by domain, owner
   and sequence key, with a separate random batch id. The singleton active
   directory lists every Open and Resolving batch; it caps them at 32 per
   reservation and 64 per account, and a replay does not consume another
   slot. `too_many_open_claims` preserves pending work for retry, and a
   zero-length claim is `invalid_input`. 4,096-object batches still cover the
   131,072-object publication limit. Overlap is checked against the batches the
   directory names, so a Resolving batch keeps blocking its ids until
   settlement and the check reads at most the capped number of batch rows.
   Claimed bytes come from the reservation's allotment, not a second charge;
   the daemon persists the exact claim replies for interruption recovery.
3. `PUT /o/:id` carries `x-engram-claim-v3`. The edge checks the account
   incarnation, MAC, type, length and digest before the conditional R2 write,
   and returns an upload receipt only after storage succeeds or an identical
   stored binding is verified. No account DO call is made for the PUT.
   A manifest PUT can carry the sealed source as `x-engram-backup-source`.
   Only the first successful manifest PUT stores it as opaque R2 metadata;
   manifest GET returns it without changing the body. Release the Worker
   before a module that sends the header: an older Worker accepts the PUT
   but drops the header, and the missing value is never added later.
   The daemon uploads a batch's objects over up to 8 lanes
   (`cloud/upload_lanes.rs`), one batch at a time. One thread owns the store and
   persists each receipt as its upload is confirmed, so a crash loses only the
   receipts of uploads in flight. A failure stops new uploads; those in flight
   finish and keep their receipts. A PUT's timeout is 2 minutes times the
   uploads sharing the uplink, ending before the claim expires. A PUT that times
   out or loses its connection halves the lanes; every 100 uploads in a row
   without a transport retry add one back.
4. `v3.commit_begin`, binary `v3.commit_page` and `v3.commit` carry entry
   membership, support and upload proofs under a checked page commitment.
   Every closure id must have this publication's upload proof or belong to a
   reserved source still Retained at commit (`reuse_not_in_source` otherwise).
   Index pieces and the Manifest claim belong to the closure too.
5. Before installing SQL state, the Worker writes an `EGM1` generation mirror
   to R2, then rechecks admission. Naming claims, installing the GenSet and
   generation, advancing the expected device head and refunding unused
   allotment happen in one transaction. Commit displaces only intersecting
   floors owned by the publishing device and does not read or rewrite those
   older generations' closure chunks. A refused commit may leave an orphan
   mirror; orphan-mirror scanning and reconstruction are not implemented.

Expiry refunds only unused allotment. Unnamed claims resolve after expiry plus
the 180-second upload window: R2 HEAD checks distinguish absent/foreign keys
from own-bound abandoned uploads. Claimed bytes remain charged until proven
absent/foreign or deleted. The quota ledger is
`used_bytes = unspent_allotment + claimed_bytes + wrapper_bytes`.
Settlement finds due work through indexed expiry minima and a stored earliest
uncharged deadline maintained from affected chunk minima. It prunes terminal
reservations in bounded pages once `expires_at + 7 days <= now`, even on idle
accounts. Before serving an existing account after upgrade, the Worker installs
the indexes and backfills claim membership, uncharged deadlines and the claim
expiry high-water mark in one activation transaction.
Details: [`CLOUD_PLANE_V3.md`](CLOUD_PLANE_V3.md#publish-and-quota).

## Restore and verify

`restore.rs` plans a generation from its manifest: relative, collision-free
paths under Unicode caseless folding. If supplied to `restore.run`,
`targetRoot` must be absolute. It resolves the requested paths against the
entry table before loading pieces. An unselected entry's
unavailable piece does not block the restore. An all-entry load verifies the
digest of the reconstructed entries against the manifest's `state_root`.
Restore verifies and decrypts objects from staging or the cloud into a private
temp tree. For a published generation the data objects come from the cloud.
`restore.run` installs through `Prepared → Installing → Installed →
ValidatedOffline → Committed`. Recovery rolls back only when the journal and
filesystem prove the action is safe; an ambiguous entry is left intact and
fences matching paths. See the [restore contract](RESTORE_CONTRACT.md#restore-install-and-recovery)
for prepared-tree checks, directory permissions and manual recovery. A target
held open refuses `target_in_use`. Cloud restores hold a generation pin
(`/restore` `pin_set`, `pin_renew`, `pin_release`). Restore replies describe
the generation's signing identity (`origin {author, thisMachine}`) and warn
`restore_from_another_machine` when the signer is another enrolled device.
A module entry is restored beside the live store, never over it: the owner
module imports it (`RESTORE_CONTRACT.md`). A repo entry may restore to
its original checkout path, as described under Repos.

`backup.verify` checks a published generation from staging or the cloud, or one
that waits here for its upload. If the cloud has another computer's generation
under the number of a waiting one, a call with only the number is refused. The
default local source reads the index from staging and asks the cloud for the
data objects staging no longer holds; `reads` counts both. Full
verify streams every multi-reference item in manifest order and compares its
combined length and digest with the item metadata. An item with distinct
whole chunks is hashed during its object checks; other layouts use a separate
bounded traversal. The scheduler runs a sampled cloud verify of the newest
generation daily (8 data
objects per entry). Missing or corrupt data is `integrity`; transport failures,
including HTTP 401, 403, 408 and 429, are `cloud_read_error`, and local staging
I/O failures are `local_read_error`. A run whose failures are all read errors
is `inconclusive`, not failed. Object reads retry server errors other than
HTTP 503, which reports unavailability without another attempt.
`engram.export_generation` writes the encrypted closure
and secret-free enrollment state with its recovery wrapper to a private
directory. Export prefers the current wrapper named by the verified control
chain, even for an older generation. It can read that wrapper with the
enrolled device's worker token when no account JWT is provided. If the cloud
cannot be read, it may use a local wrapper that covers the generation's key
epoch. The result names the chosen `wrapperEpoch` and `wrapperSource`
(`cloud` or `localFallback`).
Temporary recovery and export BMK collections wipe on drop, including on errors.

## Sync and token mint

A device learns the current head without any JWT: `GET /sync-challenge`
returns a stateless challenge, and `POST /sync` carries a device-signed request
plus an ephemeral X25519 key. The account object checks roster membership and
consumes the challenge nonce, then answers with `SyncStateView` (account
generation, control head) sealed to that key. Both routes are rate limited per
source address at the edge: every challenge counts, and a `POST /sync` counts
when refused. Only a verified `POST /sync` takes from the account's own
per-minute budget; a challenge takes none, because naming an enrolled public
key proves nothing. The engram daemon then calls `POST /a/:id/auth`, a bearer-less device-signed
`DeviceAuth` fenced on the exact control head, and the account object mints a
worker token: an EdDSA JWS of at most 30 minutes, verified by the edge against
`/.well-known/jwks.json`. A device the roster no longer lists is refused 403
`device_not_enrolled`.

After the device signature and nonce checks, `/auth` can use an optional
`x-engram-account-token` to learn the computer's account-service key ID. This is
an account-issued `ck-worker+jwt` with audience `cortexkit-engram:backup` and a
lifetime of at most 15 minutes. It does not replace the device signature. A
valid token for another account is refused with 403 `computer_left_account`;
an invalid or expired token is treated as absent.

Before releasing the worker token, the account object asks `computerCounts`
about the key ID from the account token or, failing that, the saved key ID for
the roster device. Only `counts: false` refuses the mint, also with 403
`computer_left_account`. A waiting deletion with `counts: true`, an unavailable
account service, or no answer within two seconds lets the mint through. If no
key ID is known, there is no question. The account object saves a changed key ID
only after a positive answer. Roster removal, purge and account erasure delete
the association; a backup wipe keeps it. Already issued worker tokens retain
their normal lifetime; a replay does not run the membership check again.

The daemon asks the vault for this account token on the first mint after
startup, after a Connected Devices account change, and when retrying a service
refusal. It sends the token only to the configured backup service, only on
`/auth`, and only if its account matches the backup account. If the vault cannot
answer promptly, the mint goes ahead without it; a temporary vault failure is
retried at the next ordinary mint. The daemon keeps no copy of the account token.

`computer_left_account` stops uploads and lease renewal without changing the
backup roster or deleting anything. Connected Devices still decides where the
computer belongs. If it reports the backup account while the service refuses a
mint, the daemon reports `account_not_confirmed` and keeps setup on. While
refused, ordinary mints stop; a separate check tries one fresh mint at most
every five minutes. A successful mint lifts the service's hold, not a departure
reported by Connected Devices. Setting aside the old setup checks the reporting
source again, preferring Connected Devices when it reported a departure.

## Session plane

**Writer.** A session container is identified by an opaque 16-byte
`sessionRef`. Records are appended to a local WAL and indexed with a running
SHA-256 per stream. The writer (`session/writer.rs`) uploads sealed tail slabs
and replaces the session's checkpoint token under a device lease, then folds
tails into packed slabs: a fold is a signed commit (ESC1 for ordinary
format-2 folds, ESC2 for retention-format writes) stored in a `Slab` envelope.
A first copy with at least 4 MiB of unbacked WAL and nothing uploaded folds
directly from the WAL, without uploading tails. Pending bytes normally flush
on a five-minute cadence; cover, session handoff, trim and checkpoint bypass
the cadence. What a cycle found at its start may take back-to-back passes, and
records that arrive meanwhile wait for the next cycle; an idle released container
makes no requests. An idle container in which every stream was discarded is
deleted instead of released (`session_runtime/container_removal.rs`). The store
keeps the offsets and the hash chain, so the stream goes on in a fresh container
if a module writes to it again.

**Cloud.** One five-minute lease per device is fenced by daemon `instance_id`
and term, rather than one lease per session. A busy device renews every two
minutes. An orderly stop tries to expire its device term immediately; a crash
can leave the lease live for up to five minutes. A restart or lease lapse makes the
door answer `lease_acquiring` until the daemon acquires a lease and binds the
container. Admission also fences on the persisted wall-clock deadline and
invalidates a grant when wall and monotonic time diverge by more than five
seconds. The next admit call starts cloud lease recovery without treating the
process as restarted. `container_bind` is the ordinary creation path, and `bind_gen`
prevents a delayed release from undoing a newer bind. `container_discard` deletes
both copies of an intentionally emptied conversation; the daily sweep then
deletes the objects that nothing names any more. A release after a move marks
the container as given away. Claim, CAS, bind, release, discard and take all run in the account DO (`v3/leases.rs`, `v3/sessions.rs`). Session
CAS checks upload receipts, raw-set and expanded-closure digests, names the claims and
installs the new head/set atomically. There is no cross-DO outbox or later
settlement step. Newly referenced token and index descendants need claims too;
retained closure members are handovers, not new uploads.

**Cloud replacement.** The account Durable Object can set the old copy of a
conversation aside, leaving the same writer to build the new copy through
ordinary compare-and-swap (CAS).
Earlier messages are restored only with an account-sealed proof tied to the
exact cloud head; without it, a takeover holds the earlier local payload apart
from live history instead of deleting it.
Only that device reads the unfinished copy; everyone else sees the old head
and its headers until the writer confirms the new one. An authorized take or
14 idle days returns the old head with a higher bind generation. After a
restart the writer can read the open attempt ID and recover lost start or
confirmation replies under a new lease without acting twice. Its persisted
intent blocks local pruning and coverage until a background read-back from the
cloud matches the records on disk and confirmation succeeds. Both copies
share the ordinary sweep, wipe and quota rules, so an unfinished upload never
requires deleting a readable backup to make space. See
[the cloud contract](CLOUD_PLANE_V3.md#replacing-a-container-without-deleting-its-backup).

**Participant door.** Modules write their own streams through `session-door`.
The stream label is `reserved:<module_id>` from the daemon-attested caller,
never from the request. `session.admit {sessionRef, fromOffset, bytes}` appends
at most 1 MiB raw per call and requires `fromOffset` to equal the stream's
durable end (`offset_mismatch`); it is local work and never waits for an
upload. `session.offsets` reads `{durableOffset, cloudOffset}` locally;
`session.status` says whether a session lives here, elsewhere or nowhere, and a
session that lives elsewhere can't be written here (`session_door/place.rs`);
`session.cover` drives a bounded writer pass and reports its confirmed progress,
or only reports it while uploads wait;
`session.read` reads flat byte ranges, from the cloud copy when local history
was folded away; `session.digest` answers the stream's SHA-256 from the local
index. Refusals are a closed, classified set (`STREAM_REFUSALS`,
`RETENTION_REFUSALS`).

**Session retention format.** A session's `plane_version` is its data format,
not the cloud bookkeeping version. Format 2 remains valid for ordinary folds;
format 3 enables checkpoints, trims and compaction. With
`ENGRAM_CLOUD_PLANE_VERSION=3` (production), participants may declare
checkpoints (`session.checkpoint`) and raise a stream's floor (`session.trim`);
retention writes use ESC2 commits and ESI2 indexes that sign each stream's
floor and SHA-256 midstate. History below the floor is pruned locally and
released in the cloud. Unreleased hub cuts keep trim and discard from advancing
the retained history until `cut.release`.
A client that cannot decode the retention format must refuse it, not downgrade
it to format 2. Details: `SESSION_WRITER_CONTRACT.md`.

## Agent moves

Agents and Projects drives the move. Computer-to-computer moves use encrypted objects in the shared hub's
`OBJ_cuts` bucket, whether or not either computer uses cloud backup. An
object's subject names its sender and receiver. Only the sender writes it, and
only the hub removes it, after one of the two released it or after seven days.
Engram freezes the source ranges from the local record index and seals the
manifest for the named receiver. A cloud-enrolled source can read records pruned after
a confirmed fold from its cloud history, verifying them against the local
index without writing them back to the WAL. This applies to moves, archives,
and cut-bound `session.read` on the source. The receiver verifies and imports
the full frozen ranges before accepting the cut and serves its copy locally.
An agent with no sessions can move with a manifest that names no items.

Engram relies on Agents and Projects calling `cut.accept` successfully
on the receiver before calling `cut.handoff` on the source. The two computers
do not coordinate that ordering themselves. If accepting a later cut removes
an old hub latch, that container's old source handoff is settled as `released`.

A successful hub `cut.abort` replies `{outcome, reservationDropped: true}`.
The outcome is `aborted` except when cleaning up a failed source upload, which
keeps `failed`.
Releasing a sealed hub cut that was neither handed off nor aborted refuses
`cut_handoff_required` and keeps the source fenced; abort it first.
A hub seal refuses containers that are already handed off or fenced by an
incoming cut. Old hub cut rows remain the source of answers for their ids;
the upload and release loops select only rows with indexed outstanding work.
Owed releases survive restart and back off from one second to five minutes
while the hub does not answer, even after the cut has answered `aborted`. An
upload that starts again uses new object names and does not wait for the
releases of its earlier attempt, except for up to about a minute when the hub
has no room.

Archiving uses the source half of a move with a local encrypted `.ckagent`
file instead of a hub receiver. Engram writes and verifies the file before
releasing the cut and blocking further writes to the archived containers on
the source. Restoring uses the receiver
half of a move with that file as its input, on this computer or another one.
Archive files are protected by backup account keys, also by those of an earlier
setup (see "Earlier keys" below), or by a locally entered
password, and the archive folder is excluded from cloud backup. Agents and Projects
drives the [cut lifecycle](SESSION_WRITER_CONTRACT.md#archive-cuts-and-restores);
the desktop app uses [archive management operations](SCHEMAS.stage2.md#agent-archives)
to list, copy, import and delete the files.

### Held session fragments

The store presents held prefixes from both moves and unexplained cloud
starts through one local fragment reader. It freezes the participant's
lifetime, header and checkpoint declarations at the hold; it caches the part's
digest and record locations on the first read or list. The participant, not
Engram, writes the export. Permanent deletion keys are separate from backup
and enrollment. The hub watch imports peer deletions and uses each new snapshot
to publish only the keys the hub is missing.
The [session door](SESSION_WRITER_CONTRACT.md#held-session-fragments) checks
deletion before listing a part as readable and on every page, refusing if the
current hub cannot establish the answer. Fragments are not put back into the
live stream or uploaded as backup data.

## Reclamation and retention

Retention policy in core `cloud/v3/decide.rs` and worker `v3/retention.rs`
advances generations through Retained, Quarantined, Retired and Removing. An
account starts with the policy 7 generations and 7 days; without a policy, no
generation is ever retired.
The quarantine keeps the full closure eligible for new restore pins for two
days after retention ends.
Entry floors and full/entry restore pins protect the relevant sets. Generation
record and mirror removal are separate from object deletion: they remove
contributors, not ciphertext directly.

The account alarm dispatches one bounded v3 settlement, retention, pin-sweep
or sweep page at a time by earliest deadline, in that order on ties. Arming a
task can only bring its deadline forward. Dispatch first records a retry
deadline one minute out so interrupted work resumes; an unfinished page
re-arms for now without pushing back earlier work.

The account alarm drives a daily mark-and-sweep (`v3/sweep.rs`). Mark unions
Retained and still-protected Quarantined closures, protected entry sections,
pins, container closures and Open/Resolving claims. An event watermark
protects references admitted during the epoch. The R2 scan advances through
listing pages until `truncated` is false and compares the listing with the
mark and previous sightings. Normally an unreferenced object needs two
sightings and cannot be claimed for deletion until 48 hours and 8 minutes
after the first (the maximum reservation plus the edge-upload window and
5 minutes). Abandoned uploads that were never named have a separate path.
A fresh claim check closes the mark-to-delete race before a deletion batch
is persisted.

Deletion writes an intent under `{account}/retired/v3/` before issuing R2
deletes. After R2 acknowledges a delete, `confirm_delete` refunds quota and marks
the batch Deleted. Later listing/HEAD verification confirms absence or accepts
a re-upload newer than the confirmed deletion, then deletes the intent before
removing the batch row. The sweep also removes orphan intents older than any
retained batch, or all intents if no batch remains. Corrupt sets, a stored
closure that fails its digest check, and safety-check anomalies halt the
sweep until a person lifts the halt through the `CleanupControl` service binding,
which has no public route. There is no `/reclamation`
route and no implemented server reconstruction from R2 mirrors. See
[`CLOUD_PLANE_V3.md`](CLOUD_PLANE_V3.md#mark-and-sweep).

## Lifecycle, enrollment, recovery

- **Genesis.** `POST /a/:id/lifecycle` `genesis_create` carries a device-signed
  genesis record. The ordinary account-JWT path also requires the `engram-enable`
  attestation from a fresh sign-in, unless `ENGRAM_ENFORCE_ATTESTATION` is exactly `0`, which only tests set. With the attestation alone, the Worker
  always checks the URL account, genesis hash and wrapper locator against the
  permission. The initial storage ceiling must be 1–50 GB (decimal bytes).
  Retrying the identical record acknowledges the original commit without
  changing the account, even after the chain advances. Another first record
  is refused with `409 genesis_exists`. Before committing a new record,
  the account checks that it owns the named recovery copy with the attested
  ciphertext hash; `409 recovery_copy_missing` means the copy must be uploaded
  again. The same transaction removes other bootstrap copies from ownership
  and queues their deletion, so only the named copy is charged.
- **First computer.** A trusted local or paired app calls `engram.backup_enable`.
  The target reads eligibility with a non-interactive vault token. It seals a
  recovery copy using the vault's recovery key and saves the draft keys, copy
  and signed genesis in the vault before opening the confirmation route.
  Only the vault asks the person. The daemon exchanges its one-use enable
  token with the account service for an attestation tied to the account,
  copy locator and hash, and genesis hash. The daemon sends only that
  attestation, first to `PUT /wrapper/:locator`, then to
  `POST /a/:id/lifecycle` (`genesis_create`). No account JWT reaches the app or
  is used for these writes.
- **Setup recovery.** The pending vault item belongs to the target computer.
  It holds the attestation's expiry before any upload, but never the attestation
  or either token. After an uncertain genesis reply, sealed sync with the
  pending device key proves enrollment. Without it, an unavailable or undated
  reply leaves the setup pending; only a negative reply with server time past
  the expiry and grace interval proves it can no longer land. The daemon
  installs the final keys before erasing the pending item and launching an
  ordinary backup run. Retry keys in SQLite contain no credentials.
- **Another computer.** `engram.backup_join` shares the setup coordinator and
  computer-scoped request-key ledger. Only Connected Devices may carry the
  two join operations from a claimless, paired, same-account peer Engram. A
  person compared codes with that computer, or another of their computers
  introduced it; the card then names the introducer.
  The receiving Engram persists an immutable request and files a person-present
  Approvals card before making any enrollment challenge. It saves the first
  decision matching the request and its computer before acknowledging the feed.
  The requesting computer must read the approval to start the ceremony. The
  approver then rechecks the pairing before adding it. Only `engram.join_status` on the
  requesting computer's route returns the sealed answer. The new computer
  keeps its one-time key and device seed in the vault, verifies the transfer
  against the cloud chain and installs it without replacing existing keys.
  Both ends resume from durable state after a restart; the joining computer
  runs an ordinary first backup after installation.
- **Signed acts.** An unsigned `quota_set` raise uses an account JWT.
  Purge, backup wipe, retention, entry-floor release,
  the reseed family and both quota directions (`QuotaLower`, `QuotaRaise`)
  arrive as `signed_act`: a control-chain record (`RecordBody::Lifecycle`)
  signed by a roster device (the recovery authority for reseed override),
  verified, applied and appended in one transaction (`DESTRUCTIVE_AUTH.md`).
  The module sends them under the signing device's own worker token, so an
  enrolled machine needs no login; each operation asks the person once.
- **Control-chain capacity.** At 4,088 records ordinary appends refuse with
  `control_chain_full`. The last eight slots, up to 4,096 records, are reserved
  for `RECOVERY_RESET`, `ROSTER_REKEY`, and `KEY_ROTATE` signed by an active
  device with its own uncompleted revoke on the chain. A reset needs at least
  two free slots. If a bootstrap key still awaits confirmation after a reset,
  only a rekey of a pending bootstrap key may take the last slot. An exact
  replay of a committed record is not a new append.
- **Recovery lock history.** A device-signed `RecoveryLock` (kind 9) holds
  a vault's public recovery key entry without changing the authority, copy,
  roster, or key epoch. The Worker admits it in ordinary slots only after
  every active computer reports control reader 3. A vault with the recovery
  key of the newest copy offers the entry, and the daemon appends it. A new history
  starts without lock entries. The recovery-copy task gives the newest entries
  to a vault that advertises `recovery-lock/v1`. It uses the locally verified
  history, calls again on a new head or copy, and checks at least daily while
  idle. A waiting vault is checked hourly. The last completed observation is
  kept with the enrollment; the entry that the vault offers to append is not.
- **Backup wipe.** `engram.backup_wipe` runs the signed `BackupWipe` act and
  resumable server wipe, then migrates the daemon's backup/session state.
  Pre-v3 accounts refuse publish, claim and session operations with
   `backup_wipe_required` until ready. The wipe preserves account enrollment,
   control history, roster, wrappers and usage; it is not full-account purge.
  While it runs, the account still serves token mint, sealed sync, `/chain`
  and `GET /roster`, so a wipe that outlives a token finishes on resume. While
  the daemon's wipe journal is unfinished, captures stage but nothing uploads.
  Every other device notes the act when it reads the control history, before it
  saves the new head, and uploads no session until it has dealt with it. It
  then compares each session's records with the cloud's copy and clears only
  those the wipe removed; backups are cleared only if its published head is
  gone. This needs no published backup and also happens while backups are
  paused.
- **Purge.** `DELETE /a/:id/purge` (worker token) runs only after a signed
  purge act set `purging`, and deletes R2 objects in resumable 1,000-key
  slices. The persisted `purge_followup` checkpoint fences genesis and
  ownership creation from the row wipe through the final R2 sweep, and a paged
  wrapper-only pass removes unowned wrapper bytes before the checkpoint clears.
  Purge wipes the Engram account, including any retired agent-sync rows still
  present. Hub data is outside the Engram account. Both backup wipe and purge
  fence late uploads through the later of the issued claim-expiry high-water
  mark and surviving batch expiries, plus the 180-second upload window.
  Deleting batch rows does not lower that deadline.
  The account service can instead order a permanent erase through the named
  `AccountErase` service binding, with no public route or device signature.
  The account object immediately refuses genesis and device requests with
  `403 account_deleted`, and sends no further usage or account-state records.
  Edge-only object routes keep working until a previously issued token expires
  (at most 30 minutes); PUTs also need a valid claim. Erase reports completion
  only after both windows close and a final R2 listing finds the prefix empty.
- **Second device.** Enrollment is the three-blob REQUEST, CHALLENGE, APPROVE
  ceremony, confirmed by comparing a short authentication string. The approving
  device appends the roster record with `ControlHeadCas` on `/roster`; the new
  device completes with sealed sync and its own worker token, not an account JWT.
  Pending device seeds and ephemeral Diffie–Hellman secrets live in the
  `engram.ceremony` vault item, not SQLite. Upgrade drops old pending rows
  containing secrets and scrubs the database and WAL; a pending scrub
  checkpoint is retried on open.
  Completion writes operational keys, installs the roots, deletes the
  request, then erases its ceremony entry. Retrying can finish any incomplete
  step. Committed approvals retain their ciphertext and responder secret for
  seven days after first verified observation, unless the recipient is revoked
  or this device unenrolls. A same-epoch retry returns the same blob; a retry
  after rotation re-seals only if the approver has the required keys. Boot and
  the approval timer retire expired intents; boot also removes unreferenced
  ceremony entries.
- **Recovery copy and move-over.** Cloud enable seals an `ENGW` format-2
  copy (`wrapper.rs`, `PUT/GET /wrapper/:locator`) containing every committed
  backup key and the recovery signing seed. The local vault derives a 32-byte
  sealing key for `engram/recovery-copy/v1`; Engram holds it only in memory.
  The authenticated frame carries the public recovery key id and wrapper epoch.
  A copied legacy format-1 wrapper still opens with its old code. To move it
  over, wait until each roster computer reports control reader 2 and approve
  `engram.recovery_move`. The signed `RecoveryRenew` names a new authority,
  locator and ciphertext hash at the same epoch. The Worker verifies the stored
  format-2 copy against the record before committing it and deleting and
  refunding the old copy. The backup keys, epoch and roster do not change.
  Replaying a verified change refreshes the cached copy; status does not show a stale key id
  while the copy at the verified locator is unavailable. At the start-up and
  daily checks, only the computer whose vault key changed from the matching key
  renews without approval; other computers ask the person to import that key.
  A format-2 cloud enrollment warns when the last completed check found no recovery key in this computer's vault.
- **Recovery on a new computer.** `engram.recover` takes `accountId`,
  `accountJwt` and an unpadded base64url `derivedKey`, or the old `recoveryCode`
  for an unmoved account. It opens the chain-named copy before changing local
  state, then appends `RECOVERY_RESET` through `/recovery` under the account JWT
  and `ROSTER_REKEY` through `/roster` under the bootstrap device's token. A
  reset needs two free history slots. Only after installing the fresh
  operational key does the call return `complete: true`. Before the rekey it
  reads the account generation from sealed sync at the verified head rather
  than assuming the account hasn't been wiped. It records the exact
  signed records and a per-attempt public nonce, not the derived key, to reconcile
  a lost reply without giving two computers the same key. If a rollback to 0.1.3
  interrupts a nonce-bearing reset before its rekey, update again and retry the
  same recovery to finish it. Restore is
  blocked while the rekey is pending. If another computer rotates keys during
  recovery, recovery stops with `recovery_epoch_advanced`; add this computer
  through normal enrollment instead. On a computer that is enrolled in the same
  account it goes on in three cases. If the vault lost the keys, or if the
  account no longer lists the device, it replaces the enrollment as below. The
  second needs a fresh `device_not_enrolled` for the device's own signed
  request, and a history that shows the removal or has another keyset; opening
  the current copy is the proof that a person's approval is for a join. If the
  enrollment lacks a committed backup key, because the only computers with the
  new keys are lost, it makes the same checks as a key refresh ("Changed keys"
  below), takes the missing keys from the recovery copy, and appends nothing.
  The vault caller then uses `restore.run` with `privateTarget: true` and
  selected vault entries. Engram pins the empty, daemon-owned 0700 target
  directory by descriptor and verifies the files before reporting success.
- **Revoke.** `engram.revoke` removes a device and rotates the keyset; the new
  BMK and recovery secret are derived from a journalled non-secret input and
  the device signing secret in the vault. The daemon journals the signed
  revoke before sending it, then reconciles exact record bytes against the
  verified chain. A retry re-signs at a moved head if the target is still active,
  clears a superseded revoke as `already_revoked`, or keeps the journal when
  the outcome is unknown. New revokes check capacity before journalling; a
  journalled revoke refused in a capacity race remains blocked and visible in
  health. Only an unfinished, non-declined local revoke uses the rotation reserve.
  If the rotation doesn't get through, the chain itself says so: a revoke without
  the "keys stay" reason and without a later `KEY_ROTATE`. Each device notes in
  its keystore state when it first saw that. The device with the journal resumes
  by itself; after 24 hours any other one with all BMKs and the recovery key of
  the current wrapper rotates with a journal for the same revoke record.
  Before appending the revoke, the daemon uploads the next epoch's recovery
  wrapper; a full wrapper table refuses the revoke as `recovery_copy_limit`
  with nothing appended. Rotation's own upload of the same bytes is then a
  retry. Rotation seals format 2, including when a vault key is present and
  the account has not yet moved. Only the unmoved no-vault-key fallback still
  seals format 1 and returns a replacement legacy code. When `KEY_ROTATE`
  commits, the Worker deletes wrappers no current record names and refunds
  their bytes (clamped at zero, mismatches logged). A computer that loses a
  key-change race asks another one for the new keys. The upload is signed by the worker
  token's active roster device, binding its
  account, locator, ciphertext hash and next key epoch. A byte-identical
  retry at the same locator is allowed. Before genesis, the standalone
  attestation authorizes an unsigned PUT only for its own account, locator
  and ciphertext hash. If both bootstrap slots are occupied, an attestation-only
  PUT replaces the oldest copy and durably queues its R2 deletion. Account-JWT
  bootstrap PUTs keep requiring that attestation and refuse at the same cap.
  Once the account has a control head, any unsigned PUT is refused with
  `403 wrapper_signature_required`, including a byte-identical repeat.
- **Out-of-date keys.** Rotation, revoke, approval and capture sealing refuse
  `keys_out_of_date` if the vault lacks any committed BMK, using the last
  verified roster for offline capture. Publication syncs and checks before
  uploading anything; only a known missing genesis allows bootstrap. A local
  interrupted rotation can finish installing its committed BMK from its own
  journal. Any other device gets the key from another computer of the account.
- **Changed keys.** A device that is on the roster but lacks a committed BMK asks
  its paired computers with `engram.join_request {request, refreshBlob}`
  (`engram-core/src/enrollment/refresh.rs`): at once, after each start, and
  otherwise at most every five minutes per computer, as long as one is connected.
  The request is signed with its device key and carries a one-time X25519 key. No
  person is asked: one approved the device before, and the roster says that
  nobody took that back. The asked computer syncs the chain first, so a stale one
  or one without the cloud hands over nothing. It answers only a key that is
  active on that chain and that it isn't removing itself, with every committed
  BMK, sealed as in an enrollment and signed. The device checks the signature, the
  answering key and itself against the chain in the answer, that this chain
  continues its own, and every BMK against its commitment. Then it adds the
  missing BMKs to the vault and changes nothing else. Neither side stores
  anything about the request; the one-time key stays in memory.
- **A computer that fell out.** A device that the account no longer lists, or
  whose vault lost the keys, gets a new device key and joins like a new computer
  (`enrollment/replace.rs`, `keystore/replacement.rs`). The cloud's word that a
  device was removed is enough to offer this to the person, but not to replace
  the old enrollment. That needs proof: the approver's chain continues the
  device's own and no longer lists its key, or the vault itself has answered for
  a minute that it has no keys. A chain of the same account with another keyset
  passes, too, but only in the answer to such a join: the backups were deleted
  and started again, so no chain can continue the old one. The old backup keys
  then go into `earlier-keys` (below). The new state is written as
  `keystore.replacing.json` while its keys wait in the vault's ceremony item.
  That file is the note: from then on the device counts as not enrolled, the
  store forgets the old account's rows, the keys go into the vault, the old
  state moves to `keystore.replaced.json`, and the note becomes `keystore.json`.
  Every start goes on from the note. The cloud counts the session containers it
  had open as the old identity's until that device lease ends, at most five
  minutes after its last renewal. The device asks for its conversations under
  the new identity, except for those that another device has taken over. While
  another device, or the old identity, holds one, it asks again after 30 seconds
  and then less and less often, up to every five minutes. After lost keys the
  new device signs the removal of its old roster entry itself, but only after
  it found the entry unused on 30 days: a device set up from a
  copy of another one's disk, without its keychain, also has a state file
  without keys, and the other one goes on under that entry, maybe after a
  holiday. The note about the old entry says which backup was its newest at the
  replacement and on how many days the daily check found nobody. The days are
  those of the cloud's clock, and one on which this device didn't look or got no
  answer doesn't count. A newer backup, or a session lease that the old entry
  renewed or gave back since, means that the entry belongs to somebody else and
  stays for good. The time of that contact comes with a read of the roster that asks
  for it (`GET /roster?contact=<device id>`). A Worker that can't tell yet gives no
  answer, so the entry stays until it can. The reason
  in that record says that the backup keys stay as they are, so no other
  computer rotates them. The new state file remembers the old entry until it is
  off the roster.
- **A database that was replaced.** An undone update puts an earlier `store.db`
  back if the update changed `RELEASE_STORE_FORMAT`, and a damaged one is replaced
  by an empty one. Then the ledger doesn't
  know the generations published since. A signature can't show that they are this
  device's own, because the copy of a disk holds the same key. So
  `newest-backup.json` in the data directory (`publication/newest_backup.rs`)
  holds the account, the device and the whole ledger row of the newest published
  generation, and no secrets. It is written when the cloud confirmed the
  publication, before the ledger says so. Boot recovery reads it before it
  reclaims unindexed staging, which would delete the journal of that generation.
  An older program that runs in between does delete it, and entries to carry
  forward then come from the cloud. If account and device are the enrolled ones and the
  ledger's newest published number is lower, one transaction retires the waiting
  generations up to that number and inserts the row as published. A waiting full
  generation with a lower number stays if the published one is partial. If this very
  generation waits, it stays, and the next publication finds it in the cloud. No
  comparison with the cloud changes. Everything that clears the ledger on purpose
  deletes the file first: a backup wipe from any device, a deletion for lack of
  credit, unenroll, a replaced enrollment and one that is set aside. A purge
  keeps the ledger and the file. An older program ignores the file, also when it
  clears the ledger. So the file names the newest wipe and the newest deletion for
  lack of credit that the device had dealt with (`cloud_wipe.settled` in the state
  file, `adopted_credit_wipe_at_ms` in the store). If either is later at the start,
  boot recovery deletes the file and doesn't use it. A computer can also deal with a
  wipe only after a backup from after it was uploaded. The cloud still has that
  backup then, so its file gets the position of the wipe, too.
  The other way round, the earlier `store.db` can be from before a wipe, and the
  file from after it. Generation numbers start again at 1 after a wipe, so nothing
  can be told from them. The database therefore keeps the newest wipe before its
  newest uploaded generation (`backups_after_wipe`). If the file names a later one,
  or a later deletion for lack of credit, the same transaction removes the uploaded
  generations from the ledger before it adds the new one. Waiting ones stay. The
  wipe then counts as not dealt with again, so the conversations are compared with
  the cloud and those whose copy is gone are uploaded once more. A
  `store.db` that no version with this column has published from doesn't say when
  it is from, and keeps its list. If its newest number is higher than the one in the
  file, the next backup stops as below, and the same way out helps. If it is lower,
  backups from after the wipe with a number that the old list also has can be
  restored only on another computer.
- **Two computers with one entry.** After a copied disk, or a data directory put
  back from a copy, two devices hold one device key, and publication stops the one
  whose head the other has passed (`cloud_equivocation_detected`). No other
  device can tell the two apart, so the stopped one adds itself: the daemon asks
  the person at that computer first (`backup_enable/own_entry.rs`) and says how
  many backups that wait for their upload the change deletes. Then the
  device runs the join's ceremony with itself as approver. The shared key signs
  a `ROSTER_ADD` for a new key, and the replacement above installs it. The
  shared entry, its key and its head stay with the other device. Both have the
  same conversations, so this one asks by itself only for those with records
  that aren't uploaded yet, and for any other when somebody writes to it here.
  Otherwise it would hold idle ones for half an hour, and the other device
  couldn't write to them. The shared key still works, so in the step that writes
  the note the device releases the containers and the device lease it holds with
  it. Then either device can go on with those conversations at once.
- **An account that is gone.** Once the account was deleted, the old enrollment
  is worth nothing, and nobody takes it away. A device knows that from its own
  purge, or from the cloud's answer to its sign-in: `403 account_deleted` or
  `404 account not found`, and no other one. A device whose vault lost the keys
  can't sign in; it asks for a sync challenge with its public key alone, and
  only those two answers count, which the cloud gives before it looks at the
  key. That answer is kept in memory only (`enrollment/membership.rs`). As long
  as it stands, the enrollment reads as purged everywhere, conversations are
  written locally, the schedule makes no backups, and only a look, at most every
  five minutes, asks the cloud again. Setup treats the device as one without an
  enrollment. `engram.backup_enable` after the person's yes, and
  `engram.backup_join` before its request, ask the cloud once more and set the
  old enrollment aside (`enrollment/account_gone.rs`): its backup keys go into
  the vault item `earlier-keys`, the store forgets the account's rows except the
  running setup request, and the erasure of unenroll follows. Its marker says
  that nobody has to call unenroll to finish it. The attestation of a new
  account is saved after that, so a draft with one never lies beside an older
  enrollment, and one without was never sent.
- **A computer that left the account.** Engram reads `callosum.computers_read`
  at startup and when it checks every five minutes for computers removed from
  the account. An explicit `self.account_id` matching the backup's account means
  it belongs there. A different `self.account_id`, or `self.left_account_id`
  matching the backup's account with no current account, means it left. Missing
  information changes nothing. The verdict is held in memory; uploads give the
  first read at most one minute. After a departure, Engram uses the same local-only
  paths as for a deleted account, stops uploads as at a pause, and stops renewing
  the device lease. It reports `account_changed` rather than saying the account
  was deleted. Connected Devices, not the backup cloud, must confirm the
  departure before the old setup is set aside. Returning to the backup account
  clears the verdict and resumes backup, subject to the backup's own roster.
- **Earlier keys.** The vault item `earlier-keys` (`keystore/earlier_keys.rs`)
  holds the backup keys of enrollments that were set aside, or replaced by one
  with another keyset, each with its account and keyset id. A new enrollment
  that finds keys in the vault without a state file keeps them there as well. If
  it can't read them, setup, join and recovery refuse before a person confirms or
  the account changes. A computer that fell out needs `earlier-keys` only if the
  account's history has another keyset. A recovery knows that before it changes
  anything, a join only from the approver's answer. They open archive files and
  nothing else. A file names the account and the epoch, not the keyset, so the
  reader tries the current keys first and then every earlier set of that account.
  The device keys aren't kept. Only an unenroll after a purge, or of an account
  that is gone, erases the item.
- **Unenroll.** After its purge check, the daemon writes an erasure marker,
  deletes the ceremony and operational vault items, unlinks the state file,
  then removes the marker. While the marker remains, startup loads no keys
  and enrollment refuses `keys_not_erased`. Repeating unenroll under the
  lifecycle lock finishes erasure without loading or recreating keys. The rows
  of finished restores stay, so that the copies of the files they replaced
  still expire. A computer that takes a new place in the same account also
  keeps its pause.

## Metering

The account object buffers usage per hour (`usage_rows.rs`) and drains it to
the account service's usage ledger over the `USAGE_INGEST` service binding,
including the four product meters (`ENGRAM_PRODUCT_METERS=1`). The edge posts
pinned read egress to the account object's `/meter` route; unpinned object GETs
make no meter request and their request counts come from Cloudflare analytics.
Independently, an hourly `engram-account-state/v1` snapshot goes through `USAGE_INGEST.accountState`
when `ENGRAM_ACCOUNT_STATE=1`; its refusals never share or gate usage delivery
(`account_state.rs`, `engram-worker/METERING.md`).

## Credit

With `ENGRAM_CREDIT=1` (off by default), the account object keeps the newest
credit state from the account service. Out-of-credit prepaid accounts can read
and restore but receive no new upload permissions. At the end of the grace
period the Worker confirms the same exhausted episode with the account service
and runs the backup wipe, retaining enrollment and recovery data.

## Code map

Paths are relative to each crate's `src/` (core, module, worker).

| Area | Owner |
|---|---|
| Envelope, key derivation, type caps, edge limit | core `envelope.rs` |
| Manifest root, index pieces, packer, `load_entries` | core `commit.rs`, `commit/pieced.rs` |
| Control chain and roster; signed requests | core `control.rs`, `signed_req.rs` |
| Genesis, recovery wrapper, enrollment | core `account.rs`, `wrapper.rs`, `enrollment.rs` |
| Catalogs, capture passes, staging, dedup | core `catalog.rs`, `staging.rs`, `staging_journal.rs`, `chunker.rs`, `dedup.rs`, `filetree_pack.rs` |
| Database capture, free-page zeroing, table exclusion | core `capture_db.rs`, `page_exclude.rs` |
| Object cap accounting; repo includes | core `reference_budget.rs`; `repo_backup.rs` |
| Restore engine | core `restore.rs`, `restore_fs.rs`, `native_paths.rs` |
| Publish wire types, claims, receipts | core `client_ops.rs`, `cloud/v3/publish_wire.rs`, `cloud/v3/publication.rs`, `cloud/v3/claim.rs` |
| Shared account row model, effects, `MemRows` | core `cloud/rows.rs` |
| V3 decisions, store trait, sets, closures | core `cloud/v3/decide.rs`, `cloud/v3/store.rs`, `cloud/v3/idset.rs`, `cloud/v3/genset.rs`, `cloud/v3/closure.rs` |
| Sync, device auth, worker tokens | core `cloud/sync.rs`, `cloud/gateway.rs`, `worker_token.rs`, `jwt.rs` |
| Session wire, tokens, session formats | core `cloud/v3/session_wire.rs`, `cloud/token.rs`, `commit/session_v2.rs`, `session_index.rs` |
| Encrypted cut envelopes and canonical cut items | core `agent_sync.rs`, `cut.rs` |
| Local store, migrations, session retention | `engram-store/src/lib.rs`, `retention.rs` |
| Daemon, management ops, scheduler, health | module `main.rs`, `config.rs`, `signals.rs` |
| Fleet discovery, repos, object-cap skips | module `fleet.rs`, `repos.rs`, `repo_budget.rs` |
| Log, doctor checks, public report manifest | module `logging.rs`, `doctor/`, `doctor-manifest.json`; store `log_limit.rs` |
| Operator confirmation | module `operator_confirm.rs`, `approval.rs` |
| Cloud client, publish driver | module `cloud.rs` |
| Session writer, lease driver, door, cuts | module `session/`, `session_door.rs`, `cut_ops.rs` |
| Hub agent moves | module `cut_ops.rs`, `hub_cut_jobs/`, `hub_objects.rs` |
| Retired agent-sync data removal | module `startup/mod.rs`, worker `v3/retired_agent_sync.rs` |
| Export, keystore | module `export.rs`, `keystore.rs` |
| Edge routing, credentials, size caps | worker `lib.rs`, `auth.rs` |
| Object and wrapper PUT/GET | worker `objects.rs`, `wrapper_routes.rs`, `wrapper_row_routes.rs` |
| Account DO, shared account routes and rows | worker `account_do.rs`, `routes_v2.rs`, `*_routes.rs`, `rows_sql.rs` |
| V3 route registry, SQL adapter, set chunks | worker `v3/routes.rs`, `v3/store.rs`, `v3/set_store.rs` |
| Publish and expired-claim settlement | worker `v3/publish.rs`, `v3/settlement.rs` |
| Retention and sweep alarms | worker `v3/retention.rs`, `v3/sweep.rs` |
| Device leases and session containers | worker `v3/leases.rs`, `v3/sessions.rs` |
| Backup wipe and account purge | worker `v3/wipe.rs`, `purge_lifecycle.rs`, `purge_rows.rs` |
| Metering, account state | worker `metering.rs`, `usage_rows.rs`, `product_usage.rs`, `account_state.rs` |

## Deeper documents

- `CLOUD_PLANE_V3.md`: the built cloud plane: sets, upload receipts, publish,
  quota, retention, sweep, device-leased sessions, PageDb and the clean start.
  Its implementation boundaries distinguish built behavior from extensions.
- `SESSION_WRITER_CONTRACT.md`: session writer, participant door, refusal
  sets and session retention formats.
- `RESTORE_CONTRACT.md`: the cross-module unit restore contract.
- [Agent moves](AGENT_MOVES.md): Engram's participant transport and the hub-cut sequence.
- `SCHEMAS.stage2.md`: management operation schemas and reply caps.
- `FILETREE_PACKING.md`: the implemented filetree packing design.
- `DESTRUCTIVE_AUTH.md`: signed lifecycle acts (implemented).
- `engram-worker/METERING.md`: usage metering and account-state snapshots.
- `CI.md`: CI workflows and gates.
