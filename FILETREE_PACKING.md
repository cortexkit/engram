# Filetree packing

Small files of a filetree entry are packed into shared slab objects instead of costing one closure object per file. On a 313-file session-log test fixture, the entry's closure fell from 307 objects to 40.

## Problem

A filetree entry costs one closure object per small file: `capture_filetree_candidates` (engram-core `staging.rs`) stages each file separately, and the chunker (`chunker.rs`) emits a file of at most `MIN_CHUNK` (256 KiB) as one Chunk, and usually one of at most `TARGET_CHUNK` (1 MiB) too. Every object costs a claim, Durable Object rows and R2 operations each generation, and counts against the 131,072-object generation limit.

An entry with many small files can consume a large share of the generation limit even when its byte count is modest.

## Design

### What is packed

Regular files of 1 byte to `PACK_MEMBER_MAX` = 1 MiB in a Filetree entry. The cutoff is `TARGET_CHUNK` so files between 256 KiB and 1 MiB can share a pack rather than each requiring an object. Files above it use content-defined chunking. A zero-byte file is an item with no data refs.

### Pack objects

A pack is a sealed object holding the concatenated plaintext of its members, Zstd-compressed, sealed as `ObjectType::Slab` (sealed by `seal_slab` in engram-core `staging.rs`): the same type, key derivation, size buckets and digest-over-plaintext as page-db slabs. Slab is required by the manifest format: `DataRef::Slice` carries no object type, `visit_refs` and `restore::data_ref_parts` map every Slice to Slab, and the object type is bound into the derived encryption key's HKDF info string, so a separate Pack type would be a manifest format change. Every page-db check keys on the item (`is_db`, `ItemKind::Db`), not on the Slab type, and session tails already use Slab under their own provenance.

**Packing rule.** Members are appended in a deterministic order, one packing stream per temperature class (below); a pack is closed as soon as its plaintext reaches `PACK_TARGET` = 1 MiB. So every closed pack holds at least `PACK_TARGET` and at most `PACK_TARGET + PACK_MEMBER_MAX` = 2 MiB (under the 4 MiB raw cap), and only the last pack of each stream can be smaller. A member never spans two packs. The packs a class occupies are therefore at most `floor(S_class / PACK_TARGET) + 1` when the class is non-empty, and every projection below sums that over the non-empty classes.

**Ownership.** A pack belongs to one entry. All its members are that entry's files, sealed by one capture. Reuse is scoped so this stays true (below).

**Hot and cold packs.** A member whose file was modified within the capture cadence (24 hours; captures run daily and no event triggers one, so this is a time window, not a change detector) goes into a hot pack; the others go into cold packs. Actively appended files are rewritten into packs with each other instead of leaving one obsolete member in each cold pack every capture.

### Manifest

A packed file is an item whose data is exactly one `DataRef::Slice { slab: pack, offset, len }` with `len == raw_len`; the item keeps the file's own `digest`. Restore verifies each item's streamed digest end to end, so a wrong offset or length fails that item and the restore does not commit.

`journal_to_entries` (engram-core `publish.rs`) routes references three ways, keyed on the reference and mirroring `publication_closure` so the manifest and the closure name the same object ids:
- a reference with a slice (a page-db run or a filetree pack member) becomes a `Slice` of the staged object, with no dedup substitution;
- an `is_db` item's `Whole` reference (its page-map tip) is published as staged, without dedup substitution;
- any other `Whole` reference gets dedup substitution only when its `object_type` is `Chunk`, the one type `publication_closure` substitutes.

A slice ref's `key_epoch` is the current epoch when the pack was sealed by this capture (`staged_locally = true`), and the pack's recorded epoch when it was reused. Routing a pack member on `is_db` instead would publish it as `Whole{pack}`, which fails decryption at restore because a Slab is not opened with a Chunk's key context.

A reused pack reaches the closure already resolved: its `ChunkRef` carries the remote object id, `wire_len` and `wire_b3` and `staged_locally = false`, so it is pinned, not uploaded (`publication_closure` substitutes only Chunk-typed refs).

### Reuse of unchanged files

The dedup map keeps a separate filetree-member namespace. It is not a new kind of `MapSlice`: `MapSlice` is the form of old database page rows and carries the digest of its whole slab. A member row is keyed by (entry id, the file's plaintext digest) and holds the pack's full `ObjRef` plus `offset` and `len`. It is never persisted: it is derived from the head this capture builds on at the start of each capture. For a cloud-enrolled device that is the published head, and when it cannot be read (`DedupRebuildOutcome::Unreadable`) there is no member reuse and every small file is packed afresh. For a local-only device (no cloud quota) it is the newest local generation, the one the new generation chains from, and each pack must also be present in local staging with its expected wire length, since no server will refuse a missing object. A cloud-enrolled device never warms from local staging. It is built by warming over that head's manifest, for the entry's own items, and a row is inserted only when:
- the item's data is exactly one Slice;
- `len == item.raw_len`;
- `offset + len <= pack raw_len`;
- the pack is one of this entry's packs in the parent head.

During capture, a file up to `PACK_MEMBER_MAX` looks up only member rows for its own entry. It ignores whole rows, so the first packed capture rewrites small files even in static trees. A pack selected for repack in this capture is excluded from every lookup.

Liveness: the member rows come from the parent generation's manifest, and claim admission refuses reuse of an object that is not exactly Live (`ARCHITECTURE.md` "Publish"). The client answers that refusal by evicting the object id and re-planning (`evict_dedup_object_ids`, engram-module `publication/recovery.rs`). Member rows are never persisted in the durable map, and the re-plan also records the evicted object ids as exclusions, so member rows rebuilt from the head for those packs are not reused. On the re-plan those files are re-read from local files and sealed into new packs, so a refused pack never needs its old bytes. A binding that is live but wrong (an in-bounds range that does not hash to the item digest) is caught by `backup.verify` and at restore, never by publish.

### Repack

For an entry, after this capture:
- `S` = all small-file bytes (unchanged, changed and new members);
- `C` = the sum over non-empty temperature classes of `floor(S_class / PACK_TARGET) + 1` (the most packs full consolidation can need);
- a head pack's live bytes are its members still referenced by unchanged files.

**The 2C rule** is a cleanup trigger with guaranteed progress, not a hard bound. When the packs the capture would keep exceed `2C`, select packs whose live bytes are under `PACK_TARGET / 2`, emptiest first, until the selection removes at least one pack more than the new packs its live members need, counting those new packs per class with the same bound (two under-half packs of different classes do not become one). Over captures the count converges toward 2C. After a large shrink it converges gradually, one step per capture. **Cap escalation** enforces the hard generation limit.

**Source of moved members:** the local file, not the pack. Capture runs in two passes per filetree entry:
1. A stat-and-hash pass classifies every file (unchanged member, changed, new, large) and makes the repack selection.
2. A sealing pass reads the files being packed (changed, new and moved members) and the large files.

The rules that keep the two passes consistent:
- **Every item that is sealed takes its digest, length and size class from the sealing pass's own read of the bytes it seals**, exactly as `stage_stream_inner` hashes what it chunks today. A file that changed between the passes is captured as its pass-2 bytes; recording pass-1 metadata for it would publish a digest its packed bytes do not match, which fails only at restore.
- Pass 2 re-classifies size: a file that grew past `PACK_MEMBER_MAX` is chunked, never packed, so a pack can never exceed its bound; a file that shrank to zero becomes an empty item.
- An unchanged member that is reused is not re-read. It is captured as of the hash pass, whose digest matched the member row, so it is consistent, merely a little older (the same per-file skew a one-pass capture has, over a longer window).
- A file that disappears between the passes is left out of the generation, as if the walk had not seen it. A writer can legitimately retire an old file while capture is running.

### Cap escalation

Only the pack part of a filetree entry is budgeted; its large-file chunks are charged exactly, because a stat walk cannot prove a large file unchanged (a manifest item carries no mtime, and a same-size rewrite re-chunks differently).

- A pre-scan of filetree entries (`filetree_pack_reserves` in engram-core `staging.rs`) gives each entry its pack reserve `C`. Page-db reserves come from the PageDb budget preflight (`PageDbClosureBudget`).
- Fleet captures walk `FLEET_CAPTURE_PASSES` (`staging.rs`, `ARCHITECTURE.md` "Capture"): unbudgeted entries, then filetree entries without `after_databases`, then PageDb entries, then `after_databases` filetrees, then folders that people fill (`filled_by_people`), which have no reserve and take what is left. Each other budgeted entry fits its share of the remaining budget (`PageDbClosureCap`): a filetree entry repacks more packs than the under-half rule selects, and a PageDb capture extends its repack selection or takes a new Base.

The reserves are conservative, not mathematical minima, so a refusal means no consolidation within those reserves fits, not that none could. The generation-wide hard limit is 131,072 closure objects (`ARCHITECTURE.md` "Capture", Object cap): repo entries that push a generation over the cap are left out largest first with `repo_over_backup_limit` skips, module entries are never left out (except for files in folders that people fill), and if module entries alone exceed the cap the capture refuses `generation_closure_over_cap`.

### Verify and restore

- `plan_entry_verification` (engram-core `restore/verification.rs`) groups ranges on the same object into one `VerifyObject::Data`. Each `VerifyRange` carries the item's path, offset and length, and carries the item's digest and length for comparison only when the item's data is exactly that one ref and its length equals `raw_len` (a multi-chunk item's range digest is not its item digest). A failure names the member's own path.
- Restore groups the items being materialised by pack: fetch a pack once, write its members, drop it. This avoids fetching, decrypting and hashing the whole pack for each member without keeping the tree's whole plaintext in a cache. A bounded cache of a few packs serves the paths that cannot group. Grouping keeps every per-item check: path validation, the duplicate-destination check and the streamed digest check.

### Tooling

`examples/entry_churn.rs` keys on `ItemKind::Db` so only a `Db` item's slices count as page runs; a non-`Db` item's slice is a filetree pack member and is counted separately.

### Deployment

No format flag selects packing: every new capture packs eligible small files of filetree entries. Older generations whose small files were stored as whole Chunks still restore.

## Proof

- Publish and restore byte-exact a tree of small, medium, large and empty files, in both temperature classes. The closure object count drops as predicted.
- A publish whose head has a page-db entry and a packed filetree entry does not panic and restores both (guards the three-way routing).
- A second capture with a few files changed reuses every unchanged member and packs only changed and new files; each changed file lands in a hot pack.
- Reuse scoping. Each case is a named test:
  - a byte-identical file in another entry is not bound to this entry's pack;
  - a pack selected for repack is not reused;
  - a row whose `len != raw_len` or whose pack is not in the parent head is not inserted.
- Repack: churn until packs exceed 2C; the capture repacks under-half packs, restores byte-exact, and the count converges.
- Escalation: a filetree entry pressed by a lowered generation limit consolidates within its share and restores. If module entries alone exceed the cap, capture refuses `generation_closure_over_cap`.
- Verify detects an in-bounds wrong member range in a valid pack.
- A restore of a large packed tree fetches each pack once.
- The pack count stays within `C` (per-class sum) after full consolidation, including a capture with both classes non-empty.
- A refused pinned pack is evicted from the member rows and its files are re-packed on the re-plan.
- A file appended between the passes is captured with its pass-2 bytes and restores byte-exact. A file that grew past `PACK_MEMBER_MAX` between the passes is chunked. A file deleted between the passes is left out without failing the capture.
