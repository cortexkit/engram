# Filetree packing

Status: implemented 2026-09-30 (design draft 3, two review rounds). On a fixture shaped like broca's tree (scaled 1/50, 313 files) the entry's closure fell from 307 objects to 40. Of broca's WAL files modified in a day, almost all were created that day (2 of 3,813 were older), so hot packs mostly hold new files that turn cold after one capture.

## Problem

A filetree entry costs one closure object per small file: `capture_filetree_candidates` (engram-core `staging.rs`) stages each file separately, and the chunker (`chunker.rs`) emits a file of at most `MIN_CHUNK` (256 KiB) as one Chunk, and usually one of at most `TARGET_CHUNK` (1 MiB) too. Every object costs a claim, Durable Object rows and R2 operations each generation, and counts against the 65,536-object generation limit.

broca's session-WAL tree, measured 2026-09-30 after its first 7-day fold: 15,655 files, 2.03 GB; 634 empty, 8,000 at most 64 KiB, 4,460 from 64 to 256 KiB (0.86 GB together with the smaller ones), 2,509 from 256 KiB to 1 MiB (1.07 GB), 52 above 1 MiB; 3,771 modified in the last 24 hours. New files arrive at 1,100-3,700 a day. It is the largest consumer of the generation limit.

## Design

### What is packed

Regular files of 1 byte to `PACK_MEMBER_MAX` = 1 MiB in a Filetree entry. With a 256 KiB cutoff broca's 2,509 medium files would stay one object each (~3,500 objects instead of ~2,700), so the cutoff is `TARGET_CHUNK`. Files above it keep content-defined chunking unchanged. A zero-byte file keeps its current representation (an item with no data refs).

### Pack objects

A pack is a sealed object holding the concatenated plaintext of its members, Zstd-compressed, sealed as `ObjectType::Slab`: the same type, key derivation, size buckets and digest-over-plaintext as page-db slabs (`seal_slab` loses its `capture-db` feature gate). Slab is effectively required, not only convenient: `DataRef::Slice` carries no object type, `visit_refs` and `restore::data_ref_parts` map every Slice to Slab, and the type is bound into the AEAD key, so a separate Pack type would be a manifest format change. The review found nothing that treats Slab as page-db: every page-db check keys on the item (`is_db`, `ItemKind::Db`), and session tails already use Slab under their own provenance.

**Packing rule.** Members are appended in a deterministic order, one packing stream per temperature class (below); a pack is closed as soon as its plaintext reaches `PACK_TARGET` = 1 MiB. So every closed pack holds at least `PACK_TARGET` and at most `PACK_TARGET + PACK_MEMBER_MAX` = 2 MiB (under the 4 MiB raw cap), and only the last pack of each stream can be smaller. A member never spans two packs. The packs a class occupies are therefore at most `floor(S_class / PACK_TARGET) + 1` when the class is non-empty, and every projection below sums that over the non-empty classes.

**Ownership.** A pack belongs to one entry. All its members are that entry's files, sealed by one capture. Reuse is scoped so this stays true (below).

**Hot and cold packs.** A member whose file was modified within the capture cadence (24 hours; captures run daily and no event triggers one, so this is a time window, not a change detector) goes into a hot pack; the others go into cold packs. Actively appended files (broca's live sessions) are then rewritten into packs with each other and die together, instead of leaving one dead member in each cold pack every capture.

### Manifest

A packed file is an item whose data is exactly one `DataRef::Slice { slab: pack, offset, len }` with `len == raw_len`; the item keeps the file's own `digest`. Restore verifies each item's streamed digest end to end, so a wrong offset or length fails that item and the restore does not commit.

`journal_to_entries` (engram-core `publish.rs`) emits a Slice only when `staged.is_db` and otherwise a `Whole` ref, applying `dedup.to_objref` to it. As shipped, a pack member would publish as `Whole{pack}`, pass `validate_reference_inventory` (it compares ids only), and fail AEAD at restore: a generation that publishes cleanly and never restores. Routing becomes three-way:
- a reference with a slice becomes a `Slice`, with no dedup substitution;
- an `is_db` item's `Whole` refs (page-map tips) keep today's behaviour exactly;
- any other `Whole` ref gets `to_objref` substitution only when its `object_type` is `Chunk`, mirroring `publication_closure`, so the manifest and the closure always name the same ids (`build_publication` would otherwise panic).
A slice ref's `key_epoch` follows the same rule as a Whole ref's today: the current epoch when the pack was sealed by this capture, the pack's recorded epoch when it is reused. A test must restore a packed file after publish.

A reused pack reaches the closure already resolved: its `ChunkRef` carries the remote object id, `wire_len` and `wire_b3` and `staged_locally = false`, so it is pinned, not uploaded (`publication_closure` substitutes only Chunk-typed refs).

### Reuse of unchanged files

The dedup map gets a separate filetree-member namespace. It is not a new kind of `MapSlice`: `MapSlice` documents that it exists only after `validate_slab` ran on the bytes, and `carry_forward_head_slabs` relies on that. A member row is keyed by (entry id, the file's plaintext digest) and holds the pack's full `ObjRef` plus `offset` and `len`. It is never persisted: it is derived from the head this capture builds on at the start of each capture. For a cloud-enrolled device that is the published head, and when it cannot be read (`DedupRebuildOutcome::Unreadable`) there is no member reuse and every small file is packed afresh. For a local-only device (no cloud quota) it is the newest local generation, the one the new generation chains from, and each pack must also be present in local staging with its expected wire length, since no server will refuse a missing object. A cloud-enrolled device never warms from local staging. It is built only by a new warm path over that head's manifest, for the entry's own items, and a row is inserted only when:
- the item's data is exactly one Slice;
- `len == item.raw_len`;
- `offset + len <= pack raw_len`;
- the pack is one of this entry's packs in the parent head.

During capture, a file up to `PACK_MEMBER_MAX` looks up only member rows for its own entry. It ignores whole rows, so the first capture after the change packs every small file (a one-time rewrite, ~2 GB for broca) and static trees convert too. A pack selected for repack in this capture is excluded from every lookup.

Liveness: the member rows come only from the published head, and ClaimBatch refuses reuse of an object that is not exactly Live. The client answers that refusal by evicting the object id and re-planning (the existing bounded self-heal in `evict_dedup_object_ids`, engram-module `main.rs`). That function purges only the chunk rows today; it must also purge every member row naming the evicted pack. On the re-plan those files are new members and are re-read from local files and sealed into new packs, so a refused pack never needs its old bytes. A binding that is live but wrong (an in-bounds range that does not hash to the item digest) is caught by `backup.verify` and at restore (below), never by publish, which makes the verify change load-bearing.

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
- A file that disappears between the passes is left out of the generation, as if the walk had not seen it, rather than failing the capture: broca's fold deletes files while captures run. A test covers it.

### Cap escalation

Only the pack part of a filetree entry is budgeted; its large-file chunks are charged exactly, because a stat walk cannot prove a large file unchanged (a manifest item carries no mtime, and a same-size rewrite re-chunks differently), and a worst-case bound (`ceil(size / MIN_CHUNK)`, up to 4x the usual count) could refuse a fleet that captures today. Today `PageDbClosureBudget` (engram-core `reference_budget.rs`) assumes every non-page-db entry is captured first and charged as fixed closure; the Filetree arm never calls `closure_cap` or `record_closure`; the budget trait and the page-db preflight sit behind the `capture-db` feature; and `main.rs` orders captures as `CapturePass::ExceptPageDb` then `PageDbOnly`. New order and wiring:
1. Unbudgeted entries (whole-db, excluded, skipped), charged exactly.
2. A pre-scan of every filetree entry (a stat walk plus the parent head) gives each its pack reserve `C`. Page-db reserves come from the existing preflight.
3. Filetree entries are captured next. Each gets a pack share from the spare after every other budgeted entry's reserve, extends its repack selection past under-half packs until its packs fit that share, and records its actual distinct closure (packs plus exact large-file chunks).
4. Page-db entries are captured last against what remains, as today.

The reserves are conservative, not mathematical minima, so a refusal means no consolidation within those reserves fits, not that none could. A refusal in step 3 or 4 happens after the earlier steps have staged. The promise is that no generation is sealed over the limit (every entry checks its actual count after sealing, as page-db does now), not that nothing is ever staged.

### Verify and restore

- `plan_entry_verification` collapses all ranges on one object into one `VerifyObject::Data` with the first item's path. It must carry, per range, the item path, digest and length. `verify_object` hashes a range and compares it with the item digest only when the item's data is exactly that one ref and `len == raw_len` (a multi-chunk item's range digest is not its item digest). A failure names the member's own path.
- Restore groups the items being materialised by pack: fetch a pack once, write its members, drop it. Today each member would fetch, decrypt and hash the whole pack (about 7-8x the download for broca). A fetch-once cache of every pack would hold the tree's whole plaintext (~2 GB for broca); a bounded cache of a few packs serves the paths that cannot group. Grouping keeps every per-item check: path validation, the duplicate-destination check and the streamed digest check.

### Tooling

`examples/entry_churn.rs` treats a Slice as meaning page-db and pools slice lengths as page runs. It must key on `ItemKind::Db`.

### Deployment

Pre-release: a clean switch, no dual path. The first capture after the change packs every small file of every filetree entry. Old generations' small files stay whole Chunks and still restore.

## Proof

- Publish and restore byte-exact a tree of small, medium, large and empty files, in both temperature classes. The closure object count drops as predicted.
- A publish whose head has a page-db entry and a packed filetree entry does not panic and restores both (guards the three-way routing).
- Mutation: route `journal_to_entries` on `is_db` again; the restore must fail.
- A second capture with a few files changed reuses every unchanged member and packs only changed and new files; each changed file lands in a hot pack.
- Reuse scoping. Each case is a named test, with a mutation that drops its filter:
  - a byte-identical file in another entry is not bound to this entry's pack;
  - a pack selected for repack is not reused;
  - a row whose `len != raw_len` or whose pack is not in the parent head is not inserted.
- Repack: churn until packs exceed 2C; the capture repacks under-half packs, restores byte-exact, and the count converges. Mutation: disable the rule; the count grows.
- Escalation: a filetree entry pressed by a lowered generation limit consolidates within its share and restores. A fleet whose minima cannot fit is refused before staging.
- Verify detects an in-bounds wrong member range in a valid pack. Mutation: drop the member digest check; the test reddens.
- A restore of a large packed tree fetches each pack once.
- The pack count stays within `C` (per-class sum) after full consolidation, including a capture with both classes non-empty.
- A refused pinned pack is evicted from the member rows and its files are re-packed on the re-plan. Mutation: skip the member-row purge; the re-plan re-pins the refused pack and the test reddens.
- A file appended between the passes is captured with its pass-2 bytes and restores byte-exact. A file that grew past `PACK_MEMBER_MAX` between the passes is chunked. A file deleted between the passes is left out without failing the capture.

## Open questions

Open after round 2, for the implementation to check:
- whether a new page-db tip can share a plaintext digest with the head tip (the three-way routing is safe either way; this only decides whether the old code could have panicked);
- whether restore removes a partially written destination file after an item's digest check fails;
- broca's session lifetime against the daily cadence, which decides how much hot/cold segregation saves; measure it on the live tree before and after.

## Draft 1 review findings addressed

- Blocker: `journal_to_entries` routes on `is_db`, so a pack member would publish as a Whole ref and never restore. It now routes on the reference's slice, with a restore test and a mutation.
- The dedup-map slice row carries a page-db-only write-path invariant and a global, first-writer-wins keyspace. Member rows now use a separate namespace, entry-scoped, vouched at warm time against the parent head, and exclude packs selected for repack.
- Self-contradiction: accepting whole rows would pack nothing. Small files now ignore whole rows.
- `C = ceil(live / PACK_TARGET)` was a lower bound the non-spanning packer cannot reach. It is now close-at-target packing with `C = floor(S / PACK_TARGET) + 1` over all post-capture small-file bytes.
- The 2C rule guarantees progress, not a post-capture 2C state. Stated so, with escalation as the hard bound.
- Budget integration needed a pre-scan, bounds on large-file chunks and a new capture order. Specified.
- The verify plan loses per-range item digests. Specified.
- An unbounded restore cache. Restore now groups by pack.
- Repack source: local files, two passes.
- `entry_churn` tooling.
- Hot/cold segregation for actively appended files.
- The 256 KiB cutoff left broca's medium files unpacked. Raised to 1 MiB.

## Draft 2 review findings addressed

- Blocker: hot/cold segregation means two packing streams with two short tails, so `floor(S/PACK_TARGET)+1` under-reserved one pack per entry. `C` is now summed per class, and the 2C selection counts new packs per class.
- The self-heal (`evict_dedup_object_ids`) purges only chunk rows, so a refused pack stayed in the member rows and was re-pinned on every re-plan. It now purges member rows too, and the evicted files are re-packed from local files.
- Two-pass capture must take every sealed item's digest, length and size class from the sealing read; pass 2 re-classifies size; a file deleted between passes is left out, not fatal.
- Routing on the slice alone sent page-map tips into the substitution arm, which `build_publication` would panic on. Routing is three-way, substitution is gated on `Chunk`, and the slice `key_epoch` rule is stated.
- The large-file bound from a stat walk was unsound (no mtime in the manifest). Large-file chunks are now charged exactly, with filetrees captured before page-db; only packs are budgeted.
- Budget wiring: the capture-pass partition, the feature gate and the post-seal count check are named, and the refusal promise is restated honestly.
- Verify compares a range with the item digest only for single-ref items, and names the member's path.
- Restore grouping keeps every per-item check.
- Member rows are never persisted; with an unreadable head there is no reuse.
