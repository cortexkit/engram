# Filetree packing

Status: design draft 2, not implemented. Written 2026-09-30. Follows `OBJECT_BUDGET.md` (option C) and `DECLARATION_PAGING.md`. Draft 1 was reviewed by Athena the same day; its findings are folded in and listed at the end.

## Problem

A filetree entry costs one closure object per small file: `capture_filetree_candidates` (engram-core `staging.rs`) stages each file separately, and the chunker (`chunker.rs`) emits a file of at most `MIN_CHUNK` (256 KiB) as one Chunk, and usually one of at most `TARGET_CHUNK` (1 MiB) too. Every object costs a claim, Durable Object rows and R2 operations each generation, and counts against the 65,536-object generation limit.

broca's session-WAL tree, measured 2026-09-30 after its first 7-day fold: 15,655 files, 2.03 GB; 634 empty, 8,000 at most 64 KiB, 4,460 from 64 to 256 KiB (0.86 GB together with the smaller ones), 2,509 from 256 KiB to 1 MiB (1.07 GB), 52 above 1 MiB; 3,771 modified in the last 24 hours. New files arrive at 1,100-3,700 a day. It is the largest consumer of the generation limit.

## Design

### What is packed

Regular files of 1 byte to `PACK_MEMBER_MAX` = 1 MiB in a Filetree entry. With a 256 KiB cutoff broca's 2,509 medium files would stay one object each (~3,500 objects instead of ~2,700), so the cutoff is `TARGET_CHUNK`. Files above it keep content-defined chunking unchanged. A zero-byte file keeps its current representation (an item with no data refs).

### Pack objects

A pack is a sealed object holding the concatenated plaintext of its members, Zstd-compressed, sealed as `ObjectType::Slab`: the same type, key derivation, size buckets and digest-over-plaintext as page-db slabs (`seal_slab` loses its `capture-db` feature gate). Slab is effectively required, not only convenient: `DataRef::Slice` carries no object type, `visit_refs` and `restore::data_ref_parts` map every Slice to Slab, and the type is bound into the AEAD key, so a separate Pack type would be a manifest format change. The review found nothing that treats Slab as page-db: every page-db check keys on the item (`is_db`, `ItemKind::Db`), and session tails already use Slab under their own provenance.

**Packing rule.** Members are appended in a deterministic order; a pack is closed as soon as its plaintext reaches `PACK_TARGET` = 1 MiB. So every closed pack holds at least `PACK_TARGET` and at most `PACK_TARGET + PACK_MEMBER_MAX` = 2 MiB (under the 4 MiB raw cap), and only the last pack of a capture can be smaller. A member never spans two packs. The number of packs a set of members occupies is therefore at most `floor(bytes / PACK_TARGET) + 1`, which is what every projection below uses.

**Ownership.** A pack belongs to one entry. All its members are that entry's files, sealed by one capture. Reuse is scoped so this stays true (below).

**Hot and cold packs.** A member whose file was modified within the capture cadence (24 hours) goes into a hot pack; the others go into cold packs. Actively appended files (broca's live sessions) are then rewritten into packs with each other and die together, instead of leaving one dead member in each cold pack every capture.

### Manifest

A packed file is an item whose data is exactly one `DataRef::Slice { slab: pack, offset, len }` with `len == raw_len`; the item keeps the file's own `digest`. Restore already verifies each item's streamed digest end to end, so a wrong offset or length never installs a byte.

`journal_to_entries` (engram-core `publish.rs`) emits a Slice only when `staged.is_db` and otherwise a `Whole` ref, applying `dedup.to_objref` to it. As shipped, a pack member would publish as `Whole{pack}`, pass `validate_reference_inventory` (it compares ids only), and fail AEAD at restore: a generation that publishes cleanly and never restores. **The branch must key on `reference.slice`, not `is_db`**, and the non-db `to_objref` substitution must not apply to slice refs. A test must restore a packed file after publish.

A reused pack reaches the closure already resolved: its `ChunkRef` carries the remote object id, `wire_len` and `wire_b3` and `staged_locally = false`, so it is pinned, not uploaded (`publication_closure` substitutes only Chunk-typed refs).

### Reuse of unchanged files

The dedup map gets a separate filetree-member namespace. It is not a new kind of `MapSlice`: `MapSlice` documents that it exists only after `validate_slab` ran on the bytes, and `carry_forward_head_slabs` relies on that. A member row is keyed by (entry id, the file's plaintext digest) and holds the pack's full `ObjRef` plus `offset` and `len`. It is built only by a new warm path over the parent head manifest's own entry, and a row is inserted only when:
- the item's data is exactly one Slice;
- `len == item.raw_len`;
- `offset + len <= pack raw_len`;
- the pack is one of this entry's packs in the parent head.

During capture, a file up to `PACK_MEMBER_MAX` looks up only member rows for its own entry. It ignores whole rows, so the first capture after the change packs every small file (a one-time rewrite, ~2 GB for broca) and static trees convert too. A pack selected for repack in this capture is excluded from every lookup.

Liveness is already handled: the map is rebuilt from exactly the published head, and ClaimBatch refuses reuse of an object that is not exactly Live, which the client answers by evicting the object id and re-planning (the existing bounded self-heal). A binding that is live but wrong (an in-bounds range that does not hash to the item digest) is caught at restore and by `backup.verify` (below), never by publish.

### Repack

For an entry, after this capture:
- `S` = all small-file bytes (unchanged, changed and new members);
- `C = floor(S / PACK_TARGET) + 1` (the most packs full consolidation can need);
- a head pack's live bytes are its members still referenced by unchanged files.

**The 2C rule** is a cleanup trigger with guaranteed progress, not a hard bound. When the packs the capture would keep exceed `2C`, select packs whose live bytes are under `PACK_TARGET / 2`, emptiest first, until the selection removes at least one pack more than the new packs its live members need. Over captures the count converges toward 2C. After a large shrink it converges gradually, one step per capture. **Cap escalation** enforces the hard generation limit.

**Source of moved members:** the local file, not the pack. Capture already reads and hashes every file, so a moved member is re-read, its digest re-checked against the member row (a file that changed since is simply a changed file), and sealed into a new pack. Capture therefore runs in two passes per filetree entry: a stat-and-hash pass that classifies every file (unchanged member, changed, new, large) and makes the repack selection; then a sealing pass. The hash pass reads each small file once; the sealing pass reads only files being packed.

### Cap escalation

Filetree entries join `PageDbClosureBudget` (engram-core `reference_budget.rs`) as budgeted entries. Today it assumes every non-page-db entry is captured first and charged as fixed closure, and the Filetree arm never calls `closure_cap` or `record_closure`. New order:
1. Unbudgeted entries (whole-db, excluded, skipped).
2. A pre-scan of every filetree entry: a stat walk plus the parent head, giving its minimum closure = `C` packs plus an upper bound on large-file chunks (each unchanged large file's chunk count in the head; `ceil(size / MIN_CHUNK)` for a changed or new one, since every CDC chunk but the last is at least `MIN_CHUNK`).
3. Every budgeted entry, page-db and filetree, captured against the budget. A filetree entry extends its selection past under-half packs, emptiest first, until its projected closure fits its share. Refusal before staging happens exactly when every budgeted entry's minimum together cannot fit.

The upper bound can refuse a fleet that would just fit. It can never let a generation exceed the limit, which is the direction that matters.

### Verify and restore

- `plan_entry_verification` collapses all ranges on one object into one `VerifyObject::Data` with a single item path. It must carry, per range, the item path, digest and length; `verify_object` hashes each sampled member range and compares it with the item digest.
- Restore groups the items being materialised by pack: fetch a pack once, write its members, drop it. A fetch-once cache of every pack would hold the tree's whole plaintext (~2 GB for broca). A bounded cache of a few packs serves the paths that cannot group.

### Tooling

`examples/entry_churn.rs` treats a Slice as meaning page-db and pools slice lengths as page runs. It must key on `ItemKind::Db`.

### Deployment

Pre-release: a clean switch, no dual path. The first capture after the change packs every small file of every filetree entry. Old generations' small files stay whole Chunks and still restore.

## Proof

- Publish and restore byte-exact a tree of small, medium, large and empty files. The closure object count drops as predicted.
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
- The pack count stays within `floor(S / PACK_TARGET) + 1` after full consolidation.

## Questions for review

1. Is the separate member-row namespace, with entry and parent-head scoping and warm-time vouching, sound? Can any stale, foreign or wrong binding still be reused?
2. Is the two-pass capture with repack from local files correct under concurrent modification (a file changes between the hash and seal passes)?
3. Are the escalation pre-scan bounds sound, and is the new capture order compatible with the page-db budget's existing contract?
4. Is hot/cold segregation by modification age sound, and does it keep repack cheap for broca's append-then-fold pattern?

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
