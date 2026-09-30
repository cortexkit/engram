# Filetree packing

Status: design draft 1, not implemented. Written 2026-09-30. Follows `OBJECT_BUDGET.md` (option C) and `DECLARATION_PAGING.md`.

## Problem

A filetree entry costs one closure object per file below `MIN_CHUNK` (256 KiB): `capture_filetree_candidates` (engram-core `staging.rs`) stages each file separately, and the chunker emits a file of at most `MIN_CHUNK` bytes as one Chunk. broca's session-WAL tree (15,222 files after a 7-day fold, mean ~120 KiB, creation 1,100-3,700 files a day) is the largest consumer of the 65,536-object generation limit, and every object also costs a claim, a Durable Object row set and R2 operations each generation. Object count should follow bytes, not file count.

## Design

### What is packed

Regular files of 1 byte to `PACK_MEMBER_MAX` = `MIN_CHUNK` (256 KiB) in a Filetree entry. Larger files keep content-defined chunking unchanged. A zero-byte file keeps its current representation (an item with no chunks).

### Pack objects

A pack is a sealed object holding the concatenated plaintext of its members, Zstd-compressed, sealed as `ObjectType::Slab` (the same type, key derivation, size buckets and digest-over-plaintext as page-db slabs; `seal_slab` loses its `capture-db` feature gate). Target plaintext `PACK_TARGET` = 1 MiB, never above the 4 MiB raw cap; a member never spans two packs. A pack belongs to one entry and one capture (its members are one entry's files, sealed by one capture), as page-db slabs do, so per-entry support, retention and overlap stay as today.

A member is referenced by the existing `DataRef::Slice { slab, offset, len }` (engram-core `commit.rs`); the item keeps the file's own `digest` and `raw_len`. Restore already verifies each item's streamed digest end to end (`restore.rs`), so a wrong offset or length is caught before a byte is installed.

Before building on `Slab`, audit every place that treats `Slab` as meaning page-db (known: `staging.rs` page-db closure check, `publish.rs` db-item checks, the gateway's session tail-slab claims, `cloud/rows.rs`); each must key on the item or entry kind, not the object type. If that audit shows a Slab-typed pack would be mistaken for page-db state anywhere it matters, add `ObjectType::Pack` instead (enum, caps, GC, gateway allowlists, `data_ref_parts`).

### Reuse of unchanged files

The dedup map gains filetree slice rows keyed by the member's own plaintext digest: `MapSlice { pack, offset, len }` with arbitrary `len`, rebuilt from published manifests by a new warm path: for each File item whose data is one `Slice`, insert a row keyed by `item.digest`. (Today `warm_from_entries` warms only `Whole` refs and `seal_chunk` reuses only non-slice rows.) During capture, a small file whose digest has a filetree slice row (or a whole row) is referenced, not sealed. The manifest is signed and its item digests are what restore verifies, so the binding is authenticated by the manifest; `backup.verify` gains a member check (below) because reuse never re-reads the bytes.

### Repack (the same rule as page-db slabs, in bytes)

Packs accumulate dead members as files change or disappear. From the head manifest, the capture knows each head pack's members; after this capture a pack's live bytes are its members still referenced by an unchanged file. With `C = ceil(live_member_bytes / PACK_TARGET)` for the entry:
- **2C rule:** when the number of packs the capture would keep exceeds `2C`, select packs whose live bytes are under half of `PACK_TARGET`, emptiest first, and copy their live members into the new packs, until the selection removes at least one pack more than it adds.
- **Cap escalation:** filetree entries join `PageDbClosureBudget` (engram-core `reference_budget.rs`) as budgeted entries, not fixed closure: each gets a minimum closure (`C` packs plus its unpacked large-file chunks) and a share of the spare, and extends its selection past under-half packs until it fits, exactly as page-db entries do.
New and changed members of one capture are packed together, so members that change at the same time die together and repack stays cheap for append-and-fold trees like broca's.

### Verify and restore

- `backup.verify` today bounds-checks a Slice range inside a verified object but never compares it with the item digest. For a pack member it must hash the range and compare with the item's digest.
- Restore fetches a pack once per restore (a pack plaintext cache like `restore_page_db`'s slab cache), not once per member.

### Deployment

Pre-release: a clean switch. The first capture after the change packs every small file of every filetree entry (a full rewrite of those files, ~1.8 GB for broca's tree today, once); later captures reuse. No dual path for reading is needed beyond what exists: old generations' small files stay whole Chunks and still restore.

## Proof

- Capture, publish and restore byte-exact a filetree of many small files plus some large ones; the closure object count drops accordingly.
- A second capture with a few files changed reuses every unchanged member (no new pack for them) and packs the changed ones.
- Repack: after enough churn that packs exceed 2C, the capture repacks under-half packs and restores byte-exact; a mutation disabling the rule leaves the count growing.
- Escalation: a filetree entry pressed by a lowered limit consolidates to its minimum and restores.
- Verify detects a member whose range is wrong in a valid pack (a mutation on the member digest check reddens it).
- The dedup warm path rebuilds filetree slice rows from a published manifest; a mutation skipping it makes the second capture re-upload everything.

## Questions for review

1. Is reusing `ObjectType::Slab` safe, or does anything (engram-core, engram-worker) treat Slab as page-db-only in a way that would mis-handle a filetree pack?
2. Is the digest-keyed filetree slice row sound: can a stale or wrong binding (a pack retired, a manifest from another device) be reused, and what prevents it?
3. Is the 2C-in-bytes repack rule, with cap escalation, bounded and cheap for append-heavy WAL trees, and are there cases (one huge file among small ones, a tree that shrinks) where it misbehaves?
4. What else reads filetree items and assumes one Whole ref per small file (export, unit restore, status, churn tooling)?
