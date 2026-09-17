# Cloud Plane v2 — PageDb page maps (companion to `CLOUD_PLANE_V2.md` §5)

Draft 2 (draft 1 panel: ct_…9162b96c6918, four seats; its findings and their
folds are the changelog at the end). This section replaces the sentence "Kept unchanged: … PageDb regions"
in `CLOUD_PLANE_V2.md` §1. Region addressing is DELETED in v2; this is what
takes its place. Everything here is client-side format; the gateway sees only
objects in a closure and is unchanged except for the counts in §4 below.

## 0. Why (measured, not estimated)

Live `context.db` (4.7 GB, 1.4 M pages), read-only page hashing on the
production host, 2026-09-16:

| window | pages that changed | as data | what capture uploaded |
|---|---|---|---|
| 15 min | 2,793 (0.2%) | 10.9 MiB | 1,083 MiB (CDC chunks) |
| 1 h | 21,527 (1.5%) | 84 MiB | 2,699 MiB (1 MiB regions) |
| 12 h | 26,006 (1.9%) | 101 MiB | 3,900 MiB (CDC chunks) |

And for the same 21,527 dirty pages, how much a region capture uploads at
every region size:

```
   4 KiB regions:   84 MiB      (= the pages themselves)
  16 KiB:          155 MiB
  64 KiB:          373 MiB
 128 KiB:          621 MiB
 256 KiB:         1046 MiB
 512 KiB:         1725 MiB
1024 KiB (today): 2699 MiB
```

Every doubling of region size roughly doubles the upload. There is no knee:
SQLite scatters dirty pages across the whole file (76% of all 1.3 MB chunks
held at least one dirty page in 12 h), so any region larger than a page pays
the region for one page. The only granularity that tracks the real change is
the page. Regions were introduced in August to bound the MANIFEST REFERENCE
COUNT (one ref per contiguous run; page-granular runs blew the 60,000
budget); the cost of that bound was a 25–38x write amplification on the
largest store in the fleet, and the quota wall that stopped backups on
2026-09-16.

## 1. The shape

A PageDb entry in the manifest carries ONE data reference: to its **page
map tip**. A page map object is sealed under the `Index` role; its plaintext
is:

```
header {
  format_version : u16          -- 1
  kind           : Base | Patch
  entry_id       : str
  page_bytes     : u32          -- SQLite page size; a change forces a Base
  page_count     : u32          -- authoritative file length in pages
  seq            : u32          -- 0 for a Base; predecessor.seq + 1 for a Patch
  prev           : ObjRef | None -- the IMMEDIATE predecessor map object; None iff Base
  chunks         : [ObjRef]     -- non-empty iff this object is a ROOT whose rows
                                -- live in the named chunk objects (§2); the
                                -- root itself then carries no rows
}
rows [ (page_index: u32, page_digest: [u8;32], slab: SlabRef | None, offset: u16) ]
     sorted by page_index, unique; slab = None is a tombstone (page absent)
SlabRef = ObjRef { object_id, digest, encoding_id, key_epoch, raw_len } + wire_len: u64 + wire_b3: [u8;32]
```

Rows carry the slab's FULL object reference plus its wire bindings, because a
reused page becomes a Reuse claim at publish and `CLOUD_PLANE_V2.md` §5 binds
every claim by `wire_len` and `wire_b3`; a digest alone cannot reconstruct a
claim (the lesson `PAGEDB.md` already recorded for regions).

Pages themselves are packed, as before regions existed, into **slabs**: sealed
objects of exactly 256 pages (1 MiB at 4 KiB pages; the last slab of a
capture may be short), each page addressable by `(slab, offset)`. A slab
holds pages from ONE entry and ONE capture; its plaintext is the
concatenation of its pages, so `validate_slab` recomputes `blake3(plaintext)`
exactly as today and a page's own digest is recomputable from
`plaintext[offset*page_bytes ..]`. Slabs are immutable: a reference to
`(S, k)` names the same bytes forever.

The manifest's reference count for a PageDb entry is therefore 1, regardless
of database size. The 60,000 budget, the fleet planner that apportioned it,
the geometry selector, hysteresis, the corrective, the sequential repack and
`repackedSequentially` are all deleted with the regions.

## 2. Maps are base + patches, and materialisation is a contract

A full map for `context.db` is 1.4 M rows × ~110 bytes ≈ 150 MB, and digests
do not compress. Dirty pages are scattered, so any chunking of a full map has
every chunk dirty every day; re-uploading the map daily would cost more than
the real change. So the map is **incremental**:

- A **Base** lists every page in `[0, page_count)`. A **Patch** lists only the
  rows that changed since `prev` (new digest, moved location, or tombstone).
  A capture emits one map object; the manifest ref points at it; the chain
  `tip → prev → … → Base` is followed to materialise.
- **Chunking.** A map whose rows exceed the 16 MiB wire cap is emitted as a
  small ROOT object (header only, `chunks` non-empty) plus row chunks of ≤ 16
  MiB each, split on row boundaries. `prev` always names a root or a small
  self-contained object, never a chunk. Every chunk is in the closure. For
  `context.db` a Base is ~10 chunks; a daily Patch is one object.
- **A new Base is emitted** when any of: `seq ≥ 30`; this capture's changed
  rows ≥ 50% of `page_count` (a near-full rewrite is not a patch); or
  `page_bytes` differs from the head's. Otherwise a Patch.

**Materialisation** (shared by capture, restore, and the cache rebuild) is
the contract everything else leans on:

1. Fetch the tip; verify `format_version`, `entry_id`, and that a root's
   `chunks` all resolve. Walk `prev`. Require `kind == Patch ⇒ prev.is_some()
   ∧ prev.seq == seq − 1 ∧ prev.entry_id == entry_id ∧ prev.page_bytes ==
   page_bytes`, `kind == Base ⇒ prev.is_none() ∧ seq == 0`, and a walk length
   ≤ 31. Any missing object, failed verification, seq discontinuity, cycle,
   or overlong walk is `page_map_chain_broken`, typed, before any page is
   written anywhere.
2. Apply rows from the Base forward, newest last; a tombstone deletes the
   index.
3. Assert totality: exactly the indices `[0, tip.page_count)` are present and
   none above. A hole or a stray high row is `page_map_incomplete`. SQLite
   files shrink only at the tail, so a shrink is a tombstone run at the top
   plus a smaller `page_count`; a hole in the middle cannot be a SQLite file
   and is refused rather than zero-filled.

Daily cost for `context.db` at the measured rate: ~26,000 pages → ~100 slabs
(100 MiB) + one Patch (~3 MB with full slab refs) ≈ **103 MB/day**, against
5.2 GB today.

## 3. What each consumer does

**Capture.** Hash every live page under one read transaction (unchanged —
this is the 6 GB/h of reads that cannot be avoided without owner
cooperation). Materialise the PUBLISHED head's map for this entry (§2; from
the local cache below, else from staging or cloud map objects — never from
slabs). For each index whose digest differs from the map's row, or lies
beyond the old `page_count`, look the digest up in the **digest index** — a
projection `page_digest → (slab, offset)` built from the materialised map
at the start of THIS capture and discarded at its end, never persisted across
heads — and reuse that location if found (SQLite freelist reuse and VACUUM
move content between indices); otherwise append the page to the current
slab. Emit tombstones for indices ≥ the new `page_count` that had rows. Emit
one map object (Base or Patch per §2). A reused location is valid by
construction: it comes from a row of the head's map, the slab is therefore in
the head's closure, and slabs are immutable.

**Closure and admission.** The generation's closure for this entry is: the
emitted map object (and its chunks), every map object on its chain, and every
slab any row of the materialised NEW map names. The client computes it while
the map is in memory and declares it in the signed roster exactly as chunk
closures are declared today. The gateway verifies that every declared object
exists, is bound, and is either uploaded or reused — it does NOT parse maps
and cannot know that an undeclared slab is referenced. **That is the trust
boundary**: closure completeness for PageDb is a CLIENT property, enforced by
`assert_map_closure_declared` on the exact bytes about to be signed (test 6),
because the failure mode of getting it wrong is a publish that succeeds and a
restore that fails typed weeks later. Before any byte is staged, the client
projects the whole generation's closure count across ALL entries (chunk
entries' counts after chunking, PageDb entries' from their maps) against the
65,536 admission limit and refuses typed (`generation_closure_over_cap`,
naming the entries by size) — the only fleet-level arithmetic left.

**The local cache** (replaces the dedup map for PageDb entries) is a
materialised page map on disk keyed by `(entry_id, head_manifest_id, tip
ObjRef digest)`. It is written ONLY from published map objects, after
`HeadCas Commit` is confirmed landed (the readback in `publish()`), and never
merged with this capture's seal output. On a key miss it is rebuilt by
materialising map objects (tens of MB, no slab fetch). That write-after-
commit rule is the entire reason the region-era `MapSlice` poison filter can
go: the filter existed because the map was warmed from staged, possibly-
unpublished output; a cache that only ever holds the published head's map
cannot name an unpublished slab. Keying on the tip's content digest, not
`seq`, matters because two failed attempts from one head would share `seq`.

**Restore.** Materialise the map (§2, typed failures), then write pages in
index order, fetching each slab once (slabs are closure members, so
`StagingSource::find` resolves them exactly as it resolves chunks today), and
truncate the file to `page_count × page_bytes`. Header offsets 27 and 95 are
masked for the WholeDb oracle as before.

## 4. Live slab count is NOT self-bounding; repack is in scope

Draft 1 claimed the live slab count settles at "base + O(days × 100)". The
panel showed the pattern that breaks it, and it is the common one: every
capture's dirty stream mixes hot pages (re-dirtied tomorrow) with pages
written once and never again (appended rows, freelist reuse by an insert-only
table). Each capture's slabs then keep ≥ 1 live page forever, so live slabs
grow by `⌈dirty/256⌉` per capture without bound — ~100/day here, crossing the
shared 65,536 admission limit in under two years at measured churn, while
most of each such slab is dead weight in R2. So:

- **Liveness is measured every capture**, for free, from the materialised
  map: `live_slabs` and per-slab live-page counts.
- **Repack trigger.** When `live_slabs > 2 × ⌈page_count/256⌉`, or the
  projected generation closure would exceed admission, the capture also
  repacks: it selects slabs in ascending liveness order, re-reads their live
  pages from the LIVE database (they are by definition unchanged, so the live
  file has those bytes; no slab fetch), appends them to fresh slabs, and
  emits the moves as ordinary Patch rows. Budget: at most as many pages as
  this capture's dirty count, so a repack at most doubles a capture's upload
  and amortises to zero as the trigger clears. Repack rows are
  indistinguishable from moves; nothing downstream knows repacking exists.
- **Bound.** With the trigger, `live_slabs ≤ 2 × ⌈page_count/256⌉ + ⌈dirty/
  256⌉` after every capture, so a PageDb entry's closure is ≤ `2 ×
  ⌈page_count/256⌉ + 31 + ⌈dirty/256⌉ + chunks`. `catalog::plan` refuses a
  PageDb entry whose `2 × ⌈page_count/256⌉` alone exceeds 32,768 (a 64 GB
  database at 4 KiB pages) with a typed reason before any capture; the
  generation-wide projection in §3 handles the sum across entries.

Compaction is therefore part of the cutover, not a later optimisation; the
format needs nothing extra for it.

## 5. What is deleted (adds to `CLOUD_PLANE_V2.md` §1)

Client side: `RegionMapKey`, `RegionMapRow`, `region_bytes` geometry
selection and hysteresis, the fleet reference planner
(`plan_manifest_references`, `ManifestReferencePlan`, `PAGE_DB_RUN_BUDGET`,
`manifestReferenceBudget` on `backup.status` and migration 32's columns),
the corrective, the sequential repack, `repackedSequentially`, the
`pageDbFragmentation` status surface, the `MapSlice` poison filter, and the
run-coalescing encoder in `capture_page_db_with_budget`. `DataRef::Slice`
survives as the (slab, offset) page reference INSIDE map rows; it leaves the
manifest.

Kept: `sqlite_dbpage` page source under `mode=ro`, the `-wal` companion
guard, the WholeDb differential oracle, slab sealing and `validate_slab`.

## 6. Tests (the reproduction that must exist before the cutover)

1. The August ratchet reproduction, re-targeted: five generations over a
   store with scattered churn; the manifest's PageDb reference count is
   exactly 1 every generation and uploaded bytes per generation ≈ dirty
   pages × page size (within slab-packing slack), asserted as an inequality
   against the region encoder's number for the same churn.
2. **Acceptance gate.** 31 captures produce 30 Patches then a Base; at every
   step, materialising the published tip equals a fresh full hash of the live
   file. Hardened: between seal and publish of EVERY step, inject a lost
   publish (slabs and map sealed, HeadCas never lands); the next capture must
   materialise byte-exactly from the published head and its map must name no
   unpublished slab (assert against the set of object ids the failed step
   sealed).
3. Shrink: a VACUUM that drops `page_count` yields tombstones; restore yields
   the shorter file byte-exact; a synthetic map with a middle hole is refused
   `page_map_incomplete`.
4. Moved content: pages whose content moved to another index are reused by
   digest, not re-uploaded (zero new slabs for a pure move); the digest index
   is rebuilt per capture (a stale index from a previous head is never
   consulted — mutation: persist it, and a moved-then-retired slab must be
   caught by the closure assertion).
5. Cache rebuild from map objects alone: with every slab in staging deleted,
   the cache rebuild succeeds and the next capture is incremental (no fetch
   phase). Cache key: the same `seq` under two different tips must not hit.
6. Closure completeness is a CLIENT assertion: `assert_map_closure_declared`
   on the roster bytes about to be signed; mutation: omit one slab from the
   declaration and the assertion, not the gateway, must refuse. A second arm
   documents the trust boundary by publishing the inconsistent declaration
   against `MemRows` and asserting restore fails typed afterwards.
7. Restore from a map whose chain is missing one patch, or whose `prev.seq`
   is not `seq − 1`, fails typed (`page_map_chain_broken`), never yields a
   file.
8. Repack: an insert-only table over a churning neighbour for 100 captures;
   `live_slabs` stays under `2 × ⌈page_count/256⌉ + ⌈dirty/256⌉` at every
   step, and materialisation still equals the live file (repack rows are
   moves). Mutation: disable the trigger and watch the bound break.

## 7. Decisions on draft 1's open questions (panel recommendations adopted)

1. **256 pages per slab**, unchanged. Larger slabs worsen dead-page retention
   per partially-live slab (the §4 problem) and the round-trip cost they
   would save is removed by v2's edge-receipt PUT path anyway.
2. **Base re-emission is hybrid**: `seq ≥ 30` OR changed rows ≥ 50% of
   `page_count` OR `page_bytes` changed. A pure byte budget lengthens the
   chain and the missing-link surface for high-churn stores.
3. **The local table stays as a cache, not a source of truth**: keyed by
   `(entry_id, head_manifest_id, tip digest)`, populated only from published
   map objects after commit, rebuilt on miss; never the 26-minute slab
   re-hash.

## Changelog — draft 1 panel findings and their folds

| finding | fold |
|---|---|
| Header had `base` and `seq` but no predecessor link; intermediates unreachable; a tip applied onto the base silently restores stale pages | `prev: ObjRef` names the immediate predecessor; materialisation contract in §2 with `page_map_chain_broken` |
| Materialisation had no totality rule; shrink could disagree with stale rows | §2 step 3: exactly `[0, page_count)`, `page_map_incomplete` otherwise |
| Rows carried a digest only; a Reuse claim needs `wire_len`/`wire_b3` (regression of PAGEDB.md's full-ObjRef rule) | `SlabRef` carries the full ObjRef plus wire bindings |
| "One reference" vs a 150 MB base under the 16 MiB wire cap | roots + row chunks in §2; chunks are closure members and counted |
| Cache keyed by `(entry, seq)` is ambiguous across failed attempts; poison-filter drop unjustified unless the cache is write-after-commit | §3 cache: key includes the tip's content digest; written only from published maps after HeadCas readback; that rule is what retires the filter |
| Digest index persisted across heads could name a GC'd slab | §3: the index is a per-capture projection of the head's map, discarded after |
| Live slab count is unbounded under append/freelist patterns; compaction cannot be deferred | §4: measured liveness, repack trigger and budget, stated bound, `catalog::plan` refusal re-derived |
| Test 6 claimed the gateway detects an omitted slab; it verifies declared objects, not map semantics | §3 trust boundary; test 6 is a client assertion with a documented second arm |
| Per-entry refusal did not apportion the shared 65,536 across entries | §3: generation-wide closure projection before staging, typed refusal |
| Test 2 lacked a lost-publish arm | §6 test 2 hardened; it is the acceptance gate |
