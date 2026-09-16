# Cloud Plane v2 — PageDb page maps (companion to `CLOUD_PLANE_V2.md` §5)

Draft 1. This section replaces the sentence "Kept unchanged: … PageDb regions"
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
map**. The page map is a sealed object (ordinary `ObjectType::Index` role,
chunked under the existing 16 MiB wire cap like any large object) whose
plaintext is:

```
header   { entry_id, page_bytes, page_count, base: ObjRef | None, patch_seq: u32 }
rows     [ (page_index: u32, page_digest: [u8;32], slab: ObjRef, offset: u16) ]   sorted by page_index
```

Pages themselves are packed, as before regions existed, into **slabs**: sealed
objects of up to 256 pages (1 MiB at 4 KiB pages), each page addressable by
`(slab, offset)`. A slab holds pages from ONE entry and ONE capture; its
plaintext is the concatenation of its pages, so `validate_slab` recomputes
`blake3(plaintext)` exactly as today and a page's own digest is recomputable
from `plaintext[offset*page_bytes ..]`.

The manifest's reference count for a PageDb entry is therefore 1, regardless
of database size. The 60,000 budget, the fleet planner that apportioned it,
the geometry selector, hysteresis, the corrective, the sequential repack and
`repackedSequentially` are all deleted with the regions.

## 2. Maps are base + patches, not one blob

A full map for `context.db` is 1.4 M rows × 54 bytes ≈ 76 MB, and digests do
not compress, so a full map is ~76 MB sealed. Dirty pages are scattered, so a
CDC-chunked full map has every chunk dirty every day: re-uploading the map
would cost 76 MB/day against ~100 MB/day of real change. So the map is
**incremental**:

- A **base** map lists every page. A **patch** lists only the rows that
  changed since its predecessor and names that predecessor. A capture emits
  one patch; the manifest ref points at the newest patch; the chain
  `patch → patch → … → base` is followed to materialise.
- `MAX_PATCH_CHAIN = 30`. A capture whose chain would exceed it emits a new
  base instead (76 MB once a month for `context.db`; ~2.5 MB/day amortised).
  Chain length is a field in the header, so the decision needs no walk.
- A patch row for a page that is now ABSENT (database shrank) carries
  `slab = None`; materialisation drops it. `page_count` in the newest header
  is authoritative for the file length.

Daily cost for `context.db` at the measured rate: ~26,000 pages → ~100 slabs
(100 MiB) + one patch (~1.4 MB) ≈ **101 MB/day**, against 5.2 GB today.

## 3. What each consumer does

**Capture.** Hash every live page (unchanged — this is the 6 GB/h of reads
that cannot be avoided without owner cooperation). Materialise the published
head's map for this entry (base + patches; a few tens of MB read from staging
or cloud once, then cached locally as the dedup map — see below). For each
page whose digest differs from the map's row, or whose index is beyond the
old `page_count`, append it to the current slab; seal slabs at 256 pages.
Emit one patch with exactly those rows. Pages whose digest matches are
REUSED by reference to their existing `(slab, offset)`; nothing is fetched.
The read transaction spans the hashing pass only, as today.

**The dedup map** IS the materialised page map, keyed both ways: by
`page_index` for the change test and by `page_digest` for the "same content
moved to another index" case (SQLite's freelist reuse makes this common
after a VACUUM). It is rebuilt from map objects alone — no slab is ever
fetched to re-hash pages. This preserves the August carry-forward property
(the 26-minute fetch phase does not come back) and drops the `MapSlice`
poison filter, because a map row cannot name a slab that a failed publish
left unpublished: the map is emitted BY the publish that seals the slabs it
names, and an unpublished map is never the head's.

**Restore.** Materialise the map, then write pages in `page_index` order,
fetching each slab once (slabs referenced by a map are in the manifest's
closure — §4 — so `StagingSource::find` resolves them exactly as it resolves
chunks today). Header offsets 27 and 95 are masked for the WholeDb oracle as
before.

**Publish.** The closure of a generation includes, for each PageDb entry: the
patch it emitted, every earlier patch and the base it chains to, and every
slab any row of the materialised map names. The client computes this set
while it has the map in memory (it already needs the materialised map to
capture) and declares it in the signed roster exactly as it declares chunk
closures today. Nothing here is new to the gateway.

## 4. Bounds, so the gateway's admission limits still hold

`CLOUD_PLANE_V2.md` §2 admits ≤ 65,536 objects per generation. For a PageDb
entry the objects are slabs + map objects:

- Slabs in the live closure. Cold start: `⌈page_count / 256⌉` (5,480 for
  `context.db`). Each capture adds `⌈dirty / 256⌉` slabs (~100/day) and
  retires every slab none of whose pages is still referenced. A slab stays
  live while ONE page in it is live, so the count is not `pages/256`; it is
  bounded by `cold_slabs + slabs_added_within_the_hot_page_lifetime`. With
  hot pages re-dirtied daily, yesterday's slabs are mostly dead today; the
  observed steady state is `base + O(days × 100)` for pages that went hot
  once and then cold (appended rows). For `context.db` that is ~5.5–8 k.
- Map objects: ≤ 31 (base + 30 patches), each ≤ 16 MiB wire, chunked.
- A 32 GB database (8 M pages) starts at 32,768 slabs — inside the limit
  with 2x headroom. The limit is stated per ENTRY here because the per-
  generation limit is shared with every other entry; the fleet planner is
  gone, so `catalog::plan` refuses a PageDb entry whose `page_count / 256`
  exceeds 32,768 (a 128 GB database at 4 KiB pages) with a typed reason,
  before any capture. That refusal is the only fleet-level arithmetic left.

Space, not upload: a slab that is 1/256 live still costs a whole slab in R2.
The measured pattern (hot pages re-dirty daily) means most partially-dead
slabs die fully within days; long-lived partial slabs come from appended
pages that never change again, which are real data. A compaction pass
(re-pack live pages of slabs below a liveness threshold into fresh slabs,
emitted as an ordinary patch) is a SPACE optimisation, deliberately out of
scope for the cutover; the design admits it without a format change because
a patch can move any page.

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
2. Patch chain: 31 captures produce 30 patches then a base; materialising at
   every step equals a fresh full hash of the live file.
3. Shrink: a VACUUM that drops `page_count` produces absent-rows; restore
   yields the shorter file byte-exact.
4. Moved content: pages whose content moved to another index are reused by
   digest, not re-uploaded (assert zero new slabs for a pure move).
5. Rebuild from map objects alone: with every slab in staging deleted, the
   dedup map rebuild succeeds and the next capture is incremental
   (carry-forward preserved, no fetch phase).
6. Closure completeness: every slab named by the materialised map is in the
   declared closure; deleting one from the declaration is refused at
   HeadCasBegin by the existing membership check.
7. Restore from a map whose chain is missing one patch fails typed
   (`page_map_chain_broken`), never yields a file.

## 7. Open questions for the panel

1. Is 256 pages per slab right? Larger slabs mean fewer objects (round-trip
   bound uploads run at ~90 objects/min) and more space waste per partially
   dead slab. At the measured churn (~26 k pages/day) 256 gives ~100 uploads
   a day; 1,024 would give ~25 and 4 MiB slabs.
2. Should the base map be re-emitted on a byte budget (chain patches' total
   bytes > base bytes) rather than a fixed count of 30?
3. The dedup map today is a per-device local table; here it is derivable from
   published objects. Should the local table be dropped entirely in favour of
   materialising on demand (cost: one ~76 MB read per capture from local
   staging), or kept as a cache with the map's `(entry, patch_seq)` as its
   validity key?
