# PageDb region addressing

## The defect

PageDb packs 4 KiB database pages into ~1 MiB encrypted slabs and references them
from the manifest as byte ranges: `DataRef::Slice { slab, offset, len }`. Slab
membership is decided by **content** — a page goes wherever the packer puts it on
the capture that first sealed it.

A cold capture therefore packs 256 contiguous pages per slab and emits one ref
per slab. Then a page changes. The changed page is sealed into a **new** slab
while its unchanged neighbours stay in the **old** one, and the run that used to
be one ref becomes three.

That split is permanent. `same_planned_run` coalesces two pages only when they
sit in the same slab at adjacent offsets, so once a page has moved to a different
slab it can never rejoin its neighbours. Every capture splits more runs, and
nothing ever merges them.

When the ref count crosses `PAGE_DB_RUN_BUDGET` (60,000), capture falls back to
whole-file CDC. The fallback publishes no slices, so the next dedup rebuild has
nothing to warm from for that entry, so the following capture is cold and
re-slabs the entire database. Both arms re-upload everything, alternating
forever.

### Measured on the live account

Decoding four published manifests:

| generation | slice refs | single-page refs | full 256-page slabs |
|---|---|---|---|
| 1 | 6,375 | 0.0% | 6,372 |
| 6 | 63,743 | 89.3% | 1,208 |

One entry ratcheted 194 → 3,144 → 57,029 → 57,197 refs across four generations,
on a database one tenth the size of the largest. A 4.7 GB database has
re-uploaded in full on every generation since genesis: roughly 65% of all
traffic on the account.

It is **not** churn volume. Measuring the live file directly: 8,291 changed pages
(34 MB) over 20 minutes, 2,922 contiguous change runs — comfortably inside the
budget. The budget is consumed by accumulated splits, not by the current delta.

## The fix

Address regions by **position** instead of by content. Page P belongs to region
`floor(P / region_pages)`, always. A region is re-sealed whole when any page in
it changes, and it is re-sealed *as the same region*.

**Position governs packing and lookup, never object identity.** Object digests
remain `blake3(plaintext)` exactly as today — `validate_slab` recomputes them on
every read, and restore authenticates the same way — so nothing about sealing,
authentication or the wire format changes. What changes is which bytes go into
which object, and how the dedup map is keyed.

Ref count becomes `ceil(pages / region_pages)` — a function of database size
alone, invariant under churn and history. Fragmentation is not bounded, it is
**structurally impossible**: there is no operation that can split a region,
because a region's identity is its index.

The cost moves into write amplification: a single changed page re-seals its whole
region. That is a real cost and it is the thing to tune, but it is bounded and
predictable where fragmentation was neither.

### Choosing the region size

Measured against 20 minutes of real churn (8,291 changed pages, 2,922 change
runs) on the 4.7 GB database. Baseline for comparison is what it does today:
4,700 MB per capture.

| region | refs | regions touched | re-upload | vs today | per-item cap |
|---|---|---|---|---|---|
| 32 KiB | 146,349 | 2,914 | 95 MB | 49x better | exceeds 65,536 |
| 64 KiB | 73,175 | 2,309 | 151 MB | 31x better | exceeds 65,536 |
| **128 KiB** | **36,588** | **1,943** | **255 MB** | **18x better** | ok |
| 256 KiB | 18,294 | 1,652 | 433 MB | 11x better | ok |

**128 KiB** is the choice: the smallest region that fits the per-item ref cap,
with the ref count fixed forever rather than climbing.

Smaller regions amplify less and would be preferable if the cap allowed them.
The cap is per *Item* (`data_count > 1 << 16` refuses at decode), and PageDb
emits one Item per entry, so sharding an image across several Items would lift
it. That is recorded as a later step rather than taken now, because restore
materializes each Item to its own path and runs `verify_page_db` on it, so
sharding needs restore-side reassembly first.

### Why the fallback does not self-correct

A reasonable reading of the code is that the fallback is a sawtooth: capture
overflows the budget once, falls back to whole-file CDC, and the following
capture starts clean with a low run count. Expensive periodically rather than
always.

The measurements refute it. Generations 4, 5 and 6 all captured under CDC, and
each was **100% new refs** against its predecessor — no cheap generation between
the expensive ones. CDC does not deduplicate this file at all, because a SQLite
page write shifts every content-defined chunk boundary after it, so the whole
remainder re-chunks differently.

So both arms are fully expensive: PageDb re-slabs everything when cold, CDC
re-chunks everything every time. There is no cheap generation anywhere in the
cycle, which is why the account has uploaded a full copy of this database
hourly since genesis.

This also prices the cheaper alternative honestly. Making the over-budget arm a
*sequential PageDb repack* instead of CDC would publish slices, warm the map,
and give a genuine sawtooth — no format change, no carry-forward rewrite, no
migration. Measured reset interval is 3 to 4 generations, so it averages roughly
1,200 to 1,600 MB per generation against region addressing's steady 255 MB. Five
times worse and spiky, but a fraction of the work. If region addressing turns out
to carry a correctness risk this design has not found, the repack is the fallback
position.

## What this does to the dedup map

The map exists to answer one question per unit of data, and region addressing
changes the question.

Today the key is a **page digest** and the value is a location: "have I seen
these 4 KiB anywhere, and if so which slab holds them?" Answering it requires
knowing what is inside published slabs, which is why a rebuild fetches and
decrypts every referenced slab to re-hash its pages — a measured 26 to 31
minutes per capture, paid again every hour for bytes that cannot have changed.

Under region addressing the question is "has region R changed since the last
capture?" — answered by hashing region R of the live file and comparing against
a recorded digest. **That comparison needs no knowledge of slab contents at
all.** So the map becomes region index → region digest, and:

- It shrinks by the region factor. For the 4.7 GB database, 1,165,593 page rows
  become 36,588 region rows: 32x smaller.
- The slab refetch phase disappears. Nothing needs fetching or decrypting to
  decide what changed, because the authority is the live file plus a digest list.
- `carry_forward_head_slabs` and its geometry vouching lose their purpose. They
  authenticate carried page rows against the published head's slab digests; a
  region row is validated by recomputing its digest from the live file, which is
  stronger and needs no published state.

This is a larger simplification than the fragmentation fix itself, and that is
worth being suspicious of. A change that deletes three mechanisms either
misunderstands what they were for, or reveals they were compensating for the
design being replaced.

## Carry-forward is the hard breakage

The existing dedup carry-forward is built on page geometry and region rows fail
it silently rather than loudly, which is the dangerous direction.

`MapSlice.len` is defined as the page size. `carry_forward_head_slabs` drops any
row whose `slice.len != page_size`. `rebuild_dedup_map_from_published` derives a
single account-wide page size by collecting distinct slice lengths and using it
only when exactly one value appears — so the moment 4 KiB page rows and 128 KiB
region rows coexist, `carried_page_sizes.len()` is 2, the inferred size collapses
to 0, and the geometry check disables itself. `warm_page_db_slices` then walks
`chunks_exact(page_size)` and inserts page digests.

None of that is a tweak. Region rows need their own row type and their own
carry-forward rule, authenticating a prior row against an `ObjRef` named by the
published head and checking region-format version, entry identity, region index,
byte range, and the object's plaintext digest. Mixing the two under one
`MapSlice` makes the current first-writer-wins and geometry assumptions unsafe.

The first region capture must therefore **ignore the live page map entirely**
rather than trying to interpret it, which is the same conclusion the migration
section reaches from the other direction.

## Open questions for review

1. **Is position addressing actually invariant?** SQLite files grow — page count
   rose 1,166,444 → 1,170,792 during a 20-minute measurement. Growth appends new
   regions, which is fine, but `VACUUM`, page-size changes and truncation need
   checking.
2. **Cross-database dedup.** Object digests stay content-only —
   `validate_slab` recomputes `blake3(plaintext)` on every read, so position can
   never enter a digest. What changes is the *grouping*: bytes are sealed by
   region rather than by packing order, so two databases sharing a page at
   different offsets no longer land it in a shareable object. Believed near-zero
   already; unmeasured.
3. **Restore.** Refs remain slices of sealed objects with explicit offsets and
   lengths, so restore should be unchanged and old manifests should restore
   untouched. Region size is a capture-side parameter that never appears in the
   format — worth confirming rather than assuming.
4. **Migration.** Existing accounts hold content-addressed slabs that a
   region-addressed capture cannot reuse, so the first capture re-uploads every
   PageDb entry once. Against a full re-upload every hour forever, that seems
   acceptable, but a cheaper transition may exist.
5. **The amplification floor.** A single changed page costs a whole region. On a
   workload with uniformly scattered single-page writes, is there a crossover
   where content addressing genuinely wins?

## Test shape

The defect ran for the entire history of the account with a green suite, because
**every PageDb test captured at most twice** and the first increment of a ratchet
is indistinguishable from healthy incremental behaviour.

`page_db_run_count_does_not_ratchet_across_repeated_captures` runs five captures
with churn between them. It currently reproduces the defect — run counts 8, 26,
44, 62, 80 — and is marked `#[ignore]` until this design lands.

Three things about it generalise to any accumulating-state defect:

- **Assert a level, not a rate.** The first version compared the last delta
  against the first and passed on the fully reproduced ratchet, because linear
  growth has a constant delta. Steady growth is not health; it is the ratchet at
  constant speed.
- **Vary the input each round.** Rewriting the same rows splits their runs once
  and then changes nothing — counts read 8, 26, 26, 26, 26 and the test passed.
- **Assert the fixture actually varied.** Otherwise a fixture that does nothing
  passes trivially, which is the same failure wearing a different hat.
