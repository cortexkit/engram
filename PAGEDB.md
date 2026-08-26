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

Ref count becomes `ceil(pages / region_pages)` — a function of the file's current
size and geometry, invariant under churn and history. Fragmentation becomes
impossible **provided every path preserves exactly one ordered reference per
logical region**: capture, migration, growth, truncation, VACUUM and any geometry
change. That is a property to be verified per path, not a consequence of the
idea.

It is not invariant under **size**. Growth adds regions, and at 128 KiB the
65,536 decoder ceiling arrives near 8 GiB — a second cliff, further away and real.
A smaller page size reaches it at a smaller byte size.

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

**128 KiB** is the choice for *this* database: the smallest region that fits the
per-item ref cap, with the ref count a function of file size rather than of
history.

**It is a point estimate from one 20-minute trace, not a universal constant**,
and the re-upload column is raw region bytes rather than measured sealed or
transferred bytes, so it overstates the absolute cost by roughly the compression
ratio. The comparison between rows is what it supports.

Region size should be **selected per database** rather than fixed: take
`region_pages` as the next power of two at or above
`ceil(pages / B)`, with **`B = 60_000` exactly** — below the 65,536 decoder
ceiling with headroom, and equal to the existing `PAGE_DB_RUN_BUDGET`, so there
is one number rather than two that can drift apart.

Which `pages` depends on why the selection is happening:

- **Cold or migration selection uses the CURRENT page count.** For context.db at
  1,170,792 pages that yields 32-page regions — 128 KiB — matching the size the
  measurement chose independently.
- **Growth from an established geometry uses `2 * current`.** See below.

The distinction is not cosmetic. Selecting against double the current size on a
first capture would give context.db 256 KiB regions, which halves the reference
count and **doubles write amplification on every capture, forever**, to defer a
one-time re-upload that may never arrive. Roughly 766 MB per capture against
383 MB, measured against the same churn trace. Paying an hourly cost to avoid a
contingent one is the exact trade this design exists to undo.

The rule scales without a cliff, because geometry grows with the file:

| database | pages | region | refs |
|---|---|---|---|
| claustrum (1 MB) | 256 | 4 KiB | 256 |
| prefrontal-routing | 123,065 | 16 KiB | 30,767 |
| prefrontal-core | 374,285 | 32 KiB | 46,786 |
| context.db | 1,170,792 | 128 KiB | 36,588 |
| hypothetical 8 GB | 2,097,152 | 256 KiB | 32,768 |
| hypothetical 32 GB | 8,388,608 | 1 MiB | 32,768 |

### Geometry changes are full re-uploads, so they need hysteresis

A geometry doubles when page count crosses `B * region_pages`, and every region
is remapped when it does — a full re-upload of the entry. For context.db the
boundary is 1,920,000 pages (7.9 GB) against a current 1,170,792, so roughly
3.1 GB of growth away. Distant, and it will arrive.

So the selection cannot be recomputed from current page count on each capture,
or a database oscillating across a boundary re-uploads itself repeatedly. Three
rules, all cheap:

1. **The geometry is a property of the published head**, recovered by rebuild,
   not recomputed from the live file.
2. **Grow only.** A capture adopts a larger geometry when the current one can no
   longer fit the file under `B`. It never adopts a smaller one because the file
   shrank — a `VACUUM` that halves a database must not trigger a full re-upload
   to claim finer granularity.
3. **Overshoot only when changing.** A growth reselects against
   `2 * current_page_count`, so the next boundary is a doubling away rather than
   adjacent. This is free precisely here and nowhere else: the full re-upload is
   already being paid, so choosing a size that lasts costs nothing extra. The
   same choice made at first capture would buy that distance with permanently
   doubled amplification.

A cold entry — absent, incomplete, or non-conforming region metadata — is a full
re-upload, and it must be **reported** rather than performed silently, in the
same way a sequential repack is. A full re-upload that looks like an ordinary
capture is the exact invisibility that hid the original defect for the whole
history of this account.

The cost is bounded and visible: one full re-upload per geometry change, at
growth boundaries that are years apart at ordinary rates, and reported so it is
never a silent expense.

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

The measurement disagrees. Generations 4, 5 and 6 all captured under CDC, and
each carried **100% new refs** against its predecessor — no cheap generation
between the expensive ones.

**The cause of that is not established.** An earlier draft asserted that a SQLite
page write shifts every content-defined chunk boundary after it. That is an
insertion model applied to an overwrite workload and it is wrong: an in-place
page overwrite changes the chunk containing it, and content-defined chunking
resynchronises shortly after. A separate measurement on a 142 MB database agrees
— a 200 KB edit left 95.5% of chunks shared. So the observation and its
explanation must be separated: the reference counts are decoded from signed
manifests and stand on their own, and why CDC failed to reuse anything on this
file is **open**. Candidates worth measuring before believing any of them:
widespread scattered writes genuinely invalidating most chunks, or the dedup map
not holding those chunks at capture time.

What the measurement does establish is that the fallback arm is not observably
cheaper in practice, so the cycle has no cheap generation in it. That is the
fact the cost argument rests on, and it does not depend on the mechanism.

### The containment fix, and why it ships first

Making the over-budget arm a **sequential PageDb repack** instead of CDC is
planner-local: it preserves the manifest format and restore behaviour, publishes
slices so the map warms, and converts an unbounded full-upload loop into a
bounded sawtooth. No format change, no carry-forward rewrite, no migration.

Amortised against a measured 3 to 4 generation reset interval, that is roughly
1,200 to 1,600 MB per generation against region addressing's steady 255 MB —
about five times worse and spiky. **Those figures are amortisation arithmetic
over a measured reset interval, not a measured cost; treat them as a lower
bound.**

It is nonetheless the right thing to ship first. Region addressing still has open
work on map schema, the poison filter, first-capture migration, VACUUM and
truncation paths, and the 8 GiB reference cliff. The repack stabilises a live
unbounded loop today and does not foreclose anything.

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
all**, which is what removes the fetch-and-re-hash phase.

But the map value is **not** merely a digest, and describing it that way would
ship an unsafe map. Reuse must reconstruct a publishable reference, so a row
carries the full authenticated `ObjRef` — object id, plaintext digest, encoding,
key epoch, raw length — plus wire length where known. One region is always one
whole object, so `ObjRef.digest` is also the region digest. The **key** must be
scoped by entry identity and region geometry as well as region index: a bare
account-wide index collides across databases.

And the poison filter must survive. `carry_forward_head_slabs` and
`rebuild_dedup_map_from_published` are not only page-geometry machinery; they
also enforce that **only objects named by the published head may be pinned**,
which is why the rebuild replaces the map rather than merging into it. Region
addressing can delete the page re-hashing and the slab byte refetch. It cannot
delete that authorization check — it must be re-expressed as a manifest-only
equivalent.

With those two corrections, what actually goes away is:

- **Page re-hashing.** Rows are keyed by region, so nothing walks pages.
- **The slab refetch.** Deciding what changed needs the live file and a digest
  list, not the contents of published objects.
- **Page-geometry vouching.** Its invariant (`slice.len == page_size`) is
  replaced by a region invariant, not removed.

The map also shrinks by the region factor: 1,165,593 page rows become 36,588
region rows for the 4.7 GB database.

This is still a large simplification, and it is worth being suspicious of that.
A change that deletes mechanisms either misunderstands what they were for, or
reveals they were compensating for the design being replaced. Here the answer is
mixed — the fetch-and-re-hash cluster is genuinely compensating for content
addressing, and the poison filter is genuinely load-bearing.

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

None of that is a tweak. Region rows need their own row type. Rebuild constructs
them only from whole-region `ObjRef`s named by the published head and checks the
region-format version, entry identity, region index, ordered lengths, and object
plaintext digest. It replaces rather than merges the region table. Mixing page
and region rows under one `MapSlice` makes the current first-writer-wins and
geometry assumptions unsafe.

The first region capture must therefore **ignore the live page map entirely**
rather than trying to interpret it, which is the same conclusion the migration
section reaches from the other direction.

## Map schema

The map is the part the reviews found underspecified, and "region index →
region digest" was the unsafe shorthand. Concretely, a row is keyed by

```
(entry_id, geometry_version, region_bytes, region_index)
```

and carries

```
region_digest : [u8; 32]   blake3 over the region's plaintext bytes,
                           which is identically the object's own digest
object        : ObjRef     object_id, digest, encoding_id, key_epoch, raw_len
wire_len      : Option<u64>             sealed length, when known locally
```

Each field earns its place:

- **`entry_id` in the key** because a bare region index collides across
  databases. Two entries both have a region 0.
- **`geometry_version` and `region_bytes` in the key** because a geometry change
  remaps every region. Rows written under one geometry must not be readable as
  another, and including them makes a mismatch a miss rather than a wrong hit.
  Region BYTE size rather than page count, because page size is not needed to
  key anything — it matters only for hashing the live file, and is read from the
  live file at capture time. The byte size itself is recoverable from reference
  0 without knowing SQLite's page size at all.
- **The full `ObjRef`, not just a digest**, because reuse has to reconstruct a
  publishable `DataRef`. A digest alone cannot name the object, its encoding, or
  its key epoch, and publication needs all three.
- **One whole object per region**, which makes `object.digest == region_digest`
  and lets a rebuild recover the digest without fetching payload bytes. A
  subrange of an older slab does not carry its own digest in the manifest, and
  is therefore deliberately unsupported.
- **`wire_len`** for the saturation denominator, which is a local measurement
  the manifest does not carry.

There is no slice geometry in the value: one region is one whole object, so a
region is never a range inside something larger.

### Geometry is derived, not carried

The manifest has no field for region size and does not need one. A region
capture emits exactly one ordered ref per region, so ref 0 covers pages
`[0, region_pages)` and its `raw_len` **is** the region byte size.

The derivation is self-checking: every ref except the last must share that
length, and the last must be shorter or equal. An entry failing that invariant
was not region-captured, and is treated as cold rather than guessed at.

### The poison filter survives as an authorization check

`carry_forward_head_slabs` and `rebuild_dedup_map_from_published` do two jobs,
and only one of them is page geometry. The other is that **only objects named by
the published head may be pinned** — which is why the rebuild replaces the map
rather than merging into it, so a slab minted by a capture that never published
cannot be referenced by the next one.

Under region addressing that check becomes cheaper rather than absent: a row is
admitted only if its `ObjRef.object_id` appears in the published head's manifest.
The head is already decoded during rebuild, so this is a set membership test
against data in hand, with no fetch and no re-hash.

What is *not* acceptable is admitting a row because its digest matches the live
file. That authenticates the bytes and says nothing about whether the object
exists in the cloud, which is exactly the poisoning the current filter prevents.

### What a rebuild does

1. Decode the published head's manifest.
2. For each `ItemKind::Db` entry, walk its ordered `DataRef`s. Reference *i* is
   region *i* by construction, because a region-addressed capture emits exactly
   one ordered reference per region.
3. Derive `region_bytes` from reference 0's `ObjRef.raw_len`. Require every
   reference except the last to have that exact raw length, require the last to
   be non-empty and no larger, and require their sum to equal the Item length.
   A non-conforming entry is cold and its full re-upload is reported.
4. Write a row per region carrying the whole reference's `ObjRef`; its digest is
   the region digest. Record the derived geometry for the next capture.

No object is fetched, nothing is decrypted, and no page is hashed. The
fetch-and-re-hash phase disappears because the manifest already contains the
mapping the map exists to hold — which is the real reason the current design
needs it: page digests are not in the manifest, so they can only be recovered by
reading the slabs back.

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
3. **Restore.** New regions use existing whole-object refs, so restore is
   unchanged and old slice manifests restore untouched. Region size does not
   need a new wire field: reference 0's raw length supplies it, with the ordered
   length invariant above making the derivation self-checking.
4. **Migration.** Existing accounts hold content-addressed slabs that a
   region-addressed capture cannot reuse through the current page-keyed map, so
   the first capture re-uploads every PageDb entry once and reports `migration`
   as the reason. Against a full re-upload every hour forever, that is
   acceptable, and it is the cost this design deliberately pays.

   **There is no zero-upload fast path, and an earlier draft was wrong to offer
   one.** The idea was to republish a position-contiguous 1 MiB slab as eight
   128 KiB region slices into the existing object, uploading nothing. It cannot
   work alongside a no-fetch rebuild: a slab `ObjRef` authenticates the complete
   slab, while the digest of a 128 KiB subrange appears nowhere in the manifest
   — so recovering it requires fetching and hashing the slab, which is exactly
   the phase this design exists to delete. The two sections contradicted each
   other and the fast path is the one that goes.

   Its deletion is also what makes the rest simple: **one region is always one
   whole object**, never a slice into a larger one, so `ObjRef.digest` IS the
   region digest and is recoverable from the manifest by construction.

   A mixed slice/whole Item is non-conforming and migrates cold, rather than
   creating a heterogeneous run list that could climb refs during the migration
   itself.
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
