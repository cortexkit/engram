# Cloud Plane v2 — PageDb page maps (companion to `CLOUD_PLANE_V2.md` §5)

Draft 6 (panels: ct_…9162b96c6918 on draft 1, ct_…64418a5fa6c0 on draft 2,
ct_…63ce6dc9c958 on draft 3, ct_…6113a15308a0 on draft 4 — "no design-
invalidating blockers remain" — and ct_…6fd1a2b0ac18 on draft 5, which
proved the repack arithmetic and left two one-paragraph edits; every finding
and its fold is in the changelog at the end). This section replaces the sentence "Kept unchanged: … PageDb regions"
in `CLOUD_PLANE_V2.md` §1. Region addressing is DELETED in v2; this is what
takes its place. Everything here is client-side format; the gateway sees only
objects in a closure. What changes server-side, enumerated from the
code that names object types today: (a) `ObjectType::PageMap` in
`from_u8`, `role`, `wire_cap` and `raw_len_cap`; (b) the closure-member
allowlist — today `is_gc_collectible` = `Chunk | Slab`, and the settlement
path refuses any other type as a closure member — admits `PageMap`; (c) the
edge's publication class (`Chunk | Slab | Manifest | HeaderArchive`) admits
`PageMap` so a PUT carrying a `pub_id` is not refused; (d) the Durable
Object's OWN publication-class test in `verify_put_claim_fences`
(`matches!(object_type, 0..=3)`) — a type appended at 9 would fall into the
non-publication branch and be refused with a `pub_id` or admitted without
reservation accounting without one; (e) the three error strings that read
"not Chunk or Slab typed"; (f) the closure counts in §4. The migration
allowlist in `verify_register_historical_fences` is deleted with the
migration in v2. In v2 terms: the gateway's closure model has one more member
type, and nothing in the settlement, refcount or retention logic branches on
it.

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
map tip**. A page map object has its own wire type, `ObjectType::PageMap`,
with a 16 MiB cap (the edge enforces caps per declared type, so this is a
row in `ObjectType::from_u8` / `wire_cap` and the edge's type check — the one
server-side change). Its plaintext starts with a little-endian `u32` JSON-header length, then that
many bytes of JSON, then zero or more fixed-width binary rows. The header stays
JSON because there is one per map rather than one per page; its readability is
worth the negligible cost.

```
header {
  format_version : u16          -- 2
  kind           : Base | Patch
  entry_id       : str
  page_bytes     : u32          -- SQLite page size; a change forces a Base
  page_count     : u32          -- authoritative file length in pages
  seq            : u32          -- 0 for a Base; predecessor.seq + 1 for a Patch
  prev           : ObjRef | None -- the IMMEDIATE predecessor map object; None iff Base
  chunks         : [ObjRef]     -- non-empty iff this object is a ROOT whose rows
                                -- live in the named chunk objects (§2); the
                                -- root itself then carries no rows
  slabs          : [SlabRef]    -- unique full refs resolved by row slab_object_id
}
SlabRef = ObjRef { object_id, digest, encoding_id, key_epoch, raw_len } + wire_len: u64 + wire_b3: [u8;32]
```

Every row is exactly 56 bytes. Integer fields are little-endian and the byte
offsets are authoritative:

```
 0..4   page_index       u32
 4..36  page_digest      [u8; 32]
36..52  slab_object_id   [u8; 16]
52..56  slab_offset      u32; 0xffffffff means tombstone and requires a zero slab id
```

Rows are sorted by `page_index` and unique. A live row resolves its 16-byte id
through `header.slabs`; the in-memory offset remains bounded to `u16`. The
header dictionary carries the slab's FULL object reference and wire bindings,
because a reused page becomes a Reuse claim at publish and
`CLOUD_PLANE_V2.md` §5 binds every claim by `wire_len` and `wire_b3`; a digest
or object id alone cannot reconstruct a claim. Moving the repeated reference
out of each row changes no object type or claim semantics.

Pages themselves are packed, as before regions existed, into **slabs**: sealed
`ObjectType::Slab` objects of `SLAB_PAGES = min(256, ⌊4 MiB / page_bytes⌋)`
pages — 256 at 4 KiB and 16 KiB, 128 at 32 KiB, 64 at 64 KiB. The binding
constraint is the PLAINTEXT cap (`raw_len_cap` for Slab is 4 MiB and `seal`
returns `OverCap` above it), not the 5 MiB wire cap. The last slab of a
capture may be short; each page addressable by `(slab, offset)`. A slab
holds pages from ONE entry and ONE capture; its plaintext is the
concatenation of its pages, so `validate_slab` recomputes `blake3(plaintext)`
exactly as today and a page's own digest is recomputable from
`plaintext[offset*page_bytes ..]`. Slabs are immutable: a reference to
`(S, k)` names the same bytes forever.

The envelope compresses a slab: new slabs are sealed `Encoding::Zstd`, the
encoding (and compression level) chunks use. Slabs sealed before 2026-09-27
are `Encoding::Raw`, and a head keeps naming them until their pages change,
so one map can mix both. Every reader opens a slab under the encoding its
reference records (`SlabRef.encoding_id`), never under a fixed one. The
digest, `validate_slab`, the per-page digests and `offset` all address the
uncompressed plaintext, so compression changes none of them. Measured with
`zstd -3` over sampled ranges, page-db stores seal to 0.24 to 0.43 of raw.
A Raw full slab at 4 KiB pages was 1 MiB of plaintext plus 32 bytes of
prefix and tag, which is just over the 1 MiB bucket and padded to
1,310,720 ciphertext bytes (1,310,763 on the wire): 25% padding on every
full slab. A slab that does not compress (random or already-encrypted pages)
still costs exactly that, because zstd stores it with a few bytes of framing
and it lands in the same bucket. `SLAB_PAGES` stays 256: the repack
thresholds and closure bounds in §4 are derived from it, and trimming a slab
to 255 pages to fit the 1 MiB bucket would change them for a case that
compression already makes rare. Page-map objects are still sealed Raw: their
rows are mostly BLAKE3 digests, and the writer's per-object plaintext budget
(`PAGE_MAP_CHUNK_PLAINTEXT_BUDGET`) is computed for the Raw envelope's
overhead.

The manifest's reference count for a PageDb entry is therefore 1, regardless
of database size. The 60,000 budget, the fleet planner that apportioned it,
the geometry selector, hysteresis, the corrective, the sequential repack and
`repackedSequentially` are all deleted with the regions.

## 2. Maps are base + patches, and materialisation is a contract

The former JSON row measured 537 bytes. The fixed row is 56 bytes, so
1,481,794 `context.db` rows occupy 82,980,464 bytes before the one-per-map JSON
header, about one tenth of the former 795,723,378 row bytes. Digests do not
compress. Dirty pages are scattered, so any chunking of a full map has every
chunk dirty every day; re-uploading the map daily would cost more than the real
change. So the map is **incremental**:

- A **Base** lists every page in `[0, page_count)`. A **Patch** lists only the
  rows that changed since `prev` (new digest, moved location, or tombstone).
  A capture emits one map object; the manifest ref points at it; the chain
  `tip → prev → … → Base` is followed to materialise.
- **Chunking.** A map whose rows exceed the 16 MiB wire cap is emitted as a
  small ROOT object (JSON header only, `chunks` non-empty) plus raw binary row
  chunks within the PageMap plaintext budget. Capacity is exactly
  `floor(plaintext_budget / 56)` rows, so every split is on a row boundary and
  needs no serialization-counting loop. The root's `slabs` dictionary decodes
  every chunk. `prev` always names a root or a small self-contained object,
  never a chunk. Every chunk is in the closure. For `context.db` a Base is
  about 5 row chunks; a daily Patch is one object.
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
4. **Every page read through a row is verified against the row.** A row
   binds an index to a digest; `validate_slab` authenticates a slab's own
   bytes and says nothing about which page a row points at. So any consumer
   that reads page bytes for a row (restore, `backup.verify`'s rotating slab
   sweep — which fetches one slab and checks EVERY row of the head map that
   names it — the WholeDb oracle) checks `offset × page_bytes + page_bytes ≤ slab.raw_len`
   (`page_map_row_out_of_range`) and `blake3(slab_plaintext[offset ×
   page_bytes ..][.. page_bytes]) == row.page_digest`
   (`page_digest_mismatch`) before the bytes go anywhere. **The check runs before the page is written anywhere** — today's
   restore loop writes a piece and verifies the item digest afterwards; for
   page rows that order is reversed and is an implementation requirement,
   not a nicety. Capture's Reuse path re-references a row WITHOUT reading its
   bytes, so a wrong binding in the head's map propagates forward through
   every capture and is first seen by a reader; that is why `backup.verify`
   sweeps slabs through step 4 on its own cadence — rows grouped by the slab
   they name, so one fetch verifies hundreds of rows — rather than leaving
   the first read to a restore. (`validate_slab` alone would not do: it
   authenticates the slab's bytes, not which page a row points at.) An unknown `format_version` is refused typed at
   step 1.

Staging and the cache are addressed only by the published tip's `ObjRef`
(and the objects its chain names) — never by scanning a staging directory
for "the newest map", which would be how an unpublished attempt's output
could be mistaken for the head's.

Daily cost for `context.db` at the measured rate: ~26,000 pages → ~100 slabs
(100 MiB) + one Patch (~3 MB with full slab refs) ≈ **103 MB/day**, against
5.2 GB today. A Base is ~150 MB → ~10 `PageMap` chunks under the 16 MiB cap.

## 3. What each consumer does

**Capture.** Materialise the PUBLISHED head's map for this entry FIRST (§2;
from the local cache below, else from map objects in staging or cloud —
never from slabs), and from it compute liveness (§4) before any page is read. Then, under ONE pager read transaction, TWO sweeps of the live file: sweep
1 hashes every page (the 6 GB/h of reads that cannot be avoided without
owner cooperation) and yields `D` and the dirty set; the repack selection
(§4) is computed from the map and `D`; sweep 2 copies out of the still-open
snapshot every page that is dirty OR belongs to a selected slab. The
selection needs `D`, which only sweep 1 can produce, and the copies must
come from the same snapshot as the digests — hence two sweeps, one
transaction. Nothing is read from the live file after the transaction
ends. For each index whose digest differs from the map's row, or lies
beyond the old `page_count`, look the digest up in the **digest index** — a
projection `page_digest → (slab, offset)` built from the materialised map
at the start of THIS capture MINUS every row whose slab is in this capture's
repack selection (§4; a reuse hit into a slab being killed would keep it
alive and void the kill count), discarded at the capture's end, never
persisted across heads — and reuse that location if found (SQLite freelist reuse and VACUUM
move content between indices); otherwise append the page to the current
slab. A selected repack page whose snapshot digest differs from its row's is
simply dirty and is emitted as a changed row — the repack move never carries
a digest it did not just compute. Emit tombstones for indices ≥ the new `page_count` that had rows. Emit
one map object (Base or Patch per §2). A reused location is valid by
construction: it comes from a row of the head's map, the slab is therefore in
the head's closure, and slabs are immutable. **Every row is bind-checked at
100% before the map is sealed, with zero extra I/O**: for a fresh row the
slab plaintext and the page digest are both in memory, so the row's `(slab,
offset)` is checked against the bytes it names; for a Reuse row the check is against
the MATERIALISED HEAD MAP, not the digest index it was looked up in: the
head-map row (keyed by page index, a different structure from the digest-
keyed index) whose `(slab, offset)` equals the Reuse row's must carry
exactly the Reuse row's digest. A corrupted or mis-built index entry then
produces a row that disagrees with the map and is refused before sealing;
checking a row against the entry it was copied from would only catch the
transcription hop. By induction over captures every row of every published
map was bind-checked when written (fresh rows against bytes, Reuse rows
against a verified prior map);
§2 step 4 is the reader-side check of the same fact, and `backup.verify`
sweeps slabs (not pages — pages scatter across slabs and cost egress) on a
rotating schedule as the independent-author control.

**Closure and admission.** The generation's closure for this entry is: the
emitted map object and its chunks, every map object on its chain AND each of
their chunks, and every slab any row of the materialised NEW map names. The client computes it while
the map is in memory and declares it in the signed roster exactly as chunk
closures are declared today. The gateway verifies that every declared object
exists, is bound, and is either uploaded or reused — it does NOT parse maps
and cannot know that an undeclared slab is referenced. **That is the trust
boundary**: closure completeness for PageDb is a CLIENT property, enforced by
`assert_map_closure_declared` on the exact bytes about to be signed (test 6),
because the failure mode of getting it wrong is worse than a late typed
failure: an uploaded slab NOT in the declared closure is an Upload claim
outside the committed set, which `CLOUD_PLANE_V2.md` §5 Commit ABANDONS to
`DeletePending` — the bytes are destroyed promptly while the client has
reported success. One buggy client version would time-bomb every generation
it publishes. So the client also runs a **post-commit self-audit**: after
`publish()`'s readback confirms LANDED, materialise the new tip from map
objects only (the cache-rebuild cost class, no slab fetch) and assert every
slab it names was in the declared closure. The audit is DURABLE: the store
records `audit_pending(generation)` before the publish is reported complete
and clears it only when the audit passes, so a crash between LANDED and the
audit resumes it at boot rather than losing it. What a failure means and
what the corrective is, stated without the reassurance draft 3 gave:

- The abandoned slab's object id is already `DeletePending` and will be
  refused on any re-presentation; the live database has advanced past the
  capture snapshot, so the live file is NOT a source for those bytes. The
  only faithful source is the sealed object still in local staging.
- The corrective is a NEW generation: read the abandoned slab back from
  staging, re-seal it under a fresh object id, re-point the affected map
  rows to it in a Patch whose `prev` is the landed tip, and publish. Staging
  retention for a generation therefore does not end at publish (below).
- The landed generation is marked `closure_incomplete` in the LOCAL ledger
  and on `backup.status`. The mark is local: nothing in the account state
  carries a client-authored incompleteness fact, so another device (or this
  one after reinstall) enumerating restore points from the cloud would
  otherwise offer it. Therefore restore-point enumeration on EVERY device
  runs the same map-only audit (materialise the tip from map objects, assert
  every named slab is in that generation's declared roster — the cache-
  rebuild cost class) before offering a PageDb-bearing generation, and a
  generation that fails it is listed as unrestorable, not offered. A restore
  forced past that fails typed when the abandoned slab cannot be fetched;
  the page is never written.
- Staging retention for a generation ends after its audit passes OR when
  retention retires the generation; a device that never returns leaves an
  unrestorable generation that every enumerator refuses, not a silent one.

Test 6 is that audit and that corrective, not a document. Before any byte is staged, the client
projects the whole generation's closure count across ALL entries (for a
PageDb entry: named slabs + chain roots + their chunks, from the map in
memory) (chunk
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

The window between a landed `HeadCas` and the readback that confirms it (or
a lost response reconciled on a later tick) leaves the cache holding the
PREVIOUS head's map. A capture in that window emits a Patch whose `prev` is
the previous tip — and its publish names the previous head as
`expected_head`, which the `HeadCas` expected-head fence (`CLOUD_PLANE_V2.md`
§5.4) refuses typed; the readback then adopts the true head, the cache
misses on its key, and the next capture re-materialises. **The invariant this
design leans on, stated once: a Patch's `prev` is the tip of the head its
publish names as `expected_head`, and the `HeadCas` fence is what turns the
window into a typed refusal rather than a fork.** A crash between the LANDED
journal append and the cache write is a cache miss, nothing worse.

**Restore.** Materialise the map (§2, typed failures), then write pages in
index order, fetching each slab once (slabs are closure members, so
`StagingSource::find` resolves them exactly as it resolves chunks today),
verifying every page against its row per §2 step 4, and truncate the file to `page_count × page_bytes`. Header offsets 27 and 95 are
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
  map: `L = live_slabs`, per-slab live-page counts, and `C = ⌈page_count /
  SLAB_PAGES⌉`.
- **What pigeonhole actually gives.** `H = SLAB_PAGES/2`. If `x` slabs
  hold ≥ `H` live pages then `x·H ≤ page_count ≤ C·SLAB_PAGES = 2C·H`, so
  `x ≤ 2C` and the number of under-half slabs is `u ≥ L − 2C` — at least,
  equality attainable. That is all it gives: it does NOT supply `k` under-
  half slabs for an arbitrary `k`, which is where draft 3's "net ≤ −1 for
  every D" was false (population of `2C−1` exactly-half slabs plus a few
  under-half ones, large `D`: kills are capped by `u`, the stream adds
  `⌈D/S⌉` slabs, net positive).
- **Liveness is projected POST-capture, not read from the head.** After
  sweep 1 the dirty set is known, and every dirty page's row will leave its
  old slab; so per-slab liveness (and `u`, and `L`) are computed on the head
  map WITH the dirty rows removed. Judged on the head map alone, a slab that
  is half live now could be a quarter live after this capture and the
  "all survivors are ≥ half live" branch below would be false.
- **Repack rule.** While projected `L > 2C`: select projected-under-half
  slabs in ascending projected liveness order, and keep selecting until `k ≥ ⌈(D + moved_k)/SLAB_PAGES⌉
  + 1` (the point at which kills exceed the slabs the stream will add by
  one) or every under-half slab is selected. The predicate is reached within
  `2⌈D/SLAB_PAGES⌉ + 3` kills: each extra kill adds fewer than `H` pages to
  the stream (under-half by selection) but one to `k`, so `k` overtakes
  `⌈(D + moved_k)/SLAB_PAGES⌉ + 1` by then; moved pages are therefore at
  most `(2⌈D/SLAB_PAGES⌉ + 3)·H ≈ D + 1.5·SLAB_PAGES`. `kills = |selection|
  ≤ u`, always feasible. Their live pages are copied in sweep 2 (§3),
  packed into the SAME append stream as the dirty pages, and emitted as
  ordinary Patch rows. The digest index excludes selected slabs (§3), so
  nothing reuses into one, and the capture asserts in memory before sealing
  the map that no row names a selected slab and `kills == |selection|`.
- **Progress, counted.** With `q` full new slabs and a short tail, the
  stream adds `q + 1 = ⌈(D + moved)/SLAB_PAGES⌉` slabs and kills `k`; net
  `ΔL = q + 1 − k`. Where the predicate was reached, `ΔL ≤ −1`. Where it
  was not, every projected-under-half slab was killed; the survivors are
  exactly the slabs projected ≥ half live, the projection IS their post-
  capture liveness, and the stream slabs are full except the tail — so
  pigeonhole on the post-capture population gives `L ≤ 2C + 1`. There is no
  third case. (The dead-page potential `Φ` of draft 4 is the same fact in
  other units — `ΔΦ = SLAB_PAGES·ΔL` up to the tail — and was only worth
  stating because draft 4's budget rule could sit at `ΔΦ = 0` for two
  captures; the predicate rule cannot.)
- **Page-version age.** After the `2C` rule, also select every still-live
  slab with dead slots first observed at least 14 days before the capture
  (`PAGE_VERSION_MAX_AGE_MS`, a product rule, not configuration). Death times
  are durable per entry and slab, updated in the same store transaction as
  the new head map: preserve the first observation while dead slots remain,
  clear it on full revival or when the slab leaves the head. Count distinct
  referenced offsets, not map rows, against the slab's actual slot count
  (including short tail slabs). Missing records start at the current capture;
  this deliberately gives upgraded, restored and new machines a conservative
  observation window rather than triggering a mass repack. Status exposes
  the oldest known still-dead version's age in days (null when unknown), and
  each capture logs its age-rule slab count. Repacking removes the old slab
  from the newest backup's closure; the cloud's existing 7-day retention and
  7-day reclamation grace then allow its deletion.
- **Cap escalation.** The §3 generation-wide projection runs AFTER sweep 1
  (when `D`, hence the new-slab count, is known) and before any byte is
  staged. If the projected closure would exceed 65,536, the selection is
  extended past under-half slabs — moving ANY slab consolidates, it just
  costs more pages — until the projection fits, so the capture that would
  drain the excess is never the one refused. Only if a single entry's
  `2C + 1` alone cannot fit does the typed refusal fire, and `catalog::plan`
  already refuses that at enrolment. Live-page conservation puts the true
  worst `L` near `2.02·C`, well inside the cap for every admitted entry.

- **Bound, stated honestly.** After a burst of `B` re-dirtied pages that
  found `L ≤ 2C`, `L` can rise to at most `2C + 1 + ⌈B/SLAB_PAGES⌉` and
  returns to `≤ 2C + 1` within `⌈B/SLAB_PAGES⌉` further captures, regardless
  of what those captures dirty (each is `ΔL ≤ −1` net of its own `D`, or
  ends at `≤ 2C + 1` outright). So the standing ceiling is `2C + 1 + ⌈D_max/SLAB_PAGES⌉` with the
  lag after a burst explicit — an amortised ceiling, not a per-capture
  invariant. A PageDb entry's closure is then ≤ `L + 31 roots + their
  chunks`. `catalog::plan` refuses a PageDb entry whose `2C` alone exceeds
  49,152 with a typed reason before any capture — at 4 KiB pages (256-page
  slabs) a 24 GiB database, at 16 KiB 96 GiB, at 32 KiB (128-page slabs)
  96 GiB, at 64 KiB (64-page slabs) 96 GiB — and the generation-wide
  projection in §3 is the real gate for the sum across entries.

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
2. **Acceptance gate.** 31 captures produce 30 Patches then a Base. At every
   step, RESTORE from the published tip into a fresh file (per-page digest
   check on) and assert byte-equality with the CAPTURE-TIME SNAPSHOT IMAGE
   the pass read (retained by the harness), header offsets 27 and 95 masked
   — not with the live file, which a non-quiesced owner keeps moving, and
   not by digest equality, which would not see a wrong `(slab, offset)`.
   Also assert the declared closure count equals the materialised map's
   named-object count at every step. Three injected arms at every step: (a) HeadCas
   never lands — the next capture materialises from the published head and
   its map names no object the failed step sealed; (b) HeadCas LANDS and the
   response is lost — the cache write is skipped, the next capture either
   reconciles to the true head through the readback and re-materialises, or
   is refused typed at the expected-head fence, and NEVER publishes a Patch
   whose `prev` is not the head's tip; (c) a capture started inside the
   landed-but-unconfirmed window is refused typed and re-plans; (d) a crash
   between LANDED and the self-audit — the audit resumes at boot from
   `audit_pending`, and staging still holds the generation's objects.
3. Shrink: a VACUUM that drops `page_count` yields tombstones; restore yields
   the shorter file byte-exact; a synthetic map with a middle hole is refused
   `page_map_incomplete`.
4. Moved content: pages whose content moved to another index are reused by
   digest, not re-uploaded (zero new slabs for a pure move); the digest index
   is rebuilt per capture (a stale index from a previous head is never
   consulted, and a moved-then-retired slab is caught by the closure assertion).
5. Cache rebuild from map objects alone: with every slab in staging deleted,
   the cache rebuild succeeds and the next capture is incremental (no fetch
   phase). Cache key: the same `seq` under two different tips must not hit.
6. Step-4 and the pre-seal bind checks fire: plant a row whose `(slab, offset)` points at a different
   page of a correctly authenticating slab and require
   `page_digest_mismatch` with NO byte written to the target; plant an
   offset past `raw_len` and require `page_map_row_out_of_range`; corrupt
   one digest-index entry's LOCATION in memory, leaving its digest intact,
   and require the pre-seal Reuse check (against the head map) to refuse the
   capture with no map sealed.
7. Closure completeness is a CLIENT property with two controls:
   `assert_map_closure_declared` on the roster bytes about to be signed
   (an omitted slab is refused by the assertion, not the gateway), and the
   post-commit self-audit (publish an inconsistent declaration against
   `MemRows`, and the audit must fail loudly in the same tick — the arm that
   proves a buggy client is caught at publish, not at restore). A third arm
   runs the corrective: the landed generation reads `closure_incomplete`,
   the abandoned slab is re-sealed from staging under a fresh id, the
   corrective generation publishes, and restore from it is byte-exact while
   restore from the marked one fails typed.
8. Restore from a map whose chain is missing one patch, or whose `prev.seq`
   is not `seq − 1`, fails typed (`page_map_chain_broken`), never yields a
   file.
9. Repack: an insert-only table over a churning neighbour for 100 captures,
   including both panel counterexamples (constant `D = SLAB_PAGES/2` over
   slabs just under half live; `2C−1` exactly-half slabs plus a few under-
   half ones with `D` at 10% of the file) and `D ∈ {0, 1}` captures. Assert
   the dichotomy: on every capture that starts over `2C`, either the
   predicate was reached and `ΔL ≤ −1`, or every under-half slab was killed
   and `L ≤ 2C + 1` after; include the draft-4 stall schedule (all under-
   half slabs at `H − 1`, constant `D` in the flat band) and the draft-5
   counterexample (half-full survivors drained below half by the capture's
   own dirty set, `D = page_count/2` uniform) and assert neither stalls; after any burst `B`, `L ≤ 2C + 1` within `⌈B/SLAB_PAGES⌉`
   captures; a cap-escalation arm where the projection would exceed 65,536
   and the capture still proceeds; no
   row of any new map names a selected slab; restore equals the snapshot
   image byte-exact. Regression tests cover drain progress, exclusion of selected
   slabs from the digest index, and step-4 refusal of a repack page sourced from
   the live file after the transaction under a concurrent writer.

## 7. Decisions on draft 1's open questions (panel recommendations adopted)

1. **256 pages per slab at 4 KiB and 16 KiB pages** (`SLAB_PAGES` shrinks
   with page size under the 4 MiB plaintext cap, §1). Larger slabs worsen dead-page retention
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
| Rows carried a digest only; a Reuse claim needs `wire_len`/`wire_b3` (regression of the region-addressing design's full-ObjRef rule) | `SlabRef` carries the full ObjRef plus wire bindings |
| "One reference" vs a 150 MB base under the 16 MiB wire cap | roots + row chunks in §2; chunks are closure members and counted |
| Cache keyed by `(entry, seq)` is ambiguous across failed attempts; poison-filter drop unjustified unless the cache is write-after-commit | §3 cache: key includes the tip's content digest; written only from published maps after HeadCas readback; that rule is what retires the filter |
| Digest index persisted across heads could name a GC'd slab | §3: the index is a per-capture projection of the head's map, discarded after |
| Live slab count is unbounded under append/freelist patterns; compaction cannot be deferred | §4: measured liveness, repack trigger and budget, stated bound, `catalog::plan` refusal re-derived |
| Test 6 claimed the gateway detects an omitted slab; it verifies declared objects, not map semantics | §3 trust boundary; test 6 is a client assertion with a documented second arm |
| Per-entry refusal did not apportion the shared 65,536 across entries | §3: generation-wide closure projection before staging, typed refusal |
| Test 2 lacked a lost-publish arm | §6 test 2 hardened; it is the acceptance gate |

Draft 2 panel (ct_…64418a5fa6c0, five seats) and folds:

| finding | fold |
|---|---|
| Repack re-read live pages AFTER the hash pass's read transaction ended; a page rewritten in between became a move row carrying a stale digest | §3: map and repack selection first, then one pass under one snapshot copies dirty and repack pages alike; a repack page whose snapshot digest differs is emitted as dirty |
| Nothing verified that the bytes at `(slab, offset)` hash to the row's digest; a wrong binding restored silently | §2 step 4: per-page range and digest check on every read, typed |
| The bound was not maintained: with `D` under half a slab and slabs just under half live, one kill and one fresh slab net zero while `⌈D/256⌉` still accrues | §4: kills `k = ⌈D/(SLAB_PAGES/2)⌉ + 2` among under-half slabs (exist by pigeonhole), moved pages share the dirty stream, net ≤ −1 per capture; bound restated as an amortised ceiling with the burst term |
| Closure omitted the chain predecessors' chunks | §3 closure names every chain object AND its chunks |
| Map objects had no wire type; `Index` has no 16 MiB cap in the type table; "gateway unchanged" was false | `ObjectType::PageMap` (16 MiB) named as the one server change; `SLAB_PAGES` derived from `page_bytes` under the 5 MiB Slab cap |
| 32,768 slabs is 16 GiB at 4 KiB pages, not 64 GB | §4 threshold 49,152 with the page-size dependence stated |
| Cache-window safety rested on a fence the document never named | §3 states the invariant and cites the `HeadCas` expected-head fence |
| An undeclared slab is ABANDONED at Commit, so one buggy client time-bombs every publish | §3 post-commit self-audit; test 6 gains the arm that proves it fires in the publish tick |
| Test 2 compared digests, which cannot see a wrong binding, and lacked the landed-but-lost arm | §6 test 2: byte-exact restore per step, three injected arms |

Draft 3 panel (ct_…63ce6dc9c958, five seats) and folds:

| finding | fold |
|---|---|
| "net ≤ −1 for every D" was false: `k` was never bounded by the under-half slabs that exist; pigeonhole gives only `u ≥ L − 2C` | §4: kills = selection ≤ `u`, budget `M = D + SLAB_PAGES`; progress restated as a potential (dead-page) argument with the post-burst lag explicit |
| `SLAB_PAGES` was derived from the 5 MiB WIRE cap; the 4 MiB PLAINTEXT cap makes 80-page slabs at 64 KiB unsealable | §1: `min(256, ⌊4 MiB/page_bytes⌋)`; §4 page-size table recomputed |
| "server changes: the type table only" was false: the closure-member allowlist is `Chunk \| Slab`, the edge's publication class excludes PageMap | Intro enumerates the four server changes from the code that names types |
| The digest index could reuse into a slab selected for killing, voiding the kill count | §3: index built from the map MINUS selected slabs; in-memory assertion that no new row names a selected slab |
| Self-audit's corrective was overstated: the abandoned id is poisoned, the live file has advanced, staging is the only source; no crash window between LANDED and audit | §3: durable `audit_pending`, corrective = re-seal from staging under a fresh id in a new generation, landed generation marked `closure_incomplete`; staging retention ends at audit pass |
| Step 4 listed the self-audit as a byte reader (it reads maps only) and missed that capture Reuse never reads bytes | §2 step 4: reader set corrected; `backup.verify` page sampling named as the detection path; verify-before-write stated as a requirement |
| Test 2 compared against the live file (flaky unless quiesced), had no step-4 regression test, no LANDED→audit crash arm, no closure-count assertion | §6: snapshot-image baseline, arm (d), test 6 for step 4, closure count asserted |

Draft 4 panel (ct_…6113a15308a0, four seats; "no design-invalidating blockers remain") and folds:

| finding | fold |
|---|---|
| The repack budget needs `D`, which only the hash pass produces, but the selection had to precede the pass | §3: two sweeps under one transaction — hash, select, copy |
| Draft 4's budget rule could sit at `ΔΦ = 0` for two consecutive captures; lag was up to ~3× the stated bound | §4: selection by the progress predicate (`k ≥ ⌈(D+moved)/S⌉ + 1`), reached within `2⌈D/S⌉ + 3` kills; the (a)/(b) dichotomy is now exhaustive and `Φ` is retired |
| Server-change list missed the DO's own publication-class test (`0..=3`) and the "not Chunk or Slab" strings | Intro items (d) and (e) |
| Page sampling in `backup.verify` was no detection story (99%/30 captures needs 14% of pages per run) | §3: 100% pre-seal bind checks on fresh and Reuse rows, zero I/O; `backup.verify` sweeps by slab as the independent control |
| At the admitted boundary a single-capture burst could push the closure past 65,536 with the draining capture being the one refused | §4 cap escalation: projection after sweep 1, selection extended past under-half slabs until it fits |
| `closure_incomplete` is local-only; another device would offer the marked generation; staging pinned forever if the device never returns | §3: every enumerator runs the map-only audit before offering; staging retention ends at audit pass OR retirement |

Draft 5 panel (ct_…6fd1a2b0ac18, four seats; proved the `2⌈D/S⌉ + 3` kill bound is reached and tight) and folds:

| finding | fold |
|---|---|
| Branch (b) measured liveness on the head map, but the capture's own dirty set drains survivors below half; `L ≤ 2C + 1` after was false | §4: liveness, `u` and `L` are projected post-capture (head map minus dirty rows) before selection; the pigeonhole then holds on the population that exists after the capture |
| §2 step 4 still said `backup.verify` samples pages while §3 said it sweeps slabs | §2: rotating slab sweep that checks every row naming the swept slab |
| The pre-seal Reuse check compared a row against the index entry it was copied from — vacuous against index corruption | §3: Reuse rows are checked against the materialised head map (index-keyed, a different structure); test 6 mutates the index location only |
