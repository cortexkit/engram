# Paged publication declarations

Status: design draft 2, not implemented. Written 2026-09-30. Follows `OBJECT_BUDGET.md`, whose review concluded that the declaration must be paged on the wire, with a commitment, before any larger change. Draft 1 was reviewed by Athena the same day; its findings are folded in and listed at the end.

## Problem

`HeadCasBegin` carries the whole `PublicationDeclaration` (entries, closure, support) in one signed request, bounded by the Worker's 16 MiB + 64 body cap: at most `PUBLICATION_DECLARATION_OBJECT_CAPACITY` = 63,181 closure objects in a pessimistic shape. The account object stores it as 512 KiB chunks (`v2_publication_declaration_chunks`), and every `HeadCasPage`, every replayed page and `HeadCasCommit` reassemble and parse the whole declaration (`SqlRows::publication_declaration`, engram-worker `rows_sql.rs`) to check one page against it or to read its length. Commit cost is therefore O(N²/256) in closure size N; it is already ~1-1.6 s per page at ~55k objects. `PublicationDeclaration::validate` (engram-core `client_ops.rs`) needs the whole declaration in memory.

## Design

The client sends the declaration's records only in pages and commits to all of them at Begin. The Worker validates each page incrementally and checks the totals and the commitment at Commit. No stored declaration, no reassembly.

### Record stream and canonical order

Sections in order: E entry records, N object (closure) records, S support records. Within a section, strictly increasing keys: entries by pseudonym, objects by id, support by (entry, object). Today's builder (engram-core `publish.rs`) sorts only the closure; entries and support follow split order. The client must therefore normalise order **at send time** (not only at construction), because a `PublicationPlan` journaled at capture by an older binary holds the old order. The client also runs `validate()` and a canonical-order check on the full declaration before Reserve, so an honest client never reaches a Worker refusal.

### Page framing

Pages are fixed slices: page `k` is records `[256k, min(256(k+1), E+N+S))` of the canonical stream. The Worker refuses a page whose cursor is not a multiple of 256 or whose length is not exactly the slice length for that cursor. Fixed framing makes the chained commitment computable identically on both sides. A page may cross section boundaries (small declarations are one page).

### Canonical encoding and commitment

One shared engram-core function encodes a record canonically (binary, not serde JSON): a tag byte (entry 1, object 2, support 3), then fixed-width fields (16-byte ids, 32-byte hashes, u64 big-endian, u8 object type), and for an entry its disposition as a tag byte plus, for `Skipped`/`Excluded`, a u32 big-endian length and the UTF-8 reason bytes.

`running_0 = BLAKE3::derive_key("engram publication declaration v1", pub_id ‖ device ‖ rank_be ‖ E_be ‖ N_be ‖ S_be)`.
For page k with records r: `running_{k+1} = BLAKE3::keyed_hash(running_k, k_be ‖ concat(canonical(r_i)))`.
`commitment = running_P` where P is the number of pages. When the stream is empty (E+N+S = 0) there are no pages and `commitment = running_0`.

This is the only definition: a chain over fixed pages, not a hash of the concatenated stream.

### Begin

`HeadCasBegin` carries `entry_count`, `object_count`, `support_count` and `commitment` instead of the declaration. Begin checks the caps and sanity: `N > 0 ⇒ E ≥ 1 ∧ S ≥ N`; `S > 0 ⇒ N > 0`. It stores the counts, the commitment, `running_hash = running_0`, `last_key = none`, `objects_supported = 0` in the staged settlement row. A Begin replay compares every field, as today.

### Page: validation with read-your-writes

The shipped handler reads storage while looping over records and applies all effects in one batch at the end, so reads cannot see rows introduced earlier in the same page. The page handler therefore keeps a **page-local overlay**:

- entries declared in this page (pseudonym → disposition);
- objects declared in this page (id);
- per object touched by an edge in this page: its `active_entries` before the page (read once from storage, 0 if declared in this page) and the edges added in this page.

For each record in order:
- **Position:** its kind must match its index (entries at `[0,E)`, objects at `[E,E+N)`, support at `[E+N,E+N+S)`).
- **Order:** strictly greater than the previous record of its section (`staged.last_key` carries the last key across pages). This rules out duplicates without cross-page lookups.
- **Entry:** `InsertGenerationEntry` as today, with a new column `edges_seen = 0`.
- **Object:** the existing per-object checks (row exists, closure-member type, matching binding, state; Claimed bound to this pub_id), plus an explicit refusal if `object_id == staged.manifest_id` (the manifest is never a closure member). Then, as today: set the pending binding's `in_closure`, `InsertSupport(active_entries = 0)`, refcount +1, clear `unreferenced_since`.
- **Support edge:** the entry must be in the overlay or exist in `generation_entries` for (device, rank) with disposition `Captured`; the object must be in the overlay or have a support row for (device, rank). Then `InsertEntrySupport`, `active_entries` +1 (SQL delta), and `edges_seen` +1 as a **SQL delta update** (not read-modify-write).
- After the loop: `objects_supported += |{objects whose before-page active_entries was 0 and that gained ≥ 1 edge in this page}|` (each object counted once).
- Fold the page into `running_hash`, store `(pub_id, page_index, page_digest)` in a replay table, advance cursor and `last_key`, all in the one `apply` batch.

### Replay

A page whose `page_index < staged.cursor / 256` is a retry: the Worker recomputes the page digest and compares it with the stored one; equal → answer as before; anything else → `publication_page_mismatch`. Replay of Begin as today.

### Commit

Requires `staged.cursor == E+N+S`, `running_hash == commitment`, `objects_supported == N`, and no entry with `edges_seen != object_count` (one keyed query over ≤ 4,096 rows, paged if needed). As a belt-and-braces check, also no support row of (device, rank) with `active_entries = 0` (an indexed existence query). Then the existing commit effects, minus `DeletePublicationDeclaration`, plus deleting the replay rows.

### Abort on a structural refusal

Today `validate()` refuses before any row exists. Paging moves structural refusals after a Staged generation is installed, which would wedge (device, rank) until reservation expiry (12-48 h). So any structural refusal on a page (order, position, missing endpoint, non-Captured edge, manifest in closure, commitment or counter mismatch at Commit) marks the publication expired in the same response, and the existing expiry rollback (`expire_staged_publication_page`) unwinds it on the next alarm. A mismatching replay does not abort (it may be a stale duplicate).

### Cleanup couplings

- `publication_task_key_from_effects` finds the publication key for `ClearTask(PublicationMaterialize)` from `DeletePublicationDeclaration` in materialize's terminal batch, which has no other pub_id carrier. Replace it with a new `ClearPublicationReplay(pub_id)` effect (deletes the replay rows) that carries the key, and emit it on every path that emitted the declaration delete, including an empty final materialise page.
- Expiry rollback: drop `DeletePublicationDeclaration`, add `ClearPublicationReplay`; the new staged-row fields go with `ClearStagedSettlement`, `edges_seen` goes with `DeleteGenerationEntry`. Remove the `UpdateReservation{Expired}` chunk hook in `apply_publish_effect` and MemRows' declaration handling.
- Schema: `ALTER TABLE` migrations for the new columns (`CREATE TABLE IF NOT EXISTS` adds none), a new replay table, and dropping `v2_publication_declaration_chunks`.

Nothing outside the publish path reads the stored declaration (reconstruction, reattest, `/state`, the alarm, sweep, materialise and expiry rollback are row-driven; the rest only delete it), per the review.

## Caps and related limits

This removes `PUBLICATION_DECLARATION_OBJECT_CAPACITY`; the effective limit returns to `PUBLICATION_OBJECT_CAP` (65,536). Raising the object cap is a separate change that must also re-price reuse-only claim batches in `publication_reservation_lifetime_ms` (engram-module `cloud.rs`, which refuses near ~82k objects), raise `PUBLICATION_SUPPORT_CAP` (2^20), and measure Durable Object row work and storage.

## Deployment

Wire change on both sides; pre-release, so a clean cutover with no dual path. Deploy the Worker and module in the same window while `publishing=idle`. A publication begun under the old protocol and not committed is refused at its next request and recaptured.

## Proof

- Real-Worker publish and restore of a generation whose declaration exceeds 16 MiB (inflated entries or a lowered test cap).
- One refusal test per check, each with a mutation removing it: out-of-order record, duplicate object across a page boundary, duplicate object within a page, edge to an undeclared object, edge to a non-Captured entry, **two edges to one object in one page while another object has none** (the counter case), per-entry edge count mismatch, object without support, manifest in closure, commitment mismatch (one altered record), non-canonical page framing, replayed page with different content. Each refusal must also be shown to abort (generation rolled back on the next alarm).
- Page 0 crossing all three sections (the one-entry, one-object, one-edge fixture) is accepted.
- An older journaled plan in split order is normalised and publishes.
- Commit time measured at ~60k objects before and after.
- Crash safety: kill between pages and resume; replay of the last page; replay of Begin.

## Draft 1 review findings addressed

The commitment was defined two incompatible ways and the encoding was unspecified (now one chained definition, fixed framing, shared binary encoding). Keyed reads could not see rows from the same page, refusing every one-page declaration, and two edges to one object in a page could double-count `objects_supported` so an unsupported object passed (now a page-local overlay and distinct counting, plus a Commit existence check). `edges_seen` must be a SQL delta. The builder does not emit canonical order (normalise at send time). Structural refusals would wedge a Staged generation (now abort into the expiry rollback). The materialise task key carrier and the schema migrations were missing. The manifest-in-closure check is kept explicitly.
