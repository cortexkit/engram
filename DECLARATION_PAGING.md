# Paged publication declarations

Status: design, not implemented. Written 2026-09-30. Follows `OBJECT_BUDGET.md`, whose review concluded that the declaration must be paged on the wire, with a commitment, before any larger change (the review's "B done properly").

## Problem

`HeadCasBegin` carries the whole `PublicationDeclaration` (entries, closure, support) in one signed request, bounded by the Worker's 16 MiB + 64 body cap: at most `PUBLICATION_DECLARATION_OBJECT_CAPACITY` = 63,181 closure objects in a pessimistic shape. The account object stores it as 512 KiB chunks (`v2_publication_declaration_chunks`), and every `HeadCasPage`, every replayed page and `HeadCasCommit` reassemble and parse the whole declaration (`SqlRows::publication_declaration`, engram-worker `rows_sql.rs`) to check one page against it or to read its length. Commit cost is therefore O(N²/256) in closure size N; it is already ~1-1.6 s per page at ~55k objects. Validation of the membership graph (`PublicationDeclaration::validate`, engram-core `client_ops.rs`) needs the whole declaration in memory.

## Design

The client sends the declaration's records only in pages, and commits to all of them in advance. The Worker validates each page incrementally with keyed reads and checks the totals and the commitment at Commit. No stored declaration, no reassembly.

**Record stream.** Unchanged content and order: all entry records, then all closure (object) records, then all support records, exactly as `PublicationDeclaration::page` emits them today. Canonical order within each section: entries by pseudonym, objects by id, support by (entry, object). The client sorts; the Worker enforces strictly increasing keys within a section, which also rejects duplicates without a lookup across pages (see below).

**Begin.** `HeadCasBegin` carries, instead of the declaration: `entry_count`, `object_count`, `support_count` (each within its cap), and `commitment` = BLAKE3 in derive-key mode (context `"engram publication declaration v1"`) over the canonical encoding of the full record stream (length-prefixed records). Begin stores these in the staged row, with `running_hash` = the keyed hasher's initial state marker, `last_key` = none, and counters zero. Replay of Begin compares all fields, as today.

**Page.** `HeadCasPage { pub_id, cursor, records }` as today (1..=256 records). The Worker requires `cursor == staged.cursor` (or answers a replay, below), then for each record in order:
- Section order: a record's section may not precede the previous record's section; the section boundaries are fixed by the counts (records `0..E` are entries, `E..E+N` objects, then support). A record of the wrong kind for its position is refused.
- Strictly increasing key within the section relative to `staged.last_key` (carried across pages). This makes duplicate entries, objects and edges impossible without keyed reads.
- Entry: inserted as today (`InsertGenerationEntry`), with a new `edges_seen = 0` counter.
- Object: the existing per-object checks (object row exists, closure-member type, binding and state; Claimed must be bound to this pub_id), then `InsertSupport(active_entries = 0)`, refcount +1, `unreferenced_since` cleared, as today.
- Support edge: keyed read of the child's `generation_entries` row for (device, rank, entry): must exist and be `Captured`; keyed read of the child's support row for (device, rank, object): must exist (so the object was declared, since objects precede support). Then `InsertEntrySupport` and `active_entries` +1 as today; the entry's `edges_seen` +1; and if the support row's `active_entries` goes 0 → 1, `staged.objects_supported` +1.
- The page's canonical bytes are folded into `staged.running_hash`: `running = BLAKE3_keyed(running || page_index || canonical(records))` — defined so the client computes the same value page by page. (Alternatively a single incremental hasher state; state serialization is awkward in the Worker, so chain per page.) `commitment` is defined as the final chained value, not a hash of the concatenated stream, so both sides compute it the same way.
- Store `(pub_id, page_start, page_digest)` in a small replay table.
- All of the above plus the cursor advance in one `apply` batch, as today.

**Replay.** A page with `cursor + len <= staged.cursor` is a retry of an installed page: the Worker recomputes its digest and compares it with the stored `page_digest` for that `page_start`; equal → answer as before, anything else → `publication_page_mismatch`. No reassembly.

**Commit.** Requires: `staged.cursor == E + N + S`; `running_hash == commitment`; `objects_supported == N` (every object has at least one edge); and for every entry, `edges_seen == object_count` (≤ 4,096 entries: one keyed query of mismatches, paged if needed). Then the existing commit effects, minus `DeletePublicationDeclaration`, plus deleting the replay rows.

**What the commitment buys.** The client signs (through the publish envelope) a single value that fixes the whole closure before any row is installed, so a page cannot be altered, dropped or reordered without Commit failing; the incremental checks give the same structural guarantees `validate` gives today (no duplicates, every edge's endpoints declared, per-entry counts exact, every object supported).

## Caps and related limits

With the body cap gone, the binding limits become `PUBLICATION_OBJECT_CAP` (65,536), `PUBLICATION_SUPPORT_CAP` (2^20), and `publication_reservation_lifetime_ms` (engram-module `cloud.rs`), which prices every claim batch, reuse batches included, at the upload rate and doubles the estimate against a 48 h ceiling, so it refuses at roughly 82k objects. This design removes `PUBLICATION_DECLARATION_OBJECT_CAPACITY` (the effective limit returns to 65,536). Raising the object cap is a separate, later change that must also: price reuse-only claim batches at their measured cost, raise the support cap, and be measured for Durable Object row work and storage (O(closure) rows per retained generation).

## Deployment

Wire change on both sides; pre-release, so a clean cutover with no dual path. Deploy when no publication is in flight (`publishing=idle`), Worker and module in the same window. A publication begun under the old protocol and not committed is refused at its next page and recaptured (its reservation expires and is refunded by the sweep).

## Proof

- Real-Worker publish and restore of a generation whose declaration exceeds 16 MiB (a closure above 63,181 objects is not needed: inflate entries or use a lowered test cap).
- Each refusal, one test each with a mutation that removes its check: out-of-order record, duplicate object across a page boundary, edge to an undeclared object, edge to a non-Captured entry, per-entry edge count mismatch, object without support, commitment mismatch (one altered record), replayed page with different content.
- Commit time measured at 60k objects before and after (expected: per-page cost flat instead of growing with N).
- Crash safety: kill between pages and resume; replay of the last page; replay of Begin.

## Open questions for review

1. Is the chained per-page hash with strictly increasing keys sufficient to give everything `validate` gives, against a hostile or buggy client? Is anything else checked today only because the whole declaration was present?
2. Are the per-edge keyed reads (entry row, child support row) affordable per page at 256 records, and correct under replay?
3. Does anything else read the stored declaration (reconstruction, reattest, status) that this removes?
