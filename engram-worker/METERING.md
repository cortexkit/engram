# Engram worker cloud metering

Engram measures each account's cloud usage and delivers it as
`CloudUsageFact` events to the account service's usage ledger, per the
contract in `subconscious/docs/cloud-usage-accounting.md`. Pricing reads the
ledger; this worker only measures and delivers raw quantities.

The pieces:

- `src/metering.rs`: the resource registry, the storage fold, the watermark
  rule, and the ingest's wire shapes. Pure code, no SQL or I/O.
- `src/usage_rows.rs`: the usage buffer in the account Durable Object's SQL
  state.
- `src/account_do.rs`: the end-of-request flush, the drain on the account
  alarm, and the `USAGE_INGEST` service binding call.

## Registry and sources

Every fact is one resource for one account and one UTC hour. All quantities
are blind account totals: no catalog, path, object type or other
content-shaped dimension exists.

| Resource | Contract class | Source | Exact? |
| --- | --- | --- | --- |
| `r2_storage_byte_hours` | derived | The transactional `used_bytes` register, folded over completed UTC hours. The fold runs inside the storage transaction of every effect that writes the register, so the gauge is constant between two fold calls. | Exact at the request clock's millisecond resolution (see "Decimal quantities"). |
| `r2_class_a_ops` | counted | Object PUTs: one per new `Upload` claim a claim batch admits (see below). Wrapper PUTs: the edge's meter post. Delete-intent PUTs by the delete executor and purge LIST calls: counted in the account object. | Known undercount: retried object PUTs are not seen. |
| `r2_class_b_ops` | counted | Object and wrapper GETs, hits and misses, and the wrapper PUT's existence HEAD: the edge's meter post. The existence HEAD before each object PUT: one per new `Upload` claim. The HEADs the publish route makes to verify uploads and the delete executor's HEADs: counted in the account object. | Undercount of the same retried PUTs (their HEADs), and the second HEAD the edge makes when a conditional PUT loses a race. |
| `worker_requests` | counted | Client requests the edge forwards to the account object (the object sees the edge's marker header; unauthenticated sync is counted on its first hop), edge-only GETs and wrapper PUTs via the meter post, and one per new `Upload` claim for its PUT. | Undercount: retried PUTs, requests the edge refuses before forwarding (bad token, oversize body), and session-domain uploads. |
| `do_requests` | counted | One per account-object fetch, the edge's meter posts included (each is a real billed request), and one per alarm invocation except the drain's own. | Exact except the drain's own wake. |
| `do_sql_rows_read` | approximated in the contract | The SQLite cursor's `rows_read` for every statement the account object issues through `CountingSql`: route reads, reads made by write statements, and the usage buffer's own reads. | Exact for the account object's SQL (the same counters Cloudflare bills), except the one statement that records a request's totals. The session Durable Object is not metered. |
| `do_sql_rows_written` | approximated in the contract | The cursor's `rows_written`, likewise, including the usage buffer's own writes. | Exact likewise; the recording statement itself is added as one row. |
| `egress_bytes` | counted | Bytes of object and wrapper GET bodies, from the edge's meter post. R2 egress costs us nothing, but the contract registry lists the resource. | Exact for those bodies; account-object JSON responses are not counted. |
| `worker_cpu_ms` | approximated | Not emitted: workers-rs exposes no trustworthy per-account CPU clock, and no value is fabricated. | n/a |

`do_storage_byte_hours` and `do_compute_gb_s` are in the contract registry
and are not emitted either.

R2 `DeleteObject` is a free operation in Cloudflare's price list, so the
deletes made by the delete executor, intent revokes and purge are not
counted as class A.

### Object PUTs and claim batches

Object PUTs run at the edge with no Durable Object call: the edge checks the
claim receipt instead, and that invariant is kept. The account object counts
them when it admits the claim that authorises them: each claim batch counts
its NEW `Upload` claims (`upload_claim_count` in `rows_sql.rs`), recorded in
the claim batch's own storage transaction. Reused objects are not uploads. A
retried claim batch reports its uploads as `upload: true` again so the
client may resend them, but creates no new claim and counts nothing.

So the count is an undercount, never an overcount: a PUT the client retries
after a lost response, or resends because a batch was retried, is a real R2
operation the account object does not see. Only the edge sees every PUT, and
a meter call per PUT is the Durable Object round trip the upload path is
designed to avoid. Session-domain uploads use a different claim path and are
not counted yet.

### The edge's meter post

For work it does without the account object (object and wrapper GETs,
wrapper PUTs), the edge posts a `MeterDelta` to the account object's `/meter`
route before answering. The post is fail-open: any failure is logged and the
user's response is served anyway. A lost post undercounts that one request.

## Durable state

All reads are keyed or paged, like every other v2 table.

- `v2_usage_open`: one row per UTC hour still accepting counts, one column
  per counted resource. Each request adds its totals with one UPSERT.
- `v2_usage_facts`: one row per (resource, hour) emission, plus correction
  rows (`kind`, `supersedes`, `reason` columns). `state` is pending (0) or
  flagged (1); settled facts are deleted. Indexed by
  (state, period_start, fact_key) for the drain and by period_start for the
  watermark probe. The ledger's `factId` is derived when the fact is sent,
  because it embeds the account id, which a new account has not recorded
  when its first facts are made.
- `v2_usage_meta`: one register row: the emission watermark, the open floor,
  the maintained pending and flagged totals, and the storage fold state
  (last completed hour, gauge, last observation time, and the byte
  milliseconds of the incomplete hour, stored as text because it can exceed
  an SQLite integer).
- The drain task: a `v2_tasks` row of kind 20, outside the shared `TaskKind`
  enum, scheduled by the same alarm re-arm as every other task.

The buffer's own rows are counted apart from the route's row counters
(`CountingSql::exec_usage` and `query_usage`): they are real billed rows and
go into the metered totals, but the per-route row budgets and the
row-counter test headers do not include them.

### Recording a request

At the end of every account-object request, and of every alarm page except
the drain, `usage_rows::flush_request` adds one row to the open hour: the
quantities counted during the request, one `do_request`, one
`worker_request` if the edge forwarded it, and every SQL row it read or
wrote. A failed flush is logged and never fails the request; only the meter
post, whose purpose is the record, answers 500 (and the edge ignores it).

Counts are attributed to the hour of the request's clock, or to the open
floor if the clock reads an hour already sealed, so a sealed hour never
changes.

### The storage fold

`metering::fold_storage` integrates the gauge between observations. It is
called with the new value inside the transaction that changes `used_bytes`,
and with the unchanged value when the drain seals hours. A clock reading
earlier than the last observation is treated as that observation's time: the
change is applied, never dropped.

A single fold emits at most 720 completed hours. After a longer idle gap the
gauge was constant throughout (every change passes through the fold), so the
720 emitted hours are exact; the older hours are not emitted, and each
emitted fact's `reason` says how many were skipped. Hours with nothing stored
are not emitted: below the watermark, a missing hour means zero.

## The drain

Recording arms the drain for five minutes after the open hour closes. Each
run, on the account alarm and at the lowest priority:

1. Seals every open hour before the current one into pending facts and folds
   storage to now.
2. Sends at most 500 pending facts, oldest hour first, as one batch to the
   `USAGE_INGEST` service binding (`wrangler.toml`: service
   `cortexkit-account`, entrypoint `EngramUsageIngest`). The batch carries
   `watermarkThroughHour`, the last hour known complete before this batch.
3. Applies the per-fact outcome vector:
   - `accepted` or `duplicate`: the ledger holds the event, so the fact is
     deleted;
   - `conflict` or `rejected`: the fact is flagged with the outcome (and the
     rejection reason), kept for inspection, and never sent again;
   - no outcome for a fact, or one this producer does not know: it stays
     pending and is sent again.
4. Recomputes the watermark and sets the next deadline: immediately if
   pending facts remain and the run made progress, after 15 minutes if it
   made none or the ingest failed as a whole (any non-200 status), at the
   next hour close if only open counters remain, or not at all.

The drain's own alarm wake and its SQL rows are not recorded: recording them
would open a counter row for the new hour and keep an idle account waking
hourly forever. That is the metering overhead left unmetered.

### The emission watermark

The watermark is the start of the first hour whose facts the ledger does not
all hold. It never passes the open floor, the storage fold's first
incomplete hour, or the earliest hour that still has a buffered fact,
pending or flagged, and it never moves backwards
(`metering::emission_watermark`). A flagged fact therefore holds the
watermark at its hour until someone resolves it: the contract lets the
watermark pass a fact only on `accepted` or `duplicate`.

The account `/state` view shows `usage.pending_facts`,
`usage.flagged_facts`, `usage.emitted_watermark` (and its ISO hour), the open
floor and the drain deadline.

## Decimal quantities

Quantities are ASCII decimal strings built with integer arithmetic. A
fraction of an hour at millisecond resolution does not always terminate in
base 10 (one third of an hour, for example), so the fold renders byte-hours
to six decimal places, truncating, so the producer never claims more than it
observed. Full hours and fractions that terminate are exact.

## Honest limits

- A GET's meter post can be lost (a failure, or the edge evicted before the
  post lands); that request is undercounted.
- Retried object PUTs and session-domain uploads are undercounted, as above.
- A purge deletes the account object's storage, usage buffer included, so
  facts not yet delivered when a purge completes are lost with it.
- A crash between a route's commit and the end-of-request flush loses that
  request's counts (never doubles them). Claim-batch uploads and storage are
  recorded inside the route's own transaction and are not exposed to this.

## Contract and implementation notes

Points where the contract, the account service and this worker differ:

- The account service records a `conflict` in its hash chain, but the
  contract says the watermark passes a fact only on `accepted` or
  `duplicate`. This worker follows the contract: a conflict is flagged.
- The contract lists `worker_cpu_ms` with unit `ms`; the account service's
  registry pins `milliseconds`. Not emitted, so not exercised.
- The contract describes `r2_storage_byte_hours` as "gauge × 3600 per
  completed hour", which would be byte-seconds; the unit is `byte_hours`,
  and this worker emits the gauge (bytes × 1 hour) for a full hour.
- The contract says facts are deny-unknown-fields; the account service does
  not reject unknown fields. The batch this worker sends has exactly the
  fields `handleUsageIngest` reads.
- The contract registry calls both SQL row resources `approximated`. They
  are now measured from SQLite's own counters and exact for the account
  object, within the limits above.

## Testing

`tests/usage_metering.rs` drives the buffer over real SQLite: sealing, the
fold through register effects, the ingest batch shape, outcome handling and
the watermark, and the class A count from claim batches. The real-Worker
suite (`tests/real_worker_e2e.rs`) runs a stand-in ingest
(`tests/usage-ingest-stub`) as a second worker in the same `wrangler dev`
process, under the production service name, so the `USAGE_INGEST` binding
resolves to it unchanged. A test-only route (`test-usage`, honoured only
with the `TEST_ROW_COUNTERS` binding) runs the drain at a supplied clock,
scripts the stub's outcomes, and can refuse meter posts.
