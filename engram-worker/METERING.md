# Engram worker cloud metering

This worker measures account-scoped quantities locally and stores pending
`CloudUsageFact` rows in the account Durable Object. No code in this slice
contacts the account-service ingest endpoint.

## Registry

| Resource | Class | Measurement in this slice |
| --- | --- | --- |
| `r2_storage_byte_hours` | derived | Transactional `used_bytes`, folded across completed UTC hours on the next mutation or read wake. Mid-hour changes are integrated from mutation timestamps. A single idle fold is capped at 720 hours; the bounded catch-up emits the most recent hours with the current gauge and a reason instead of pretending to reconstruct older idle history. |
| `r2_class_a_ops` | counted | Object finalization, GC/preimage/generation-marker writes, deletes, wrapper writes, and R2 list operations. |
| `r2_class_b_ops` | counted | Object, wrapper, generation-marker, plan-preimage, reconstruction, and GC verification reads. |
| `do_requests` | counted | Account-DO operation and read requests. Internal meter-post requests are maintenance and do not add a second operation count. |
| `worker_requests` | counted | Authenticated edge requests, including direct R2 routes; edge route counters are posted to the account DO. |
| `egress_bytes` | counted | Actual bytes read into the response for object, wrapper, and GC-plan GETs. Account-DO JSON response bytes are not yet separately measured. |
| `do_sql_rows_written` | approximated | Number of `DeltaOp` entries in each sealed gateway drain plan, including the register entry. It excludes usage-fact upserts themselves. |
| `do_sql_rows_read` | approximated | Number of hydrated gateway projection rows observed by the SQL loader. It covers the account state load tables and misses ad-hoc reads, SQL work inside SQLite statements, cache hits, and session-DO SQL. |
| `worker_cpu_ms` | approximated | Not yet measurable honestly in workers-rs; no value is fabricated or emitted. |

All quantities are blind account totals. No catalog, path, object type, or
other content-shaped resource dimension is created. Counted quantities are
aggregated into one pending emission per resource and UTC hour. Replays are
absorbed by the deterministic `factId` upsert in the pending buffer.

## Durable state

Schema version 4 adds `usage_facts` and keeps the existing registers row as the
home for `usage_emitted_watermark` (initialized to zero), `usage_fold`,
`last_fold_hour`, and `gauge_at_fold` (plus the timestamp and accumulated
numerator needed to make mid-hour folding exact at the worker clock's
millisecond resolution). Version 3 rows migrate by recreating the checked
schema marker; old register JSON uses serde defaults for the new fields.

The pending table carries `kind` (`emission` or `correction`), optional
`supersedes`, optional `reason`, and `state` (`pending` or `flagged`) from the
first version. This slice only creates `emission` rows. The watermark is
present but never advanced because the drain and ingest outcome vector are
out of scope.

## Honest limits

A pure R2 GET can be evicted after serving bytes but before its best-effort
meter post reaches the account DO. Such reads can undercount within that loss
window; the user response is never failed for a metering error. Meter posts
are intentionally fail-open and log loudly. Primary gateway mutations and
their buffered facts share the same DO storage transaction. `worker_cpu_ms`
is skipped because workers-rs exposes no trustworthy per-account CPU clock.

The contract requires decimal strings and forbids floats. Quantities are built
with integer arithmetic. Millisecond time-weighting is rendered to six
fractional decimal places by truncation when a ratio cannot terminate in
base-10; full-hour and ordinary half-hour cases are exact. This is the one
contract ambiguity retained for later calibration: an arbitrary millisecond
fraction of an hour is not always representable as a finite decimal string
without a rounding/display boundary. The 720-hour cap is the other explicit
boundedness trade-off: it preserves recent hourly rows and marks them rather
than making a wake unbounded.
