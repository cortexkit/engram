# Engram worker cloud metering

Engram measures each account's cloud usage and delivers it as
`CloudUsageFact` events to the account service's usage ledger, per the
usage-ledger contract summarized in this document. Pricing reads the
ledger; this worker only measures and delivers raw quantities.

The pieces:

- `src/metering.rs`: the resource registry, the storage fold, the watermark
  rule, and the ingest's wire shapes. Pure code, no SQL or I/O.
- `src/usage_rows.rs`: the usage buffer in the account Durable Object's SQL
  state.
- `src/account_do.rs`: the end-of-request flush, the drain on the account
  alarm, and the `USAGE_INGEST` service binding call.
- `src/read_analytics.rs`: the edge data points for unpinned object GETs and
  object PUTs, and their hourly Analytics Engine collection.

## Registry and sources

Every fact is one resource for one account and one UTC hour. All quantities
are blind account totals: no catalog, path, object type or other
content-shaped dimension exists.

| Resource | Contract class | Source | Exact? |
| --- | --- | --- | --- |
| `stored_live_byte_hours` | product level | Physical Live object bytes only, initialized from the keyed quota registers. Level changes and completed hours update the fold; an unchanged level within the hour needs no update. | Exact byte-ms integral with a forward-moving clock; see the backwards-clock rule below. The cost fold for `r2_storage_byte_hours` drops older idle hours after `MAX_FOLD_HOURS` (30 days). This billed resource folds in bounded chunks and emits every completed hour with a nonzero quantity. |
| `uploaded_bytes` | product counted | The physical Claimed → Live transition at publication materialization or session settlement, after size/digest verification. Wire length, once per object key. | Exactly once; Reuse, abandoned/expired/refused claims, rollbacks and retries never count. |
| `restore_ops` | product counted | Creation of a new cloud restore pin, inside its effect transaction. | Once per new pin; renewals, set replays and releases do not count. A restore that fails immediately after pinning still counts one operation. |
| `restored_bytes` | product counted, **metered only, not billable** | Successful object GET bodies whose `x-engram-restore-pin` identifies an active pin of the authenticated account, validated by that account's DO on the edge egress report. | Lossy in the user's favour: failed reports are never retried; delayed reports after expiry/release undercount. |
| `r2_storage_byte_hours` | derived | The transactional `used_bytes` register, folded over completed UTC hours and before a change of level. An unchanged observation within the hour needs no update. | Exact at the request clock's millisecond resolution with a forward-moving clock; the same backwards-clock rule applies as for product storage. |
| `r2_class_a_ops` | counted | Object PUTs that call R2 PUT: collected via Analytics Engine. Wrapper PUTs, generation mirror PUTs, delete-intent PUTs and LIST calls: counted in the account object. | The Analytics Engine portion is estimated if sampled. R2 deletes are free and do not count. |
| `r2_class_b_ops` | counted | Object and wrapper GETs, hits and misses: unpinned object GETs via Analytics Engine; pinned object GETs and wrapper GETs via the edge's meter post. Object PUT-path HEADs via Analytics Engine. The wrapper PUT's existence HEAD, upload verification HEADs, expired-claim settlement and sweep HEADs, and the delete executor's HEADs: counted in the account object. | Excludes requests refused before reaching R2. The Analytics Engine portion is estimated if sampled. |
| `worker_requests` | counted | Client requests the edge forwards to the account object (including claims and wrapper PUTs; unauthenticated sync is counted on its first hop), object and wrapper GETs by the same paths as Class B, and every object PUT that reaches R2 via Analytics Engine. | Excludes requests refused at the edge before R2 or forwarding (bad token, oversize body). The Analytics Engine portion is estimated if sampled. |
| `do_requests` | counted | One per account-object fetch, the edge's `/meter` posts included (each is a real billed request), and one per maintenance alarm invocation. | Drain, snapshot and Analytics Engine collection are reporting overhead and are not counted. |
| `do_sql_rows_read` | approximated in the contract | The SQLite cursor's `rows_read` for every statement the account object issues through `CountingSql`: route reads (including session routes), reads made by write statements, and the usage buffer's own reads. | Uses the same cursor counters Cloudflare bills; excludes the statement that records a request's totals and the reporting overhead described below. |
| `do_sql_rows_written` | approximated in the contract | The cursor's `rows_written`, likewise, including the usage buffer's own writes. | Exact likewise; the recording statement itself is added as one row. |
| `egress_bytes` | counted | Bytes of object GET bodies when the request carries a restore pin, and of wrapper GET bodies, from the edge's meter post. R2 egress costs us nothing, but the contract registry lists the resource. | Exact for those bodies when the report lands; unpinned object GETs and account-object JSON responses are not counted. |
| `worker_cpu_ms` | approximated | Not emitted: workers-rs exposes no trustworthy per-account CPU clock, and no value is fabricated. | n/a |

Cloudflare's SQLite cursor `rows_read` and `rows_written` counters measure billed
database work; SQLite's affected-row count is not a substitute.

Successful standalone `v3.device_lease_renew` requests are excluded from the
durable `worker_requests`, `do_requests`, and `do_sql_rows_*` totals reported
to the account service. They update only the deadline on the existing device lease row and
do not upsert the hourly usage buffer, insert a drain task, or re-arm its alarm.
The invocation log still counts their physical SQL work. Acquire, release,
takeover, refused renewals, and every other session route remain metered.

Client requests that write no SQL records and incur no R2 operation or egress
can keep their operational request and SQL read counts in the account object's
memory. A metered write, a maintenance or usage alarm, or the 64th deferred
request flushes those counts. The terminal purge flush includes any remaining
counts before sealing, even if they land in an hour later than the unchanged
storage and product freeze instant. A failed or rolled-back flush leaves the
old buffer in memory. Each flush counts the actual accumulator row it writes,
not one row per buffered request. Product quantities never wait in this buffer.

Deferred counts belong to the hour when they are stored, clamped to the first
open hour; a sealed hour is never reopened. Only those deferred operational
counts can move to a later hour. Without eviction their totals are unchanged;
all other quantities keep their original hourly placement. Eviction can lose
the deferred counts: these meters may count too little, never too much.

`do_storage_byte_hours` and `do_compute_gb_s` are in the contract registry
and are not emitted either.

R2 `DeleteObject` and `DeleteObjects` are free. The sweep's batch deletes,
recovery-copy deletes, intent revokes and purge deletes do not count as Class A.

### Object PUTs and commits

Object PUTs run at the edge with no Durable Object call: the edge checks the
claim receipt instead. For each validated PUT that reaches R2, the edge records
one Worker request, one Class B operation per HEAD (including the second HEAD
after a refused conditional PUT), and one Class A operation only if it calls R2
PUT. A retry that finds the object already stored with the same binding incurs
one Class B operation and one Worker request, but no Class A operation. A PUT
for an upload that never commits is billed for the R2 and Worker usage it
incurred, but does not count towards `uploaded_bytes`.

A backup or session commit adds no upload operation counts, even when it names
a claim that was uploaded before edge metering began. The claim and commit
requests themselves still count as Worker and Durable Object requests, and
storage work they perform is counted separately.

### The edge's meter post

For wrapper GETs and object GETs carrying a restore pin, the edge schedules a
best-effort report to the account object's internal `/meter` route without
waiting for it before answering. A lost report undercounts the request.

### Hourly edge collection

Once the edge has formed an R2-backed GET response (including a 404 miss), it
writes one best-effort `engram_reads` point to Workers Analytics Engine: the
account ID, a count of one, and the object body size (zero for a miss). Object
PUTs write to the same dataset: one point per request that reached R2, marked
`put`, with the number of R2 PUTs and any HEAD beyond the first. Each point
represents one Worker request and at least one Class B operation, including GET
points recorded before PUT metering. Failures to log a point undercount usage.

At ten minutes past each UTC hour, the cron queries each of the last 24 complete
hours using the `CF_ACCOUNT_ID` var and `ENGRAM_ANALYTICS_TOKEN` secret. At
12:10 UTC it queries 46 hours instead, leaving some room before the account's
48-hour intake limit. The
query weights each sampled point by `_sample_interval`, the number of original
points it represents, so an hour in which Analytics Engine sampled is billed
an estimate rather than an exact count. The account object adds the totals to
`r2_class_a_ops`, `r2_class_b_ops` and `worker_requests` and keeps one receipt
for the combined source hour, pruning receipts older than 48 hours as it
records new counts.
Bytes are not added to `egress_bytes` or `restored_bytes`. A missing
token or failed query leaves counts unchanged. A failed run logs an error with
the age of the oldest hour in the catch-up window that might still be missing.
The next run queries its window again. A longer outage can lose counts outside
that window. Points that become visible
after their account and hour were counted are not billed. Counts are dropped while
an account is erased or purged, and source hours before or straddling a new
enrollment's `metered_since` are discarded rather than billing the new
enrollment for old requests.

Counts land in the current open hour, never back in the source hour. In normal
operation the unpinned GET and object PUT portions of these meters are one
hour late against Cloudflare's hourly counts; after an outage they can land
later. Requests from the last hour before a price change are priced at the new
price.

## Product activation and coverage

`ENGRAM_PRODUCT_METERS=1` enables all four product resources together; it is
read once when the account DO starts and is **off by default**. This is a
deploy-ordering switch for the ledger's closed registry, not a tuning knob.
Deploy and verify the ledger registration first, then enable the producer.
Otherwise its 400 refusal would hold up the account's cost usage as well.
While off, no product schema/state, counters, fold or coverage map is created
or emitted. Existing cost measurement is unchanged. A deploy disabling an
already-active producer retains its buffered product facts but does not send
them; do not use this switch to pause billing coverage after activation.

At its first counting transaction or sealing alarm after activation, the DO
sets four immutable starts from its clock, independently of the older service
`metered_since`. The physical Live total is a keyed maintained row, never a
whole-account load. Object effects integrate the old level before installing
the new one. Product counts read the clock within their synchronous counting
transaction, after network awaits. If that clock reads earlier than the open
floor (the first hour whose counters have not been sealed yet, for example
because the clock went backwards after a later hour was sealed), the count is
added to the open-floor hour instead: earlier hours have already been sealed
into facts, and their counters cannot accept more.

If the clock steps back after an unchanged storage-level observation, a later
level change may count from the new, earlier time instead of from that
observation. It cannot count from before the last stored change or covered
interval, even after eviction. The attribution can move by at most the clock
step; the covered time has no gap or overlap.

Product tables are created lazily: `v2_usage_product_origin` (four immutable
rows with update/delete triggers), `v2_usage_product_ack`, `v2_usage_live` (one
level/integration cursor/byte-ms row), `v2_usage_product_open` (resource/hour
counters). Upload deduplication uses the physical Claimed → Live transition:
Live → Live writes never count, and retired object ids cannot be claimed again.
There is no separate per-object upload-history table to retain after reclamation.
Sealing moves product counters and integrated hours into the existing fact
buffer, so pending or flagged product facts hold the same account watermark.
Every query is keyed or paged and every statement uses at most 90 binds.

Batches carry `meteredSinceByResource: {resource: instant}` only for unsettled
resource starts. A matching `recorded` or `unchanged` settles the start, as
does `refused` with a valid stored instant or an explicit `stored: null`.
The latter means the ledger refused the proposed start but had no origin for
the resource. An omitted `stored` is not an explicit null; a missing or invalid
acknowledgement, or a success with a mismatched value, leaves the start pending.
Cost meters still use only service-level `meteredSince`. Replies mirror the
map with `{outcome, stored}`. A resource's optional
`relabeledCompleteHours` count is logged once at info level on acknowledgement,
naming that resource. A refused or mismatched start is treated as a usage
incident, like the service-level start: the Worker logs each new mismatch as a
`USAGE INCIDENT:` naming the resource, with a distinct message when no origin
was recorded. The local start and the last meaningful reply stay visible in
`ledger_metered_since` with `incident: true` (also shown on `backup.status`
under `metering.product`), even when later batches omit the start.
Per-fact accepted/duplicate settlement is independent of coverage acknowledgement.
The ledger refuses a start earlier than the service start or more than five
minutes in its future. Starts never overwrite each other.

### Restore read attribution

Only a restore run sends `x-engram-restore-pin` (32 lowercase hex characters)
on its manifest/chunk object GETs. The edge associates successful body bytes
with the pin in its best-effort coalesced meter report, separately from cost
egress. Its internal `/meter` hop checks the pin against the **authenticated
account's** rows before attribution; an expired, released, malformed or
other-account pin cannot count. This report
is not a client route and is never retried. The pin is a report-body value, not
an authorization header on a rebuilt client request: it is deliberately **not**
added to `FORWARDED_AUTHZ_HEADERS`. Object GETs terminate at the edge, and the DO
rechecks the report's pin instead of trusting a copied header.

`backup.status` exposes `metering.product`, keyed by the four resource names,
with current-hour quantities (decimal strings), hour and immutable coverage
start (ms and ISO). Each includes the ledger's last start acknowledgement and
incident flag. Absent or unknown quantities/starts remain null, never fabricated
zero. The original cost-status fields retain their shapes.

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
- `v2_usage_origin`: one row holding `metered_since` (UTC ms), how it was
  chosen (`source`), and the outcome of an operator fold re-seat. Written
  once with INSERT OR IGNORE; triggers abort any UPDATE or DELETE of it.
- `v2_usage_ledger_ack`: the last meaningful service start acknowledgement
  and the last watermark acknowledgement (see "The drain").
- `v2_usage_product_ack`: the equivalent start acknowledgement per product
  resource. Explicit null refusals have a separate marker keyed to the
  acknowledgement time. Older readers still see a refused start with no
  stored value; a legacy null without the marker is retried.
- `v2_usage_operator`: operator input staged from Worker vars (see
  "Accounts metered before `metered_since`").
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

### `metered_since`

The watermark says how far the record is complete, not where it starts, so
without a start the ledger cannot tell "no usage" from "not measured"
(contract r5-r8). `metered_since` is that start. An account's first metered
moment (its first request's usage flush, a `used_bytes` change, or a
drain) records it in the same storage transaction as that moment's usage:
the request's clock for an account never metered before. It never moves
afterwards.

The storage fold starts at `metered_since` with the gauge then in force,
not at its own first call, so the first hour is measured from the instant.
Every fact of the hour containing `metered_since`, for every meter, carries
a `reason` naming the instant: the hour is partial.

The batch-level `watermarkThroughHour` never names an hour that ends at or
before `metered_since` (`metering::watermark_through_hour`), and the
watermark cannot pass the hour containing it until that hour's facts
settle (they are buffered facts like any other).

### Accounts metered before `metered_since`

An account with usage state but no `metered_since` gets one on its first
metered moment after the deploy that introduced it. Without operator input
it is the earliest hour its record shows was metered: the oldest open
counter hour, the oldest buffered fact, the fold's first incomplete hour, or
the hour before the watermark. That is never later than the evidence, but
it is hour-aligned and can be later than the real start once older facts
have settled and left the buffer.

The exact value comes from the operator, for one deploy:

- `USAGE_METERED_SINCE_OVERRIDE = "2026-09-25T02:27:16Z"`: the account
  object stages it (`usage_rows::stage_operator_input`) and uses it when it
  records `metered_since` for an account that already has usage state. It is
  refused, and the evidence used instead, if it is later than the evidence
  allows. New accounts ignore it and take their first request. Once an
  account has `metered_since`, the var is inert for it.
- `USAGE_RESEAT_FOLD = "<fold start hour>,<gauge bytes>"`: a separate
  opt-in, read only with the override. The operator asserts that
  `used_bytes` was that gauge from `metered_since` to the end of the hour the
  fold actually started in. Storage is a derived meter, so under that
  assertion the gap is known exactly (contract r6). The account object then
  buffers a late `emission` for every hour from `metered_since`'s hour up to
  the start hour that has no storage fact (the first partial, from
  `metered_since`), and a `correction` for the start hour restating it as
  the full hour at the gauge. The correction's factId is the emission's
  factId plus `:reseat`, and it `supersedes` that emission's factId, as the
  account service's ingest expects. The re-seat is refused, and nothing is
  written, unless the fold completed the start hour, that hour's fact has
  left the buffer (so the ledger holds it: a correction of a fact the ledger
  does not hold is rejected `unknown_fact`), and the gauge equals the fold's
  gauge. `/state` shows `usage.fold_reseat`.

Both vars are unset in `wrangler.toml`: set them for one deploy, then
remove them.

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

Recording arms the drain for five minutes after the open hour closes. It runs
on the account alarm after due storage work, including pages selected by the
[v3 maintenance dispatcher](../ARCHITECTURE.md#reclamation-and-retention).
Each drain run:

1. Seals every open hour before the current one into pending facts and folds
   storage to now.
2. Sends at most 500 pending facts, oldest hour first, as one batch to the
   `USAGE_INGEST` service binding (`wrangler.toml`: service
   `cortexkit-account`, entrypoint `EngramUsageIngest`). The optional
   `watermarkThroughHour` names the last hour known complete before this batch.
   The optional `meteredSince` names the pending service start
   (`YYYY-MM-DDTHH:MM:SSZ`, milliseconds truncated), and
   `meteredSinceByResource` names pending resource starts. The ledger keeps
   its first value for each start. A factless batch must carry a watermark
   or at least one pending start; there is no ingest call with neither.
3. Applies the per-fact outcome vector:
   - `accepted` or `duplicate`: the ledger holds the event, so the fact is
     deleted;
   - `conflict` or `rejected`: the fact is flagged with the outcome (and the
     rejection reason), kept for inspection, and never sent again;
   - no outcome for a fact, or one this producer does not know: it stays
     pending and is sent again.
   It also processes acknowledgements only for batch-level fields sent:
   - `meteredSince`: stop sending the start after a matching `recorded` or
     `unchanged`, or `refused` with a valid stored instant earlier than the
     start sent. Other replies leave the start pending. A refusal or a
     mismatched success is an incident; repeated replies with the same
     mismatch do not log again, even across a restart or an intervening
     missing reply. The Worker keeps the original local start, independently
     settles the facts, and shows the stored value and incident on `/state`.
   - `watermark`: `applied`, or `behind` when the ledger holds a later hour.
     If the ledger's hour is ahead of engram's own watermark (it believes
     hours complete that engram has not settled), that is an incident,
     logged and shown the same way.
4. Recomputes the watermark and sets the next deadline: immediately if
   pending facts remain and the run made progress; after 15 minutes if
   facts made no progress, a sent start is still pending, or ingest failed;
   at the next hour close if metering still needs to seal an hour; or not
   at all. The older-ledger refusal of factless batches backs off until
   the next hour, and an inactive account uses a daily recheck.

Start acknowledgements remain stored when the account Durable Object is
evicted and restarted. Full account purge erases them with the usage rows,
so a newly initialized store sends its own starts again.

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
floor, the drain deadline, `usage.metered_since` (ms, ISO, and source),
`usage.fold_reseat`, and `usage.ledger_metered_since` and
`usage.ledger_watermark`: `{outcome, stored, at, incident}`, where a null
outcome means no batch carried the field yet.

For `backup.status.gc.signinCodes`, the same `/state` reply includes
`signin_codes` (`oldest_seen_at` in Unix milliseconds and `expiry_window_ms`
as a duration, or `null` when the table is empty). The read takes at most one
row from the nonce expiry index. The Worker reports the fixed pruning window
so the diagnostic doesn't change between reads of the same rows. The daemon
subtracts the window from its own clock to estimate the cutoff; only rows
strictly below the cutoff are eligible for pruning. The diagnostic is not sent
to the ledger.

## Account credit

A successful usage reply can include `credit: {mode, state, since_ms,
delete_after_ms, version}`. With `ENGRAM_CREDIT=1` the account object keeps the
highest valid version; older replies and replies without credit leave the
stored state alone. Credit is decoded independently so an invalid credit field
cannot prevent the Worker from settling the reported usage facts.
The named `USAGE_INGEST.creditState(accountId)` RPC uses the same ULID as the
usage batch. The Worker reads it directly at enrollment, when refusing new
upload permission (at most once a minute per account), and before starting a
credit wipe. No credit data is added to usage requests.
The recorded [credit reply fixtures](tests/fixtures/usage-credit-vectors-v1/)
exercise both surfaces. A version-zero exhausted prepaid account has never
had a balance row; the Worker adds `neverFunded: true` to its status and
credit-exhaustion refusal detail.

## First-backup notifications

After attestation-only genesis commits, `USAGE_INGEST.backupStarted(accountId,
genesisHash)` independently reports the first backup. It takes two strings:
the account ID in the same ULID format as usage batches, and the unpadded
base64url genesis hash from the
permission. The attempt runs in the background, without waiting to answer
genesis. A task row written with genesis keeps the report pending for hourly
retry, including when the account service has not deployed the RPC yet.
Both `known: true` and `known: false` acknowledge delivery if `ok` is true.
The Worker never backfills earlier accounts or writes notification metadata
in an hour without a pending report. See the
[recorded RPC replies](tests/fixtures/backup-enable-vectors-v1/).

## Account storage snapshots

`ENGRAM_ACCOUNT_STATE=1` enables an independent `accountState(body: string)`
RPC on the same `USAGE_INGEST` binding. It is set in the committed
`wrangler.toml`, because the account service serves that method. It is separate from `ENGRAM_PRODUCT_METERS`:
when off, no snapshot reads, metadata, indexes or calls are made.

The JSON text has exactly the `engram-account-state/v1` members: `schema`,
`account` (the facts' ULID), `at_ms`, `used_bytes`, `quota_bytes`, `objects`
(`live`, `delete_pending`, `claimed`), `newest_generation` (null before any
publish, otherwise `number` and `at_ms`), and `devices` (`device_ref`,
`head_generation`, `last_publish_ms`). Used bytes come from the register,
including bytes awaiting deletion; quota uses the effective ceiling (stored
zero means 10 GiB). Device refs are the roster's lowercase-hex pseudonyms,
not hashes. No object ids, names or paths are sent. Newest means the greatest
stored publish timestamp across all non-staged generations, including revoked
devices; device heads include only current roster members with published heads.
Timestamps use the generation's stored `published_at` (publication begin time).

With `ENGRAM_REPORT_CLEANUP_HALT=1`, the snapshot of an account whose daily
cleanup is halted has one more member, `cleanup_halted`: `reason`, one of the
fixed words in
[CLOUD_PLANE_V3.md](../CLOUD_PLANE_V3.md#when-the-sweep-halts) (`a-z` and `_`,
at most 64 characters), and `since_ms`. The member is absent, not null, when
nothing is halted. A halt stored without a time gets the time of the first
snapshot that carries it. The same member reports a cleanup that is stuck
without a halt: `figures_mismatch` for registers that contradict each other
(since the first snapshot that saw it; the snapshot then has the stored figures,
clamped to whole numbers from 0, and with the switch off none is sent), and
`not_completed` after 72 hours without a completed cleanup (since the last one,
or since the first cleanup was due). A halt wins over both. The switch is on in the committed `wrangler.toml`.
An account service that doesn't know the member refuses the whole snapshot, so
turn the switch off before you deploy against an older one.

`number` and `head_generation` are the cloud's per-device publication rank,
which counts publications since the account moved to this cloud plane. They
are not the generation number a machine shows in its own backup status: that
local number never reaches the cloud, so the two differ for the same backup.

Counts are three primary-key reads of `v2_object_totals`, the exact aggregates
already maintained transactionally on object transitions. There is no general
object-state index, and no new one is needed: these reads cost the same for
300,000 objects as for three. They do not materialize object rows or build an
index over them. Device reads join keyed roster/head/generation rows with a
65-row guard; a roster exceeding 64, or a corrupt head, drops the snapshot.
A lazy partial index on generation publish time supports the single newest
generation read; it indexes generation metadata only, not the object population.
The total snapshot-read budget is one second, including that index's first
build. An over-budget or failed read drops the hour rather than reusing counts.

Snapshots piggyback on the existing account alarm and drain. Enabling the switch
also includes the next hour close plus the drain's five-minute slack in the
same alarm's minimum deadline so an idle account still reports without adding
a second wake when the drain is hourly. There is no second alarm mechanism.
Snapshot-only wakes are reporting overhead, like drain-only wakes. `v2_account_state` persists
the last attempted hour before building or sending: repeated drains and cold
restarts cannot resend it, missed hours are not backfilled, and a refused or
failed call waits for the next hour. Attempts are not delivery acknowledgements.
An account whose backups are being wiped, or that waits for older upload
receipts after a wipe, reports zero objects, a null `newest_generation` and no
devices: it still has its computers and keys, and the account service must not
take it for an account without backup. It has no `cleanup_halted` either,
because the wipe clears a halt. Purging and absent accounts do not
report snapshots.

The raw Rust/wasm RPC bridge is isolated in `account_state::send`: it calls the
named method with the binding as `this`, passing JSON text, and awaits its
promise with a five-second timeout. It never puts a state record in a facts request. Facts drain first;
refusals and RPC/read errors are logged with account, status and code, then
dropped without changing the drain outcome or failing the alarm.

## Decimal quantities

Quantities are ASCII decimal strings built with integer arithmetic. A
fraction of an hour at millisecond resolution does not always terminate in
base 10 (one third of an hour, for example), so the fold renders byte-hours
to six decimal places, truncating, so the producer never claims more than it
observed. Full hours and fractions that terminate are exact.

## Honest limits

- A metered GET's post can be lost (a failure, or the edge evicted before the
  post lands); that request is undercounted. Unpinned object GETs and object
  PUTs use best-effort Analytics Engine points instead.
- A purge deletes the account object's storage, usage buffer included. It waits
  up to 30 days for the ledger to take every fact, trying again hourly, or daily
  while the ledger refuses the account. Facts that the ledger hasn't answered or
  has rejected by then are lost with the account.
- A crash between a route's commit and the end-of-request flush loses that
  request's counts (never doubles them). `uploaded_bytes` and storage effects
  are recorded inside the route's own transaction and are not exposed to this.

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
- The ingest answers every correction whose superseded fact exists with
  `accepted`, never `duplicate`, so a correction re-sent after a lost reply
  is recorded in the ledger's log twice (at the same quantity).
- The contract registry calls both SQL row resources `approximated`. They
  are now measured from SQLite's own counters and exact for the account
  object, within the limits above.

## Testing

`tests/it/usage_metering.rs` drives the buffer over real SQLite: sealing, the
fold through register effects, the ingest batch shape, outcome handling and
the watermark, and Analytics Engine receipts. The real-Worker
suite (`tests/real_worker_e2e.rs`) runs a stand-in ingest
(`tests/usage-ingest-stub`) as a second worker in the same `wrangler dev`
process, under the production service name, so the `USAGE_INGEST` binding
resolves to it unchanged. A test-only route (`test-usage`, honoured only
in a `test-hooks` build with the `TEST_ROW_COUNTERS` binding) runs the drain at a supplied clock,
scripts the stub's outcomes, and can refuse meter posts.
`account_state_exact_json_text` pins the snapshot bytes. The account-state
SQLite integration tests compare MemRows and SqlRows for empty, staged and
published accounts, quota defaults, state transitions, roster bounds and keyed
aggregate plans. The real-Worker account-state trial toggles the actual deploy
binding across restarts and checks hourly deduplication, exact values, separate
RPC delivery, refusal/exception isolation and latest-only reporting.
