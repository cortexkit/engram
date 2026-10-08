# SQL, alarm, reclamation and purge delivery

Verified against worker base `6cd2e37f32520442f4eef85261385630ec2dcacc`, not the older audit revision. Locations below name symbols because line numbers moved.

## Dispositions

| Finding/location | Disposition | Current evidence / verification |
|---|---|---|
| `rows_sql::sql_i64`, production integer binding | FIXED | Reject every integer outside ±(2^53−1) as `sql_integer_precision_overflow`; both admission and binding boundary have red mutation controls. `unsafe_sql_integer_is_rejected_before_register_write`, `production_binding_rejects_unsafe_positive_and_negative_integers`. Routes track was informed of the policy. |
| No-op `begin/commit/rollback_atomic`; schema/backfill/apply outside transactions | FIXED | Those APIs were deleted. `SqlBackend::atomic` is a real host savepoint; `WorkerSqlBackend` invokes the runtime's `transactionSync`. Schema preparation, migration/backfill markers, roster replacement, effect batches, session effects and usage writes have closure boundaries. See call-site inventory below and `sql_transaction_sync_rolls_back_nested_errors_and_panics`. |
| `session_sql_state` acquire/renew permit years-long leases | FIXED | Both enforce core `LEASE_TTL_MS`; acquisition and renewal were independently mutated red. Existing real-runtime lease fixtures now use the supported server TTL instead of 2033/one-hour expirations; their retry/fencing assertions remain. |
| `demotion_page` unbudgeted skipped generations/devices | FIXED | A persisted 32-transition budget includes skips. The support-edge budget also defers a whole entry that cannot fit the remaining page. Both tests have independent red controls. |
| Purge wipe only progresses on client DELETE | FIXED | Alarms advance the durable SQL/KV wipe checkpoint and rearm immediately while incomplete. `purge_wipe_finishes_on_alarms_without_more_client_deletes` becomes red when progress is disabled. |
| `apply()` task-key retry / no rollback before retry | FIXED | Dead retry removed; every SQL effect batch uses the real closure transaction. |
| `pending_bindings` one SELECT per id | FIXED | 256 ids use three 90-bind chunks; explicit statement-count test and red per-id mutation. Input order and repeated keys are preserved. |
| `retired()` per claim | FIXED | `retired_batch` trait default and chunked SQL override; publish claims perform one batch read. Only the two authorized batched defaults were added to core's trait. |
| Reservation sweep calls `object()` per claim | FIXED | One `objects` batch for each claim page, with joined reservation visibility. Existing refund/expiry and large-page tests cover it. |
| `support()` and `page_effects` N+1 reads | FIXED | Support and keyed generation-entry reads are chunked; a publication page preloads its support/entry facts. Reclamation support pages and entry-floor policy reads also batch. The support lookup control independently reddens the batching test. |
| Attestation membership reads before root cap | FIXED | Refusal precedes every SQL read. A real SQLite VM-step test reports zero work; moving reads before the cap makes it red. |
| TokenHeadCas membership lookup per id | FIXED | Deduplicated membership input, chunked at 89 ids plus one kind bind. |
| Session membership facts never deleted / literal kind | FIXED | Named kind constant; successful CAS prunes to its committed union in the same transaction. Reuse of an absent explicit index is `index_membership_unknown`. Tests cover removal, re-push/reuse and 600 CAS/fold iterations. Account re-finalize already re-pushes after its idempotent core decision (`session_routes` forward after finalize); the integration must preserve this when core changes the finalize return type. |
| Usage fold/seal single-row INSERTs | FIXED | Emissions use 90-bind chunks; sealed hours delete as a set. Reseat backfill likewise uses INSERT OR IGNORE batches rather than per-hour existence reads. `changes()` supplies logical fact deltas separately from Workers' billed execution footprint. |
| SQL tasks keyed `(kind, task_key)` vs MemRows kind-only | INTENTIONAL | SQL preserves independent publication obligations and kind-only reads select the earliest one. Comment at `task()`. Parent explicitly selected this contract; core track aligns MemRows at integration. |
| First publication id used for every ClearTask | FIXED | Ambiguous multi-publication clears are refused before writes, instead of guessing; dedicated red control. |
| Roster backfill refolds chain on every miss | FIXED | Durable `(control_head, remaining missing-count)` marker avoids repeating an unchanged unsuccessful fold. A loss of previously recorded keys causes a new fold, so the existing repeated-clear/rebuild runtime test still passes. |
| Agent schema readiness per request (four DDLs) | FIXED | Per-DO backend cache of observed committed schema; atomic initial creation and one cold zero-row presence probe. Forks do not publish uncommitted readiness. |
| Index schema DDL per effect / extra LIMIT 0 probes | FIXED | Positive schema cache avoids repeated probes/DDL; lazy schema creation remains at first use. Core track owns index validation/query-model consolidation. |
| Session constructor DROP + CREATE every request | FIXED | Obsolete unreleased snapshot DROP removed; existing fact tables need only a zero-row probe, not DDL. |
| Expiry paging filters time but sorts id | FIXED | SQL reservation/pin pages use indexed `(expires_at,id)` order and opaque `time|id` cursors. Reservation expiry-page index added. Production sweep callers request the first page, remove it, then repeat. |
| Dead five AccountRows reads | INTENTIONAL (temporary compatibility) | `expired_nonces`, `unreferenced_objects`, `generation_count`, `quarantined_entries`, `retirement_candidates` have no production text-search callers, only old tests/docs. Parent explicitly required retaining impls until core's trait removal can merge, then deleting all five. Each site has a compatibility comment. The old rank-zero candidate bug is not repaired in code scheduled for deletion. |
| Dead statement builder/families/cap/query helpers/UsageFactKind | FIXED | Deleted `build_chunked_statements`, `StatementFamily`, builder-only structs/tests, `HARD_PARAMETER_CAP`, `query_direct`, `query_values`, `UsageFactKind`; removed additional hidden unused DTO fields/helpers/float parameter variant. Text searches found no production callers. |
| File-wide dead-code/unused-import blanket | FIXED | Removed. Host-only mocks/raw adapter methods are target-gated. Narrow host-only annotations remain for actual Wasm-only purge/commit callbacks, with reasons; host and Wasm clippy both run without blanket suppression. |
| Plain INSERT vs MemRows overwrite | REFUTED | Current base already uses `INSERT OR REPLACE` for both InsertReservation and InsertGeneration. Parent withdrew the proposed MemRows tightening after this verification; overwrite semantics are unchanged. |
| `objects()` re-derives effective state | FIXED | Calls shared core `effective_state` with actual joined binding/reservation facts, not synthetic expected inputs. Optional joined blobs use byte-buffer deserialization required by the real Worker runtime. |
| Double usage drain arm | FIXED | Request/count paths arm once before recording the counters; `upsert_open_hour` does not arm again. |
| Per-fact outcome DELETE/UPDATE | FIXED | Set-based deletions and updates grouped by outcome, capped at 90 binds. Logical deltas use `changes()`. |
| Roster delete-all/reinsert | INTENTIONAL | Exact canonical replacement removes revoked keys and old reseed confirmations. Inserts are now chunked, and replacement is atomic. Comments describe the reason rather than maintaining stale identities. |
| Rollback error masks root failure | FIXED | Root typed closure error is preserved; no legacy rollback error replacement. |
| NULL quarantine time becomes zero | FIXED | Missing/negative timestamps are storage errors; dedicated SQL test and red NULL-to-zero control. |
| Unchecked receipt expiry cast | FIXED | `sql_i64` validation, including u64::MAX; dedicated red cast control. |
| JSON serialization failure becomes empty row | FIXED | Obsolete production raw JSON row-query implementation was removed; production uses typed cursor deserialization. |
| CountingSql backend reads untracked | FIXED | Both statement counts and physical materialization peaks are recorded before decoded facts transfer through the backend trait. Account-row handles retain normal ownership tokens; decoded session facts are separately protocol-capped. Real SQLite peak test reddens when materialization tracking is bypassed. |
| Hardcoded 256/30 page bounds | FIXED | Shared `query_page` uses `PAGE_CAP` or `INDEX_ROWS_PER_CHUNK`; cleanup SQL formats the shared cap too. |
| `v2_tasks_due` created twice | FIXED | Task indexes are created once after task-schema migration, so a DROP/rename cannot discard them. Global deadline index makes warm alarm MIN stop at one task. |
| Stale session layout comment | FIXED | Lists headers, archives, fold registers and committed-union membership facts. |
| `int` clamps / usage count zeroing | FIXED | Out-of-signed-range sentinels cannot be persisted because executor/binding validation rejects them by name. Negative stored usage counts are errors, never zero; red corruption test preserves the open hour. SQL COUNT(*) aggregate empty-mock handling is not a nullable stored quantity. |
| Token head read twice | FIXED | One local head snapshot for replay and expected-sequence checks. |
| Rate COUNT over a window | INTENTIONAL | Admission needs the exact absolute-window count; `(key,timestamp)` bounds its indexed range. Bounded expired-row cleanup is atomic. Comment at `rate_counter`. |
| Account purge R2 deletes sequential | ALREADY FIXED | Base `delete_purge_keys` already calls `bucket.delete_multiple(keys)`; no change made to that method. |
| Reclamation sequential R2 operations | FIXED | At most eight independent token workflows overlap. Each still revalidates immediately before every payload delete and confirms in a new transaction; batching away those fences would be unsafe. Existing pin/root-at-await tests remain. |
| Sequential session-DO purges | FIXED | Eight acknowledged purges per concurrent group, then a keyed SQL delete batch. All group responses complete before advancing. |
| Fixed 1 s alarm retry overrides backoff | FIXED | Runtime owns exception retry. Restoring set_alarm(1000) yields 1009 ms and reddens the backoff test. |
| Early alarm deletes delayed purge obligation | FIXED | A surviving follow-up keeps its deadline even with no enrolled account. Actual SDK alarm deadline is tested; deleting it makes the automatic-wipe test red. |
| Five source inclusions / four copied SQLite adapters | FIXED | One production source mount per IT binary and one shared SQLite adapter. Builder-only fake transaction tests were removed along with the dead builder. Source's embedded suites no longer run five times in the same binary. |
| Per-request alarm overhead / repeated KV reads | FIXED | Cached purge state is invalidated after mutations, with an epoch preventing an awaited older read from repopulating it. Compatibility task backfill runs once per DO instance. Warm re-arm is one indexed aggregate read, zero schema writes, no unconditional logging; repeating old compatibility work measures 12 statements instead of one and makes the test red. |
| Remaining write amplification discovered in task cells | FIXED | Repeated SetTask replacements coalesce inside an effect batch; unchanged cells do not update indexes. Maximum real refresh writes dropped from 4685 to 2609 for 520 claims. Its broad ceiling alone does not reject an unconditional UPDATE (4166); the exact no-rewrite SQLite test does. Both outcomes are reported as mutation evidence. |
| Abandoned registration cleanup addition | INTENTIONAL (integration hook) | `run_abandoned_index_registration_page` is called by the alarm ahead of usage drain. Core's declared-at decision/schema are not on this branch. Parent explicitly allowed the named hook to remain pending; it currently performs no deletion. Integrate the core decision and schedule a bounded page. |
| Inactive ledger refusal addition | FIXED | Only HTTP 409 with exact `account_not_active` holds facts. Durable code/since/lastChecked, daily recheck plus independent hourly sealing, unchanged origin/watermark on refusal. Any 200 clears hold; other errors retain 15-minute wake behavior and do not clear it. Real tests cover 409, other code, 503 while unheld and held, hourly no-send and later 200. Treating all 409s as held reddens the different-code test. |
| Held state to backup.status | FIXED | Existing path is `backup.status.gc.metering.ledgerRefused`, via `gc_status_from_state` / `render_gc_state` in module main. Worker field is `usage.ledger_refused`; module's only production edit is the field projection, with captured-fixture null fields and focused status test. No compatibility shim or invented route was added. |

## Production transaction call-site inventory

- `routes_v2` prepare calls and `read_routes::dispatch` schema preparation occur outside async storage transactions. They now invoke atomic schema/migration/backfill closures themselves.
- Account request unenrolled/genesis schema setup and test-route schema preparation likewise use these closure boundaries; receipt/session-registry writes have their own boundaries.
- Identity resolution's roster backfill is outside the request write transaction. Its canonical replacement and marker now commit together.
- Route effect writes use `EngramAccountDo::in_row_transaction`, which forks rows and uses async `storage.transaction`; `SqlRows::apply` additionally uses a nested synchronous savepoint. No guessed BEGIN/COMMIT methods remain.
- Alarm publication, pin and reclamation pages use `in_row_transaction`. Delete workflows use `DoDeleteIo::transact` for decisions/confirmation, with R2 awaits deliberately outside SQL transactions and revalidation after each relevant await.
- Usage seal/outcome work uses `in_row_transaction`; origin, gauge, flush/count updates and held-state/check-time writes also own synchronous boundaries. Check time is committed before the ingest await.
- Terminal purge freeze uses an async SQL/KV storage transaction, sealing uses `in_row_transaction`, and wipe rows plus SQL/KV progress commit in one async storage transaction.
- Session request and outbox writes use the session async transaction wrapper; `SqlSessionRows::apply` is independently atomic. Its constructor now has only a single possible CREATE.

The real runtime confirms inner rollback isolation, outer rollback of successful inner writes and a once-only successful nested insert. Aborting Rust panics terminate the request: the proof inspects SQLite residue after restart and then executes a later transaction. It does not claim in-request panic recovery.

## Integration / scope notes

- Parent approved the mechanical backend constructor substitutions in account/session DOs, the two core trait defaults, the gated atomicity probe and the module held-field addition. `agent_sync_tests` only adapts the executor trait/removes the unused float match.
- Delete the five compatibility impls and their obsolete IT assertions when core's trait removal merges. Core owns matching MemRows task keying, refcount clamps and index-model/query changes.
- Preserve the account re-finalize forwarding path when core's outcome enum merges: it is what restores a pruned session fact.
- The routes track was instructed by parent to include `{"op":"atomicity_probe"}` in its shared no-TEST_ROW_COUNTERS proof. That no-binding runtime fixture is not part of this branch; the probe is under the existing real binding gate here.
- AFT call graph is unavailable in this isolated checkout; text searches were used and the unavailable graph call was reported to parent. Health inspection was PARTIAL while rust-analyzer indexed; cargo gates are authoritative.
- Core's per-object reclamation claim function still reads live fencing/protection facts and allocates the shared episode sequence serially. Replacing those reads requires a core batching API outside this fence; it was not replaced by a potentially stale snapshot here.
- `npm ci` installed the pinned runtime dependencies (36 packages); npm reported three high-severity advisories. No manifest/lockfile dependency changes were made.

## Final verification

- `cargo lint`: passed, all targets of 5 workspace members; clippy 0.1.99 / rustc 1.99.0.
- `cargo wasm`: passed, worker plus core server-target typechecking, wasm32-unknown-unknown.
- `ENGRAM_REQUIRE_WORKER_RUNTIME=1 cargo test --locked -p engram-worker -p engram-worker-harness`: passed. Worker lib 102 passed / 2 ignored; IT 162 passed / 1 ignored; real Worker 75 passed; harness lib 28 passed, idle transport 1 passed / 1 ignored, transport policy 1 passed, doctests 0. **369 passed, 4 ignored, 0 failed** overall.
- `cargo test --locked -p engram-module --bin ck-engram gc_status_`: 4 passed (435 filtered), including held refusal projection.
- `cargo fmt --all --check`: passed, rustfmt 1.10.0-stable.
- No old atomic/builder/query/dead enum names or mutation markers remain in worker source.

The unchanged ignored tests are the two opt-in real-runtime lib tests, the 60k timing benchmark, and the 18-minute idle-body stress test. Actual runtime behavior was required, not skipped, for all 75 real-Worker trials and the IT runtime scenarios.

Initial implementation gates exposed and corrected optional-blob deserialization in the actual Worker, the difference between billed write footprint and logical fact counts, unchanged-task write amplification, and a client/alarm completion race in the old wipe test. Existing tests were not inverted: lease and integer fixtures moved inside the explicitly selected supported bounds; the wipe test still requires empty durable residue and permits the newly required background completion; mock statement counts now identify the two host-only savepoint control statements.
