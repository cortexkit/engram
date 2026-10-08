# Session-plane review record

Base: `c611a6369fddcd2256ac921c8c90f7dfeea1a1ac`.
Implementation commits: **A** = `2eb5d90` (snapshot fencing and classification), **B** = `b0c63ec6c011c763e7465dce86e0150477b3c602` (continuation, pacing and cleanup), **C** = `a8d8281fce71f523e131d8a019825f9fca3bef75` (bounded replay plaintext buffering).

All findings were checked against the base source before disposition. "Already fixed" rows name the existing implementation rather than claiming another fix. For composite findings, the row distinguishes the remaining change from the already-fixed or refuted parts. Test identifiers below expand to exact Rust test names.

## Disposition table

| Finding | Disposition and source citation | Commit | Verification | Mutation proof |
|---|---|---|---|---|
| 1 | Real. `lease_driver::observe_expiry` now derives a local deadline from `expiry_do_ms - now_do_ms`; renewal reconciliation compares server expiry only to a server expiry. Store migration 48 invalidates incompatible old deadlines. | B | T1, T2 | M1, M2 |
| 2 | Real. `state::tails_match` checks every authenticated tail's length/digest and the entire suffix before accepting local WAL; mismatch falls back to authenticated cloud reads. | B | T3 | M3 |
| 3 | Already fixed by `a0ecb7e`: `main::drive_session_writer_once` calls `begin_lease_term` with the cloud head's last sequence and existing tail count; `writer::fold_due` includes that count. | a0ecb7e | T31; fixed-cap real-Worker backlog fixture | Not re-fixed |
| 4 | Real. `writer::persist_schedule`, store migration 48, `upload_after_barrier` and `cas_token` preserve retry deadlines/debounce across reconstruction. Successful retries reset debounce. Synchronous publication waits once; a fold retries only its frozen CAS, not its uploaded closure. Ordinary protection bindings are saved only after confirmed CAS. | B | T4, T5, T17, T18 | M4, M5, M14, M15 |
| 5 | Real. `lease_driver::to_row` requires both Active and publication permission for cloud-durable classification. | A, B | T6 | M6 |
| 6 | Real. `StoreWalSource::read_packed` / `EngramStore::read_session_wal_packed` use one bounded SQL cursor per tail. `ConfirmedSessionWal` delegates to that implementation. Fresh packed bytes are reused; a recovered immutable claim is re-read and authenticated. | B | T7; large-backlog streaming test | M7 |
| 7 | Real. `state::plan_incremental_fold` seals locally and persists the final claim watermark once before returning a plan; no upload can occur before reservation. | B | T8; store fold crash tests | M8 (crash-safety boundary) |
| 8 | Real. `CloudLeaseTransport` uses `CloudTarget`'s authoritative mutation reply; expiry construction reuses the necessary bounded-write lifetime read. Successful acquire/renew take two RPCs rather than four. | B | T9 | M9 |
| 9 | Mixed. Driver read-before-write removed by snapshot CAS (A). History metadata now streams through a visitor, and `state::read_records` decodes/validates each record-bearing object before fetching the next, avoiding a second full plaintext history buffer; it returns stream ends for callers. Individual encrypted index objects still require authenticated GETs; there is no bulk-object protocol to bypass those reads. | A, B, C | T19; Module 64/256 MiB real-Worker delta-transfer fixture; replay suites | M15 defends transfer non-duplication; metadata/decode cleanup is structural |
| 10 | Real. Blanket dead-code allows, unused operation/ack/pending-claim helpers, unused transport helpers, zero queue count, unused nonce, unread signing-seed/control/generation copies, and unused build-context fields were removed. No state.rs "next slice" expectations remained on this base. | B | Workspace all-target lint; text search; full test inventory | Structural deletion; no synthetic runtime hook |
| 11 | Mixed. Acquisition success is shared by `complete_acquire`; takeover now reconciles before retry; `parse_lease_status` is shared with release; limits use core constants; Unix-ms implementation is shared; tail-ID capacity is corrected; test stores have panic-safe directory owners and unique names. Historical pending-row wire names were already explicitly documented as plaintext metadata and were preserved rather than changing stored schema names. | B | T10, T9, session suites | M10, M9 |
| 12 | Real even with the independent renewal timer. `LeaseDriver::persist` uses `EngramStore::compare_lease_state` to atomically fence the loaded snapshot, without overwriting the separately owned legacy cursor. A released or otherwise changed row wins over a stale network reply. | A, B | T11 | M11 |
| 13 | Real. The removed simulation no longer supplied a core TTL on this base. `core::session_lease::LEASE_TTL_MS` is now authoritative; the module imports it and Worker re-exports it. | B | T22, T23; wasm gate | Existing SQL TTL enforcement was not rewritten |
| 14 | Real. `session_fork_publish` uses insert-only `initialize_lease_state`, so an idempotent fork nonce cannot reset an advanced row. | B | T12 | M12 |
| 15 | Real. Session lane registry, per-session lanes and writer scheduler recover poisoned std mutexes, clear poison and log recovery. Contention remains an intentional deferral, not poison. | B | T13; writer/renewal integration suites | M13 |
| 16 | Real. Mutation serialization is per session, and `session_mutation` bypasses it for cloud replay reads. Same-session mutations remain serialized intentionally; unrelated sessions and read-only replay do not wait behind the network operation. | B | T14; full real-Worker continuation suite | M16 |
| 17 | Already fixed by `94252e7` / `drive_session_scheduler_tick`: renewal results are logged and failures return typed scheduler outcomes; setup failures trigger retry rather than silently losing renewal. | 94252e7 | T26; renewal timer tests | Not re-fixed |
| 18 | Real. `SessionWriterScheduler` retains the target/client/token cache while URL/JWT are unchanged. Writer ticks use `ensure_worker_token_resyncing`, reload enrollment after synchronization, and install the mid-run resync callback. | B | T27, T28; stale-head mint/resync tests; full Module suite | Structural cache/resync wiring; no artificial clock/config hook |
| 19 | Real. The unused every-20-ticks lease sweep and tick counter were deleted; SQLite work stays in the blocking writer job. | B | All-target lint; scheduler and Module suites | No-op deletion |
| 20 | Mixed. `hex16`/`hex32` share an allocation-bounded hexadecimal encoder; unreachable renewal-generation fallback was removed with unread fields; direct session force-acquire entropy uses `fill_random`. Duplicate decryption was already absent: `read_session_token_fields` delegates to `read_current_session_token`. | B; existing delegate | Hex/strict-decoder, continuation and Module suites | Structural helpers; decrypt delegate not re-fixed |
| 21 | Already fixed by `6ce3ec4` / `CloudTarget::session_renewal_target`: credential/token/cache Arcs are owned by the renewal target, not shared with its parent. | 6ce3ec4 | T20 | Not re-fixed |
| 22 | Already fixed by `6ce3ec4` / `session_once_with_timeout`: `bearer()` finishes before the deadline-dependent timeout is evaluated. | 6ce3ec4 | T21 | Not re-fixed |
| 23 | Already fixed by `0f14d43`: `process_session_request` rejects acquire and renew expiry more than `LEASE_TTL_MS` after server now (`lease_ttl_exceeded`). | 0f14d43 | T22, T23; production SQL tests | Not re-fixed |
| 24 | Already fixed by Worker SQL integration `81cce79` / `process_session_request` and `SqlSessionRows::index_memberships`: root cap is checked before reads; keyed membership queries use 89 IDs plus one kind bind, within the 90-bind budget. | 81cce79 | T24, T25; SQL oracle traces | Not re-fixed |
| 25 | Mixed. Core optional-ack decoding was already a single canonical pass, and term-change transitions already explicitly emitted Persist (`53c007e`). Worker header processing now obtains request and index IDs from one combined decode. Driver methods implement the lease effects through durable state and explicit transport operations; discarding the returned effect list does not by itself discard those operations. | B; 53c007e | Core codecs, lease tests; Worker SQL oracle traces | Structural decoder consolidation |
| 26 | Already fixed by `907206e` / `EngramSessionDo::fetch`: account identity is persisted only when different and cached; normal account-forwarded requests return usage in the reply header rather than re-entering the waiting account DO. Alarm metering is a separate path. | 907206e | Required-runtime Worker and metering suites | Not re-fixed |
| 27 | Mixed. Remaining index-registration N+1 reads now use `check_recorded_index_batches` at 90 IDs. Root object reads/dedup, receipt deadline inside the claim transaction, and typed retryable internal errors were already fixed by `907206e` / `81cce79` (`dispatch`, `index_error`, `session_do::fetch_inner`). | B; existing fixes | T15, settlement and edge/runtime suites | M17 |
| a | Real contract mismatch resolved without inventing an execution ledger. Contract now states its absence and cites enrolled-device auth, the fenced/idempotent CAS, durable outbox and account claims/watermarks. | B | Core/Worker auth, lease/CAS and settlement suites | Approved documentation disposition; no fictitious ledger |
| b | Real contract mismatch resolved without inventing single-use handles. Unused handle/operation helpers were deleted; no production caller remained in text search. | B | All-target lint; text search; HTTP credential-boundary suites | Structural deletion |
| c | Real contract mismatch resolved without claiming an acknowledgement ledger. Dead signer-ack encoders/cursor APIs were removed; production settlement outbox and claim rows/watermarks remain. Optional decoding remains for persisted outbox payloads the Worker can return. | B | T30; SQL outbox/claim and full Worker suites | Structural deletion; retained real persistence |
| d | Real missing guarantee. Durable per-session 250 ms token-CAS floor is committed with head/outbox; exact-head retries are idempotent, and early updates return positive remaining duration in typed 429 JSON. | B | T5, T16, T30 | M5, M18 |

## Exact test and mutation references

| ID | Exact test name |
|---|---|
| T1 | `session::lease_driver::tests::renewal_readback_uses_server_lifetime_with_a_skewed_client_clock` |
| T2 | `tests::upgrade_resets_server_clock_deadlines_and_preserves_writer_pacing` (store) |
| T3 | `session::state::tests::fold_refuses_local_records_that_disagree_with_authenticated_tails` |
| T4 | `session::writer::tests::batch_floor_survives_writer_reconstruction` |
| T5 | `tests::session_real_worker_batch_floor_survives_writer_restart_and_retry` |
| T6 | `session::lease_driver::tests::persisted_classification_requires_an_active_lease` |
| T7 | `session::writer::tests::fresh_tail_upload_does_not_reread_its_packed_wal` |
| T8 | `session::state::tests::returned_fold_plan_has_reserved_every_upload_identity_durably` |
| T9 | `cloud::lease_tests::lease_adapter_uses_the_mutation_reply_without_redundant_reads` |
| T10 | `session::lease_driver::tests::takeover_acquire_reconciles_a_lost_response_before_retrying` |
| T11 | `session::lease_driver::tests::stale_renewal_cannot_resurrect_released_lease_or_rewind_ack` |
| T12 | `tests::fork_registration_retry_preserves_advanced_lease` |
| T13 | `tests::poisoned_session_lane_recovers_without_disabling_registration` |
| T14 | `tests::session_read_does_not_wait_for_the_mutation_lane` |
| T15 | `account_do::routes_v2::session_routes::tests::recorded_index_checks_use_bounded_keyed_reads` |
| T16 | `session_sql_state::sql_fact_row_tests::token_update_floor_survives_sql_row_reconstruction` |
| T17 | `tests::fold_scale_worker::upload_cursor_restart_uploads_only_new_suffix_with_retained_wal_real_worker` |
| T18 | `tests::fold_scale_worker::scaled_513_slabs_200_folds_and_512_labels_replay_across_handoff_and_takeover_real_worker` |
| T19 | `session::state::tests::incremental_fold_transfer_uses_wal_and_never_gets_carried_or_written_slabs` |
| T20 | `cloud::tests::a_renewal_target_never_replaces_its_parents_credentials_or_token` |
| T21 | `cloud::tests::a_session_request_timeout_is_taken_after_the_bearer_mint` |
| T22 | `session_sql_state::lease_ttl_tests::lease_acquire_cannot_exceed_server_ttl` |
| T23 | `session_sql_state::lease_ttl_tests::lease_renew_cannot_exceed_server_ttl` |
| T24 | `session_sql_state::sql_fact_row_tests::oversized_roots_are_refused_before_any_membership_read` |
| T25 | `session_sql_state::sql_fact_row_tests::cas_explicit_index_list_requires_finalization_even_outside_union` |
| T26 | `session::lease_driver::tests::session_scheduler_reconciles_failed_renewals_and_durable_deadlines` |
| T27 | `tests::session_expired_backlog_recovers_on_writer_tick_real_worker` |
| T28 | `tests::session_foreign_holder_loss_stops_recovery_real_worker` |
| T30 | `session_v2::session_settlement_makes_verified_tails_live_and_empties_the_outbox` |
| T31 | `session::writer::tests::fold_input_bound_stops_at_256_and_drains_successive_rounds` |

Each successful mutation below failed only its named test. Narrow runs had no other selected failures; the classification and stale-renewal runs had ten other passing lease tests, and the final divergent-WAL run had four other passing state tests. Every mutation used a staged live-state restore point, recorded a non-empty `git diff --stat`, and restored to an empty unstaged diff with checkout plus touch. Full captured evidence is also in the delivery JSON.

| Mutation | Change | Red test |
|---|---|---|
| M1 | Store the raw server expiry as the local deadline | T1 |
| M2 | Omit migration 48's invalidation of legacy server-clock deadlines | T2 |
| M3 | Remove the local suffix's authenticated-tail filter | T3 |
| M4 | Ignore the persisted client retry deadline | T4 |
| M5 | Disable the production SQL floor and execute the real Worker | T5 |
| M6 | Classify publication permission without requiring Active | T6 |
| M7 | Re-read a freshly packed tail instead of reusing its bytes | T7 |
| M8 | Return a fold plan without persisting its allocation watermark | T8 |
| M9 | Add a redundant signed read after confirmed acquire | T9 |
| M10 | Skip takeover acquire readback reconciliation | T10 |
| M11 | Replace snapshot CAS with stale whole-row upsert | T11 |
| M12 | Replace insert-only fork registration with upsert | T12 |
| M13 | Refuse a poisoned session lane permanently | T13 |
| M14 | Persist an ordinary token protection binding before CAS confirmation | T17 |
| M15 | Return on the first fold floor instead of retrying only its CAS | T18 (34 registration bytes/member instead of 17) |
| M16 | Force cloud replay reads through the mutation lane | T14 |
| M17 | Replace 90-ID keyed reads with one-ID reads | T15 (181 queries instead of 3 batches) |
| M18 | Disable the SQL-backed update floor in the reconstructed-row test | T16 |

The crash-safety test for finding 7 does not claim the old per-object implementation was unsafe: it defends the replacement's one durable reservation boundary. Structural cleanup, cache wiring and decode/traversal refactors are verified by source review, lint and the full suites; they do not have fabricated baseline-failing behavioral tests or performance counters. An initial divergent-WAL mutant hit a parallel temp-name collision and was discarded; after adding a unique counter, its repeat failed the intended integrity assertion. An initial migration mutant did not compile because the schema-head assertion needed a u64 conversion; the repeat reached the intended legacy-deadline assertion.

## Gates and counts

Toolchain: cargo `1.99.0 (5f94df478 2026-08-27)`, rustc `1.99.0 (b940084d7 2026-09-28)`, rustfmt `1.10.0-stable (b940084d7e 2026-09-28)`, npm `10.9.8`, Node `v22.23.1`.

| Gate | Final result / counts |
|---|---|
| `npm ci --prefix engram-worker` | Passed: installed 36 packages, audited 37. Existing npm audit output reported three high-severity vulnerabilities; no manifest/lockfile was changed. |
| `cargo lint` (Linux) | Passed, all five workspace packages and all targets, no warnings. Repeated after final source/test edits. |
| `cargo wasm` (Mac) | Passed for the Worker target and its no-client core dependency configuration. Linux lacked the wasm target and its rustup filesystem was read-only, so installation failed and the gate was run on the Mac. |
| `cargo fmt --all -- --check` | Passed (silent success), required by the repository pre-commit hook. |
| Full `ENGRAM_REQUIRE_WORKER_RUNTIME=1 cargo gate -- --test-threads=2` coverage | Final package inventory: **1709 passed, 7 existing ignored** across every workspace test target, plus zero-test documentation targets. The final result is assembled from the passing runs below after rerunning failed/impacted gates. |
| Core, Mac full-suite portion | Library 487 passed; `index_metadata` 1 passed; integration 171 passed / 1 ignored. |
| Store, Linux `cargo gate -p engram-store` | 77 passed; doc target 0 tests. |
| Module, Mac required-runtime package gate | Binary 509 passed / 1 ignored; integration 54 passed / 1 ignored. Includes real Worker pacing, lease recovery, takeover, 1025 archive folds, 513 slabs, 512 labels and 64/256 MiB transfer fixtures. |
| Worker, Mac required-runtime package gate | Library 115 passed / 2 ignored; integration 166 passed / 1 ignored; real-Worker e2e 99 passed. |
| Harness, Mac required-runtime package gate | Library 28 passed; idle boundary 1 passed / 1 ignored; transport policy 1 passed; doc target 0 tests. |
| Final replay-buffering follow-up | `cargo gate -p engram-module --bin ck-engram session::state`: 6 passed; `ENGRAM_REQUIRE_WORKER_RUNTIME=1 cargo gate -p engram-module --test it session -- --test-threads=2`: 3 passed, including both real-Worker transfer/replay fixtures; final all-target lint passed. |
| Restored final interaction controls | T17 and T18 each passed after their final mutation restore. |

An initial full-suite run exhausted the 30-minute command budget during scale fixtures. The long-budget rerun passed Core, then exposed six existing fixture assumptions about unpaced CAS. Those failures led to durable pacing/retry fixes and fixture scheduling changes without weakening replay/closure/crash assertions. All Module targets subsequently passed. Worker integration then exposed the same assumption in its settlement fixture; its exact CAS now waits the explicit floor, and the entire Worker/harness gate passed. The migration-47 assertion was updated only for the appended current schema head; its cleanup/history assertions remain unchanged.

Linux Core verification independently passed 484 library tests and failed one unrelated restore test (`plans_include_sockets_and_empty_directory_modes`) with `ReadOnlyFilesystem`; Mac Core's complete run passed. Analyzer inspection was PARTIAL because the checkout call graph was unavailable and rust-analyzer was indexing; cargo lint and the real build/test gates were the authoritative checks.

## Contract decision and cleanup inventory

The parent approved a 250 ms SQL-persisted per-session token-CAS floor and required a real-Worker 429/delay/retry test. The parent instructed that the contract must plainly disclaim an execution ledger, single-use authorization handles and an acknowledgement ledger, rather than describe guarantees from a deleted model. This is the disposition implemented in `SESSION_WRITER_CONTRACT.md`.

Text search (not only call graphs) confirmed there were no production callers for the deleted helpers. Removed: `AuthorizedOperation`, `token_cas_request_with_ack`, `CasRead`, driver `before_token_cas`/`token_cas_reconciled`/`token_cas_timeout`/`ack_through_seq`/`acknowledge`, unused pending-claim restore/persist/clear/accessor methods, transport_mut/into_transport, zero `queued_increments`, unused nonce, core ack encoder/extractor, store ack updater, unused WriterError variant, unread device-seed/control-head/generation fields, unread token-build context fields, and unused test doubles. Existing test-only writer convenience constructors/accessors remain excluded from the shipped binary; no new production test knobs were introduced. The historical local cursor column and documented pending-row column names remain for stored-data compatibility, not as ledger guarantees.
