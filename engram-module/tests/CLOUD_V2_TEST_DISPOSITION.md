# Cloud Plane v2 module-test disposition

This table is the PR-body source of truth for every test removed from the pre-v2 `main.rs` test module. Category **a** is permitted deletion; category **c** names replacement coverage. Category **b** tests were restored verbatim and therefore do not appear here.

**Upload-progress cadence decision.** The `uploaded-*.hex` sidecar and its slow/trickle/stall arbitration existed to decide whether a scheduler tick should start another capture while a client-driven upload was still making progress. Cloud Plane v2 publishes from one durable declaration and exact claim receipts, while the production capture cadence is daily, so an ordinary upload finishes inside the interval and the next tick cannot create a livelock or a competing generation. Reintroduce a durable progress observation and the associated scheduler gate if supported uploads can legitimately run longer than the configured capture cadence; that is the boundary at which omission stops being safe.

| Deleted test | Disposition | Replacement |
|---|---|---|
| `a_failed_head_cas_is_reconciled_by_readback_only_when_the_head_actually_moved` | c — property survives; SimCloud removed | `a_failed_head_cas_is_reconciled_by_readback_only_when_the_head_actually_moved` (v2 decision seam / Worker-token unit) |
| `a_healthy_but_slow_upload_that_advances_one_object_per_tick_never_triggers_capture` | v2 cadence decision | upload-progress paragraph below |
| `a_publish_retry_reuses_its_bound_intent_object_and_steps_past_an_unreproducible_one` | a — v1-only machinery | deleted with its production path |
| `a_refused_retirement_still_reconciles_the_advanced_control_head` | a — v1-only machinery | deleted with its production path |
| `a_retired_but_landed_head_is_recognized_and_reconciled_not_equivocation` | c — property survives; SimCloud removed | `a_retired_but_landed_head_is_recognized_and_reconciled_not_equivocation` (v2 decision seam / Worker-token unit) |
| `a_second_slice_reports_its_own_pages_not_the_running_total` | a — v1-only machinery | deleted with its production path |
| `a_stalled_upload_releases_capture_at_the_idle_tick_ceiling` | v2 cadence decision | upload-progress paragraph below |
| `a_stationary_staged_upload_does_not_keep_a_scheduler_tick_from_capturing` | v2 cadence decision | upload-progress paragraph below |
| `a_stranded_device_recovers_from_its_own_pending_append_without_a_jwt` | c — property survives; SimCloud removed | `cloud_v2::enroll_capture_publish_incremental_reuse_and_restore_from_real_worker` plus named local durability/classification coverage |
| `a_trickle_that_pauses_and_resumes_does_not_reset_the_reached_stall_ceiling` | v2 cadence decision | upload-progress paragraph below |
| `absent_device_without_pending_revoke_remains_device_not_found` | c — property survives; SimCloud removed | `cloud_v2::enroll_capture_publish_incremental_reuse_and_restore_from_real_worker` plus named local durability/classification coverage |
| `absent_exact_recovery_reset_is_not_treated_as_landed` | c — property survives; SimCloud removed | `cloud_v2::enroll_capture_publish_incremental_reuse_and_restore_from_real_worker` plus named local durability/classification coverage |
| `an_advancing_staged_upload_keeps_a_scheduler_tick_from_creating_a_second_generation` | v2 cadence decision | upload-progress paragraph below |
| `an_empty_staged_queue_leaves_scheduler_capture_unchanged` | a — v1-only machinery | deleted with its production path |
| `an_observed_head_unknown_to_every_staged_or_retired_generation_still_raises_equivocation` | c — property survives; SimCloud removed | `an_observed_head_unknown_to_every_staged_or_retired_generation_still_raises_equivocation` (v2 decision seam / Worker-token unit) |
| `an_observed_unpublished_generation_is_adopted_and_every_later_plan_is_retired` | c — property survives; SimCloud removed | `an_observed_unpublished_generation_is_adopted_and_every_later_plan_is_retired` (v2 decision seam / Worker-token unit) |
| `authorization_refusal_preserves_completed_migration_inventory` | c — property survives; SimCloud removed | `cloud_v2::enroll_capture_publish_incremental_reuse_and_restore_from_real_worker` plus named local durability/classification coverage |
| `backup_publish_reports_committed_generation_missing_manifest` | c — property survives; SimCloud removed | `cloud_v2::enroll_capture_publish_incremental_reuse_and_restore_from_real_worker` plus named local durability/classification coverage |
| `backup_run_publish_failure_is_prefixed_and_leaves_staged_generation` | c — property survives; SimCloud removed | `cloud_v2::enroll_capture_publish_incremental_reuse_and_restore_from_real_worker` plus named local durability/classification coverage |
| `backup_verify_authorizes_revoked_signer_at_manifest_control_head` | c — property survives; SimCloud removed | `cloud_v2::enroll_capture_publish_incremental_reuse_and_restore_from_real_worker` plus named local durability/classification coverage |
| `backup_verify_empty_generation_with_zero_sample_is_successful` | c — property survives; SimCloud removed | `cloud_v2::enroll_capture_publish_incremental_reuse_and_restore_from_real_worker` plus named local durability/classification coverage |
| `backup_verify_survives_an_expired_account_jwt` | c — property survives; SimCloud removed | `backup_verify_survives_an_expired_account_jwt` (v2 decision seam / Worker-token unit) |
| `c13_6_broca_harness_covers_cutover_guards` | a — v1-only machinery | deleted with its production path |
| `cancelled_scheduler_waiter_keeps_join_handle_as_single_flight_state` | a — v1-only machinery | deleted with its production path |
| `capture_only_is_offline_and_publish_resumes_with_fresh_jwt` | c — property survives; SimCloud removed | `cloud_v2::enroll_capture_publish_incremental_reuse_and_restore_from_real_worker` plus named local durability/classification coverage |
| `changed_snapshot_digest_or_sweep_epoch_discards_stale_gc_preview_cursor` | a — v1-only machinery | deleted with its production path |
| `complete_intent_binds_expected_head` | a — v1-only machinery | deleted with its production path |
| `different_caller_cannot_discard_an_active_gc_preview_walk` | a — v1-only machinery | deleted with its production path |
| `different_publication_at_same_sequence_gets_fresh_binding_and_converges` | a — v1-only machinery | deleted with its production path |
| `drain_never_deletes_staged_coverage_absent_from_the_published_head` | c — property survives; SimCloud removed | `cloud_v2::enroll_capture_publish_incremental_reuse_and_restore_from_real_worker` plus named local durability/classification coverage |
| `enroll_approve_survives_an_expired_account_jwt` | c — property survives; SimCloud removed | `enroll_approve_survives_an_expired_account_jwt` (v2 decision seam / Worker-token unit) |
| `enroll_complete_rejects_shadow_chain_and_accepts_cloud_prefix` | c — property survives; SimCloud removed | `cloud_v2::enroll_capture_publish_incremental_reuse_and_restore_from_real_worker` plus named local durability/classification coverage |
| `enrollment_freeze_refusal_keeps_gateway_message_verbatim` | c — property survives; SimCloud removed | `cloud_v2::enroll_capture_publish_incremental_reuse_and_restore_from_real_worker` plus named local durability/classification coverage |
| `exhausted_capture_ceiling_still_drains_a_staged_generation` | c — property survives; SimCloud removed | `cloud_v2::enroll_capture_publish_incremental_reuse_and_restore_from_real_worker` plus named local durability/classification coverage |
| `foreign_record_at_witnessed_recovery_sequence_is_refused` | c — property survives; SimCloud removed | `cloud_v2::enroll_capture_publish_incremental_reuse_and_restore_from_real_worker` plus named local durability/classification coverage |
| `gc_preview_cursor_cycle_hits_page_cap_not_advance_assertion` | a — v1-only machinery | deleted with its production path |
| `gc_preview_cursor_repeat_hits_advance_assertion_before_page_cap` | a — v1-only machinery | deleted with its production path |
| `gc_preview_never_terminal_refuses_at_named_page_cap` | a — v1-only machinery | deleted with its production path |
| `gc_status_error_arm_reports_unmeasured_not_zero` | a — v1-only machinery | deleted with its production path |
| `generation_144_operator_backfill_records_the_three_attested_values` | a — v1-only machinery | deleted with its production path |
| `historical_authorization_does_not_soften_wrong_manifest_commit_hash` | c — property survives; SimCloud removed | `cloud_v2::enroll_capture_publish_incremental_reuse_and_restore_from_real_worker` plus named local durability/classification coverage |
| `historical_registration_batches_by_serialized_body_bytes_not_entry_count` | a — v1-only machinery | deleted with its production path |
| `interrupted_open_reservation_resumes_without_retransferring_confirmed_objects` | c — property survives; sidecar removed | `cloud_v2::resumed_publish_sends_no_object_from_batches_an_earlier_run_confirmed`, `cloud_v2::publish_interrupted_inside_a_batch_reuploads_that_whole_batch`, and `v2_publication_resume_rows_are_exact_and_migration_drops_client_gc_state` |
| `inventory_integrity_refusal_discards_completed_migration_inventory` | c — property survives; SimCloud removed | `cloud_v2::enroll_capture_publish_incremental_reuse_and_restore_from_real_worker` plus named local durability/classification coverage |
| `journal_object_binding_refusal_names_object_sequence_and_reason` | a — v1-only machinery | deleted with its production path |
| `landed_record_step_forward_refuses_other_409s_and_probe_exhaustion` | a — v1-only machinery | deleted with its production path |
| `landed_record_steps_past_a_different_binding_and_records_new_sequence` | a — v1-only machinery | deleted with its production path |
| `legacy_sequence_only_binding_is_not_assigned_to_a_new_publication` | a — v1-only machinery | deleted with its production path |
| `live_set_is_head_plus_authenticated_generation_closure_objects` | a — v1-only machinery | deleted with its production path |
| `lost_key_rotate_response_reconciles_and_persists_the_advanced_head` | c — property survives; SimCloud removed | `cloud_v2::enroll_capture_publish_incremental_reuse_and_restore_from_real_worker` plus named local durability/classification coverage |
| `lost_landed_response_retries_same_binding_and_completes_publication` | c — property survives; SimCloud removed | `cloud_v2::enroll_capture_publish_incremental_reuse_and_restore_from_real_worker` plus named local durability/classification coverage |
| `lost_roster_revoke_response_with_failed_readback_resumes_rotation_from_pending_witness` | c — property survives; SimCloud removed | `cloud_v2::enroll_capture_publish_incremental_reuse_and_restore_from_real_worker` plus named local durability/classification coverage |
| `manifest_shape` | c — property survives; SimCloud removed | `cloud_v2::enroll_capture_publish_incremental_reuse_and_restore_from_real_worker` plus named local durability/classification coverage |
| `migration_closure_membership_never_fetches_referenced_objects` | a — v1-only machinery | deleted with its production path |
| `missing_referenced_object_stays_live_and_does_not_abort_gc` | c — property survives; SimCloud removed | `cloud_v2::enroll_capture_publish_incremental_reuse_and_restore_from_real_worker` plus named local durability/classification coverage |
| `mixed_registered_history_migrates_before_the_next_publish` | a — v1-only machinery | deleted with its production path |
| `module_publish_preflights_v1_worker_and_returns_typed_contract_variant` | c — property survives; SimCloud removed | `cloud_v2::enroll_capture_publish_incremental_reuse_and_restore_from_real_worker` plus named local durability/classification coverage |
| `normal_manifest_resolves_and_warms_a_nonempty_map` | c — property survives; SimCloud removed | `cloud_v2::enroll_capture_publish_incremental_reuse_and_restore_from_real_worker` plus named local durability/classification coverage |
| `one_confirmed_object_per_scheduler_tick_releases_capture_at_the_absolute_backstop` | v2 cadence decision | upload-progress paragraph below |
| `only_a_capture_that_runs_takes_the_tick_from_the_gc_walk` | a — v1-only machinery | deleted with its production path |
| `ordinary_first_attempt_publish_records_intent_and_landed` | c — property survives; SimCloud removed | `cloud_v2::enroll_capture_publish_incremental_reuse_and_restore_from_real_worker` plus named local durability/classification coverage |
| `oversized_historical_entry_is_typed_and_submits_nothing` | c — property survives; SimCloud removed | `cloud_v2::enroll_capture_publish_incremental_reuse_and_restore_from_real_worker` plus named local durability/classification coverage |
| `phase_q_due_uses_sweep_age_in_seconds` | a — v1-only machinery | deleted with its production path |
| `pin_refusal_self_heal_clears_map_and_returns_typed_error` | c — property survives; SimCloud removed | `cloud_v2::enroll_capture_publish_incremental_reuse_and_restore_from_real_worker` plus named local durability/classification coverage |
| `post_publish_dedup_map_reflects_only_published_generation` | c — property survives; SimCloud removed | `cloud_v2::enroll_capture_publish_incremental_reuse_and_restore_from_real_worker` plus named local durability/classification coverage |
| `production_cadence_advances_shared_inventory_between_migration_retries` | a — v1-only machinery | deleted with its production path |
| `production_historical_budget_forces_multiple_batches` | c — property survives; SimCloud removed | `cloud_v2::enroll_capture_publish_incremental_reuse_and_restore_from_real_worker` plus named local durability/classification coverage |
| `production_scheduler_publish_consumes_shared_scheduler_inventory` | c — property survives; SimCloud removed | `cloud_v2::enroll_capture_publish_incremental_reuse_and_restore_from_real_worker` plus named local durability/classification coverage |
| `production_scheduler_resident_slice_hands_guard_to_publish_then_walk_advances` | a — v1-only machinery | deleted with its production path |
| `publish_missing_one_upload_wire_is_staging_missing` | c — property survives; SimCloud removed | `cloud_v2::enroll_capture_publish_incremental_reuse_and_restore_from_real_worker` plus named local durability/classification coverage |
| `publish_names_the_mint_refusal_not_the_jwt_fallback` | c — property survives; SimCloud removed | `cloud_v2::enroll_capture_publish_incremental_reuse_and_restore_from_real_worker` plus named local durability/classification coverage |
| `publish_reservation_refuses_a_gc_rearm` | a — v1-only machinery | deleted with its production path |
| `purge_drives_the_sweep_on_self_minted_device_credentials` | c — property survives; SimCloud removed | `cloud_v2::enroll_capture_publish_incremental_reuse_and_restore_from_real_worker` plus named local durability/classification coverage |
| `purged_device_unenrolls_cleanly_and_reenrolls_with_a_new_account` | c — property survives; SimCloud removed | `cloud_v2::enroll_capture_publish_incremental_reuse_and_restore_from_real_worker` plus named local durability/classification coverage |
| `reconciled_head_cas_survives_a_lost_landed_response` | c — property survives; SimCloud removed | `cloud_v2::enroll_capture_publish_incremental_reuse_and_restore_from_real_worker` plus named local durability/classification coverage |
| `recovery_confirm_survives_an_expired_account_jwt` | c — property survives; SimCloud removed | `recovery_confirm_survives_an_expired_account_jwt` (v2 decision seam / Worker-token unit) |
| `refused_middle_historical_batch_resumes_without_duplicate_ranks` | c — property survives; SimCloud removed | `cloud_v2::enroll_capture_publish_incremental_reuse_and_restore_from_real_worker` plus named local durability/classification coverage |
| `registry_d_selection_waits_for_grace_and_keeps_one_q_digest_per_batch` | a — v1-only machinery | deleted with its production path |
| `registry_retirement_selection_is_oldest_first_and_projection_driven` | a — v1-only machinery | deleted with its production path |
| `reservation_state_zero_still_publishes_end_to_end` | c — property survives | `cloud_v2::enroll_capture_publish_incremental_reuse_and_restore_from_real_worker` exercises a fresh v2 reservation through commit |
| `restore_durability_label_marks_only_non_head_generations` | a — v1-only machinery | deleted with its production path |
| `restore_mints_a_worker_token_instead_of_relying_on_the_account_jwt` | c — property survives; SimCloud removed | `cloud_v2::enroll_capture_publish_incremental_reuse_and_restore_from_real_worker` plus named local durability/classification coverage |
| `restore_unit_authorizes_revoked_signer_at_manifest_control_head` | c — property survives; SimCloud removed | `cloud_v2::enroll_capture_publish_incremental_reuse_and_restore_from_real_worker` plus named local durability/classification coverage |
| `restore_unit_survives_an_expired_account_jwt` | c — property survives; SimCloud removed | `restore_unit_survives_an_expired_account_jwt` (v2 decision seam / Worker-token unit) |
| `retention_migration_coverage_excludes_one_active_head_but_no_older_history` | a — v1-only machinery | deleted with its production path |
| `retention_resumes_scheduler_inventory_without_changing_owner_or_banked_prefix` | a — v1-only machinery | deleted with its production path |
| `retention_revalidates_a_completed_scheduler_verdict_before_consuming_it` | a — v1-only machinery | deleted with its production path |
| `retention_set_syncs_before_minting_worker_token` | a — v1-only machinery | deleted with its production path |
| `retention_survives_an_expired_account_jwt` | a — v1-only machinery | deleted with its production path |
| `retire_projection_uses_worker_token_without_account_jwt` | a — v1-only machinery | deleted with its production path |
| `revoke_resumes_rotation_wal_with_an_expired_account_jwt` | c — property survives; SimCloud removed | `revoke_resumes_rotation_wal_with_an_expired_account_jwt` (v2 decision seam / Worker-token unit) |
| `revoke_transport_failure_without_server_commit_does_not_rotate` | c — property survives; SimCloud removed | `cloud_v2::enroll_capture_publish_incremental_reuse_and_restore_from_real_worker` plus named local durability/classification coverage |
| `revoke_wrapper_upload_uses_a_worker_token_with_an_expired_account_jwt` | c — property survives; SimCloud removed | `revoke_wrapper_upload_uses_a_worker_token_with_an_expired_account_jwt` (v2 decision seam / Worker-token unit) |
| `revoked_manifest_without_chain_reports_authorization_unavailable_offline` | c — property survives; SimCloud removed | `cloud_v2::enroll_capture_publish_incremental_reuse_and_restore_from_real_worker` plus named local durability/classification coverage |
| `run_guard_serializes_gc_and_restore_runs` | c — surviving single-flight property; GC half removed | `scheduler_publish_grant_is_scoped_to_the_scheduler_caller` |
| `same_publication_retry_with_moved_cursor_replays_identical_journal_bytes` | a — v1-only machinery | deleted with its production path |
| `scheduler_drain_skips_terminal_newest_and_publishes_next_newest_viable_snapshot` | c — property survives; SimCloud removed | `cloud_v2::enroll_capture_publish_incremental_reuse_and_restore_from_real_worker` plus named local durability/classification coverage |
| `scheduler_gc_preview_resumes_durable_cursor_across_ticks` | a — v1-only machinery | deleted with its production path |
| `scheduler_leaves_a_completed_verdict_reserved_for_retention` | a — v1-only machinery | deleted with its production path |
| `second_generation_status_reports_nonzero_reuse_and_zero_region_references` | c — property survives; SimCloud removed | `cloud_v2::enroll_capture_publish_incremental_reuse_and_restore_from_real_worker` plus named local durability/classification coverage |
| `session_admit_reuses_one_worker_target_for_active_wal` | c — property survives; SimCloud removed | `cloud_v2::enroll_capture_publish_incremental_reuse_and_restore_from_real_worker` plus named local durability/classification coverage |
| `session_admit_skips_dead_account_state_but_keeps_expiry_read` | c — property survives; SimCloud removed | `cloud_v2::enroll_capture_publish_incremental_reuse_and_restore_from_real_worker` plus named local durability/classification coverage |
| `session_force_take_survives_an_expired_account_jwt` | c — property survives; SimCloud removed | `session_force_take_survives_an_expired_account_jwt` (v2 decision seam / Worker-token unit) |
| `session_register_survives_an_expired_account_jwt` | c — property survives; SimCloud removed | `session_register_survives_an_expired_account_jwt` (v2 decision seam / Worker-token unit) |
| `session_scheduler_reconciles_failed_renewals_and_durable_deadlines` | c — property survives; SimCloud removed | `session_scheduler_reconciles_failed_renewals_and_durable_deadlines` (v2 decision seam / Worker-token unit) |
| `session_scheduler_tick_drives_leases_with_post_attestation_generation` | c — property survives; SimCloud removed | `session_scheduler_tick_drives_leases_with_post_attestation_generation` (v2 decision seam / Worker-token unit) |
| `stale_dedup_self_heal_is_bounded_and_resets_on_successful_publish` | c — property survives; SimCloud removed | `cloud_v2::enroll_capture_publish_incremental_reuse_and_restore_from_real_worker` plus named local durability/classification coverage |
| `stale_gc_preview_walk_is_taken_over_and_logs_discarded_page_count` | a — v1-only machinery | deleted with its production path |
| `status_mints_one_worker_token_for_all_of_its_cloud_reads` | c — property survives; SimCloud removed | `status_mints_one_worker_token_for_all_of_its_cloud_reads` (v2 decision seam / Worker-token unit) |
| `status_reports_inventory_walk_progress_and_absence` | c — property survives; SimCloud removed | `cloud_v2::enroll_capture_publish_incremental_reuse_and_restore_from_real_worker` plus named local durability/classification coverage |
| `sweep_keeps_chaining_sibling_generation` | c — property survives; SimCloud removed | `cloud_v2::enroll_capture_publish_incremental_reuse_and_restore_from_real_worker` plus named local durability/classification coverage |
| `sweeper_aborts_after_three_unreadable_live_session_attempts` | a — v1-only machinery | deleted with its production path |
| `sweeper_ignores_unreadable_retired_session_after_three_attempts` | a — v1-only machinery | deleted with its production path |
| `terminal_reservation_deletes_staged_generation_and_fresh_capture_replans_once` | c — property survives | `publish_refusal_recovery_is_bounded_and_terminal_by_default` plus the real-Worker expiry/re-reserve arm in `cloud_v2::enroll_capture_publish_incremental_reuse_and_restore_from_real_worker` |
| `the_quarantine_pass_runs_on_its_own_cadence_even_when_publish_is_refused` | a — v1-only machinery | deleted with its production path |
| `uninterrupted_rotation_returns_one_code_and_clears_its_wal` | c — property survives; SimCloud removed | `cloud_v2::enroll_capture_publish_incremental_reuse_and_restore_from_real_worker` plus named local durability/classification coverage |
| `unreadable_published_head_refuses_capture_before_staging` | c — property survives; SimCloud removed | `cloud_v2::enroll_capture_publish_incremental_reuse_and_restore_from_real_worker` plus named local durability/classification coverage |
| `unregistered_active_head_with_three_staged_generations_does_not_touch_scheduler_walk` | c — property survives; SimCloud removed | `cloud_v2::enroll_capture_publish_incremental_reuse_and_restore_from_real_worker` plus named local durability/classification coverage |
| `worker_token_cache_is_bound_to_mint_credentials` | c — property survives; SimCloud removed | `worker_token_cache_is_bound_to_mint_credentials` (v2 decision seam / Worker-token unit) |
| `zero_object_manifest_resolves_while_unreadable_manifest_refuses` | c — property survives; SimCloud removed | `cloud_v2::enroll_capture_publish_incremental_reuse_and_restore_from_real_worker` plus named local durability/classification coverage |
