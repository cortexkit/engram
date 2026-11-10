use engram_worker_harness as real_worker;

// Time formatting of usage facts, shared with the Worker.
#[path = "../src/metering.rs"]
#[allow(dead_code, unused_imports)]
mod metering;

#[path = "support/session_deletion_safety.rs"]
mod session_deletion_safety;

use ed25519_dalek::SigningKey;
use engram_core::client_ops::{
    ClaimReceipt, PublicationDeclaration, PublicationDisposition, PublicationEntry,
    PublicationSupport, PublishClaim, PublishRequest, PublishRouteReply,
};
use engram_core::envelope::{self, Encoding, ObjectContext, ObjectType};
use libtest_mimic::{Arguments, Failed, Trial};
use real_worker::{
    assert_response, hex, in_scenario, runtime_availability, worker_runtime_required,
    RuntimeAvailability, ScenarioMutex, V2Credential, WorkerHarness,
};
use std::collections::{BTreeMap, BTreeSet};
use std::process::ExitCode;
use std::sync::Arc;

type Scenario = fn(&ScenarioMutex<WorkerHarness>) -> Result<(), String>;

const ROUTE_TRIALS: &[(&str, Scenario, &[&str])] = &[
    (
        "v2_publish_and_session_renewal_survive_v3_dispatch",
        v2_publish_and_session_renewal_survive_v3_dispatch,
        &["publish", "session", "generations"],
    ),
    (
        "account_state_hourly_rpc_is_separate_and_refusal_leaves_facts_delivered",
        account_state_hourly_rpc_is_separate_and_refusal_leaves_facts_delivered,
        // Alarm-driven, like the other alarm trials: it exercises no HTTP
        // route family.
        &[],
    ),
    (
        "shorter_grace_reconciles_the_cold_account_alarm_before_selecting_work",
        shorter_grace_reconciles_the_cold_account_alarm_before_selecting_work,
        &["reclamation"],
    ),
    (
        "stale_purge_followup_cannot_fence_reenrolled_account",
        stale_purge_followup_cannot_fence_reenrolled_account,
        &["purge"],
    ),
    (
        "session_foreign_union_refused_before_hold_or_forward",
        session_deletion_safety::foreign_union_refused,
        &["session", "publish"],
    ),
    (
        "session_attestation_deleted_root_normalizes_to_rebuild",
        session_deletion_safety::attest_deleted_root,
        &["session", "reclamation"],
    ),
    (
        "session_attestation_head_delete_race_normalizes_to_rebuild",
        session_deletion_safety::attest_head_delete_race,
        &["session", "reclamation"],
    ),
    (
        "session_purge_fences_genesis_and_rechecks_new_cohorts",
        session_deletion_safety::purge_session_cohort,
        &["session", "purge"],
    ),
    (
        "session_unforwarded_candidate_cancel_converges",
        session_deletion_safety::cancel_unforwarded,
        &["session"],
    ),
    (
        "session_batch_floor_fresh_same_seq_converges",
        session_deletion_safety::batch_floor_fresh,
        &["session"],
    ),
    (
        "session_returning_holder_resolves_superseded_hold",
        session_deletion_safety::returning_holder,
        &["session"],
    ),
    (
        "session_hold_commits_recheck_purge_checkpoint",
        session_deletion_safety::hold_purge_fence,
        &["session", "purge"],
    ),
    (
        "session_forwards_overlap_across_sessions_and_serialize_within_one",
        session_deletion_safety::forward_locks,
        &["session"],
    ),
    (
        "session_purge_finishes_with_forwards_in_flight_for_two_sessions",
        session_deletion_safety::purge_with_forwards_in_flight,
        &["session", "purge"],
    ),
    (
        "session_forwards_admitted_before_purge_cannot_reach_reenrolled_account",
        session_deletion_safety::admitted_forwards_across_purge,
        &["session", "purge"],
    ),
    (
        "session_reused_live_index_becomes_a_root",
        session_deletion_safety::reused_live_index,
        &["session"],
    ),
    (
        "session_crash_before_arm_replay_repairs_delivery",
        session_deletion_safety::crash_replay,
        &["session"],
    ),
    (
        "session_unsettled_head_survives_claim_expiry",
        session_deletion_safety::delayed_settlement,
        &["session", "reclamation"],
    ),
    (
        "session_claim_a_superseded_head_named_waits_out_grace",
        session_deletion_safety::superseded_head_claim,
        &["session", "reclamation", "object", "state"],
    ),
    (
        "session_lost_forward_keeps_both_heads_until_resolved",
        session_deletion_safety::lost_forward,
        &["session"],
    ),
    (
        "product_meters_runtime_counts_pins_uploads_and_coverage",
        product_meters_runtime_counts_pins_uploads_and_coverage,
        &["publish", "object", "restore", "session", "state"],
    ),
    (
        "abandoned_index_alarm_removes_old_pages_and_preserves_finalized",
        abandoned_index_alarm_removes_old_pages_and_preserves_finalized,
        &["session"],
    ),
    (
        "edge_sync_junk_does_not_strand_enrolled_devices",
        edge_sync_junk_does_not_strand_enrolled_devices,
        &["sync"],
    ),
    (
        "edge_sync_unverified_source_is_limited",
        edge_sync_unverified_source_is_limited,
        &["sync"],
    ),
    (
        "edge_reclamation_storage_failure_is_retryable",
        edge_reclamation_storage_failure_is_retryable,
        &["reclamation"],
    ),
    (
        "edge_bootstrap_wrappers_are_charged_at_genesis",
        edge_bootstrap_wrappers_are_charged_at_genesis,
        &["wrapper", "lifecycle"],
    ),
    (
        "edge_enrolled_wrapper_cap_and_concurrent_quota",
        edge_enrolled_wrapper_cap_and_concurrent_quota,
        &["wrapper"],
    ),
    (
        "edge_wrapper_failed_write_leaves_no_binding",
        edge_wrapper_failed_write_leaves_no_binding,
        &["wrapper"],
    ),
    (
        "edge_wrapper_purge_is_fenced",
        edge_wrapper_purge_is_fenced,
        &["wrapper", "lifecycle"],
    ),
    (
        "edge_genesis_new_key_is_validated",
        edge_genesis_new_key_is_validated,
        &["lifecycle"],
    ),
    (
        "edge_roster_new_key_is_validated",
        edge_roster_new_key_is_validated,
        &["roster"],
    ),
    (
        "edge_recovery_new_key_is_validated",
        edge_recovery_new_key_is_validated,
        &["recovery"],
    ),
    (
        "edge_index_chunk_requires_declared_owner",
        edge_index_chunk_requires_declared_owner,
        &["session"],
    ),
    (
        "edge_index_finalize_requires_declared_owner",
        edge_index_finalize_requires_declared_owner,
        &["session"],
    ),
    (
        "edge_session_storage_failure_is_retryable",
        edge_session_storage_failure_is_retryable,
        &["session"],
    ),
    (
        "edge_receipt_failure_rolls_back_claims",
        edge_receipt_failure_rolls_back_claims,
        &["session", "publish"],
    ),
    (
        "edge_chunked_wrapper_is_bounded",
        edge_chunked_wrapper_is_bounded,
        &["wrapper"],
    ),
    (
        "edge_wrapper_quota_and_bootstrap_cap",
        edge_wrapper_quota_and_bootstrap_cap,
        &["wrapper", "lifecycle"],
    ),
    (
        "edge_restore_deadline_and_count_bounds",
        edge_restore_deadline_and_count_bounds,
        &["restore"],
    ),
    (
        "edge_integer_precision_bounds",
        edge_integer_precision_bounds,
        &["lifecycle", "session", "publish"],
    ),
    (
        "edge_revoked_device_mutations_are_refused",
        edge_revoked_device_mutations_are_refused,
        &["roster", "restore", "session", "reclamation", "publish"],
    ),
    (
        "edge_unauthenticated_sync_is_unbilled",
        edge_unauthenticated_sync_is_unbilled,
        &["sync"],
    ),
    (
        "edge_sync_missing_seed_fails_closed",
        edge_sync_missing_seed_fails_closed,
        &["sync"],
    ),
    (
        "edge_test_controls_require_binding",
        edge_test_controls_require_binding,
        &["reclamation"],
    ),
    (
        "edge_device_auth_length_is_checked",
        edge_device_auth_length_is_checked,
        &["auth"],
    ),
    (
        "inactive_ledger_holds_facts_rechecks_daily_and_recovers",
        inactive_ledger_holds_facts_rechecks_daily_and_recovers,
        &["state"],
    ),
    (
        "other_ledger_refusals_keep_fifteen_minute_retry",
        other_ledger_refusals_keep_fifteen_minute_retry,
        &["state"],
    ),
    (
        "purge_wipe_finishes_on_alarms_without_more_client_deletes",
        purge_wipe_finishes_on_alarms_without_more_client_deletes,
        &["purge"],
    ),
    (
        "alarm_retry_uses_runtime_exponential_backoff",
        alarm_retry_uses_runtime_exponential_backoff,
        &["state"],
    ),
    (
        "alarm_rearming_has_one_statement_and_no_schema_writes",
        alarm_rearming_has_one_statement_and_no_schema_writes,
        &[],
    ),
    (
        "account_request_row_reads_are_invariant_across_restart",
        account_request_row_reads_are_invariant_across_restart,
        &["state"],
    ),
    (
        "sql_transaction_sync_rolls_back_nested_errors_and_panics",
        sql_transaction_sync_rolls_back_nested_errors_and_panics,
        &[],
    ),
    (
        "session_claim_refresh_batch_cap_is_bounded",
        session_claim_refresh_batch_cap_is_bounded,
        &["session"],
    ),
    (
        "nonexistent_accounts_leave_no_rows_or_alarm",
        nonexistent_accounts_leave_no_rows_or_alarm,
        &[],
    ),
    (
        "scenario_error_keeps_logs_and_reasons",
        scenario_error_keeps_logs_and_reasons,
        &[],
    ),
    (
        "worker_500_response_keeps_route_and_body",
        worker_500_response_keeps_route_and_body,
        &[],
    ),
    (
        "agent_sync_tampered_mutations_commit_nothing",
        agent_sync_tampered_mutations_commit_nothing,
        &["identity-log", "claim"],
    ),
    (
        "agent_sync_lifecycle_and_retries",
        agent_sync_lifecycle_and_retries,
        &["identity-log", "claim"],
    ),
    (
        "agent_sync_concurrent_cas_and_duplicates",
        agent_sync_concurrent_cas_and_duplicates,
        &["identity-log", "claim"],
    ),
    (
        "agent_record_routes_and_retry_bound",
        agent_record_routes_and_retry_bound,
        &["record"],
    ),
    (
        "agent_sync_caps_and_pages",
        agent_sync_caps_and_pages,
        &["identity-log", "claim"],
    ),
    (
        "stream_same_seq_race_stores_one_row",
        stream_same_seq_race_stores_one_row,
        &["stream"],
    ),
    (
        "stream_fence_admits_only_the_current_record_version",
        stream_fence_admits_only_the_current_record_version,
        &["stream", "record"],
    ),
    (
        "stream_fence_versions_follow_do_commit_order",
        stream_fence_versions_follow_do_commit_order,
        &["stream", "record"],
    ),
    (
        "stream_insert_verification_writes_nothing",
        stream_insert_verification_writes_nothing,
        &["stream", "roster"],
    ),
    (
        "stream_namespace_belongs_to_the_token",
        stream_namespace_belongs_to_the_token,
        &["stream"],
    ),
    (
        "stream_storage_ceiling_admits_exact_quota",
        stream_storage_ceiling_admits_exact_quota,
        &["stream", "state"],
    ),
    (
        "stream_pages_are_byte_bounded_and_resume_without_gaps",
        stream_pages_are_byte_bounded_and_resume_without_gaps,
        &["stream"],
    ),
    (
        "stream_routes_refuse_account_jwt_and_create_tables_lazily",
        stream_routes_refuse_account_jwt_and_create_tables_lazily,
        &["stream", "state"],
    ),
    (
        "purge_wipe_resumes_after_restart_with_bounded_slices",
        purge_wipe_resumes_after_restart_with_bounded_slices,
        &["purge"],
    ),
    (
        "purge_drains_partial_hour_and_keeps_refused_facts",
        purge_drains_partial_hour_and_keeps_refused_facts,
        &["purge"],
    ),
    (
        "session_and_reconstruction_usage_is_billed",
        session_and_reconstruction_usage_is_billed,
        &["session", "reclamation"],
    ),
    (
        "alarm_retries_an_early_failure",
        alarm_retries_an_early_failure,
        &["state"],
    ),
    (
        "publication_page_rolls_back_mid_page_failure",
        publication_page_rolls_back_mid_page_failure,
        &["publish", "state"],
    ),
    (
        "late_upload_sweep_preserves_new_account_objects",
        late_upload_sweep_preserves_new_account_objects,
        &["purge", "publish", "object"],
    ),
    (
        "purge_followup_refuses_reenrollment_until_sweep_finishes",
        purge_followup_refuses_reenrollment_until_sweep_finishes,
        &["purge", "wrapper"],
    ),
    (
        "purge_followup_preserves_pre_genesis_ownership",
        purge_followup_preserves_pre_genesis_ownership,
        &["purge", "wrapper"],
    ),
    (
        "purge_followup_refuses_inflight_wrapper_commit",
        purge_followup_refuses_inflight_wrapper_commit,
        &["purge", "wrapper"],
    ),
    (
        "purge_fences_suspended_request_bookkeeping",
        purge_fences_suspended_request_bookkeeping,
        &["purge", "state"],
    ),
    (
        "purge_followup_reclaims_wrapper_after_failed_rollback",
        purge_followup_reclaims_wrapper_after_failed_rollback,
        &["purge", "wrapper"],
    ),
    (
        "get_does_not_wait_for_a_failing_meter",
        get_does_not_wait_for_a_failing_meter,
        &["object", "wrapper"],
    ),
    (
        "test_clock_reaches_the_do_and_is_refused_without_its_binding",
        test_clock_reaches_the_do_and_is_refused_without_its_binding,
        &["session"],
    ),
    (
        "session_receipts_are_server_bounded_and_expired_puts_are_refused",
        session_receipts_are_server_bounded_and_expired_puts_are_refused,
        &["session", "object"],
    ),
    (
        "chunked_session_requests_are_bounded_at_the_edge",
        chunked_session_requests_are_bounded_at_the_edge,
        &["session"],
    ),
    (
        "noncanonical_accounts_are_refused_before_sync_or_auth",
        noncanonical_accounts_are_refused_before_sync_or_auth,
        &["sync", "auth"],
    ),
    (
        "device_tokens_cannot_publish_as_another_device",
        device_tokens_cannot_publish_as_another_device,
        &["publish", "roster"],
    ),
    (
        "device_tokens_cannot_mutate_sessions_as_another_device",
        device_tokens_cannot_mutate_sessions_as_another_device,
        &["session", "roster"],
    ),
    (
        "publish_page_heads_are_concurrent_and_counted",
        publish_page_heads_are_concurrent_and_counted,
        &["publish"],
    ),
    (
        "publish_page_missing_upload_is_refused_and_all_heads_counted",
        publish_page_missing_upload_is_refused_and_all_heads_counted,
        &["publish"],
    ),
    (
        "reserve_abandon_alarm_refunds_without_head_cas",
        reserve_abandon_alarm_refunds_without_head_cas,
        &["publish", "state"],
    ),
    (
        "lifecycle_write_is_observed_by_state_and_has_bidirectional_fences",
        lifecycle_write_is_observed_by_state_and_has_bidirectional_fences,
        &["lifecycle", "state"],
    ),
    (
        "roster_write_is_observed_by_chain_and_has_bidirectional_fences",
        roster_write_is_observed_by_chain_and_has_bidirectional_fences,
        &["roster", "chain"],
    ),
    (
        "restore_write_is_observed_by_renew_and_has_bidirectional_fences",
        restore_write_is_observed_by_renew_and_has_bidirectional_fences,
        &["restore"],
    ),
    (
        "auth_nonce_write_is_observed_by_replay_and_bearers_are_refused",
        auth_nonce_write_is_observed_by_replay_and_bearers_are_refused,
        &["auth"],
    ),
    (
        "put_object_write_is_observed_by_get_and_has_bidirectional_fences",
        put_object_write_is_observed_by_get_and_has_bidirectional_fences,
        &["object"],
    ),
    (
        "oversize_object_gets_typed_edge_buffer_refusal_and_ordinary_objects_stay_whole",
        oversize_object_gets_typed_edge_buffer_refusal_and_ordinary_objects_stay_whole,
        &["object"],
    ),
    (
        "resent_stored_object_is_answered_without_writing_r2_again",
        resent_stored_object_is_answered_without_writing_r2_again,
        &["object"],
    ),
    (
        "purge_write_is_observed_by_object_absence_and_has_bidirectional_fences",
        purge_write_is_observed_by_object_absence_and_has_bidirectional_fences,
        &["purge"],
    ),
    (
        "purge_clears_every_v2_row_family_and_leaves_the_account_enrollable",
        purge_clears_every_v2_row_family_and_leaves_the_account_enrollable,
        &["purge"],
    ),
    (
        "wrapper_write_is_observed_by_get_and_has_bidirectional_fences",
        wrapper_write_is_observed_by_get_and_has_bidirectional_fences,
        &["wrapper"],
    ),
    (
        "sync_write_is_observed_by_challenge_replay",
        sync_write_is_observed_by_challenge_replay,
        &["sync"],
    ),
    (
        "reclamation_write_is_observed_by_delete_claim",
        reclamation_write_is_observed_by_delete_claim,
        &["reclamation"],
    ),
    (
        "a1_grading_at_scale_and_size_invariance",
        a1_grading_at_scale_and_size_invariance,
        &["publish", "session", "generations"],
    ),
    (
        "write_once_content_binding_refuses_changed_bytes_and_accepts_identical_retry",
        write_once_content_binding_refuses_changed_bytes_and_accepts_identical_retry,
        &["object", "publish"],
    ),
    (
        "canonical_object_ids_refuse_uppercase_and_lowercase_round_trip_exact_bytes",
        canonical_object_ids_refuse_uppercase_and_lowercase_round_trip_exact_bytes,
        &["object"],
    ),
    (
        "expired_unfinalized_reservation_removes_bytes_and_refuses_late_put",
        expired_unfinalized_reservation_removes_bytes_and_refuses_late_put,
        &["publish", "object"],
    ),
    (
        "concurrent_abandoned_publications_all_release_quota",
        concurrent_abandoned_publications_all_release_quota,
        &["publish", "object"],
    ),
    (
        "edge_forwards_the_enable_attestation_header_to_the_account_do",
        edge_forwards_the_enable_attestation_header_to_the_account_do,
        &["lifecycle"],
    ),
    (
        "stale_roster_projection_rebuilds_before_rekeyed_device_auth",
        stale_roster_projection_rebuilds_before_rekeyed_device_auth,
        &["roster", "auth"],
    ),
    (
        "device_auth_cold_backfill_does_not_hydrate_populated_objects",
        device_auth_cold_backfill_does_not_hydrate_populated_objects,
        &["auth"],
    ),
    (
        "recovery_write_is_observed_by_chain_and_has_bidirectional_fences",
        recovery_write_is_observed_by_chain_and_has_bidirectional_fences,
        &["recovery", "chain"],
    ),
    (
        "chain_bound_identity_governs_mint_and_sync_across_add_and_rekey",
        chain_bound_identity_governs_mint_and_sync_across_add_and_rekey,
        &["auth", "sync"],
    ),
    (
        "roster_key_bindings_backfill_from_the_stored_chain",
        roster_key_bindings_backfill_from_the_stored_chain,
        &["auth"],
    ),
    (
        "production_sized_declaration_pages_and_an_abort_persists_and_rolls_back",
        production_sized_declaration_pages_and_an_abort_persists_and_rolls_back,
        &["publish"],
    ),
    (
        "retention_scheduler_retires_generations_and_deletes_unshared_objects",
        retention_scheduler_retires_generations_and_deletes_unshared_objects,
        &["publish", "lifecycle", "state", "object"],
    ),
    (
        "abandoned_publication_uploads_are_deleted_and_not_charged",
        abandoned_publication_uploads_are_deleted_and_not_charged,
        &["publish", "object", "state"],
    ),
    (
        "abandoned_session_tail_is_deleted_without_waiting_for_grace",
        abandoned_session_tail_is_deleted_without_waiting_for_grace,
        &["session", "publish", "lifecycle", "object", "state"],
    ),
    (
        "pinned_generation_and_last_entry_copy_survive_retention",
        pinned_generation_and_last_entry_copy_survive_retention,
        &["publish", "restore", "lifecycle", "object"],
    ),
    (
        "lapsed_restore_pin_is_swept_by_the_alarm_and_frees_its_object",
        lapsed_restore_pin_is_swept_by_the_alarm_and_frees_its_object,
        &["publish", "restore", "lifecycle", "object", "state"],
    ),
    (
        "destructive_lifecycle_acts_need_a_device_signature",
        destructive_lifecycle_acts_need_a_device_signature,
        &["lifecycle", "chain", "state"],
    ),
    (
        "signed_retention_applies_the_record_not_the_request",
        signed_retention_applies_the_record_not_the_request,
        &["lifecycle", "state"],
    ),
    (
        "reseed_needs_every_other_device_or_the_recovery_authority",
        reseed_needs_every_other_device_or_the_recovery_authority,
        &["lifecycle", "roster", "auth"],
    ),
    (
        "roster_cas_refuses_a_lifecycle_record",
        roster_cas_refuses_a_lifecycle_record,
        &["roster", "chain"],
    ),
    (
        "publish_commit_rechecks_the_control_head_inside_its_transaction",
        publish_commit_rechecks_the_control_head_inside_its_transaction,
        &["publish", "state"],
    ),
    (
        "usage_facts_of_a_publish_and_restore_drain_to_the_ingest_per_fact",
        usage_facts_of_a_publish_and_restore_drain_to_the_ingest_per_fact,
        &["publish", "object", "state"],
    ),
    (
        "usage_batches_carry_metered_since_and_surface_the_ledger_acknowledgements",
        usage_batches_carry_metered_since_and_surface_the_ledger_acknowledgements,
        &["state"],
    ),
    (
        "quiet_zero_storage_advances_the_ledger_and_old_empty_batches_back_off",
        quiet_zero_storage_advances_the_ledger_and_old_empty_batches_back_off,
        &["state"],
    ),
    (
        "object_get_is_served_when_the_meter_post_fails",
        object_get_is_served_when_the_meter_post_fails,
        &["publish", "object"],
    ),
    (
        "state_capture_for_the_module_gc_status_matches_its_fixture",
        state_capture_for_the_module_gc_status_matches_its_fixture,
        &["publish", "lifecycle", "restore", "object", "state"],
    ),
];

enum SuiteFixture {
    Available(Box<ScenarioMutex<WorkerHarness>>),
    Missing(String),
    Failed(String),
}

pub fn is_required_runtime_active() -> bool {
    worker_runtime_required()
}

pub fn evaluate_runtime_entry(
    require_env_set: bool,
    availability: &RuntimeAvailability,
) -> Result<(), String> {
    if require_env_set {
        if let RuntimeAvailability::Missing(reason) = availability {
            return Err(reason.clone());
        }
    }
    Ok(())
}

fn main() -> ExitCode {
    let arguments = Arguments::from_args();
    let availability = runtime_availability();
    if let Err(reason) = evaluate_runtime_entry(is_required_runtime_active(), &availability) {
        eprintln!(
            "real Worker runtime is required; {reason}. Install it with `npm ci --prefix engram-worker --ignore-scripts`, or set `ENGRAM_ALLOW_WORKER_RUNTIME_SKIP=1` to explicitly allow these tests to skip."
        );
        return ExitCode::FAILURE;
    }
    if let RuntimeAvailability::Missing(reason) = &availability {
        eprintln!("SKIP real-Worker suite: {reason}");
        return ExitCode::SUCCESS;
    }
    let fixture = Arc::new(match availability {
        RuntimeAvailability::Missing(reason) => SuiteFixture::Missing(reason),
        RuntimeAvailability::Available(wrangler) => match WorkerHarness::start(wrangler, &[]) {
            Ok(harness) => SuiteFixture::Available(Box::new(ScenarioMutex::new(harness))),
            Err(error) => SuiteFixture::Failed(format!(
                "real Worker runtime was present but failed to start: {error}"
            )),
        },
    });
    let mut trials = vec![
        trial(
            "required_runtime_mode_missing_exits_nonzero",
            Arc::clone(&fixture),
            required_runtime_mode_missing_exits_nonzero,
        ),
        #[cfg(unix)]
        trial(
            "orphan_reaper_kills_dead_owners_and_spares_live_ones",
            Arc::clone(&fixture),
            orphan_reaper_kills_dead_owners_and_spares_live_ones,
        ),
        trial(
            "negative_trial_retaining_row_fails_residual_assertion",
            Arc::clone(&fixture),
            negative_trial_retaining_row_fails_residual_assertion,
        ),
        trial(
            "a_panic_inside_the_account_object_reaches_the_log",
            Arc::clone(&fixture),
            a_panic_inside_the_account_object_reaches_the_log,
        ),
        trial(
            "negative_trial_forced_restart_fails_with_nonce_mismatch",
            Arc::clone(&fixture),
            negative_trial_forced_restart_fails_with_nonce_mismatch,
        ),
        trial(
            "a2a_local_row_proxy_gate_at_scale",
            Arc::clone(&fixture),
            a2a_local_row_proxy_gate_at_scale,
        ),
        trial(
            "invocation_row_log_includes_consumed_sql_and_kv",
            Arc::clone(&fixture),
            invocation_row_log_includes_consumed_sql_and_kv,
        ),
        trial(
            "enumerated_op_coverage_check",
            Arc::clone(&fixture),
            enumerated_op_coverage_check,
        ),
    ];
    trials.extend(
        ROUTE_TRIALS
            .iter()
            .map(|(name, scenario, _)| trial(name, Arc::clone(&fixture), *scenario)),
    );
    if std::env::var("ENGRAM_ROW_COST_MEASURE").as_deref() == Ok("1") {
        trials.push(trial(
            "do_row_cost_measurement",
            Arc::clone(&fixture),
            session_deletion_safety::row_cost::measure,
        ));
    }
    libtest_mimic::run(&arguments, trials).exit_code()
}

// Storage fixtures inspect SQLite only while Wrangler is stopped. These trials
// own the runtime exclusively; all other trials may issue requests concurrently.
fn runtime_access(name: &str) -> engram_worker_harness::RuntimeAccess {
    use engram_worker_harness::RuntimeAccess::{Exclusive, Shared};
    match name {
        "do_row_cost_measurement"
        | "product_meters_runtime_counts_pins_uploads_and_coverage"
        | "account_state_hourly_rpc_is_separate_and_refusal_leaves_facts_delivered"
        | "shorter_grace_reconciles_the_cold_account_alarm_before_selecting_work"
        | "session_foreign_union_refused_before_hold_or_forward"
        | "stale_purge_followup_cannot_fence_reenrolled_account"
        | "purge_fences_suspended_request_bookkeeping"
        | "session_purge_fences_genesis_and_rechecks_new_cohorts"
        | "session_unforwarded_candidate_cancel_converges"
        | "session_batch_floor_fresh_same_seq_converges"
        | "session_returning_holder_resolves_superseded_hold"
        | "session_hold_commits_recheck_purge_checkpoint"
        | "session_reused_live_index_becomes_a_root"
        | "session_crash_before_arm_replay_repairs_delivery"
        | "session_unsettled_head_survives_claim_expiry"
        | "session_lost_forward_keeps_both_heads_until_resolved"
        | "session_claim_a_superseded_head_named_waits_out_grace"
        | "nonexistent_accounts_leave_no_rows_or_alarm"
        | "abandoned_index_alarm_removes_old_pages_and_preserves_finalized"
        | "edge_unauthenticated_sync_is_unbilled"
        | "edge_device_auth_length_is_checked"
        | "edge_session_storage_failure_is_retryable"
        | "edge_reclamation_storage_failure_is_retryable"
        | "edge_receipt_failure_rolls_back_claims"
        | "inactive_ledger_holds_facts_rechecks_daily_and_recovers"
        | "other_ledger_refusals_keep_fifteen_minute_retry"
        | "purge_wipe_finishes_on_alarms_without_more_client_deletes"
        | "sql_transaction_sync_rolls_back_nested_errors_and_panics"
        | "worker_500_response_keeps_route_and_body"
        | "scenario_error_keeps_logs_and_reasons"
        | "negative_trial_forced_restart_fails_with_nonce_mismatch"
        | "account_request_row_reads_are_invariant_across_restart"
        | "expired_unfinalized_reservation_removes_bytes_and_refuses_late_put"
        | "concurrent_abandoned_publications_all_release_quota"
        | "device_auth_cold_backfill_does_not_hydrate_populated_objects"
        | "destructive_lifecycle_acts_need_a_device_signature"
        | "roster_key_bindings_backfill_from_the_stored_chain"
        | "purge_clears_every_v2_row_family_and_leaves_the_account_enrollable"
        | "reserve_abandon_alarm_refunds_without_head_cas"
        | "retention_scheduler_retires_generations_and_deletes_unshared_objects"
        | "abandoned_publication_uploads_are_deleted_and_not_charged"
        | "abandoned_session_tail_is_deleted_without_waiting_for_grace"
        | "pinned_generation_and_last_entry_copy_survive_retention"
        | "lapsed_restore_pin_is_swept_by_the_alarm_and_frees_its_object"
        | "state_capture_for_the_module_gc_status_matches_its_fixture"
        | "purge_drains_partial_hour_and_keeps_refused_facts"
        | "late_upload_sweep_preserves_new_account_objects"
        | "purge_followup_refuses_reenrollment_until_sweep_finishes"
        | "purge_followup_preserves_pre_genesis_ownership"
        | "purge_followup_refuses_inflight_wrapper_commit"
        | "purge_followup_reclaims_wrapper_after_failed_rollback"
        | "get_does_not_wait_for_a_failing_meter"
        | "session_and_reconstruction_usage_is_billed"
        | "purge_wipe_resumes_after_restart_with_bounded_slices"
        | "agent_sync_lifecycle_and_retries"
        | "stream_routes_refuse_account_jwt_and_create_tables_lazily" => Exclusive,
        _ => Shared,
    }
}

fn trial(name: &'static str, fixture: Arc<SuiteFixture>, scenario: Scenario) -> Trial {
    Trial::test(name, move || match fixture.as_ref() {
        SuiteFixture::Available(harness) => in_scenario(name, || {
            let gate = harness.lock()?.runtime_gate();
            gate.run(runtime_access(name), || run_scenario(harness, scenario))
        })
        .map_err(Failed::from),
        SuiteFixture::Missing(reason) => Err(Failed::from(format!(
            "real Worker runtime unavailable: {reason}"
        ))),
        SuiteFixture::Failed(reason) => Err(Failed::from(reason.clone())),
    })
}

fn run_scenario(harness: &ScenarioMutex<WorkerHarness>, scenario: Scenario) -> Result<(), String> {
    scenario(harness).map_err(|reason| match harness.lock() {
        Ok(mut harness) => format!("{reason}\n{}", harness.preserve_scenario_failure(&reason)),
        Err(error) => format!("{reason}\nfailure evidence NOT kept: {error}"),
    })
}

struct V2Account {
    id: [u8; 16],
    device: SigningKey,
    pseudonym: [u8; 16],
    control_head: [u8; 32],
    client: real_worker::WorkerClient,
}

impl V2Account {
    fn create(harness: &WorkerHarness, marker: u8, quota_bytes: u64) -> Result<Self, String> {
        Self::create_with_recovery(
            harness,
            marker,
            quota_bytes,
            SigningKey::from_bytes(&[marker.wrapping_add(3); 32])
                .verifying_key()
                .to_bytes(),
        )
    }

    /// `create` with a chosen recovery authority, for trials that sign as it.
    fn create_with_recovery(
        harness: &WorkerHarness,
        marker: u8,
        quota_bytes: u64,
        recovery_authority_pubkey: [u8; 32],
    ) -> Result<Self, String> {
        let id = [marker; 16];
        let device = SigningKey::from_bytes(&[marker.wrapping_add(1); 32]);
        let pseudonym =
            engram_core::cloud::sync::device_pseudonym(&device.verifying_key().to_bytes());
        let record = engram_core::control::sign_record(
            [0; 32],
            0,
            &device,
            engram_core::control::RecordBody::Genesis {
                account_id: id,
                keyset_id: [marker.wrapping_add(2); 16],
                device_pseudonym: pseudonym,
                recovery_authority_pubkey,
                bmk_commitment: [marker.wrapping_add(4); 32],
                wrapper_locator: [marker.wrapping_add(5); 32],
                ts: 1,
            },
        );
        let control_head = engram_core::control::record_hash(&record);
        let record = engram_core::control::record_to_bytes(&record);
        let mut client = harness.client_for_account(id)?;
        // Only account setup gets extra time for host/runtime stalls. Requests
        // made by the scenario after enrollment retain their normal deadlines.
        let created = client.post_v2_with_timeout(
            id,
            "lifecycle",
            &serde_json::json!({
                "operation": "genesis_create",
                "account_generation": 1,
                "quota_bytes": quota_bytes,
                "control_head": control_head,
                "control_record": record,
                "device": pseudonym,
                // These scenarios use the legacy object ledger and retention
                // walker, not generation sets. Both test-hook gates are required.
                "test_old_plan": true,
            }),
            V2Credential::AccountJwt,
            std::time::Duration::from_secs(60),
        )?;
        assert_response(
            &created,
            200,
            &format!(
                "v2 account genesis marker {marker:#04x} (account {})",
                real_worker::hex(&id),
            ),
        )?;
        client.mint_worker_token_with_timeout(
            id,
            &device,
            control_head,
            1,
            std::time::Duration::from_secs(60),
        )?;
        Ok(Self {
            id,
            device,
            pseudonym,
            control_head,
            client,
        })
    }

    /// Sign `act` with this account's device at the Worker's current chain tip
    /// and send it to the lifecycle route under the account JWT. On success
    /// the local control head follows the record, as a device's sync would.
    fn lifecycle_act(
        &mut self,
        act: engram_core::control::LifecycleAct,
    ) -> Result<real_worker::HttpResponse, String> {
        let wire = signed_lifecycle(&self.client, self.id, &self.device, act)?;
        let response = send_signed_act(&self.client, self.id, &wire, None)?;
        if response.status == 200 {
            self.control_head = record_head(&wire)?;
        }
        Ok(response)
    }

    fn publish(&mut self, request: &PublishRequest) -> Result<real_worker::HttpResponse, String> {
        let wire = serde_json::to_vec(&engram_core::client_ops::PublishEnvelope {
            control_head: self.control_head,
            request: request.clone(),
        })
        .map_err(|error| error.to_string())?;
        self.client
            .post_v2_bytes(self.id, "publish", wire, V2Credential::WorkerToken)
    }

    fn publish_skipped_generation(
        &mut self,
        rank: u64,
        expected_manifest_id: Option<[u8; 16]>,
    ) -> Result<[u8; 16], String> {
        self.publish_skipped_batch(rank, expected_manifest_id, 1)
    }

    fn publish_skipped_batch(
        &mut self,
        rank: u64,
        expected_manifest_id: Option<[u8; 16]>,
        entry_count: usize,
    ) -> Result<[u8; 16], String> {
        if entry_count == 0 || entry_count > 4_096 {
            return Err("scale publication batch is outside the roster bound".into());
        }
        let marker = u8::try_from(rank).map_err(|_| "rank fixture overflow".to_string())?;
        let pub_id = [marker.wrapping_add(0x90); 16];
        let manifest_id = [marker.wrapping_add(0xa0); 16];
        let manifest = object_wire(
            self.id,
            manifest_id,
            marker.wrapping_add(0xb0),
            ObjectType::Manifest,
        );
        let claims = vec![claim_for(manifest_id, ObjectType::Manifest, &manifest)];
        let receipt =
            self.reserve_and_claim(pub_id, now_ms().saturating_add(600_000), claims.clone())?;
        let stored = self.client.put_object(
            &real_worker::hex(&manifest_id),
            &manifest,
            Some((&receipt, &claims)),
        )?;
        assert_response(&stored, 200, "generation manifest PUT")?;
        let mut declaration = PublicationDeclaration {
            entries: (0..entry_count)
                .map(|index| {
                    let mut entry_pseudonym = [0u8; 16];
                    entry_pseudonym[..8].copy_from_slice(&rank.to_le_bytes());
                    entry_pseudonym[8..].copy_from_slice(&(index as u64).to_le_bytes());
                    PublicationEntry {
                        entry_pseudonym,
                        disposition: PublicationDisposition::Skipped("scale fixture".into()),
                        object_count: 0,
                    }
                })
                .collect(),
            closure: Vec::new(),
            support: Vec::new(),
        };
        // Pages must carry records in canonical order, as the module sends them.
        declaration.normalize();
        let head_hash = [marker.wrapping_add(0xd0); 32];
        let begun = self.publish(
            &PublishRequest::head_cas_begin(
                &declaration,
                pub_id,
                self.pseudonym,
                rank,
                manifest_id,
                expected_manifest_id,
                head_hash,
            )
            .unwrap(),
        )?;
        assert_response(&begun, 200, "generation begin")?;
        let mut cursor = 0u64;
        while cursor < declaration.len() as u64 {
            let records = declaration.page(cursor).map_err(str::to_owned)?;
            let page_len = records.len() as u64;
            let paged = self.publish(&PublishRequest::HeadCasPage {
                pub_id,
                cursor,
                records,
            })?;
            assert_response(&paged, 200, "generation declaration page")?;
            cursor = cursor.saturating_add(page_len);
        }
        let committed = self.publish(&PublishRequest::HeadCasCommit {
            pub_id,
            device: self.pseudonym,
            rank,
            manifest_id,
            head_hash,
        })?;
        assert_response(&committed, 200, "generation commit")?;
        Ok(manifest_id)
    }

    fn publish_captured_generation(
        &mut self,
        rank: u64,
        expected_manifest_id: Option<[u8; 16]>,
        marker: u8,
    ) -> Result<([u8; 16], [u8; 16]), String> {
        let pub_id = [marker; 16];
        let manifest_id = [marker.wrapping_add(1); 16];
        let object_id = [marker.wrapping_add(2); 16];
        let entry = [marker.wrapping_add(3); 16];
        let manifest = object_wire(
            self.id,
            manifest_id,
            marker.wrapping_add(4),
            ObjectType::Manifest,
        );
        let object = object_wire(
            self.id,
            object_id,
            marker.wrapping_add(5),
            ObjectType::Chunk,
        );
        let claims = vec![
            claim_for(manifest_id, ObjectType::Manifest, &manifest),
            claim_for(object_id, ObjectType::Chunk, &object),
        ];
        let receipt =
            self.reserve_and_claim(pub_id, now_ms().saturating_add(600_000), claims.clone())?;
        for (id, wire) in [(manifest_id, &manifest), (object_id, &object)] {
            let stored =
                self.client
                    .put_object(&real_worker::hex(&id), wire, Some((&receipt, &claims)))?;
            assert_response(&stored, 200, "captured generation object PUT")?;
        }
        let mut declaration = PublicationDeclaration {
            entries: vec![PublicationEntry {
                entry_pseudonym: entry,
                disposition: PublicationDisposition::Captured,
                object_count: 1,
            }],
            closure: vec![claim_for(object_id, ObjectType::Chunk, &object)],
            support: vec![PublicationSupport {
                entry_pseudonym: entry,
                object_id,
            }],
        };
        // Pages must carry records in canonical order, as the module sends them.
        declaration.normalize();
        let head_hash = [marker.wrapping_add(6); 32];
        assert_response(
            &self.publish(
                &PublishRequest::head_cas_begin(
                    &declaration,
                    pub_id,
                    self.pseudonym,
                    rank,
                    manifest_id,
                    expected_manifest_id,
                    head_hash,
                )
                .unwrap(),
            )?,
            200,
            "captured generation begin",
        )?;
        assert_response(
            &self.publish(&PublishRequest::HeadCasPage {
                pub_id,
                cursor: 0,
                records: declaration.page(0).map_err(str::to_owned)?,
            })?,
            200,
            "captured generation page",
        )?;
        assert_response(
            &self.publish(&PublishRequest::HeadCasCommit {
                pub_id,
                device: self.pseudonym,
                rank,
                manifest_id,
                head_hash,
            })?,
            200,
            "captured generation commit",
        )?;
        Ok((entry, object_id))
    }

    fn begin_empty_publication(
        &mut self,
        pub_id: [u8; 16],
        rank: u64,
        marker: u8,
        expires_at: u64,
    ) -> Result<usize, String> {
        let manifest_id = [marker; 16];
        let manifest = object_wire(
            self.id,
            manifest_id,
            marker.wrapping_add(1),
            ObjectType::Manifest,
        );
        let claims = vec![claim_for(manifest_id, ObjectType::Manifest, &manifest)];
        let receipt = self.reserve_and_claim(pub_id, expires_at, claims.clone())?;
        let stored = self.client.put_object(
            &real_worker::hex(&manifest_id),
            &manifest,
            Some((&receipt, &claims)),
        )?;
        assert_response(&stored, 200, "abandoned publication manifest PUT")?;
        let begun = self.publish(
            &PublishRequest::head_cas_begin(
                &PublicationDeclaration {
                    entries: Vec::new(),
                    closure: Vec::new(),
                    support: Vec::new(),
                },
                pub_id,
                self.pseudonym,
                rank,
                manifest_id,
                None,
                [marker.wrapping_add(2); 32],
            )
            .unwrap(),
        )?;
        assert_response(&begun, 200, "abandoned publication head CAS begin")?;
        Ok(manifest.len())
    }

    fn reserve_and_claim(
        &mut self,
        pub_id: [u8; 16],
        expires_at: u64,
        claims: Vec<PublishClaim>,
    ) -> Result<ClaimReceipt, String> {
        let bytes = claims.iter().map(|claim| claim.wire_len).sum();
        let reserve = self.publish(&PublishRequest::Reserve {
            pub_id,
            bytes,
            expires_at,
        })?;
        assert_response(&reserve, 200, "v2 reserve")?;
        let claim = self.publish(&PublishRequest::ClaimBatch {
            batch_seq: 0,
            pub_id,
            claims,
        })?;
        assert_response(&claim, 200, "v2 claim batch")?;
        match serde_json::from_slice::<PublishRouteReply>(&claim.body)
            .map_err(|error| format!("decode v2 claim reply: {error}"))?
        {
            PublishRouteReply::Claimed { claim_receipt, .. } => Ok(claim_receipt),
            other => Err(format!("unexpected v2 claim reply: {other:?}")),
        }
    }
}

fn claim_for(object_id: [u8; 16], object_type: ObjectType, wire: &[u8]) -> PublishClaim {
    PublishClaim {
        object_id,
        object_type: object_type as u8,
        wire_len: wire.len() as u64,
        wire_b3: *blake3::hash(wire).as_bytes(),
    }
}

fn object_wire(
    account_id: [u8; 16],
    object_id: [u8; 16],
    marker: u8,
    object_type: ObjectType,
) -> Vec<u8> {
    let context = ObjectContext {
        account_id,
        keyset_id: [0xB2; 16],
        key_epoch: 0,
        object_type,
        object_id,
        encoding: Encoding::Raw,
    };
    envelope::seal(&[0x42; 32], &context, &[marker; 24], &[marker; 96])
        .expect("fixed real-Worker envelope seals")
}

fn raw_sized_object_wire(
    account_id: [u8; 16],
    object_id: [u8; 16],
    marker: u8,
    object_type: ObjectType,
    raw_bytes: usize,
) -> Vec<u8> {
    let context = ObjectContext {
        account_id,
        keyset_id: [0xB2; 16],
        key_epoch: 0,
        object_type,
        object_id,
        encoding: Encoding::Raw,
    };
    envelope::seal(
        &[0x42; 32],
        &context,
        &[marker; 24],
        &vec![marker; raw_bytes],
    )
    .expect("sized real-Worker envelope seals")
}

fn now_ms() -> u64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("wall clock after epoch")
        .as_millis() as u64
}

fn lifecycle_write_is_observed_by_state_and_has_bidirectional_fences(
    harness: &ScenarioMutex<WorkerHarness>,
) -> Result<(), String> {
    let account = [0x31; 16];
    let device = SigningKey::from_bytes(&[0x32; 32]);
    let device_pseudonym =
        engram_core::cloud::sync::device_pseudonym(&device.verifying_key().to_bytes());
    let record = engram_core::control::sign_record(
        [0; 32],
        0,
        &device,
        engram_core::control::RecordBody::Genesis {
            account_id: account,
            keyset_id: [0x33; 16],
            device_pseudonym,
            recovery_authority_pubkey: SigningKey::from_bytes(&[0x34; 32])
                .verifying_key()
                .to_bytes(),
            bmk_commitment: [0x35; 32],
            wrapper_locator: [0x36; 32],
            ts: 1,
        },
    );
    let control_head = engram_core::control::record_hash(&record);
    let record = engram_core::control::record_to_bytes(&record);
    let harness = harness.lock()?;
    let mut client = harness.client_for_account(account)?;
    let request = serde_json::json!({
        "operation": "genesis_create",
        "account_generation": 1,
        "quota_bytes": 1_000_000,
        "control_head": control_head,
        "control_record": record,
        "device": device_pseudonym,
    });
    let created = client.post_v2(account, "lifecycle", &request, V2Credential::AccountJwt)?;
    assert_response(&created, 200, "lifecycle genesis")?;
    // Genesis also initializes the enrollment-incarnation row used to fence
    // delayed settlement across purge. Its schema and row writes add fixed work,
    // as does each schema index created on first use (one row apiece).
    // Creating the v3 tables before the one-way ready flag adds 33 writes,
    // paid once per account. Pin the measured count without headroom so future
    // initialization growth remains visible.
    assert_bounded(created.row_counters(), 32, 166, "lifecycle genesis")?;

    let state = client.state(account)?;
    assert_response(&state, 200, "state after genesis")?;
    let state_json = state.json()?;
    assert_equal(
        state_json["quota_bytes"].as_u64(),
        Some(1_000_000),
        "state observes quota",
    )?;
    assert_equal(
        state_json["control_head"].as_str(),
        Some(real_worker::hex(&control_head).as_str()),
        "state observes control head",
    )?;

    client.mint_worker_token(account, &device, control_head, 1)?;
    let denied = client.post_v2(account, "lifecycle", &request, V2Credential::WorkerToken)?;
    // The edge's code, not just its status. Inside the account object a
    // worker token on this route is refused with the same 403 under
    // `account_jwt_required`, so a status-only check stays green with the
    // edge denial deleted.
    assert_refusal(
        &denied,
        403,
        "worker_token_forbidden",
        "worker token lifecycle denial",
    )?;
    Ok(())
}

fn roster_write_is_observed_by_chain_and_has_bidirectional_fences(
    harness: &ScenarioMutex<WorkerHarness>,
) -> Result<(), String> {
    let account = [0x41; 16];
    let device = SigningKey::from_bytes(&[0x42; 32]);
    let pseudonym = engram_core::cloud::sync::device_pseudonym(&device.verifying_key().to_bytes());
    let genesis_record = engram_core::control::sign_record(
        [0; 32],
        0,
        &device,
        engram_core::control::RecordBody::Genesis {
            account_id: account,
            keyset_id: [0x44; 16],
            device_pseudonym: pseudonym,
            recovery_authority_pubkey: SigningKey::from_bytes(&[0x45; 32])
                .verifying_key()
                .to_bytes(),
            bmk_commitment: [0x46; 32],
            wrapper_locator: [0x47; 32],
            ts: 1,
        },
    );
    let genesis_head = engram_core::control::record_hash(&genesis_record);
    let genesis_record = engram_core::control::record_to_bytes(&genesis_record);
    let harness = harness.lock()?;
    let mut client = harness.client_for_account(account)?;
    let genesis = serde_json::json!({
        "operation": "genesis_create",
        "account_generation": 1,
        "quota_bytes": 1_000_000,
        "control_head": genesis_head,
        "control_record": genesis_record,
        "device": pseudonym,
    });
    assert_response(
        &client.post_v2(account, "lifecycle", &genesis, V2Credential::AccountJwt)?,
        200,
        "roster account genesis",
    )?;
    client.mint_worker_token(account, &device, genesis_head, 1)?;

    let second_key = SigningKey::from_bytes(&[0x43; 32]);
    let second_device =
        engram_core::cloud::sync::device_pseudonym(&second_key.verifying_key().to_bytes());
    let roster_record = engram_core::control::sign_record(
        genesis_head,
        1,
        &device,
        engram_core::control::RecordBody::RosterAdd {
            new_pubkey: second_key.verifying_key().to_bytes(),
            device_pseudonym: second_device,
            ts: 2,
        },
    );
    let roster_head = engram_core::control::record_hash(&roster_record);
    let roster_record = engram_core::control::record_to_bytes(&roster_record);
    let raw_wire_hash = *blake3::hash(&roster_record).as_bytes();
    if raw_wire_hash == roster_head {
        return Err("control record_hash unexpectedly equals blake3(wire)".into());
    }
    let request = serde_json::json!({
        "operation": "control_head_cas",
        "expected_head": genesis_head,
        "new_head": roster_head,
        "seq": 1,
        "record": roster_record,
        "devices": [pseudonym, second_device],
    });
    let account_denied = client.post_v2(account, "roster", &request, V2Credential::AccountJwt)?;
    assert_response(&account_denied, 403, "account JWT roster denial")?;
    let updated = client.post_v2(account, "roster", &request, V2Credential::WorkerToken)?;
    assert_response(&updated, 200, "worker roster update")?;
    assert_bounded(updated.row_counters(), 32, 128, "roster update")?;

    // The account JWT reads the chain too: total-loss recovery has no device
    // to mint a worker token with, and must read the chain to build its reset.
    // Both credentials must see the same records.
    let account_chain = client.get_v2(account, "chain?from=0", V2Credential::AccountJwt)?;
    assert_response(&account_chain, 200, "account JWT chain read")?;
    let chain = client.get_v2(account, "chain?from=0", V2Credential::WorkerToken)?;
    assert_response(&chain, 200, "worker chain read")?;
    assert_equal(
        account_chain.body.clone(),
        chain.body.clone(),
        "account JWT and worker token read the same chain",
    )?;
    if chain.body.len() <= 8 {
        return Err("chain read did not expose both committed control records".into());
    }
    if chain.header("x-engram-gc-alert").is_some()
        || chain.header("x-engram-quarantine-count").is_some()
    {
        return Err("retired v1 GC headers appeared on /chain".into());
    }
    let mut at = 0usize;
    let mut tail = None;
    while at < chain.body.len() {
        let len = u32::from_le_bytes(
            chain.body[at..at + 4]
                .try_into()
                .map_err(|_| "malformed chain frame")?,
        ) as usize;
        at += 4;
        tail = Some(chain.body[at..at + len].to_vec());
        at += len;
    }
    let tail = engram_core::control::record_from_bytes(tail.as_deref().ok_or("chain had no tail")?)
        .ok_or("chain tail was malformed")?;
    assert_equal(
        engram_core::control::record_hash(&tail),
        roster_head,
        "chain tail authenticates roster head",
    )?;

    let device_public = device.verifying_key().to_bytes();
    let challenge = client.get_v2_with_header(
        account,
        "sync-challenge",
        V2Credential::None,
        "x-engram-device-key",
        &real_worker::hex(&device_public),
    )?;
    let challenge: engram_core::cloud::sync::SyncChallenge =
        serde_json::from_slice(&challenge.body).map_err(|error| error.to_string())?;
    let secret = x25519_dalek::StaticSecret::from([0xA5; 32]);
    let request = engram_core::cloud::sync::sign_request(
        &device,
        challenge,
        now_ms(),
        x25519_dalek::PublicKey::from(&secret).to_bytes(),
    );
    let sealed = client.post_v2(
        account,
        "sync",
        &serde_json::to_value(request).map_err(|error| error.to_string())?,
        V2Credential::None,
    )?;
    let sealed: engram_core::cloud::sync::SealedSyncResponse =
        serde_json::from_slice(&sealed.body).map_err(|error| error.to_string())?;
    let synced = engram_core::cloud::sync::open_sync_response(&account, secret.to_bytes(), &sealed)
        .map_err(|error| format!("open sync response: {error:?}"))?;
    assert_equal(
        synced.current_head,
        roster_head,
        "sealed sync head equals canonical chain tail",
    )
    .map(|_| ())
}

fn required_runtime_mode_missing_exits_nonzero(
    _harness: &ScenarioMutex<WorkerHarness>,
) -> Result<(), String> {
    let missing = RuntimeAvailability::Missing("SKIPPED: wrangler missing".into());
    if evaluate_runtime_entry(true, &missing).is_ok() {
        return Err("required runtime mode must fail when runtime is missing".into());
    }
    if evaluate_runtime_entry(false, &missing).is_err() {
        return Err("normal mode must permit an ignored runtime trial".into());
    }
    Ok(())
}

/// The real-Worker harness reaps leftover workerd runtimes before it starts a
/// new one: each
/// runtime it launches leaves a record naming the test process that owns it,
/// and a later harness kills any recorded runtime whose owner has exited. This
/// checks both halves: a runtime whose owner is gone is killed, and one whose
/// owner is still alive is left running. Python processes in their own process
/// groups stand in for workerd, and the dead owner is a real pid that has
/// exited, not a made-up number.
#[cfg(unix)]
fn orphan_reaper_kills_dead_owners_and_spares_live_ones(
    _harness: &ScenarioMutex<WorkerHarness>,
) -> Result<(), String> {
    use std::io::{BufRead, BufReader};
    use std::os::unix::process::CommandExt;
    use std::process::Command;

    struct StandIn {
        child: std::process::Child,
        root: std::path::PathBuf,
    }
    impl Drop for StandIn {
        fn drop(&mut self) {
            let _ = self.child.kill();
            let _ = self.child.wait();
            let _ = std::fs::remove_dir_all(&self.root);
        }
    }
    fn spawn_group(root: std::path::PathBuf) -> Result<StandIn, String> {
        let mut command = Command::new("python3");
        command
            .args(["-u", "-c", "import time; print('ready'); time.sleep(300)"])
            .arg(root.join("state"))
            .stdout(std::process::Stdio::piped())
            .process_group(0);
        let child = command
            .spawn()
            .map_err(|error| format!("spawn stand-in runtime: {error}"))?;
        let mut fixture = StandIn { child, root };
        let mut ready = String::new();
        BufReader::new(fixture.child.stdout.take().unwrap())
            .read_line(&mut ready)
            .map_err(|error| format!("wait for stand-in runtime: {error}"))?;
        if ready.trim() != "ready" {
            return Err("stand-in runtime did not start".into());
        }
        Ok(fixture)
    }
    fn write_record(fixture: &StandIn, owner: u32) -> Result<(), String> {
        let pid = fixture.child.id();
        // Write the same identity the harness records for a runtime it starts:
        // the process start time plus its full command line. The reaper only
        // signals a pid whose current start time and command still match, and
        // the command includes this fixture's private state path, so an
        // unrelated process that later reuses the pid never matches.
        #[cfg(target_os = "macos")]
        let identity = {
            let output = Command::new("ps")
                .env("LC_ALL", "C")
                .args(["-p", &pid.to_string(), "-o", "lstart=", "-o", "args="])
                .output()
                .map_err(|error| error.to_string())?;
            if !output.status.success() {
                return Err("cannot read fixture identity".into());
            }
            String::from_utf8(output.stdout)
                .map_err(|error| error.to_string())?
                .trim()
                .to_owned()
        };
        #[cfg(target_os = "linux")]
        let identity = {
            let stat = std::fs::read_to_string(format!("/proc/{pid}/stat"))
                .map_err(|error| error.to_string())?;
            let start = stat
                .rsplit_once(')')
                .and_then(|(_, fields)| fields.split_whitespace().nth(19))
                .ok_or("cannot read fixture birth time")?;
            let args = std::fs::read_to_string(format!("/proc/{pid}/cmdline"))
                .map_err(|error| error.to_string())?
                .replace('\0', " ");
            format!("{start} {args}")
        };
        #[cfg(not(any(target_os = "macos", target_os = "linux")))]
        let identity = String::new();
        std::fs::write(
            fixture.root.join("owner.json"),
            serde_json::json!({
                "owner_pid": owner, "worker_pgid": pid, "identity": identity
            })
            .to_string(),
        )
        .map_err(|error| format!("write fixture ownership record: {error}"))
    }
    fn alive(pid: u32) -> bool {
        unsafe { libc::kill(pid as libc::pid_t, 0) == 0 }
    }
    fn harness_dir(tag: &str) -> Result<std::path::PathBuf, String> {
        let dir = std::env::temp_dir().join(format!(
            "engram-real-worker-e2e-reaper-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir)
            .map_err(|error| format!("create {}: {error}", dir.display()))?;
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))
            .map_err(|error| format!("make fixture directory private: {error}"))?;
        Ok(dir)
    }

    // A pid that has genuinely exited: spawn and wait a trivial process.
    let mut exited = Command::new("true")
        .spawn()
        .map_err(|error| format!("spawn true: {error}"))?;
    let dead_owner = exited.id();
    exited
        .wait()
        .map_err(|error| format!("wait true: {error}"))?;

    let orphan_dir = harness_dir("orphan")?;
    let mut orphan = spawn_group(orphan_dir.clone())?;
    write_record(&orphan, dead_owner)?;

    let live_dir = harness_dir("live")?;
    let live = spawn_group(live_dir)?;
    write_record(&live, std::process::id())?;

    if !alive(orphan.child.id()) || !alive(live.child.id()) {
        return Err("precondition: both stand-in runtimes must be alive before reaping".into());
    }

    let reaped = real_worker::reap_orphaned_harnesses();

    let orphan_gone = orphan
        .child
        .try_wait()
        .map_err(|error| format!("poll orphan: {error}"))?
        .is_some();
    let live_alive = alive(live.child.id());

    if reaped < 1 {
        return Err(format!(
            "expected at least one reaped harness, got {reaped}"
        ));
    }
    if !orphan_gone {
        return Err("runtime with a dead owner survived the reaper".into());
    }
    if orphan_dir.exists() {
        return Err("orphan harness directory was not removed".into());
    }
    if !live_alive {
        return Err("runtime with a live owner was killed by the reaper".into());
    }
    Ok(())
}

fn a_panic_inside_the_account_object_reaches_the_log(
    harness: &ScenarioMutex<WorkerHarness>,
) -> Result<(), String> {
    // A panic aborts the object: the caller sees only "instance no longer
    // active" and analytics records a bare `scriptThrewException`. The
    // runtime logs the panic's message ("Rust panic: ..."), so with
    // observability enabled in wrangler.toml the cause survives in the
    // retained logs. This trial pins that the message reaches the log.
    const MARK: &str = "Rust panic";
    const MESSAGE: &str = "deliberate test panic inside the account object";
    let harness = harness.lock()?;
    // Every trial shares one runtime, so the account seed must be unique.
    let account = V2Account::create(&harness, 0x7c, 1_000_000)?;
    if harness.logs().contains(MESSAGE) {
        return Err("precondition: the log already holds the deliberate panic".into());
    }
    // The panic may surface as an error status or as a dropped connection,
    // depending on how the local runtime tears the object down. Either is a
    // failed request; only a 200 means the panic never happened.
    let outcome = match account.client.panic_test_object(account.id) {
        Ok(response) if response.status == 200 => {
            return Err("the deliberate panic did not fail the request".into())
        }
        Ok(response) => format!("status {}", response.status),
        Err(error) => format!("transport error: {error}"),
    };
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(15);
    loop {
        let logs = harness.logs();
        if logs.contains(MARK) && logs.contains(MESSAGE) {
            return Ok(());
        }
        if std::time::Instant::now() >= deadline {
            let tail: Vec<&str> = logs
                .lines()
                .filter(|line| line.contains("panic") || line.contains("deliberate"))
                .take(30)
                .collect();
            return Err(format!(
                "a panic in the account object did not log '{MARK}' with its message \
                 ({outcome}); log lines mentioning a panic:\n{}",
                tail.join("\n")
            ));
        }
        std::thread::sleep(std::time::Duration::from_millis(250));
    }
}

fn negative_trial_retaining_row_fails_residual_assertion(
    harness: &ScenarioMutex<WorkerHarness>,
) -> Result<(), String> {
    let harness = harness.lock()?;
    let account = V2Account::create(&harness, 0x51, 1_000_000)?;
    let retained = account.client.post_v2(
        account.id,
        "test-retain-row",
        &serde_json::json!({}),
        V2Credential::AccountJwt,
    )?;
    assert_response(&retained, 200, "retain-row negative control")?;
    let sampler = account.client.state(account.id)?;
    let counters = sampler
        .row_counters()
        .ok_or_else(|| "retain-row sampler omitted counters".to_string())?;
    if counters.residual_live_rows == 0 {
        return Err("negative control failed to retain a materialised row".into());
    }
    Ok(())
}

fn negative_trial_forced_restart_fails_with_nonce_mismatch(
    harness: &ScenarioMutex<WorkerHarness>,
) -> Result<(), String> {
    let mut harness = harness.lock()?;
    let account = V2Account::create(&harness, 0x52, 1_000_000)?;
    let graded = account.client.state(account.id)?;
    let before = graded
        .row_counters()
        .ok_or_else(|| "graded request omitted counters".to_string())?;
    harness.restart()?;
    let sampler = harness.client_for_account(account.id)?.state(account.id)?;
    let after = sampler
        .row_counters()
        .ok_or_else(|| "restart sampler omitted counters".to_string())?;
    if before.instance_nonce == after.instance_nonce {
        return Err("restart negative control did not change the instance nonce".into());
    }
    Ok(())
}

fn write_once_content_binding_refuses_changed_bytes_and_accepts_identical_retry(
    harness: &ScenarioMutex<WorkerHarness>,
) -> Result<(), String> {
    let harness = harness.lock()?;
    let mut account = V2Account::create(&harness, 0x53, 1_000_000)?;
    let object_id = [0x21; 16];
    let pub_id = [0x31; 16];
    let original = object_wire(account.id, object_id, 0x41, ObjectType::Chunk);
    let changed = object_wire(account.id, object_id, 0x42, ObjectType::Chunk);
    assert_equal(
        original.len(),
        changed.len(),
        "equal-length R2 control wires",
    )?;
    let claims = vec![claim_for(object_id, ObjectType::Chunk, &original)];
    let receipt =
        account.reserve_and_claim(pub_id, now_ms().saturating_add(600_000), claims.clone())?;
    let first = account.client.put_object(
        &real_worker::hex(&object_id),
        &original,
        Some((&receipt, &claims)),
    )?;
    assert_response(
        &first,
        200,
        &format!("initial object PUT: {}", first.text()),
    )?;
    let conflict = account.client.put_object(
        &real_worker::hex(&object_id),
        &changed,
        Some((&receipt, &claims)),
    )?;
    assert_response(&conflict, 409, "changed-byte retry")?;
    let identical = account.client.put_object(
        &real_worker::hex(&object_id),
        &original,
        Some((&receipt, &claims)),
    )?;
    assert_response(&identical, 200, "identical-byte retry")?;
    let after = account.client.get_object(&real_worker::hex(&object_id))?;
    assert_response(&after, 200, "object GET after retries")?;
    assert_equal(after.body, original, "write-once bytes remain unchanged")
}

fn canonical_object_ids_refuse_uppercase_and_lowercase_round_trip_exact_bytes(
    harness: &ScenarioMutex<WorkerHarness>,
) -> Result<(), String> {
    let harness = harness.lock()?;
    let mut account = V2Account::create(&harness, 0x54, 1_000_000)?;
    let object_id = [0xAB; 16];
    let pub_id = [0x32; 16];
    let wire = object_wire(account.id, object_id, 0x51, ObjectType::Chunk);
    let claims = vec![claim_for(object_id, ObjectType::Chunk, &wire)];
    let receipt =
        account.reserve_and_claim(pub_id, now_ms().saturating_add(600_000), claims.clone())?;
    let lowercase = real_worker::hex(&object_id);
    let uppercase = lowercase.to_ascii_uppercase();
    assert_response(
        &account
            .client
            .put_object(&uppercase, &wire, Some((&receipt, &claims)))?,
        400,
        "uppercase object PUT",
    )?;
    assert_response(
        &account.client.get_object(&uppercase)?,
        400,
        "uppercase object GET",
    )?;
    let stored = account
        .client
        .put_object(&lowercase, &wire, Some((&receipt, &claims)))?;
    assert_response(
        &stored,
        200,
        &format!("lowercase object PUT: {}", stored.text()),
    )?;
    let read = account.client.get_object(&lowercase)?;
    assert_response(&read, 200, "lowercase object GET")?;
    assert_equal(read.body, wire, "lowercase exact-byte round trip")
}

fn expired_unfinalized_reservation_removes_bytes_and_refuses_late_put(
    harness: &ScenarioMutex<WorkerHarness>,
) -> Result<(), String> {
    let mut harness = harness.lock()?;
    let mut account = V2Account::create(&harness, 0x55, 1_000_000)?;
    let pub_id = [0x71; 16];
    let object_id = [0x72; 16];
    let manifest_id = [0x73; 16];
    let object = object_wire(account.id, object_id, 0x74, ObjectType::Chunk);
    let manifest = object_wire(account.id, manifest_id, 0x75, ObjectType::Manifest);
    let claims = vec![
        claim_for(object_id, ObjectType::Chunk, &object),
        claim_for(manifest_id, ObjectType::Manifest, &manifest),
    ];
    let receipt =
        account.reserve_and_claim(pub_id, now_ms().saturating_add(600_000), claims.clone())?;
    for (id, wire) in [(object_id, &object), (manifest_id, &manifest)] {
        let stored =
            account
                .client
                .put_object(&real_worker::hex(&id), wire, Some((&receipt, &claims)))?;
        assert_response(&stored, 200, "expiry fixture PUT")?;
    }
    let mut declaration = PublicationDeclaration {
        entries: vec![PublicationEntry {
            entry_pseudonym: [0x76; 16],
            disposition: PublicationDisposition::Captured,
            object_count: 1,
        }],
        closure: vec![claim_for(object_id, ObjectType::Chunk, &object)],
        support: vec![PublicationSupport {
            entry_pseudonym: [0x76; 16],
            object_id,
        }],
    };
    // Pages must carry records in canonical order, as the module sends them.
    declaration.normalize();
    let begun = account.publish(
        &PublishRequest::head_cas_begin(
            &declaration,
            pub_id,
            account.pseudonym,
            1,
            manifest_id,
            None,
            [0x77; 32],
        )
        .unwrap(),
    )?;
    assert_response(&begun, 200, "staged publication before expiry")?;

    let key = format!(
        "{}/{}",
        real_worker::hex(&account.id),
        real_worker::hex(&object_id)
    );
    harness.land_claimed_bytes_and_expire_reservation(account.id, &key, &object, pub_id, 0)?;
    let mut observed_zero = false;
    for _ in 0..40 {
        let state = account.client.state(account.id)?;
        if state.json()?["used_bytes"].as_u64() == Some(0) {
            observed_zero = true;
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    if !observed_zero {
        return Err("expired v2 reservation did not release charged bytes".into());
    }
    Ok(())
}

fn concurrent_abandoned_publications_all_release_quota(
    harness: &ScenarioMutex<WorkerHarness>,
) -> Result<(), String> {
    let mut harness = harness.lock()?;
    let mut account = V2Account::create(&harness, 0x6f, 1_000_000)?;
    let deadline = now_ms().saturating_add(600_000);
    let mut charged = 0usize;
    let publications = [[0xa1; 16], [0xa2; 16], [0xa3; 16]];
    for (index, pub_id) in publications.into_iter().enumerate() {
        charged += account.begin_empty_publication(
            pub_id,
            index as u64 + 1,
            0xb1 + index as u8 * 3,
            deadline,
        )?;
    }
    let before_expiry = account.client.state(account.id)?.json()?;
    assert_equal(
        before_expiry["used_bytes"].as_u64(),
        Some(charged as u64),
        "all abandoned publications charge quota before expiry",
    )?;

    harness.with_worker_stopped(|persist_dir| {
        let (connection, file) = real_worker::open_account_do(persist_dir, account.id)?;
        let mut updated = 0;
        for pub_id in publications {
            updated += connection
                .execute(
                    "UPDATE v2_reservations SET expires_at=0 WHERE pub_id=?1",
                    rusqlite::params![pub_id.to_vec()],
                )
                .map_err(|error| {
                    format!(
                        "expire concurrent reservation in {}: {error}",
                        file.display()
                    )
                })?;
        }
        if updated != 3 {
            return Err(format!(
                "expected three concurrent reservations, updated {updated}"
            ));
        }
        connection
            .execute("UPDATE v2_tasks SET deadline=0 WHERE kind=11", [])
            .map_err(|error| {
                format!(
                    "make concurrent publication tasks due in {}: {error}",
                    file.display()
                )
            })?;
        Ok(())
    })?;

    for _ in 0..80 {
        let used = account.client.state(account.id)?.json()?["used_bytes"].as_u64();
        if used == Some(0) {
            return Ok(());
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    let remaining = account.client.state(account.id)?.json()?["used_bytes"]
        .as_u64()
        .unwrap_or_default();
    Err(format!(
        "three abandoned publications did not all release quota: {remaining} bytes remain; the single-row task table leaves two reservations unreclaimed"
    ))
}

fn edge_forwards_the_enable_attestation_header_to_the_account_do(
    harness: &ScenarioMutex<WorkerHarness>,
) -> Result<(), String> {
    let harness = harness.lock()?;
    let account = [0x56; 16];
    let device = SigningKey::from_bytes(&[0x57; 32]);
    let pseudonym = engram_core::cloud::sync::device_pseudonym(&device.verifying_key().to_bytes());
    let record = engram_core::control::sign_record(
        [0; 32],
        0,
        &device,
        engram_core::control::RecordBody::Genesis {
            account_id: account,
            keyset_id: [0x58; 16],
            device_pseudonym: pseudonym,
            recovery_authority_pubkey: SigningKey::from_bytes(&[0x59; 32])
                .verifying_key()
                .to_bytes(),
            bmk_commitment: [0x5A; 32],
            wrapper_locator: [0x5B; 32],
            ts: 1,
        },
    );
    let control_head = engram_core::control::record_hash(&record);
    let record = engram_core::control::record_to_bytes(&record);
    let client = harness.client_for_account(account)?;
    let request = serde_json::json!({
        "operation": "genesis_create",
        "account_generation": 1,
        "quota_bytes": 1_000_000,
        "control_head": control_head,
        "control_record": record,
        "device": pseudonym,
    });
    let refused = client.post_v2_with_header(
        account,
        "lifecycle",
        &request,
        V2Credential::AccountJwt,
        "x-engram-enable-attestation",
        "not.a.valid.attestation",
    )?;
    assert_response(&refused, 401, "forwarded malformed attestation")?;
    let control = client.post_v2(account, "lifecycle", &request, V2Credential::AccountJwt)?;
    assert_response(&control, 200, "same genesis without attestation")
}

fn device_auth_request(
    account: &mut V2Account,
    device: &SigningKey,
    control_head: [u8; 32],
    marker: u8,
) -> Vec<u8> {
    let context = engram_core::client_ops::OpContext {
        account_id: account.id,
        control_head,
        account_generation: 1,
        expiry_do_ms: now_ms().saturating_add(120_000),
    };
    engram_core::client_ops::device_auth(
        device,
        &context,
        "engram-worker",
        900,
        [marker; 16],
        account.client.next_nonce(),
    )
    .expect("fixed ASCII audience")
}

fn auth_nonce_write_is_observed_by_replay_and_bearers_are_refused(
    harness: &ScenarioMutex<WorkerHarness>,
) -> Result<(), String> {
    let harness = harness.lock()?;
    let mut account = V2Account::create(&harness, 0x58, 1_000_000)?;
    let device = account.device.clone();
    let control_head = account.control_head;
    let request = device_auth_request(&mut account, &device, control_head, 0x59);
    let bearer_refused = account.client.post_v2_bytes(
        account.id,
        "auth",
        request.clone(),
        V2Credential::AccountJwt,
    )?;
    assert_response(&bearer_refused, 403, "account JWT on bearer-less auth")?;
    let minted = account
        .client
        .post_device_auth(account.id, request.clone())?;
    assert_response(&minted, 200, "bearer-less DeviceAuth")?;
    let replay = account.client.post_device_auth(account.id, request)?;
    assert_response(&replay, 409, "DeviceAuth nonce replay observes write")
}

fn stale_roster_projection_rebuilds_before_rekeyed_device_auth(
    harness: &ScenarioMutex<WorkerHarness>,
) -> Result<(), String> {
    let harness = harness.lock()?;
    let mut account = V2Account::create(&harness, 0x59, 1_000_000)?;
    let rotated = SigningKey::from_bytes(&[0x6a; 32]);
    let rotated_pseudonym =
        engram_core::cloud::sync::device_pseudonym(&rotated.verifying_key().to_bytes());
    let added = engram_core::control::sign_record(
        account.control_head,
        1,
        &account.device,
        engram_core::control::RecordBody::RosterAdd {
            new_pubkey: rotated.verifying_key().to_bytes(),
            device_pseudonym: rotated_pseudonym,
            ts: 2,
        },
    );
    let added_head = engram_core::control::record_hash(&added);
    let added_response = account.client.post_v2(
        account.id,
        "roster",
        &serde_json::json!({
            "operation": "control_head_cas",
            "expected_head": account.control_head,
            "new_head": added_head,
            "seq": 1,
            "record": engram_core::control::record_to_bytes(&added),
            "devices": [account.pseudonym, rotated_pseudonym],
        }),
        V2Credential::WorkerToken,
    )?;
    assert_response(&added_response, 200, "v2 roster add before rekey")?;
    account
        .client
        .mint_worker_token(account.id, &account.device, added_head, 1)?;

    let removed = engram_core::control::sign_record(
        added_head,
        2,
        &account.device,
        engram_core::control::RecordBody::RosterRevoke {
            revoked_pubkey: account.device.verifying_key().to_bytes(),
            reason_class: 1,
            ts: 3,
        },
    );
    let new_head = engram_core::control::record_hash(&removed);
    let changed = account.client.post_v2(
        account.id,
        "roster",
        &serde_json::json!({
            "operation": "control_head_cas",
            "expected_head": added_head,
            "new_head": new_head,
            "seq": 2,
            "record": engram_core::control::record_to_bytes(&removed),
            "devices": [rotated_pseudonym],
        }),
        V2Credential::WorkerToken,
    )?;
    if changed.status != 200 {
        return Err(format!("v2 roster rekey: {}", changed.text()));
    }

    let old = account.device.clone();
    let retired_request = device_auth_request(&mut account, &old, new_head, 0x5b);
    let retired = account
        .client
        .post_device_auth(account.id, retired_request)?;
    assert_response(&retired, 403, "retired device auth")?;
    let rotated_request = device_auth_request(&mut account, &rotated, new_head, 0x5c);
    let accepted = account
        .client
        .post_device_auth(account.id, rotated_request.clone())?;
    assert_response(&accepted, 200, "rekeyed device auth")?;
    let replay = account
        .client
        .post_device_auth(account.id, rotated_request)?;
    assert_response(&replay, 409, "rekeyed auth durable nonce")
}

fn device_auth_cold_backfill_does_not_hydrate_populated_objects(
    harness: &ScenarioMutex<WorkerHarness>,
) -> Result<(), String> {
    let mut harness = harness.lock()?;
    let mut account = V2Account::create(&harness, 0x5a, 1_000_000)?;
    let pub_id = [0x81; 16];
    let object_id = [0x82; 16];
    let wire = object_wire(account.id, object_id, 0x83, ObjectType::Chunk);
    let claims = vec![claim_for(object_id, ObjectType::Chunk, &wire)];
    let receipt =
        account.reserve_and_claim(pub_id, now_ms().saturating_add(600_000), claims.clone())?;
    let stored = account.client.put_object(
        &real_worker::hex(&object_id),
        &wire,
        Some((&receipt, &claims)),
    )?;
    assert_response(&stored, 200, "populated object before auth restart")?;
    harness.restart()?;

    let device = account.device.clone();
    let control_head = account.control_head;
    let request = device_auth_request(&mut account, &device, control_head, 0x84);
    let minted = account
        .client
        .post_device_auth(account.id, request.clone())?;
    assert_response(&minted, 200, "cold row-backed DeviceAuth")?;
    let replay = account.client.post_device_auth(account.id, request)?;
    assert_response(&replay, 409, "cold DeviceAuth nonce replay")
}

/// A typed refusal: the HTTP status and the `code` the Worker names.
fn assert_refusal(
    response: &real_worker::HttpResponse,
    status: u16,
    code: &str,
    label: &str,
) -> Result<(), String> {
    let named = response
        .json()
        .ok()
        .and_then(|value| value["code"].as_str().map(str::to_owned));
    if response.status == status && named.as_deref() == Some(code) {
        Ok(())
    } else {
        Err(format!(
            "{label}: expected HTTP {status} {code}, got {} {}",
            response.status,
            response.text()
        ))
    }
}

/// Decode the length-prefixed record stream `GET /a/:id/chain` serves.
fn decode_chain(body: &[u8]) -> Result<Vec<Vec<u8>>, String> {
    let mut records = Vec::new();
    let mut at = 0usize;
    while at < body.len() {
        let len = body
            .get(at..at + 4)
            .and_then(|prefix| prefix.try_into().ok())
            .map(u32::from_le_bytes)
            .ok_or("malformed chain frame")? as usize;
        at += 4;
        records.push(
            body.get(at..at + len)
                .ok_or("truncated chain frame")?
                .to_vec(),
        );
        at += len;
    }
    Ok(records)
}

/// Run the sync challenge and signed sync request for `key`, returning the
/// sync POST's status.
fn sync_status(
    client: &real_worker::WorkerClient,
    account: [u8; 16],
    key: &SigningKey,
) -> Result<u16, String> {
    let challenge = client.get_v2_with_header(
        account,
        "sync-challenge",
        V2Credential::None,
        "x-engram-device-key",
        &real_worker::hex(&key.verifying_key().to_bytes()),
    )?;
    // Unenrolled keys are refused at challenge admission, before a nonce or
    // a signed POST can be created.
    if challenge.status != 200 {
        return Ok(challenge.status);
    }
    let challenge: engram_core::cloud::sync::SyncChallenge =
        serde_json::from_slice(&challenge.body).map_err(|error| error.to_string())?;
    let secret = x25519_dalek::StaticSecret::from([0xA6; 32]);
    let request = engram_core::cloud::sync::sign_request(
        key,
        challenge,
        now_ms(),
        x25519_dalek::PublicKey::from(&secret).to_bytes(),
    );
    Ok(client
        .post_v2(
            account,
            "sync",
            &serde_json::to_value(request).map_err(|error| error.to_string())?,
            V2Credential::None,
        )?
        .status)
}

/// Land `record` through the roster CAS with the client's worker token.
fn roster_append(
    account: &V2Account,
    record: &engram_core::control::ControlRecord,
    devices: &[[u8; 16]],
) -> Result<real_worker::HttpResponse, String> {
    account.client.post_v2(
        account.id,
        "roster",
        &serde_json::json!({
            "operation": "control_head_cas",
            "expected_head": record.parent,
            "new_head": engram_core::control::record_hash(record),
            "seq": record.seq,
            "record": engram_core::control::record_to_bytes(record),
            "devices": devices,
        }),
        V2Credential::WorkerToken,
    )
}

/// Read and verify the whole chain from the Worker under the account JWT.
fn read_chain(
    client: &real_worker::WorkerClient,
    account: [u8; 16],
) -> Result<Vec<engram_core::control::ControlRecord>, String> {
    let chain = client.get_v2(account, "chain?from=0", V2Credential::AccountJwt)?;
    assert_response(&chain, 200, "chain read")?;
    let records = decode_chain(&chain.body)?
        .iter()
        .map(|wire| engram_core::control::record_from_bytes(wire).ok_or("malformed chain record"))
        .collect::<Result<Vec<_>, _>>()?;
    engram_core::control::verify_chain(&records)
        .map_err(|error| format!("chain read back from the Worker does not verify: {error:?}"))?;
    Ok(records)
}

/// Sign `act` with `key` at the Worker's current chain tip.
fn signed_lifecycle(
    client: &real_worker::WorkerClient,
    account: [u8; 16],
    key: &SigningKey,
    act: engram_core::control::LifecycleAct,
) -> Result<Vec<u8>, String> {
    let chain = read_chain(client, account)?;
    let tail = chain.last().ok_or("chain is empty")?;
    Ok(engram_core::control::record_to_bytes(
        &engram_core::control::sign_record(
            engram_core::control::record_hash(tail),
            chain.len() as u64,
            key,
            engram_core::control::RecordBody::Lifecycle(act),
        ),
    ))
}

/// Send a signed lifecycle record under the account JWT. `distractors` adds
/// request fields that name different arguments than the record, so a trial
/// can show the Worker applies the record's arguments and nothing else.
fn send_signed_act(
    client: &real_worker::WorkerClient,
    account: [u8; 16],
    wire: &[u8],
    distractors: Option<serde_json::Value>,
) -> Result<real_worker::HttpResponse, String> {
    let mut body = serde_json::json!({"operation": "signed_act", "record": wire});
    if let Some(serde_json::Value::Object(extra)) = distractors {
        for (name, value) in extra {
            body[name] = value;
        }
    }
    client.post_v2(account, "lifecycle", &body, V2Credential::AccountJwt)
}

fn record_head(wire: &[u8]) -> Result<[u8; 32], String> {
    engram_core::control::record_from_bytes(wire)
        .map(|record| engram_core::control::record_hash(&record))
        .ok_or_else(|| "record did not decode".into())
}

/// The chain tail read back from the Worker must be exactly `wire`: the act
/// that was applied is the act on the chain.
fn assert_chain_tail(
    client: &real_worker::WorkerClient,
    account: [u8; 16],
    wire: &[u8],
    label: &str,
) -> Result<engram_core::control::LifecycleAct, String> {
    let chain = read_chain(client, account)?;
    let tail = chain.last().ok_or("chain is empty")?;
    if engram_core::control::record_to_bytes(tail) != wire {
        return Err(format!(
            "{label}: the chain tail is not the accepted record"
        ));
    }
    match &tail.body {
        engram_core::control::RecordBody::Lifecycle(act) => Ok(act.clone()),
        other => Err(format!(
            "{label}: chain tail is not a lifecycle record: {other:?}"
        )),
    }
}

/// Every destructive lifecycle act against the real Worker: refused on the
/// account JWT alone (the pre-signature JSON operation), refused when a key
/// outside the roster signed it, refused on a stale parent, and accepted with
/// the JWT plus a record the roster device signed. After acceptance the chain
/// read back from the Worker ends with that exact record, and the registers
/// equal the record's arguments.
// The harness's delete_v2 sends purge without a body or Content-Length header.
// This catches the edge opening an absent body stream before forwarding to the DO.
fn destructive_lifecycle_acts_need_a_device_signature(
    harness: &ScenarioMutex<WorkerHarness>,
) -> Result<(), String> {
    use engram_core::control::{EntryFloor, LifecycleAct};
    let mut harness = harness.lock()?;
    let mut account = V2Account::create(&harness, 0xE1, 1_000_000)?;
    let unknown_object = [0xE9; 16];
    harness.seed_v2_protected_unknown_object(account.id, unknown_object)?;
    let outsider = SigningKey::from_bytes(&[0xEF; 32]);
    let genesis_head = account.control_head;
    // Reads state on the account JWT: the reseed below retires the
    // generation the account's worker token was minted for.
    let observer = harness.client_for_account(account.id)?;

    let acts: Vec<(&str, serde_json::Value, LifecycleAct)> = vec![
        (
            "retention",
            serde_json::json!({"operation": "retention_policy_set", "keep_generations": 9, "keep_days": null}),
            LifecycleAct::RetentionPolicySet {
                keep_generations: 4,
                keep_days: Some(21),
            },
        ),
        (
            "floor release",
            serde_json::json!({"operation": "release_entry_floor", "device": account.pseudonym, "entry": vec![7u8; 16], "rank": 1}),
            LifecycleAct::ReleaseEntryFloors {
                floors: vec![EntryFloor {
                    device: account.pseudonym,
                    entry: [7; 16],
                    rank: 1,
                }],
            },
        ),
        (
            "unknown reclaim",
            serde_json::json!({"operation": "reclaim_unknown", "object_id": unknown_object}),
            LifecycleAct::ReclaimUnknown {
                objects: vec![unknown_object],
            },
        ),
        (
            "quota lower",
            serde_json::json!({"operation": "quota_set", "quota_bytes": 500_000}),
            LifecycleAct::QuotaLower {
                quota_bytes: 600_000,
            },
        ),
        (
            "reseed",
            serde_json::json!({"operation": "reseed", "account_generation": 2}),
            LifecycleAct::Reseed {
                account_generation: 2,
            },
        ),
        (
            "purge",
            serde_json::json!({"operation": "purge_request"}),
            LifecycleAct::PurgeRequest,
        ),
    ];
    for (label, jwt_only, act) in acts {
        let before = observer.state(account.id)?.json()?;
        let refused =
            account
                .client
                .post_v2(account.id, "lifecycle", &jwt_only, V2Credential::AccountJwt)?;
        assert_refusal(
            &refused,
            403,
            "lifecycle_record_required",
            &format!("{label} on the JWT alone"),
        )?;

        let foreign = signed_lifecycle(&account.client, account.id, &outsider, act.clone())?;
        let refused = send_signed_act(&account.client, account.id, &foreign, None)?;
        assert_refusal(
            &refused,
            403,
            "lifecycle_signer_unauthorized",
            &format!("{label} signed outside the roster"),
        )?;

        let stale = engram_core::control::record_to_bytes(&engram_core::control::sign_record(
            genesis_head,
            1,
            &account.device,
            engram_core::control::RecordBody::Lifecycle(act.clone()),
        ));
        if account.control_head != genesis_head {
            let refused = send_signed_act(&account.client, account.id, &stale, None)?;
            assert_refusal(
                &refused,
                409,
                "control_head_mismatch",
                &format!("{label} on a stale parent"),
            )?;
        }
        assert_equal(
            observer.state(account.id)?.json()?,
            before.clone(),
            &format!("{label}: refusals left the account unchanged"),
        )?;

        let wire = signed_lifecycle(&account.client, account.id, &account.device, act.clone())?;
        let accepted = send_signed_act(&account.client, account.id, &wire, None)?;
        assert_response(
            &accepted,
            200,
            &format!("{label} with JWT and device record"),
        )?;
        account.control_head = record_head(&wire)?;
        let on_chain = assert_chain_tail(&account.client, account.id, &wire, label)?;
        assert_equal(
            on_chain.clone(),
            act.clone(),
            &format!("{label}: chain act"),
        )?;
        let after = observer.state(account.id)?.json()?;
        assert_equal(
            after["control_head"].as_str(),
            Some(real_worker::hex(&account.control_head).as_str()),
            &format!("{label}: the record is the new head"),
        )?;
        match on_chain {
            // BackupWipe will clear backup and session data while keeping the account, roster and agent data. The Worker cannot do that yet, so it refuses the act.
            LifecycleAct::BackupWipe => return Err("control_record_invalid".into()),
            LifecycleAct::RetentionPolicySet {
                keep_generations,
                keep_days,
            } => {
                assert_equal(
                    after["retention_keep_generations"].as_u64(),
                    Some(keep_generations),
                    "retention generations equal the chain",
                )?;
                assert_equal(
                    after["retention_keep_days"].as_u64(),
                    keep_days.map(u64::from),
                    "retention days equal the chain",
                )?;
            }
            LifecycleAct::QuotaLower { quota_bytes } => {
                assert_equal(
                    after["quota_bytes"].as_u64(),
                    Some(quota_bytes),
                    "quota equals the chain",
                )?;
            }
            LifecycleAct::Reseed { account_generation } => {
                assert_equal(
                    after["account_generation"].as_u64(),
                    Some(u64::from(account_generation)),
                    "generation equals the chain",
                )?;
                // The only roster device signed it, so nobody is left to confirm.
                assert_equal(
                    after["session_reseed_unacked"].as_bool(),
                    Some(false),
                    "single-device reseed stays open",
                )?;
            }
            LifecycleAct::PurgeRequest => {
                assert_equal(
                    after["purging"].as_bool(),
                    Some(true),
                    "purging after the purge record",
                )?;
            }
            _ => {}
        }
        if label == "unknown reclaim" {
            let state = harness.v2_object_state(account.id, unknown_object)?;
            assert_equal(state, Some(2), "reclaimed object is delete-pending")?;
        }
        // The same record sent again is refused: its parent is no longer the
        // head, so a captured record cannot be replayed.
        let replayed = send_signed_act(&account.client, account.id, &wire, None)?;
        assert_refusal(
            &replayed,
            409,
            "control_head_mismatch",
            &format!("{label} replayed"),
        )?;
    }
    Ok(())
}

/// The Worker applies the record's arguments, never arguments beside it in
/// the request: a request naming other retention values, and old-style
/// operation fields, leaves the registers equal to the signed record.
fn signed_retention_applies_the_record_not_the_request(
    harness: &ScenarioMutex<WorkerHarness>,
) -> Result<(), String> {
    let harness = harness.lock()?;
    let account = V2Account::create(&harness, 0xE2, 1_000_000)?;
    let wire = signed_lifecycle(
        &account.client,
        account.id,
        &account.device,
        engram_core::control::LifecycleAct::RetentionPolicySet {
            keep_generations: 4,
            keep_days: None,
        },
    )?;
    let accepted = send_signed_act(
        &account.client,
        account.id,
        &wire,
        Some(serde_json::json!({"keep_generations": 9, "keep_days": 1, "quota_bytes": 5})),
    )?;
    assert_response(&accepted, 200, "signed retention with distractors")?;
    let state = account.client.state(account.id)?.json()?;
    assert_equal(
        state["retention_keep_generations"].as_u64(),
        Some(4),
        "generations from the record",
    )?;
    assert_equal(
        state["retention_keep_days"].as_u64(),
        None,
        "days from the record",
    )?;
    assert_equal(
        state["quota_bytes"].as_u64(),
        Some(1_000_000),
        "quota untouched",
    )?;
    // A record of another type on the lifecycle route is refused.
    let gc = engram_core::control::record_to_bytes(&engram_core::control::sign_record(
        record_head(&wire)?,
        2,
        &account.device,
        engram_core::control::RecordBody::GcPlan {
            plan_digest: [1; 32],
            sweep_epoch: 1,
            ts: 1,
        },
    ));
    let refused = send_signed_act(&account.client, account.id, &gc, None)?;
    assert_refusal(
        &refused,
        400,
        "lifecycle_record_expected",
        "non-lifecycle record",
    )?;
    // Raising quota stays a plain account-JWT request.
    let raised = account.client.post_v2(
        account.id,
        "lifecycle",
        &serde_json::json!({"operation": "quota_set", "quota_bytes": 2_000_000}),
        V2Credential::AccountJwt,
    )?;
    assert_response(&raised, 200, "quota raise on the JWT alone")
}

/// Per-device reseed confirmation on the real Worker. Three roster devices:
/// A signs the reseed, so B and C must confirm. B's confirmation alone keeps
/// writes frozen (no device can mint); C's reopens them. On a second reseed,
/// an override signed by roster device A is refused, and the same override
/// signed by the recovery authority reopens writes.
fn reseed_needs_every_other_device_or_the_recovery_authority(
    harness: &ScenarioMutex<WorkerHarness>,
) -> Result<(), String> {
    use engram_core::control::{LifecycleAct, RecordBody};
    let harness = harness.lock()?;
    let recovery = SigningKey::from_bytes(&[0xE7; 32]);
    let mut account = V2Account::create_with_recovery(
        &harness,
        0xE3,
        1_000_000,
        recovery.verifying_key().to_bytes(),
    )?;
    let b = SigningKey::from_bytes(&[0xF4; 32]);
    let c = SigningKey::from_bytes(&[0xF5; 32]);
    let b_device = engram_core::cloud::sync::device_pseudonym(&b.verifying_key().to_bytes());
    let c_device = engram_core::cloud::sync::device_pseudonym(&c.verifying_key().to_bytes());
    let mut roster = vec![account.pseudonym];
    for (seq, (key, device)) in [(&b, b_device), (&c, c_device)].into_iter().enumerate() {
        let record = engram_core::control::sign_record(
            account.control_head,
            seq as u64 + 1,
            &account.device,
            RecordBody::RosterAdd {
                new_pubkey: key.verifying_key().to_bytes(),
                device_pseudonym: device,
                ts: 2,
            },
        );
        roster.push(device);
        assert_response(
            &roster_append(&account, &record, &roster)?,
            200,
            "roster add",
        )?;
        account.control_head = engram_core::control::record_hash(&record);
    }
    // Reads state on the account JWT: each reseed retires the generation the
    // account's worker token was minted for.
    let observer = harness.client_for_account(account.id)?;
    let mint = |key: &SigningKey, generation: u32| -> Result<(), String> {
        let mut client = harness.client_for_account(account.id)?;
        let head = read_chain(&client, account.id)?
            .last()
            .map(engram_core::control::record_hash)
            .ok_or("empty chain")?;
        client.mint_worker_token(account.id, key, head, generation)
    };
    let frozen = |label: &str| -> Result<bool, String> {
        let state = observer.state(account.id)?.json()?;
        state["session_reseed_unacked"]
            .as_bool()
            .ok_or_else(|| format!("{label}: state has no reseed flag"))
    };
    let act = |key: &SigningKey, act: LifecycleAct| -> Result<real_worker::HttpResponse, String> {
        let wire = signed_lifecycle(&account.client, account.id, key, act)?;
        send_signed_act(&account.client, account.id, &wire, None)
    };

    let refused = account.client.post_v2(
        account.id,
        "lifecycle",
        &serde_json::json!({"operation": "reseed_confirm"}),
        V2Credential::AccountJwt,
    )?;
    assert_refusal(
        &refused,
        403,
        "lifecycle_record_required",
        "confirm on the JWT alone",
    )?;
    assert_response(
        &act(
            &account.device,
            LifecycleAct::Reseed {
                account_generation: 2,
            },
        )?,
        200,
        "reseed signed by A",
    )?;
    assert_equal(frozen("after reseed")?, true, "reseed freezes writes")?;
    let mut pending = vec![real_worker::hex(&b_device), real_worker::hex(&c_device)];
    pending.sort();
    assert_equal(
        observer.state(account.id)?.json()?["reseed_pending"].clone(),
        serde_json::json!(pending),
        "B and C must confirm",
    )?;
    if mint(&b, 2).is_ok() {
        return Err("a device minted while the reseed was unconfirmed".into());
    }
    assert_refusal(
        &act(
            &account.device,
            LifecycleAct::ReseedConfirm {
                account_generation: 2,
            },
        )?,
        409,
        "reseed_confirm_not_pending",
        "the reseed signer confirming again",
    )?;
    let outsider = SigningKey::from_bytes(&[0xEF; 32]);
    assert_refusal(
        &act(
            &outsider,
            LifecycleAct::ReseedConfirm {
                account_generation: 2,
            },
        )?,
        403,
        "lifecycle_signer_unauthorized",
        "confirm signed outside the roster",
    )?;
    assert_refusal(
        &act(
            &outsider,
            LifecycleAct::ReseedOverride {
                account_generation: 2,
                devices: vec![b_device],
            },
        )?,
        403,
        "lifecycle_signer_unauthorized",
        "override signed outside the roster",
    )?;
    let stale_confirm = engram_core::control::record_to_bytes(&engram_core::control::sign_record(
        account.control_head,
        3,
        &b,
        RecordBody::Lifecycle(LifecycleAct::ReseedConfirm {
            account_generation: 2,
        }),
    ));
    assert_refusal(
        &send_signed_act(&account.client, account.id, &stale_confirm, None)?,
        409,
        "control_head_mismatch",
        "confirm on a stale parent",
    )?;
    let stale_override = engram_core::control::record_to_bytes(&engram_core::control::sign_record(
        account.control_head,
        3,
        &recovery,
        RecordBody::Lifecycle(LifecycleAct::ReseedOverride {
            account_generation: 2,
            devices: vec![b_device],
        }),
    ));
    assert_refusal(
        &send_signed_act(&account.client, account.id, &stale_override, None)?,
        409,
        "control_head_mismatch",
        "override on a stale parent",
    )?;
    assert_response(
        &act(
            &b,
            LifecycleAct::ReseedConfirm {
                account_generation: 2,
            },
        )?,
        200,
        "B confirms",
    )?;
    assert_equal(
        frozen("after B")?,
        true,
        "one of two confirmations keeps writes frozen",
    )?;
    if mint(&b, 2).is_ok() {
        return Err("B minted before C confirmed".into());
    }
    assert_response(
        &act(
            &c,
            LifecycleAct::ReseedConfirm {
                account_generation: 2,
            },
        )?,
        200,
        "C confirms",
    )?;
    assert_equal(
        frozen("after C")?,
        false,
        "both confirmations reopen writes",
    )?;
    mint(&b, 2)?;

    assert_response(
        &act(
            &account.device,
            LifecycleAct::Reseed {
                account_generation: 3,
            },
        )?,
        200,
        "second reseed",
    )?;
    assert_response(
        &act(
            &b,
            LifecycleAct::ReseedConfirm {
                account_generation: 3,
            },
        )?,
        200,
        "B confirms the second reseed",
    )?;
    let override_act = LifecycleAct::ReseedOverride {
        account_generation: 3,
        devices: vec![c_device],
    };
    assert_refusal(
        &act(&account.device, override_act.clone())?,
        403,
        "lifecycle_signer_unauthorized",
        "override signed by a roster device",
    )?;
    assert_equal(
        frozen("after refused override")?,
        true,
        "refused override keeps writes frozen",
    )?;
    let wire = signed_lifecycle(&account.client, account.id, &recovery, override_act.clone())?;
    assert_response(
        &send_signed_act(&account.client, account.id, &wire, None)?,
        200,
        "override signed by the recovery authority",
    )?;
    assert_equal(
        assert_chain_tail(&account.client, account.id, &wire, "override")?,
        override_act,
        "override on the chain",
    )?;
    assert_equal(
        frozen("after override")?,
        false,
        "recovery override reopens writes",
    )?;
    mint(&c, 3)
}

/// The roster CAS route refuses a correctly signed lifecycle record on the
/// right parent and seq: such a record enters the chain only through the
/// lifecycle route, which applies it.
fn roster_cas_refuses_a_lifecycle_record(
    harness: &ScenarioMutex<WorkerHarness>,
) -> Result<(), String> {
    let harness = harness.lock()?;
    let account = V2Account::create(&harness, 0xE6, 1_000_000)?;
    let record = engram_core::control::sign_record(
        account.control_head,
        1,
        &account.device,
        engram_core::control::RecordBody::Lifecycle(
            engram_core::control::LifecycleAct::PurgeRequest,
        ),
    );
    let refused = roster_append(&account, &record, &[account.pseudonym])?;
    assert_refusal(
        &refused,
        409,
        "lifecycle_record_requires_lifecycle_route",
        "roster CAS with a lifecycle record",
    )?;
    let state = account.client.state(account.id)?.json()?;
    assert_equal(state["purging"].as_bool(), Some(false), "no purge")?;
    assert_equal(
        state["control_head"].as_str(),
        Some(real_worker::hex(&account.control_head).as_str()),
        "head unmoved",
    )?;
    assert_equal(
        read_chain(&account.client, account.id)?.len(),
        1,
        "chain unchanged",
    )
}

/// A control-head move that lands after the publish commit's pre-check (the
/// test binding injects it at the point where the commit awaits R2) refuses
/// the commit with the typed `control_head_mismatch`, not a commit against
/// the stale head.
fn publish_commit_rechecks_the_control_head_inside_its_transaction(
    harness: &ScenarioMutex<WorkerHarness>,
) -> Result<(), String> {
    let harness = harness.lock()?;
    let mut account = V2Account::create(&harness, 0xE8, 1_000_000)?;
    let pub_id = [0xEA; 16];
    let manifest_id = [0xEB; 16];
    let manifest = object_wire(account.id, manifest_id, 0xEC, ObjectType::Manifest);
    let claims = vec![claim_for(manifest_id, ObjectType::Manifest, &manifest)];
    let receipt =
        account.reserve_and_claim(pub_id, now_ms().saturating_add(600_000), claims.clone())?;
    let stored = account.client.put_object(
        &real_worker::hex(&manifest_id),
        &manifest,
        Some((&receipt, &claims)),
    )?;
    assert_response(&stored, 200, "manifest PUT")?;
    let moved_head = [0xED; 32];
    let wire = serde_json::to_vec(&engram_core::client_ops::PublishEnvelope {
        control_head: account.control_head,
        request: PublishRequest::head_cas_begin(
            &PublicationDeclaration {
                entries: Vec::new(),
                closure: Vec::new(),
                support: Vec::new(),
            },
            pub_id,
            account.pseudonym,
            1,
            manifest_id,
            None,
            [0xEE; 32],
        )
        .unwrap(),
    })
    .map_err(|error| error.to_string())?;
    let begun = account.client.post_v2_bytes(
        account.id,
        &format!(
            "publish?test_move_control_head={}",
            real_worker::hex(&moved_head)
        ),
        wire,
        V2Credential::WorkerToken,
    )?;
    if begun.status != 409 || !begun.text().contains("control_head_mismatch") {
        return Err(format!(
            "a head move after the pre-check must refuse the commit typed; got {} {}",
            begun.status,
            begun.text()
        ));
    }
    assert_equal(
        account.client.state(account.id)?.json()?["control_head"].clone(),
        serde_json::json!(real_worker::hex(&moved_head)),
        "the injected head landed between the pre-check and the commit",
    )
}

/// The recovery route: a RECOVERY_RESET under the account JWT from a caller
/// that is not on the roster. Every refusal names its reason, nothing moves
/// until the genuine reset lands, and the recovered key then identifies as the
/// pseudonym its reset bound, which is not derived from the key.
fn recovery_write_is_observed_by_chain_and_has_bidirectional_fences(
    harness: &ScenarioMutex<WorkerHarness>,
) -> Result<(), String> {
    use engram_core::control::{record_hash, record_to_bytes, sign_record, RecordBody};
    let account = [0xC1; 16];
    let device = SigningKey::from_bytes(&[0xC2; 32]);
    let recovery = SigningKey::from_bytes(&[0xC3; 32]);
    let pseudonym = engram_core::cloud::sync::device_pseudonym(&device.verifying_key().to_bytes());
    let genesis = sign_record(
        [0; 32],
        0,
        &device,
        RecordBody::Genesis {
            account_id: account,
            keyset_id: [0x64; 16],
            device_pseudonym: pseudonym,
            recovery_authority_pubkey: recovery.verifying_key().to_bytes(),
            bmk_commitment: [0x65; 32],
            wrapper_locator: [0x66; 32],
            ts: 1,
        },
    );
    let head = record_hash(&genesis);
    let harness = harness.lock()?;
    let mut client = harness.client_for_account(account)?;
    let created = client.post_v2(
        account,
        "lifecycle",
        &serde_json::json!({
            "operation": "genesis_create",
            "account_generation": 1,
            "quota_bytes": 1_000_000,
            "control_head": head,
            "control_record": record_to_bytes(&genesis),
            "device": pseudonym,
        }),
        V2Credential::AccountJwt,
    )?;
    assert_response(&created, 200, "recovery account genesis")?;

    // The recovered identity, as the recovery derivation produces it: a
    // pseudonym that is not the key's derived pseudonym.
    let recovered = SigningKey::from_bytes(&[0x67; 32]);
    let recovered_pseudonym = [0x68; 16];
    if recovered_pseudonym
        == engram_core::cloud::sync::device_pseudonym(&recovered.verifying_key().to_bytes())
    {
        return Err("the fixture pseudonym must not be the derived one".into());
    }
    let reset_signed_by = |signer: &SigningKey| {
        record_to_bytes(&sign_record(
            head,
            1,
            signer,
            RecordBody::RecoveryReset {
                new_device_pubkey: recovered.verifying_key().to_bytes(),
                device_pseudonym: recovered_pseudonym,
                recovery_authority_pubkey: recovery.verifying_key().to_bytes(),
                wrapper_epoch: 0,
                ts: 2,
            },
        ))
    };
    let reset = reset_signed_by(&recovery);
    let body = |wire: &[u8]| serde_json::json!({ "record": wire });

    let before = client.get_v2(account, "chain?from=0", V2Credential::AccountJwt)?;
    assert_response(&before, 200, "account JWT chain read before recovery")?;

    let unauthenticated = client.post_v2(account, "recovery", &body(&reset), V2Credential::None)?;
    assert_response(&unauthenticated, 401, "recovery with no credential")?;
    client.mint_worker_token(account, &device, head, 1)?;
    let by_token = client.post_v2(
        account,
        "recovery",
        &body(&reset),
        V2Credential::WorkerToken,
    )?;
    assert_refusal(
        &by_token,
        403,
        "worker_token_forbidden",
        "recovery under a worker token",
    )?;
    let forged = client.post_v2(
        account,
        "recovery",
        &body(&reset_signed_by(&device)),
        V2Credential::AccountJwt,
    )?;
    assert_refusal(
        &forged,
        403,
        "recovery_reset_unauthorized",
        "reset signed by a key that is not the recovery authority",
    )?;
    // Valid for the chain fold (the enrolled device may add a device), so only
    // the record-type restriction can refuse it here.
    let add = record_to_bytes(&sign_record(
        head,
        1,
        &device,
        RecordBody::RosterAdd {
            new_pubkey: SigningKey::from_bytes(&[0x69; 32])
                .verifying_key()
                .to_bytes(),
            device_pseudonym: [0x6a; 16],
            ts: 2,
        },
    ));
    let wrong_type = client.post_v2(account, "recovery", &body(&add), V2Credential::AccountJwt)?;
    assert_refusal(
        &wrong_type,
        403,
        "recovery_reset_required",
        "a ROSTER_ADD on the recovery path",
    )?;
    let unchanged = client.get_v2(account, "chain?from=0", V2Credential::AccountJwt)?;
    assert_equal(
        unchanged.body,
        before.body,
        "refused recovery appends leave the chain unchanged",
    )?;

    let landed = client.post_v2(account, "recovery", &body(&reset), V2Credential::AccountJwt)?;
    assert_response(&landed, 200, "genuine RECOVERY_RESET")?;
    let chain = client.get_v2(account, "chain?from=0", V2Credential::AccountJwt)?;
    assert_response(&chain, 200, "account JWT chain read after recovery")?;
    let chain = decode_chain(&chain.body)?;
    assert_equal(chain.len(), 2, "genesis and the reset")?;
    assert_equal(
        chain[1].clone(),
        reset.clone(),
        "served chain ends with the reset",
    )?;
    let new_head = record_hash(
        &engram_core::control::record_from_bytes(&reset).ok_or("reset does not decode")?,
    );
    let state = client
        .get_v2(account, "state", V2Credential::AccountJwt)?
        .json()?;
    assert_equal(
        state["control_head"].as_str().map(str::to_owned),
        Some(real_worker::hex(&new_head)),
        "Worker head is the reset's record hash",
    )?;
    let mut roster: Vec<String> =
        serde_json::from_value(state["roster"].clone()).map_err(|error| error.to_string())?;
    roster.sort();
    let mut expected = vec![
        real_worker::hex(&pseudonym),
        real_worker::hex(&recovered_pseudonym),
    ];
    expected.sort();
    assert_equal(roster, expected, "roster holds the recovered device")?;

    let replay = client.post_v2(account, "recovery", &body(&reset), V2Credential::AccountJwt)?;
    assert_refusal(
        &replay,
        409,
        "control_head_mismatch",
        "a reset whose parent is no longer the head",
    )?;

    let context = engram_core::client_ops::OpContext {
        account_id: account,
        control_head: new_head,
        account_generation: 1,
        expiry_do_ms: now_ms().saturating_add(120_000),
    };
    let nonce = client.next_nonce();
    let minted = client.post_device_auth(
        account,
        engram_core::client_ops::device_auth(
            &recovered,
            &context,
            "engram-worker",
            900,
            [0x6b; 16],
            nonce,
        )
        .expect("fixed ASCII audience"),
    )?;
    assert_response(&minted, 200, "recovered key mints a worker token")?;
    assert_status(
        sync_status(&client, account, &recovered)?,
        200,
        "recovered key syncs",
    )
}

/// Identity is the chain's binding, not a derivation from the key. A
/// ROSTER_ADD may bind a key under any pseudonym; a key whose derived
/// pseudonym happens to be on the roster, but which no record bound, must be
/// refused. After a ROSTER_REKEY the pseudonym belongs to the new key and the
/// old key is refused.
fn chain_bound_identity_governs_mint_and_sync_across_add_and_rekey(
    harness: &ScenarioMutex<WorkerHarness>,
) -> Result<(), String> {
    use engram_core::control::{record_hash, sign_record, RecordBody};
    let harness = harness.lock()?;
    // V2Account::create uses the marker for the account and marker+1..=5 for
    // its own fixtures, so these keys start past that range.
    let mut account = V2Account::create(&harness, 0xC0, 1_000_000)?;
    let bound = SigningKey::from_bytes(&[0xD1; 32]);
    let squatter = SigningKey::from_bytes(&[0xD2; 32]);
    let squatted = engram_core::cloud::sync::device_pseudonym(&squatter.verifying_key().to_bytes());
    let add = sign_record(
        account.control_head,
        1,
        &account.device,
        RecordBody::RosterAdd {
            new_pubkey: bound.verifying_key().to_bytes(),
            device_pseudonym: squatted,
            ts: 2,
        },
    );
    let added = roster_append(&account, &add, &[account.pseudonym, squatted])?;
    assert_response(&added, 200, "ROSTER_ADD under another key's pseudonym")?;
    let added_head = record_hash(&add);

    let request = device_auth_request(&mut account, &squatter, added_head, 0x70);
    let refused = account.client.post_device_auth(account.id, request)?;
    assert_refusal(
        &refused,
        403,
        "device_not_enrolled",
        "a key the chain never bound, whose derived pseudonym is on the roster",
    )?;
    assert_status(
        sync_status(&account.client, account.id, &squatter)?,
        403,
        "unbound key sync",
    )?;
    let request = device_auth_request(&mut account, &bound, added_head, 0x71);
    let minted = account.client.post_device_auth(account.id, request)?;
    assert_response(&minted, 200, "the bound key mints")?;
    assert_status(
        sync_status(&account.client, account.id, &bound)?,
        200,
        "the bound key syncs",
    )?;

    let fresh = SigningKey::from_bytes(&[0xD3; 32]);
    let rekey = sign_record(
        added_head,
        2,
        &bound,
        RecordBody::RosterRekey {
            old_pubkey: bound.verifying_key().to_bytes(),
            new_pubkey: fresh.verifying_key().to_bytes(),
            device_pseudonym: squatted,
            ts: 3,
        },
    );
    account
        .client
        .mint_worker_token(account.id, &account.device, added_head, 1)?;
    let rekeyed = roster_append(&account, &rekey, &[account.pseudonym, squatted])?;
    assert_response(&rekeyed, 200, "ROSTER_REKEY")?;
    let rekey_head = record_hash(&rekey);
    let request = device_auth_request(&mut account, &bound, rekey_head, 0x72);
    let retired = account.client.post_device_auth(account.id, request)?;
    assert_refusal(
        &retired,
        403,
        "device_not_enrolled",
        "the pre-rekey key after its binding moved",
    )?;
    assert_status(
        sync_status(&account.client, account.id, &bound)?,
        403,
        "the pre-rekey key syncs",
    )?;
    let request = device_auth_request(&mut account, &fresh, rekey_head, 0x73);
    let minted = account.client.post_device_auth(account.id, request)?;
    assert_response(&minted, 200, "the rekeyed key mints")?;
    assert_status(
        sync_status(&account.client, account.id, &fresh)?,
        200,
        "the rekeyed key syncs",
    )
}

/// An account created before key bindings were stored has roster rows and no
/// bindings. The first identity lookup that misses rebuilds them from the
/// stored chain, so enrolled keys keep minting and unbound keys stay refused.
fn roster_key_bindings_backfill_from_the_stored_chain(
    harness: &ScenarioMutex<WorkerHarness>,
) -> Result<(), String> {
    use engram_core::control::{record_hash, sign_record, RecordBody};
    let mut harness = harness.lock()?;
    let mut account = V2Account::create(&harness, 0xD5, 1_000_000)?;
    let added = SigningKey::from_bytes(&[0xE1; 32]);
    let added_pseudonym = [0xE2; 16];
    let add = sign_record(
        account.control_head,
        1,
        &account.device,
        RecordBody::RosterAdd {
            new_pubkey: added.verifying_key().to_bytes(),
            device_pseudonym: added_pseudonym,
            ts: 2,
        },
    );
    let appended = roster_append(&account, &add, &[account.pseudonym, added_pseudonym])?;
    assert_response(&appended, 200, "ROSTER_ADD before the backfill")?;
    let head = record_hash(&add);
    let mut expected = vec![
        (account.device.verifying_key().to_bytes(), account.pseudonym),
        (added.verifying_key().to_bytes(), added_pseudonym),
    ];
    expected.sort();
    assert_equal(
        harness.roster_key_bindings(account.id)?,
        expected.clone(),
        "bindings written with the append",
    )?;

    assert_equal(
        harness.clear_roster_key_bindings(account.id)?,
        2,
        "pre-binding account fixture",
    )?;
    let stranger = SigningKey::from_bytes(&[0xE3; 32]);
    let request = device_auth_request(&mut account, &stranger, head, 0x78);
    let refused = account.client.post_device_auth(account.id, request)?;
    assert_refusal(
        &refused,
        403,
        "device_not_enrolled",
        "an unbound key after the backfill",
    )?;
    assert_equal(
        harness.roster_key_bindings(account.id)?,
        expected,
        "the missing lookup rebuilt every binding from the chain",
    )?;

    assert_equal(
        harness.clear_roster_key_bindings(account.id)?,
        2,
        "pre-binding account fixture again",
    )?;
    let request = device_auth_request(&mut account, &added, head, 0x79);
    let minted = account.client.post_device_auth(account.id, request)?;
    assert_response(
        &minted,
        200,
        "an enrolled key mints on a pre-binding account",
    )
}

fn restore_write_is_observed_by_renew_and_has_bidirectional_fences(
    harness: &ScenarioMutex<WorkerHarness>,
) -> Result<(), String> {
    let harness = harness.lock()?;
    let mut account = V2Account::create(&harness, 0x5b, 1_000_000)?;
    account.publish_skipped_generation(1, None)?;
    let pin_id = [0x91; 16];
    let set = serde_json::json!({
        "operation": "pin_set",
        "pin_id": pin_id,
        "device": account.pseudonym,
        "rank": 1,
        "expires_at": now_ms().saturating_add(600_000),
    });
    let denied = account
        .client
        .post_v2(account.id, "restore", &set, V2Credential::AccountJwt)?;
    assert_response(&denied, 403, "account JWT restore denial")?;
    let pinned = account
        .client
        .post_v2(account.id, "restore", &set, V2Credential::WorkerToken)?;
    assert_response(&pinned, 200, "restore pin set")?;
    let renewed = account.client.post_v2(
        account.id,
        "restore",
        &serde_json::json!({
            "operation": "pin_renew",
            "pin_id": pin_id,
            "expires_at": now_ms().saturating_add(900_000),
        }),
        V2Credential::WorkerToken,
    )?;
    assert_response(&renewed, 200, "pin renew observes existing pin")?;
    let released = account.client.post_v2(
        account.id,
        "restore",
        &serde_json::json!({"operation": "pin_release", "pin_id": pin_id}),
        V2Credential::WorkerToken,
    )?;
    assert_response(&released, 200, "pin release")
}

fn oversize_object_gets_typed_edge_buffer_refusal_and_ordinary_objects_stay_whole(
    harness: &ScenarioMutex<WorkerHarness>,
) -> Result<(), String> {
    let harness = harness.lock()?;
    let mut account = V2Account::create(&harness, 0x70, 32 * 1024 * 1024)?;
    let safe_ciphertext_bytes = 5 * 1024 * 1024 / 4;

    for (marker, object_type) in [(0x71, ObjectType::Chunk), (0x72, ObjectType::Slab)] {
        let object_id = [marker; 16];
        let wire = raw_sized_object_wire(
            account.id,
            object_id,
            marker,
            object_type,
            safe_ciphertext_bytes - 32,
        );
        assert_equal(
            wire.len(),
            safe_ciphertext_bytes + engram_core::fmt::OBJECT_HEADER_LEN,
            "ordinary object remains one measured-safe wire body",
        )?;
        let claims = vec![claim_for(object_id, object_type, &wire)];
        let receipt = account.reserve_and_claim(
            [marker.wrapping_add(0x40); 16],
            now_ms().saturating_add(600_000),
            claims.clone(),
        )?;
        let stored = account.client.put_object(
            &real_worker::hex(&object_id),
            &wire,
            Some((&receipt, &claims)),
        )?;
        assert_response(&stored, 200, "ordinary object at safe class")?;
        let fetched = account.client.get_object(&real_worker::hex(&object_id))?;
        assert_response(&fetched, 200, "ordinary object GET")?;
        assert_equal(fetched.body, wire, "ordinary object exact bytes")?;
    }

    let marker = 0x73;
    let object_id = [marker; 16];
    let wire = raw_sized_object_wire(
        account.id,
        object_id,
        marker,
        ObjectType::Chunk,
        engram_core::chunker::MAX_CHUNK,
    );
    assert_equal(
        wire.len() as u64,
        engram_core::envelope::wire_cap(ObjectType::Chunk),
        "maximum legal chunk wire size",
    )?;
    let claims = vec![claim_for(object_id, ObjectType::Chunk, &wire)];
    let receipt = account.reserve_and_claim(
        [marker.wrapping_add(0x40); 16],
        now_ms().saturating_add(600_000),
        claims.clone(),
    )?;
    let stored = account.client.put_object(
        &real_worker::hex(&object_id),
        &wire,
        Some((&receipt, &claims)),
    )?;
    assert_response(&stored, 200, "maximum legal chunk edge admission")?;
    let fetched = account.client.get_object(&real_worker::hex(&object_id))?;
    assert_response(&fetched, 200, "maximum legal chunk GET")?;
    assert_equal(fetched.body, wire, "maximum legal chunk exact bytes")?;

    let object_id = [0x74; 16];
    // Opaque bytes exercise the Content-Length guard before envelope parsing;
    // uploaded producers cannot seal a body above this limit.
    let body = vec![0x74; engram_core::envelope::EDGE_OBJECT_WIRE_LIMIT as usize + 1];
    let refused = account
        .client
        .put_object(&real_worker::hex(&object_id), &body, None)?;
    assert_response(&refused, 413, "edge buffer limit")?;
    assert_equal(
        refused.json()?["code"].as_str(),
        Some("object_exceeds_edge_buffer_limit"),
        "edge buffer refusal code",
    )
}

fn resent_stored_object_is_answered_without_writing_r2_again(
    harness: &ScenarioMutex<WorkerHarness>,
) -> Result<(), String> {
    // Production evidence this pins: re-sending an object R2 already held, at
    // 1,835,051 bytes, made the conditional put throw "Network connection
    // lost" on every attempt, which blocked a resumed publication. The local
    // runtime does not reproduce that transport failure, so the test asserts
    // the property that removes it: a re-send never reaches the R2 write.
    let harness = harness.lock()?;
    let mut account = V2Account::create(&harness, 0x75, 32 * 1024 * 1024)?;
    let marker = 0x76;
    let object_id = [marker; 16];
    // The size class that failed in production, not a toy body.
    let wire = raw_sized_object_wire(
        account.id,
        object_id,
        marker,
        ObjectType::Chunk,
        1_835_051 - engram_core::fmt::OBJECT_HEADER_LEN - 32,
    );
    assert_equal(wire.len(), 1_835_051, "fixture is the production size")?;
    let claims = vec![claim_for(object_id, ObjectType::Chunk, &wire)];
    let receipt = account.reserve_and_claim(
        [marker.wrapping_add(0x40); 16],
        now_ms().saturating_add(600_000),
        claims.clone(),
    )?;
    let put = |label: &str| -> Result<Option<String>, String> {
        let response = account.client.put_object(
            &real_worker::hex(&object_id),
            &wire,
            Some((&receipt, &claims)),
        )?;
        assert_response(&response, 200, label)?;
        Ok(response.header("x-engram-test-r2-put").map(str::to_string))
    };

    // Control: the first send writes R2. Without this arm, a handler that
    // never wrote at all would satisfy the re-send assertion below.
    assert_equal(
        put("first send")?.as_deref(),
        Some("attempted"),
        "first send writes R2",
    )?;
    for attempt in 0..2 {
        assert_equal(
            put("re-send")?.as_deref(),
            Some("skipped"),
            &format!("re-send {attempt} is answered from the stored object"),
        )?;
    }
    let fetched = account.client.get_object(&real_worker::hex(&object_id))?;
    assert_response(&fetched, 200, "stored object GET")?;
    assert_equal(fetched.body, wire, "stored object exact bytes")
}

fn put_object_write_is_observed_by_get_and_has_bidirectional_fences(
    harness: &ScenarioMutex<WorkerHarness>,
) -> Result<(), String> {
    let harness = harness.lock()?;
    let mut account = V2Account::create(&harness, 0x5c, 1_000_000)?;
    let pub_id = [0x92; 16];
    let object_id = [0x93; 16];
    let wire = object_wire(account.id, object_id, 0x94, ObjectType::Chunk);
    let claims = vec![claim_for(object_id, ObjectType::Chunk, &wire)];
    let receipt =
        account.reserve_and_claim(pub_id, now_ms().saturating_add(600_000), claims.clone())?;
    let account_client = harness.client_for_account(account.id)?;
    let denied = account_client.put_object(
        &real_worker::hex(&object_id),
        &wire,
        Some((&receipt, &claims)),
    )?;
    assert_response(&denied, 403, "account JWT object PUT denial")?;

    let mut forged = receipt.clone();
    forged.mac[0] ^= 1;
    let refused = account.client.put_object(
        &real_worker::hex(&object_id),
        &wire,
        Some((&forged, &claims)),
    )?;
    assert_response(&refused, 403, "forged claim receipt")?;
    assert_equal(
        refused.json()?["code"].as_str(),
        Some("claim_receipt_invalid"),
        "forged receipt status code",
    )?;
    let cross_domain = account.client.put_object_with_domain(
        &real_worker::hex(&object_id),
        &wire,
        Some((&receipt, &claims)),
        Some("session"),
    )?;
    assert_response(&cross_domain, 403, "cross-domain receipt forgery")?;
    assert_equal(
        cross_domain.json()?["code"].as_str(),
        Some("claim_receipt_domain_mismatch"),
        "cross-domain receipt status code",
    )?;

    let expiring_id = [0x95; 16];
    let expiring_wire = object_wire(account.id, expiring_id, 0x96, ObjectType::Chunk);
    let expiring_claims = vec![claim_for(expiring_id, ObjectType::Chunk, &expiring_wire)];
    let expiring_receipt = account.reserve_and_claim(
        [0x97; 16],
        now_ms().saturating_add(1_000),
        expiring_claims.clone(),
    )?;
    // A receipt is a hard upload deadline: one that has not yet expired is
    // admitted, so wait until this one has.
    wait_for(&account, "upload receipt expiry", |_| {
        Ok(now_ms() > expiring_receipt.expires_at)
    })?;
    let expired = account.client.put_object(
        &real_worker::hex(&expiring_id),
        &expiring_wire,
        Some((&expiring_receipt, &expiring_claims)),
    )?;
    assert_response(&expired, 409, "expired claim receipt")?;
    assert_equal(
        expired.json()?["code"].as_str(),
        Some("claim_receipt_expired"),
        "expired receipt status code",
    )?;

    let stored = account.client.put_object(
        &real_worker::hex(&object_id),
        &wire,
        Some((&receipt, &claims)),
    )?;
    assert_response(&stored, 200, "worker object PUT")?;
    let counters = stored
        .row_counters()
        .ok_or_else(|| "edge-only PUT omitted row counters".to_string())?;
    assert_equal(counters.rows_read, 0, "edge-only PUT account rows read")?;
    assert_equal(
        counters.rows_written,
        0,
        "edge-only PUT account rows written",
    )?;
    let observed = account.client.get_object(&real_worker::hex(&object_id))?;
    assert_response(&observed, 200, "object GET observes PUT")?;
    assert_equal(observed.body, wire, "object GET exact bytes")
}

fn purge_write_is_observed_by_object_absence_and_has_bidirectional_fences(
    harness: &ScenarioMutex<WorkerHarness>,
) -> Result<(), String> {
    let harness = harness.lock()?;
    let mut account = V2Account::create(&harness, 0x5d, 1_000_000)?;
    let pub_id = [0x95; 16];
    let object_id = [0x96; 16];
    let wire = object_wire(account.id, object_id, 0x97, ObjectType::Chunk);
    let claims = vec![claim_for(object_id, ObjectType::Chunk, &wire)];
    let receipt =
        account.reserve_and_claim(pub_id, now_ms().saturating_add(600_000), claims.clone())?;
    assert_response(
        &account.client.put_object(
            &real_worker::hex(&object_id),
            &wire,
            Some((&receipt, &claims)),
        )?,
        200,
        "purge fixture PUT",
    )?;
    let requested = account.lifecycle_act(engram_core::control::LifecycleAct::PurgeRequest)?;
    assert_response(&requested, 200, "account purge request")?;
    let denied = account
        .client
        .delete_v2(account.id, "purge", V2Credential::AccountJwt)?;
    assert_response(&denied, 403, "account JWT purge execution denial")?;
    let executed = account
        .client
        .delete_v2(account.id, "purge", V2Credential::WorkerToken)?;
    assert_response(&executed, 200, "worker purge execution")?;
    let observed = account.client.get_object(&real_worker::hex(&object_id))?;
    assert_response(&observed, 404, "purge removes object bytes")
}

/// The purge trial above observes R2 object absence, which is what a client
/// can see. It says nothing about the Durable Object's own rows, and a purge
/// that clears the table families its code happens to name would pass it while
/// leaving state behind — state that resurfaces at the next enrolment looking
/// like a fresh defect rather than an incomplete purge. So: populate several
/// row families, purge, then count rows in every `v2_` table the database
/// actually holds (enumerated from `sqlite_master`, not from a list written
/// beside the purge), and require the account to be genesis-able afterwards.
/// The second half is what catches a surviving `purging` register, which would
/// refuse every write on a freshly enrolled account.
fn purge_clears_every_v2_row_family_and_leaves_the_account_enrollable(
    harness: &ScenarioMutex<WorkerHarness>,
) -> Result<(), String> {
    let mut harness = harness.lock()?;
    let mut account = V2Account::create(&harness, 0x6e, 4_000_000)?;
    populate_v2_entries(&mut account, 26)?;
    let object_id = [0x6f; 16];
    let pub_id = [0x70; 16];
    let wire = object_wire(account.id, object_id, 0x71, ObjectType::Chunk);
    let claims = vec![claim_for(object_id, ObjectType::Chunk, &wire)];
    let receipt =
        account.reserve_and_claim(pub_id, now_ms().saturating_add(600_000), claims.clone())?;
    assert_response(
        &account.client.put_object(
            &real_worker::hex(&object_id),
            &wire,
            Some((&receipt, &claims)),
        )?,
        200,
        "purge residue fixture PUT",
    )?;
    let before = harness
        .v2_row_residue(account.id)?
        .ok_or_else(|| "populated account has no Durable Object database".to_string())?;
    let populated: Vec<&(String, i64)> = before.iter().filter(|(_, count)| *count > 0).collect();
    if populated.len() < 4 {
        return Err(format!(
            "fixture did not populate enough row families to make the residue check meaningful: {populated:?}"
        ));
    }
    let requested = account.lifecycle_act(engram_core::control::LifecycleAct::PurgeRequest)?;
    assert_response(&requested, 200, "purge request")?;
    let mut completed = false;
    for _ in 0..32 {
        let executed = account
            .client
            .delete_v2(account.id, "purge", V2Credential::WorkerToken)?;
        assert_response(&executed, 200, "purge execution slice")?;
        let body = executed.json()?;
        if body["complete"].as_bool() == Some(true) {
            completed = true;
            break;
        }
    }
    if !completed {
        return Err("purge did not converge".into());
    }
    assert_response(
        &account.client.get_object(&real_worker::hex(&object_id))?,
        404,
        "receipted object absent after purge",
    )?;
    if let Some(after) = harness.v2_row_residue(account.id)? {
        let residue: Vec<&(String, i64)> = after.iter().filter(|(_, count)| *count > 0).collect();
        if !residue.is_empty() {
            return Err(format!("purge left rows behind: {residue:?}"));
        }
        if after.is_empty() {
            return Err("residue reader found no v2 tables to count, so it proved nothing".into());
        }
    }
    finish_followup(&account, receipt.expires_at)?;
    let reenrolled = V2Account::create(&harness, 0x6e, 4_000_000)?;
    let state = reenrolled.client.state(reenrolled.id)?;
    assert_response(&state, 200, "state read after re-enrolment")?;
    Ok(())
}

fn wrapper_write_is_observed_by_get_and_has_bidirectional_fences(
    harness: &ScenarioMutex<WorkerHarness>,
) -> Result<(), String> {
    let harness = harness.lock()?;
    let account = V2Account::create(&harness, 0x5e, 1_000_000)?;
    let locator = [0x98; 32];
    let mut wire = vec![0x99; 96];
    wire[..4].copy_from_slice(b"ENGW");
    let denied = account
        .client
        .put_wrapper(&locator, &wire, V2Credential::WorkerToken)?;
    assert_response(&denied, 403, "worker token wrapper denial")?;
    let stored = account
        .client
        .put_wrapper(&locator, &wire, V2Credential::AccountJwt)?;
    assert_response(&stored, 200, "account wrapper PUT")?;
    let observed = account
        .client
        .get_wrapper(&locator, V2Credential::AccountJwt)?;
    assert_response(&observed, 200, "wrapper GET observes PUT")?;
    assert_equal(observed.body, wire, "wrapper GET exact bytes")
}

fn perform_sync(account: &mut V2Account) -> Result<real_worker::HttpResponse, String> {
    let device_public = account.device.verifying_key().to_bytes();
    let challenge_response = account.client.get_v2_with_header(
        account.id,
        "sync-challenge",
        V2Credential::None,
        "x-engram-device-key",
        &real_worker::hex(&device_public),
    )?;
    assert_response(&challenge_response, 200, "sync challenge")?;
    let challenge: engram_core::cloud::sync::SyncChallenge =
        serde_json::from_slice(&challenge_response.body).map_err(|error| error.to_string())?;
    let request =
        engram_core::cloud::sync::sign_request(&account.device, challenge, now_ms(), [0xa5; 32]);
    account.client.post_v2(
        account.id,
        "sync",
        &serde_json::to_value(request).map_err(|error| error.to_string())?,
        V2Credential::None,
    )
}

fn sync_write_is_observed_by_challenge_replay(
    harness: &ScenarioMutex<WorkerHarness>,
) -> Result<(), String> {
    let harness = harness.lock()?;
    let mut account = V2Account::create(&harness, 0x63, 1_000_000)?;
    let first = perform_sync(&mut account)?;
    assert_response(&first, 200, "signed sync")?;
    let replay = perform_sync(&mut account)?;
    assert_response(&replay, 200, "fresh sync after nonce write")
}

fn reclamation_write_is_observed_by_delete_claim(
    harness: &ScenarioMutex<WorkerHarness>,
) -> Result<(), String> {
    let harness = harness.lock()?;
    let mut account = V2Account::create(&harness, 0x64, 1_000_000)?;
    let (entry, object_id) = account.publish_captured_generation(1, None, 0xa6)?;
    let now = now_ms().saturating_add(400_000);
    let demote = serde_json::json!({
        "operation": "demote",
        "device": account.pseudonym,
        "rank": 1,
        "entry": entry,
        "now_ms": now,
    });
    let denied =
        account
            .client
            .post_v2(account.id, "reclamation", &demote, V2Credential::AccountJwt)?;
    assert_response(&denied, 403, "account JWT reclamation denial")?;
    let claim = serde_json::json!({
        "operation": "delete_claim",
        "object_id": object_id,
        "now_ms": now.saturating_add(400_000),
    });
    let claim_code = |response: &real_worker::HttpResponse| {
        response
            .json()
            .ok()
            .and_then(|body| body["code"].as_str().map(str::to_owned))
    };
    let before =
        account
            .client
            .post_v2(account.id, "reclamation", &claim, V2Credential::WorkerToken)?;
    assert_response(&before, 409, "delete claim before demotion")?;
    assert_equal(
        claim_code(&before),
        Some("object_not_delete_candidate".to_owned()),
        "a referenced object is not a delete candidate",
    )?;
    let demoted = account.client.post_v2(
        account.id,
        "reclamation",
        &demote,
        V2Credential::WorkerToken,
    )?;
    assert_response(&demoted, 200, "entry demotion")?;
    // The claim observes the demotion: refcount is now zero, so the refusal
    // moves on to the next rule. The entry is Quarantined, which is still in
    // the protective set (CLOUD_PLANE_V2_RECLAMATION.md §7.3), so the claim is
    // refused for that reason until the scheduler retires the entry.
    let after =
        account
            .client
            .post_v2(account.id, "reclamation", &claim, V2Credential::WorkerToken)?;
    assert_response(&after, 409, "delete claim after demotion")?;
    assert_equal(
        claim_code(&after),
        Some("object_protectively_referenced".to_owned()),
        "delete claim observes the demotion and the quarantine",
    )
}

fn populate_v2_entries(account: &mut V2Account, total: usize) -> Result<(), String> {
    const GENERATIONS: usize = 13;
    if !(GENERATIONS..=GENERATIONS * 4_096).contains(&total) {
        return Err("scale fixture is outside the thirteen-generation envelope".into());
    }
    let base = total / GENERATIONS;
    let remainder = total % GENERATIONS;
    let mut expected = None;
    for generation in 0..GENERATIONS {
        let batch = base + usize::from(generation < remainder);
        let rank = generation as u64 + 1;
        expected = Some(account.publish_skipped_batch(rank, expected, batch)?);
    }
    Ok(())
}

fn require_counters(
    response: &real_worker::HttpResponse,
    label: &str,
) -> Result<real_worker::ResponseRowCounters, String> {
    response
        .row_counters()
        .ok_or_else(|| format!("{label}: missing row counters"))
}

fn grade_row_families(
    account: &mut V2Account,
) -> Result<BTreeMap<&'static str, real_worker::ResponseRowCounters>, String> {
    let mut graded = BTreeMap::new();
    let state = account.client.state(account.id)?;
    graded.insert("state", require_counters(&state, "state")?);

    let lifecycle = account.client.post_v2(
        account.id,
        "lifecycle",
        &serde_json::json!({"operation": "quota_set", "quota_bytes": 2_000_000}),
        V2Credential::AccountJwt,
    )?;
    assert_response(&lifecycle, 200, "graded lifecycle")?;
    graded.insert("lifecycle", require_counters(&lifecycle, "lifecycle")?);

    let pin_id = [0xeeu8; 16];
    let pin = account.client.post_v2(
        account.id,
        "restore",
        &serde_json::json!({
            "operation": "pin_set",
            "pin_id": pin_id,
            "device": account.pseudonym,
            "rank": 1,
            "expires_at": now_ms().saturating_add(600_000),
        }),
        V2Credential::WorkerToken,
    )?;
    assert_response(&pin, 200, "graded restore")?;
    graded.insert("restore", require_counters(&pin, "restore")?);

    let second = SigningKey::from_bytes(&[account.id[0].wrapping_add(3); 32]);
    let second_pseudonym =
        engram_core::cloud::sync::device_pseudonym(&second.verifying_key().to_bytes());
    let record = engram_core::control::sign_record(
        account.control_head,
        1,
        &account.device,
        engram_core::control::RecordBody::RosterAdd {
            new_pubkey: second.verifying_key().to_bytes(),
            device_pseudonym: second_pseudonym,
            ts: 2,
        },
    );
    let new_head = engram_core::control::record_hash(&record);
    let record = engram_core::control::record_to_bytes(&record);
    let roster = account.client.post_v2(
        account.id,
        "roster",
        &serde_json::json!({
            "operation": "control_head_cas",
            "expected_head": account.control_head,
            "new_head": new_head,
            "seq": 1,
            "record": record,
            "devices": [account.pseudonym, second_pseudonym],
        }),
        V2Credential::WorkerToken,
    )?;
    assert_response(&roster, 200, "graded roster")?;
    graded.insert("roster", require_counters(&roster, "roster")?);
    account.control_head = new_head;

    let chain = account
        .client
        .get_v2(account.id, "chain?from=0", V2Credential::WorkerToken)?;
    assert_response(&chain, 200, "graded chain")?;
    graded.insert("chain", require_counters(&chain, "chain")?);
    let generations =
        account
            .client
            .get_v2(account.id, "generations", V2Credential::WorkerToken)?;
    assert_response(&generations, 200, "graded generations")?;
    graded.insert(
        "generations",
        require_counters(&generations, "generations")?,
    );

    let device = account.device.clone();
    let request = device_auth_request(account, &device, new_head, 0xe1);
    let auth = account.client.post_device_auth(account.id, request)?;
    assert_response(&auth, 200, "graded auth")?;
    graded.insert("auth", require_counters(&auth, "auth")?);

    let object_id = [account.id[0].wrapping_add(1); 16];
    let wire_b3 = [account.id[0].wrapping_add(2); 32];
    let session_ref = [account.id[0].wrapping_add(3); 16];
    let session = account.client.post_v2(
        account.id,
        "session",
        &session_claim_request(
            serde_json::json!({ "operation": "session_claim_batch", "claim": {
            "object_id": object_id,
            "object_type": ObjectType::Token as u8,
            "state": "Claimed",
            "wire_len": 1,
            "wire_b3": wire_b3,
            "upload_seq": 0,
            "refcount": 0,
            "unreferenced_since": null,
            "session_provenance": {
                "session_ref": session_ref,
                "claim_seq": 1,
                "first_seq": 0,
                "last_seq": 0,
                "account_generation": 1,
                "key_epoch": 0
            },
            "claim_expiry": now_ms().saturating_add(600_000)
        } }),
        ),
        V2Credential::WorkerToken,
    )?;
    assert_response(&session, 200, "graded session")?;
    graded.insert("session", require_counters(&session, "session")?);

    let sync = perform_sync(account)?;
    assert_response(&sync, 200, "graded sync")?;
    graded.insert("sync", require_counters(&sync, "sync")?);

    let reclamation = account.client.post_v2(
        account.id,
        "reclamation",
        &serde_json::json!({"operation": "reconstruction_unfreeze"}),
        V2Credential::WorkerToken,
    )?;
    assert_response(
        &reclamation,
        200,
        &format!("graded reclamation: {}", reclamation.text()),
    )?;
    graded.insert(
        "reclamation",
        require_counters(&reclamation, "reclamation")?,
    );

    let publish = account.publish(&PublishRequest::Reserve {
        pub_id: [0xf0; 16],
        bytes: 0,
        expires_at: now_ms().saturating_add(600_000),
    })?;
    assert_response(&publish, 200, "graded publish")?;
    graded.insert("publish", require_counters(&publish, "publish")?);

    let object_id = [0xf1; 16];
    let pub_id = [0xf2; 16];
    let object = object_wire(account.id, object_id, 0xf3, ObjectType::Chunk);
    let claims = vec![claim_for(object_id, ObjectType::Chunk, &object)];
    let receipt =
        account.reserve_and_claim(pub_id, now_ms().saturating_add(600_000), claims.clone())?;
    let put = account.client.put_object(
        &real_worker::hex(&object_id),
        &object,
        Some((&receipt, &claims)),
    )?;
    assert_response(&put, 200, "graded object PUT")?;
    graded.insert("object", require_counters(&put, "object")?);

    let locator = [0xf4; 32];
    let mut wrapper = vec![0xf5; 96];
    wrapper[..4].copy_from_slice(b"ENGW");
    let wrapper_put = account
        .client
        .put_wrapper(&locator, &wrapper, V2Credential::AccountJwt)?;
    assert_response(&wrapper_put, 200, "graded wrapper")?;
    graded.insert("wrapper", require_counters(&wrapper_put, "wrapper")?);

    let purge_request = account.lifecycle_act(engram_core::control::LifecycleAct::PurgeRequest)?;
    assert_response(&purge_request, 200, "graded purge request")?;
    let purge = account
        .client
        .delete_v2(account.id, "purge", V2Credential::WorkerToken)?;
    assert_response(&purge, 200, "graded purge execution")?;
    // Grade one bounded slice, not the sum of all slices needed to erase an
    // account. Larger accounts need more slices, not more work in each slice.
    assert_bounded(purge.row_counters(), 2048, 512, "graded purge slice")?;
    graded.insert("purge slice", require_counters(&purge, "purge slice")?);
    Ok(graded)
}

fn a1_grading_at_scale_and_size_invariance(
    harness: &ScenarioMutex<WorkerHarness>,
) -> Result<(), String> {
    let harness = harness.lock()?;
    let mut small = V2Account::create(&harness, 0x60, 2_000_000)?;
    let mut large = V2Account::create(&harness, 0x61, 2_000_000)?;
    // Every generation exceeds the 256-row page/wipe budget. One-page-plus-one
    // versus two-pages-plus-one keeps both purge slices saturated while any
    // unbounded entry scan still changes the observed SQL counters.
    populate_v2_entries(&mut small, 13 * 257)?;
    populate_v2_entries(&mut large, 13 * 513)?;
    let small_grades = grade_row_families(&mut small)?;
    let large_grades = grade_row_families(&mut large)?;
    for (family, small_counter) in &small_grades {
        let large_counter = large_grades
            .get(family)
            .ok_or_else(|| format!("missing large-account grade for {family}"))?;
        assert_equal(
            large_counter.rows_read,
            small_counter.rows_read,
            &format!("{family} rows-read size invariance"),
        )?;
        assert_equal(
            large_counter.rows_written,
            small_counter.rows_written,
            &format!("{family} rows-written size invariance"),
        )?;
        let diff = large_counter
            .peak_rows_materialised
            .abs_diff(small_counter.peak_rows_materialised);
        let allowed = 2u64.max(small_counter.peak_rows_materialised / 10);
        if diff > allowed {
            return Err(format!(
                "{family} materialisation peak differs by {diff}, allowed {allowed}"
            ));
        }
    }
    Ok(())
}

fn invocation_row_log_includes_consumed_sql_and_kv(
    harness: &ScenarioMutex<WorkerHarness>,
) -> Result<(), String> {
    let harness = harness.lock()?;
    let account = V2Account::create(&harness, 0x8e, 2_000_000)?;
    let before = harness.logs().len();
    let mut response_reads = Vec::new();
    for _ in 0..2 {
        let response = account.client.state(account.id)?;
        assert_response(&response, 200, "invocation row log state")?;
        response_reads.push(require_counters(&response, "invocation row log state")?.rows_read);
    }
    let session = [0x8e; 16];
    assert_response(
        &account.client.post_v2(
            account.id,
            "session",
            &serde_json::json!({"operation":"lease_read","session_ref":session}),
            V2Credential::WorkerToken,
        )?,
        200,
        "invocation row log session read",
    )?;
    test_usage(
        &account,
        serde_json::json!({"op":"session_alarm","session":hex(&session),"arm":true}),
    )?;
    test_usage(
        &account,
        serde_json::json!({"op":"session_alarm","session":hex(&session),"run":true}),
    )?;
    test_usage(&account, serde_json::json!({"op":"account_alarm"}))?;
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(15);
    loop {
        let logs = harness.logs();
        let records: Vec<serde_json::Value> = logs[before..]
            .lines()
            .filter_map(|line| {
                let start = line.find("{\"engram_do_rows\":1")?;
                let end = line.rfind('}')?;
                serde_json::from_str(&line[start..=end]).ok()
            })
            .collect();
        let states: Vec<_> = records
            .iter()
            .filter(|record| {
                record["class"] == "account"
                    && record["kind"] == "fetch"
                    && record["route"] == "state"
            })
            .collect();
        let other_boundaries = [
            ("account", "alarm", None),
            ("session", "alarm", Some("outbox")),
            ("session", "fetch", Some("lease-read")),
        ];
        let other_records: Vec<_> = other_boundaries
            .iter()
            .filter_map(|(class, kind, route)| {
                records.iter().find(|record| {
                    record["class"] == *class
                        && record["kind"] == *kind
                        && route.is_none_or(|route| record["route"] == route)
                })
            })
            .collect();
        if states.len() == 2 && other_records.len() == other_boundaries.len() {
            for (record, response_reads) in states.iter().zip(&response_reads) {
                let reads = record["reads"].as_u64().ok_or("missing SQL reads")?;
                if reads == 0 || reads < *response_reads {
                    return Err(format!(
                        "invocation SQL reads did not include route reads: {record}"
                    ));
                }
                for key in ["writes", "stmts", "kv_ops"] {
                    if record[key].as_u64().unwrap_or(0) == 0 {
                        return Err(format!("invocation {key} was empty: {record}"));
                    }
                }
                assert_equal(
                    record["outcome"].as_str(),
                    Some("complete"),
                    "invocation outcome",
                )?;
            }
            for record in other_records {
                for key in ["reads", "stmts", "kv_ops"] {
                    if record[key].as_u64().unwrap_or(0) == 0 {
                        return Err(format!("{key} missing from invocation boundary: {record}"));
                    }
                }
                if record["kind"] == "alarm"
                    && !matches!(
                        record["outcome"].as_str(),
                        Some("complete" | "continuation" | "retry")
                    )
                {
                    return Err(format!("alarm outcome missing: {record}"));
                }
            }
            return Ok(());
        }
        if states.len() > 2 || std::time::Instant::now() >= deadline {
            return Err(format!(
                "expected two state logs and all four invocation boundaries, got {} state logs and {} other boundaries: {}",
                states.len(), other_records.len(),
                &logs[before..]
            ));
        }
        std::thread::sleep(std::time::Duration::from_millis(25));
    }
}

fn a2a_local_row_proxy_gate_at_scale(harness: &ScenarioMutex<WorkerHarness>) -> Result<(), String> {
    let harness = harness.lock()?;
    let mut account = V2Account::create(&harness, 0x62, 2_000_000)?;
    // A full scan of 257 entries must exceed the 256-read ceiling; 256 entries
    // could let that regression pass. Keep the independent nonce/residual probe.
    populate_v2_entries(&mut account, 257)?;
    let response = account.client.state(account.id)?;
    assert_response(&response, 200, "A2a over-page state")?;
    let counters = require_counters(&response, "A2a over-page state")?;
    if counters.rows_read == 0 || counters.rows_read > 256 {
        return Err(format!(
            "A2a over-page row proxy read {} rows; expected 1..=256",
            counters.rows_read
        ));
    }
    let sampler = account.client.state(account.id)?;
    let sampled = require_counters(&sampler, "A2a sampler")?;
    assert_equal(
        counters.instance_nonce,
        sampled.instance_nonce,
        "A2a sampler instance nonce",
    )?;
    assert_equal(sampled.residual_live_rows, 0, "A2a residual rows")
}

fn v2_publish_and_session_renewal_survive_v3_dispatch(
    harness: &ScenarioMutex<WorkerHarness>,
) -> Result<(), String> {
    let harness = harness.lock()?;
    let mut account = V2Account::create(&harness, 0xf9, 1_000_000)?;
    let session = [0xf9; 16];
    let acquired = account.client.post_v2(
        account.id,
        "session",
        &serde_json::json!({
            "operation":"lease_acquire", "session_ref":session, "acquire_id":session,
            "holder":account.pseudonym, "expires_at":now_ms()+60_000, "force":false,
        }),
        V2Credential::WorkerToken,
    )?;
    assert_response(&acquired, 200, "legacy session acquire")?;
    let term = acquired.json()?["term"]
        .as_u64()
        .ok_or("lease term missing")?;
    let renewed = account.client.post_v2(
        account.id,
        "session",
        &serde_json::json!({
            "operation":"lease_renew", "session_ref":session,
            "holder":account.pseudonym, "term":term, "expires_at":now_ms()+60_000,
        }),
        V2Credential::WorkerToken,
    )?;
    assert_response(&renewed, 200, "legacy session renewal")?;

    // Use the unchanged legacy client: its JSON reserve envelope is sent as
    // application/octet-stream, so Content-Type cannot select the v3 route.
    account.publish_skipped_generation(1, None)?;
    let generations =
        account
            .client
            .get_v2(account.id, "generations", V2Credential::WorkerToken)?;
    assert_response(&generations, 200, "legacy published generations")
}

fn enumerated_op_coverage_check(_harness: &ScenarioMutex<WorkerHarness>) -> Result<(), String> {
    let expected = BTreeSet::from([
        "lifecycle",
        "roster",
        "restore",
        "auth",
        "session",
        "state",
        "chain",
        "generations",
        "publish",
        "object",
        "purge",
        "wrapper",
        "sync",
        "reclamation",
        "recovery",
        "identity-log",
        "claim",
        "record",
        "stream",
    ]);
    let covered = ROUTE_TRIALS
        .iter()
        .flat_map(|(_, _, families)| families.iter().copied())
        .collect::<BTreeSet<_>>();
    assert_equal(covered, expected, "v2 route-family trial coverage")?;
    let names = ROUTE_TRIALS
        .iter()
        .map(|(name, _, _)| *name)
        .collect::<BTreeSet<_>>();
    assert_equal(
        names.len(),
        ROUTE_TRIALS.len(),
        "route trial names are unique",
    )
}

fn assert_bounded(
    counters: Option<real_worker::ResponseRowCounters>,
    read_max: u64,
    write_max: u64,
    label: &str,
) -> Result<(), String> {
    let counters = counters.ok_or_else(|| format!("{label}: missing row counters"))?;
    if counters.rows_read > read_max || counters.rows_written > write_max {
        return Err(format!(
            "{label}: rows exceeded bound: read={} write={}",
            counters.rows_read, counters.rows_written
        ));
    }
    Ok(())
}

/// Require a status and, for a refusal, the reason the route named in its body.
fn assert_reply(
    response: &real_worker::HttpResponse,
    status: u16,
    body_contains: &str,
    label: &str,
) -> Result<(), String> {
    let body = response.text();
    if response.status != status || !body.contains(body_contains) {
        return Err(format!(
            "{label}: expected HTTP {status} naming {body_contains:?}, got {} {body:?}",
            response.status
        ));
    }
    Ok(())
}

/// A declaration crossing the production 256-record page cap for entries,
/// closure members and support edges travels in pages checked against the
/// counts and commitment Begin carried; nothing stores it whole.
///
/// Each entry page lands once, and a retry of it that differs from what
/// landed is refused as a mismatch without harming the publication. Then a
/// page that is not the fixed slice at its cursor is refused structurally,
/// which aborts the publication: the abort must be committed although the
/// request was refused (the next page is refused for the expired
/// reservation, not re-checked), and the account alarm must then roll the
/// staged generation back and refund the reservation with no client
/// involved.
fn production_sized_declaration_pages_and_an_abort_persists_and_rolls_back(
    harness: &ScenarioMutex<WorkerHarness>,
) -> Result<(), String> {
    // Each record family crosses a 256-record page boundary. 513 entries stage
    // two full entry pages before the abort. With only one page staged, the
    // request after the abort finds no begun publication at all, so it can't
    // show the expired reservation this test checks. Long skipped reasons
    // exercise variable-length framing.
    const MEMBERS: u32 = 257;
    const CAPTURED_ENTRIES: u32 = 256;
    const SKIPPED_ENTRIES: u32 = 257;
    let harness = harness.lock()?;
    let mut account = V2Account::create(&harness, 0x7a, 1_000_000)?;
    let pub_id = [0x7b; 16];
    let manifest_id = [0x7c; 16];
    let manifest = object_wire(account.id, manifest_id, 0x7d, ObjectType::Manifest);
    let claims = vec![claim_for(manifest_id, ObjectType::Manifest, &manifest)];
    let receipt =
        account.reserve_and_claim(pub_id, now_ms().saturating_add(600_000), claims.clone())?;
    let stored = account.client.put_object(
        &real_worker::hex(&manifest_id),
        &manifest,
        Some((&receipt, &claims)),
    )?;
    assert_response(&stored, 200, "production-sized manifest PUT")?;
    let charged = account.client.state(account.id)?.json()?["used_bytes"].as_u64();
    if charged.unwrap_or(0) == 0 {
        return Err(format!(
            "the reservation must charge quota, used_bytes={charged:?}"
        ));
    }

    let id_with = |tag: u8, index: u32| {
        let mut id = [tag; 16];
        id[..4].copy_from_slice(&index.to_be_bytes());
        id
    };
    let skipped = (0..SKIPPED_ENTRIES).map(|index| PublicationEntry {
        entry_pseudonym: id_with(0x5e, index),
        disposition: PublicationDisposition::Skipped(format!("{index:04} {}", "s".repeat(700))),
        object_count: 0,
    });
    let captured = (0..CAPTURED_ENTRIES).map(|index| PublicationEntry {
        entry_pseudonym: id_with(0xce, index),
        disposition: PublicationDisposition::Captured,
        object_count: u64::from(MEMBERS / CAPTURED_ENTRIES)
            + u64::from(index < MEMBERS % CAPTURED_ENTRIES),
    });
    let mut declaration = PublicationDeclaration {
        entries: skipped.chain(captured).collect(),
        closure: (0..MEMBERS)
            .map(|index| PublishClaim {
                object_id: id_with(0x0b, index),
                object_type: ObjectType::Chunk as u8,
                wire_len: 4_096 + u64::from(index),
                wire_b3: *blake3::hash(&index.to_be_bytes()).as_bytes(),
            })
            .collect(),
        support: (0..MEMBERS)
            .map(|index| PublicationSupport {
                entry_pseudonym: id_with(0xce, index % CAPTURED_ENTRIES),
                object_id: id_with(0x0b, index),
            })
            .collect(),
    };
    declaration.normalize();
    declaration.validate().map_err(str::to_owned)?;

    let head_hash = [0x7e; 32];
    let begun = account.publish(
        &PublishRequest::head_cas_begin(
            &declaration,
            pub_id,
            account.pseudonym,
            1,
            manifest_id,
            None,
            head_hash,
        )
        .map_err(str::to_owned)?,
    )?;
    assert_reply(&begun, 200, "", "production-sized head CAS begin")?;

    // Entry pages only: object pages would need every named object uploaded.
    let mut cursor = 0u64;
    while cursor + 256 <= declaration.entries.len() as u64 {
        let genuine = declaration.page(cursor).map_err(str::to_owned)?;
        let page_len = genuine.len() as u64;
        let mut altered = genuine.clone();
        match altered.last_mut() {
            Some(engram_core::client_ops::PublicationRecord::Entry(entry)) => {
                entry.object_count += 1
            }
            other => return Err(format!("expected an entry record, got {other:?}")),
        }
        let paged = account.publish(&PublishRequest::HeadCasPage {
            pub_id,
            cursor,
            records: genuine,
        })?;
        assert_reply(
            &paged,
            200,
            "",
            &format!("genuine entry page at cursor {cursor}"),
        )?;
        let refused = account.publish(&PublishRequest::HeadCasPage {
            pub_id,
            cursor,
            records: altered,
        })?;
        assert_reply(
            &refused,
            409,
            "publication_page_mismatch",
            &format!("altered retry of the entry page at cursor {cursor}"),
        )?;
        cursor += page_len;
    }

    // Commit sees staging stopped short, and leaves the publication resumable.
    let commit = account.publish(&PublishRequest::HeadCasCommit {
        pub_id,
        device: account.pseudonym,
        rank: 1,
        manifest_id,
        head_hash,
    })?;
    assert_reply(
        &commit,
        409,
        "publication_incomplete",
        "commit of a partially staged declaration",
    )?;

    // A page one record short of its fixed slice is structural: refused, and
    // the publication aborted in the same committed transaction.
    let mut short = declaration.page(cursor).map_err(str::to_owned)?;
    short.pop();
    let refused = account.publish(&PublishRequest::HeadCasPage {
        pub_id,
        cursor,
        records: short,
    })?;
    assert_reply(
        &refused,
        400,
        "publication_page_framing",
        "a page that is not the fixed slice",
    )?;
    let after_abort = account.publish(&PublishRequest::HeadCasPage {
        pub_id,
        cursor,
        records: declaration.page(cursor).map_err(str::to_owned)?,
    })?;
    assert_reply(
        &after_abort,
        409,
        "reservation_expired",
        "the genuine page after the abort (the abort must have been committed)",
    )?;
    for _ in 0..200 {
        if account.client.state(account.id)?.json()?["used_bytes"].as_u64() == Some(0) {
            return Ok(());
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    Err("the aborted publication was not rolled back and refunded by the alarm".into())
}

fn assert_status(actual: u16, expected: u16, label: &str) -> Result<(), String> {
    if actual == expected {
        Ok(())
    } else {
        Err(format!("{label}: expected HTTP {expected}, got {actual}"))
    }
}

fn assert_equal<T: std::fmt::Debug + PartialEq>(
    actual: T,
    expected: T,
    label: &str,
) -> Result<(), String> {
    if actual == expected {
        Ok(())
    } else {
        Err(format!("{label}: expected {expected:?}, got {actual:?}"))
    }
}

fn reserve_abandon_alarm_refunds_without_head_cas(
    harness: &ScenarioMutex<WorkerHarness>,
) -> Result<(), String> {
    let mut harness = harness.lock()?;
    let mut account = V2Account::create(&harness, 0x48, 1_000_000)?;
    for backfill in [false, true] {
        let pub_id = [if backfill { 0x49 } else { 0x4a }; 16];
        let response = account.publish(&PublishRequest::Reserve {
            pub_id,
            bytes: 1234,
            expires_at: now_ms() + if backfill { 600_000 } else { 3000 },
        })?;
        assert_response(&response, 200, "reserve without HeadCas")?;
        assert_equal(
            account.client.state(account.id)?.json()?["used_bytes"].as_u64(),
            Some(1234),
            "reservation charges quota",
        )?;
        if backfill {
            harness.with_worker_stopped(|persist_dir| {
                let (connection, _) = real_worker::open_account_do(persist_dir, account.id)?;
                connection
                    .execute("DELETE FROM v2_tasks WHERE kind=14", [])
                    .map_err(|e| e.to_string())?;
                connection
                    .execute(
                        "UPDATE v2_reservations SET expires_at=0 WHERE pub_id=?",
                        rusqlite::params![pub_id.to_vec()],
                    )
                    .map_err(|e| e.to_string())?;
                Ok(())
            })?;
        }
        let mut refunded = false;
        for _ in 0..120 {
            if account.client.state(account.id)?.json()?["used_bytes"].as_u64() == Some(0) {
                refunded = true;
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        if !refunded {
            return Err(format!(
                "abandoned reservation remains charged (backfill={backfill})"
            ));
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Reclamation scheduler trials (CLOUD_PLANE_V2_RECLAMATION.md §7.3-7.4).
//
// The account Durable Object's alarm must take a generation that falls outside
// the retention registers, and an abandoned upload, all the way to "R2 object
// gone, row Deleted" with no client involved. The grace window
// (`RECLAMATION_GRACE_MS`) is measured on the server clock, which the runtime
// cannot fake, so the trials advance the
// account's stored clock with `age_account_clock` and then let the real alarm
// run.

/// One grace window plus a day: after `age_account_clock` moves the account's
/// clock forward by this much, every grace window opened before the move has
/// closed.
const PAST_GRACE_MS: u64 =
    engram_core::cloud::reclamation::RECLAMATION_GRACE_MS + 24 * 60 * 60 * 1000;

fn shorter_grace_reconciles_the_cold_account_alarm_before_selecting_work(
    harness: &ScenarioMutex<WorkerHarness>,
) -> Result<(), String> {
    let mut harness = harness.lock()?;
    let account = V2Account::create(&harness, 0x92, 10_000_000)?;
    let object = [0x92u8; 16];
    let day = 24 * HOUR_MS;
    let new_due = now_ms() + 60_000;
    let since = new_due - 7 * day;
    harness.with_worker_stopped(|persist| {
        let (db, _) = real_worker::open_account_do(persist, account.id)?;
        db.execute(
            "INSERT INTO v2_objects(object_id,object_type,state,wire_len,wire_b3,upload_seq,refcount,unreferenced_since) VALUES (?1,1,1,1,zeroblob(32),0,0,?2)",
            rusqlite::params![object.to_vec(), since],
        ).map_err(|e| e.to_string())?;
        db.execute("INSERT OR REPLACE INTO v2_tasks(kind,task_key,cursor,deadline) VALUES (6,'',NULL,?1)", [since + 21 * day]).map_err(|e| e.to_string())?;
        // Existing accounts acquire the narrower deadline index lazily, too.
        db.execute("DROP INDEX IF EXISTS v2_objects_reclamation_due", []).map_err(|e| e.to_string())?;
        Ok(())
    })?;
    // A request may prepare compatibility alarms before the first alarm runs.
    assert_response(
        &account.client.state(account.id)?,
        200,
        "request before first alarm",
    )?;
    let alarm = test_usage(&account, serde_json::json!({"op":"account_alarm"}))?;
    assert_equal(
        alarm["armed"].as_bool(),
        Some(true),
        "cold alarm remains armed",
    )?;
    if alarm["deadline"]
        .as_u64()
        .is_none_or(|deadline| deadline > new_due + 1000)
    {
        return Err(format!(
            "account alarm was not pulled to the new earliest deadline: {alarm}"
        ));
    }
    let rows = harness.account_rows(account.id, &format!("SELECT deadline,(SELECT state FROM v2_objects WHERE object_id=x'{}') FROM v2_tasks WHERE kind=6 AND task_key=''", hex(&object)))?;
    assert_equal(
        rows,
        vec![vec![Some(new_due.to_string()), Some("1".into())]],
        "cold alarm must pull the task to the current grace without claiming early",
    )?;

    // Model the first alarm after deployment arriving at the shorter grace
    // end, while the stored schedule still belongs to the 21-day deployment.
    let due_since = now_ms() - 7 * day - 1;
    harness.with_worker_stopped(|persist| {
        let (db, _) = real_worker::open_account_do(persist, account.id)?;
        db.execute(
            "UPDATE v2_objects SET unreferenced_since=?1 WHERE object_id=?2",
            rusqlite::params![due_since, object.to_vec()],
        )
        .map_err(|e| e.to_string())?;
        db.execute(
            "UPDATE v2_tasks SET deadline=?1 WHERE kind=6 AND task_key=''",
            [due_since + 21 * day],
        )
        .map_err(|e| e.to_string())?;
        Ok(())
    })?;
    test_usage(&account, serde_json::json!({"op":"account_alarm"}))?;
    let rows = harness.account_rows(
        account.id,
        &format!(
            "SELECT state FROM v2_objects WHERE object_id=x'{}'",
            hex(&object)
        ),
    )?;
    if rows != vec![vec![Some("2".into())]] && rows != vec![vec![Some("4".into())]] {
        return Err(format!("one cold alarm must claim an object due under the current grace, before the old deadline: {rows:?}"));
    }
    Ok(())
}

struct GenObject {
    id: [u8; 16],
    wire: Vec<u8>,
}

fn gen_object(account: [u8; 16], marker: u8, index: u8) -> GenObject {
    let mut id = [marker; 16];
    id[1] = index;
    id[15] = 0xc0;
    GenObject {
        id,
        wire: object_wire(account, id, marker ^ index, ObjectType::Chunk),
    }
}

type RosterEntry<'a> = ([u8; 16], PublicationDisposition, Vec<&'a GenObject>);

impl V2Account {
    /// Publish and commit one generation whose roster is `entries`. A chunk
    /// the account already holds Live is claimed as a reuse and not uploaded
    /// again, exactly as the module does for unchanged content.
    fn publish_roster_generation(
        &mut self,
        rank: u64,
        expected_manifest_id: Option<[u8; 16]>,
        marker: u8,
        entries: &[RosterEntry<'_>],
    ) -> Result<GenObject, String> {
        let mut pub_id = [marker; 16];
        pub_id[1] = 0xbb;
        let mut manifest_id = [marker; 16];
        manifest_id[1] = 0xaa;
        let manifest = GenObject {
            id: manifest_id,
            wire: object_wire(self.id, manifest_id, marker, ObjectType::Manifest),
        };
        let mut closure: Vec<&GenObject> = Vec::new();
        for (_, _, objects) in entries {
            for object in objects {
                if !closure.iter().any(|known| known.id == object.id) {
                    closure.push(object);
                }
            }
        }
        let mut claims = vec![claim_for(manifest.id, ObjectType::Manifest, &manifest.wire)];
        claims.extend(
            closure
                .iter()
                .map(|object| claim_for(object.id, ObjectType::Chunk, &object.wire)),
        );
        let reserve = self.publish(&PublishRequest::Reserve {
            pub_id,
            bytes: claims.iter().map(|claim| claim.wire_len).sum(),
            expires_at: now_ms().saturating_add(600_000),
        })?;
        assert_response(&reserve, 200, "roster generation reserve")?;
        let claimed = self.publish(&PublishRequest::ClaimBatch {
            batch_seq: 0,
            pub_id,
            claims: claims.clone(),
        })?;
        assert_response(&claimed, 200, "roster generation claim")?;
        let (classifications, receipt) =
            match serde_json::from_slice::<PublishRouteReply>(&claimed.body)
                .map_err(|error| format!("decode roster claim reply: {error}"))?
            {
                PublishRouteReply::Claimed {
                    classifications,
                    claim_receipt,
                } => (classifications, claim_receipt),
                other => return Err(format!("unexpected roster claim reply: {other:?}")),
            };
        let mut wires: Vec<(&[u8; 16], &[u8])> = vec![(&manifest.id, &manifest.wire)];
        wires.extend(
            closure
                .iter()
                .map(|object| (&object.id, object.wire.as_slice())),
        );
        for classification in classifications.iter().filter(|item| item.upload) {
            let (id, wire) = wires
                .iter()
                .find(|(id, _)| **id == classification.object_id)
                .ok_or("claim reply named an object that was not claimed")?;
            let stored =
                self.client
                    .put_object(&real_worker::hex(*id), wire, Some((&receipt, &claims)))?;
            assert_response(&stored, 200, "roster generation PUT")?;
        }
        let mut declaration = PublicationDeclaration {
            entries: entries
                .iter()
                .map(|(entry, disposition, objects)| PublicationEntry {
                    entry_pseudonym: *entry,
                    disposition: disposition.clone(),
                    object_count: objects.len() as u64,
                })
                .collect(),
            closure: closure
                .iter()
                .map(|object| claim_for(object.id, ObjectType::Chunk, &object.wire))
                .collect(),
            support: entries
                .iter()
                .flat_map(|(entry, _, objects)| {
                    objects.iter().map(move |object| PublicationSupport {
                        entry_pseudonym: *entry,
                        object_id: object.id,
                    })
                })
                .collect(),
        };
        // Pages must carry records in canonical order, as the module sends them.
        declaration.normalize();
        let head_hash = [marker.wrapping_add(0x40); 32];
        let begun = self.publish(
            &PublishRequest::head_cas_begin(
                &declaration,
                pub_id,
                self.pseudonym,
                rank,
                manifest_id,
                expected_manifest_id,
                head_hash,
            )
            .unwrap(),
        )?;
        assert_response(&begun, 200, "roster generation begin")?;
        let mut cursor = 0u64;
        while cursor < declaration.len() as u64 {
            let records = declaration.page(cursor).map_err(str::to_owned)?;
            let page_len = records.len() as u64;
            let paged = self.publish(&PublishRequest::HeadCasPage {
                pub_id,
                cursor,
                records,
            })?;
            assert_response(&paged, 200, "roster generation page")?;
            cursor = cursor.saturating_add(page_len);
        }
        let committed = self.publish(&PublishRequest::HeadCasCommit {
            pub_id,
            device: self.pseudonym,
            rank,
            manifest_id,
            head_hash,
        })?;
        assert_response(&committed, 200, "roster generation commit")?;
        Ok(manifest)
    }

    fn set_retention(&mut self, keep_generations: u64) -> Result<(), String> {
        let set = self.lifecycle_act(engram_core::control::LifecycleAct::RetentionPolicySet {
            keep_generations,
            keep_days: None,
        })?;
        assert_response(
            &set,
            200,
            "device-signed retention policy set under the account JWT",
        )
    }

    fn used_bytes(&self) -> Result<u64, String> {
        self.client.state(self.id)?.json()?["used_bytes"]
            .as_u64()
            .ok_or_else(|| "state carries no used_bytes".to_string())
    }

    /// `Some(bytes)` when R2 still holds the object, `None` when it is gone.
    fn r2_object(&self, id: &[u8; 16]) -> Result<Option<Vec<u8>>, String> {
        let response = self.client.get_object(&real_worker::hex(id))?;
        match response.status {
            200 => Ok(Some(response.body)),
            404 => Ok(None),
            other => Err(format!("object GET returned HTTP {other}")),
        }
    }
}

fn pinned_object_get(
    harness: &WorkerHarness,
    account: &V2Account,
    object_id: &[u8; 16],
    pin: &[u8; 16],
) -> Result<real_worker::HttpResponse, String> {
    let http = real_worker::local_http_client()
        .build()
        .map_err(|e| e.to_string())?;
    send_http(
        http.get(format!("{}/o/{}", harness.base_url(), hex(object_id)))
            .bearer_auth(account.client.account_jwt())
            .header("x-engram-restore-pin", hex(pin)),
    )
}

/// Poll until `done` holds. Account alarms do the work; these requests only
/// observe it. An edge-only object GET does not wake the account's alarms.
fn wait_for(
    account: &V2Account,
    label: &str,
    mut done: impl FnMut(&V2Account) -> Result<bool, String>,
) -> Result<(), String> {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(90);
    while std::time::Instant::now() < deadline {
        if done(account)? {
            return Ok(());
        }
        std::thread::sleep(std::time::Duration::from_millis(200));
    }
    let state = account.client.state(account.id)?.text();
    Err(format!("timed out waiting for {label}; state: {state}"))
}

/// The demotion walk the retention policy armed has finished: its task is
/// parked a period ahead with no cursor.
fn demotion_walk_finished(account: &V2Account) -> Result<bool, String> {
    let state = account.client.state(account.id)?.json()?;
    let task = &state["reclamation_tasks"]["Demotion"];
    Ok(task["cursor"].is_null()
        && task["deadline"]
            .as_u64()
            .is_some_and(|deadline| deadline > now_ms().saturating_add(60 * 60 * 1000)))
}

fn retention_scheduler_retires_generations_and_deletes_unshared_objects(
    harness: &ScenarioMutex<WorkerHarness>,
) -> Result<(), String> {
    let mut harness = harness.lock()?;
    let mut account = V2Account::create(&harness, 0x81, 10_000_000)?;
    let entry = [0x81; 16];
    let shared = gen_object(account.id, 0x81, 1);
    let only_first = gen_object(account.id, 0x81, 2);
    let only_second = gen_object(account.id, 0x81, 3);
    let only_third = gen_object(account.id, 0x81, 4);
    let captured = PublicationDisposition::Captured;
    let first = account.publish_roster_generation(
        1,
        None,
        0x91,
        &[(entry, captured.clone(), vec![&shared, &only_first])],
    )?;
    let second = account.publish_roster_generation(
        2,
        Some(first.id),
        0x92,
        &[(entry, captured.clone(), vec![&shared, &only_second])],
    )?;
    let third = account.publish_roster_generation(
        3,
        Some(second.id),
        0x93,
        &[(entry, captured, vec![&shared, &only_third])],
    )?;
    let before = account.used_bytes()?;
    let reclaimed = [&only_first, &only_second, &first, &second]
        .iter()
        .map(|object| object.wire.len() as u64)
        .sum::<u64>();

    account.set_retention(1)?;
    wait_for(&account, "the demotion walk", demotion_walk_finished)?;
    // Demotion only quarantines: nothing may be deleted inside the grace window.
    for object in [&only_first, &only_second, &first, &second] {
        if account.r2_object(&object.id)?.is_none() {
            return Err("an object was deleted inside the grace window".into());
        }
    }
    assert_equal(account.used_bytes()?, before, "used_bytes during grace")?;

    // Past grace: entries retire, their unshared chunks are claimed and deleted,
    // then the two generations are deleted and hand their manifests over.
    harness.age_account_clock_and_wake(account.id, PAST_GRACE_MS)?;
    wait_for(&account, "the retired chunks to leave R2", |account| {
        Ok(account.r2_object(&only_first.id)?.is_none()
            && account.r2_object(&only_second.id)?.is_none())
    })?;
    wait_for(
        &account,
        "the retired generations to be deleted",
        |account| {
            let state = account.client.state(account.id)?.json()?;
            // Two confirmed chunk deletes, and exactly the two manifests pending.
            Ok(
                state["object_states"]["Deleted"]["objects"].as_u64() == Some(2)
                    && state["object_states"]["DeletePending"]["objects"].as_u64() == Some(2),
            )
        },
    )?;
    // The manifests are unreferenced from generation deletion on: one more
    // grace window and they go too.
    harness.age_account_clock_and_wake(account.id, PAST_GRACE_MS)?;
    wait_for(&account, "the retired manifests to leave R2", |account| {
        Ok(account.r2_object(&first.id)?.is_none() && account.r2_object(&second.id)?.is_none())
    })?;
    wait_for(
        &account,
        "the manifest deletes to be confirmed",
        |account| {
            let state = account.client.state(account.id)?.json()?;
            Ok(state["object_states"]["Deleted"]["objects"].as_u64() == Some(4))
        },
    )?;

    assert_equal(
        account.used_bytes()?,
        before - reclaimed,
        "used_bytes drops by exactly the deleted bytes",
    )?;
    // The newest generation reads back byte-identical, shared chunk included.
    for object in [&shared, &only_third, &third] {
        assert_equal(
            account.r2_object(&object.id)?,
            Some(object.wire.clone()),
            "newest generation object bytes",
        )?;
    }
    // One read of the rows (each read stops and restarts the runtime).
    let rows = harness.account_rows(
        account.id,
        "SELECT (SELECT group_concat(lower(hex(object_id)) || ':' || state) FROM v2_objects), \
                (SELECT group_concat(rank) FROM v2_generations), \
                (SELECT COUNT(*) FROM v2_support WHERE rank<3) + (SELECT COUNT(*) FROM v2_entry_support WHERE rank<3) \
                  + (SELECT COUNT(*) FROM v2_generation_entries WHERE rank<3) + (SELECT COUNT(*) FROM v2_deletes), \
                (SELECT COUNT(*) FROM v2_retired)",
    )?;
    let row = rows.first().ok_or("row summary query returned nothing")?;
    let column = |index: usize| row.get(index).cloned().flatten().unwrap_or_default();
    let states = column(0)
        .split(',')
        .filter_map(|pair| pair.split_once(':'))
        .map(|(id, state)| (id.to_owned(), state.to_owned()))
        .collect::<BTreeMap<_, _>>();
    for (object, expected) in [
        (&only_first, "4"),
        (&only_second, "4"),
        (&first, "4"),
        (&second, "4"),
        (&shared, "1"),
        (&only_third, "1"),
        (&third, "1"),
    ] {
        assert_equal(
            states
                .get(&real_worker::hex(&object.id))
                .map(String::as_str),
            Some(expected),
            "object row state (1 Live, 4 Deleted)",
        )?;
    }
    assert_equal(
        column(1),
        "3".to_string(),
        "only the newest generation row remains",
    )?;
    assert_equal(
        column(2),
        "0".to_string(),
        "support, membership, entry and delete-claim rows of the old generations",
    )?;
    assert_equal(
        column(3),
        "4".to_string(),
        "retired-id evidence for every deleted object",
    )
}

fn abandoned_publication_uploads_are_deleted_and_not_charged(
    harness: &ScenarioMutex<WorkerHarness>,
) -> Result<(), String> {
    let mut harness = harness.lock()?;
    let mut account = V2Account::create(&harness, 0x82, 1_000_000)?;
    let upload = gen_object(account.id, 0x82, 1);
    let claims = vec![claim_for(upload.id, ObjectType::Chunk, &upload.wire)];
    // The edge refuses a PUT that could still be writing when the claim
    // expires (edge upload window, 180 s), so the reservation outlives it.
    let receipt =
        account.reserve_and_claim([0x82; 16], now_ms().saturating_add(600_000), claims.clone())?;
    let stored = account.client.put_object(
        &real_worker::hex(&upload.id),
        &upload.wire,
        Some((&receipt, &claims)),
    )?;
    assert_response(&stored, 200, "abandoned upload PUT")?;
    assert_equal(
        account.used_bytes()?,
        upload.wire.len() as u64,
        "reservation charge",
    )?;
    // Let the reservation lapse unfinished; the existing reservation sweep
    // refunds the abandoned upload at expiry.
    harness.age_account_clock_and_wake(account.id, 700_000)?;
    wait_for(&account, "the reservation refund", |account| {
        let state = account.client.state(account.id)?.json()?;
        Ok(state["used_bytes"].as_u64() == Some(0)
            && state["refunded_uploads"]["objects"].as_u64() == Some(1))
    })?;
    if account.r2_object(&upload.id)?.is_none() {
        return Err("the upload left R2 before its grace window closed".into());
    }
    // A device cannot skip the grace window by sending its own clock: the
    // route decides on the Durable Object's time.
    let early = account.client.post_v2(
        account.id,
        "reclamation",
        &serde_json::json!({
            "operation": "delete_claim",
            "object_id": upload.id,
            "now_ms": now_ms().saturating_add(2 * PAST_GRACE_MS),
        }),
        V2Credential::WorkerToken,
    )?;
    assert_response(&early, 409, "delete claim inside grace")?;
    assert_equal(
        early.json()?["code"].as_str().map(str::to_owned),
        Some("delete_grace_not_elapsed".to_owned()),
        "a caller-supplied clock does not open the grace window",
    )?;

    harness.age_account_clock_and_wake(account.id, PAST_GRACE_MS)?;
    wait_for(&account, "the abandoned upload to leave R2", |account| {
        Ok(account.r2_object(&upload.id)?.is_none())
    })?;
    wait_for(&account, "the delete to be confirmed", |account| {
        let state = account.client.state(account.id)?.json()?;
        Ok(state["object_states"]["Deleted"]["objects"].as_u64() == Some(1))
    })?;
    let state = account.client.state(account.id)?.json()?;
    assert_equal(
        state["used_bytes"].as_u64(),
        Some(0),
        "a refunded upload is not subtracted a second time",
    )?;
    assert_equal(
        state["refunded_uploads"]["objects"].as_u64(),
        Some(0),
        "refund marker cleared at delete-confirm",
    )
}

/// A session tail that was claimed and uploaded but never named by a token
/// head lapses with its claim: the account alarm's expiry sweep makes it
/// `DeletePending`, and the alarms that follow delete it from R2 and charge
/// its bytes off with no further clock advance, because core `claim_delete`
/// waives the grace window for an abandoned session claim. A `Live` object
/// that lost its last reference inside the same window still waits out its
/// full grace.
fn abandoned_session_tail_is_deleted_without_waiting_for_grace(
    harness: &ScenarioMutex<WorkerHarness>,
) -> Result<(), String> {
    let mut harness = harness.lock()?;
    let mut account = V2Account::create(&harness, 0x87, 10_000_000)?;
    // The Live object inside grace: generation 1 supports it alone, and
    // retention keeping one generation demotes generation 1, which drops its
    // last reference and stamps `unreferenced_since`.
    let entry = [0x87; 16];
    let in_grace = gen_object(account.id, 0x87, 1);
    let kept = gen_object(account.id, 0x87, 2);
    let captured = PublicationDisposition::Captured;
    let first = account.publish_roster_generation(
        1,
        None,
        0x97,
        &[(entry, captured.clone(), vec![&in_grace])],
    )?;
    account.publish_roster_generation(
        2,
        Some(first.id),
        0x98,
        &[(entry, captured, vec![&kept])],
    )?;
    account.set_retention(1)?;
    wait_for(&account, "the demotion walk", demotion_walk_finished)?;

    // The session tail: claimed for ten minutes, as the module's writer
    // does, and uploaded under the receipt, but never named by a head.
    let before_tail = account.used_bytes()?;
    let tail_id = [0x8a; 16];
    let wire = object_wire(account.id, tail_id, 0x8a, ObjectType::Slab);
    let tail = claim_for(tail_id, ObjectType::Slab, &wire);
    let claimed = account.client.post_v2(account.id, "session", &session_claim_request(serde_json::json!({ "operation": "session_claim_batch", "claim": {
        "object_id": tail_id, "object_type": tail.object_type, "state": "Claimed",
        "wire_len": tail.wire_len, "wire_b3": tail.wire_b3, "upload_seq": 1, "refcount": 0,
        "unreferenced_since": null, "claim_expiry": now_ms() + 10 * 60 * 1000,
        "session_provenance": {"session_ref": ([0x8b; 16]), "claim_seq": 1, "first_seq": 1, "last_seq": 1, "account_generation": 1, "key_epoch": 0}
    } })), V2Credential::WorkerToken)?;
    assert_response(&claimed, 200, "session tail claim")?;
    let receipt: ClaimReceipt = serde_json::from_value(claimed.json()?["claim_receipt"].clone())
        .map_err(|error| error.to_string())?;
    assert_response(
        &account.client.put_object_with_domain(
            &real_worker::hex(&tail_id),
            &wire,
            Some((&receipt, std::slice::from_ref(&tail))),
            Some("session"),
        )?,
        200,
        "session tail PUT",
    )?;
    assert_equal(
        account.used_bytes()?,
        before_tail + tail.wire_len,
        "the claim charges the tail",
    )?;

    // Past the claim expiry and the edge upload window behind it, but nowhere
    // near the seven-day grace.
    harness.age_account_clock_and_wake(account.id, 20 * 60 * 1000)?;
    wait_for(&account, "the lapsed tail to leave R2", |account| {
        Ok(account.r2_object(&tail_id)?.is_none())
    })?;
    wait_for(&account, "the tail delete to be confirmed", |account| {
        Ok(account.used_bytes()? == before_tail)
    })?;
    assert_equal(
        account.r2_object(&in_grace.id)?,
        Some(in_grace.wire.clone()),
        "an object inside its grace window stays in R2",
    )?;
    let rows = harness.account_rows(
        account.id,
        &format!(
            "SELECT o.state,o.refcount,o.unreferenced_since IS NOT NULL,(SELECT COUNT(*) FROM v2_deletes d WHERE d.object_id=o.object_id) FROM v2_objects o WHERE o.object_id IN (x'{}',x'{}') ORDER BY o.object_id",
            hex(&in_grace.id),
            hex(&tail_id)
        ),
    )?;
    let row = |cells: [&str; 4]| cells.map(|cell| Some(cell.to_owned())).to_vec();
    assert_equal(
        rows,
        vec![row(["1", "0", "1", "0"]), row(["4", "0", "1", "0"])],
        "the in-grace object is Live, unreferenced and unclaimed; the tail is Deleted",
    )
}

fn pinned_generation_and_last_entry_copy_survive_retention(
    harness: &ScenarioMutex<WorkerHarness>,
) -> Result<(), String> {
    let mut harness = harness.lock()?;
    let mut account = V2Account::create(&harness, 0x83, 10_000_000)?;
    let stopped_entry = [0x83; 16];
    let mut kept_entry = [0x83; 16];
    kept_entry[1] = 0x01;
    let last_copy = gen_object(account.id, 0x83, 1);
    let first_kept = gen_object(account.id, 0x83, 2);
    let second_kept = gen_object(account.id, 0x83, 3);
    let third_kept = gen_object(account.id, 0x83, 4);
    let captured = PublicationDisposition::Captured;
    let stopped = PublicationDisposition::Excluded("module removed".into());
    let first = account.publish_roster_generation(
        1,
        None,
        0xa1,
        &[
            (stopped_entry, captured.clone(), vec![&last_copy]),
            (kept_entry, captured.clone(), vec![&first_kept]),
        ],
    )?;
    let second = account.publish_roster_generation(
        2,
        Some(first.id),
        0xa2,
        &[
            (stopped_entry, stopped.clone(), vec![]),
            (kept_entry, captured.clone(), vec![&second_kept]),
        ],
    )?;
    account.publish_roster_generation(
        3,
        Some(second.id),
        0xa3,
        &[
            (stopped_entry, stopped, vec![]),
            (kept_entry, captured, vec![&third_kept]),
        ],
    )?;
    let pin_id = [0x83u8; 16];
    let pinned = account.client.post_v2(
        account.id,
        "restore",
        &serde_json::json!({
            "operation": "pin_set",
            "pin_id": pin_id,
            "device": account.pseudonym,
            "rank": 2,
            "expires_at": now_ms().saturating_add(23 * HOUR_MS),
        }),
        V2Credential::WorkerToken,
    )?;
    assert_response(&pinned, 200, "restore pin on generation 2")?;

    account.set_retention(1)?;
    wait_for(&account, "the demotion walk", demotion_walk_finished)?;
    age_reclamation_grace(&mut harness, &account, None)?;
    wait_for(
        &account,
        "generation 1's unfloored chunk to leave R2",
        |account| Ok(account.r2_object(&first_kept.id)?.is_none()),
    )?;
    // Let the rest of the chain (generation deletion) have its turn.
    wait_for(&account, "the scheduler to go idle", |account| {
        let state = account.client.state(account.id)?.json()?;
        let tasks = &state["reclamation_tasks"];
        Ok(["DeleteClaim", "DeleteExecute", "GenerationGc"]
            .iter()
            .all(|kind| {
                tasks[*kind]["deadline"]
                    .as_u64()
                    .is_none_or(|deadline| deadline > now_ms())
            }))
    })?;
    // The last copy of the entry the device stopped capturing is kept, so
    // generation 1 itself (and its manifest) survives too.
    for (object, label) in [
        (&last_copy, "the last copy of a stopped entry"),
        (&first, "generation 1's manifest, held by that floor"),
        (&second_kept, "a pinned generation's chunk"),
        (&second, "a pinned generation's manifest"),
    ] {
        if account.r2_object(&object.id)?.is_none() {
            return Err(format!("{label} was deleted"));
        }
    }
    // Releasing the pin lets retention take generation 2 on later walks. The
    // release changes no entry state, so the rows read in the same runtime
    // stop as the next clock advance still show what the pin and floor kept.
    let released = account.client.post_v2(
        account.id,
        "restore",
        &serde_json::json!({"operation": "pin_release", "pin_id": pin_id}),
        V2Credential::WorkerToken,
    )?;
    assert_response(&released, 200, "restore pin release")?;
    let entry_states = harness.read_then_age_account_clock(
        account.id,
        "SELECT rank, lower(hex(entry_pseudonym)), entry_state FROM v2_generation_entries ORDER BY rank, entry_pseudonym",
        PAST_GRACE_MS,
    )?;
    let stopped_hex = real_worker::hex(&stopped_entry);
    let kept_hex = real_worker::hex(&kept_entry);
    let expect = |rank: &str, entry: &str, state: &str| {
        vec![
            Some(rank.to_string()),
            Some(entry.to_string()),
            Some(state.to_string()),
        ]
    };
    assert_equal(
        entry_states,
        vec![
            expect("1", &kept_hex, "4"),
            expect("1", &stopped_hex, "0"),
            expect("2", &kept_hex, "0"),
            expect("2", &stopped_hex, "0"),
            expect("3", &kept_hex, "0"),
            expect("3", &stopped_hex, "0"),
        ],
        "entry states (0 Retained, 4 Retired): floor and pin hold",
    )?;
    wait_for(
        &account,
        "the demotion walk after the release",
        demotion_walk_finished,
    )?;
    harness.age_account_clock_and_wake(account.id, PAST_GRACE_MS)?;
    wait_for(
        &account,
        "the formerly pinned chunk to leave R2",
        |account| Ok(account.r2_object(&second_kept.id)?.is_none()),
    )?;
    if account.r2_object(&last_copy.id)?.is_none() {
        return Err("the last copy of the stopped entry was deleted".into());
    }
    if account.r2_object(&third_kept.id)?.is_none() {
        return Err("the newest generation's chunk was deleted".into());
    }
    Ok(())
}

/// A restore pin nobody releases (its machine went away) must not keep its
/// generation's objects forever: once it lapses the alarm removes it, and the
/// object it alone protected is reclaimed under the usual grace rules. Live
/// pins, and a pin renewed before it lapsed, are left alone.
fn lapsed_restore_pin_is_swept_by_the_alarm_and_frees_its_object(
    harness: &ScenarioMutex<WorkerHarness>,
) -> Result<(), String> {
    let mut harness = harness.lock()?;
    let mut account = V2Account::create(&harness, 0x86, 10_000_000)?;
    let entry = [0x86; 16];
    let victim = gen_object(account.id, 0x86, 1);
    let newest = gen_object(account.id, 0x86, 2);
    let captured = PublicationDisposition::Captured;
    let first = account.publish_roster_generation(
        1,
        None,
        0xb1,
        &[(entry, captured.clone(), vec![&victim])],
    )?;
    account.publish_roster_generation(
        2,
        Some(first.id),
        0xb2,
        &[(entry, captured, vec![&newest])],
    )?;
    // Generation 1 leaves retention now, so `victim` is unreferenced from here.
    account.set_retention(1)?;
    wait_for(&account, "the demotion walk", demotion_walk_finished)?;

    let restore = |account: &V2Account, body: serde_json::Value| {
        account
            .client
            .post_v2(account.id, "restore", &body, V2Credential::WorkerToken)
    };
    let start = now_ms();
    let lapsing = [0xa1u8; 16];
    let live = [0xa2u8; 16];
    let renewed = [0xa3u8; 16];
    let lapsing_expiry = start + 60 * 60 * 1000;
    let renewed_expiry = start + 20 * HOUR_MS;
    let live_expiry = start + 23 * HOUR_MS;
    // The lapsing pin covers generation 1, the machine that set it never
    // comes back; the other two cover generation 2 and must survive.
    for (pin_id, rank, expires_at) in [
        (lapsing, 1, lapsing_expiry),
        (live, 2, live_expiry),
        (renewed, 2, lapsing_expiry),
    ] {
        let set = restore(
            &account,
            serde_json::json!({
                "operation": "pin_set",
                "pin_id": pin_id,
                "device": account.pseudonym,
                "rank": rank,
                "expires_at": expires_at,
            }),
        )?;
        assert_response(&set, 200, "restore pin set")?;
    }
    let renew = restore(
        &account,
        serde_json::json!({"operation": "pin_renew", "pin_id": renewed, "expires_at": renewed_expiry}),
    )?;
    assert_response(&renew, 200, "renewing a live pin")?;
    let state = account.client.state(account.id)?.json()?;
    let sweep = &state["reclamation_tasks"]["PinSweep"];
    assert_equal(
        sweep["deadline"].as_u64(),
        Some(lapsing_expiry),
        "setting a pin arms the sweep for its expiry",
    )?;
    assert_equal(
        sweep["expired_unswept"].as_u64(),
        Some(0),
        "no pin has lapsed yet",
    )?;
    // Before the lapse nothing is swept and nothing is reclaimed.
    let pins = harness.account_rows(
        account.id,
        "SELECT lower(hex(pin_id)) FROM v2_pins ORDER BY pin_id",
    )?;
    assert_equal(pins.len(), 3, "every pin stands before its expiry")?;
    if account.r2_object(&victim.id)?.is_none() {
        return Err("the pinned object was deleted before its pin lapsed".into());
    }

    // Age the reclamation grace and expire only the abandoned pin. Ongoing
    // restores keep their independently renewed, bounded deadlines.
    age_reclamation_grace(&mut harness, &account, Some(lapsing))?;
    // Whether or not the sweep has reached it yet, a lapsed pin cannot be
    // renewed back to life: refused as expired, or gone.
    let late = restore(
        &account,
        serde_json::json!({"operation": "pin_renew", "pin_id": lapsing, "expires_at": now_ms() + 60 * 60 * 1000}),
    )?;
    let code = late.json()?["code"].as_str().map(str::to_owned);
    match (late.status, code.as_deref()) {
        (409, Some("pin_expired_renew_refused")) | (404, Some("pin")) => {}
        other => return Err(format!("renewing a lapsed pin answered {other:?}")),
    }
    wait_for(&account, "the lapsed pin's object to leave R2", |account| {
        Ok(account.r2_object(&victim.id)?.is_none())
    })?;
    wait_for(
        &account,
        "the sweep to re-arm for the next pin",
        |account| {
            let state = account.client.state(account.id)?.json()?;
            let sweep = &state["reclamation_tasks"]["PinSweep"];
            Ok(sweep["expired_unswept"].as_u64() == Some(0)
                && sweep["deadline"].as_u64() == Some(renewed_expiry))
        },
    )?;
    let pins = harness.account_rows(
        account.id,
        "SELECT lower(hex(pin_id)) FROM v2_pins ORDER BY pin_id",
    )?;
    assert_equal(
        pins,
        vec![
            vec![Some(real_worker::hex(&live))],
            vec![Some(real_worker::hex(&renewed))],
        ],
        "only the lapsed pin was swept",
    )?;
    if account.r2_object(&newest.id)?.is_none() {
        return Err("the newest generation's chunk was deleted".into());
    }
    Ok(())
}

// ------------------------------------------------------------ usage metering

fn publish_page_heads_are_concurrent_and_counted(
    harness: &ScenarioMutex<WorkerHarness>,
) -> Result<(), String> {
    publish_twenty_uploads(harness, false)
}

fn publish_page_missing_upload_is_refused_and_all_heads_counted(
    harness: &ScenarioMutex<WorkerHarness>,
) -> Result<(), String> {
    publish_twenty_uploads(harness, true)
}

fn publish_twenty_uploads(
    harness: &ScenarioMutex<WorkerHarness>,
    missing_upload: bool,
) -> Result<(), String> {
    let harness = harness.lock()?;
    let mut account = V2Account::create(
        &harness,
        if missing_upload { 0xBA } else { 0xB9 },
        1_000_000,
    )?;
    let pub_id = [0x20; 16];
    let manifest_id = [0x21; 16];
    let manifest = object_wire(account.id, manifest_id, 0x22, ObjectType::Manifest);
    let mut claims = vec![claim_for(manifest_id, ObjectType::Manifest, &manifest)];
    let mut uploads = vec![(manifest_id, manifest)];
    for index in 0..20u8 {
        let id = [0x40 + index; 16];
        let wire = object_wire(account.id, id, index, ObjectType::Chunk);
        claims.push(claim_for(id, ObjectType::Chunk, &wire));
        uploads.push((id, wire));
    }
    let receipt = account.reserve_and_claim(pub_id, now_ms() + 600_000, claims.clone())?;
    for (index, (id, wire)) in uploads.iter().enumerate() {
        // Leave the first closure object absent so verification must still
        // finish and meter the other HEADs after observing a mismatch.
        if missing_upload && index == 1 {
            continue;
        }
        let stored =
            account
                .client
                .put_object(&real_worker::hex(id), wire, Some((&receipt, &claims)))?;
        assert_response(&stored, 200, "concurrent page PUT")?;
    }
    let mut declaration = PublicationDeclaration {
        entries: vec![PublicationEntry {
            entry_pseudonym: account.pseudonym,
            disposition: PublicationDisposition::Captured,
            object_count: 20,
        }],
        closure: claims[1..].to_vec(),
        support: claims[1..]
            .iter()
            .map(|claim| PublicationSupport {
                entry_pseudonym: account.pseudonym,
                object_id: claim.object_id,
            })
            .collect(),
    };
    declaration.normalize();
    let head_hash = [0x23; 32];
    let begin = account.publish(
        &PublishRequest::head_cas_begin(
            &declaration,
            pub_id,
            account.pseudonym,
            1,
            manifest_id,
            None,
            head_hash,
        )
        .unwrap(),
    )?;
    assert_response(&begin, 200, "concurrent page begin")?;
    assert_equal(
        begin.json()?["timing"]["r2_calls"].as_u64(),
        Some(1),
        "manifest HEAD count",
    )?;
    let page = account.publish(&PublishRequest::HeadCasPage {
        pub_id,
        cursor: 0,
        records: declaration.page(0).map_err(str::to_owned)?,
    })?;
    if missing_upload {
        assert_response(&page, 409, "missing page upload")?;
        assert_equal(
            page.text(),
            "upload_unverified".to_owned(),
            "missing upload refusal",
        )?;
        let state = account.client.state(account.id)?.json()?;
        assert_equal(
            state["current_rank"].as_u64(),
            Some(0),
            "refused page does not publish",
        )?;
    } else {
        assert_response(&page, 200, "concurrent page")?;
        let body = page.json()?;
        assert_equal(
            body["timing"]["r2_calls"].as_u64(),
            Some(20),
            "page HEAD count",
        )?;
        assert_equal(
            body["timing"]["r2_max_in_flight"].as_u64(),
            Some(6),
            "page HEAD peak concurrency (must reach and not exceed six)",
        )?;
        let elapsed = body["timing"]["r2_ms"]
            .as_u64()
            .ok_or("missing R2 phase timing")?;
        eprintln!("twenty delayed HEADs reported {elapsed} ms");
        let committed = account.publish(&PublishRequest::HeadCasCommit {
            pub_id,
            device: account.pseudonym,
            rank: 1,
            manifest_id,
            head_hash,
        })?;
        assert_response(&committed, 200, "concurrent page commit")?;
    }
    drain_usage(&account, hour_of(now_ms()) + 2 * HOUR_MS + 60_000)?;
    // Claim admission meters one existence HEAD per upload, and publication
    // verification meters another: 21 claims plus manifest and 20 page HEADs.
    assert_equal(
        total(&received_events(&account)?, "r2_class_b_ops")?,
        42,
        "all HEADs metered",
    )
}

const HOUR_MS: u64 = 60 * 60 * 1000;

fn hour_of(ms: u64) -> u64 {
    ms - ms % HOUR_MS
}

/// Drive the usage test route (`EngramAccountDo::test_usage_route`).
fn test_usage(account: &V2Account, body: serde_json::Value) -> Result<serde_json::Value, String> {
    let response =
        account
            .client
            .post_v2(account.id, "test-usage", &body, V2Credential::AccountJwt)?;
    assert_response(
        &response,
        200,
        &format!("test-usage {body}: {}", response.text()),
    )?;
    response.json()
}

/// Run the account's usage drain, exactly as its alarm does, at `now`.
fn drain_usage(account: &V2Account, now: u64) -> Result<serde_json::Value, String> {
    Ok(test_usage(account, serde_json::json!({"op": "drain", "now": now}))?["report"].clone())
}

fn stub(
    account: &V2Account,
    op: &str,
    body: serde_json::Value,
) -> Result<serde_json::Value, String> {
    // The stand-in ledger scopes every rule and record to the account named
    // here, so a scenario's scripted refusal cannot reach another scenario.
    let mut body = body;
    body.as_object_mut()
        .ok_or("stub control body must be a JSON object")?
        .insert(
            "account".into(),
            engram_core::ulid::encode(account.id).into(),
        );
    test_usage(
        account,
        serde_json::json!({"op": "stub", "path": format!("/__stub/{op}"), "body": body}),
    )
}

/// Every event the stand-in ingest has received for this account, in order.
fn received_events(account: &V2Account) -> Result<Vec<serde_json::Value>, String> {
    let ulid = engram_core::ulid::encode(account.id);
    let received = stub(account, "received", serde_json::json!({}))?;
    Ok(received["batches"]
        .as_array()
        .ok_or("stub returned no batches")?
        .iter()
        .flat_map(|batch| batch["events"].as_array().cloned().unwrap_or_default())
        .filter(|event| event["accountId"] == ulid)
        .collect())
}

fn events_for<'a>(
    events: &'a [serde_json::Value],
    resource: &str,
) -> impl Iterator<Item = &'a serde_json::Value> {
    let resource = resource.to_owned();
    events
        .iter()
        .filter(move |event| event["resource"] == resource.as_str())
}

/// Sum of an integer-valued resource over the events.
fn total(events: &[serde_json::Value], resource: &str) -> Result<u64, String> {
    events_for(events, resource).try_fold(0u64, |sum, event| {
        event["quantity"]
            .as_str()
            .and_then(|quantity| quantity.parse::<u64>().ok())
            .map(|quantity| sum + quantity)
            .ok_or_else(|| format!("{resource} quantity is not an integer: {event}"))
    })
}

fn iso_hour(ms: u64) -> String {
    metering::iso_hour(ms as i64)
}

fn usage_state(account: &V2Account) -> Result<serde_json::Value, String> {
    Ok(account.client.state(account.id)?.json()?["usage"].clone())
}

/// Publish one generation, restore it through the edge, and drain the usage
/// the account object buffered to the stand-in ingest. The facts received
/// must match what the trial did; the ingest's per-fact outcomes must settle
/// (`accepted`, `duplicate`) or flag (`rejected`) each fact, and neither may
/// be sent again.
fn usage_facts_of_a_publish_and_restore_drain_to_the_ingest_per_fact(
    harness: &ScenarioMutex<WorkerHarness>,
) -> Result<(), String> {
    let harness = harness.lock()?;
    let mut account = V2Account::create(&harness, 0xa7, 1_000_000)?;
    stub(&account, "reset", serde_json::json!({}))?;
    stub(
        &account,
        "rules",
        serde_json::json!({"worker_requests": "duplicate"}),
    )?;

    let marker = 0xd0;
    let manifest_id = [marker + 1; 16];
    let (_, object_id) = account.publish_captured_generation(1, None, marker)?;
    let pin = [0xa7; 16];
    assert_response(
        &account.client.post_v2(
            account.id,
            "restore",
            &serde_json::json!({
                "operation":"pin_set", "pin_id":pin, "device":account.pseudonym,
                "rank":1, "expires_at":now_ms()+600_000,
            }),
            V2Credential::WorkerToken,
        )?,
        200,
        "pin the restored generation",
    )?;
    // Restore: pinned GETs report usage; ordinary verify/readback GETs do not.
    let mut restored_bytes = 0u64;
    for id in [manifest_id, object_id] {
        let response = pinned_object_get(&harness, &account, &id, &pin)?;
        assert_response(&response, 200, "restored object GET")?;
        restored_bytes += response.body.len() as u64;
    }
    let used_bytes = account.used_bytes()?;
    if used_bytes == 0 {
        return Err("publication stored no bytes".into());
    }
    wait_for(&account, "the coalesced restore meters", |account| {
        let counts = test_usage(account, serde_json::json!({"op":"counts"}))?;
        Ok(counts["egress_bytes"].as_u64() == Some(restored_bytes))
    })?;

    // Close the publication's hour and the next one: the drain runs with a
    // clock two hours ahead, so the hour after the publish is a full hour at
    // the final gauge.
    let published_hour = hour_of(now_ms());
    let first_drain = published_hour + 2 * HOUR_MS + 60_000;
    let report = drain_usage(&account, first_drain)?;
    assert_equal(
        report["flagged"].as_u64(),
        Some(0),
        "first drain flags nothing",
    )?;
    let events = received_events(&account)?;
    let ulid = engram_core::ulid::encode(account.id);
    for event in &events {
        assert_equal(event["service"].as_str(), Some("engram"), "event service")?;
        assert_equal(event["kind"].as_str(), Some("emission"), "event kind")?;
        let resource = event["resource"].as_str().unwrap_or_default();
        let start = event["periodStart"].as_str().unwrap_or_default();
        assert_equal(
            event["factId"].as_str().map(str::to_owned),
            Some(format!("engram:{resource}:{ulid}:{}", &start[..13])),
            "deterministic factId",
        )?;
    }
    // Two objects were uploaded: one PUT (class A) and one existence HEAD
    // (class B) each, counted from the claim batch's two upload claims.
    assert_equal(total(&events, "r2_class_a_ops")?, 2, "class A = uploads")?;
    // Class B: those two HEADs, the two HEADs the publish route makes to
    // verify each upload before committing, and the two restore GETs.
    assert_equal(total(&events, "r2_class_b_ops")?, 6, "class B ops")?;
    assert_equal(
        total(&events, "egress_bytes")?,
        restored_bytes,
        "egress = restored bytes",
    )?;
    if total(&events, "do_requests")? < 10 || total(&events, "worker_requests")? < 9 {
        return Err(format!(
            "request counts are implausibly low: {:?}",
            events
                .iter()
                .map(|event| (&event["resource"], &event["quantity"]))
                .collect::<Vec<_>>()
        ));
    }
    if total(&events, "do_sql_rows_written")? == 0 || total(&events, "do_sql_rows_read")? == 0 {
        return Err("SQL row facts are missing".into());
    }
    let full_hour = events_for(&events, "r2_storage_byte_hours")
        .find(|event| event["periodStart"] == iso_hour(published_hour + HOUR_MS))
        .ok_or("no storage fact for the full hour after the publish")?;
    assert_equal(
        full_hour["quantity"].as_str().map(str::to_owned),
        Some(used_bytes.to_string()),
        "a full hour stores used_bytes byte-hours",
    )?;
    if events_for(&events, "worker_cpu_ms").next().is_some() {
        return Err("worker_cpu_ms must not be emitted".into());
    }

    // Everything was accepted or (worker_requests) answered duplicate: the
    // buffer is empty and the watermark is the drain clock's hour.
    let usage = usage_state(&account)?;
    assert_equal(
        usage["pending_facts"].as_i64(),
        Some(0),
        "pending after drain",
    )?;
    assert_equal(
        usage["flagged_facts"].as_i64(),
        Some(0),
        "flagged after drain",
    )?;
    assert_equal(
        usage["emitted_watermark"].as_u64(),
        Some(hour_of(first_drain)),
        "watermark advanced through the settled hours",
    )?;
    // A duplicate settles the fact: the next drain sends nothing again.
    let sent_before = events.len();
    drain_usage(&account, first_drain + 1_000)?;
    assert_equal(
        received_events(&account)?.len(),
        sent_before,
        "settled facts are not sent again",
    )?;
    if events_for(&events, "worker_requests").next().is_none() {
        return Err("no worker_requests fact reached the duplicate rule".into());
    }

    // Second hour: the ingest now rejects do_requests. Requests made now carry
    // the real clock, earlier than the drain's; they count into the open
    // floor, the drain clock's hour, never into an hour already sealed.
    stub(
        &account,
        "rules",
        serde_json::json!({"do_requests": "rejected"}),
    )?;
    let response = pinned_object_get(&harness, &account, &object_id, &pin)?;
    assert_response(&response, 200, "single pinned GET")?;
    let object = response.body;
    wait_for(&account, "the coalesced single GET meter", |account| {
        let counts = test_usage(account, serde_json::json!({"op":"counts"}))?;
        Ok(counts["egress_bytes"].as_u64() == Some(object.len() as u64))
    })?;
    let second_hour = hour_of(first_drain);
    let report = drain_usage(&account, second_hour + HOUR_MS + 60_000)?;
    assert_equal(report["flagged"].as_u64(), Some(1), "one fact flagged")?;
    let events = received_events(&account)?;
    let second: Vec<_> = events
        .iter()
        .filter(|event| event["periodStart"] == iso_hour(second_hour))
        .cloned()
        .collect();
    assert_equal(total(&second, "r2_class_b_ops")?, 1, "one GET in the hour")?;
    assert_equal(
        total(&second, "egress_bytes")?,
        object.len() as u64,
        "egress of the one GET",
    )?;
    assert_equal(
        events_for(&second, "r2_storage_byte_hours")
            .next()
            .and_then(|event| event["quantity"].as_str().map(str::to_owned)),
        Some(used_bytes.to_string()),
        "storage for the second full hour",
    )?;
    assert_equal(
        events_for(&second, "do_requests").count(),
        1,
        "the rejected fact was sent once",
    )?;
    let usage = usage_state(&account)?;
    assert_equal(
        usage["flagged_facts"].as_i64(),
        Some(1),
        "rejected fact flagged",
    )?;
    assert_equal(
        usage["pending_facts"].as_i64(),
        Some(0),
        "nothing left pending",
    )?;
    assert_equal(
        usage["emitted_watermark"].as_u64(),
        Some(second_hour),
        "the flagged fact holds the watermark at its hour",
    )?;
    // Not retried: another drain does not send it again.
    drain_usage(&account, second_hour + HOUR_MS + 120_000)?;
    let events = received_events(&account)?;
    assert_equal(
        events
            .iter()
            .filter(|event| {
                event["resource"] == "do_requests" && event["periodStart"] == iso_hour(second_hour)
            })
            .count(),
        1,
        "a flagged fact is not sent again",
    )
}

/// Quiet drains alone seal zero-storage hours and carry the account's
/// watermark. An older ledger's empty-batch refusal waits for the next hour.
fn quiet_zero_storage_advances_the_ledger_and_old_empty_batches_back_off(
    harness: &ScenarioMutex<WorkerHarness>,
) -> Result<(), String> {
    let harness = harness.lock()?;
    let account = V2Account::create(&harness, 0xc7, 1_000_000)?;
    stub(&account, "reset", serde_json::json!({}))?;
    let first = hour_of(now_ms()) + HOUR_MS + 60_000;
    quiet_drain(&account, first)?;
    for hour in 1..=2 {
        let at = first + hour * HOUR_MS;
        let report = quiet_drain(&account, at)?;
        assert_equal(report["sent"].as_u64(), Some(0), "zero-fact drain")?;
        assert_equal(report.get("error").is_none(), true, "zero-fact accepted")?;
    }
    let batches = received_batches(&account)?;
    let empty: Vec<_> = batches
        .iter()
        .filter(|b| b["events"] == serde_json::json!([]))
        .collect();
    assert_equal(empty.len(), 2, "one empty batch per quiet hour")?;
    let ulid = engram_core::ulid::encode(account.id);
    for (index, batch) in empty.iter().enumerate() {
        assert_equal(
            batch["accountId"].as_str(),
            Some(ulid.as_str()),
            "batch accountId",
        )?;
        assert_equal(
            batch["watermarkThroughHour"].as_str(),
            Some(iso_hour(hour_of(first) + index as u64 * HOUR_MS).as_str()),
            "quiet watermark",
        )?;
        assert_equal(
            batch["meteredSince"].is_string(),
            true,
            "quiet meteredSince",
        )?;
    }
    let usage = usage_state(&account)?;
    assert_equal(
        usage["ledger_watermark"]["stored"].as_str(),
        Some(iso_hour(hour_of(first) + HOUR_MS).as_str()),
        "last acknowledged hour",
    )?;

    let old = V2Account::create(&harness, 0xc8, 1_000_000)?;
    stub(&old, "rules", serde_json::json!({"emptyBatch": "reject"}))?;
    let first = hour_of(now_ms()) + HOUR_MS + 60_000;
    quiet_drain(&old, first)?;
    let second = first + HOUR_MS;
    let report = quiet_drain(&old, second)?;
    assert_equal(
        report["error"].as_str(),
        Some("ledger does not accept zero-fact batches yet"),
        "old ledger",
    )?;
    assert_equal(
        report["next"].as_u64(),
        Some(hour_of(second) + HOUR_MS + 5 * 60_000),
        "hourly backoff",
    )?;
    let usage = usage_state(&old)?;
    assert_equal(
        usage["ledger_watermark"]["outcome"].as_str(),
        Some("ledger does not accept zero-fact batches yet"),
        "old ledger state",
    )?;
    Ok(())
}

/// Every batch the stand-in ingest has received for this account, in order.
fn received_batches(account: &V2Account) -> Result<Vec<serde_json::Value>, String> {
    let ulid = engram_core::ulid::encode(account.id);
    let received = stub(account, "received", serde_json::json!({}))?;
    Ok(received["batches"]
        .as_array()
        .ok_or("stub returned no batches")?
        .iter()
        .filter(|batch| batch["accountId"] == ulid)
        .cloned()
        .collect())
}

/// Invoke the alarm test route without counting the test invocation as a
/// request; otherwise a synthetic future drain creates its own open hour.
fn quiet_drain(account: &V2Account, now: u64) -> Result<serde_json::Value, String> {
    let response = account.client.post_v2(
        account.id,
        "test-usage?quiet=1",
        &serde_json::json!({"op": "drain", "now": now}),
        V2Credential::AccountJwt,
    )?;
    assert_response(&response, 200, "quiet usage drain")?;
    Ok(response.json()?["report"].clone())
}

/// Drain one more hour: a request made now counts into the open hour, and
/// the drain at `drain_at` seals and sends it. Returns the drain report and
/// the `/state` usage view read afterwards.
fn drain_an_hour(
    account: &V2Account,
    drain_at: u64,
) -> Result<(serde_json::Value, serde_json::Value), String> {
    usage_state(account)?;
    let report = drain_usage(account, drain_at)?;
    if report["sent"].as_u64().unwrap_or(0) == 0 || report.get("error").is_some() {
        return Err(format!("the drain sent nothing: {report}"));
    }
    Ok((report, usage_state(account)?))
}

/// The account's first request records `metered_since`; every batch carries
/// it as `meteredSince` at second precision, and the facts of its hour say
/// they are partial. The ledger's acknowledgements of `meteredSince`
/// (`recorded`, `unchanged`, `refused`, absent) and of the watermark
/// (`applied`, `behind`, ahead of engram, absent) are decoded and shown on
/// `/state`; a refusal and a ledger ahead of engram are incidents there,
/// and the facts settle regardless.
fn usage_batches_carry_metered_since_and_surface_the_ledger_acknowledgements(
    harness: &ScenarioMutex<WorkerHarness>,
) -> Result<(), String> {
    let harness = harness.lock()?;
    let account = V2Account::create(&harness, 0xab, 1_000_000)?;
    stub(&account, "reset", serde_json::json!({}))?;
    let usage = usage_state(&account)?;
    let since = usage["metered_since"]
        .as_u64()
        .ok_or("no metered_since on /state")?;
    let since_iso = metering::iso_timestamp(since as i64);
    assert_equal(
        usage["metered_since_iso"].as_str(),
        Some(since_iso.as_str()),
        "metered_since_iso",
    )?;
    assert_equal(
        usage["metered_since_source"].as_str(),
        Some("first_request"),
        "a new account starts at its first request",
    )?;
    let now = now_ms();
    if since > now || since + 10 * 60_000 < now {
        return Err(format!(
            "metered_since {since_iso} is not this account's first request"
        ));
    }

    let first = hour_of(now) + HOUR_MS + 60_000;
    let (report, usage) = drain_an_hour(&account, first)?;
    assert_equal(
        report["metered_since"].as_str(),
        Some("recorded"),
        "drain report",
    )?;
    let batches = received_batches(&account)?;
    let batch = batches.last().ok_or("no batch received")?;
    assert_equal(
        batch["meteredSince"].as_str(),
        Some(since_iso.as_str()),
        "the batch carries meteredSince",
    )?;
    assert_equal(
        batch.get("watermarkThroughHour").is_none(),
        true,
        "the first batch claims no hour",
    )?;
    for event in batch["events"].as_array().ok_or("no events")? {
        if event["periodStart"] == iso_hour(hour_of(since)) {
            let reason = event["reason"].as_str().unwrap_or_default();
            if !reason.contains(&since_iso) {
                return Err(format!(
                    "a fact of the first hour does not name {since_iso}: {event}"
                ));
            }
        }
    }
    assert_equal(
        usage["ledger_metered_since"]["outcome"].as_str(),
        Some("recorded"),
        "recorded",
    )?;
    assert_equal(
        usage["ledger_metered_since"]["stored"].as_str(),
        Some(since_iso.as_str()),
        "recorded value",
    )?;
    assert_equal(
        usage["ledger_watermark"]["outcome"].is_null(),
        true,
        "no watermark sent yet",
    )?;

    // Second batch: the same value again, and the first claimed hour.
    let (_, usage) = drain_an_hour(&account, first + HOUR_MS)?;
    assert_equal(
        usage["ledger_metered_since"]["outcome"].as_str(),
        Some("unchanged"),
        "unchanged",
    )?;
    assert_equal(
        usage["ledger_watermark"]["outcome"].as_str(),
        Some("applied"),
        "watermark applied",
    )?;
    assert_equal(
        usage["ledger_watermark"]["incident"].as_bool(),
        Some(false),
        "applied is no incident",
    )?;

    // The ledger refuses meteredSince and holds a watermark ahead of engram's.
    stub(
        &account,
        "rules",
        serde_json::json!({"meteredSince": "refused", "watermark": "ahead"}),
    )?;
    let (report, usage) = drain_an_hour(&account, first + 2 * HOUR_MS)?;
    assert_equal(report["flagged"].as_u64(), Some(0), "no fact flagged")?;
    assert_equal(report["retry"].as_u64(), Some(0), "no fact left to retry")?;
    assert_equal(
        usage["pending_facts"].as_i64(),
        Some(0),
        "the facts settled",
    )?;
    assert_equal(
        usage["ledger_metered_since"]["outcome"].as_str(),
        Some("refused"),
        "refused",
    )?;
    assert_equal(
        usage["ledger_metered_since"]["stored"].as_str(),
        Some("2020-01-01T00:00:00Z"),
        "the ledger's value is shown",
    )?;
    assert_equal(
        usage["ledger_metered_since"]["incident"].as_bool(),
        Some(true),
        "a refusal is an incident",
    )?;
    assert_equal(
        usage["ledger_watermark"]["incident"].as_bool(),
        Some(true),
        "a ledger ahead of engram is an incident",
    )?;
    assert_equal(
        usage["metered_since_iso"].as_str(),
        Some(since_iso.as_str()),
        "engram keeps its own value",
    )?;

    // A ledger that predates the field, and a watermark it already passed.
    stub(
        &account,
        "rules",
        serde_json::json!({"meteredSince": "absent", "watermark": "behind"}),
    )?;
    let (_, usage) = drain_an_hour(&account, first + 3 * HOUR_MS)?;
    assert_equal(
        usage["ledger_metered_since"]["outcome"].as_str(),
        Some("absent"),
        "absent",
    )?;
    assert_equal(
        usage["ledger_watermark"]["outcome"].as_str(),
        Some("behind"),
        "behind",
    )?;
    assert_equal(
        usage["ledger_watermark"]["incident"].as_bool(),
        Some(false),
        "behind an hour engram passed is no incident",
    )?;
    let batches = received_batches(&account)?;
    assert_equal(
        batches
            .last()
            .and_then(|batch| batch["meteredSince"].as_str()),
        Some(since_iso.as_str()),
        "meteredSince is sent until and after it is acknowledged",
    )?;

    stub(
        &account,
        "rules",
        serde_json::json!({"watermark": "absent"}),
    )?;
    let (_, usage) = drain_an_hour(&account, first + 4 * HOUR_MS)?;
    assert_equal(
        usage["ledger_watermark"]["outcome"].as_str(),
        Some("absent"),
        "watermark acknowledgement absent",
    )
}

// ------------------------------------------- /state fixture for the module

/// The `/state` responses the module's `backup.status.gc` tests render. They
/// are captured from this Worker by the trial below, never typed by hand, so
/// the module is tested against the field names, nesting and units the
/// Worker actually sends.
const STATE_FIXTURE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../engram-module/tests/fixtures/state_reclamation_capture.json"
);

/// Set to `1` to rewrite [`STATE_FIXTURE`] from a fresh capture instead of
/// checking it.
const STATE_FIXTURE_WRITE_ENV: &str = "ENGRAM_WRITE_STATE_FIXTURE";

/// Objects the module reads by field name. The keys of these must be the same
/// in the fixture and in a live capture, so a renamed or dropped Worker field
/// fails here instead of leaving the module tested against a stale shape.
/// Maps keyed by state or task kind (`object_states`, `reclamation_tasks`)
/// only have their shared members compared: which states hold objects
/// depends on timing, the fields of each member do not.
fn compare_state_shape(
    path: &str,
    live: &serde_json::Value,
    fixture: &serde_json::Value,
) -> Result<(), String> {
    let (Some(live), Some(fixture)) = (live.as_object(), fixture.as_object()) else {
        return Ok(());
    };
    let keyed_by_value = path.ends_with("/object_states") || path.ends_with("/reclamation_tasks");
    if !keyed_by_value {
        let live_keys = live.keys().collect::<BTreeSet<_>>();
        let fixture_keys = fixture.keys().collect::<BTreeSet<_>>();
        if live_keys != fixture_keys {
            return Err(format!(
                "{path}: live /state keys {live_keys:?} differ from the fixture's {fixture_keys:?}; \
                 rerun this trial with {STATE_FIXTURE_WRITE_ENV}=1 and update the module"
            ));
        }
    }
    for (key, value) in live {
        if let Some(expected) = fixture.get(key) {
            compare_state_shape(&format!("{path}/{key}"), value, expected)?;
        }
    }
    Ok(())
}

/// Drive one account through every reclamation state `/state` reports --
/// usage drained with ledger acknowledgements and a flagged fact, generations
/// retired past grace (Deleted and DeletePending objects), a retention policy
/// with both limits, a refunded abandoned upload and an armed pin sweep --
/// and capture `/state` before the policy is set and at the end. The capture
/// is the module's test double; this trial checks the committed copy still
/// has the live shape, or rewrites it when [`STATE_FIXTURE_WRITE_ENV`] is set.
fn state_capture_for_the_module_gc_status_matches_its_fixture(
    harness: &ScenarioMutex<WorkerHarness>,
) -> Result<(), String> {
    let mut harness = harness.lock()?;
    let mut account = V2Account::create(&harness, 0x8c, 10_000_000)?;
    // No retention policy yet: how `/state` spells an absent policy.
    let unset_policy = account.client.state(account.id)?.json()?;

    // Usage: two clean drains, then a third in which the ledger refuses the
    // batch's `meteredSince`, reports a watermark ahead of engram's, and
    // rejects one fact (which stays flagged).
    stub(&account, "reset", serde_json::json!({}))?;
    let first = hour_of(now_ms()) + HOUR_MS + 60_000;
    drain_an_hour(&account, first)?;
    drain_an_hour(&account, first + HOUR_MS)?;
    stub(
        &account,
        "rules",
        serde_json::json!({
            "do_requests": "rejected",
            "meteredSince": "refused",
            "watermark": "ahead",
        }),
    )?;
    drain_an_hour(&account, first + 2 * HOUR_MS)?;

    // Retention: three generations, keep one, and let the first grace window
    // pass so the two unshared chunks are Deleted and the two old manifests
    // are DeletePending.
    let entry = [0x8c; 16];
    let shared = gen_object(account.id, 0x8c, 1);
    let only_first = gen_object(account.id, 0x8c, 2);
    let only_second = gen_object(account.id, 0x8c, 3);
    let only_third = gen_object(account.id, 0x8c, 4);
    let captured = PublicationDisposition::Captured;
    let first_generation = account.publish_roster_generation(
        1,
        None,
        0xc1,
        &[(entry, captured.clone(), vec![&shared, &only_first])],
    )?;
    let second_generation = account.publish_roster_generation(
        2,
        Some(first_generation.id),
        0xc2,
        &[(entry, captured.clone(), vec![&shared, &only_second])],
    )?;
    account.publish_roster_generation(
        3,
        Some(second_generation.id),
        0xc3,
        &[(entry, captured, vec![&shared, &only_third])],
    )?;
    account.set_retention(1)?;
    wait_for(&account, "the demotion walk", demotion_walk_finished)?;
    harness.age_account_clock(account.id, PAST_GRACE_MS)?;
    wait_for(
        &account,
        "retired objects to reach Deleted and DeletePending",
        |account| {
            let state = account.client.state(account.id)?.json()?;
            Ok(
                state["object_states"]["Deleted"]["objects"].as_u64() == Some(2)
                    && state["object_states"]["DeletePending"]["objects"].as_u64() == Some(2),
            )
        },
    )?;
    // Both policy limits set, so neither is absent in the capture.
    let policy = account.lifecycle_act(engram_core::control::LifecycleAct::RetentionPolicySet {
        keep_generations: 1,
        keep_days: Some(30),
    })?;
    assert_response(&policy, 200, "retention policy with keep_days")?;

    // An upload whose reservation lapsed: refunded, awaiting deletion.
    let upload = gen_object(account.id, 0x8c, 5);
    let claims = vec![claim_for(upload.id, ObjectType::Chunk, &upload.wire)];
    let receipt =
        account.reserve_and_claim([0x8d; 16], now_ms().saturating_add(600_000), claims.clone())?;
    let stored = account.client.put_object(
        &real_worker::hex(&upload.id),
        &upload.wire,
        Some((&receipt, &claims)),
    )?;
    assert_response(&stored, 200, "abandoned upload PUT")?;
    harness.age_account_clock(account.id, 700_000)?;
    wait_for(&account, "the reservation refund", |account| {
        let state = account.client.state(account.id)?.json()?;
        Ok(state["refunded_uploads"]["objects"].as_u64() == Some(1))
    })?;

    // A live restore pin arms the pin sweep.
    let pin_id = [0x8cu8; 16];
    let pinned = account.client.post_v2(
        account.id,
        "restore",
        &serde_json::json!({
            "operation": "pin_set",
            "pin_id": pin_id,
            "device": account.pseudonym,
            "rank": 3,
            "expires_at": now_ms().saturating_add(23 * HOUR_MS),
        }),
        V2Credential::WorkerToken,
    )?;
    assert_response(&pinned, 200, "restore pin on generation 3")?;

    let populated = account.client.state(account.id)?.json()?;
    stub(&account, "reset", serde_json::json!({}))?;

    // Every value the module renders is present in the capture.
    let usage = &populated["usage"];
    for (label, present) in [
        (
            "keep_generations",
            populated["retention_keep_generations"]
                .as_u64()
                .is_some_and(|value| value > 0),
        ),
        (
            "keep_days",
            populated["retention_keep_days"].as_u64().is_some(),
        ),
        (
            "refunded objects",
            populated["refunded_uploads"]["objects"].as_u64() == Some(1),
        ),
        (
            "refunded bytes",
            populated["refunded_uploads"]["bytes"]
                .as_u64()
                .is_some_and(|value| value > 0),
        ),
        (
            "Live objects",
            populated["object_states"]["Live"]["bytes"]
                .as_u64()
                .is_some_and(|value| value > 0),
        ),
        (
            "pin sweep deadline",
            populated["reclamation_tasks"]["PinSweep"]["deadline"]
                .as_u64()
                .is_some(),
        ),
        (
            "expired_unswept",
            populated["reclamation_tasks"]["PinSweep"]["expired_unswept"]
                .as_u64()
                .is_some(),
        ),
        ("metered_since", usage["metered_since"].as_u64().is_some()),
        (
            "watermark hour",
            usage["emitted_watermark_hour"].as_str().is_some(),
        ),
        (
            "flagged facts",
            usage["flagged_facts"]
                .as_u64()
                .is_some_and(|value| value > 0),
        ),
        (
            "ledger metered_since outcome",
            usage["ledger_metered_since"]["outcome"].as_str().is_some(),
        ),
        (
            "ledger metered_since at",
            usage["ledger_metered_since"]["at"].as_u64().is_some(),
        ),
        (
            "ledger watermark outcome",
            usage["ledger_watermark"]["outcome"].as_str().is_some(),
        ),
        (
            "ledger watermark at",
            usage["ledger_watermark"]["at"].as_u64().is_some(),
        ),
        (
            "unset keep_generations",
            unset_policy["retention_keep_generations"].as_u64() == Some(0),
        ),
        (
            "unset keep_days",
            unset_policy["retention_keep_days"].is_null(),
        ),
    ] {
        if !present {
            return Err(format!("the capture lacks {label}: {populated}"));
        }
    }
    let capture = serde_json::json!({
        "unset_policy": unset_policy,
        "populated": populated,
    });
    if std::env::var(STATE_FIXTURE_WRITE_ENV).is_ok_and(|value| value == "1") {
        let mut text = serde_json::to_string_pretty(&capture).map_err(|error| error.to_string())?;
        text.push('\n');
        return std::fs::write(STATE_FIXTURE, text)
            .map_err(|error| format!("write {STATE_FIXTURE}: {error}"));
    }
    let fixture: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(STATE_FIXTURE)
            .map_err(|error| format!("read {STATE_FIXTURE}: {error}"))?,
    )
    .map_err(|error| format!("parse {STATE_FIXTURE}: {error}"))?;
    compare_state_shape("", &capture, &fixture)
}

/// The edge's meter post is fail-open: when the account object refuses it,
/// the pinned object GET is still served, whole, and the refused GET is simply
/// not counted. Unpinned GETs send no account meter request at all.
fn object_get_is_served_when_the_meter_post_fails(
    harness: &ScenarioMutex<WorkerHarness>,
) -> Result<(), String> {
    let harness = harness.lock()?;
    let mut account = V2Account::create(&harness, 0xa9, 1_000_000)?;
    let (_, object_id) = account.publish_captured_generation(1, None, 0xd8)?;
    let pin = [0xa9; 16];
    assert_response(
        &account.client.post_v2(
            account.id,
            "restore",
            &serde_json::json!({
                "operation":"pin_set", "pin_id":pin, "device":account.pseudonym,
                "rank":1, "expires_at":now_ms()+600_000,
            }),
            V2Credential::WorkerToken,
        )?,
        200,
        "pin the metered generation",
    )?;
    let initial = pinned_object_get(&harness, &account, &object_id, &pin)?;
    assert_response(&initial, 200, "initial pinned GET")?;
    let expected = initial.body;
    wait_for(&account, "the initial GET meter", |account| {
        Ok(quiet_usage_counts(account)?["egress_bytes"].as_u64() == Some(expected.len() as u64))
    })?;

    test_usage(
        &account,
        serde_json::json!({"op": "refuse_meter", "on": true}),
    )?;
    let refused = pinned_object_get(&harness, &account, &object_id, &pin)?;
    wait_for(&account, "the failed asynchronous meter", |account| {
        Ok(quiet_usage_counts(account)?["meter_refusals"].as_u64() == Some(1))
    })?;
    test_usage(
        &account,
        serde_json::json!({"op": "refuse_meter", "on": false}),
    )?;
    assert_response(&refused, 200, "GET while the meter post is refused")?;
    assert_equal(refused.body, expected.clone(), "GET bytes while refused")?;

    // The refusal was real: of the two GETs, only the unrefused one counts.
    stub(&account, "reset", serde_json::json!({}))?;
    drain_usage(&account, hour_of(now_ms()) + 2 * HOUR_MS + 60_000)?;
    let events = received_events(&account)?;
    assert_equal(
        total(&events, "egress_bytes")?,
        expected.len() as u64,
        "only the unrefused GET is metered",
    )
}

fn two_device_account(
    harness: &ScenarioMutex<WorkerHarness>,
    marker: u8,
) -> Result<(V2Account, [u8; 16]), String> {
    use engram_core::control::{record_hash, sign_record, RecordBody};
    let harness = harness.lock()?;
    let mut account = V2Account::create(&harness, marker, 1_000_000)?;
    let other = SigningKey::from_bytes(&[0xC1; 32]);
    let other_id = engram_core::cloud::sync::device_pseudonym(&other.verifying_key().to_bytes());
    let add = sign_record(
        account.control_head,
        1,
        &account.device,
        RecordBody::RosterAdd {
            new_pubkey: other.verifying_key().to_bytes(),
            device_pseudonym: other_id,
            ts: 2,
        },
    );
    assert_response(
        &roster_append(&account, &add, &[account.pseudonym, other_id])?,
        200,
        "enroll second device",
    )?;
    account.control_head = record_hash(&add);
    account
        .client
        .mint_worker_token(account.id, &other, account.control_head, 1)?;
    account
        .client
        .mint_worker_token(account.id, &account.device, account.control_head, 1)?;
    Ok((account, other_id))
}

fn device_tokens_cannot_publish_as_another_device(
    harness: &ScenarioMutex<WorkerHarness>,
) -> Result<(), String> {
    // Account markers must be unique across the suite: tests share one Worker
    // and run concurrently, so a reused marker means a shared account.
    let (mut account, other_id) = two_device_account(harness, 0xE4)?;
    for request in [
        PublishRequest::JournalAppend {
            device: other_id,
            seq: 1,
            object_id: [7; 16],
            kind: 1,
            body_hash: [8; 32],
        },
        PublishRequest::HeadCasCommit {
            pub_id: [7; 16],
            device: other_id,
            rank: 1,
            manifest_id: [8; 16],
            head_hash: [9; 32],
        },
        PublishRequest::HeadCasBegin {
            entry_count: 0,
            object_count: 0,
            support_count: 0,
            commitment: [0; 32],
            pub_id: [7; 16],
            device: other_id,
            rank: 1,
            manifest_id: [8; 16],
            expected_manifest_id: None,
            head_hash: [9; 32],
        },
    ] {
        assert_refusal(
            &account.publish(&request)?,
            403,
            "publish_device_mismatch",
            "another enrolled device's publication",
        )?;
    }
    Ok(())
}

fn device_tokens_cannot_mutate_sessions_as_another_device(
    harness: &ScenarioMutex<WorkerHarness>,
) -> Result<(), String> {
    let (account, other_id) = two_device_account(harness, 0xBC)?;
    for body in [
        serde_json::json!({"operation":"lease_acquire", "session_ref":([7;16]), "acquire_id":([8;16]), "holder":other_id, "expires_at":now_ms()+60_000, "force":true}),
        serde_json::json!({"operation":"lease_renew", "session_ref":([7;16]), "holder":other_id, "term":1, "expires_at":now_ms()+60_000}),
        serde_json::json!({"operation":"lease_release", "session_ref":([7;16]), "holder":other_id, "term":1}),
        serde_json::json!({"operation":"session_roots_attest", "token_seq":0, "session_ref":([7;16]), "device":other_id, "roots":([[8;16]])}),
        serde_json::json!({"operation":"token_head_cas", "session_ref":([7;16]), "holder":other_id, "term":1, "object_id":([8;16]), "expected_seq":null, "seq":1, "blob_b3":([0;32]), "header_hash":([0;32]), "outbox_payload":[]}),
    ] {
        assert_refusal(
            &account
                .client
                .post_v2(account.id, "session", &body, V2Credential::WorkerToken)?,
            403,
            "session_device_mismatch",
            "another enrolled device's session mutation",
        )?;
    }
    let own = serde_json::json!({"operation":"lease_acquire", "session_ref":([7;16]), "acquire_id":([8;16]), "holder":account.pseudonym, "expires_at":now_ms()+60_000, "force":false});
    assert_response(
        &account
            .client
            .post_v2(account.id, "session", &own, V2Credential::WorkerToken)?,
        200,
        "own lease remains available",
    )
}

fn nonexistent_accounts_leave_no_rows_or_alarm(
    harness: &ScenarioMutex<WorkerHarness>,
) -> Result<(), String> {
    let mut harness = harness.lock()?;
    let http = engram_worker_harness::local_http_client()
        .no_proxy()
        .build()
        .map_err(|e| e.to_string())?;
    let mut accounts = Vec::new();
    for _ in 0..16 {
        let mut account = [0u8; 16];
        getrandom::getrandom(&mut account).map_err(|e| e.to_string())?;
        accounts.push(account);
        for (method, route) in [
            (reqwest::Method::GET, "sync-challenge"),
            (reqwest::Method::POST, "sync"),
        ] {
            let response = send_http(
                http.request(
                    method,
                    format!("{}/a/{}/{route}", harness.base_url(), hex(&account)),
                )
                .body("{}"),
            )?;
            if response.status < 400 {
                return Err(format!("nonexistent {route} accepted: {}", response.text()));
            }
        }
        let mut client = harness.client_for_account(account)?;
        let auth_wire = engram_core::client_ops::device_auth(
            &SigningKey::from_bytes(&[0xab; 32]),
            &engram_core::client_ops::OpContext {
                account_id: account,
                control_head: [0; 32],
                account_generation: 1,
                expiry_do_ms: now_ms().saturating_add(120_000),
            },
            "engram-worker",
            900,
            [0xac; 16],
            client.next_nonce(),
        )
        .expect("fixed ASCII audience");
        let auth = client.post_device_auth(account, auth_wire)?;
        assert_response(
            &auth,
            404,
            "nonexistent bearer-less auth reaches account DO",
        )?;
        for body in [
            serde_json::json!({"operation":"quota_set","quota_bytes":100}),
            serde_json::json!({"operation":"genesis_create","account_generation":1,"quota_bytes":100,"control_head":vec![0;32],"control_record":[],"device":vec![0;16]}),
        ] {
            let response = client.post_v2(account, "lifecycle", &body, V2Credential::AccountJwt)?;
            if response.status < 400 {
                return Err("nonexistent lifecycle refusal accepted".into());
            }
        }
        let response = client.state(account)?;
        assert_response(&response, 404, "nonexistent state")?;
        if response.header("x-engram-test-alarm") != Some("none") {
            return Err(format!(
                "nonexistent account has an alarm: {:?}",
                response.header("x-engram-test-alarm")
            ));
        }
        let alarm = client.post_v2(
            account,
            "test-usage",
            &serde_json::json!({"op":"account_alarm"}),
            V2Credential::AccountJwt,
        )?;
        assert_response(&alarm, 200, "nonexistent alarm invocation")?;
        let alarm_body: serde_json::Value =
            serde_json::from_str(&alarm.text()).map_err(|e| e.to_string())?;
        if alarm_body["armed"] != false {
            return Err(format!("nonexistent alarm armed: {alarm_body}"));
        }
    }
    // An authenticated enrollment may upload its wrapper before genesis,
    // without creating usage state or scheduling background work.
    let mut account = [0u8; 16];
    getrandom::getrandom(&mut account).map_err(|e| e.to_string())?;
    let client = harness.client_for_account(account)?;
    let locator = [0xad; 32];
    let mut wrapper = vec![0xae; 78];
    wrapper[..4].copy_from_slice(b"ENGW");
    let response = client.put_wrapper(&locator, &wrapper, V2Credential::AccountJwt)?;
    assert_response(&response, 200, "pre-genesis authenticated wrapper PUT")?;
    let response = client.state(account)?;
    assert_response(&response, 404, "wrapper upload does not enroll account")?;
    if response.header("x-engram-test-alarm") != Some("none") {
        return Err("pre-genesis wrapper upload armed an alarm".into());
    }
    let alarm = client.post_v2(
        account,
        "test-usage",
        &serde_json::json!({"op":"account_alarm"}),
        V2Credential::AccountJwt,
    )?;
    assert_response(&alarm, 200, "pre-genesis wrapper alarm invocation")?;
    let alarm_body: serde_json::Value =
        serde_json::from_str(&alarm.text()).map_err(|e| e.to_string())?;
    if alarm_body["armed"] != false {
        return Err(format!("pre-genesis wrapper alarm armed: {alarm_body}"));
    }
    let rows = harness
        .v2_row_residue(account)?
        .ok_or("pre-genesis wrapper ownership database missing")?;
    if !rows
        .iter()
        .any(|(table, count)| table == "v2_wrappers" && *count == 1)
        || rows
            .iter()
            .any(|(table, count)| table != "v2_wrappers" && *count != 0)
    {
        return Err(format!(
            "pre-genesis wrapper left unexpected rows: {rows:?}"
        ));
    }
    for account in accounts {
        if let Some(rows) = harness.v2_row_residue(account)? {
            if rows.iter().any(|(_, count)| *count != 0) {
                return Err(format!(
                    "nonexistent account left persistent rows: {rows:?}"
                ));
            }
        }
    }
    Ok(())
}

fn noncanonical_accounts_are_refused_before_sync_or_auth(
    harness: &ScenarioMutex<WorkerHarness>,
) -> Result<(), String> {
    let harness = harness.lock()?;
    let client = engram_worker_harness::local_http_client()
        .no_proxy()
        .build()
        .map_err(|error| error.to_string())?;
    for account in [
        "not-an-account",
        "ABCDEF0123456789ABCDEF0123456789",
        "0123",
        "0123456789abcdef0123456789abcdef00",
    ] {
        for (method, route) in [
            (reqwest::Method::GET, "sync-challenge"),
            (reqwest::Method::POST, "sync"),
            (reqwest::Method::POST, "auth"),
        ] {
            let response = send_http(
                client
                    .request(
                        method,
                        format!("{}/a/{account}/{route}", harness.base_url()),
                    )
                    .body("{}"),
            )?;
            assert_response(&response, 400, "noncanonical account before DO admission")?;
            let body: serde_json::Value =
                serde_json::from_str(&response.text()).map_err(|error| error.to_string())?;
            if body["code"] != "bad_account_id" {
                return Err(format!("wrong admission refusal: {body}"));
            }
        }
    }
    Ok(())
}

fn chunked_session_requests_are_bounded_at_the_edge(
    harness: &ScenarioMutex<WorkerHarness>,
) -> Result<(), String> {
    use std::io::{BufRead, BufReader, Read, Write};
    use std::net::TcpStream;
    use std::time::Duration;

    let harness = harness.lock()?;
    let account = V2Account::create(&harness, 0xB8, 1_000_000)?;
    let address = harness
        .base_url()
        .strip_prefix("http://")
        .ok_or("expected a local HTTP Worker")?
        .parse()
        .map_err(|error| format!("parse Worker socket address: {error}"))?;
    let mut socket = TcpStream::connect_timeout(&address, Duration::from_secs(30))
        .map_err(|error| format!("connect chunked request: {error}"))?;
    socket
        .set_read_timeout(Some(Duration::from_secs(30)))
        .and_then(|()| socket.set_write_timeout(Some(Duration::from_secs(30))))
        .and_then(|()| socket.set_nodelay(true))
        .map_err(|error| format!("configure chunked request socket: {error}"))?;
    let head = format!(
        "POST /a/{}/session HTTP/1.1\r\nHost: {address}\r\nAuthorization: Bearer {}\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n",
        hex(&account.id),
        account.client.worker_token().ok_or("missing token")?,
    );
    socket
        .write_all(head.as_bytes())
        .map_err(|error| format!("write chunked request headers: {error}"))?;

    const PREFIX_BYTES: usize = 16 * 1024 * 1024 + 65;
    let chunk = [b' '; 64 * 1024];
    let total_body_bytes = PREFIX_BYTES + chunk.len();
    let mut bytes_written = 0;
    // Read the status independently of uploading: an early refusal can interrupt
    // writes, which an HTTP client may surface instead of the response.
    let upload = (|| -> std::io::Result<()> {
        while bytes_written < PREFIX_BYTES {
            let length = chunk.len().min(PREFIX_BYTES - bytes_written);
            write!(socket, "{length:x}\r\n")?;
            let mut offset = 0;
            while offset < length {
                match socket.write(&chunk[offset..length]) {
                    Ok(0) => return Err(std::io::ErrorKind::WriteZero.into()),
                    Ok(written) => {
                        offset += written;
                        bytes_written += written;
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(error) => return Err(error),
                }
            }
            socket.write_all(b"\r\n")?;
        }
        Ok(())
    })();
    // Withhold another payload chunk and the terminating chunk. A server that
    // buffers the complete body cannot answer while the request is unfinished.
    let mut status_line = String::new();
    BufReader::new(&socket)
        .take(4096)
        .read_line(&mut status_line)
        .map_err(|error| {
            format!(
                "read chunked refusal after {bytes_written}/{total_body_bytes} payload bytes: {error}; upload: {upload:?}"
            )
        })?;
    let mut status = status_line.split_whitespace();
    if !status_line.ends_with("\r\n")
        || status.next() != Some("HTTP/1.1")
        || status.next() != Some("413")
    {
        return Err(format!(
            "expected HTTP 413 before finishing the chunked body, got {status_line:?} after {bytes_written}/{total_body_bytes} payload bytes; upload: {upload:?}"
        ));
    }
    if bytes_written != PREFIX_BYTES && upload.is_ok() {
        return Err(format!(
            "chunked upload stopped at {bytes_written}/{PREFIX_BYTES} payload bytes without an error"
        ));
    }
    // Receiving a refusal with the 64 KiB tail and terminating chunk still
    // withheld proves the edge did not wait for the complete request body.
    eprintln!(
        "chunked refusal: {status_line:?}, payload bytes written {bytes_written}/{total_body_bytes}; upload: {upload:?}"
    );
    Ok(())
}

fn session_claim_refresh_batch_cap_is_bounded(
    harness: &ScenarioMutex<WorkerHarness>,
) -> Result<(), String> {
    use engram_core::cloud::{
        rows::{SessionClaimProvenanceWire, SessionClaimWire},
        token::MAX_SESSION_CLAIM_BATCH,
    };
    let harness = harness.lock()?;
    let account = V2Account::create(&harness, 0xDA, 1_000_000)?;
    let expiry = now_ms() + 600_000;
    let claims: Vec<_> = (0..=MAX_SESSION_CLAIM_BATCH)
        .map(|i| SessionClaimWire {
            object_id: (i as u128 + 1).to_le_bytes(),
            object_type: ObjectType::Slab as u8,
            wire_len: 100,
            wire_b3: [7; 32],
            claim_expiry: expiry,
            session_provenance: SessionClaimProvenanceWire {
                session_ref: [0xA7; 16],
                claim_seq: i as u64 + 1,
                first_seq: i as u64 + 1,
                last_seq: i as u64 + 1,
                account_generation: 1,
                key_epoch: 0,
            },
        })
        .collect();
    let body = serde_json::json!({"operation":"session_claim_batch", "claims": &claims[..MAX_SESSION_CLAIM_BATCH]});
    if serde_json::to_vec(&body).map_err(|e| e.to_string())?.len()
        > MAX_SESSION_CLAIM_BATCH * 512 + 64
    {
        return Err("claim body exceeds entry bound".into());
    }
    let accepted =
        account
            .client
            .post_v2(account.id, "session", &body, V2Credential::WorkerToken)?;
    assert_response(&accepted, 200, "exact refresh batch cap")?;
    let counters = require_counters(&accepted, "maximum refresh claims")?;
    eprintln!(
        "maximum refresh claims: {} entries, rows_read={}, rows_written={}",
        MAX_SESSION_CLAIM_BATCH, counters.rows_read, counters.rows_written
    );
    assert_bounded(
        Some(counters),
        // Each claim uses keyed lookups and a keyed insert. The row counter
        // includes the object's secondary-index maintenance (eight writes).
        MAX_SESSION_CLAIM_BATCH as u64 * 4 + 128,
        MAX_SESSION_CLAIM_BATCH as u64 * 8 + 128,
        "maximum refresh claims",
    )?;
    let refused = account.client.post_v2(
        account.id,
        "session",
        &serde_json::json!({"operation":"session_claim_batch", "claims": claims}),
        V2Credential::WorkerToken,
    )?;
    assert_reply(
        &refused,
        400,
        "session_claim_batch_size_invalid",
        "cap plus one",
    )?;
    let read = account.client.post_v2(account.id, "session", &serde_json::json!({"operation":"session_claim_watermark", "session_ref":([0xA7;16]), "account_generation":1}), V2Credential::WorkerToken)?;
    assert_response(&read, 200, "authoritative account claim watermark")?;
    if read.json()?["claim_seq"] != MAX_SESSION_CLAIM_BATCH as u64 {
        return Err(format!("wrong claim watermark: {}", read.text()));
    }
    assert_bounded(
        Some(require_counters(&read, "keyed watermark read")?),
        32,
        8,
        "keyed watermark read",
    )?;
    Ok(())
}

fn session_receipts_are_server_bounded_and_expired_puts_are_refused(
    harness: &ScenarioMutex<WorkerHarness>,
) -> Result<(), String> {
    let harness = harness.lock()?;
    let account = V2Account::create(&harness, 0xB6, 1_000_000)?;
    for (seq, lifetime) in [(1u64, 600_000u64), (2, 1500)] {
        let object_id = [seq as u8; 16];
        let wire = object_wire(account.id, object_id, seq as u8, ObjectType::Slab);
        let claim = PublishClaim {
            object_id,
            object_type: ObjectType::Slab as u8,
            wire_len: wire.len() as u64,
            wire_b3: *blake3::hash(&wire).as_bytes(),
        };
        let before = now_ms();
        let expiry = before + lifetime;
        let response = account.client.post_v2(account.id, "session", &session_claim_request(serde_json::json!({ "operation": "session_claim_batch", "claim": {
            "object_id": object_id, "object_type": claim.object_type, "state":"Claimed",
            "wire_len":claim.wire_len, "wire_b3":claim.wire_b3, "upload_seq":seq, "refcount":0,
            "unreferenced_since":null, "claim_expiry":expiry,
            "session_provenance":{"session_ref":([0xB6;16]), "claim_seq":seq, "first_seq":seq, "last_seq":seq, "account_generation":1, "key_epoch":0}
        } })), V2Credential::WorkerToken)?;
        assert_response(&response, 200, "session claim")?;
        let receipt: ClaimReceipt =
            serde_json::from_value(response.json()?["claim_receipt"].clone())
                .map_err(|error| error.to_string())?;
        if lifetime > 180_000 {
            if receipt.expires_at < before + 180_000 || receipt.expires_at > now_ms() + 180_000 {
                return Err(format!(
                    "receipt not server-bounded: {}",
                    receipt.expires_at
                ));
            }
            assert_response(
                &account.client.put_object_with_domain(
                    &object_id
                        .iter()
                        .map(|byte| format!("{byte:02x}"))
                        .collect::<String>(),
                    &wire,
                    Some((&receipt, &[claim])),
                    Some("session"),
                )?,
                200,
                "bounded receipt permits immediate PUT",
            )?;
        } else {
            std::thread::sleep(std::time::Duration::from_millis(
                expiry.saturating_sub(now_ms()) + 50,
            ));
            assert_refusal(
                &account.client.put_object_with_domain(
                    &object_id
                        .iter()
                        .map(|byte| format!("{byte:02x}"))
                        .collect::<String>(),
                    &wire,
                    Some((&receipt, &[claim])),
                    Some("session"),
                )?,
                409,
                "claim_receipt_expired",
                "expired receipt cannot upload",
            )?;
        }
    }
    Ok(())
}

fn test_clock_reaches_the_do_and_is_refused_without_its_binding(
    harness: &ScenarioMutex<WorkerHarness>,
) -> Result<(), String> {
    let harness = harness.lock()?;
    let account = V2Account::create(&harness, 0xB4, 1_000_000)?;
    let clock = now_ms() + 2500;
    let response = account.client.post_v2_with_header(account.id, "session", &session_claim_request(serde_json::json!({ "operation": "session_claim_batch", "claim": {
        "object_id": ([1;16]), "object_type":ObjectType::Slab as u8, "state":"Claimed", "wire_len":100, "wire_b3":([2;32]),
        "upload_seq":1, "refcount":0, "unreferenced_since":null, "claim_expiry":clock+600_000,
        "session_provenance":{"session_ref":([3;16]), "claim_seq":1, "first_seq":1, "last_seq":1, "account_generation":1, "key_epoch":0}
    } })), V2Credential::WorkerToken, "x-engram-test-now-ms", &clock.to_string())?;
    assert_response(&response, 200, "claim at test clock")?;
    let receipt: ClaimReceipt = serde_json::from_value(response.json()?["claim_receipt"].clone())
        .map_err(|error| error.to_string())?;
    if receipt.expires_at != clock + 180_000 {
        return Err("test clock did not reach the account object".into());
    }
    let RuntimeAvailability::Available(wrangler) = runtime_availability() else {
        return Err("required runtime unavailable".into());
    };
    let production = WorkerHarness::start_without_test_clock(wrangler, &[])?;
    let http = engram_worker_harness::local_http_client()
        .no_proxy()
        .build()
        .map_err(|error| error.to_string())?;
    let response = send_http(
        http.get(format!("{}/health", production.base_url()))
            .header("x-engram-test-now-ms", clock.to_string()),
    )?;
    assert_response(
        &response,
        403,
        "production configuration refuses a clock override",
    )?;
    let body: serde_json::Value =
        serde_json::from_slice(&response.body).map_err(|error| error.to_string())?;
    if body["code"] != "test_clock_not_enabled" {
        return Err(format!("wrong clock refusal: {body}"));
    }
    Ok(())
}

fn alarm_retries_an_early_failure(harness: &ScenarioMutex<WorkerHarness>) -> Result<(), String> {
    let harness = harness.lock()?;
    let account = V2Account::create(&harness, 0xa4, 1_000_000)?;
    test_usage(&account, serde_json::json!({"op":"alarm_fail_once"}))?;
    // The runtime's alarm retry backoff is not ours to time, so poll for the
    // second attempt rather than sleeping a fixed interval that load can exceed.
    wait_for(
        &account,
        "failed alarm runs again without a client rearming it",
        |account| {
            let response = account.client.post_v2(
                account.id,
                "test-usage?quiet=1",
                &serde_json::json!({"op":"alarm_attempts"}),
                V2Credential::AccountJwt,
            )?;
            assert_response(&response, 200, "alarm probe")?;
            Ok(response.json()?["attempts"].as_u64() >= Some(2))
        },
    )
}

fn publication_page_rolls_back_mid_page_failure(
    harness: &ScenarioMutex<WorkerHarness>,
) -> Result<(), String> {
    let harness = harness.lock()?;
    let mut account = V2Account::create(&harness, 0xc2, 1_000_000)?;
    let response = account.publish(&PublishRequest::Reserve {
        pub_id: [0xc2; 16],
        bytes: 1234,
        expires_at: now_ms() + 1500,
    })?;
    assert_response(&response, 200, "reserve atomicity fixture")?;
    test_usage(
        &account,
        serde_json::json!({"op":"publication_failure","on":true}),
    )?;
    std::thread::sleep(std::time::Duration::from_millis(3500));
    assert_equal(
        account.client.state(account.id)?.json()?["used_bytes"].as_u64(),
        Some(1234),
        "failed expiry page rolls back its earlier quota refund",
    )?;
    test_usage(
        &account,
        serde_json::json!({"op":"publication_failure","on":false}),
    )?;
    wait_for(&account, "one eventual refund", |account| {
        Ok(account.client.state(account.id)?.json()?["used_bytes"].as_u64() == Some(0))
    })?;
    std::thread::sleep(std::time::Duration::from_millis(1200));
    assert_equal(
        account.client.state(account.id)?.json()?["used_bytes"].as_u64(),
        Some(0),
        "expiry retry refunds exactly once",
    )
}

fn purge_drains_partial_hour_and_keeps_refused_facts(
    harness: &ScenarioMutex<WorkerHarness>,
) -> Result<(), String> {
    let mut harness = harness.lock()?;
    for refused in [false, true] {
        let mut account =
            V2Account::create(&harness, if refused { 0xc4 } else { 0xc3 }, 1_000_000)?;
        stub(&account, "reset", serde_json::json!({}))?;
        if refused {
            stub(
                &account,
                "rules",
                serde_json::json!({"worker_requests":"rejected"}),
            )?;
        }
        let current_hour = hour_of(now_ms());
        assert_response(
            &account.client.state(account.id)?,
            200,
            "request just before purge",
        )?;
        assert_response(
            &account.lifecycle_act(engram_core::control::LifecycleAct::PurgeRequest)?,
            200,
            "purge request",
        )?;
        let response = account
            .client
            .delete_v2(account.id, "purge", V2Credential::WorkerToken)?;
        assert_response(&response, 200, "purge final slice")?;
        assert_equal(
            response.json()?["complete"].as_bool(),
            Some(!refused),
            "purge completion requires every fact's acknowledgement",
        )?;
        let events = received_events(&account)?;
        let state = harness.account_rows(account.id, "SELECT COUNT(*) FROM v2_control_chain")?;
        let count = state[0][0]
            .as_deref()
            .unwrap_or("0")
            .parse::<u64>()
            .map_err(|e| e.to_string())?;
        assert_equal(count > 0, refused, "account state survives refused ingest")?;
        let partial = events_for(&events, "worker_requests")
            .filter(|event| event["periodStart"].as_str() == Some(iso_hour(current_hour).as_str()))
            .collect::<Vec<_>>();
        if partial.is_empty() || total(&events, "worker_requests")? == 0 {
            return Err(format!(
                "purge did not deliver its partial-hour usage: {events:?}"
            ));
        }
        if refused {
            let retry = account
                .client
                .delete_v2(account.id, "purge", V2Credential::WorkerToken)?;
            assert_response(&retry, 200, "refused purge retry")?;
            assert_equal(
                retry.json()?["complete"].as_bool(),
                Some(false),
                "flagged facts are never deleted by a retry",
            )?;
        }
    }
    Ok(())
}

fn late_upload_sweep_preserves_new_account_objects(
    harness: &ScenarioMutex<WorkerHarness>,
) -> Result<(), String> {
    let mut harness = harness.lock()?;
    for reenroll in [false, true] {
        let marker = if reenroll { 0xc6 } else { 0xc5 };
        let mut old = V2Account::create(&harness, marker, 1_000_000)?;
        stub(&old, "reset", serde_json::json!({}))?;
        let object_id = [marker; 16];
        let wire = object_wire(old.id, object_id, marker, ObjectType::Chunk);
        let claims = vec![claim_for(object_id, ObjectType::Chunk, &wire)];
        let expiry = now_ms() + 600_000;
        let _receipt = old.reserve_and_claim([marker.wrapping_add(1); 16], expiry, claims)?;
        let session = [marker; 16];
        let lease = old.client.post_v2(old.id, "session", &serde_json::json!({"operation":"lease_acquire", "session_ref":session, "acquire_id":([marker;16]), "holder":old.pseudonym, "expires_at":now_ms()+60_000, "force":false}), V2Credential::WorkerToken)?;
        assert_response(&lease, 200, "session residue fixture")?;
        let alarm = test_usage(
            &old,
            serde_json::json!({"op":"session_alarm", "session":real_worker::hex(&session), "arm":true}),
        )?;
        assert_equal(
            alarm["alarm"].is_null(),
            false,
            "session alarm fixture is scheduled",
        )?;
        let before = harness.session_row_residue(old.id, session)?;
        if !before.iter().any(|(_, count)| *count > 0) {
            return Err("session residue fixture was empty".into());
        }
        assert_response(
            &old.lifecycle_act(engram_core::control::LifecycleAct::PurgeRequest)?,
            200,
            "late-upload purge request",
        )?;
        let purged = old
            .client
            .delete_v2(old.id, "purge", V2Credential::WorkerToken)?;
        assert_response(
            &purged,
            200,
            &format!(
                "purge does not wait for outstanding receipt expiry: {}",
                purged.text()
            ),
        )?;
        assert_equal(
            purged.json()?["complete"].as_bool(),
            Some(true),
            "user purge completes before receipt expires",
        )?;
        let after = harness.session_row_residue(old.id, session)?;
        if after.iter().any(|(_, count)| *count != 0) {
            return Err(format!("purge left session residue: {after:?}"));
        }
        let alarm = old.client.post_v2(
            old.id,
            "test-usage?quiet=1",
            &serde_json::json!({"op":"session_alarm", "session":real_worker::hex(&session)}),
            V2Credential::AccountJwt,
        )?;
        assert_response(&alarm, 200, "session alarm after purge")?;
        assert_equal(
            alarm.json()?["alarm"].is_null(),
            true,
            "purge clears session alarms",
        )?;
        let new_id = [marker.wrapping_add(2); 16];
        // Model a receipted PUT whose R2 write completes after the last purge
        // listing. The upload was admitted earlier; only its landing is delayed.
        let late_key = format!(
            "{}/{}",
            real_worker::hex(&old.id),
            real_worker::hex(&object_id)
        );
        harness.put_r2_fixture(&late_key, &wire)?;
        let before = old.client.post_v2_with_header(
            old.id,
            "test-usage?quiet=1",
            &serde_json::json!({"op":"followup"}),
            V2Credential::AccountJwt,
            "x-engram-test-now-ms",
            &(expiry + 179_999).to_string(),
        )?;
        assert_response(&before, 200, "follow-up before final deadline")?;
        assert_equal(
            before.json()?["ran"].as_bool(),
            Some(false),
            "sweep waits through edge upload bound",
        )?;
        let after = old.client.post_v2_with_header(
            old.id,
            "test-usage?quiet=1",
            &serde_json::json!({"op":"followup"}),
            V2Credential::AccountJwt,
            "x-engram-test-now-ms",
            &(expiry + 180_001).to_string(),
        )?;
        assert_response(&after, 200, "follow-up after final deadline")?;
        assert_equal(
            after.json()?["ran"].as_bool(),
            Some(true),
            "stored follow-up survives purge",
        )?;
        finish_followup(&old, expiry)?;
        if old.r2_object(&object_id)?.is_some() {
            return Err("late pre-purge upload survived the final sweep".into());
        }
        // The new account is created only after the final sweep has cleared
        // the purge follow-up checkpoint; before that, ownership is refused.
        if reenroll {
            let mut new = V2Account::create(&harness, marker, 1_000_000)?;
            let new_wire = object_wire(new.id, new_id, marker, ObjectType::Chunk);
            let new_claims = vec![claim_for(new_id, ObjectType::Chunk, &new_wire)];
            let receipt = new.reserve_and_claim(
                [marker.wrapping_add(3); 16],
                expiry + 600_000,
                new_claims.clone(),
            )?;
            assert_response(
                &new.client.put_object(
                    &real_worker::hex(&new_id),
                    &new_wire,
                    Some((&receipt, &new_claims)),
                )?,
                200,
                "new account's claimed upload after follow-up",
            )?;
        }
        if reenroll && old.r2_object(&new_id)?.is_none() {
            return Err("follow-up deleted the new account's owned upload".into());
        }
    }
    Ok(())
}

fn purge_with_followup(account: &mut V2Account) -> Result<u64, String> {
    let expiry = now_ms() + 600_000;
    let object = [0x72; 16];
    let wire = object_wire(account.id, object, 0x72, ObjectType::Chunk);
    account.reserve_and_claim(
        [0x73; 16],
        expiry,
        vec![claim_for(object, ObjectType::Chunk, &wire)],
    )?;
    assert_response(
        &account.lifecycle_act(engram_core::control::LifecycleAct::PurgeRequest)?,
        200,
        "request follow-up purge",
    )?;
    let wiped = account
        .client
        .delete_v2(account.id, "purge", V2Credential::WorkerToken)?;
    assert_response(&wiped, 200, "wipe account")?;
    assert_equal(
        wiped.json()?["complete"].as_bool(),
        Some(true),
        "wipe is ready",
    )?;
    Ok(expiry)
}

fn finish_followup(account: &V2Account, expiry: u64) -> Result<(), String> {
    for _ in 0..32 {
        let swept = account.client.post_v2_with_header(
            account.id,
            "test-usage?quiet=1",
            &serde_json::json!({"op":"followup"}),
            V2Credential::AccountJwt,
            "x-engram-test-now-ms",
            &(expiry + 180_001).to_string(),
        )?;
        assert_response(&swept, 200, "final purge sweep")?;
        if swept.json()?["pending"].as_bool() == Some(false) {
            return Ok(());
        }
    }
    Err("follow-up checkpoint did not clear after bounded sweep pages".into())
}

fn purge_followup_refuses_reenrollment_until_sweep_finishes(
    harness: &ScenarioMutex<WorkerHarness>,
) -> Result<(), String> {
    let mut harness = harness.lock()?;
    let mut account = V2Account::create(&harness, 0x33, 1_000_000)?;
    let expiry = purge_with_followup(&mut account)?;
    // Restart the runtime first: the refusal below must come from the purge
    // follow-up checkpoint in durable storage, not from in-memory state that
    // a restart would lose.
    harness.restart()?;
    let locator = [0xa4; 32];
    let mut wire = vec![0xa5; 96];
    wire[..4].copy_from_slice(b"ENGW");
    let attempted = account
        .client
        .put_wrapper(&locator, &wire, V2Credential::AccountJwt)?;
    if attempted.status == 200 {
        finish_followup(&account, expiry)?;
        let after = account
            .client
            .get_wrapper(&locator, V2Credential::AccountJwt)?;
        return Err(format!("pre-genesis wrapper is fenced: expected HTTP 409 purge_followup_pending, got 200; swept wrapper HTTP {}", after.status));
    }
    assert_refusal(
        &attempted,
        409,
        "purge_followup_pending",
        "pre-genesis wrapper is fenced",
    )?;
    assert_response(
        &account
            .client
            .get_wrapper(&locator, V2Credential::AccountJwt)?,
        404,
        "refused wrapper created no bytes",
    )?;
    for route in [
        "lifecycle",
        "publish",
        "session",
        "session-index/01010101010101010101010101010101/02020202020202020202020202020202/declare",
    ] {
        assert_refusal(
            &account.client.post_v2(
                account.id,
                route,
                &serde_json::json!({}),
                if route == "lifecycle" {
                    V2Credential::AccountJwt
                } else {
                    V2Credential::WorkerToken
                },
            )?,
            409,
            "purge_followup_pending",
            route,
        )?;
    }
    finish_followup(&account, expiry)?;
    assert_response(
        &account
            .client
            .put_wrapper(&locator, &wire, V2Credential::AccountJwt)?,
        200,
        "wrapper bind after sweep",
    )?;
    V2Account::create(&harness, 0x33, 1_000_000)?;
    let read = account
        .client
        .get_wrapper(&locator, V2Credential::AccountJwt)?;
    assert_response(&read, 200, "re-enrolled wrapper survives")?;
    assert_equal(read.body, wire, "re-enrolled wrapper bytes")
}

fn purge_followup_preserves_pre_genesis_ownership(
    harness: &ScenarioMutex<WorkerHarness>,
) -> Result<(), String> {
    let mut harness = harness.lock()?;
    let mut account = V2Account::create(&harness, 0x34, 1_000_000)?;
    let expiry = purge_with_followup(&mut account)?;
    let locator = [0xa7; 32];
    let mut wire = vec![0xa8; 96];
    wire[..4].copy_from_slice(b"ENGW");
    // Insert the wrapper's v2_wrappers row without creating an account, then
    // place its bytes in R2. The final purge sweep must preserve keys with an
    // owner even before genesis. Normal wrapper-bind requests are now refused
    // until this sweep finishes, so this test seeds the row directly to test
    // ownership lookup separately from that refusal. The real pre-genesis
    // writer path is covered by edge_bootstrap_wrappers_are_charged_at_genesis.
    test_usage(
        &account,
        serde_json::json!({"op":"seed_followup_wrapper", "row":{
            "locator":locator, "wire_b3":blake3::hash(&wire).as_bytes(), "wire_len":wire.len()
        }}),
    )?;
    harness.put_r2_fixture(
        &format!(
            "{}/wrapper/{}",
            real_worker::hex(&account.id),
            real_worker::hex(&locator)
        ),
        &wire,
    )?;
    assert_response(
        &account.client.state(account.id)?,
        404,
        "ownership exists before genesis",
    )?;
    finish_followup(&account, expiry)?;
    let read = account
        .client
        .get_wrapper(&locator, V2Credential::AccountJwt)?;
    assert_response(&read, 200, "pre-genesis ownership must preserve wrapper")?;
    assert_equal(read.body, wire, "owned pre-genesis wrapper bytes")
}

fn purge_pause(account: &V2Account, stage: &str, armed: Option<bool>) -> Result<bool, String> {
    let response = test_usage(
        account,
        serde_json::json!({"op":"purge_pause", "stage":stage, "armed":armed}),
    )?;
    Ok(response["entered"].as_bool() == Some(true))
}

fn purge_fences_suspended_request_bookkeeping(
    harness: &ScenarioMutex<WorkerHarness>,
) -> Result<(), String> {
    let mut harness = harness.lock()?;
    for (marker, reenroll) in [(0x4b, false), (0x4c, true)] {
        let mut old = V2Account::create(&harness, marker, 1_000_000)?;
        let old_origin = usage_state(&old)?["metered_since"].clone();
        purge_pause(&old, "request_dispatch", Some(true))?;
        let client = harness.client_for_account(old.id)?;
        let id = old.id;
        let suspended = std::thread::spawn(move || {
            client.post_v2(
                id,
                "test-usage",
                &serde_json::json!({"op":"paused_request"}),
                V2Credential::AccountJwt,
            )
        });
        let interleave = (|| -> Result<_, String> {
            wait_for(&old, "request suspended in dispatch", |account| {
                purge_pause(account, "request_dispatch", None)
            })?;
            let expiry = purge_with_followup(&mut old)?;
            finish_followup(&old, expiry)?;
            if reenroll {
                let new = V2Account::create(&harness, marker, 1_000_000)?;
                let origin = usage_state(&new)?["metered_since"].clone();
                assert_ne!(
                    origin, old_origin,
                    "re-genesis must establish a fresh metered_since"
                );
                let counts = new
                    .client
                    .post_v2(
                        new.id,
                        "test-usage?quiet=1",
                        &serde_json::json!({"op":"counts"}),
                        V2Credential::AccountJwt,
                    )?
                    .json()?["do_requests"]
                    .clone();
                Ok(Some((new, origin, counts)))
            } else {
                Ok(None)
            }
        })();
        old.client.post_v2(
            old.id,
            "test-usage?quiet=1",
            &serde_json::json!({"op":"purge_pause","stage":"request_dispatch","armed":false}),
            V2Credential::AccountJwt,
        )?;
        let response = suspended
            .join()
            .map_err(|_| "suspended request panicked")??;
        let new = interleave?;
        assert_response(&response, 200, "old dispatch still serves its response")?;
        if let Some((new, origin, counts)) = new {
            let after = new
                .client
                .post_v2(
                    new.id,
                    "test-usage?quiet=1",
                    &serde_json::json!({"op":"counts"}),
                    V2Credential::AccountJwt,
                )?
                .json()?["do_requests"]
                .clone();
            assert_eq!(
                after, counts,
                "stale request must not meter the new enrollment"
            );
            assert_eq!(
                usage_state(&new)?["metered_since"],
                origin,
                "old request must not move the new metering origin"
            );
        } else {
            let state = old
                .client
                .get_v2(old.id, "state", V2Credential::AccountJwt)?;
            assert_response(&state, 404, "purged account stays absent")?;
            assert_eq!(
                state.header("x-engram-test-alarm"),
                Some("none"),
                "stale request must not arm the purged account alarm"
            );
            let rows = harness.account_rows(old.id, "SELECT (SELECT count(*) FROM v2_usage_open)+(SELECT count(*) FROM v2_usage_meta)+(SELECT count(*) FROM v2_usage_origin)+(SELECT count(*) FROM v2_account_identity)")?;
            assert_eq!(
                rows[0][0].as_deref(),
                Some("0"),
                "stale request must not recreate usage or identity after purge"
            );
            let new = V2Account::create(&harness, marker, 1_000_000)?;
            assert_ne!(
                usage_state(&new)?["metered_since"],
                old_origin,
                "purge must erase the set-once usage origin"
            );
        }
    }
    Ok(())
}

fn purge_followup_refuses_inflight_wrapper_commit(
    harness: &ScenarioMutex<WorkerHarness>,
) -> Result<(), String> {
    let mut harness = harness.lock()?;
    let mut account = V2Account::create(&harness, 0x35, 1_000_000)?;
    let locator = [0xaa; 32];
    let mut wire = vec![0xab; 96];
    wire[..4].copy_from_slice(b"ENGW");
    purge_pause(&account, "wrapper_put", Some(true))?;
    purge_pause(&account, "wrapper_commit", Some(true))?;
    let writer_client = harness.client_for_account(account.id)?;
    std::thread::scope(|scope| -> Result<(), String> {
        let writer =
            scope.spawn(|| writer_client.put_wrapper(&locator, &wire, V2Credential::AccountJwt));
        wait_for(&account, "writer passed entry", |a| {
            purge_pause(a, "wrapper_put", None)
        })?;
        let expiry = purge_with_followup(&mut account)?;
        purge_pause(&account, "wrapper_put", Some(false))?;
        wait_for(&account, "late PUT landed", |a| {
            purge_pause(a, "wrapper_commit", None)
        })?;
        purge_pause(&account, "followup_delete", Some(true))?;
        let sweep_account = &account;
        let sweep = scope.spawn(move || finish_followup(sweep_account, expiry));
        wait_for(&account, "sweep selected delete set", |a| {
            purge_pause(a, "followup_delete", None)
        })?;
        purge_pause(&account, "wrapper_commit", Some(false))?;
        let result = writer.join().map_err(|_| "writer panicked")??;
        // Always release the sweep before reporting an assertion failure.
        purge_pause(&account, "followup_delete", Some(false))?;
        sweep.join().map_err(|_| "sweep panicked")??;
        assert_refusal(
            &result,
            409,
            "purge_followup_pending",
            "in-flight writer cannot commit ownership",
        )?;
        assert_response(
            &account
                .client
                .get_wrapper(&locator, V2Credential::AccountJwt)?,
            404,
            "refused in-flight upload was removed",
        )?;
        Ok(())
    })?;
    let rows = harness.account_rows(account.id, "SELECT count(*) FROM v2_wrappers")?;
    assert_equal(
        rows,
        vec![vec![Some("0".into())]],
        "refused writer leaves no ownership",
    )
}

fn purge_followup_reclaims_wrapper_after_failed_rollback(
    harness: &ScenarioMutex<WorkerHarness>,
) -> Result<(), String> {
    let mut harness = harness.lock()?;
    let mut account = V2Account::create(&harness, 0x36, 1_000_000)?;
    let locator = [0xac; 32];
    let mut wire = vec![0xad; 96];
    wire[..4].copy_from_slice(b"ENGW");
    purge_pause(&account, "wrapper_put", Some(true))?;
    test_usage(
        &account,
        serde_json::json!({"op":"wrapper_rollback_failure", "on":true}),
    )?;
    let client = harness.client_for_account(account.id)?;
    std::thread::scope(|scope| -> Result<(), String> {
        let writer = scope.spawn(|| client.put_wrapper(&locator, &wire, V2Credential::AccountJwt));
        wait_for(&account, "admitted writer before PUT", |a| {
            purge_pause(a, "wrapper_put", None)
        })?;
        let expiry = purge_with_followup(&mut account)?;
        purge_pause(&account, "followup_drain", Some(true))?;
        let sweep_account = &account;
        let sweep = scope.spawn(move || finish_followup(sweep_account, expiry));
        wait_for(&account, "terminal listing missed in-flight wrapper", |a| {
            purge_pause(a, "followup_drain", None)
        })?;
        purge_pause(&account, "wrapper_put", Some(false))?;
        let refused = writer.join().map_err(|_| "wrapper writer panicked")??;
        let failures = test_usage(
            &account,
            serde_json::json!({"op":"wrapper_rollback_failure"}),
        )?;
        let orphan = account
            .client
            .get_wrapper(&locator, V2Credential::AccountJwt)?;
        // Release the sweep before reporting assertions so its thread can finish.
        purge_pause(&account, "followup_drain", Some(false))?;
        sweep.join().map_err(|_| "wrapper sweep panicked")??;
        assert_refusal(
            &refused,
            409,
            "purge_followup_pending",
            "late wrapper ownership refused",
        )?;
        assert_equal(
            failures["failures"].as_u64(),
            Some(1),
            "rollback DELETE failure executed",
        )?;
        assert_response(
            &orphan,
            200,
            "failed rollback leaves bytes for verification pass",
        )?;
        assert_equal(
            test_usage(&account, serde_json::json!({"op":"followup"}))?["pending"].as_bool(),
            Some(false),
            "follow-up cleared after verification pass",
        )?;
        assert_response(
            &account
                .client
                .get_wrapper(&locator, V2Credential::AccountJwt)?,
            404,
            "post-drain wrapper sweep must remove orphan",
        )?;
        Ok(())
    })?;
    let rows = harness.account_rows(account.id, "SELECT count(*) FROM v2_wrappers")?;
    assert_equal(
        rows,
        vec![vec![Some("0".into())]],
        "orphan had no ownership",
    )
}

fn get_does_not_wait_for_a_failing_meter(
    harness: &ScenarioMutex<WorkerHarness>,
) -> Result<(), String> {
    let mut harness = harness.lock()?;
    let account = V2Account::create(&harness, 0xa8, 1_000_000)?;
    let id = [0xa8; 16];
    let bytes = vec![0x57; 1024 * 1024];
    let key = format!(
        "{}/{}",
        real_worker::hex(&account.id),
        real_worker::hex(&id)
    );
    harness.put_r2_fixture(&key, &bytes)?;
    let locator = [0xc8; 32];
    harness.put_r2_fixture(
        &format!(
            "{}/wrapper/{}",
            real_worker::hex(&account.id),
            real_worker::hex(&locator)
        ),
        &bytes,
    )?;
    test_usage(
        &account,
        serde_json::json!({"op":"refuse_meter","on":true,"delay_ms":5000}),
    )?;
    let mut delays = Vec::new();
    for wrapper in [false, true] {
        let started = std::time::Instant::now();
        let response = if wrapper {
            account
                .client
                .get_wrapper(&locator, V2Credential::AccountJwt)?
        } else {
            // The pin header selects object metering. No restore attribution
            // can occur because the account is configured to refuse the meter.
            pinned_object_get(&harness, &account, &id, &[0xa8; 16])?
        };
        assert_response(&response, 200, "GET with delayed failing meter")?;
        assert_equal(response.body, bytes.clone(), "streamed body is unchanged")?;
        if started.elapsed() >= std::time::Duration::from_millis(3000) {
            delays.push(format!("GET waited for its meter (wrapper={wrapper})"));
        }
    }
    if delays.is_empty() {
        Ok(())
    } else {
        Err(delays.join("; "))
    }
}

fn session_and_reconstruction_usage_is_billed(
    harness: &ScenarioMutex<WorkerHarness>,
) -> Result<(), String> {
    let mut harness = harness.lock()?;
    let account = V2Account::create(&harness, 0xc9, 1_000_000)?;
    let session = [0xc9; 16];
    let object_id = [0xca; 16];
    let wire = object_wire(account.id, object_id, 0xc9, ObjectType::Slab);
    let claim = claim_for(object_id, ObjectType::Slab, &wire);
    let response = account.client.post_v2(account.id, "session", &session_claim_request(serde_json::json!({ "operation": "session_claim_batch", "claim": {
        "object_id":object_id, "object_type":claim.object_type, "state":"Claimed", "wire_len":claim.wire_len, "wire_b3":claim.wire_b3, "upload_seq":1, "refcount":0, "unreferenced_since":null,
        "claim_expiry":now_ms()+600_000, "session_provenance":{"session_ref":session,"claim_seq":1,"first_seq":1,"last_seq":1,"account_generation":1,"key_epoch":0}
    } })), V2Credential::WorkerToken)?;
    assert_response(&response, 200, "billing session claim")?;
    let receipt: ClaimReceipt = serde_json::from_value(response.json()?["claim_receipt"].clone())
        .map_err(|e| e.to_string())?;
    assert_response(
        &account.client.put_object_with_domain(
            &real_worker::hex(&object_id),
            &wire,
            Some((&receipt, &[claim])),
            Some("session"),
        )?,
        200,
        "billing session PUT",
    )?;
    let before = quiet_integrity_usage_totals(&account)?;
    let response = account.client.post_v2(account.id, "session", &serde_json::json!({"operation":"session_roots_attest", "token_seq":0, "session_ref":session, "device":account.pseudonym, "roots":[object_id]}), V2Credential::WorkerToken)?;
    assert_response(&response, 200, "billing roots HEAD and session-object work")?;
    let after = quiet_integrity_usage_totals(&account)?;
    assert_equal(
        after[0] - before[0],
        1,
        "session attestation bills every HEAD",
    )?;
    assert_equal(
        quiet_usage_counts(&account)?["session_do_requests"].as_u64(),
        Some(1),
        "session contributes exactly one request to the billable counter",
    )?;
    // Account alarms may interleave with the request and are billable too.
    if after[1] - before[1] < 2 {
        return Err("account and session requests were not both billed".into());
    }
    if after[2] <= before[2] || after[3] <= before[3] {
        return Err(format!(
            "session SQL was not metered: before={before:?} after={after:?}"
        ));
    }
    let missing = [0xcb; 16];
    let intent = serde_json::json!({"object_id":missing,"wire_b3":([0;32]),"episode_seq":77});
    harness.put_r2_fixture(
        &format!("{}/retired/1/77", real_worker::hex(&account.id)),
        &serde_json::to_vec(&intent).unwrap(),
    )?;
    let before = integrity_usage_totals(&mut harness, account.id)?;
    let response = account.client.post_v2(account.id, "reclamation", &serde_json::json!({"operation":"reconstruction_begin","account_generation":1,"episode_seq":77,"payload":{"object_id":missing,"object_type":ObjectType::Chunk as u8,"wire_len":1,"wire_b3":([0;32])}}), V2Credential::WorkerToken)?;
    assert_refusal(
        &response,
        409,
        "inventory_payload_missing",
        "reconstruction miss",
    )?;
    let after = integrity_usage_totals(&mut harness, account.id)?;
    assert_equal(
        after[0] - before[0],
        2,
        "reconstruction bills both the intent GET and the payload miss",
    )
}

fn integrity_usage_totals(
    harness: &mut WorkerHarness,
    account: [u8; 16],
) -> Result<[u64; 4], String> {
    let rows = harness.account_rows(account, "SELECT COALESCE(SUM(r2_class_b_ops),0), COALESCE(SUM(do_requests),0), COALESCE(SUM(do_sql_rows_read),0), COALESCE(SUM(do_sql_rows_written),0) FROM v2_usage_open")?;
    let mut totals = [0; 4];
    for (index, value) in rows[0].iter().enumerate() {
        totals[index] = value
            .as_deref()
            .unwrap_or("0")
            .parse::<u64>()
            .map_err(|e| e.to_string())?;
    }
    Ok(totals)
}

fn purge_wipe_resumes_after_restart_with_bounded_slices(
    harness: &ScenarioMutex<WorkerHarness>,
) -> Result<(), String> {
    let mut harness = harness.lock()?;
    let mut account = V2Account::create(&harness, 0xd9, 1_000_000)?;
    populate_v2_entries(&mut account, 700)?;
    test_usage(&account, serde_json::json!({"op":"seed_purge_kv"}))?;
    let object = [0xdb; 16];
    let wire = object_wire(account.id, object, 0xdb, ObjectType::Chunk);
    account.reserve_and_claim(
        [0xda; 16],
        now_ms() + 600_000,
        vec![claim_for(object, ObjectType::Chunk, &wire)],
    )?;
    assert_response(
        &account.lifecycle_act(engram_core::control::LifecycleAct::PurgeRequest)?,
        200,
        "bounded wipe purge request",
    )?;
    let first = account
        .client
        .delete_v2(account.id, "purge", V2Credential::WorkerToken)?;
    assert_response(&first, 200, "first bounded wipe slice")?;
    assert_bounded(first.row_counters(), 2048, 512, "first bounded wipe slice")?;
    assert_equal(
        first.json()?["complete"].as_bool(),
        Some(false),
        "large wipe remains incomplete after one bounded slice",
    )?;
    // Stopping the Worker for the residue read discards every in-memory flag.
    // The next DELETE must resume from the durable checkpoint without schema
    // preparation backfilling counters from a partially deleted account.
    let residue = harness
        .v2_row_residue(account.id)?
        .ok_or("wipe database vanished before completion")?;
    // The restart may also deliver an armed wipe alarm before the next client request.
    // A completed background wipe is valid only if the residue check proves it empty.
    let mut complete = residue.iter().all(|(_, count)| *count == 0);
    if !complete
        && !residue
            .iter()
            .any(|(name, count)| name == "v2_generation_entries" && *count > 0)
    {
        return Err("first slice did not leave the large row family for later pages".into());
    }
    for _ in 0..16 {
        if complete {
            break;
        }
        let response = account
            .client
            .delete_v2(account.id, "purge", V2Credential::WorkerToken)?;
        if response.status == 404 {
            complete = true;
            break;
        }
        assert_response(&response, 200, "resumed bounded wipe slice")?;
        assert_bounded(
            response.row_counters(),
            2048,
            512,
            "resumed bounded wipe slice",
        )?;
        if response.json()?["complete"].as_bool() == Some(true) {
            complete = true;
            break;
        }
        let state = account.client.state(account.id)?;
        if state.status == 404 {
            complete = true;
            break;
        }
        assert_response(
            &state,
            409,
            "account remains fenced between SQL and KV wipe pages",
        )?;
    }
    if !complete {
        return Err("bounded wipe did not converge after restart".into());
    }
    let residue = harness
        .v2_row_residue(account.id)?
        .ok_or("wipe residue database absent")?;
    if residue.iter().any(|(_, count)| *count != 0) {
        return Err(format!("bounded wipe left rows: {residue:?}"));
    }
    let response = account.client.post_v2_with_header(
        account.id,
        "test-usage?quiet=1",
        &serde_json::json!({"op":"followup"}),
        V2Credential::AccountJwt,
        "x-engram-test-now-ms",
        &(now_ms() + 900_000).to_string(),
    )?;
    assert_response(&response, 200, "follow-up after resumed wipe")?;
    assert_equal(
        response.json()?["ran"].as_bool(),
        Some(true),
        "the follow-up obligation survived every wipe checkpoint",
    )
}

// These clients seal real plaintext; the Worker receives only the signed binary envelope.
struct AgentClient {
    account: V2Account,
    seq: u64,
    http: reqwest::blocking::Client,
    base: String,
}
impl AgentClient {
    fn new(harness: &WorkerHarness, marker: u8) -> Result<Self, String> {
        Self::with_quota(harness, marker, 1_000_000)
    }
    fn with_quota(harness: &WorkerHarness, marker: u8, quota_bytes: u64) -> Result<Self, String> {
        Ok(Self {
            account: V2Account::create(harness, marker, quota_bytes)?,
            seq: 0,
            http: engram_worker_harness::local_http_client()
                .no_proxy()
                .build()
                .map_err(|e| e.to_string())?,
            base: harness.base_url().to_string(),
        })
    }
    fn common(&self) -> engram_core::agent_sync::CommonHeader {
        use engram_core::agent_sync::*;
        CommonHeader {
            envelope_version: ENVELOPE_VERSION,
            account_id: self.account.id,
            signer: self.account.device.verifying_key().to_bytes(),
            control_head: self.account.control_head,
            control_seq: self.seq,
            key_id: KeyId { epoch: 0 },
            nonce: fresh_nonce().unwrap(),
        }
    }
    fn log(&self, id: u8, head: u64, data: Vec<u8>) -> engram_core::agent_sync::MutationRequest {
        use engram_core::agent_sync::*;
        let id = [id; 16];
        let entry = Entry {
            kind: if head.is_multiple_of(2) {
                EntryKind::Change
            } else {
                EntryKind::Snapshot
            },
            data,
        };
        let digest = StableKeys::from_epoch_zero(Some(&[0x42; 32]))
            .unwrap()
            .request_digest(&DigestRequest::Append {
                id: &id,
                signer: &self.account.pseudonym,
                expected_head: head,
                entry: &entry,
            })
            .unwrap();
        MutationRequest {
            request_id: id,
            digest,
            envelope: seal_log(
                Header::Log {
                    common: self.common(),
                    entry_id: id,
                    position: head + 1,
                },
                &entry,
                &[0x42; 32],
                &self.account.device,
            )
            .unwrap(),
        }
    }
    fn record(
        &self,
        id: u8,
        expected_version: u64,
        row_key: [u8; 32],
        body: &[u8],
    ) -> engram_core::agent_sync::RecordMutationRequest {
        self.sealed_record([id; 16], expected_version, row_key, body, &[0x42; 32])
    }
    /// A record CAS sealed under `bmk`. The Worker never opens a record, so a
    /// key other than the account's yields a record it stores but no device of
    /// this account can open.
    fn sealed_record(
        &self,
        request_id: [u8; 16],
        expected_version: u64,
        row_key: [u8; 32],
        body: &[u8],
        bmk: &[u8; 32],
    ) -> engram_core::agent_sync::RecordMutationRequest {
        use engram_core::agent_sync::*;
        RecordMutationRequest {
            request_id,
            digest: StableKeys::from_epoch_zero(Some(bmk))
                .unwrap()
                .request_digest(&DigestRequest::Record {
                    id: &request_id,
                    signer: &self.account.pseudonym,
                    expected_version,
                    row_key: &row_key,
                    body,
                })
                .unwrap(),
            envelope: seal_record(
                RecordHeader {
                    common: self.common(),
                    row_key,
                    version: expected_version + 1,
                },
                body,
                bmk,
                &self.account.device,
            )
            .unwrap(),
        }
    }
    fn url(&self, path: &str) -> String {
        format!("{}/a/{}/{}", self.base, hex(&self.account.id), path)
    }
    fn send(&self, path: &str, wire: Vec<u8>) -> Result<(u16, serde_json::Value), String> {
        let reply = send_http(
            self.http
                .post(self.url(path))
                .bearer_auth(self.account.client.worker_token().unwrap())
                .body(wire),
        )?;
        let status = reply.status;
        Ok((
            status,
            serde_json::from_str(&reply.text()).map_err(|e| e.to_string())?,
        ))
    }
    fn get(&self, path: &str) -> Result<serde_json::Value, String> {
        let reply = send_http(
            self.http
                .get(self.url(path))
                .bearer_auth(self.account.client.worker_token().unwrap()),
        )?;
        assert_response(&reply, 200, path)?;
        serde_json::from_str(&reply.text()).map_err(|e| e.to_string())
    }
    fn add_device(&mut self, harness: &WorkerHarness) -> Result<Self, String> {
        let device = SigningKey::from_bytes(&[0xef; 32]);
        let pseudonym =
            engram_core::cloud::sync::device_pseudonym(&device.verifying_key().to_bytes());
        let record = engram_core::control::sign_record(
            self.account.control_head,
            self.seq + 1,
            &self.account.device,
            engram_core::control::RecordBody::RosterAdd {
                new_pubkey: device.verifying_key().to_bytes(),
                device_pseudonym: pseudonym,
                ts: 2,
            },
        );
        let head = engram_core::control::record_hash(&record);
        let reply = self.account.client.post_v2(self.account.id, "roster", &serde_json::json!({"operation":"control_head_cas",
            "expected_head":self.account.control_head,"new_head":head,"seq":self.seq+1,
            "record":engram_core::control::record_to_bytes(&record),"devices":[self.account.pseudonym,pseudonym]}), V2Credential::WorkerToken)?;
        assert_response(&reply, 200, "add second device")?;
        self.seq += 1;
        self.account.control_head = head;
        let mut client = harness.client_for_account(self.account.id)?;
        client.mint_worker_token(self.account.id, &device, head, 1)?;
        Ok(Self {
            account: V2Account {
                id: self.account.id,
                device,
                pseudonym,
                control_head: head,
                client,
            },
            seq: self.seq,
            http: self.http.clone(),
            base: self.base.clone(),
        })
    }
}
fn agent_reply(
    reply: (u16, serde_json::Value),
    status: u16,
    field: &str,
    value: serde_json::Value,
) -> Result<(), String> {
    assert_status(reply.0, status, &format!("agent sync: {}", reply.1))?;
    assert_equal(reply.1[field].clone(), value, field)
}
fn agent_sync_lifecycle_and_retries(harness: &ScenarioMutex<WorkerHarness>) -> Result<(), String> {
    use engram_core::agent_sync::*;
    let mut harness = harness.lock()?;
    let mut a = AgentClient::new(&harness, 0xd1)?;
    let b = a.add_device(&harness)?;
    assert_equal(
        a.get("identity-log?after=0&limit=128")?["head"].clone(),
        serde_json::json!(0),
        "fresh log",
    )?;
    let first = a.log(1, 0, b"first plaintext".to_vec());
    agent_reply(
        a.send("identity-log/append", first.encode())?,
        200,
        "position",
        serde_json::json!(1),
    )?;
    agent_reply(
        b.send(
            "identity-log/append",
            b.log(2, 1, b"second plaintext".to_vec()).encode(),
        )?,
        200,
        "position",
        serde_json::json!(2),
    )?;
    let page = b.get("identity-log?after=0&limit=128")?;
    assert_equal(
        page["entries"].as_array().unwrap().len(),
        2,
        "both entries present",
    )?;
    for (i, row) in page["entries"].as_array().unwrap().iter().enumerate() {
        let env = Envelope::decode_log(&decode_hex(row["envelope"].as_str().unwrap())?).unwrap();
        assert_equal(
            row["position"].as_u64().unwrap(),
            i as u64 + 1,
            "dense positions",
        )?;
        let opened = open_log(&env, |_| Some([0x42; 32])).unwrap();
        assert_equal(
            opened.kind,
            if i == 0 {
                EntryKind::Change
            } else {
                EntryKind::Snapshot
            },
            "both entry kinds",
        )?;
        assert_equal(
            opened.data,
            [b"first plaintext".to_vec(), b"second plaintext".to_vec()][i].clone(),
            "cross-device plaintext",
        )?;
    }
    agent_reply(
        a.send("identity-log/append", a.log(3, 0, vec![3]).encode())?,
        409,
        "head",
        serde_json::json!(2),
    )?;
    agent_reply(
        a.send("identity-log/append", a.log(3, 2, vec![3]).encode())?,
        200,
        "position",
        serde_json::json!(3),
    )?;

    // A lost reply remains replayable after the Worker runtime restarts.
    harness.restart()?;
    agent_reply(
        a.send("identity-log/append", first.clone().encode())?,
        200,
        "position",
        serde_json::json!(1),
    )?;
    agent_reply(
        a.send("identity-log/append", a.log(1, 0, vec![99]).encode())?,
        409,
        "error",
        serde_json::json!("id_reused"),
    )?;
    assert_equal(
        a.get("identity-log?after=0&limit=128")?["head"].clone(),
        serde_json::json!(3),
        "retry leaves head",
    )?;

    // Authorization is checked before replaying a receipt from before removal.
    let record = engram_core::control::sign_record(
        a.account.control_head,
        2,
        &b.account.device,
        engram_core::control::RecordBody::RosterRevoke {
            revoked_pubkey: a.account.device.verifying_key().to_bytes(),
            reason_class: 1,
            ts: 3,
        },
    );
    let head = engram_core::control::record_hash(&record);
    let reply = b.account.client.post_v2(b.account.id, "roster", &serde_json::json!({"operation":"control_head_cas","expected_head":a.account.control_head,
        "new_head":head,"seq":2,"record":engram_core::control::record_to_bytes(&record),"devices":[b.account.pseudonym]}), V2Credential::WorkerToken)?;
    assert_response(&reply, 200, "revoke first device")?;
    for req in [first, a.log(8, 3, vec![8])] {
        agent_reply(
            a.send("identity-log/append", req.encode())?,
            403,
            "error",
            serde_json::json!("not_member"),
        )?;
    }
    Ok(())
}
fn agent_sync_concurrent_cas_and_duplicates(
    harness: &ScenarioMutex<WorkerHarness>,
) -> Result<(), String> {
    let harness = harness.lock()?;
    let a = AgentClient::new(&harness, 0xd2)?;
    let requests = (10..18)
        .map(|id| a.log(id, 0, vec![id]).encode())
        .collect::<Vec<_>>();
    let barrier = std::sync::Barrier::new(requests.len());
    let replies = std::thread::scope(|scope| {
        let handles = requests
            .into_iter()
            .map(|wire| {
                let barrier = &barrier;
                let a = &a;
                scope.spawn(move || {
                    barrier.wait();
                    a.send("identity-log/append", wire)
                })
            })
            .collect::<Vec<_>>();
        handles
            .into_iter()
            .map(|handle| handle.join().unwrap())
            .collect::<Result<Vec<_>, _>>()
    })?;
    assert_equal(
        replies.iter().filter(|reply| reply.0 == 200).count(),
        1,
        "one append wins the head CAS",
    )?;
    for reply in replies {
        if reply.0 == 200 {
            assert_equal(
                reply.1["position"].clone(),
                serde_json::json!(1),
                "winner position",
            )?;
        } else {
            assert_status(reply.0, 409, "concurrent stale append")?;
            assert_equal(
                reply.1["error"].clone(),
                serde_json::json!("head_moved"),
                "stale append",
            )?;
        }
    }

    let wire = a.log(30, 1, vec![30]).encode();
    let barrier = std::sync::Barrier::new(8);
    let replies = std::thread::scope(|scope| {
        let handles = (0..8)
            .map(|_| {
                let wire = wire.clone();
                let barrier = &barrier;
                let a = &a;
                scope.spawn(move || {
                    barrier.wait();
                    a.send("identity-log/append", wire)
                })
            })
            .collect::<Vec<_>>();
        handles
            .into_iter()
            .map(|handle| handle.join().unwrap())
            .collect::<Result<Vec<_>, _>>()
    })?;
    assert_equal(
        replies
            .iter()
            .filter(|reply| reply.1["replayed"] == false)
            .count(),
        1,
        "one append effect",
    )?;
    for reply in replies {
        agent_reply(reply, 200, "position", serde_json::json!(2))?;
    }
    Ok(())
}
fn agent_sync_caps_and_pages(harness: &ScenarioMutex<WorkerHarness>) -> Result<(), String> {
    use ed25519_dalek::Signer;
    use engram_core::agent_sync::*;
    let harness = harness.lock()?;
    let a = AgentClient::new(&harness, 0xd3)?;
    let mut request = a.log(1, 0, vec![0; limits::ENTRY_DATA_CAP]);
    request
        .envelope
        .ciphertext
        .resize(limits::LOG_CIPHERTEXT_CAP, 0);
    request.envelope.signature = a
        .account
        .device
        .sign(&request.envelope.signing_bytes())
        .to_bytes();
    let wire = request.encode();
    assert_equal(wire.len(), limits::WORKER_BODY_CAP, "exact binary body cap")?;
    agent_reply(
        a.send("identity-log/append", wire.clone())?,
        200,
        "position",
        serde_json::json!(1),
    )?;
    let mut padded = wire;
    padded.push(0);
    agent_reply(
        a.send("identity-log/append", padded.clone())?,
        413,
        "error",
        serde_json::json!("too_large"),
    )?;
    let streamed = send_http(
        a.http
            .post(a.url("identity-log/append"))
            .bearer_auth(a.account.client.worker_token().unwrap())
            .body(reqwest::blocking::Body::new(std::io::Cursor::new(padded))),
    )?;
    assert_response(&streamed, 413, "chunked body cap")?;
    for limit in [0, 129] {
        let reply = send_http(
            a.http
                .get(a.url(&format!("identity-log?after=0&limit={limit}")))
                .bearer_auth(a.account.client.worker_token().unwrap()),
        )?;
        assert_response(&reply, 422, "invalid page limit")?;
    }
    for pos in 2..=9 {
        agent_reply(
            a.send(
                "identity-log/append",
                a.log(pos as u8, pos - 1, vec![pos as u8; limits::ENTRY_DATA_CAP])
                    .encode(),
            )?,
            200,
            "position",
            serde_json::json!(pos),
        )?;
    }
    let mut after = 0;
    let mut pages = 0;
    while after < 9 {
        let page = a.get(&format!("identity-log?after={after}&limit=128"))?;
        let rows = page["entries"].as_array().unwrap();
        if rows.is_empty() {
            return Err("maximum-size page made no progress".into());
        }
        for row in rows {
            assert_equal(
                row["position"].as_u64().unwrap(),
                after + 1,
                "page skips no position",
            )?;
            after += 1;
        }
        pages += 1;
    }
    if pages < 2 {
        return Err("page budget was not exercised".into());
    }
    let mut forged = a.log(20, 9, vec![1]);
    forged.envelope.signature[0] ^= 1;
    agent_reply(
        a.send("identity-log/append", forged.encode())?,
        422,
        "error",
        serde_json::json!("verify_failed"),
    )?;
    Ok(())
}

fn decode_hex(s: &str) -> Result<Vec<u8>, String> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).map_err(|e| e.to_string()))
        .collect()
}

fn agent_sync_tampered_mutations_commit_nothing(
    harness: &ScenarioMutex<WorkerHarness>,
) -> Result<(), String> {
    use engram_core::agent_sync::Header;
    let harness = harness.lock()?;
    let a = AgentClient::new(&harness, 0xd6)?;
    let original = a.log(1, 0, vec![1]);
    for change in 0..4 {
        let mut request = original.clone();
        match change {
            0 => request.envelope.ciphertext[0] ^= 1,
            1 => request.envelope.signature[0] ^= 1,
            2 => match &mut request.envelope.header {
                Header::Log { position, .. } => *position += 1,
                Header::Cut { cut_id, .. } => cut_id[0] ^= 1,
            },
            _ => match &mut request.envelope.header {
                Header::Log { common, .. } | Header::Cut { common, .. } => {
                    common.control_head[0] ^= 1
                }
            },
        }
        if change == 3 {
            use ed25519_dalek::Signer;
            request.envelope.signature = a
                .account
                .device
                .sign(&request.envelope.signing_bytes())
                .to_bytes();
        }
        let reply = a.send("identity-log/append", request.encode())?;
        assert_status(
            reply.0,
            if change == 3 { 409 } else { 422 },
            "tampered mutation",
        )?;
        assert_equal(
            reply.1["error"].clone(),
            serde_json::json!(if change == 3 {
                "control_head_stale"
            } else {
                "verify_failed"
            }),
            "tampered mutation code",
        )?;
    }
    // A rejected forged request must not consume the ID of the valid original.
    agent_reply(
        a.send("identity-log/append", original.encode())?,
        200,
        "position",
        serde_json::json!(1),
    )?;
    assert_equal(
        a.get("identity-log?after=0&limit=128")?["entries"]
            .as_array()
            .unwrap()
            .len(),
        1,
        "tampering creates no log rows",
    )?;
    Ok(())
}

fn deliberate_scenario_error(harness: &ScenarioMutex<WorkerHarness>) -> Result<(), String> {
    let harness = harness.lock()?;
    let client = harness.client_for_account([0xfd; 16])?;
    let response = client.state([0xfd; 16])?;
    Err(format!(
        "deliberate scenario error after HTTP {}",
        response.status
    ))
}

fn scenario_error_keeps_logs_and_reasons(
    harness: &ScenarioMutex<WorkerHarness>,
) -> Result<(), String> {
    let previous = harness.lock()?.kept_failure_dir();
    let error = run_scenario(harness, deliberate_scenario_error).expect_err("deliberate error");
    let kept = harness
        .lock()?
        .kept_failure_dir()
        .ok_or("ordinary error discarded its evidence")?;
    assert_equal(
        previous == Some(kept.clone()),
        false,
        "fresh scenario bundle",
    )?;
    let reasons = std::fs::read_to_string(kept.join("REASONS.txt")).map_err(|e| e.to_string())?;
    if !reasons.contains("deliberate scenario error after HTTP")
        || !error.contains(&kept.display().to_string())
    {
        return Err(format!(
            "missing scenario reason or bundle path: {reasons}; {error}"
        ));
    }
    for file in [
        "wrangler.log",
        "owner.json",
        "TIMELINE.txt",
        "WRANGLER_VERSION.txt",
        "RUNTIME.json",
    ] {
        if !kept.join(file).is_file() {
            return Err(format!("missing bundle file {file}"));
        }
    }
    if !std::fs::read_dir(&kept)
        .map_err(|e| e.to_string())?
        .flatten()
        .any(|entry| entry.file_name().to_string_lossy().contains("workerd"))
    {
        return Err("missing workerd evidence".into());
    }
    Ok(())
}

fn worker_500_response_keeps_route_and_body(
    harness: &ScenarioMutex<WorkerHarness>,
) -> Result<(), String> {
    let mut harness = harness.lock()?;
    let account = V2Account::create(&harness, 0xfe, 100_000)?;
    harness.with_worker_stopped(|persist| {
        let (db, _) = real_worker::open_account_do(persist, account.id)?;
        db.execute(
            "ALTER TABLE v2_registers RENAME COLUMN used_bytes TO deliberately_missing_used_bytes",
            [],
        )
        .map_err(|e| e.to_string())?;
        Ok(())
    })?;
    let response = account.client.state(account.id);
    harness.with_worker_stopped(|persist| {
        let (db, _) = real_worker::open_account_do(persist, account.id)?;
        db.execute(
            "ALTER TABLE v2_registers RENAME COLUMN deliberately_missing_used_bytes TO used_bytes",
            [],
        )
        .map_err(|e| e.to_string())?;
        Ok(())
    })?;
    let response = response?;
    assert_response(
        &response,
        500,
        "corrupt register deliberately fails hydration",
    )?;
    let error =
        assert_response(&response, 200, "deliberate Worker failure").expect_err("500 mismatch");
    let body = response.json()?;
    if body["code"] != "internal_error"
        || body.as_object().is_none_or(|fields| fields.len() != 3)
        || response.text().contains("SQLITE")
        || response.text().contains("used_bytes")
        || body["route"]
            .as_str()
            .is_none_or(|route| !error.contains(route))
        || !error.contains("correlationId")
    {
        return Err(format!("Worker error JSON absent from diagnostic: {error}"));
    }
    Ok(())
}

fn send_http(
    request: reqwest::blocking::RequestBuilder,
) -> Result<real_worker::HttpResponse, String> {
    let (http, request) = request.build_split();
    let request = request.map_err(|e| e.to_string())?;
    let method = request.method().to_string();
    let path = request.url().path().to_string();
    let started = std::time::Instant::now();
    let response = http.execute(request).map_err(|e| e.to_string())?;
    let status = response.status().as_u16();
    let headers = response.headers().clone();
    let body = response.bytes().map_err(|e| e.to_string())?.to_vec();
    Ok(real_worker::HttpResponse {
        status,
        headers,
        body,
        method,
        path,
        elapsed: started.elapsed(),
    })
}

fn session_claim_request(mut request: serde_json::Value) -> serde_json::Value {
    let row: engram_core::cloud::rows::ObjectRow =
        serde_json::from_value(request.as_object_mut().unwrap().remove("claim").unwrap()).unwrap();
    request["claims"] =
        serde_json::to_value(vec![engram_core::cloud::rows::SessionClaimWire::try_from(
            row,
        )
        .unwrap()])
        .unwrap();
    request
}

fn edge_chunked_wrapper_is_bounded(harness: &ScenarioMutex<WorkerHarness>) -> Result<(), String> {
    let harness = harness.lock()?;
    let client = harness.client_for_account([0xF0; 16])?;
    let http = engram_worker_harness::local_http_client()
        .no_proxy()
        .build()
        .map_err(|e| e.to_string())?;
    let response = send_http(
        http.put(format!("{}/wrapper/{}", harness.base_url(), hex(&[1; 32])))
            .bearer_auth(client.account_jwt())
            .body(reqwest::blocking::Body::new(std::io::Cursor::new(
                vec![0; 1024 * 1024 + 1],
            ))),
    )?;
    assert_response(&response, 413, "chunked wrapper cap")
}

fn edge_wrapper_quota_and_bootstrap_cap(
    harness: &ScenarioMutex<WorkerHarness>,
) -> Result<(), String> {
    let harness = harness.lock()?;
    let mut wire = vec![7; 96];
    wire[..4].copy_from_slice(b"ENGW");
    let account = V2Account::create(&harness, 0xF1, 100)?;
    assert_response(
        &account
            .client
            .put_wrapper(&[1; 32], &wire, V2Credential::AccountJwt)?,
        200,
        "wrapper fits quota",
    )?;
    assert_equal(
        account.client.state(account.id)?.json()?["used_bytes"].as_u64(),
        Some(96),
        "wrapper quota debit",
    )?;
    assert_response(
        &account
            .client
            .put_wrapper(&[1; 32], &wire, V2Credential::AccountJwt)?,
        200,
        "wrapper replay",
    )?;
    assert_equal(
        account.client.state(account.id)?.json()?["used_bytes"].as_u64(),
        Some(96),
        "wrapper replay is not charged twice",
    )?;
    assert_refusal(
        &account
            .client
            .put_wrapper(&[2; 32], &wire, V2Credential::AccountJwt)?,
        409,
        "storage_ceiling_exceeded",
        "wrapper quota bound",
    )?;
    assert_response(
        &account
            .client
            .get_wrapper(&[2; 32], V2Credential::AccountJwt)?,
        404,
        "refused wrapper leaves no R2 bytes",
    )?;
    let client = harness.client_for_account([0xF2; 16])?;
    for locator in [3, 4] {
        assert_response(
            &client.put_wrapper(&[locator; 32], &wire, V2Credential::AccountJwt)?,
            200,
            "bounded bootstrap wrapper",
        )?;
    }
    assert_refusal(
        &client.put_wrapper(&[5; 32], &wire, V2Credential::AccountJwt)?,
        409,
        "wrapper_count_limit",
        "bootstrap count bound",
    )?;
    assert_response(
        &client.get_wrapper(&[5; 32], V2Credential::AccountJwt)?,
        404,
        "over-cap wrapper absent",
    )
}

fn edge_restore_deadline_and_count_bounds(
    harness: &ScenarioMutex<WorkerHarness>,
) -> Result<(), String> {
    let harness = harness.lock()?;
    let mut account = V2Account::create(&harness, 0xF3, 1_000_000)?;
    account.publish_skipped_generation(1, None)?;
    let set = |id: u8, expiry| serde_json::json!({"operation":"pin_set","pin_id":([id;16]),"device":account.pseudonym,"rank":1,"expires_at":expiry});
    assert_refusal(
        &account.client.post_v2(
            account.id,
            "restore",
            &set(1, now_ms() + 86_410_000),
            V2Credential::WorkerToken,
        )?,
        400,
        "pin_deadline_too_far",
        "pin lifetime bound",
    )?;
    assert_refusal(
        &account.client.post_v2(
            account.id,
            "restore",
            &set(1, u64::MAX),
            V2Credential::WorkerToken,
        )?,
        400,
        "sql_integer_precision_overflow",
        "pin integer bound",
    )?;
    for id in 1..=64 {
        assert_response(
            &account.client.post_v2(
                account.id,
                "restore",
                &set(id, now_ms() + 600_000),
                V2Credential::WorkerToken,
            )?,
            200,
            "pin within count cap",
        )?;
    }
    assert_refusal(
        &account.client.post_v2(
            account.id,
            "restore",
            &set(65, now_ms() + 600_000),
            V2Credential::WorkerToken,
        )?,
        409,
        "pin_count_limit",
        "account pin cap",
    )?;
    for offset in [900_000, 1_200_000] {
        assert_response(&account.client.post_v2(account.id,"restore",&serde_json::json!({"operation":"pin_renew","pin_id":([1;16]),"expires_at":now_ms()+offset}),V2Credential::WorkerToken)?,200,"long restore renews at full cap")?;
    }
    Ok(())
}

fn edge_integer_precision_bounds(harness: &ScenarioMutex<WorkerHarness>) -> Result<(), String> {
    let harness = harness.lock()?;
    let mut account = V2Account::create(&harness, 0xF4, 1000)?;
    let response = account.client.post_v2(
        account.id,
        "lifecycle",
        &serde_json::json!({"operation":"quota_set","quota_bytes":9_007_199_254_740_992_u64}),
        V2Credential::AccountJwt,
    )?;
    assert_refusal(
        &response,
        400,
        "sql_integer_precision_overflow",
        "quota integer bound",
    )?;
    assert_refusal(
        &account.publish(&PublishRequest::Reserve {
            pub_id: [1; 16],
            bytes: 1,
            expires_at: u64::MAX,
        })?,
        400,
        "sql_integer_precision_overflow",
        "reservation deadline bound",
    )?;
    let record = engram_core::control::sign_record(
        account.control_head,
        u64::MAX,
        &account.device,
        engram_core::control::RecordBody::Lifecycle(
            engram_core::control::LifecycleAct::QuotaLower { quota_bytes: 900 },
        ),
    );
    assert_refusal(
        &send_signed_act(
            &account.client,
            account.id,
            &engram_core::control::record_to_bytes(&record),
            None,
        )?,
        400,
        "sql_integer_precision_overflow",
        "binary control sequence bound",
    )?;
    assert_refusal(&account.client.post_v2(account.id,"session",&serde_json::json!({"operation":"lease_renew","session_ref":([1;16]),"holder":account.pseudonym,"term":u64::MAX,"expires_at":now_ms()+1000}),V2Credential::WorkerToken)?,400,"sql_integer_precision_overflow","session term bound")
}

fn edge_revoked_device_mutations_are_refused(
    harness: &ScenarioMutex<WorkerHarness>,
) -> Result<(), String> {
    use engram_core::control::{record_hash, sign_record, RecordBody};
    let (mut account, other) = two_device_account(harness, 0xF5)?;
    let other_key = SigningKey::from_bytes(&[0xC1; 32]);
    let revoke = sign_record(
        account.control_head,
        2,
        &other_key,
        RecordBody::RosterRevoke {
            revoked_pubkey: account.device.verifying_key().to_bytes(),
            reason_class: 0,
            ts: 3,
        },
    );
    assert_response(
        &roster_append(&account, &revoke, &[other])?,
        200,
        "revoke old token's device",
    )?;
    account.control_head = record_hash(&revoke);
    for (route, body) in [
        (
            "restore",
            serde_json::json!({"operation":"pin_release","pin_id":([1;16])}),
        ),
        (
            "session",
            serde_json::json!({"operation":"lease_acquire","session_ref":([1;16]),"acquire_id":([2;16]),"holder":account.pseudonym,"expires_at":now_ms()+1000,"force":false}),
        ),
        (
            "reclamation",
            serde_json::json!({"operation":"reconstruction_unfreeze"}),
        ),
    ] {
        assert_refusal(
            &account
                .client
                .post_v2(account.id, route, &body, V2Credential::WorkerToken)?,
            403,
            "device_not_enrolled",
            "revoked token mutation",
        )?;
    }
    assert_refusal(
        &account.publish(&PublishRequest::Reserve {
            pub_id: [3; 16],
            bytes: 1,
            expires_at: now_ms() + 1000,
        })?,
        403,
        "device_not_enrolled",
        "revoked publish",
    )
}

fn edge_unauthenticated_sync_is_unbilled(
    harness: &ScenarioMutex<WorkerHarness>,
) -> Result<(), String> {
    let mut harness = harness.lock()?;
    let account = V2Account::create(&harness, 0xF6, 1000)?;
    // Read the billable buffer itself while stopped. Response row counters
    // intentionally exclude usage bookkeeping and cannot witness billing.
    let billed_counts = |persist: &std::path::Path| {
        let (db, _) = real_worker::open_account_do(persist, account.id)?;
        db.query_row("SELECT COALESCE(SUM(do_requests),0),COALESCE(SUM(worker_requests),0),COALESCE(SUM(do_sql_rows_written),0),COALESCE(SUM(do_sql_rows_read),0) FROM v2_usage_open", [], |row| {
            Ok((row.get::<_,u64>(0)?, row.get::<_,u64>(1)?, row.get::<_,u64>(2)?, row.get::<_,u64>(3)?))
        }).map_err(|error|error.to_string())
    };
    let before = harness.with_worker_stopped(billed_counts)?;
    for _ in 0..4 {
        let response = account.client.get_v2_with_header(
            account.id,
            "sync-challenge",
            V2Credential::None,
            "x-engram-device-key",
            &hex(&[7; 32]),
        )?;
        assert_response(
            &response,
            403,
            "unenrolled challenge refused before SQL writes",
        )?;
        let counters = require_counters(&response, "unbilled sync")?;
        assert_equal(
            counters.rows_written,
            0,
            "anonymous sync writes no SQL rows",
        )?;
    }
    let http = engram_worker_harness::local_http_client()
        .no_proxy()
        .build()
        .map_err(|e| e.to_string())?;
    for ip in 0..30 {
        let response = send_http(
            http.get(format!(
                "{}/a/{}/sync-challenge",
                harness.base_url(),
                hex(&account.id)
            ))
            .header(
                "x-engram-device-key",
                hex(&account.device.verifying_key().to_bytes()),
            )
            .header("cf-connecting-ip", format!("192.0.2.{ip}")),
        )?;
        assert_response(&response, 200, "known device challenge remains unbilled")?;
        assert_equal(
            require_counters(&response, "unbilled known challenge")?.rows_written,
            0,
            "public challenges write no SQL",
        )?;
    }
    let limited = send_http(
        http.get(format!(
            "{}/a/{}/sync-challenge",
            harness.base_url(),
            hex(&account.id)
        ))
        .header(
            "x-engram-device-key",
            hex(&account.device.verifying_key().to_bytes()),
        )
        .header("cf-connecting-ip", "198.51.100.1"),
    )?;
    assert_refusal(
        &limited,
        429,
        "sync_rate_limited",
        "IP rotation cannot reset the account limit",
    )?;
    assert_equal(
        require_counters(&limited, "unbilled rate refusal")?.rows_written,
        0,
        "rate refusal writes no SQL",
    )?;
    let malformed = account.client.post_v2(
        account.id,
        "sync",
        &serde_json::json!({}),
        V2Credential::None,
    )?;
    assert_refusal(
        &malformed,
        400,
        "malformed_sync_request",
        "unsigned malformed sync",
    )?;
    assert_equal(
        require_counters(&malformed, "unbilled malformed sync")?.rows_written,
        0,
        "malformed sync writes no SQL",
    )?;
    assert_response(
        &account.client.post_v2(
            account.id,
            "sync-rate",
            &serde_json::json!({}),
            V2Credential::None,
        )?,
        404,
        "legacy sync-rate is not an edge route",
    )?;
    let after = harness.with_worker_stopped(billed_counts)?;
    assert_equal(
        after,
        before,
        "anonymous sync leaves billable counts unchanged",
    )
}

fn optional_binding_runtime(
    bindings: real_worker::HarnessBindings,
) -> Result<WorkerHarness, String> {
    let RuntimeAvailability::Available(wrangler) = runtime_availability() else {
        return Err("required runtime unavailable".into());
    };
    WorkerHarness::start_with_bindings(wrangler, &[], bindings)
}

fn edge_sync_missing_seed_fails_closed(_: &ScenarioMutex<WorkerHarness>) -> Result<(), String> {
    let harness = optional_binding_runtime(real_worker::HarnessBindings {
        worker_token_seed: false,
        ..Default::default()
    })?;
    // Genesis can use the account trust root without minting a worker token.
    let id = [0xF7; 16];
    let key = SigningKey::from_bytes(&[8; 32]);
    let device = engram_core::cloud::sync::device_pseudonym(&key.verifying_key().to_bytes());
    let record = engram_core::control::sign_record(
        [0; 32],
        0,
        &key,
        engram_core::control::RecordBody::Genesis {
            account_id: id,
            keyset_id: [1; 16],
            device_pseudonym: device,
            recovery_authority_pubkey: SigningKey::from_bytes(&[2; 32]).verifying_key().to_bytes(),
            bmk_commitment: [3; 32],
            wrapper_locator: [4; 32],
            ts: 1,
        },
    );
    let client = harness.client_for_account(id)?;
    assert_response(&client.post_v2(id,"lifecycle",&serde_json::json!({"operation":"genesis_create","account_generation":1,"quota_bytes":1000,"device":device,"control_head":engram_core::control::record_hash(&record),"control_record":engram_core::control::record_to_bytes(&record)}),V2Credential::AccountJwt)?,200,"genesis without worker signing secret")?;
    let response = client.get_v2_with_header(
        id,
        "sync-challenge",
        V2Credential::None,
        "x-engram-device-key",
        &hex(&key.verifying_key().to_bytes()),
    )?;
    assert_refusal(
        &response,
        503,
        "sync_key_unavailable",
        "missing sync secret",
    )
}

fn edge_test_controls_require_binding(_: &ScenarioMutex<WorkerHarness>) -> Result<(), String> {
    let harness = optional_binding_runtime(real_worker::HarnessBindings {
        test_row_counters: false,
        ..Default::default()
    })?;
    let account = V2Account::create(&harness, 0xF8, 1000)?;
    for operation in ["test-usage", "test-retain-row", "test-session-state"] {
        assert_response(
            &account.client.post_v2(
                account.id,
                operation,
                &serde_json::json!({"op":"refuse_meter","on":true}),
                V2Credential::WorkerToken,
            )?,
            404,
            "test route absent without binding",
        )?;
    }
    // Transaction controls must be unreachable along with the read-only usage
    // probe when the runtime-test binding is absent, including panic mode.
    for body in [
        serde_json::json!({"op":"counts"}),
        serde_json::json!({"op":"atomicity_probe"}),
        serde_json::json!({"op":"atomicity_probe", "mode":"panic"}),
    ] {
        assert_response(
            &account
                .client
                .post_v2(account.id, "test-usage", &body, V2Credential::WorkerToken)?,
            404,
            "usage control absent without binding",
        )?;
    }
    for body in [
        serde_json::json!({"operation":"demote","device":account.pseudonym,"rank":1,"entry":([1;16])}),
        serde_json::json!({"operation":"delete_claim","object_id":([1;16])}),
        serde_json::json!({"operation":"delete_execute","token":{"object_id":([1;16]),"wire_b3":([2;32]),"account_generation":1,"episode_seq":1}}),
        serde_json::json!({"operation":"generation_delete","device":account.pseudonym,"rank":1}),
        serde_json::json!({"operation":"reconstruction_begin","account_generation":1,"episode_seq":1,"payload":{"object_id":([1;16]),"object_type":1,"wire_len":100,"wire_b3":([2;32])}}),
        serde_json::json!({"operation":"reconstruction_reattest","device":account.pseudonym,"rank":1,"entry":([1;16]),"object_id":([1;16]),"pin_id":([1;16]),"expires_at":now_ms()+1000}),
        serde_json::json!({"operation":"reconstruction_unfreeze"}),
        serde_json::json!({"operation":"reconstruction_reclaim","object_id":([1;16])}),
    ] {
        assert_refusal(
            &account
                .client
                .post_v2(account.id, "reclamation", &body, V2Credential::WorkerToken)?,
            403,
            "reclamation_owned_by_scheduler",
            "test control disabled",
        )?;
    }
    Ok(())
}

fn edge_device_auth_length_is_checked(
    harness: &ScenarioMutex<WorkerHarness>,
) -> Result<(), String> {
    let harness = harness.lock()?;
    let http = engram_worker_harness::local_http_client()
        .no_proxy()
        .build()
        .map_err(|e| e.to_string())?;
    let response = send_http(
        http.post(format!(
            "{}/a/{}/auth",
            harness.base_url(),
            hex(&[0xF9; 16])
        ))
        .body(u32::MAX.to_le_bytes().to_vec()),
    )?;
    assert_refusal(
        &response,
        400,
        "device_auth_length_overflow",
        "oversized device-auth length",
    )
}

fn sqlite_files(path: &std::path::Path) -> Result<Vec<std::path::PathBuf>, String> {
    let mut files = Vec::new();
    for entry in std::fs::read_dir(path).map_err(|e| e.to_string())? {
        let path = entry.map_err(|e| e.to_string())?.path();
        if path.is_dir() {
            files.extend(sqlite_files(&path)?);
        } else if path
            .extension()
            .is_some_and(|extension| extension == "sqlite")
        {
            files.push(path);
        }
    }
    Ok(files)
}

fn index_owner_trial(
    harness: &ScenarioMutex<WorkerHarness>,
    marker: u8,
    finalize: bool,
) -> Result<(), String> {
    use ed25519_dalek::Signer;
    use engram_core::cloud::rows::{
        encode_index_chunk, encode_index_finalize, IndexChild, IndexChildKind, IndexLevel,
        IndexRegistration, SignedIndexDeclaration,
    };
    let (mut account, _) = two_device_account(harness, marker)?;
    let session = [marker; 16];
    let index = [marker + 1; 16];
    let child = IndexChild {
        child_id: [marker + 2; 16],
        kind: IndexChildKind::Slab,
    };
    let mut declaration = SignedIndexDeclaration {
        registration: IndexRegistration {
            declared_at: 0,
            declared_by: [0; 16],
            index_id: index,
            level: IndexLevel::Leaf,
            child_count: 1,
            set_digest: *blake3::hash(&child.child_id).as_bytes(),
            finalized: false,
        },
        signer_pubkey: account.device.verifying_key().to_bytes(),
        signature: [0; 64],
    };
    declaration.signature = account
        .device
        .sign(&declaration.signing_bytes(&account.id, &session))
        .to_bytes();
    let route = format!("session-index/{}/{}", hex(&session), hex(&index));
    assert_response(
        &account.client.post_v2_bytes(
            account.id,
            &format!("{route}/declare"),
            declaration.encode(),
            V2Credential::WorkerToken,
        )?,
        200,
        "declare index as owner",
    )?;
    if finalize {
        assert_response(
            &account.client.post_v2_bytes(
                account.id,
                &format!("{route}/chunk"),
                encode_index_chunk(std::slice::from_ref(&child)).map_err(|e| e.to_string())?,
                V2Credential::WorkerToken,
            )?,
            200,
            "owner fills index",
        )?;
    }
    account.client.mint_worker_token(
        account.id,
        &SigningKey::from_bytes(&[0xC1; 32]),
        account.control_head,
        1,
    )?;
    let operation = if finalize { "finalize" } else { "chunk" };
    let bytes = if finalize {
        encode_index_finalize()
    } else {
        encode_index_chunk(std::slice::from_ref(&child)).map_err(|e| e.to_string())?
    };
    assert_refusal(
        &account.client.post_v2_bytes(
            account.id,
            &format!("{route}/{operation}"),
            bytes.clone(),
            V2Credential::WorkerToken,
        )?,
        403,
        "index_signer_mismatch",
        "different enrolled device cannot complete index",
    )?;
    account
        .client
        .mint_worker_token(account.id, &account.device, account.control_head, 1)?;
    assert_response(
        &account.client.post_v2_bytes(
            account.id,
            &format!("{route}/{operation}"),
            bytes,
            V2Credential::WorkerToken,
        )?,
        200,
        "declared owner completes index",
    )
}
fn edge_index_chunk_requires_declared_owner(
    harness: &ScenarioMutex<WorkerHarness>,
) -> Result<(), String> {
    index_owner_trial(harness, 0x18, false)
}
fn edge_index_finalize_requires_declared_owner(
    harness: &ScenarioMutex<WorkerHarness>,
) -> Result<(), String> {
    index_owner_trial(harness, 0x19, true)
}

fn weak_public_key() -> [u8; 32] {
    let mut key = [0; 32];
    key[0] = 1;
    key
}

fn edge_wrapper_purge_is_fenced(harness: &ScenarioMutex<WorkerHarness>) -> Result<(), String> {
    let harness = harness.lock()?;
    let mut account = V2Account::create(&harness, 0x1D, 1000)?;
    let mut wire = vec![7; 96];
    wire[..4].copy_from_slice(b"ENGW");
    assert_response(
        &account
            .client
            .put_wrapper(&[1; 32], &wire, V2Credential::AccountJwt)?,
        200,
        "wrapper before purge",
    )?;
    assert_response(
        &account.lifecycle_act(engram_core::control::LifecycleAct::PurgeRequest)?,
        200,
        "request purge",
    )?;
    assert_refusal(
        &account
            .client
            .put_wrapper(&[1; 32], &wire, V2Credential::AccountJwt)?,
        409,
        "purge_in_progress",
        "wrapper retry cannot bypass purge fence",
    )
}
fn edge_wrapper_failed_write_leaves_no_binding(
    harness: &ScenarioMutex<WorkerHarness>,
) -> Result<(), String> {
    let harness = harness.lock()?;
    let account = V2Account::create(&harness, 0x1E, 1000)?;
    let mut wire = vec![7; 96];
    wire[..4].copy_from_slice(b"ENGW");
    let http = engram_worker_harness::local_http_client()
        .no_proxy()
        .build()
        .map_err(|e| e.to_string())?;
    let response = send_http(
        http.put(format!("{}/wrapper/{}", harness.base_url(), hex(&[1; 32])))
            .bearer_auth(account.client.account_jwt())
            .header("x-engram-test-wrapper-write-failure", "1")
            .body(wire.clone()),
    )?;
    assert_response(&response, 500, "injected R2 write refusal")?;
    assert_equal(
        account.client.state(account.id)?.json()?["used_bytes"].as_u64(),
        Some(0),
        "failed write debits no quota",
    )?;
    wire[5] ^= 1;
    assert_response(
        &account
            .client
            .put_wrapper(&[1; 32], &wire, V2Credential::AccountJwt)?,
        200,
        "failed write leaves locator unbound",
    )?;
    assert_equal(
        account
            .client
            .get_wrapper(&[1; 32], V2Credential::AccountJwt)?
            .body,
        wire,
        "retry bytes persisted",
    )
}
fn edge_genesis_new_key_is_validated(harness: &ScenarioMutex<WorkerHarness>) -> Result<(), String> {
    let harness = harness.lock()?;
    let account = [0x1A; 16];
    let key = SigningKey::from_bytes(&[11; 32]);
    let device = engram_core::cloud::sync::device_pseudonym(&key.verifying_key().to_bytes());
    let record = engram_core::control::sign_record(
        [0; 32],
        0,
        &key,
        engram_core::control::RecordBody::Genesis {
            account_id: account,
            keyset_id: [1; 16],
            device_pseudonym: device,
            recovery_authority_pubkey: weak_public_key(),
            bmk_commitment: [2; 32],
            wrapper_locator: [3; 32],
            ts: 1,
        },
    );
    let client = harness.client_for_account(account)?;
    let response=client.post_v2(account,"lifecycle",&serde_json::json!({"operation":"genesis_create","account_generation":1,"quota_bytes":1000,"control_head":engram_core::control::record_hash(&record),"control_record":engram_core::control::record_to_bytes(&record),"device":device}),V2Credential::AccountJwt)?;
    assert_refusal(
        &response,
        400,
        "control_record_invalid",
        "weak genesis authority",
    )?;
    assert_response(
        &client.state(account)?,
        404,
        "refused genesis persists no account",
    )
}
fn edge_roster_new_key_is_validated(harness: &ScenarioMutex<WorkerHarness>) -> Result<(), String> {
    let harness = harness.lock()?;
    let account = V2Account::create(&harness, 0x1B, 1000)?;
    let record = engram_core::control::sign_record(
        account.control_head,
        1,
        &account.device,
        engram_core::control::RecordBody::RosterAdd {
            new_pubkey: weak_public_key(),
            device_pseudonym: [5; 16],
            ts: 2,
        },
    );
    assert_refusal(
        &roster_append(&account, &record, &[account.pseudonym, [5; 16]])?,
        400,
        "control_record_invalid",
        "weak roster key",
    )?;
    assert_equal(
        account.client.state(account.id)?.json()?["control_head"].as_str(),
        Some(hex(&account.control_head).as_str()),
        "refused roster leaves head intact",
    )
}
fn edge_recovery_new_key_is_validated(
    harness: &ScenarioMutex<WorkerHarness>,
) -> Result<(), String> {
    let harness = harness.lock()?;
    let recovery = SigningKey::from_bytes(&[12; 32]);
    let account =
        V2Account::create_with_recovery(&harness, 0x1C, 1000, recovery.verifying_key().to_bytes())?;
    let record = engram_core::control::sign_record(
        account.control_head,
        1,
        &recovery,
        engram_core::control::RecordBody::RecoveryReset {
            new_device_pubkey: weak_public_key(),
            device_pseudonym: [5; 16],
            recovery_authority_pubkey: recovery.verifying_key().to_bytes(),
            wrapper_epoch: 0,
            ts: 2,
        },
    );
    let response = account.client.post_v2(
        account.id,
        "recovery",
        &serde_json::json!({"record":engram_core::control::record_to_bytes(&record)}),
        V2Credential::AccountJwt,
    )?;
    assert_refusal(
        &response,
        400,
        "control_record_invalid",
        "weak recovery device",
    )?;
    assert_equal(
        account.client.state(account.id)?.json()?["control_head"].as_str(),
        Some(hex(&account.control_head).as_str()),
        "refused recovery leaves head intact",
    )
}

fn edge_session_storage_failure_is_retryable(
    harness: &ScenarioMutex<WorkerHarness>,
) -> Result<(), String> {
    let mut harness = harness.lock()?;
    let account = V2Account::create(&harness, 0xFA, 1000)?;
    let session = [0xFA; 16];
    assert_response(
        &account.client.post_v2(
            account.id,
            "session",
            &serde_json::json!({"operation":"lease_read","session_ref":session}),
            V2Credential::WorkerToken,
        )?,
        200,
        "initialize session schema",
    )?;
    harness.stop_worker();
    let mut injected = 0;
    for file in sqlite_files(harness.persist_dir())? {
        let db = rusqlite::Connection::open(file).map_err(|e| e.to_string())?;
        let exists: bool = db
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE name='v2_session_facts')",
                [],
                |r| r.get(0),
            )
            .map_err(|e| e.to_string())?;
        let name: Option<String> = db
            .query_row("SELECT name FROM __miniflare_do_name WHERE id=1", [], |r| {
                r.get(0)
            })
            .ok();
        if exists
            && name.as_deref() == Some(format!("{}:{}", hex(&account.id), hex(&session)).as_str())
        {
            db.execute_batch("CREATE TRIGGER edge_storage_failure BEFORE INSERT ON v2_session_facts BEGIN SELECT RAISE(ABORT,'private session SQL failure'); END").map_err(|e|e.to_string())?;
            injected += 1;
        }
    }
    if injected == 0 {
        return Err("session failure injection missed its table".into());
    }
    harness.restart()?;
    let response=account.client.post_v2(account.id,"session",&serde_json::json!({"operation":"lease_acquire","session_ref":session,"acquire_id":([1;16]),"holder":account.pseudonym,"expires_at":now_ms()+1000,"force":false}),V2Credential::WorkerToken)?;
    assert_refusal(
        &response,
        500,
        "internal_error",
        "SQL failures are retryable",
    )?;
    if response.text().contains("private session SQL") {
        return Err("storage detail leaked".into());
    }
    Ok(())
}

fn edge_receipt_failure_rolls_back_claims(
    harness: &ScenarioMutex<WorkerHarness>,
) -> Result<(), String> {
    let mut harness = harness.lock()?;
    let mut account = V2Account::create(&harness, 0xFB, 1000)?;
    assert_response(
        &account.publish(&PublishRequest::Reserve {
            pub_id: [0xFB; 16],
            bytes: 100,
            expires_at: now_ms() + 600_000,
        })?,
        200,
        "reserve before deadline failure",
    )?;
    let before = account.client.state(account.id)?.json()?["used_bytes"].clone();
    harness.stop_worker();
    let mut injected = 0;
    for file in sqlite_files(harness.persist_dir())? {
        let db = rusqlite::Connection::open(file).map_err(|e| e.to_string())?;
        let head: Option<Vec<u8>> = db
            .query_row(
                "SELECT control_head FROM v2_control_meta WHERE id=1",
                [],
                |r| r.get(0),
            )
            .ok();
        if head.as_deref() == Some(account.control_head.as_slice()) {
            db.execute_batch("CREATE TABLE IF NOT EXISTS v2_receipt_deadline(id INTEGER PRIMARY KEY,expires_at INTEGER NOT NULL); CREATE TRIGGER edge_deadline_failure BEFORE INSERT ON v2_receipt_deadline BEGIN SELECT RAISE(ABORT,'private receipt failure'); END").map_err(|e|e.to_string())?;
            injected += 1;
        }
    }
    assert_equal(injected, 1, "receipt trigger targets exactly one account")?;
    harness.restart()?;
    let claims = vec![PublishClaim {
        object_id: [0xFB; 16],
        object_type: ObjectType::Chunk as u8,
        wire_len: 100,
        wire_b3: [1; 32],
    }];
    assert_response(
        &account.publish(&PublishRequest::ClaimBatch {
            pub_id: [0xFB; 16],
            batch_seq: 0,
            claims: claims.clone(),
        })?,
        500,
        "publish receipt write fails",
    )?;
    let session_claim = engram_core::cloud::rows::SessionClaimWire {
        object_id: [0xFC; 16],
        object_type: ObjectType::Slab as u8,
        wire_len: 100,
        wire_b3: [1; 32],
        claim_expiry: now_ms() + 600_000,
        session_provenance: engram_core::cloud::rows::SessionClaimProvenanceWire {
            session_ref: [0xFB; 16],
            claim_seq: 1,
            first_seq: 1,
            last_seq: 1,
            account_generation: 1,
            key_epoch: 0,
        },
    };
    assert_response(
        &account.client.post_v2(
            account.id,
            "session",
            &serde_json::json!({"operation":"session_claim_batch","claims":[session_claim]}),
            V2Credential::WorkerToken,
        )?,
        500,
        "session receipt write fails",
    )?;
    assert_equal(
        account.client.state(account.id)?.json()?["used_bytes"].clone(),
        before,
        "receipt failure rolls back quota and claims",
    )?;
    let watermark=account.client.post_v2(account.id,"session",&serde_json::json!({"operation":"session_claim_watermark","session_ref":([0xFB;16]),"account_generation":1}),V2Credential::WorkerToken)?;
    assert_equal(
        watermark.json()?["claim_seq"].as_u64(),
        Some(0),
        "receipt failure rolls back watermark",
    )
}

fn edge_bootstrap_wrappers_are_charged_at_genesis(
    harness: &ScenarioMutex<WorkerHarness>,
) -> Result<(), String> {
    let harness = harness.lock()?;
    let id = [0x10; 16];
    let client = harness.client_for_account(id)?;
    let mut wire = vec![7; 96];
    wire[..4].copy_from_slice(b"ENGW");
    for locator in [1, 2] {
        assert_response(
            &client.put_wrapper(&[locator; 32], &wire, V2Credential::AccountJwt)?,
            200,
            "bootstrap upload before quota exists",
        )?;
    }
    let device_key = SigningKey::from_bytes(&[0x10; 32]);
    let device = engram_core::cloud::sync::device_pseudonym(&device_key.verifying_key().to_bytes());
    let record = engram_core::control::sign_record(
        [0; 32],
        0,
        &device_key,
        engram_core::control::RecordBody::Genesis {
            account_id: id,
            keyset_id: [1; 16],
            device_pseudonym: device,
            recovery_authority_pubkey: SigningKey::from_bytes(&[2; 32]).verifying_key().to_bytes(),
            bmk_commitment: [3; 32],
            wrapper_locator: [1; 32],
            ts: 1,
        },
    );
    let genesis = serde_json::json!({"operation":"genesis_create","account_generation":1,"quota_bytes":1000,"device":device,"control_head":engram_core::control::record_hash(&record),"control_record":engram_core::control::record_to_bytes(&record)});
    assert_response(
        &client.post_v2(id, "lifecycle", &genesis, V2Credential::AccountJwt)?,
        200,
        "genesis charges bootstrap bytes",
    )?;
    assert_equal(
        client.state(id)?.json()?["used_bytes"].as_u64(),
        Some(192),
        "bootstrap storage is charged",
    )?;
    assert_refusal(
        &client.post_v2(id, "lifecycle", &genesis, V2Credential::AccountJwt)?,
        409,
        "genesis_exists",
        "genesis replay",
    )?;
    assert_equal(
        client.state(id)?.json()?["used_bytes"].as_u64(),
        Some(192),
        "genesis replay never charges twice",
    )
}

fn edge_enrolled_wrapper_cap_and_concurrent_quota(
    harness: &ScenarioMutex<WorkerHarness>,
) -> Result<(), String> {
    let harness = harness.lock()?;
    let capped = V2Account::create(&harness, 0x11, 100_000)?;
    let mut wire = vec![7; 96];
    wire[..4].copy_from_slice(b"ENGW");
    for locator in 1..=64 {
        assert_response(
            &capped
                .client
                .put_wrapper(&[locator; 32], &wire, V2Credential::AccountJwt)?,
            200,
            "enrolled wrapper within cap",
        )?;
    }
    assert_refusal(
        &capped
            .client
            .put_wrapper(&[65; 32], &wire, V2Credential::AccountJwt)?,
        409,
        "wrapper_count_limit",
        "enrolled wrapper cap",
    )?;
    let quota = V2Account::create(&harness, 0x12, 100)?;
    let replies = std::thread::scope(|scope| {
        let one = scope.spawn(|| {
            quota
                .client
                .put_wrapper(&[1; 32], &wire, V2Credential::AccountJwt)
        });
        let two = scope.spawn(|| {
            quota
                .client
                .put_wrapper(&[2; 32], &wire, V2Credential::AccountJwt)
        });
        Ok::<_, String>(vec![
            one.join().map_err(|_| "wrapper upload panicked")??,
            two.join().map_err(|_| "wrapper upload panicked")??,
        ])
    })?;
    assert_equal(
        replies.iter().filter(|r| r.status == 200).count(),
        1,
        "only one concurrent wrapper fits quota",
    )?;
    for refused in replies.iter().filter(|r| r.status != 200) {
        assert_refusal(
            refused,
            409,
            "storage_ceiling_exceeded",
            "concurrent wrapper quota admission",
        )?;
    }
    assert_equal(
        quota.client.state(quota.id)?.json()?["used_bytes"].as_u64(),
        Some(96),
        "serialized wrapper quota remains exact",
    )
}

fn edge_reclamation_storage_failure_is_retryable(
    harness: &ScenarioMutex<WorkerHarness>,
) -> Result<(), String> {
    let mut harness = harness.lock()?;
    let account = V2Account::create(&harness, 0x13, 1000)?;
    harness.with_worker_stopped(|persist| {
        let (db, _) = real_worker::open_account_do(persist, account.id)?;
        db.execute(
            "ALTER TABLE v2_deletes RENAME COLUMN token TO private_missing_token",
            [],
        )
        .map_err(|e| e.to_string())?;
        Ok(())
    })?;
    let response = account.client.post_v2(
        account.id,
        "reclamation",
        &serde_json::json!({
            "operation":"delete_execute", "token": {
                "object_id":([1;16]), "wire_b3":([2;32]), "account_generation":1, "episode_seq":1,
            },
        }),
        V2Credential::WorkerToken,
    );
    harness.with_worker_stopped(|persist| {
        let (db, _) = real_worker::open_account_do(persist, account.id)?;
        db.execute(
            "ALTER TABLE v2_deletes RENAME COLUMN private_missing_token TO token",
            [],
        )
        .map_err(|e| e.to_string())?;
        Ok(())
    })?;
    let response = response?;
    assert_refusal(
        &response,
        500,
        "internal_error",
        "reclamation storage errors are retryable",
    )?;
    if response.text().contains("SQLITE") || response.text().contains("token") {
        return Err("reclamation storage detail leaked".into());
    }
    Ok(())
}

/// Advance only reclamation eligibility, leaving independently renewed pins
/// on the request clock. A whole-account time jump would expire every legal
/// restore pin, because its lifetime is shorter than reclamation's grace.
fn age_reclamation_grace(
    harness: &mut WorkerHarness,
    account: &V2Account,
    abandoned_pin: Option<[u8; 16]>,
) -> Result<(), String> {
    harness.with_worker_stopped(|persist| {
        let (db, _) = real_worker::open_account_do(persist, account.id)?;
        db.execute("UPDATE v2_objects SET unreferenced_since=unreferenced_since-?1 WHERE unreferenced_since IS NOT NULL", [PAST_GRACE_MS]).map_err(|e|e.to_string())?;
        db.execute("UPDATE v2_objects SET claim_expiry=claim_expiry-?1 WHERE claim_expiry IS NOT NULL", [PAST_GRACE_MS]).map_err(|e|e.to_string())?;
        db.execute("UPDATE v2_generation_entries SET state_at=state_at-?1 WHERE state_at IS NOT NULL", [PAST_GRACE_MS]).map_err(|e|e.to_string())?;
        if let Some(pin) = abandoned_pin {
            let changed = db.execute("UPDATE v2_pins SET expires_at=?1 WHERE pin_id=?2", rusqlite::params![now_ms()-1, pin.to_vec()]).map_err(|e|e.to_string())?;
            assert_equal(changed, 1, "only the abandoned pin expires")?;
        }
        db.execute("UPDATE v2_tasks SET deadline=MIN(deadline,?1)", [now_ms()]).map_err(|e|e.to_string())?;
        Ok(())
    })?;
    test_usage(account, serde_json::json!({"op":"account_alarm"}))?;
    Ok(())
}

/// Observe billable totals without adding a probe request to those totals or
/// restarting the runtime and introducing alarm deliveries into the interval.
fn quiet_usage_counts(account: &V2Account) -> Result<serde_json::Value, String> {
    let response = account.client.post_v2(
        account.id,
        "test-usage?quiet=1",
        &serde_json::json!({"op":"counts"}),
        V2Credential::WorkerToken,
    )?;
    assert_response(&response, 200, "quiet billable-count observation")?;
    response.json()
}

fn quiet_integrity_usage_totals(account: &V2Account) -> Result<[u64; 4], String> {
    let counts = quiet_usage_counts(account)?;
    let mut totals = [0; 4];
    for (slot, field) in totals.iter_mut().zip([
        "r2_class_b_ops",
        "do_requests",
        "do_sql_rows_read",
        "do_sql_rows_written",
    ]) {
        *slot = counts[field]
            .as_u64()
            .ok_or_else(|| format!("missing billable count {field}"))?;
    }
    Ok(totals)
}

fn edge_sync_junk_does_not_strand_enrolled_devices(
    harness: &ScenarioMutex<WorkerHarness>,
) -> Result<(), String> {
    use engram_core::cloud::sync::{
        open_sync_response, sign_request, SealedSyncResponse, SyncChallenge,
    };
    use engram_core::control::{
        record_hash, record_to_bytes, sign_record, LifecycleAct, RecordBody,
    };
    let harness = harness.lock()?;
    let account = V2Account::create(&harness, 0x14, 1000)?;
    let http = engram_worker_harness::local_http_client()
        .no_proxy()
        .build()
        .map_err(|e| e.to_string())?;
    let source = "192.0.2.14";
    let challenge_url = format!(
        "{}/a/{}/sync-challenge",
        harness.base_url(),
        hex(&account.id)
    );
    let sync_url = format!("{}/a/{}/sync", harness.base_url(), hex(&account.id));
    let enrolled_challenge = || {
        send_http(
            http.get(&challenge_url)
                .header("cf-connecting-ip", source)
                .header(
                    "x-engram-device-key",
                    hex(&account.device.verifying_key().to_bytes()),
                ),
        )
    };
    let initial = enrolled_challenge()?;
    assert_response(&initial, 200, "initial enrolled challenge")?;
    let challenge: SyncChallenge =
        serde_json::from_slice(&initial.body).map_err(|e| e.to_string())?;
    let secret = [0x71; 32];
    let ephemeral =
        x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from(secret)).to_bytes();
    let mut bad = sign_request(&account.device, challenge, now_ms(), ephemeral);
    bad.signature[0] ^= 1;
    let bad = serde_json::to_value(bad).map_err(|e| e.to_string())?;

    // Keep the device's local head stale: a working sync must still reveal
    // the server's new head after rejected traffic has filled both old limits.
    let record = sign_record(
        account.control_head,
        1,
        &account.device,
        RecordBody::Lifecycle(LifecycleAct::RetentionPolicySet {
            keep_generations: 1,
            keep_days: None,
        }),
    );
    assert_response(
        &send_signed_act(&account.client, account.id, &record_to_bytes(&record), None)?,
        200,
        "advance the server head",
    )?;
    for _ in 0..65 {
        let response = send_http(
            http.get(&challenge_url)
                .header("cf-connecting-ip", source)
                .header("x-engram-device-key", hex(&[7; 32])),
        )?;
        if !matches!(response.status, 403 | 429) {
            return Err(format!(
                "unknown-key flood was not refused: {} {}",
                response.status,
                response.text()
            ));
        }
    }
    for _ in 0..65 {
        let response = send_http(
            http.post(&sync_url)
                .header("cf-connecting-ip", source)
                .header("content-type", "application/json")
                .body(serde_json::to_vec(&bad).map_err(|e| e.to_string())?),
        )?;
        if !matches!(response.status, 403 | 429) {
            return Err(format!(
                "bad-signature flood was not refused: {} {}",
                response.status,
                response.text()
            ));
        }
    }
    let response = enrolled_challenge()?;
    assert_response(
        &response,
        200,
        "junk cannot consume an enrolled device's challenge budget",
    )?;
    let challenge: SyncChallenge =
        serde_json::from_slice(&response.body).map_err(|e| e.to_string())?;
    let valid = sign_request(&account.device, challenge, now_ms(), ephemeral);
    let response = send_http(
        http.post(&sync_url)
            .header("cf-connecting-ip", source)
            .header("content-type", "application/json")
            .body(serde_json::to_vec(&valid).map_err(|e| e.to_string())?),
    )?;
    assert_response(
        &response,
        200,
        "junk cannot consume a verified sync's POST budget",
    )?;
    let sealed: SealedSyncResponse =
        serde_json::from_slice(&response.body).map_err(|e| e.to_string())?;
    let view = open_sync_response(&account.id, secret, &sealed)
        .map_err(|e| format!("open sync: {e:?}"))?;
    assert_equal(
        view.current_head,
        record_hash(&record),
        "a stale device learns the current head after junk traffic",
    )
}

fn edge_sync_unverified_source_is_limited(
    harness: &ScenarioMutex<WorkerHarness>,
) -> Result<(), String> {
    let harness = harness.lock()?;
    let account = V2Account::create(&harness, 0x15, 1000)?;
    let http = engram_worker_harness::local_http_client()
        .no_proxy()
        .build()
        .map_err(|e| e.to_string())?;
    let url = format!(
        "{}/a/{}/sync-challenge",
        harness.base_url(),
        hex(&account.id)
    );
    for _ in 0..256 {
        assert_refusal(
            &send_http(
                http.get(&url)
                    .header("cf-connecting-ip", "192.0.2.15")
                    .header("x-engram-device-key", hex(&[7; 32])),
            )?,
            403,
            "device_not_enrolled",
            "unverified source allowance",
        )?;
    }
    let limited = send_http(
        http.get(&url)
            .header("cf-connecting-ip", "192.0.2.15")
            .header("x-engram-device-key", hex(&[7; 32])),
    )?;
    assert_refusal(
        &limited,
        429,
        "sync_source_rate_limited",
        "junk is stopped at the edge",
    )?;
    if limited.headers.contains_key("x-engram-rows-read") {
        return Err("source-limited traffic unexpectedly reached account SQL".into());
    }
    assert_response(
        &send_http(
            http.get(&url)
                .header("cf-connecting-ip", "192.0.2.16")
                .header(
                    "x-engram-device-key",
                    hex(&account.device.verifying_key().to_bytes()),
                ),
        )?,
        200,
        "a different source retains the account budget",
    )
}

fn sql_transaction_sync_rolls_back_nested_errors_and_panics(
    harness: &ScenarioMutex<WorkerHarness>,
) -> Result<(), String> {
    let mut harness = harness.lock()?;
    let account = V2Account::create(&harness, 0xec, 1_000_000)?;
    let result = test_usage(&account, serde_json::json!({"op":"atomicity_probe"}))?;
    assert_equal(
        result["ids"].clone(),
        serde_json::json!([3, 5]),
        "nested error/success scopes",
    )?;
    if test_usage(
        &account,
        serde_json::json!({"op":"atomicity_probe", "mode":"panic"}),
    )
    .is_ok()
    {
        return Err("Rust panic unexpectedly completed its request".into());
    }
    let residue = harness
        .v2_row_residue(account.id)?
        .ok_or("panic residue database absent")?;
    assert_equal(
        residue
            .iter()
            .find(|(name, _)| name == "v2_atomicity_probe")
            .map(|(_, count)| *count),
        Some(2),
        "panic abort rolls back the open synchronous transaction",
    )?;
    let result = test_usage(
        &account,
        serde_json::json!({"op":"atomicity_probe", "mode":"resume"}),
    )?;
    assert_equal(
        result["ids"].clone(),
        serde_json::json!([3, 5, 7]),
        "the next transaction works after the aborted request",
    )
}

fn alarm_rearming_has_one_statement_and_no_schema_writes(
    harness: &ScenarioMutex<WorkerHarness>,
) -> Result<(), String> {
    let harness = harness.lock()?;
    let account = V2Account::create(&harness, 0xed, 1_000_000)?;
    for _ in 0..2 {
        let measured = test_usage(
            &account,
            serde_json::json!({"op":"atomicity_probe","mode":"alarm_cost"}),
        )?;
        assert_equal(
            measured["statements"].as_u64(),
            Some(1),
            "warm alarm re-arm has one aggregate read",
        )?;
        assert_equal(
            measured["writes"].as_u64(),
            Some(0),
            "warm alarm re-arm does not rewrite schema or ensure obligations",
        )?;
    }
    Ok(())
}

fn account_request_row_reads_are_invariant_across_restart(
    harness: &ScenarioMutex<WorkerHarness>,
) -> Result<(), String> {
    let mut harness = harness.lock()?;
    let mut account = V2Account::create(&harness, 0x02, 2_000_000)?;
    populate_v2_entries(&mut account, 5_000)?;
    let warm = account.client.state(account.id)?;
    assert_response(&warm, 200, "warm account state")?;
    let warm = require_counters(&warm, "warm account state")?;

    // Restart preserves SQL but drops instance-local alarm preparation, just
    // like idle eviction while another account is being populated.
    harness.restart()?;
    let cold = account.client.state(account.id)?;
    assert_response(&cold, 200, "cold account state")?;
    let cold = require_counters(&cold, "cold account state")?;
    if warm.instance_nonce == cold.instance_nonce {
        return Err("cold account state did not reach a new object instance".into());
    }
    assert_equal(cold.rows_read, warm.rows_read, "cold/warm state row reads")?;
    assert_equal(
        cold.rows_written,
        warm.rows_written,
        "cold/warm state row writes",
    )?;
    Ok(())
}

fn purge_wipe_finishes_on_alarms_without_more_client_deletes(
    harness: &ScenarioMutex<WorkerHarness>,
) -> Result<(), String> {
    let mut harness = harness.lock()?;
    let mut account = V2Account::create(&harness, 0xee, 1_000_000)?;
    populate_v2_entries(&mut account, 700)?;
    test_usage(&account, serde_json::json!({"op":"seed_purge_kv"}))?;
    let object = [0xf5; 16];
    let wire = object_wire(account.id, object, 0xf5, ObjectType::Chunk);
    account.reserve_and_claim(
        [0xf6; 16],
        now_ms() + 600_000,
        vec![claim_for(object, ObjectType::Chunk, &wire)],
    )?;
    assert_response(
        &account.lifecycle_act(engram_core::control::LifecycleAct::PurgeRequest)?,
        200,
        "request purge",
    )?;
    let first = account
        .client
        .delete_v2(account.id, "purge", V2Credential::WorkerToken)?;
    assert_response(&first, 200, "start one bounded wipe page")?;
    assert_equal(
        first.json()?["complete"].as_bool(),
        Some(false),
        "large wipe starts incomplete",
    )?;
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
    loop {
        let response = account.client.state(account.id)?;
        if response.status == 404 {
            break;
        }
        if std::time::Instant::now() >= deadline {
            return Err(format!("alarms did not finish wipe: {}", response.status));
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    let alarm = test_usage(&account, serde_json::json!({"op":"account_alarm"}))?;
    if alarm["deadline"]
        .as_u64()
        .is_none_or(|deadline| deadline <= now_ms() + 60_000)
    {
        return Err("early alarm discarded the delayed purge follow-up deadline".into());
    }
    let residue = harness
        .v2_row_residue(account.id)?
        .ok_or("wipe database disappeared")?;
    if residue.iter().any(|(_, count)| *count != 0) {
        return Err(format!("alarm wipe left SQL rows: {residue:?}"));
    }
    Ok(())
}

fn alarm_retry_uses_runtime_exponential_backoff(
    harness: &ScenarioMutex<WorkerHarness>,
) -> Result<(), String> {
    let harness = harness.lock()?;
    let account = V2Account::create(&harness, 0xef, 1_000_000)?;
    test_usage(&account, serde_json::json!({"op":"alarm_fail_once"}))?;
    wait_for(&account, "runtime alarm retry", |account| {
        let result = test_usage(account, serde_json::json!({"op":"alarm_attempts"}))?;
        Ok(result["attempts"]
            .as_u64()
            .is_some_and(|attempts| attempts >= 2))
    })?;
    let result = test_usage(&account, serde_json::json!({"op":"alarm_attempts"}))?;
    assert_equal(
        result["attempts"].as_u64(),
        Some(2),
        "runtime retries the thrown alarm",
    )?;
    let delay = result["retry_delay_ms"]
        .as_u64()
        .ok_or("retry delay absent")?;
    if delay < 1900 {
        return Err(format!(
            "fixed-delay rearm bypassed runtime backoff: {delay} ms"
        ));
    }
    Ok(())
}

fn ledger_usage(account: &V2Account) -> Result<serde_json::Value, String> {
    Ok(account.client.state(account.id)?.json()?["usage"].clone())
}
fn ledger_batch_count(account: &V2Account) -> Result<usize, String> {
    let received = stub(account, "received", serde_json::json!({}))?;
    let id = engram_core::ulid::encode(account.id);
    Ok(received["batches"]
        .as_array()
        .ok_or("stub batches missing")?
        .iter()
        .filter(|batch| batch["accountId"].as_str() == Some(id.as_str()))
        .count())
}
fn inactive_ledger_holds_facts_rechecks_daily_and_recovers(
    harness: &ScenarioMutex<WorkerHarness>,
) -> Result<(), String> {
    let harness = harness.lock()?;
    let account = V2Account::create(&harness, 0x25, 1_000_000)?;
    stub(&account, "reset", serde_json::json!({}))?;
    stub(
        &account,
        "rules",
        serde_json::json!({"batchStatus":409,"batchCode":"account_not_active"}),
    )?;
    let before = ledger_usage(&account)?;
    let h = 3_600_000;
    let now = (now_ms() / h + 2) * h;
    drain_usage(&account, now)?;
    let held = ledger_usage(&account)?;
    assert_equal(
        held["ledger_refused"]["code"].as_str(),
        Some("account_not_active"),
        "inactive ledger holds the buffer",
    )?;
    assert_equal(
        held["ledger_refused"]["since"].as_u64(),
        Some(now),
        "refusal first seen",
    )?;
    assert_equal(
        held["ledger_refused"]["lastChecked"].as_u64(),
        Some(now),
        "refusal last checked",
    )?;
    assert_equal(
        held["drain_deadline"].as_u64(),
        Some(now + 24 * h),
        "inactive recheck is scheduled daily",
    )?;
    assert_equal(
        held["emitted_watermark"].clone(),
        before["emitted_watermark"].clone(),
        "refusal does not move the watermark",
    )?;
    assert_equal(
        held["metered_since"].clone(),
        before["metered_since"].clone(),
        "refusal does not reseat origin",
    )?;
    if held["pending_facts"].as_u64().unwrap_or(0) == 0 {
        return Err("held facts were dropped".into());
    }
    assert_equal(ledger_batch_count(&account)?, 1, "one initial send")?;
    let hourly = drain_usage(&account, now + h)?;
    assert_equal(
        hourly["sent"].as_u64(),
        Some(0),
        "hourly seal does not resend held batch",
    )?;
    assert_equal(ledger_batch_count(&account)?, 1, "no recheck before a day")?;
    let after_hour = ledger_usage(&account)?;
    assert_equal(
        after_hour["emitted_watermark"].clone(),
        held["emitted_watermark"].clone(),
        "held watermark stays fixed while sealing",
    )?;
    if after_hour["open_floor"].as_u64().unwrap_or(0) < now + h {
        return Err("hourly sealing stopped while held".into());
    }
    stub(
        &account,
        "rules",
        serde_json::json!({"batchStatus":503,"batchCode":"account_not_active"}),
    )?;
    drain_usage(&account, now + 24 * h)?;
    let retrying = ledger_usage(&account)?;
    assert_equal(
        retrying["ledger_refused"]["code"].as_str(),
        Some("account_not_active"),
        "a transient recheck error does not clear the hold",
    )?;
    assert_equal(
        retrying["drain_deadline"].as_u64(),
        Some(now + 24 * h + 15 * 60_000),
        "transient recheck uses ordinary retry deadline",
    )?;
    drain_usage(&account, now + 24 * h + 15 * 60_000)?;
    assert_equal(
        ledger_batch_count(&account)?,
        2,
        "even a transient recheck error cannot cause another send within a day",
    )?;
    stub(&account, "rules", serde_json::json!({}))?;
    drain_usage(&account, now + 48 * h)?;
    let resumed = ledger_usage(&account)?;
    assert_equal(
        resumed["ledger_refused"].clone(),
        serde_json::Value::Null,
        "200 clears held state",
    )?;
    assert_equal(
        resumed["pending_facts"].as_u64(),
        Some(0),
        "200 settles retained facts",
    )?;
    assert_equal(ledger_batch_count(&account)?, 3, "one daily recheck")?;
    Ok(())
}
fn other_ledger_refusals_keep_fifteen_minute_retry(
    harness: &ScenarioMutex<WorkerHarness>,
) -> Result<(), String> {
    let harness = harness.lock()?;
    for (marker, status, code) in [
        (0x26, 409, "ledger_contended"),
        (0x27, 503, "account_not_active"),
    ] {
        let account = V2Account::create(&harness, marker, 1_000_000)?;
        stub(&account, "reset", serde_json::json!({}))?;
        stub(
            &account,
            "rules",
            serde_json::json!({"batchStatus":status,"batchCode":code}),
        )?;
        let now = (now_ms() / 3_600_000 + 2) * 3_600_000;
        drain_usage(&account, now)?;
        let usage = ledger_usage(&account)?;
        assert_equal(
            usage["ledger_refused"].clone(),
            serde_json::Value::Null,
            "only exact inactive 409 holds",
        )?;
        assert_equal(
            usage["drain_deadline"].as_u64(),
            Some(now + 15 * 60_000),
            "other refusal retains normal retry",
        )?;
        if usage["pending_facts"].as_u64().unwrap_or(0) == 0 {
            return Err("generic error discarded facts".into());
        }
    }
    Ok(())
}

fn abandoned_index_alarm_removes_old_pages_and_preserves_finalized(
    harness: &ScenarioMutex<WorkerHarness>,
) -> Result<(), String> {
    use ed25519_dalek::Signer;
    use engram_core::cloud::rows::{
        encode_index_chunk, encode_index_finalize, IndexChild, IndexChildKind, IndexLevel,
        IndexRegistration, SignedIndexDeclaration, PAGE_CAP, UNFINISHED_INDEX_TTL_MS,
    };
    let mut harness = harness.lock()?;
    let account = V2Account::create(&harness, 0x24, 1_000_000)?;
    let session = [0x24; 16];
    let old = [0xfa; 16];
    let finalized = [0xfb; 16];
    let fresh = [0xfc; 16];
    let child = IndexChild {
        child_id: [0xfd; 16],
        kind: IndexChildKind::Slab,
    };
    for id in [old, finalized, fresh] {
        let mut declaration = SignedIndexDeclaration {
            registration: IndexRegistration {
                declared_at: 0,
                declared_by: [0; 16],
                index_id: id,
                level: IndexLevel::Leaf,
                child_count: 1,
                set_digest: *blake3::hash(&child.child_id).as_bytes(),
                finalized: false,
            },
            signer_pubkey: account.device.verifying_key().to_bytes(),
            signature: [0; 64],
        };
        declaration.signature = account
            .device
            .sign(&declaration.signing_bytes(&account.id, &session))
            .to_bytes();
        let route = format!("session-index/{}/{}", hex(&session), hex(&id));
        assert_response(
            &account.client.post_v2_bytes(
                account.id,
                &format!("{route}/declare"),
                declaration.encode(),
                V2Credential::WorkerToken,
            )?,
            200,
            "declare index before cleanup",
        )?;
        assert_response(
            &account.client.post_v2_bytes(
                account.id,
                &format!("{route}/chunk"),
                encode_index_chunk(std::slice::from_ref(&child)).map_err(|e| e.to_string())?,
                V2Credential::WorkerToken,
            )?,
            200,
            "store index children before cleanup",
        )?;
        if id == finalized {
            assert_response(
                &account.client.post_v2_bytes(
                    account.id,
                    &format!("{route}/finalize"),
                    encode_index_finalize(),
                    V2Credential::WorkerToken,
                )?,
                200,
                "finalize protected registration",
            )?;
        }
    }
    harness.with_worker_stopped(|persist| {
        let (db, _) = real_worker::open_account_do(persist, account.id)?;
        let deadline: u64 = db
            .query_row("SELECT deadline FROM v2_tasks WHERE kind=23", [], |row| {
                row.get(0)
            })
            .map_err(|e| e.to_string())?;
        if deadline <= now_ms() || deadline > now_ms() + UNFINISHED_INDEX_TTL_MS {
            return Err(format!("declaration did not arm its age bound: {deadline}"));
        }
        let mut registration: IndexRegistration = serde_json::from_str(
            &db.query_row::<String, _, _>(
                "SELECT wire FROM v2_index_registrations WHERE index_id=?",
                [old.to_vec()],
                |row| row.get(0),
            )
            .map_err(|e| e.to_string())?,
        )
        .map_err(|e| e.to_string())?;
        let aged = now_ms() - UNFINISHED_INDEX_TTL_MS - 1000;
        registration.declared_at = aged;
        db.execute(
            "UPDATE v2_index_declaration_times SET declared_at=? WHERE index_id=?",
            rusqlite::params![aged, old.to_vec()],
        )
        .map_err(|e| e.to_string())?;
        // More than one page forces automatic continuation; the real declared
        // index sorts after this first page and cannot disappear in its sweep.
        for value in 0..PAGE_CAP {
            registration.index_id = (value as u128).to_be_bytes();
            db.execute(
                "INSERT INTO v2_index_registrations(index_id,wire,finalized,level) VALUES(?,?,0,0)",
                rusqlite::params![
                    registration.index_id.to_vec(),
                    serde_json::to_string(&registration).unwrap()
                ],
            )
            .map_err(|e| e.to_string())?;
            db.execute(
                "INSERT INTO v2_index_declaration_times VALUES(?,?)",
                rusqlite::params![registration.index_id.to_vec(), aged],
            )
            .map_err(|e| e.to_string())?;
            db.execute(
                "INSERT INTO v2_index_members VALUES(?,?,?)",
                rusqlite::params![
                    registration.index_id.to_vec(),
                    child.child_id.to_vec(),
                    serde_json::to_string(&child.kind).unwrap()
                ],
            )
            .map_err(|e| e.to_string())?;
        }
        // A finalized row with equally old metadata must still be ineligible.
        db.execute(
            "INSERT INTO v2_index_declaration_times VALUES(?,?)",
            rusqlite::params![finalized.to_vec(), aged],
        )
        .map_err(|e| e.to_string())?;
        db.execute(
            "UPDATE v2_tasks SET deadline=? WHERE kind=23",
            [now_ms() - 1],
        )
        .map_err(|e| e.to_string())?;
        Ok(())
    })?;
    // One delivery starts the walk; remaining pages must be re-armed by the
    // worker, not by repeatedly invoking the test alarm control.
    test_usage(&account, serde_json::json!({"op":"account_alarm"}))?;
    let route = format!("session-index/{}/{}", hex(&session), hex(&old));
    let limit = std::time::Instant::now() + std::time::Duration::from_secs(20);
    loop {
        let response = account.client.post_v2_bytes(
            account.id,
            &format!("{route}/chunk"),
            encode_index_chunk(std::slice::from_ref(&child)).map_err(|e| e.to_string())?,
            V2Credential::WorkerToken,
        )?;
        if response.status == 404 {
            assert_refusal(
                &response,
                404,
                "index_registration_missing",
                "alarm removes unfinished registration",
            )?;
            break;
        }
        assert_response(&response, 200, "registration awaiting bounded cleanup")?;
        if std::time::Instant::now() >= limit {
            return Err("unfinished registration survived its alarm".into());
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    harness.with_worker_stopped(|persist| {
        let (db, _) = real_worker::open_account_do(persist, account.id)?;
        for table in ["v2_index_registrations", "v2_index_members"] {
            let count: u64 = db
                .query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |row| {
                    row.get(0)
                })
                .map_err(|e| e.to_string())?;
            assert_equal(count, 2, "only finalized and fresh index rows survive")?;
        }
        for id in [finalized, fresh] {
            let stored: String = db
                .query_row(
                    "SELECT wire FROM v2_index_registrations WHERE index_id=?",
                    [id.to_vec()],
                    |row| row.get(0),
                )
                .map_err(|e| e.to_string())?;
            let registration: IndexRegistration =
                serde_json::from_str(&stored).map_err(|e| e.to_string())?;
            assert_equal(
                registration.finalized,
                id == finalized,
                "surviving registrations retain finalization",
            )?;
            let count: u64 = db
                .query_row(
                    "SELECT COUNT(*) FROM v2_index_members WHERE index_id=? AND child_id=?",
                    rusqlite::params![id.to_vec(), child.child_id.to_vec()],
                    |row| row.get(0),
                )
                .map_err(|e| e.to_string())?;
            assert_equal(count, 1, "surviving index retains its child")?;
        }
        let deadline: u64 = db
            .query_row("SELECT deadline FROM v2_tasks WHERE kind=23", [], |row| {
                row.get(0)
            })
            .map_err(|e| e.to_string())?;
        if deadline <= now_ms() {
            return Err(
                "completed cleanup left a past alarm instead of the fresh declaration's deadline"
                    .into(),
            );
        }
        Ok(())
    })
}

/// Runs the real edge Worker and account Durable Object with product meters
/// off, then restarts them with `ENGRAM_PRODUCT_METERS` on, and checks
/// activation on an existing account, delivery and acknowledgement of the
/// per-resource start instants (`meteredSinceByResource`), `uploaded_bytes`
/// counting, `restore_ops`/`restored_bytes` attribution of pinned object GETs,
/// and that a ledger refusing an unregistered resource loses no facts.
fn product_meters_runtime_counts_pins_uploads_and_coverage(
    harness: &ScenarioMutex<WorkerHarness>,
) -> Result<(), String> {
    let mut harness = harness.lock()?;
    let mut account = V2Account::create(&harness, 0x04, 1_000_000)?;
    let chunk = gen_object(account.id, 0x04, 1);
    let _first = account.publish_roster_generation(
        1,
        None,
        0x04,
        &[([0x04; 16], PublicationDisposition::Captured, vec![&chunk])],
    )?;
    wait_for(&account, "first publication materialization", |account| {
        let state = account.client.state(account.id)?.json()?;
        Ok(state["object_states"]["Claimed"]["objects"].as_u64() == Some(0))
    })?;
    // With the switch off, a drain sends no product facts and no
    // `meteredSinceByResource` map, and the account reports no product start
    // (`metered_since` is null), i.e. no product state was created.
    quiet_drain(&account, hour_of(now_ms()) + HOUR_MS + 1)?;
    let off = usage_state(&account)?;
    assert_equal(
        off["product"]["uploaded_bytes"]["metered_since"].clone(),
        serde_json::Value::Null,
        "gate off has no coverage",
    )?;
    for batch in received_batches(&account)? {
        if batch.get("meteredSinceByResource").is_some()
            || batch["events"].as_array().unwrap().iter().any(|event| {
                [
                    "uploaded_bytes",
                    "stored_live_byte_hours",
                    "restore_ops",
                    "restored_bytes",
                ]
                .contains(&event["resource"].as_str().unwrap_or(""))
            })
        {
            return Err("gate off emitted a product field/fact".into());
        }
    }
    // Keep the activation account at the real clock; the off-gate probe above
    // used a synthetic future drain solely to observe its emitted batches.
    let mut account = V2Account::create(&harness, 0x0d, 1_000_000)?;
    let chunk = gen_object(account.id, 0x0d, 1);
    let first = account.publish_roster_generation(
        1,
        None,
        0x0d,
        &[([0x0d; 16], PublicationDisposition::Captured, vec![&chunk])],
    )?;
    let flag = harness.persist_dir().join("product-meters-enabled");
    harness.with_worker_stopped(|_| std::fs::write(&flag, b"1").map_err(|e| e.to_string()))?;
    let outcome = (|| {
        // This account stored a manifest and a chunk before the restart.
        // After activation its `stored_live_byte_hours` level starts from the
        // existing Live total, so the first full idle hour equals those two
        // objects' wire bytes.
        usage_state(&account)?;
        let active = usage_state(&account)?;
        let since = active["product"]["stored_live_byte_hours"]["metered_since"]
            .as_u64()
            .ok_or("activation has no product start")?;
        let live_bytes = first.wire.len() as u64 + chunk.wire.len() as u64;
        let hour = hour_of(since);
        stub(
            &account,
            "rules",
            serde_json::json!({"meteredSinceByResource":{"stored_live_byte_hours":"absent","uploaded_bytes":"absent","restore_ops":"absent","restored_bytes":"absent"}}),
        )?;
        quiet_drain(&account, hour + 2 * HOUR_MS)?;
        let events = received_events(&account)?;
        let full = events_for(&events, "stored_live_byte_hours")
            .find(|event| event["periodStart"] == iso_hour(hour + HOUR_MS))
            .ok_or("missing idle Live-storage fact")?;
        assert_equal(
            full["quantity"].as_str(),
            Some(live_bytes.to_string().as_str()),
            "idle hour at activated live level",
        )?;
        assert_equal(
            received_batches(&account)?.last().unwrap()["meteredSinceByResource"]
                .as_object()
                .map(|map| map.len()),
            Some(4),
            "first resource starts",
        )?;
        quiet_drain(&account, hour + 2 * HOUR_MS + 1)?;
        assert_equal(
            received_batches(&account)?.last().unwrap()["meteredSinceByResource"]
                .as_object()
                .map(|map| map.len()),
            Some(4),
            "unacknowledged starts resent",
        )?;
        stub(
            &account,
            "rules",
            serde_json::json!({"relabeledCompleteHours":2}),
        )?;
        quiet_drain(&account, hour + 2 * HOUR_MS + 2)?;
        let acked = usage_state(&account)?;
        for resource in [
            "stored_live_byte_hours",
            "uploaded_bytes",
            "restore_ops",
            "restored_bytes",
        ] {
            assert_equal(
                acked["product"][resource]["ledger_metered_since"]["outcome"].as_str(),
                Some("recorded"),
                "start acknowledgement",
            )?;
            assert_equal(
                acked["product"][resource]["metered_since"].as_u64(),
                Some(since),
                "coverage remains immutable",
            )?;
        }
        quiet_drain(&account, hour + 3 * HOUR_MS)?;
        if received_batches(&account)?
            .last()
            .unwrap()
            .get("meteredSinceByResource")
            .is_some()
        {
            return Err("recorded starts were resent".into());
        }
        let logs = harness.logs();
        for resource in [
            "stored_live_byte_hours",
            "uploaded_bytes",
            "restore_ops",
            "restored_bytes",
        ] {
            assert_equal(
                logs.matches(&format!(
                    "usage coverage for {resource} relabeled 2 complete hours"
                ))
                .count(),
                1,
                "relabel is logged once per resource",
            )?;
        }

        // A new account has no counts from its open reservation; only committed
        // uploads count. The second generation reuses the chunk, adding one manifest.
        let mut uploads = V2Account::create(&harness, 0x05, 1_000_000)?;
        let chunk = gen_object(uploads.id, 0x05, 1);
        let first = uploads.publish_roster_generation(
            1,
            None,
            0x05,
            &[([0x05; 16], PublicationDisposition::Captured, vec![&chunk])],
        )?;
        let second = uploads.publish_roster_generation(
            2,
            Some(first.id),
            0x06,
            &[([0x05; 16], PublicationDisposition::Captured, vec![&chunk])],
        )?;
        let uploaded = first.wire.len() as u64 + second.wire.len() as u64 + chunk.wire.len() as u64;
        wait_for(&uploads, "uploaded-byte materialization", |account| {
            Ok(
                usage_state(account)?["product"]["uploaded_bytes"]["quantity"].as_str()
                    == Some(uploaded.to_string().as_str()),
            )
        })?;
        // A client retry of the second generation's head commit, after it has
        // already committed and materialized, is refused. The uploaded_bytes
        // check after the expired upload below confirms the manifest was not
        // counted a second time.
        let retry = uploads.publish(&PublishRequest::HeadCasCommit {
            pub_id: {
                let mut id = [0x06; 16];
                id[1] = 0xbb;
                id
            },
            device: uploads.pseudonym,
            rank: 2,
            manifest_id: second.id,
            head_hash: [0x46; 32],
        })?;
        assert_refusal(
            &retry,
            409,
            "head_cas_not_begun",
            "settled materialization retry",
        )?;
        let expired_wire = object_wire(uploads.id, [0x07; 16], 0x07, ObjectType::Chunk);
        let expired_claim = claim_for([0x07; 16], ObjectType::Chunk, &expired_wire);
        let receipt =
            uploads.reserve_and_claim([0x07; 16], now_ms() + 2_000, vec![expired_claim.clone()])?;
        assert_response(
            &uploads.client.put_object(
                &hex(&[0x07; 16]),
                &expired_wire,
                Some((&receipt, &[expired_claim])),
            )?,
            200,
            "uncommitted expired upload PUT",
        )?;
        wait_for(&uploads, "uncommitted upload expiration", |account| {
            Ok(
                account.client.state(account.id)?.json()?["object_states"]["Claimed"]["objects"]
                    .as_u64()
                    == Some(0),
            )
        })?;
        assert_equal(
            usage_state(&uploads)?["product"]["uploaded_bytes"]["quantity"].as_str(),
            Some(uploaded.to_string().as_str()),
            "expired upload does not count",
        )?;

        // A session's uploaded tail becomes Live when the session roots are
        // attested, which runs the same settlement the session outbox runs.
        // Attesting twice must count the tail's bytes in uploaded_bytes once.
        let session = [0x08; 16];
        let tail = [0x08; 16];
        let wire = object_wire(uploads.id, tail, 0x08, ObjectType::Slab);
        let claim = claim_for(tail, ObjectType::Slab, &wire);
        let claimed=uploads.client.post_v2(uploads.id,"session",&session_claim_request(serde_json::json!({"operation":"session_claim_batch","claim":{
            "object_id":tail,"object_type":claim.object_type,"state":"Claimed","wire_len":claim.wire_len,"wire_b3":claim.wire_b3,"upload_seq":1,"refcount":0,"unreferenced_since":null,"claim_expiry":now_ms()+600_000,"session_provenance":{"session_ref":session,"claim_seq":1,"first_seq":1,"last_seq":1,"account_generation":1,"key_epoch":0}
        }})),V2Credential::WorkerToken)?;
        assert_response(&claimed, 200, "product session claim")?;
        let receipt: ClaimReceipt =
            serde_json::from_value(claimed.json()?["claim_receipt"].clone())
                .map_err(|e| e.to_string())?;
        assert_response(
            &uploads.client.put_object_with_domain(
                &hex(&tail),
                &wire,
                Some((&receipt, &[claim])),
                Some("session"),
            )?,
            200,
            "product tail PUT",
        )?;
        for _ in 0..2 {
            assert_response(&uploads.client.post_v2(uploads.id,"session",&serde_json::json!({"operation":"session_roots_attest", "token_seq":0,"session_ref":session,"device":uploads.pseudonym,"roots":[tail]}),V2Credential::WorkerToken)?,200,"tail settlement retry")?;
        }
        assert_equal(
            usage_state(&uploads)?["product"]["uploaded_bytes"]["quantity"].as_str(),
            Some((uploaded + wire.len() as u64).to_string().as_str()),
            "session tail counts once",
        )?;

        // restore_ops counts only newly created pins: setting the same pin
        // again, renewing it and releasing it add nothing, so this account's
        // two pins (`pin` and `expired_pin`) give 2. restored_bytes counts
        // only the GET carrying this account's active pin; the plain GETs
        // that stand in for verify, publication readback and session reads
        // (no pin header), the other account's pin and the expired pin add
        // nothing.
        let pin = [0x09; 16];
        let expired_pin = [0x0a; 16];
        let foreign_pin = [0x0b; 16];
        let set = |account: &V2Account, id: [u8; 16], deadline: u64| {
            account.client.post_v2(account.id,"restore",&serde_json::json!({"operation":"pin_set","pin_id":id,"device":account.pseudonym,"rank":1,"expires_at":deadline}),V2Credential::WorkerToken)
        };
        assert_response(
            &set(&uploads, pin, now_ms() + 600_000)?,
            200,
            "restore pin set",
        )?;
        assert_response(
            &set(&uploads, pin, now_ms() + 610_000)?,
            200,
            "pin set replay",
        )?;
        assert_response(&uploads.client.post_v2(uploads.id,"restore",&serde_json::json!({"operation":"pin_renew","pin_id":pin,"expires_at":now_ms()+620_000}),V2Credential::WorkerToken)?,200,"restore pin renew")?;
        assert_response(
            &set(&account, foreign_pin, now_ms() + 600_000)?,
            200,
            "foreign account pin",
        )?;
        let deadline = now_ms() - 1;
        assert_response(&uploads.client.post_v2_with_header(uploads.id,"restore",&serde_json::json!({"operation":"pin_set","pin_id":expired_pin,"device":uploads.pseudonym,"rank":1,"expires_at":deadline}),V2Credential::WorkerToken,"x-engram-test-now-ms",&(deadline-60_000).to_string())?,200,"already-expired pin fixture")?;
        let http = real_worker::local_http_client()
            .build()
            .map_err(|error| error.to_string())?;
        for (name, header) in [
            ("verify", None),
            ("readback", None),
            ("session", None),
            ("foreign", Some(foreign_pin)),
            ("expired", Some(expired_pin)),
            ("restore", Some(pin)),
        ] {
            let mut get = http
                .get(format!("{}/o/{}", harness.base_url(), hex(&chunk.id)))
                .bearer_auth(uploads.client.account_jwt());
            if let Some(pin) = header {
                get = get.header("x-engram-restore-pin", hex(&pin));
            }
            let response = get.send().map_err(|e| e.to_string())?;
            assert_equal(response.status().as_u16(), 200, name)?;
            let _ = response.bytes().map_err(|e| e.to_string())?;
        }
        // Only the three GETs carrying pin headers report to the account. Plain
        // verify, publication readback and session GETs stay entirely at the edge.
        wait_for(&uploads, "pinned product GET reports", |account| {
            Ok(
                test_usage(account, serde_json::json!({"op":"counts"}))?["egress_bytes"].as_u64()
                    == Some(3 * chunk.wire.len() as u64),
            )
        })?;
        assert_equal(
            usage_state(&uploads)?["product"]["restored_bytes"]["quantity"].as_str(),
            Some(chunk.wire.len().to_string().as_str()),
            "only an active account pin attributes bytes",
        )?;
        assert_response(
            &uploads.client.post_v2(
                uploads.id,
                "restore",
                &serde_json::json!({"operation":"pin_release","pin_id":pin}),
                V2Credential::WorkerToken,
            )?,
            200,
            "restore pin release",
        )?;
        assert_equal(
            usage_state(&uploads)?["product"]["restore_ops"]["quantity"].as_str(),
            Some("2"),
            "two new pins, no renew/replay/release operations",
        )?;

        // Closed registry refusal must not partially record an otherwise valid
        // cost fact or either type of start, and the drain retains every fact.
        let retained = V2Account::create(&harness, 0x0c, 1_000_000)?;
        stub(
            &retained,
            "rules",
            serde_json::json!({"unregistered":["uploaded_bytes"]}),
        )?;
        let drain = quiet_drain(&retained, hour_of(now_ms()) + HOUR_MS)?;
        if drain.get("error").is_none() {
            return Err(format!("unregistered resource not refused: {drain}"));
        }
        let ledger = stub(&retained, "ledger", serde_json::json!({}))?;
        assert_equal(
            ledger["meteredSince"].clone(),
            serde_json::Value::Null,
            "400 stores no service start",
        )?;
        assert_equal(
            ledger["meteredSinceByResource"]
                .as_object()
                .map(|m| m.len()),
            Some(0),
            "400 stores no resource starts",
        )?;
        assert_equal(
            ledger["facts"].as_object().map(|m| m.len()),
            Some(0),
            "400 stores no facts",
        )?;
        let pending = usage_state(&retained)?["pending_facts"]
            .as_u64()
            .ok_or("pending missing")?;
        if pending == 0 {
            return Err("400 discarded pending facts".into());
        }
        stub(&retained, "rules", serde_json::json!({}))?;
        quiet_drain(&retained, hour_of(now_ms()) + HOUR_MS + 1)?;
        assert_equal(
            usage_state(&retained)?["pending_facts"].as_u64(),
            Some(0),
            "registration heals drain",
        )?;
        product_stub_coverage_contract(&retained)?;
        Ok(())
    })();
    let cleanup =
        harness.with_worker_stopped(|_| std::fs::remove_file(&flag).map_err(|e| e.to_string()));
    outcome.and(cleanup)
}

fn product_stub_coverage_contract(account: &V2Account) -> Result<(), String> {
    // Send explicit batches through the binding, independently of DO coverage.
    stub(account, "reset", serde_json::json!({}))?;
    let service = metering::iso_timestamp((now_ms() - 120_000) as i64);
    let resource = metering::iso_timestamp((now_ms() - 60_000) as i64);
    let batch = |service: &str, resource: &str| serde_json::json!({"schemaVersion":metering::SCHEMA_VERSION,"accountId":engram_core::ulid::encode(account.id),"events":[],"meteredSince":service,"meteredSinceByResource":{"uploaded_bytes":resource}});
    let send = |body: serde_json::Value| {
        test_usage(
            account,
            serde_json::json!({"op":"stub","path":"/ingest","body":body}),
        )
    };
    let first = send(batch(&service, &resource))?;
    assert_equal(
        first["meteredSince"]["outcome"].as_str(),
        Some("recorded"),
        "service start recorded independently",
    )?;
    assert_equal(
        first["meteredSinceByResource"]["uploaded_bytes"]["outcome"].as_str(),
        Some("recorded"),
        "resource start recorded independently",
    )?;
    let second = send(batch(&resource, &service))?;
    assert_equal(
        second["meteredSince"]["stored"].as_str(),
        Some(service.as_str()),
        "resource start never overwrites service",
    )?;
    assert_equal(
        second["meteredSinceByResource"]["uploaded_bytes"]["stored"].as_str(),
        Some(resource.as_str()),
        "service start never overwrites resource",
    )?;
    for invalid in [
        metering::iso_timestamp((now_ms() - 180_000) as i64),
        metering::iso_timestamp((now_ms() + 600_000) as i64),
    ] {
        // Exercise validation on an unrecorded resource. A differing start
        // on an already-recorded resource would be refused by first-write-wins
        // even if the timestamp validation were accidentally removed.
        let mut invalid_batch = batch(&service, &resource);
        invalid_batch["meteredSinceByResource"] = serde_json::json!({"restore_ops": invalid});
        let reply = send(invalid_batch)?;
        assert_equal(
            reply["meteredSinceByResource"]["restore_ops"]["outcome"].as_str(),
            Some("refused"),
            "ledger refuses before-service/future start",
        )?;
        assert_equal(
            reply["meteredSinceByResource"]["restore_ops"]["stored"].clone(),
            serde_json::Value::Null,
            "invalid start stores nothing",
        )?;
    }
    Ok(())
}

fn stale_purge_followup_cannot_fence_reenrolled_account(
    harness: &ScenarioMutex<WorkerHarness>,
) -> Result<(), String> {
    let mut harness = harness.lock()?;
    let mut old = V2Account::create(&harness, 0x4a, 1_000_000)?;
    let expiry = purge_with_followup(&mut old)?;
    purge_pause(&old, "followup_capture", Some(true))?;
    let stale_client = harness.client_for_account(old.id)?;
    let id = old.id;
    let stale = std::thread::spawn(move || {
        stale_client.post_v2_with_header(
            id,
            "test-usage?quiet=1",
            &serde_json::json!({"op":"followup","capture":true}),
            V2Credential::AccountJwt,
            "x-engram-test-now-ms",
            &(expiry + 180_001).to_string(),
        )
    });
    let race = (|| {
        wait_for(&old, "captured purge continuation", |account| {
            purge_pause(account, "followup_capture", None)
        })?;
        finish_followup(&old, expiry)?;
        let new = V2Account::create(&harness, 0x4a, 1_000_000)?;
        let locator = [0xae; 32];
        let mut wire = vec![0xaf; 96];
        wire[..4].copy_from_slice(b"ENGW");
        assert_response(
            &new.client
                .put_wrapper(&locator, &wire, V2Credential::AccountJwt)?,
            200,
            "new account owns wrapper before stale continuation resumes",
        )?;
        Ok::<_, String>((new, locator, wire))
    })();
    purge_pause(&old, "followup_capture", Some(false))?;
    let response = stale.join().map_err(|_| "stale purge thread panicked")??;
    let (new, locator, wire) = race?;
    assert_response(&response, 200, "stale purge continuation is a no-op")?;
    assert_eq!(
        response.json()?["pending"],
        false,
        "stale continuation must not resurrect the checkpoint"
    );
    assert_eq!(
        test_usage(&new, serde_json::json!({"op":"followup"}))?["pending"],
        false,
        "completed purge must stay complete after re-enrollment"
    );
    let read = new.client.get_wrapper(&locator, V2Credential::AccountJwt)?;
    assert_response(&read, 200, "new-account wrapper survives stale purge")?;
    assert_eq!(read.body, wire);
    let state = harness.account_rows(new.id, "SELECT count(*) FROM v2_wrappers")?;
    assert_eq!(
        state[0][0].as_deref(),
        Some("1"),
        "new-account ownership rows survive stale purge"
    );
    Ok(())
}

fn agent_record_routes_and_retry_bound(
    harness: &ScenarioMutex<WorkerHarness>,
) -> Result<(), String> {
    use engram_core::agent_sync::*;
    let harness = harness.lock()?;
    let a = AgentClient::new(&harness, 0xb7)?;
    let key = [0x81; 32];
    let path = format!("record/{}", hex(&key));
    assert_equal(
        a.get(&path)?,
        serde_json::json!({"version":0}),
        "absent record",
    )?;
    for route in [&path, "record/read_many", "record/cas"] {
        let builder = if route == path {
            a.http.get(a.url(route))
        } else {
            a.http.post(a.url(route)).body("{}")
        };
        let reply = send_http(builder.bearer_auth(a.account.client.account_jwt()))?;
        assert_response(&reply, 403, "record refuses account JWT")?;
        assert_equal(
            reply.json()?["code"].clone(),
            serde_json::json!("device_token_required"),
            "JWT denial",
        )?;
    }
    let malformed = send_http(
        a.http
            .get(a.url("record/not-hex"))
            .bearer_auth(a.account.client.worker_token().unwrap()),
    )?;
    assert_response(&malformed, 422, "invalid row key")?;
    let first = a.record(1, 0, key, b"first");
    agent_reply(
        a.send("record/cas", first.encode())?,
        200,
        "version",
        serde_json::json!(1),
    )?;
    let confirmed = a.get(&path)?;
    let wire = decode_hex(confirmed["envelope"].as_str().ok_or("missing envelope")?)?;
    assert_equal(
        open_record(
            &RecordEnvelope::decode(&wire).map_err(|e| format!("{e:?}"))?,
            &key,
            1,
            |_| Some([0x42; 32]),
        )
        .map_err(|e| format!("{e:?}"))?,
        b"first".to_vec(),
        "record body opens",
    )?;
    agent_reply(
        a.send("record/cas", a.record(2, 1, key, b"").encode())?,
        200,
        "version",
        serde_json::json!(2),
    )?;
    assert_equal(
        a.send("record/cas", first.encode())?,
        (200, serde_json::json!({"version":1,"replayed":true})),
        "lost reply replay before version CAS",
    )?;
    agent_reply(
        a.send(
            "record/cas",
            a.record(1, 0, [0x82; 32], b"different").encode(),
        )?,
        409,
        "error",
        serde_json::json!("id_reused"),
    )?;
    assert_equal(
        a.send("record/cas", a.record(3, 0, key, b"stale").encode())?,
        (
            409,
            serde_json::json!({"error":"version_moved","current_version":2,"author":hex(&a.account.pseudonym)}),
        ),
        "version moved metadata",
    )?;
    for version in 3..=65 {
        agent_reply(
            a.send(
                "record/cas",
                a.record(version as u8, version - 1, key, b"").encode(),
            )?,
            200,
            "version",
            serde_json::json!(version),
        )?;
    }
    agent_reply(
        a.send("record/cas", first.encode())?,
        409,
        "error",
        serde_json::json!("version_moved"),
    )?;
    assert_equal(
        a.send("record/cas", a.record(2, 1, key, b"").encode())?,
        (200, serde_json::json!({"version":2,"replayed":true})),
        "version two still remembered",
    )?;
    let mut tampered = a.record(66, 65, key, b"bad");
    tampered.envelope.signature[0] ^= 1;
    agent_reply(
        a.send("record/cas", tampered.encode())?,
        422,
        "error",
        serde_json::json!("verify_failed"),
    )?;
    let mut stale = a.record(66, 65, key, b"bad");
    stale.envelope.header.common.control_head = [0; 32];
    use ed25519_dalek::Signer;
    stale.envelope.signature = a
        .account
        .device
        .sign(&stale.envelope.signing_bytes())
        .to_bytes();
    agent_reply(
        a.send("record/cas", stale.encode())?,
        409,
        "error",
        serde_json::json!("control_head_stale"),
    )?;
    for count in [0, 65] {
        agent_reply(
            a.send(
                "record/read_many",
                serde_json::to_vec(&serde_json::json!({"row_keys":vec![hex(&key);count]})).unwrap(),
            )?,
            422,
            "error",
            serde_json::json!("invalid_request"),
        )?;
    }
    let keys = serde_json::json!({"row_keys":[hex(&[0x82;32]),hex(&key),hex(&key)]});
    let reply = send_http(
        a.http
            .post(a.url("record/read_many"))
            .bearer_auth(a.account.client.worker_token().unwrap())
            .header("content-type", "text/plain")
            .body(keys.to_string()),
    )?;
    assert_response(&reply, 200, "read_many ignores content type")?;
    let page = reply.json()?;
    assert_equal(
        page["rows"][0].clone(),
        serde_json::json!({"version":0}),
        "read order absent",
    )?;
    assert_equal(page["rows"][1].clone(), a.get(&path)?, "read order present")?;
    assert_equal(
        page["rows"][1].clone(),
        page["rows"][2].clone(),
        "duplicate keys",
    )?;
    assert_equal(
        page["next"].clone(),
        serde_json::Value::Null,
        "complete page",
    )?;
    let large_key = [0x83; 32];
    agent_reply(
        a.send(
            "record/cas",
            a.record(100, 0, large_key, &vec![7; limits::RECORD_DATA_CAP])
                .encode(),
        )?,
        200,
        "version",
        serde_json::json!(1),
    )?;
    let large_keys = serde_json::json!({"row_keys":vec![hex(&large_key);64]});
    let (_, page) = a.send("record/read_many", large_keys.to_string().into_bytes())?;
    assert_equal(
        page["rows"].as_array().ok_or("rows missing")?.len(),
        15,
        "wire byte page bound",
    )?;
    assert_equal(
        page["next"].clone(),
        serde_json::json!(15),
        "page next index",
    )?;
    let mut answered = 15;
    while answered < 64 {
        let (_, tail) = a.send(
            "record/read_many",
            serde_json::json!({"row_keys":vec![hex(&large_key);64-answered]})
                .to_string()
                .into_bytes(),
        )?;
        let count = tail["rows"].as_array().ok_or("tail rows missing")?.len();
        assert_equal(count, (64 - answered).min(15), "re-request remainder size")?;
        let next = if answered + count == 64 {
            serde_json::Value::Null
        } else {
            serde_json::json!(count)
        };
        assert_equal(tail["next"].clone(), next, "re-request remainder next")?;
        answered += count;
    }
    agent_reply(
        a.send("record/cas", vec![0; limits::RECORD_BODY_CAP + 1])?,
        413,
        "error",
        serde_json::json!("too_large"),
    )?;
    Ok(())
}

// Device streams on the real Worker. Entries are sealed and signed the way the
// module seals them; the Worker only ever receives the binary envelopes.
const STREAM_BMK: [u8; 32] = [0x42; 32];

fn stream_keys() -> engram_core::device_stream::StreamStableKeys {
    engram_core::device_stream::StreamStableKeys::from_epoch_zero(Some(&STREAM_BMK)).unwrap()
}

fn stream_tag() -> [u8; 32] {
    stream_keys().module_tag("magic-context")
}

fn stream_fence(
    row_key: [u8; 32],
    version: u64,
) -> Option<engram_core::device_stream::StreamFence> {
    Some(engram_core::device_stream::StreamFence { row_key, version })
}

impl AgentClient {
    /// The header this device seals for `plaintext` at `seq` of its own stream,
    /// at its current control head.
    fn stream_header(
        &self,
        seq: u64,
        plaintext: &[u8],
    ) -> engram_core::device_stream::StreamHeader {
        use engram_core::device_stream::*;
        let tag = stream_tag();
        StreamHeader {
            common: CommonHeader {
                envelope_version: STREAM_VERSION,
                account_id: self.account.id,
                signer: self.account.device.verifying_key().to_bytes(),
                control_head: self.account.control_head,
                control_seq: self.seq,
                key_id: KeyId { epoch: 0 },
                nonce: fresh_nonce().unwrap(),
            },
            writer: self.account.pseudonym,
            module_tag: tag,
            seq,
            entry_digest: stream_keys()
                .entry_digest(&self.account.pseudonym, &tag, seq, plaintext)
                .unwrap(),
        }
    }

    /// Seal and sign `header` with this device's key, returning the envelope wire.
    fn stream_seal(
        &self,
        header: engram_core::device_stream::StreamHeader,
        plaintext: &[u8],
    ) -> Vec<u8> {
        engram_core::device_stream::seal_stream(
            header,
            plaintext,
            &STREAM_BMK,
            &self.account.device,
        )
        .unwrap()
        .encode()
    }

    /// A valid append of `plaintexts` starting at `seq`. Every call seals with
    /// fresh nonces, so two calls never produce the same envelope bytes even
    /// when the plaintexts, and therefore the entry digests, are equal.
    fn stream_request(
        &self,
        seq: u64,
        plaintexts: &[Vec<u8>],
        fence: Option<engram_core::device_stream::StreamFence>,
    ) -> engram_core::device_stream::StreamAppendRequest {
        engram_core::device_stream::StreamAppendRequest {
            module_tag: stream_tag(),
            seq,
            fence,
            entries: plaintexts
                .iter()
                .enumerate()
                .map(|(index, plaintext)| {
                    self.stream_seal(self.stream_header(seq + index as u64, plaintext), plaintext)
                })
                .collect(),
        }
    }

    fn stream_append(
        &self,
        request: &engram_core::device_stream::StreamAppendRequest,
    ) -> Result<(u16, serde_json::Value), String> {
        self.send(
            "stream/append",
            request
                .encode()
                .map_err(|error| format!("encode stream append: {error:?}"))?,
        )
    }

    fn stream_page(
        &self,
        writer: &[u8; 16],
        after: u64,
        limit: usize,
    ) -> Result<engram_core::device_stream::StreamPage, String> {
        let path = format!(
            "stream/{}?tag={}&after={after}&limit={limit}",
            hex(writer),
            hex(&stream_tag())
        );
        let reply = send_http(
            self.http
                .get(self.url(&path))
                .bearer_auth(self.account.client.worker_token().unwrap()),
        )?;
        assert_response(&reply, 200, &path)?;
        engram_core::device_stream::StreamPage::decode(&reply.body)
            .map_err(|error| format!("decode stream page: {error:?}"))
    }

    fn stream_head(&self, writer: &[u8; 16]) -> Result<u64, String> {
        Ok(self.stream_page(writer, 0, 1)?.head)
    }

    fn stream_heads(
        &self,
        writers: &[[u8; 16]],
    ) -> Result<Vec<engram_core::device_stream::StreamHead>, String> {
        let request = engram_core::device_stream::StreamHeadsRequest {
            module_tag: stream_tag(),
            writers: writers.to_vec(),
        };
        let reply = send_http(
            self.http
                .post(self.url("stream-heads"))
                .bearer_auth(self.account.client.worker_token().unwrap())
                .body(request.encode().map_err(|error| format!("{error:?}"))?),
        )?;
        assert_response(&reply, 200, "stream-heads")?;
        Ok(
            engram_core::device_stream::StreamHeadsResponse::decode(&reply.body)
                .map_err(|error| format!("decode stream heads: {error:?}"))?
                .heads,
        )
    }

    /// The stored state a refused append must leave alone: `writer`'s stream
    /// head and the account's `used_bytes`.
    fn stream_state(&self, writer: &[u8; 16]) -> Result<(u64, u64), String> {
        Ok((self.stream_head(writer)?, self.account.used_bytes()?))
    }

    /// Remove `other` from the roster with a revocation this device signs.
    fn revoke(&mut self, other: &AgentClient) -> Result<(), String> {
        let record = engram_core::control::sign_record(
            self.account.control_head,
            self.seq + 1,
            &self.account.device,
            engram_core::control::RecordBody::RosterRevoke {
                revoked_pubkey: other.account.device.verifying_key().to_bytes(),
                reason_class: 1,
                ts: 3,
            },
        );
        let head = engram_core::control::record_hash(&record);
        let reply = self.account.client.post_v2(
            self.account.id,
            "roster",
            &serde_json::json!({"operation":"control_head_cas",
                "expected_head":self.account.control_head,"new_head":head,"seq":self.seq+1,
                "record":engram_core::control::record_to_bytes(&record),
                "devices":[self.account.pseudonym]}),
            V2Credential::WorkerToken,
        )?;
        assert_response(&reply, 200, "revoke the other device")?;
        self.seq += 1;
        self.account.control_head = head;
        Ok(())
    }
}

/// Send `wire` as `sender`'s stream append and require the refusal
/// `(status, code)` with `writer`'s head and the account's `used_bytes`
/// unchanged. `observer` reads that state, since a removed sender may not.
fn stream_refused_without_writes(
    sender: &AgentClient,
    observer: &AgentClient,
    writer: &[u8; 16],
    wire: Vec<u8>,
    status: u16,
    code: &str,
    label: &str,
) -> Result<(), String> {
    let before = observer.stream_state(writer)?;
    let reply = sender.send("stream/append", wire)?;
    assert_status(reply.0, status, &format!("{label}: {}", reply.1))?;
    assert_equal(reply.1["error"].clone(), serde_json::json!(code), label)?;
    assert_equal(
        observer.stream_state(writer)?,
        before,
        &format!("{label} leaves head and used_bytes unchanged"),
    )
}

/// Two appends at the same writer, module and seq race into the account
/// object, which serializes them: one stored row and one debit result. With
/// different digests the loser is `seq_reused`; with equal digests (the same
/// plaintext sealed twice) both get the same `seq_end`.
fn stream_same_seq_race_stores_one_row(
    harness: &ScenarioMutex<WorkerHarness>,
) -> Result<(), String> {
    let harness = harness.lock()?;
    let a = AgentClient::new(&harness, 0x2d)?;
    let writer = a.account.pseudonym;
    for round in 0..8u64 {
        let seq = round + 1;
        let equal = round % 2 == 1;
        let first = vec![0xa0, round as u8];
        let second = if equal {
            first.clone()
        } else {
            vec![0xb0, round as u8]
        };
        let requests = [
            a.stream_request(seq, &[first], None),
            a.stream_request(seq, &[second], None),
        ];
        if requests[0].entries == requests[1].entries {
            return Err("raced envelopes must differ on the wire".into());
        }
        let used = a.account.used_bytes()?;
        let barrier = std::sync::Barrier::new(2);
        let replies = std::thread::scope(|scope| {
            let handles = requests
                .iter()
                .map(|request| {
                    let barrier = &barrier;
                    let a = &a;
                    scope.spawn(move || {
                        barrier.wait();
                        a.stream_append(request)
                    })
                })
                .collect::<Vec<_>>();
            handles
                .into_iter()
                .map(|handle| handle.join().unwrap())
                .collect::<Result<Vec<_>, _>>()
        })?;
        let page = a.stream_page(&writer, seq - 1, 256)?;
        assert_equal(page.head, seq, "the race advances the head once")?;
        assert_equal(page.entries.len(), 1, "one stored row at the raced seq")?;
        assert_equal(page.entries[0].seq, seq, "stored row seq")?;
        let stored = &page.entries[0].wire;
        let winner = requests
            .iter()
            .position(|request| &request.entries[0] == stored)
            .ok_or("the stored wire is neither raced envelope")?;
        assert_equal(
            a.account.used_bytes()?,
            used + stored.len() as u64,
            "the race debits one row",
        )?;
        for (index, reply) in replies.into_iter().enumerate() {
            let expected = if equal || index == winner {
                (200, serde_json::json!({"seq_end": seq}))
            } else {
                (409, serde_json::json!({"error": "seq_reused"}))
            };
            assert_equal(
                reply,
                expected,
                &format!("round {round} (equal digests: {equal}) reply {index}"),
            )?;
        }
    }
    Ok(())
}

/// (a) After `record.cas` replaces version v with v+1, an append fenced on v
/// is `fence_stale {version: v+1}` and writes no row and debits nothing.
/// (b) An append fenced on the current version is admitted, also when that
/// record's wire is one no device of the account can open.
fn stream_fence_admits_only_the_current_record_version(
    harness: &ScenarioMutex<WorkerHarness>,
) -> Result<(), String> {
    use engram_core::agent_sync::{open_record, RecordEnvelope};
    let harness = harness.lock()?;
    let a = AgentClient::new(&harness, 0x2e)?;
    let writer = a.account.pseudonym;
    let key = [0x92; 32];
    for version in 1..=2u64 {
        agent_reply(
            a.send(
                "record/cas",
                a.record(version as u8, version - 1, key, b"holder")
                    .encode(),
            )?,
            200,
            "version",
            serde_json::json!(version),
        )?;
    }
    stream_refused_without_writes(
        &a,
        &a,
        &writer,
        a.stream_request(1, &[b"stale holder".to_vec()], stream_fence(key, 1))
            .encode()
            .map_err(|error| format!("{error:?}"))?,
        409,
        "fence_stale",
        "append fenced on the replaced version",
    )?;
    assert_equal(
        a.stream_append(&a.stream_request(1, &[b"x".to_vec()], stream_fence(key, 1)))?
            .1["version"]
            .clone(),
        serde_json::json!(2),
        "fence_stale names the current version",
    )?;
    let used = a.account.used_bytes()?;
    let admitted = a.stream_request(1, &[b"current holder".to_vec()], stream_fence(key, 2));
    assert_equal(
        a.stream_append(&admitted)?,
        (200, serde_json::json!({"seq_end": 1})),
        "append fenced on the current version",
    )?;
    assert_equal(
        a.account.used_bytes()?,
        used + admitted.entries[0].len() as u64,
        "an admitted fenced append debits its wire",
    )?;

    // Version 3 is sealed under a key this account does not hold, so its
    // stored wire is not a record any device of the account can open.
    agent_reply(
        a.send(
            "record/cas",
            a.sealed_record([0x93; 16], 2, key, &[0xff, 0x00, 0xfe], &[0x99; 32])
                .encode(),
        )?,
        200,
        "version",
        serde_json::json!(3),
    )?;
    let stored = a.get(&format!("record/{}", hex(&key)))?;
    let wire = decode_hex(stored["envelope"].as_str().ok_or("missing envelope")?)?;
    let opened = RecordEnvelope::decode(&wire)
        .map_err(|error| format!("{error:?}"))
        .and_then(|envelope| {
            open_record(&envelope, &key, 3, |_| Some(STREAM_BMK))
                .map_err(|error| format!("{error:?}"))
        });
    if opened.is_ok() {
        return Err("the version-3 record must not open under the account's key".into());
    }
    assert_equal(
        a.stream_append(&a.stream_request(2, &[b"after".to_vec()], stream_fence(key, 3)))?,
        (200, serde_json::json!({"seq_end": 2})),
        "fence on a record whose wire the account cannot open",
    )?;
    stream_refused_without_writes(
        &a,
        &a,
        &writer,
        a.stream_request(3, &[b"stale again".to_vec()], stream_fence(key, 2))
            .encode()
            .map_err(|error| format!("{error:?}"))?,
        409,
        "fence_stale",
        "append fenced on the version before the unreadable record",
    )?;
    assert_equal(a.stream_head(&writer)?, 2, "two fenced admissions")
}

enum StreamObservation {
    Version(u64),
    Head(u64),
}

struct FencedAttempt {
    seq: u64,
    fence: u64,
    /// Highest record version whose CAS reply arrived before this append was sent.
    confirmed_before: u64,
    /// Highest record version whose CAS was sent before this append's reply arrived.
    requested_after: u64,
    wire: Vec<u8>,
    reply: (u16, serde_json::Value),
}

/// Twenty fenced appends interleaved with record advances on the real
/// Worker. The account object commits both in one order; in that order each
/// admitted entry's fence version must equal the record version current at
/// its commit, never an older one.
///
/// The commit order is not visible in any single reply, so the trial bounds
/// it from what was observed outside. A request commits after it is sent and
/// before its reply arrives, and the account object runs one request's
/// transaction at a time, so:
/// - a record CAS whose reply arrived before an append was sent committed
///   first, so that append committed at that version or a later one;
/// - a record CAS not yet sent when an append's reply arrived committed after
///   it, so the append committed at an earlier version;
/// - appends are sent one at a time, so their commit order is their send order
///   and the version each committed under never decreases;
/// - an observer alternately reads the record version and the stream head,
///   each read answered from committed state. Reading version x and then
///   head h means every entry above h was not yet committed when version x
///   already was, so it committed at version x or later. Reading head h and
///   then version x means every entry up to h was committed before version x
///   was read, so it committed at version x or earlier.
fn stream_fence_versions_follow_do_commit_order(
    harness: &ScenarioMutex<WorkerHarness>,
) -> Result<(), String> {
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::SeqCst};
    let harness = harness.lock()?;
    let a = AgentClient::new(&harness, 0x2f)?;
    let writer = a.account.pseudonym;
    let key = [0x94; 32];
    let record_path = format!("record/{}", hex(&key));
    // Start at version 2, so a fence one below the confirmed version is never 0.
    for version in 1..=2u64 {
        agent_reply(
            a.send(
                "record/cas",
                a.record(version as u8, version - 1, key, b"").encode(),
            )?,
            200,
            "version",
            serde_json::json!(version),
        )?;
    }
    let confirmed = AtomicU64::new(2);
    let requested = AtomicU64::new(2);
    let done = AtomicBool::new(false);
    // A current fence can legitimately lose every race with the CAS loop.
    // Reserve occasional admission windows without serializing the other
    // appends: those still contend with record advances in the Durable Object.
    let advance_gate = std::sync::Mutex::new(());
    let (attempts, observations) = std::thread::scope(|scope| {
        let advancer = scope.spawn(|| -> Result<(), String> {
            let mut version = 2u64;
            while !done.load(SeqCst) && version < 1_000 {
                let advancing = advance_gate.lock().map_err(|_| "advance gate poisoned")?;
                let mut request_id = [0x5a; 16];
                request_id[..8].copy_from_slice(&version.to_le_bytes());
                let request = a.sealed_record(request_id, version, key, b"", &STREAM_BMK);
                requested.store(version + 1, SeqCst);
                agent_reply(
                    a.send("record/cas", request.encode())?,
                    200,
                    "version",
                    serde_json::json!(version + 1),
                )?;
                version += 1;
                confirmed.store(version, SeqCst);
                drop(advancing);
                std::thread::sleep(std::time::Duration::from_millis(7));
            }
            Ok(())
        });
        let observer = scope.spawn(|| -> Result<Vec<StreamObservation>, String> {
            let mut seen = Vec::new();
            while !done.load(SeqCst) {
                let version = a.get(&record_path)?["version"]
                    .as_u64()
                    .ok_or("record read carries no version")?;
                seen.push(StreamObservation::Version(version));
                seen.push(StreamObservation::Head(a.stream_head(&writer)?));
            }
            Ok(seen)
        });
        let appended = (|| -> Result<Vec<FencedAttempt>, String> {
            let mut head = 0;
            let mut attempts = Vec::new();
            for index in 0..20u64 {
                // Every fourth append holds off CAS from the confirmed-version
                // read through the append reply, including any in-flight CAS.
                // Other even appends race freely; odd ones are always stale.
                let admission_window = if index % 4 == 0 {
                    Some(advance_gate.lock().map_err(|_| "advance gate poisoned")?)
                } else {
                    None
                };
                let confirmed_before = confirmed.load(SeqCst);
                // Odd attempts fence on a version already replaced, so they
                // must be refused; even ones fence on the newest version known.
                let fence = confirmed_before - index % 2;
                let request = a.stream_request(
                    head + 1,
                    &[vec![0xc0, index as u8]],
                    stream_fence(key, fence),
                );
                let reply = a.stream_append(&request)?;
                let requested_after = requested.load(SeqCst);
                if reply.0 == 200 {
                    head += 1;
                }
                attempts.push(FencedAttempt {
                    seq: request.seq,
                    fence,
                    confirmed_before,
                    requested_after,
                    wire: request.entries[0].clone(),
                    reply,
                });
                drop(admission_window);
                std::thread::sleep(std::time::Duration::from_millis(3));
            }
            Ok(attempts)
        })();
        done.store(true, SeqCst);
        let advanced = advancer
            .join()
            .map_err(|_| "record advancer panicked".to_string());
        let observed = observer.join().map_err(|_| "observer panicked".to_string());
        advanced??;
        Ok::<_, String>((appended?, observed??))
    })?;

    let mut previous = 0;
    let mut admitted = Vec::new();
    for (index, attempt) in attempts.iter().enumerate() {
        let (status, body) = &attempt.reply;
        let at_commit = match status {
            200 => {
                assert_equal(
                    body.clone(),
                    serde_json::json!({"seq_end": attempt.seq}),
                    &format!("admitted append {index}"),
                )?;
                admitted.push(attempt);
                attempt.fence
            }
            409 if body["error"] == "fence_stale" => {
                let version = body["version"]
                    .as_u64()
                    .ok_or_else(|| format!("fence_stale without a version: {body}"))?;
                if version <= attempt.fence {
                    return Err(format!(
                        "append {index} fenced on {} was refused at version {version}",
                        attempt.fence
                    ));
                }
                version
            }
            _ => return Err(format!("append {index} got HTTP {status} {body}")),
        };
        if at_commit < attempt.confirmed_before {
            return Err(format!(
                "append {index} committed at version {at_commit}, but version {} was confirmed before it was sent",
                attempt.confirmed_before
            ));
        }
        if at_commit > attempt.requested_after {
            return Err(format!(
                "append {index} committed at version {at_commit}, which was not yet requested when it was answered"
            ));
        }
        if at_commit < previous {
            return Err(format!(
                "append {index} committed at version {at_commit} after an append that committed at {previous}"
            ));
        }
        previous = at_commit;
    }
    for pair in observations.windows(2) {
        for attempt in &admitted {
            match pair {
                [StreamObservation::Version(version), StreamObservation::Head(head)]
                    if attempt.seq > *head && attempt.fence < *version =>
                {
                    return Err(format!(
                        "entry {} admitted on fence {} committed after version {version} was read",
                        attempt.seq, attempt.fence
                    ));
                }
                [StreamObservation::Head(head), StreamObservation::Version(version)]
                    if attempt.seq <= *head && attempt.fence > *version =>
                {
                    return Err(format!(
                        "entry {} admitted on fence {} committed before version {version} was read",
                        attempt.seq, attempt.fence
                    ));
                }
                _ => {}
            }
        }
    }
    if admitted.is_empty() || admitted.len() == attempts.len() {
        let replies = attempts
            .iter()
            .enumerate()
            .map(|(index, attempt)| {
                format!(
                    "append {index}: seq={} fence={} confirmed_before={} requested_after={} HTTP {} {}",
                    attempt.seq, attempt.fence, attempt.confirmed_before,
                    attempt.requested_after, attempt.reply.0, attempt.reply.1
                )
            })
            .collect::<Vec<_>>()
            .join("\n");
        return Err(format!(
            "expected both admitted and refused fenced appends, got {} of {} admitted\n{replies}",
            admitted.len(),
            attempts.len()
        ));
    }
    if attempts[attempts.len() - 1].confirmed_before == attempts[0].confirmed_before {
        return Err("the record never advanced while the appends ran".into());
    }
    if observations.len() < 2 {
        return Err("the observer read nothing while the appends ran".into());
    }
    let page = a.stream_page(&writer, 0, 256)?;
    assert_equal(page.head, admitted.len() as u64, "head counts admissions")?;
    assert_equal(
        page.entries
            .iter()
            .map(|entry| (entry.seq, entry.wire.clone()))
            .collect::<Vec<_>>(),
        admitted
            .iter()
            .map(|attempt| (attempt.seq, attempt.wire.clone()))
            .collect::<Vec<_>>(),
        "only admitted entries are stored",
    )
}

/// Every refusal on the insert path writes nothing: the stream head and the
/// account's `used_bytes` stay as they were, and the seq stays free for the
/// valid append that follows.
fn stream_insert_verification_writes_nothing(
    harness: &ScenarioMutex<WorkerHarness>,
) -> Result<(), String> {
    let harness = harness.lock()?;
    let mut a = AgentClient::new(&harness, 0x30)?;
    let (genesis_head, genesis_seq) = (a.account.control_head, a.seq);
    let b = a.add_device(&harness)?;
    let writer = a.account.pseudonym;
    let plaintext = b"fresh entry".to_vec();
    let encode = |request: &engram_core::device_stream::StreamAppendRequest| {
        request.encode().map_err(|error| format!("{error:?}"))
    };
    // One entry at seq 1 whose header `edit` changes before A seals and signs it.
    let edited = |edit: &dyn Fn(&mut engram_core::device_stream::StreamHeader)| {
        let mut header = a.stream_header(1, &plaintext);
        edit(&mut header);
        let mut request = a.stream_request(1, std::slice::from_ref(&plaintext), None);
        request.entries[0] = a.stream_seal(header, &plaintext);
        encode(&request)
    };

    let mut bad_signature = a.stream_request(1, std::slice::from_ref(&plaintext), None);
    *bad_signature.entries[0].last_mut().unwrap() ^= 1;
    let mut bad_last = a.stream_request(
        1,
        &[b"one".to_vec(), b"two".to_vec(), b"three".to_vec()],
        None,
    );
    *bad_last.entries[2].last_mut().unwrap() ^= 1;
    let mut other_signer = a.stream_request(1, std::slice::from_ref(&plaintext), None);
    let mut header = a.stream_header(1, &plaintext);
    header.common.signer = b.account.device.verifying_key().to_bytes();
    other_signer.entries[0] = b.stream_seal(header, &plaintext);
    let valid = encode(&a.stream_request(1, std::slice::from_ref(&plaintext), None))?;
    let mut trailing = valid.clone();
    trailing.push(0);
    let cases = [
        (
            "bad signature",
            encode(&bad_signature)?,
            422,
            "verify_failed",
        ),
        (
            "bad signature on the last entry only",
            encode(&bad_last)?,
            422,
            "verify_failed",
        ),
        (
            "another device's signer",
            encode(&other_signer)?,
            403,
            "not_member",
        ),
        (
            "mismatched account",
            edited(&|header| header.common.account_id = [0x77; 16])?,
            422,
            "verify_failed",
        ),
        (
            "mismatched module_tag",
            edited(&|header| header.module_tag = stream_keys().module_tag("entorhinal"))?,
            422,
            "verify_failed",
        ),
        (
            "mismatched seq",
            edited(&|header| header.seq = 2)?,
            422,
            "verify_failed",
        ),
        (
            "stale control head",
            edited(&|header| {
                header.common.control_head = genesis_head;
                header.common.control_seq = genesis_seq;
            })?,
            409,
            "control_head_stale",
        ),
        (
            "truncated body",
            valid[..valid.len() - 1].to_vec(),
            422,
            "invalid_request",
        ),
        ("trailing byte", trailing, 422, "invalid_request"),
    ];
    for (label, wire, status, code) in cases {
        stream_refused_without_writes(&a, &a, &writer, wire, status, code, label)?;
    }

    // A removed device's token cannot start its own stream either.
    a.revoke(&b)?;
    stream_refused_without_writes(
        &b,
        &a,
        &b.account.pseudonym,
        encode(&b.stream_request(1, std::slice::from_ref(&plaintext), None))?,
        403,
        "not_member",
        "removed device's token",
    )?;

    // None of the refusals consumed seq 1.
    assert_equal(
        a.stream_append(&a.stream_request(1, &[plaintext], None))?,
        (200, serde_json::json!({"seq_end": 1})),
        "valid append after the refusals",
    )
}

/// Rows are namespaced by the token's device. Before A's first append, B's
/// token can create rows only under B's pseudonym: it can neither claim A as
/// the writer nor submit A's signed envelopes. A's first append then succeeds.
fn stream_namespace_belongs_to_the_token(
    harness: &ScenarioMutex<WorkerHarness>,
) -> Result<(), String> {
    let harness = harness.lock()?;
    let mut a = AgentClient::new(&harness, 0x3e)?;
    let b = a.add_device(&harness)?;
    let (a_id, b_id) = (a.account.pseudonym, b.account.pseudonym);
    let plaintext = b"b's entry".to_vec();
    let encode = |request: &engram_core::device_stream::StreamAppendRequest| {
        request.encode().map_err(|error| format!("{error:?}"))
    };

    // B signs an entry whose header names A as the writer.
    let mut header = b.stream_header(1, &plaintext);
    header.writer = a_id;
    header.entry_digest = stream_keys()
        .entry_digest(&a_id, &stream_tag(), 1, &plaintext)
        .unwrap();
    let mut claims_a = b.stream_request(1, std::slice::from_ref(&plaintext), None);
    claims_a.entries[0] = b.stream_seal(header, &plaintext);
    stream_refused_without_writes(
        &b,
        &a,
        &a_id,
        encode(&claims_a)?,
        422,
        "verify_failed",
        "B's token claiming A as writer",
    )?;
    // B's token forwarding an envelope A really signed.
    stream_refused_without_writes(
        &b,
        &a,
        &a_id,
        encode(&a.stream_request(1, std::slice::from_ref(&plaintext), None))?,
        403,
        "not_member",
        "B's token sending A's envelope",
    )?;
    let own = b.stream_request(1, std::slice::from_ref(&plaintext), None);
    assert_equal(
        b.stream_append(&own)?,
        (200, serde_json::json!({"seq_end": 1})),
        "B appends to its own stream",
    )?;

    let heads = a.stream_heads(&[a_id, b_id])?;
    assert_equal(
        heads
            .iter()
            .map(|head| (head.writer, head.head))
            .collect::<Vec<_>>(),
        vec![(a_id, 0), (b_id, 1)],
        "only B's stream has a row",
    )?;
    let empty = a.stream_page(&a_id, 0, 256)?;
    assert_equal(
        (empty.head, empty.entries.len()),
        (0, 0),
        "A's stream still reads empty",
    )?;
    let page = a.stream_page(&b_id, 0, 256)?;
    assert_equal(page.entries.len(), 1, "B's stream holds one row")?;
    let stored = engram_core::device_stream::StreamEnvelope::decode(&page.entries[0].wire)
        .map_err(|error| format!("{error:?}"))?;
    assert_equal(stored.header.writer, b_id, "the stored row's writer is B")?;
    assert_equal(
        page.entries[0].wire.clone(),
        own.entries[0].clone(),
        "the stored row is B's envelope",
    )?;
    assert_equal(
        a.stream_append(&a.stream_request(1, &[b"a's first".to_vec()], None))?,
        (200, serde_json::json!({"seq_end": 1})),
        "A's first append",
    )
}

/// An append whose projected `used_bytes` equals the quota is admitted; one
/// byte more is `storage_ceiling_exceeded` with no row, no head move and no
/// debit; and an exact resend at full quota still returns its `seq_end`.
fn stream_storage_ceiling_admits_exact_quota(
    harness: &ScenarioMutex<WorkerHarness>,
) -> Result<(), String> {
    use engram_core::device_stream::{STREAM_ENTRY_CAP, STREAM_ENVELOPE_OVERHEAD};
    const QUOTA: u64 = 300_000;
    let harness = harness.lock()?;
    let a = AgentClient::with_quota(&harness, 0x16, QUOTA)?;
    let writer = a.account.pseudonym;
    let room = usize::try_from(QUOTA - a.account.used_bytes()?).map_err(|e| e.to_string())?;
    // Split the room into entries of at most STREAM_ENTRY_CAP - 1 plaintext
    // bytes, so the one-byte-over batch still has legal entry sizes.
    let count = room.div_ceil(STREAM_ENTRY_CAP - 1 + STREAM_ENVELOPE_OVERHEAD);
    let plaintext = room - count * STREAM_ENVELOPE_OVERHEAD;
    let batch = |extra: usize| {
        (0..count)
            .map(|index| {
                let size = plaintext / count + usize::from(index < plaintext % count);
                vec![index as u8; size + if index == count - 1 { extra } else { 0 }]
            })
            .collect::<Vec<_>>()
    };
    let over = a.stream_request(1, &batch(1), None);
    let exact = a.stream_request(1, &batch(0), None);
    let wire = |request: &engram_core::device_stream::StreamAppendRequest| {
        request.entries.iter().map(Vec::len).sum::<usize>()
    };
    assert_equal(wire(&exact), room, "the exact batch fills the quota")?;
    assert_equal(wire(&over), room + 1, "the over batch is one byte more")?;
    stream_refused_without_writes(
        &a,
        &a,
        &writer,
        over.encode().map_err(|error| format!("{error:?}"))?,
        409,
        "storage_ceiling_exceeded",
        "one byte over the quota",
    )?;
    let seq_end = serde_json::json!({"seq_end": count});
    assert_equal(
        a.stream_append(&exact)?,
        (200, seq_end.clone()),
        "projected used_bytes equal to the quota",
    )?;
    assert_equal(
        a.stream_state(&writer)?,
        (count as u64, QUOTA),
        "the quota is exactly full",
    )?;
    assert_equal(
        a.stream_append(&exact)?,
        (200, seq_end),
        "exact resend at full quota",
    )?;
    assert_equal(
        a.stream_state(&writer)?,
        (count as u64, QUOTA),
        "the resend writes nothing",
    )
}

/// 256 entries of 65536 bytes read with limit 256: every page holds at most
/// 1048576 bytes of stored wire and at least one entry, and resuming from
/// each page's last seq returns every entry once, in order.
fn stream_pages_are_byte_bounded_and_resume_without_gaps(
    harness: &ScenarioMutex<WorkerHarness>,
) -> Result<(), String> {
    use engram_core::device_stream::{
        open_stream, StreamEnvelope, STREAM_COUNT_CAP, STREAM_ENTRY_CAP, STREAM_PAGE_DATA_CAP,
    };
    let harness = harness.lock()?;
    let a = AgentClient::with_quota(&harness, 0x17, 64 << 20)?;
    let writer = a.account.pseudonym;
    let entry = |index: usize| {
        let mut bytes = vec![(index as u8) ^ 0x5a; STREAM_ENTRY_CAP];
        bytes[..2].copy_from_slice(&(index as u16).to_le_bytes());
        bytes
    };
    // Sixteen full entries are exactly the 1048576-byte batch cap.
    for batch in 0..16 {
        let first = batch * 16;
        let request = a.stream_request(
            first as u64 + 1,
            &(first..first + 16).map(&entry).collect::<Vec<_>>(),
            None,
        );
        assert_equal(
            a.stream_append(&request)?,
            (200, serde_json::json!({"seq_end": first + 16})),
            &format!("append batch {batch}"),
        )?;
    }
    let mut after = 0u64;
    let mut pages = 0;
    while after < STREAM_COUNT_CAP as u64 {
        let page = a.stream_page(&writer, after, STREAM_COUNT_CAP)?;
        assert_equal(page.head, STREAM_COUNT_CAP as u64, "page head")?;
        if page.entries.is_empty() {
            return Err(format!("the page after {after} returned no entry"));
        }
        let stored: usize = page.entries.iter().map(|row| row.wire.len()).sum();
        if stored > STREAM_PAGE_DATA_CAP {
            return Err(format!(
                "the page after {after} holds {stored} bytes of wire"
            ));
        }
        for row in &page.entries {
            assert_equal(row.seq, after + 1, "pages skip no seq")?;
            let envelope =
                StreamEnvelope::decode(&row.wire).map_err(|error| format!("{error:?}"))?;
            let opened = open_stream(&envelope, |_| Some(STREAM_BMK))
                .map_err(|error| format!("{error:?}"))?;
            if opened != entry(row.seq as usize - 1) {
                return Err(format!("entry {} does not open to its bytes", row.seq));
            }
            after = row.seq;
        }
        pages += 1;
    }
    if pages < 2 {
        return Err("the page byte cap was never reached".into());
    }
    Ok(())
}

fn stream_tables(account: &V2Account) -> Result<serde_json::Value, String> {
    let reply = account.client.post_v2(
        account.id,
        "test-stream-row",
        &serde_json::json!({"op": "tables"}),
        V2Credential::AccountJwt,
    )?;
    assert_response(&reply, 200, "test-stream-row tables")?;
    reply.json()
}

/// Stream routes refuse an account JWT, account creation and other routes
/// never create the stream tables, and only a fenced append creates
/// `v2_agent_records`.
fn stream_routes_refuse_account_jwt_and_create_tables_lazily(
    harness: &ScenarioMutex<WorkerHarness>,
) -> Result<(), String> {
    let mut harness = harness.lock()?;
    let a = AgentClient::new(&harness, 0x1f)?;
    let writer = a.account.pseudonym;
    assert_response(
        &a.account.client.state(a.account.id)?,
        200,
        "a non-stream route",
    )?;
    let absent = serde_json::json!({"v2_stream_entries": false, "v2_stream_heads": false});
    assert_equal(
        stream_tables(&a.account)?,
        absent.clone(),
        "no stream table after account creation and a non-stream route",
    )?;

    let append = a
        .stream_request(1, &[b"first".to_vec()], None)
        .encode()
        .map_err(|error| format!("{error:?}"))?;
    let heads = engram_core::device_stream::StreamHeadsRequest {
        module_tag: stream_tag(),
        writers: vec![writer],
    }
    .encode()
    .map_err(|error| format!("{error:?}"))?;
    let read = format!(
        "stream/{}?tag={}&after=0&limit=1",
        hex(&writer),
        hex(&stream_tag())
    );
    for (label, builder) in [
        (
            "append",
            a.http.post(a.url("stream/append")).body(append.clone()),
        ),
        ("read", a.http.get(a.url(&read))),
        ("heads", a.http.post(a.url("stream-heads")).body(heads)),
    ] {
        let reply = send_http(builder.bearer_auth(a.account.client.account_jwt()))?;
        assert_response(&reply, 403, &format!("stream {label} under an account JWT"))?;
        assert_equal(
            reply.json()?["code"].clone(),
            serde_json::json!("device_token_required"),
            &format!("stream {label} JWT denial"),
        )?;
    }
    assert_equal(
        stream_tables(&a.account)?,
        absent,
        "refused JWT requests create no stream table",
    )?;

    assert_equal(
        a.send("stream/append", append)?,
        (200, serde_json::json!({"seq_end": 1})),
        "unfenced append",
    )?;
    assert_equal(
        stream_tables(&a.account)?,
        serde_json::json!({"v2_stream_entries": true, "v2_stream_heads": true}),
        "the first append creates both stream tables",
    )?;
    let table = |rows: &[(String, i64)], name: &str| {
        rows.iter()
            .find(|(table, _)| table == name)
            .map(|(_, count)| *count)
    };
    let rows = harness
        .v2_row_residue(a.account.id)?
        .ok_or("account database missing")?;
    assert_equal(
        table(&rows, "v2_agent_records"),
        None,
        "an unfenced append creates no v2_agent_records",
    )?;
    assert_equal(
        (
            table(&rows, "v2_stream_entries"),
            table(&rows, "v2_stream_heads"),
        ),
        (Some(1), Some(1)),
        "the unfenced append stored one row and one head",
    )?;

    // A fenced append prepares the record schema even when it is refused, so
    // the same probe does see v2_agent_records once a fence was used.
    let fenced = a.stream_request(2, &[b"second".to_vec()], stream_fence([0x95; 32], 1));
    assert_equal(
        a.stream_append(&fenced)?,
        (
            409,
            serde_json::json!({"error": "fence_stale", "version": 0}),
        ),
        "fence on an absent record",
    )?;
    let rows = harness
        .v2_row_residue(a.account.id)?
        .ok_or("account database missing")?;
    assert_equal(
        table(&rows, "v2_agent_records"),
        Some(0),
        "a fenced append creates the record table",
    )?;
    assert_equal(
        table(&rows, "v2_stream_entries"),
        Some(1),
        "the refused fenced append stored nothing",
    )
}

fn account_state_hourly_rpc_is_separate_and_refusal_leaves_facts_delivered(
    harness: &ScenarioMutex<WorkerHarness>,
) -> Result<(), String> {
    let mut harness = harness.lock()?;
    let mut account = V2Account::create(&harness, 0xe7, 0)?;
    let chunk = gen_object(account.id, 0xe7, 1);
    let manifest = account.publish_roster_generation(
        1,
        None,
        0xe7,
        &[([0xe7; 16], PublicationDisposition::Captured, vec![&chunk])],
    )?;
    wait_for(&account, "account state publication", |account| {
        Ok(
            account.client.state(account.id)?.json()?["object_states"]["Claimed"]["objects"]
                .as_u64()
                == Some(0),
        )
    })?;
    let hour = hour_of(now_ms());
    quiet_drain(&account, hour + HOUR_MS + 1)?;
    assert_equal(
        stub(&account, "received", serde_json::json!({}))?["accountStates"].clone(),
        serde_json::json!([]),
        "switch off sends no state",
    )?;
    let flag = harness.persist_dir().join("account-state-enabled");
    let published_at = harness.with_worker_stopped(|persist| {
        let (db, _) = real_worker::open_account_do(persist, account.id)?;
        let tables: u64 = db.query_row("SELECT COUNT(*) FROM sqlite_master WHERE name IN ('v2_account_state','v2_generations_published_at')", [], |row| row.get(0)).map_err(|e| e.to_string())?;
        assert_equal(tables, 0, "switch off computes no snapshot metadata or index")?;
        let at: u64 = db.query_row("SELECT published_at FROM v2_generations WHERE device=? AND rank=1", [account.pseudonym.to_vec()], |row| row.get(0)).map_err(|e| e.to_string())?;
        std::fs::write(&flag, b"1").map_err(|e| e.to_string())?;
        Ok(at)
    })?;
    let result = (|| {
        let at = hour + 2 * HOUR_MS + 10;
        usage_state(&account)?;
        quiet_drain(&account, at)?;
        let received = stub(&account, "received", serde_json::json!({}))?;
        let records = received["accountStates"]
            .as_array()
            .ok_or("missing state attempts")?;
        assert_equal(records.len(), 1, "one accountState RPC in the hour")?;
        let record: serde_json::Value =
            serde_json::from_str(records[0].as_str().ok_or("RPC body was not text")?)
                .map_err(|e| e.to_string())?;
        assert_equal(
            record,
            serde_json::json!({
                "schema":"engram-account-state/v1", "account":engram_core::ulid::encode(account.id), "at_ms":at,
                "used_bytes":manifest.wire.len() + chunk.wire.len(), "quota_bytes":10 * 1024 * 1024 * 1024u64,
                "objects":{"live":2,"delete_pending":0,"claimed":0},
                "newest_generation":{"number":1,"at_ms":published_at},
                "devices":[{"device_ref":hex(&account.pseudonym),"head_generation":1,"last_publish_ms":published_at}]
            }),
            "exact state values and privacy shape",
        )?;
        let batches = received["batches"]
            .as_array()
            .ok_or("missing facts calls")?;
        if batches.is_empty()
            || batches.iter().any(|batch| {
                batch["schemaVersion"] != "cortexkit-cloud-usage-fact/v1"
                    || batch.get("objects").is_some()
                    || batch.get("accountState").is_some()
            })
        {
            return Err("state was mixed into the usage-facts path".into());
        }
        quiet_drain(&account, at + 100)?;
        assert_equal(
            stub(&account, "received", serde_json::json!({}))?["accountStates"]
                .as_array()
                .unwrap()
                .len(),
            1,
            "same-hour drain does not resend",
        )?;

        // Restart discards the stub's memory but not the account's attempt hour.
        harness.with_worker_stopped(|_| Ok(()))?;
        quiet_drain(&account, at + 200)?;
        assert_equal(
            stub(&account, "received", serde_json::json!({}))?["accountStates"].clone(),
            serde_json::json!([]),
            "cold instance does not resend the same hour",
        )?;
        stub(
            &account,
            "rules",
            serde_json::json!({"stateStatus":403,"stateCode":"state_disabled"}),
        )?;
        usage_state(&account)?;
        quiet_drain(&account, at + HOUR_MS)?;
        assert_equal(
            stub(&account, "received", serde_json::json!({}))?["accountStates"]
                .as_array()
                .unwrap()
                .len(),
            1,
            "refused state attempt is recorded separately",
        )?;
        let ledger = stub(&account, "ledger", serde_json::json!({}))?;
        if ledger["facts"]
            .as_object()
            .is_none_or(|facts| facts.is_empty())
        {
            return Err("state refusal lost the usage facts".into());
        }
        assert_equal(
            usage_state(&account)?["pending_facts"].as_u64(),
            Some(0),
            "facts settle despite state refusal",
        )?;
        quiet_drain(&account, at + HOUR_MS + 100)?;
        assert_equal(
            stub(&account, "received", serde_json::json!({}))?["accountStates"]
                .as_array()
                .unwrap()
                .len(),
            1,
            "refusal is dropped until next hour",
        )?;
        let refusal_log = format!(
            "account_state_refused account={} status=403 code=state_disabled",
            engram_core::ulid::encode(account.id)
        );
        if !harness.logs().contains(&refusal_log) {
            return Err(format!("missing named refusal log: {refusal_log}"));
        }

        stub(&account, "rules", serde_json::json!({"stateThrow":true}))?;
        usage_state(&account)?;
        quiet_drain(&account, at + 2 * HOUR_MS)?;
        assert_equal(
            usage_state(&account)?["pending_facts"].as_u64(),
            Some(0),
            "RPC exception also leaves facts settled",
        )?;
        if !harness.logs().contains(&format!(
            "account_state_rpc_error account={} status=0 code=rpc_error",
            engram_core::ulid::encode(account.id)
        )) {
            return Err("missing named RPC exception log".into());
        }
        stub(&account, "rules", serde_json::json!({"stateDelayMs":6000}))?;
        usage_state(&account)?;
        quiet_drain(&account, at + 3 * HOUR_MS)?;
        assert_equal(
            usage_state(&account)?["pending_facts"].as_u64(),
            Some(0),
            "RPC timeout leaves facts settled",
        )?;
        if !harness.logs().contains("accountState RPC timed out") {
            return Err("unresolved state RPC did not time out".into());
        }
        stub(&account, "rules", serde_json::json!({}))?;
        quiet_drain(&account, at + 6 * HOUR_MS)?;
        let received = stub(&account, "received", serde_json::json!({}))?;
        let states = received["accountStates"].as_array().unwrap();
        assert_equal(
            states.len(),
            4,
            "missed hours send only the latest snapshot",
        )?;
        let latest: serde_json::Value =
            serde_json::from_str(states[3].as_str().unwrap()).map_err(|e| e.to_string())?;
        assert_equal(
            latest["at_ms"].as_u64(),
            Some(at + 6 * HOUR_MS),
            "latest timestamp after missed hours",
        )?;
        Ok(())
    })();
    let reset =
        harness.with_worker_stopped(|_| std::fs::remove_file(&flag).map_err(|e| e.to_string()));
    result.and(reset)
}
