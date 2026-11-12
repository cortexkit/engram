use engram_worker_harness as real_worker;

// Time formatting of usage facts, shared with the Worker.
#[path = "../src/metering.rs"]
#[allow(dead_code, unused_imports)]
mod metering;

#[path = "support/v3_fixture.rs"]
mod v3_fixture;

use ed25519_dalek::SigningKey;
use engram_core::client_ops::{PublicationDisposition, PublishClaim};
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
        "account_state_skips_unready_and_inconsistent_v3_counters",
        account_state_skips_unready_and_inconsistent_v3_counters,
        &[],
    ),
    (
        "t_i1_no_v2_routes_are_served",
        t_i1_no_v2_routes_are_served,
        &["session", "publish", "generations"],
    ),
    (
        "account_state_hourly_rpc_is_separate_and_refusal_leaves_facts_delivered",
        account_state_hourly_rpc_is_separate_and_refusal_leaves_facts_delivered,
        // Alarm-driven, like the other alarm trials: it exercises no HTTP
        // route family.
        &[],
    ),
    (
        "stale_purge_followup_cannot_fence_reenrolled_account",
        stale_purge_followup_cannot_fence_reenrolled_account,
        &["purge"],
    ),
    (
        "product_meters_runtime_counts_pins_uploads_and_coverage",
        product_meters_runtime_counts_pins_uploads_and_coverage,
        &["publish", "object", "restore", "session", "state"],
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
        &["roster", "restore", "session", "publish"],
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
        &[],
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
        "alarm_retries_an_early_failure",
        alarm_retries_an_early_failure,
        &["state"],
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
    libtest_mimic::run(&arguments, trials).exit_code()
}

// Storage fixtures inspect SQLite only while Wrangler is stopped. These trials
// own the runtime exclusively; all other trials may issue requests concurrently.
fn runtime_access(name: &str) -> engram_worker_harness::RuntimeAccess {
    use engram_worker_harness::RuntimeAccess::{Exclusive, Shared};
    match name {
        "account_state_skips_unready_and_inconsistent_v3_counters"
        | "do_row_cost_measurement"
        | "product_meters_runtime_counts_pins_uploads_and_coverage"
        | "account_state_hourly_rpc_is_separate_and_refusal_leaves_facts_delivered"
        | "shorter_grace_reconciles_the_cold_account_alarm_before_selecting_work"
        | "session_foreign_union_refused_before_hold_or_forward"
        | "stale_purge_followup_cannot_fence_reenrolled_account"
        | "purge_fences_suspended_request_bookkeeping"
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

struct Account {
    id: [u8; 16],
    device: SigningKey,
    pseudonym: [u8; 16],
    control_head: [u8; 32],
    client: v3_fixture::TestClient,
}

impl Account {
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
        Self::create_with_id(
            harness,
            marker,
            quota_bytes,
            recovery_authority_pubkey,
            [marker; 16],
        )
    }

    fn create_with_id(
        harness: &WorkerHarness,
        marker: u8,
        quota_bytes: u64,
        recovery_authority_pubkey: [u8; 32],
        id: [u8; 16],
    ) -> Result<Self, String> {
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
            client: v3_fixture::TestClient::new(client, &harness.base_url()),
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
    let account = Account::create(&harness, 0x7c, 1_000_000)?;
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
    let account = Account::create(&harness, 0x51, 1_000_000)?;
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
    let account = Account::create(&harness, 0x52, 1_000_000)?;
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
    let mut account = Account::create(&harness, 0x53, 1_000_000)?;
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
    let mut account = Account::create(&harness, 0x54, 1_000_000)?;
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
    account: &mut Account,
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
    let mut account = Account::create(&harness, 0x58, 1_000_000)?;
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
    let mut account = Account::create(&harness, 0x59, 1_000_000)?;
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
    let mut account = Account::create(&harness, 0x5a, 1_000_000)?;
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
    account: &Account,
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
    let harness = harness.lock()?;
    let mut account = Account::create(&harness, 0xE1, 1_000_000)?;
    let chunk = gen_object(account.id, 0xe9, 1);
    account.publish_roster_generation(
        1,
        None,
        0xe9,
        &[([7; 16], PublicationDisposition::Captured, vec![&chunk])],
    )?;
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
    let account = Account::create(&harness, 0xE2, 1_000_000)?;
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
    let mut account = Account::create_with_recovery(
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
    let account = Account::create(&harness, 0xE6, 1_000_000)?;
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
    // Account::create uses the marker for the account and marker+1..=5 for
    // its own fixtures, so these keys start past that range.
    let mut account = Account::create(&harness, 0xC0, 1_000_000)?;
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
    let mut account = Account::create(&harness, 0xD5, 1_000_000)?;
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
    let mut account = Account::create(&harness, 0x5b, 1_000_000)?;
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
    let mut account = Account::create(&harness, 0x70, 32 * 1024 * 1024)?;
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
    let mut account = Account::create(&harness, 0x75, 32 * 1024 * 1024)?;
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
    let mut account = Account::create(&harness, 0x5c, 1_000_000)?;
    let pub_id = [0x92; 16];
    let object_id = [0x93; 16];
    let wire = object_wire(account.id, object_id, 0x94, ObjectType::Chunk);
    let claims = vec![claim_for(object_id, ObjectType::Chunk, &wire)];
    let receipt =
        account.reserve_and_claim(pub_id, now_ms().saturating_add(600_000), claims.clone())?;
    let account_client =
        v3_fixture::TestClient::new(harness.client_for_account(account.id)?, &harness.base_url());
    let denied = account_client.put_object(
        &real_worker::hex(&object_id),
        &wire,
        Some((&receipt, &claims)),
    )?;
    assert_response(&denied, 403, "account JWT object PUT denial")?;

    let mut forged = receipt.clone();
    forged.corrupt();
    let refused = account.client.put_object(
        &real_worker::hex(&object_id),
        &wire,
        Some((&forged, &claims)),
    )?;
    assert_response(&refused, 403, "forged claim receipt")?;
    assert_equal(
        refused.json()?["code"].as_str(),
        Some("receipt_invalid"),
        "forged receipt status code",
    )?;
    let foreign = Account::create(&harness, 0xfc, 1_000_000)?;
    let cross_account =
        foreign
            .client
            .put_object(&hex(&object_id), &wire, Some((&receipt, &claims)))?;
    assert_refusal(
        &cross_account,
        403,
        "receipt_invalid",
        "receipt bound to another account",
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
        Some("claim_expired"),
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
    let mut account = Account::create(&harness, 0x5d, 1_000_000)?;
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
    let mut account = Account::create(&harness, 0x6e, 4_000_000)?;
    populate_history(&mut account, 26)?;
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
    let reenrolled = Account::create(&harness, 0x6e, 4_000_000)?;
    let state = reenrolled.client.state(reenrolled.id)?;
    assert_response(&state, 200, "state read after re-enrolment")?;
    Ok(())
}

fn wrapper_write_is_observed_by_get_and_has_bidirectional_fences(
    harness: &ScenarioMutex<WorkerHarness>,
) -> Result<(), String> {
    let harness = harness.lock()?;
    let account = Account::create(&harness, 0x5e, 1_000_000)?;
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

fn perform_sync(account: &mut Account) -> Result<real_worker::HttpResponse, String> {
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
    let mut account = Account::create(&harness, 0x63, 1_000_000)?;
    let first = perform_sync(&mut account)?;
    assert_response(&first, 200, "signed sync")?;
    let replay = perform_sync(&mut account)?;
    assert_response(&replay, 200, "fresh sync after nonce write")
}

fn require_counters(
    response: &real_worker::HttpResponse,
    label: &str,
) -> Result<real_worker::ResponseRowCounters, String> {
    response
        .row_counters()
        .ok_or_else(|| format!("{label}: missing row counters"))
}

fn invocation_row_log_includes_consumed_sql_and_kv(
    harness: &ScenarioMutex<WorkerHarness>,
) -> Result<(), String> {
    let harness = harness.lock()?;
    let account = Account::create(&harness, 0x8e, 2_000_000)?;
    let before = harness.logs().len();
    let mut response_reads = Vec::new();
    for _ in 0..2 {
        let response = account.client.state(account.id)?;
        assert_response(&response, 200, "invocation row log state")?;
        response_reads.push(require_counters(&response, "invocation row log state")?.rows_read);
    }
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
        let other_boundaries = [("account", "alarm", None::<&str>)];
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
                "expected two state logs and account invocation boundaries, got {} state logs and {} other boundaries: {}",
                states.len(), other_records.len(),
                &logs[before..]
            ));
        }
        std::thread::sleep(std::time::Duration::from_millis(25));
    }
}

fn a2a_local_row_proxy_gate_at_scale(harness: &ScenarioMutex<WorkerHarness>) -> Result<(), String> {
    let harness = harness.lock()?;
    let mut account = Account::create(&harness, 0x62, 2_000_000)?;
    // A full scan of 257 entries must exceed the 256-read ceiling; 256 entries
    // could let that regression pass. Keep the independent nonce/residual probe.
    populate_history(&mut account, 257)?;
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
    assert_equal(covered, expected, "account route-family trial coverage")?;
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

impl Account {
    fn used_bytes(&self) -> Result<u64, String> {
        self.client.state(self.id)?.json()?["used_bytes"]
            .as_u64()
            .ok_or_else(|| "state carries no used_bytes".to_string())
    }
}

fn pinned_object_get(
    harness: &WorkerHarness,
    account: &Account,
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
    account: &Account,
    label: &str,
    mut done: impl FnMut(&Account) -> Result<bool, String>,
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

// ------------------------------------------------------------ usage metering

const HOUR_MS: u64 = 60 * 60 * 1000;

fn hour_of(ms: u64) -> u64 {
    ms - ms % HOUR_MS
}

/// Drive the usage test route (`EngramAccountDo::test_usage_route`).
fn test_usage(account: &Account, body: serde_json::Value) -> Result<serde_json::Value, String> {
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
fn drain_usage(account: &Account, now: u64) -> Result<serde_json::Value, String> {
    Ok(test_usage(account, serde_json::json!({"op": "drain", "now": now}))?["report"].clone())
}

fn stub(account: &Account, op: &str, body: serde_json::Value) -> Result<serde_json::Value, String> {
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
fn received_events(account: &Account) -> Result<Vec<serde_json::Value>, String> {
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

fn usage_state(account: &Account) -> Result<serde_json::Value, String> {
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
    let mut account = Account::create(&harness, 0xa7, 1_000_000)?;
    stub(&account, "reset", serde_json::json!({}))?;
    stub(
        &account,
        "rules",
        serde_json::json!({"worker_requests": "duplicate"}),
    )?;

    let marker = 0xd0;
    let mut manifest_id = [marker; 16];
    manifest_id[1] = 0xaa;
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
    // Two admitted uploads account for two PUTs and two existence HEADs;
    // v3 additionally writes one generation mirror and serves two pinned GETs.
    assert_equal(
        total(&events, "r2_class_a_ops")?,
        3,
        "class A = uploads plus mirror",
    )?;
    assert_equal(
        total(&events, "r2_class_b_ops")?,
        4,
        "class B = upload HEADs plus pinned GETs",
    )?;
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
    let account = Account::create(&harness, 0xc7, 1_000_000)?;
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

    let old = Account::create(&harness, 0xc8, 1_000_000)?;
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
fn received_batches(account: &Account) -> Result<Vec<serde_json::Value>, String> {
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
fn quiet_drain(account: &Account, now: u64) -> Result<serde_json::Value, String> {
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
    account: &Account,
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
    let account = Account::create(&harness, 0xab, 1_000_000)?;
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

/// The edge's meter post is fail-open: when the account object refuses it,
/// the pinned object GET is still served, whole, and the refused GET is simply
/// not counted. Unpinned GETs send no account meter request at all.
fn object_get_is_served_when_the_meter_post_fails(
    harness: &ScenarioMutex<WorkerHarness>,
) -> Result<(), String> {
    let harness = harness.lock()?;
    let mut account = Account::create(&harness, 0xa9, 1_000_000)?;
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
) -> Result<(Account, [u8; 16]), String> {
    use engram_core::control::{record_hash, sign_record, RecordBody};
    let harness = harness.lock()?;
    let mut account = Account::create(&harness, marker, 1_000_000)?;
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
    let account = Account::create(&harness, 0xB8, 1_000_000)?;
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

fn test_clock_reaches_the_do_and_is_refused_without_its_binding(
    harness: &ScenarioMutex<WorkerHarness>,
) -> Result<(), String> {
    let harness = harness.lock()?;
    let account = Account::create(&harness, 0xB4, 1_000_000)?;
    let clock = now_ms() + 2500;
    let response = account.client.post_v2_with_header(
        account.id,
        "session",
        &serde_json::json!({"operation":"v3.device_lease","instance_id":hex(&[3;16])}),
        V2Credential::WorkerToken,
        "x-engram-test-now-ms",
        &clock.to_string(),
    )?;
    assert_response(&response, 200, "device lease at test clock")?;
    assert_equal(
        Some(
            serde_json::from_value::<engram_core::cloud::v3::lease_wire::DeviceLeaseReply>(
                response.json()?,
            )
            .map_err(|e| e.to_string())?
            .expires_at,
        ),
        Some(clock + 60_000),
        "test clock reached the account object",
    )?;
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
    let account = Account::create(&harness, 0xa4, 1_000_000)?;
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

fn purge_drains_partial_hour_and_keeps_refused_facts(
    harness: &ScenarioMutex<WorkerHarness>,
) -> Result<(), String> {
    let mut harness = harness.lock()?;
    for refused in [false, true] {
        let mut account = Account::create(&harness, if refused { 0xc4 } else { 0xc3 }, 1_000_000)?;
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

fn purge_with_followup(account: &mut Account) -> Result<u64, String> {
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

fn finish_followup(account: &Account, expiry: u64) -> Result<(), String> {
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
    let mut account = Account::create(&harness, 0x33, 1_000_000)?;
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
    Account::create(&harness, 0x33, 1_000_000)?;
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
    let mut account = Account::create(&harness, 0x34, 1_000_000)?;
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

fn purge_pause(account: &Account, stage: &str, armed: Option<bool>) -> Result<bool, String> {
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
        let mut old = Account::create(&harness, marker, 1_000_000)?;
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
                let new = Account::create(&harness, marker, 1_000_000)?;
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
            let new = Account::create(&harness, marker, 1_000_000)?;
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
    let mut account = Account::create(&harness, 0x35, 1_000_000)?;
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
    let mut account = Account::create(&harness, 0x36, 1_000_000)?;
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
    let account = Account::create(&harness, 0xa8, 1_000_000)?;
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

fn purge_wipe_resumes_after_restart_with_bounded_slices(
    harness: &ScenarioMutex<WorkerHarness>,
) -> Result<(), String> {
    let mut harness = harness.lock()?;
    let mut account = Account::create(&harness, 0xd9, 1_000_000)?;
    populate_history(&mut account, 700)?;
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
    account: Account,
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
            account: Account::create(harness, marker, quota_bytes)?,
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
            account: Account {
                id: self.account.id,
                device,
                pseudonym,
                control_head: head,
                client: v3_fixture::TestClient::new(client, &harness.base_url()),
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
    let account = Account::create(&harness, 0xfe, 100_000)?;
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
    let account = Account::create(&harness, 0xF1, 100)?;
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
    let mut account = Account::create(&harness, 0xF3, 1_000_000)?;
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
    let account = Account::create(&harness, 0xF4, 1000)?;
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
        &account.client.post_v2(account.id,"publish",&serde_json::json!({"control_head":hex(&account.control_head),"request":{"op":"v3.reserve","pub_id":hex(&[1;16]),"bytes":1,"expires_at":u64::MAX,"sources":[]}}),V2Credential::WorkerToken)?,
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
    assert_refusal(&account.client.post_v2(account.id,"session",&serde_json::json!({"operation":"v3.device_lease_renew","session_ref":([1;16]),"holder":account.pseudonym,"term":u64::MAX,"expires_at":now_ms()+1000}),V2Credential::WorkerToken)?,400,"sql_integer_precision_overflow","session term bound")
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
            serde_json::json!({"operation":"v3.device_lease","session_ref":([1;16]),"acquire_id":([2;16]),"holder":account.pseudonym,"expires_at":now_ms()+1000,"force":false}),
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
        &account.publish_v3(engram_core::cloud::v3::publish_wire::Request::Reserve {
            pub_id: engram_core::cloud::v3::session::Hex([3; 16]),
            bytes: 1,
            expires_at: now_ms() + 1000,
            sources: vec![],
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
    let account = Account::create(&harness, 0xF6, 1000)?;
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
    let account = Account::create(&harness, 0xF8, 1000)?;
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
        assert_response(
            &account
                .client
                .post_v2(account.id, "reclamation", &body, V2Credential::WorkerToken)?,
            404,
            "retired reclamation route has no control handler",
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

fn weak_public_key() -> [u8; 32] {
    let mut key = [0; 32];
    key[0] = 1;
    key
}

fn edge_wrapper_purge_is_fenced(harness: &ScenarioMutex<WorkerHarness>) -> Result<(), String> {
    let harness = harness.lock()?;
    let mut account = Account::create(&harness, 0x1D, 1000)?;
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
    let account = Account::create(&harness, 0x1E, 1000)?;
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
    let account = Account::create(&harness, 0x1B, 1000)?;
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
        Account::create_with_recovery(&harness, 0x1C, 1000, recovery.verifying_key().to_bytes())?;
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
    let capped = Account::create(&harness, 0x11, 100_000)?;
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
    let quota = Account::create(&harness, 0x12, 100)?;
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

/// Observe billable totals without adding a probe request to those totals or
/// restarting the runtime and introducing alarm deliveries into the interval.
fn quiet_usage_counts(account: &Account) -> Result<serde_json::Value, String> {
    let response = account.client.post_v2(
        account.id,
        "test-usage?quiet=1",
        &serde_json::json!({"op":"counts"}),
        V2Credential::WorkerToken,
    )?;
    assert_response(&response, 200, "quiet billable-count observation")?;
    response.json()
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
    let account = Account::create(&harness, 0x14, 1000)?;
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
    let account = Account::create(&harness, 0x15, 1000)?;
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
    let account = Account::create(&harness, 0xec, 1_000_000)?;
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
    let account = Account::create(&harness, 0xed, 1_000_000)?;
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
    let mut account = Account::create(&harness, 0x02, 2_000_000)?;
    populate_history(&mut account, 5_000)?;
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
    let mut account = Account::create(&harness, 0xee, 1_000_000)?;
    populate_history(&mut account, 700)?;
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
    let account = Account::create(&harness, 0xef, 1_000_000)?;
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

fn ledger_usage(account: &Account) -> Result<serde_json::Value, String> {
    Ok(account.client.state(account.id)?.json()?["usage"].clone())
}
fn ledger_batch_count(account: &Account) -> Result<usize, String> {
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
    let account = Account::create(&harness, 0x25, 1_000_000)?;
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
        let account = Account::create(&harness, marker, 1_000_000)?;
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
    let mut account = Account::create(&harness, 0x04, 1_000_000)?;
    let chunk = gen_object(account.id, 0x04, 1);
    let _first = account.publish_roster_generation(
        1,
        None,
        0x04,
        &[([0x04; 16], PublicationDisposition::Captured, vec![&chunk])],
    )?;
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
    let mut account = Account::create(&harness, 0x0d, 1_000_000)?;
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
        let mut uploads = Account::create(&harness, 0x05, 1_000_000)?;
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
        assert_equal(
            test_usage(&uploads, serde_json::json!({"op":"counts"}))?["r2_class_a_ops"].as_u64(),
            Some(5),
            "three new uploads and two mirrors, not reused objects or repeated claims",
        )?;
        wait_for(&uploads, "uploaded-byte materialization", |account| {
            Ok(
                usage_state(account)?["product"]["uploaded_bytes"]["quantity"].as_str()
                    == Some(uploaded.to_string().as_str()),
            )
        })?;
        // A committed publication replays without charging its uploads twice.
        let mut pub_id = [0x06; 16];
        pub_id[1] = 0xbb;
        let retry = uploads.publish_v3(engram_core::cloud::v3::publish_wire::Request::Commit {
            pub_id: engram_core::cloud::v3::session::Hex(pub_id),
            device: engram_core::cloud::v3::session::Hex(uploads.pseudonym),
            rank: 2,
            manifest_id: engram_core::cloud::v3::session::Hex(second.id),
            head_hash: engram_core::cloud::v3::session::Hex([0x46; 32]),
        })?;
        assert_response(&retry, 200, "committed publication retry")?;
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
        wait_for(&uploads, "uncommitted upload receipt expiry", |_| {
            Ok(now_ms() > receipt.expires_at)
        })?;
        assert_equal(
            usage_state(&uploads)?["product"]["uploaded_bytes"]["quantity"].as_str(),
            Some(uploaded.to_string().as_str()),
            "expired upload does not count",
        )?;

        // The session compare-and-swap settles its token and tail together.
        // A retry refused as a stale head must not count either upload again.
        let session_bytes = uploads.settle_session_tail(0x08)?;
        assert_equal(
            usage_state(&uploads)?["product"]["uploaded_bytes"]["quantity"].as_str(),
            Some((uploaded + session_bytes as u64).to_string().as_str()),
            "session token and tail count once",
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
        let set = |account: &Account, id: [u8; 16], deadline: u64| {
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
        let retained = Account::create(&harness, 0x0c, 1_000_000)?;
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

fn product_stub_coverage_contract(account: &Account) -> Result<(), String> {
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
    let mut old = Account::create(&harness, 0x4a, 1_000_000)?;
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
        let new = Account::create(&harness, 0x4a, 1_000_000)?;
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

fn stream_tables(account: &Account) -> Result<serde_json::Value, String> {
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
    let mut account = Account::create(&harness, 0xe7, 0)?;
    let chunk = gen_object(account.id, 0xe7, 1);
    let manifest = account.publish_roster_generation(
        1,
        None,
        0xe7,
        &[([0xe7; 16], PublicationDisposition::Captured, vec![&chunk])],
    )?;
    let published = account.client.state(account.id)?.json()?;
    assert_equal(
        published["v3"]["registers"]["live_objects"].as_str(),
        Some("2"),
        "v3 snapshot fixture holds two uploaded objects",
    )?;
    assert_equal(
        published["v3"]["registers"]["live_bytes"].as_str(),
        Some(
            (manifest.wire.len() + chunk.wire.len())
                .to_string()
                .as_str(),
        ),
        "v3 fixture reports the bytes it actually uploaded",
    )?;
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
        let tables: u64 = db.query_row("SELECT COUNT(*) FROM sqlite_master WHERE name IN ('v2_account_state','v3_generations_published_at')", [], |row| row.get(0)).map_err(|e| e.to_string())?;
        assert_equal(tables, 0, "switch off computes no snapshot metadata or index")?;
        let at: u64 = db.query_row("SELECT published_at FROM v3_generations WHERE device=? AND rank=1", [account.pseudonym.to_vec()], |row| row.get(0)).map_err(|e| e.to_string())?;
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

fn t_i1_no_v2_routes_are_served(harness: &ScenarioMutex<WorkerHarness>) -> Result<(), String> {
    let harness = harness.lock()?;
    let account = Account::create(&harness, 0xf9, 1_000_000)?;
    assert_response(
        &account
            .client
            .get_v2(account.id, "generations", V2Credential::WorkerToken)?,
        200,
        "v3 generation route",
    )?;
    for operation in [
        "lease_acquire",
        "lease_read",
        "lease_renew",
        "lease_release",
        "token_head_cas",
        "outbox_read",
        "outbox_ack",
        "session_settle",
        "session_roots_attest",
        "session_claim_batch",
        "session_claim_watermark",
        "container_import",
        "move_fence",
    ] {
        let response = account.client.post_v2(account.id,"session",&serde_json::json!({"operation":operation,"session_ref":([0x22;16]),"acquire_id":([0x23;16]),"holder":account.pseudonym,"expires_at":now_ms()+60_000,"force":false}),V2Credential::WorkerToken)?;
        assert_response(
            &response,
            404,
            &format!("retired session operation {operation}"),
        )?;
    }
    for operation in [
        "reserve",
        "claim_batch",
        "head_cas_begin",
        "head_cas_page",
        "head_cas_commit",
        "journal_append",
    ] {
        let response = account.client.post_v2(
            account.id,
            "publish",
            &serde_json::json!({"control_head":account.control_head,"request":{"op":operation}}),
            V2Credential::WorkerToken,
        )?;
        assert_response(
            &response,
            404,
            &format!("retired publish operation {operation}"),
        )?;
    }
    for endpoint in [
        "reclamation",
        "session-settle",
        "session-meter",
        "session/roots",
        "session/outbox",
        "session/settle",
    ] {
        assert_response(
            &account.client.post_v2(
                account.id,
                endpoint,
                &serde_json::json!({}),
                V2Credential::WorkerToken,
            )?,
            404,
            endpoint,
        )?;
    }
    let wire = object_wire(account.id, [0xfa; 16], 0xfa, ObjectType::Chunk);
    assert_response(
        &account.client.put_object(&hex(&[0xfa; 16]), &wire, None)?,
        403,
        "object upload without v3 receipt",
    )?;
    Ok(())
}

fn populate_history(account: &mut Account, total: usize) -> Result<(), String> {
    let mut expected = None;
    for (index, count) in (0..total)
        .step_by(128)
        .map(|start| (total - start).min(128))
        .enumerate()
    {
        let entries = (0..count)
            .map(|n| {
                let mut entry = [0; 16];
                entry[..8].copy_from_slice(&(n as u64).to_be_bytes());
                (
                    entry,
                    PublicationDisposition::Skipped("history fixture".into()),
                    vec![],
                )
            })
            .collect::<Vec<_>>();
        expected = Some(
            account
                .publish_roster_generation(index as u64 + 1, expected, index as u8 + 1, &entries)?
                .id,
        );
    }
    Ok(())
}

fn account_state_skips_unready_and_inconsistent_v3_counters(
    harness: &ScenarioMutex<WorkerHarness>,
) -> Result<(), String> {
    let mut harness = harness.lock()?;
    let mut id = [0xfd; 16];
    id[15] = 0x42;
    let account = Account::create_with_id(
        &harness,
        0xfd,
        1000,
        SigningKey::from_bytes(&[0xa3; 32])
            .verifying_key()
            .to_bytes(),
        id,
    )?;
    let flag = harness.persist_dir().join("account-state-enabled");
    harness.with_worker_stopped(|_| std::fs::write(&flag, b"1").map_err(|e| e.to_string()))?;
    let result = (|| {
        for (index, sql) in [
            "UPDATE v2_registers SET v3_ready=0 WHERE id=1",
            "UPDATE v2_registers SET v3_ready=1,deleting_bytes=1 WHERE id=1",
            "UPDATE v2_registers SET deleting_bytes=0,deleting_objects=1 WHERE id=1",
        ]
        .into_iter()
        .enumerate()
        {
            harness.with_worker_stopped(|persist| {
                let (db, _) = real_worker::open_account_do(persist, account.id)?;
                db.execute(sql, []).map_err(|e| e.to_string())?;
                Ok(())
            })?;
            quiet_drain(
                &account,
                hour_of(now_ms()) + (index as u64 + 1) * HOUR_MS + 1,
            )?;
            assert_equal(
                stub(&account, "received", serde_json::json!({}))?["accountStates"].clone(),
                serde_json::json!([]),
                "unsafe snapshot must not look empty",
            )?;
            let logs = harness.logs();
            if !logs.contains("account_state_snapshot_error")
                || !logs.contains(if index == 0 {
                    "backup_wipe_required"
                } else {
                    "set_corrupt"
                })
            {
                return Err(format!("missing snapshot skip reason after {sql}: {logs}"));
            }
        }
        Ok(())
    })();
    let cleanup =
        harness.with_worker_stopped(|_| std::fs::remove_file(&flag).map_err(|e| e.to_string()));
    result.and(cleanup)
}
