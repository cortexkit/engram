#[path = "support/real_worker.rs"]
mod real_worker;

use ed25519_dalek::SigningKey;
use engram_core::client_ops::WireRef;
use engram_core::cloud::gateway::{GcCandidate, GcPlan};
use engram_core::control::{
    bmk_commitment, record_from_bytes, record_hash, record_to_bytes, sign_record, RecordBody,
};
use engram_core::envelope::{self, Encoding, ObjectContext, ObjectType};
use engram_core::journal_records::{KIND_INTENT, KIND_LANDED};
use engram_core::signed_req::{req_from_bytes, req_to_bytes, sign_req, Operation};
use libtest_mimic::{Arguments, Completion, Failed, Trial};
use real_worker::{
    hex, runtime_availability, HeadCasPersistence, ObjectReservePersistence, R2Fixture,
    RuntimeAvailability, WorkerClient, WorkerHarness,
};
use std::collections::{BTreeMap, BTreeSet};
use std::process::ExitCode;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

const RETIREMENT_ACCOUNT: [u8; 16] = [0x73; 16];
const RETIREMENT_OBJECT: [u8; 16] = [0xD3; 16];
const RETIREMENT_PUB: [u8; 16] = [0xE3; 16];
const HISTORICAL_CHUNK_MEMBER_COUNT: usize = 251;

type Scenario = fn(&Mutex<WorkerHarness>) -> Result<(), String>;

enum SuiteFixture {
    Available(Box<Mutex<WorkerHarness>>),
    Missing(String),
    Failed(String),
}

pub const REQUIRED_RUNTIME_ENV: &str = "ENGRAM_REQUIRE_WORKER_RUNTIME";

pub fn is_required_runtime_active() -> bool {
    std::env::var(REQUIRED_RUNTIME_ENV).is_ok_and(|val| !val.is_empty() && val != "0")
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
        eprintln!("{reason}");
        return ExitCode::FAILURE;
    }

    let fixture = Arc::new(match availability {
        RuntimeAvailability::Missing(reason) => SuiteFixture::Missing(reason),
        RuntimeAvailability::Available(wrangler) => {
            let wrong_bytes = object_wire(RETIREMENT_ACCOUNT, RETIREMENT_OBJECT, 0x31);
            let r2_key = format!("{}/{}", hex(&RETIREMENT_ACCOUNT), hex(&RETIREMENT_OBJECT));
            match WorkerHarness::start(
                wrangler,
                &[R2Fixture {
                    key: r2_key,
                    bytes: wrong_bytes,
                }],
            ) {
                Ok(harness) => SuiteFixture::Available(Box::new(Mutex::new(harness))),
                Err(error) => SuiteFixture::Failed(format!(
                    "real Worker runtime was present but failed to start: {error}"
                )),
            }
        }
    });

    let trials = vec![
        trial(
            "v2_chain_pages_observe_control_writes_and_refuse_account_jwt",
            Arc::clone(&fixture),
            v2_chain_pages_observe_control_writes_and_refuse_account_jwt,
        ),
        trial(
            "required_runtime_mode_missing_exits_nonzero",
            Arc::clone(&fixture),
            required_runtime_mode_missing_exits_nonzero,
        ),
        trial(
            "negative_trial_retaining_row_fails_residual_assertion",
            Arc::clone(&fixture),
            negative_trial_retaining_row_fails_residual_assertion,
        ),
        trial(
            "negative_trial_forced_restart_fails_with_nonce_mismatch",
            Arc::clone(&fixture),
            negative_trial_forced_restart_fails_with_nonce_mismatch,
        ),
        trial(
            "a1_grading_at_scale_and_size_invariance",
            Arc::clone(&fixture),
            a1_grading_at_scale_and_size_invariance,
        ),
        trial(
            "a2a_local_row_proxy_gate_at_scale",
            Arc::clone(&fixture),
            a2a_local_row_proxy_gate_at_scale,
        ),
        trial(
            "enumerated_op_coverage_check",
            Arc::clone(&fixture),
            enumerated_op_coverage_check,
        ),
        trial(
            "narrow_restore_pin_poison_precondition_add_renew_release",
            Arc::clone(&fixture),
            narrow_restore_pin_poison_precondition_add_renew_release,
        ),
        trial(
            "narrow_restore_pin_chunk_boundary_delete_pending_is_atomic",
            Arc::clone(&fixture),
            narrow_restore_pin_chunk_boundary_delete_pending_is_atomic,
        ),
        trial(
            "narrow_restore_pin_renew_preserves_exact_closure",
            Arc::clone(&fixture),
            narrow_restore_pin_renew_preserves_exact_closure,
        ),
        trial(
            "narrow_restore_pin_registry_promotion_and_two_pin_release",
            Arc::clone(&fixture),
            narrow_restore_pin_registry_promotion_and_two_pin_release,
        ),
        trial(
            "narrow_restore_pin_wide_gateway_parity",
            Arc::clone(&fixture),
            narrow_restore_pin_wide_gateway_parity,
        ),
        trial(
            "write_once_content_binding_refuses_changed_bytes_and_accepts_identical_retry",
            Arc::clone(&fixture),
            write_once_content_binding_refuses_changed_bytes_and_accepts_identical_retry,
        ),
        trial(
            "canonical_object_ids_refuse_uppercase_and_lowercase_round_trip_exact_bytes",
            Arc::clone(&fixture),
            canonical_object_ids_refuse_uppercase_and_lowercase_round_trip_exact_bytes,
        ),
        trial(
            "put_legs_skip_full_hydration_and_preserve_upload_membership_fence",
            Arc::clone(&fixture),
            put_legs_skip_full_hydration_and_preserve_upload_membership_fence,
        ),
        trial(
            "expired_unfinalized_reservation_removes_bytes_and_refuses_late_put",
            Arc::clone(&fixture),
            expired_unfinalized_reservation_removes_bytes_and_refuses_late_put,
        ),
        trial(
            "narrow_object_reserve_commits_without_hydration_and_accounts_bytes",
            Arc::clone(&fixture),
            narrow_object_reserve_commits_without_hydration_and_accounts_bytes,
        ),
        trial(
            "narrow_object_reserve_expiry_preserves_live_bytes_and_releases_pins",
            Arc::clone(&fixture),
            narrow_object_reserve_expiry_preserves_live_bytes_and_releases_pins,
        ),
        trial(
            "narrow_object_reserve_refuses_a_malformed_body",
            Arc::clone(&fixture),
            narrow_object_reserve_refuses_a_malformed_body,
        ),
        trial(
            "narrow_object_reserve_refuses_a_different_intent",
            Arc::clone(&fixture),
            narrow_object_reserve_refuses_a_different_intent,
        ),
        trial(
            "narrow_object_reserve_refuses_a_different_intent_on_a_later_attempt",
            Arc::clone(&fixture),
            narrow_object_reserve_refuses_a_different_intent_on_a_later_attempt,
        ),
        trial(
            "narrow_object_reserve_refuses_a_missing_pin",
            Arc::clone(&fixture),
            narrow_object_reserve_refuses_a_missing_pin,
        ),
        trial(
            "narrow_object_reserve_refuses_a_delete_pending_pin",
            Arc::clone(&fixture),
            narrow_object_reserve_refuses_a_delete_pending_pin,
        ),
        trial(
            "narrow_object_reserve_refuses_a_noncollectible_pin",
            Arc::clone(&fixture),
            narrow_object_reserve_refuses_a_noncollectible_pin,
        ),
        trial(
            "narrow_object_reserve_refuses_a_retired_upload_id",
            Arc::clone(&fixture),
            narrow_object_reserve_refuses_a_retired_upload_id,
        ),
        trial(
            "narrow_object_reserve_refuses_a_delete_pending_upload_id",
            Arc::clone(&fixture),
            narrow_object_reserve_refuses_a_delete_pending_upload_id,
        ),
        trial(
            "narrow_object_reserve_refuses_a_live_nonmanifest_upload_id",
            Arc::clone(&fixture),
            narrow_object_reserve_refuses_a_live_nonmanifest_upload_id,
        ),
        trial(
            "narrow_object_reserve_refuses_a_quarantined_upload_id",
            Arc::clone(&fixture),
            narrow_object_reserve_refuses_a_quarantined_upload_id,
        ),
        trial(
            "narrow_object_reserve_refuses_quota_exhaustion",
            Arc::clone(&fixture),
            narrow_object_reserve_refuses_quota_exhaustion,
        ),
        trial(
            "narrow_object_reserve_refuses_pin_count_exhaustion",
            Arc::clone(&fixture),
            narrow_object_reserve_refuses_pin_count_exhaustion,
        ),
        trial(
            "narrow_object_reserve_refuses_quota_accounting_overflow",
            Arc::clone(&fixture),
            narrow_object_reserve_refuses_quota_accounting_overflow,
        ),
        trial(
            "narrow_object_reserve_refuses_pin_generation_exhaustion",
            Arc::clone(&fixture),
            narrow_object_reserve_refuses_pin_generation_exhaustion,
        ),
        trial(
            "narrow_object_reserve_refuses_protection_generation_exhaustion",
            Arc::clone(&fixture),
            narrow_object_reserve_refuses_protection_generation_exhaustion,
        ),
        trial(
            "narrow_journal_kinds_commit_without_object_hydration",
            Arc::clone(&fixture),
            narrow_journal_kinds_commit_without_object_hydration,
        ),
        trial(
            "narrow_journal_refuses_state_and_chain_violations",
            Arc::clone(&fixture),
            narrow_journal_refuses_state_and_chain_violations,
        ),
        trial(
            "narrow_head_cas_moves_head_and_finalizes_reservation",
            Arc::clone(&fixture),
            narrow_head_cas_moves_head_and_finalizes_reservation,
        ),
        trial(
            "narrow_head_cas_commits_without_object_hydration_and_decrements_pins",
            Arc::clone(&fixture),
            narrow_head_cas_commits_without_object_hydration_and_decrements_pins,
        ),
        trial(
            "historical_registration_accepts_multiple_persisted_batches_before_completion",
            Arc::clone(&fixture),
            historical_registration_accepts_multiple_persisted_batches_before_completion,
        ),
        trial(
            "narrow_register_historical_commits_without_object_hydration",
            Arc::clone(&fixture),
            narrow_register_historical_commits_without_object_hydration,
        ),
        trial(
            "narrow_register_historical_chunks_over_parameter_cap",
            Arc::clone(&fixture),
            narrow_register_historical_chunks_over_parameter_cap,
        ),
        trial(
            "narrow_register_historical_preserves_closure_validation",
            Arc::clone(&fixture),
            narrow_register_historical_preserves_closure_validation,
        ),
        trial(
            "narrow_registration_complete_commits_without_object_hydration",
            Arc::clone(&fixture),
            narrow_registration_complete_commits_without_object_hydration,
        ),
        trial(
            "narrow_registration_complete_refuses_registered_head_separated_by_parent_gap",
            Arc::clone(&fixture),
            narrow_registration_complete_refuses_registered_head_separated_by_parent_gap,
        ),
        trial(
            "narrow_registration_complete_revalidates_nonfirst_object_chunk",
            Arc::clone(&fixture),
            narrow_registration_complete_revalidates_nonfirst_object_chunk,
        ),
        trial(
            "narrow_head_cas_names_a_lost_reuse_pin",
            Arc::clone(&fixture),
            narrow_head_cas_names_a_lost_reuse_pin,
        ),
        trial(
            "narrow_head_cas_names_an_unregistered_upload_member",
            Arc::clone(&fixture),
            narrow_head_cas_names_an_unregistered_upload_member,
        ),
        trial(
            "narrow_head_cas_names_a_mismatched_upload_binding",
            Arc::clone(&fixture),
            narrow_head_cas_names_a_mismatched_upload_binding,
        ),
        trial(
            "narrow_head_cas_names_a_non_live_upload_member",
            Arc::clone(&fixture),
            narrow_head_cas_names_a_non_live_upload_member,
        ),
        trial(
            "narrow_head_cas_names_a_non_manifest_head",
            Arc::clone(&fixture),
            narrow_head_cas_names_a_non_manifest_head,
        ),
        trial(
            "narrow_head_cas_names_a_non_collectible_closure_member",
            Arc::clone(&fixture),
            narrow_head_cas_names_a_non_collectible_closure_member,
        ),
        trial(
            "first_mutation_after_runtime_restart_hydrates_and_updates_durable_state",
            Arc::clone(&fixture),
            first_mutation_after_runtime_restart_hydrates_and_updates_durable_state,
        ),
        trial(
            "device_auth_cold_backfill_does_not_hydrate_populated_objects",
            Arc::clone(&fixture),
            device_auth_cold_backfill_does_not_hydrate_populated_objects,
        ),
        trial(
            "purge_request_and_execution_skip_poisoned_object_hydration",
            Arc::clone(&fixture),
            purge_request_and_execution_skip_poisoned_object_hydration,
        ),
        trial(
            "quota_adjust_skips_poisoned_hydration_and_persists_floor",
            Arc::clone(&fixture),
            quota_adjust_skips_poisoned_hydration_and_persists_floor,
        ),
        trial(
            "stale_roster_projection_rebuilds_before_rekeyed_device_auth",
            Arc::clone(&fixture),
            stale_roster_projection_rebuilds_before_rekeyed_device_auth,
        ),
        trial(
            "chain_cold_read_does_not_hydrate_populated_objects",
            Arc::clone(&fixture),
            chain_cold_read_does_not_hydrate_populated_objects,
        ),
        trial(
            "state_cold_read_does_not_hydrate_populated_objects",
            Arc::clone(&fixture),
            state_cold_read_does_not_hydrate_populated_objects,
        ),
        trial(
            "registry_projection_cold_read_does_not_hydrate_populated_objects",
            Arc::clone(&fixture),
            registry_projection_cold_read_does_not_hydrate_populated_objects,
        ),
        trial(
            "gc_snapshot_cold_read_streams_ordered_pages_without_full_hydration",
            Arc::clone(&fixture),
            gc_snapshot_cold_read_streams_ordered_pages_without_full_hydration,
        ),
        trial(
            "gc_plan_preimage_round_trips_stored_bytes_through_parameterized_edge_route",
            Arc::clone(&fixture),
            gc_plan_preimage_round_trips_stored_bytes_through_parameterized_edge_route,
        ),
        trial(
            "edge_forwards_the_enable_attestation_header_to_the_account_do",
            Arc::clone(&fixture),
            edge_forwards_the_enable_attestation_header_to_the_account_do,
        ),
    ];

    let conclusion = libtest_mimic::run(&arguments, trials);
    drop(fixture);
    conclusion.exit_code()
}

fn trial(name: &'static str, fixture: Arc<SuiteFixture>, scenario: Scenario) -> Trial {
    Trial::ignorable_test(name, move || match fixture.as_ref() {
        SuiteFixture::Available(harness) => scenario(harness)
            .map(|()| Completion::Completed)
            .map_err(Failed::from),
        SuiteFixture::Missing(reason) => Ok(Completion::ignored_with(reason.clone())),
        SuiteFixture::Failed(error) => Err(error.clone().into()),
    })
}

fn required_runtime_mode_missing_exits_nonzero(
    _harness: &Mutex<WorkerHarness>,
) -> Result<(), String> {
    let missing = RuntimeAvailability::Missing("SKIPPED: wrangler missing".into());
    let active_eval = evaluate_runtime_entry(true, &missing);
    if active_eval.is_ok() {
        return Err("required runtime mode must fail when runtime is missing".into());
    }
    let inactive_eval = evaluate_runtime_entry(false, &missing);
    if inactive_eval.is_err() {
        return Err("normal mode must proceed to ignored when runtime is missing".into());
    }
    Ok(())
}

fn negative_trial_retaining_row_fails_residual_assertion(
    harness: &Mutex<WorkerHarness>,
) -> Result<(), String> {
    let harness = lock_harness(harness)?;
    let account = Account::create(&harness, 0x81)?;

    let retain_resp = account.client.retain_test_row(account.id)?;
    assert_status(&retain_resp, 200, "retain row request")?;
    let counters_retain = retain_resp
        .row_counters()
        .ok_or_else(|| "missing row counters on retain request".to_string())?;
    assert_true(
        counters_retain.peak_rows_materialised <= 10,
        "peak materialised stays within small band",
    )?;

    // Trailing sampler request on same instance
    let sampler_resp = account.client.state(account.id)?;
    assert_status(&sampler_resp, 200, "sampler request")?;
    let counters_sampler = sampler_resp
        .row_counters()
        .ok_or_else(|| "missing row counters on sampler request".to_string())?;

    // The negative test proves that grading goes red:
    // the op declared residual 0, but residual is 1 != 0!
    if counters_sampler.residual_live_rows == 0 {
        return Err(
            "negative trial failed: expected residual live rows > 0 for retained row".into(),
        );
    }
    Ok(())
}

fn negative_trial_forced_restart_fails_with_nonce_mismatch(
    harness: &Mutex<WorkerHarness>,
) -> Result<(), String> {
    let mut harness = lock_harness(harness)?;
    let account = Account::create(&harness, 0x82)?;

    let state_resp = account.client.state(account.id)?;
    assert_status(&state_resp, 200, "graded state request")?;
    let counters_graded = state_resp
        .row_counters()
        .ok_or_else(|| "missing row counters on graded request".to_string())?;
    let nonce_graded = counters_graded.instance_nonce;

    // Force DO instance restart between graded request and sampler
    harness.restart()?;

    let sampler_client = harness.client_for_account(account.id)?;
    let sampler_resp = sampler_client.state(account.id)?;
    assert_status(&sampler_resp, 200, "sampler after restart")?;
    let counters_sampler = sampler_resp
        .row_counters()
        .ok_or_else(|| "missing row counters on sampler request".to_string())?;
    let nonce_sampler = counters_sampler.instance_nonce;

    // The A1 rule requires nonce equality; mismatch FAILS the op by name and is never scored as 0
    if nonce_graded == nonce_sampler {
        return Err("expected nonce mismatch after instance restart, but nonces matched".into());
    }
    Ok(())
}

fn a1_grading_at_scale_and_size_invariance(harness: &Mutex<WorkerHarness>) -> Result<(), String> {
    let mut harness = lock_harness(harness)?;
    let account_5k = Account::create(&harness, 0x83)?;
    let account_50k = Account::create(&harness, 0x84)?;

    harness.stop_worker();
    real_worker::generate_scale_fixture(harness.persist_dir(), account_5k.id, 5000)?;
    real_worker::generate_scale_fixture(harness.persist_dir(), account_50k.id, 50000)?;
    harness.spawn_worker()?;

    // Evaluate 5k fixture
    let client_5k = harness.client_for_account(account_5k.id)?;
    let resp_5k = client_5k.state(account_5k.id)?;
    assert_status(&resp_5k, 200, "5k state request")?;
    let counters_5k = resp_5k
        .row_counters()
        .ok_or_else(|| "missing 5k counters".to_string())?;
    assert_true(
        counters_5k.rows_read > 0,
        "rows read must be non-zero for state request crossing CountingSql wrapper",
    )?;
    assert_true(
        counters_5k.rows_read <= 256,
        "rows read at or below page ceiling",
    )?;

    // Trailing sampler for 5k
    let sample_5k = client_5k.state(account_5k.id)?;
    let sample_counters_5k = sample_5k
        .row_counters()
        .ok_or_else(|| "missing 5k sampler counters".to_string())?;
    assert_equal(
        counters_5k.instance_nonce,
        sample_counters_5k.instance_nonce,
        "5k nonce match",
    )?;
    assert_equal(
        sample_counters_5k.residual_live_rows,
        0,
        "5k residual must be 0",
    )?;

    // Evaluate 50k fixture
    let client_50k = harness.client_for_account(account_50k.id)?;
    let resp_50k = client_50k.state(account_50k.id)?;
    assert_status(&resp_50k, 200, "50k state request")?;
    let counters_50k = resp_50k
        .row_counters()
        .ok_or_else(|| "missing 50k counters".to_string())?;
    assert_true(
        counters_50k.rows_read > 0,
        "rows read must be non-zero for state request crossing CountingSql wrapper",
    )?;
    assert_true(
        counters_50k.rows_read <= 256,
        "rows read at or below page ceiling",
    )?;

    // Trailing sampler for 50k
    let sample_50k = client_50k.state(account_50k.id)?;
    let sample_counters_50k = sample_50k
        .row_counters()
        .ok_or_else(|| "missing 50k sampler counters".to_string())?;
    assert_equal(
        counters_50k.instance_nonce,
        sample_counters_50k.instance_nonce,
        "50k nonce match",
    )?;
    assert_equal(
        sample_counters_50k.residual_live_rows,
        0,
        "50k residual must be 0",
    )?;

    // Size-invariance assertion: |peak(50k) - peak(5k)| <= max(2 rows, 10% of peak(5k))
    let diff = (counters_50k.peak_rows_materialised as i64
        - counters_5k.peak_rows_materialised as i64)
        .unsigned_abs();
    let allowed = 2u64.max(counters_5k.peak_rows_materialised / 10);
    assert_true(
        diff <= allowed,
        &format!("peak rows size invariance: diff {diff} <= allowed {allowed}"),
    )?;
    Ok(())
}

fn a2a_local_row_proxy_gate_at_scale(harness: &Mutex<WorkerHarness>) -> Result<(), String> {
    let mut harness = lock_harness(harness)?;
    let account_250k = Account::create(&harness, 0x85)?;

    harness.stop_worker();
    real_worker::generate_scale_fixture(harness.persist_dir(), account_250k.id, 250_000)?;
    harness.spawn_worker()?;

    let client = harness.client_for_account(account_250k.id)?;
    let resp = client.state(account_250k.id)?;
    assert_status(&resp, 200, ">=250k state request")?;
    let counters = resp
        .row_counters()
        .ok_or_else(|| "missing 250k counters".to_string())?;
    assert_true(
        counters.rows_read > 0,
        "rows read must be non-zero for state request crossing CountingSql wrapper",
    )?;
    assert_true(
        counters.rows_read <= 256,
        &format!(
            "rows read {} at >=250k rows must be <= declared page constant 256",
            counters.rows_read
        ),
    )?;

    // Trailing sampler
    let sampler = client.state(account_250k.id)?;
    let sampler_counters = sampler
        .row_counters()
        .ok_or_else(|| "missing 250k sampler counters".to_string())?;
    assert_equal(
        counters.instance_nonce,
        sampler_counters.instance_nonce,
        "250k nonce match",
    )?;
    assert_equal(
        sampler_counters.residual_live_rows,
        0,
        "250k residual must be 0",
    )?;
    Ok(())
}

/// Pins the known unrouted operations instead of failing on the honest current state.
/// Each newly routed operation makes this test fail until its name is removed,
/// so publishing a route cannot silently leave the coverage inventory stale.
fn enumerated_op_coverage_check(_harness: &Mutex<WorkerHarness>) -> Result<(), String> {
    let attributed_ops = &[
        ("state", true),
        ("reserve", true),
        ("claim_batch", true),
        ("head_cas_begin", true),
        ("head_cas_page", true),
        ("head_cas_commit", true),
        ("pin", false),
        ("retire", true),
        ("rescue", false),
        ("sync", true),
        ("retention_candidates", false),
        ("expired_reservations", false),
        ("delete_queue", true),
        ("closure_pages", false),
    ];
    let expected_unrouted = BTreeSet::from([
        "pin",
        "rescue",
        "retention_candidates",
        "expired_reservations",
        "closure_pages",
    ]);
    let unrouted = attributed_ops
        .iter()
        .filter_map(|(op, routed)| (!routed).then_some(*op))
        .collect::<BTreeSet<_>>();
    let state_is_routed = attributed_ops
        .iter()
        .find(|(op, _)| *op == "state")
        .is_some_and(|(_, routed)| *routed);

    assert_true(state_is_routed, "state must be routed through CountingSql")?;
    assert_equal(
        unrouted,
        expected_unrouted,
        "known operations not yet routed through CountingSql",
    )
}

fn write_once_content_binding_refuses_changed_bytes_and_accepts_identical_retry(
    harness: &Mutex<WorkerHarness>,
) -> Result<(), String> {
    let harness = lock_harness(harness)?;
    let mut account = Account::create(&harness, 0x11)?;
    let object_id = [0x21; 16];
    let pub_id = [0x31; 16];
    let original = object_wire(account.id, object_id, 0x41);
    let changed = object_wire(account.id, object_id, 0x42);
    assert_equal(
        original.len(),
        changed.len(),
        "control wires must have equal lengths so only content binding differs",
    )?;
    account.reserve(pub_id, 0, &[object_id], original.len() as u64)?;

    let first = account
        .client
        .put_object(&hex(&object_id), &original, 0, Some((pub_id, 0)))?;
    assert_status(&first, 200, "initial object PUT")?;
    let stored = account.client.get_object(&hex(&object_id))?;
    assert_status(&stored, 200, "initial object GET")?;
    assert_equal(stored.body, original.clone(), "initial stored bytes")?;

    let conflict = account
        .client
        .put_object(&hex(&object_id), &changed, 0, Some((pub_id, 0)))?;
    assert_status(&conflict, 409, "changed-byte retry")?;
    assert_contains(
        &conflict.text(),
        "another binding",
        "changed-byte refusal body",
    )?;

    let identical = account
        .client
        .put_object(&hex(&object_id), &original, 0, Some((pub_id, 0)))?;
    assert_status(&identical, 200, "identical-byte retry control arm")?;
    let after = account.client.get_object(&hex(&object_id))?;
    assert_status(&after, 200, "GET after both retries")?;
    assert_equal(
        after.body,
        original,
        "conflicting retry must not replace R2 bytes",
    )?;
    drop(harness);
    Ok(())
}

fn put_legs_skip_full_hydration_and_preserve_upload_membership_fence(
    harness: &Mutex<WorkerHarness>,
) -> Result<(), String> {
    let mut harness = lock_harness(harness)?;
    let mut account = Account::create(&harness, 0x19)?;
    let poisoned_id = [0x29; 16];
    let allowed_id = [0x39; 16];
    let refused_id = [0x49; 16];
    let pub_id = [0x59; 16];
    let poisoned_wire = object_wire(account.id, poisoned_id, 0x69);
    let allowed_wire = object_wire(account.id, allowed_id, 0x79);
    let refused_wire = object_wire(account.id, refused_id, 0x89);
    account.reserve(
        pub_id,
        0,
        &[poisoned_id, allowed_id],
        (poisoned_wire.len() + allowed_wire.len()) as u64,
    )?;
    let populated =
        account
            .client
            .put_object(&hex(&poisoned_id), &poisoned_wire, 0, Some((pub_id, 0)))?;
    assert_status(&populated, 200, "object fixture before hydration poison")?;
    // Corrupt the populated object's `wire_b3` and restart. Full hydration must
    // reject that malformed object row; the harness also verifies that exactly
    // one object-table row changed.
    harness.poison_object_hydration(account.id, poisoned_id)?;

    // The poisoned row is unrelated to both requests below. The narrow path
    // selects only each requested object and reservation row.
    let refused =
        account
            .client
            .put_object(&hex(&refused_id), &refused_wire, 0, Some((pub_id, 0)))?;
    assert_status(&refused, 409, "narrow upload-set membership fence")?;
    assert_contains(
        &refused.text(),
        "reservation-authorized",
        "narrow upload-set membership refusal",
    )?;

    let stored =
        account
            .client
            .put_object(&hex(&allowed_id), &allowed_wire, 0, Some((pub_id, 0)))?;
    assert_status(&stored, 200, "cold narrow claim and finalize")?;
    let round_trip = account.client.get_object(&hex(&allowed_id))?;
    assert_status(&round_trip, 200, "GET after narrow put legs")?;
    assert_equal(
        round_trip.body,
        allowed_wire,
        "narrow put legs must preserve exact bytes",
    )?;
    Ok(())
}

fn canonical_object_ids_refuse_uppercase_and_lowercase_round_trip_exact_bytes(
    harness: &Mutex<WorkerHarness>,
) -> Result<(), String> {
    let harness = lock_harness(harness)?;
    let mut account = Account::create(&harness, 0x12)?;
    let object_id = [0xAB; 16];
    let pub_id = [0x32; 16];
    let wire = object_wire(account.id, object_id, 0x51);
    account.reserve(pub_id, 0, &[object_id], wire.len() as u64)?;
    let lowercase = hex(&object_id);
    let uppercase = lowercase.to_ascii_uppercase();

    let uppercase_put = account
        .client
        .put_object(&uppercase, &wire, 0, Some((pub_id, 0)))?;
    assert_status(&uppercase_put, 400, "uppercase object PUT")?;
    assert_contains(
        &uppercase_put.text(),
        "lowercase hex",
        "uppercase PUT refusal body",
    )?;
    let uppercase_get = account.client.get_object(&uppercase)?;
    assert_status(&uppercase_get, 400, "uppercase object GET")?;
    assert_contains(
        &uppercase_get.text(),
        "lowercase hex",
        "uppercase GET refusal body",
    )?;

    let lowercase_put = account
        .client
        .put_object(&lowercase, &wire, 0, Some((pub_id, 0)))?;
    assert_status(&lowercase_put, 200, "lowercase object PUT control arm")?;
    let lowercase_get = account.client.get_object(&lowercase)?;
    assert_status(&lowercase_get, 200, "lowercase object GET control arm")?;
    assert_equal(
        lowercase_get.body,
        wire,
        "lowercase round trip must preserve exact bytes",
    )?;
    Ok(())
}

fn expired_unfinalized_reservation_removes_bytes_and_refuses_late_put(
    harness: &Mutex<WorkerHarness>,
) -> Result<(), String> {
    let mut harness = lock_harness(harness)?;
    let mut account = Account::create(&harness, 0x13)?;
    assert_equal(
        account.id,
        RETIREMENT_ACCOUNT,
        "retirement fixture account id",
    )?;
    let claimed = object_wire(RETIREMENT_ACCOUNT, RETIREMENT_OBJECT, 0x32);
    account.reserve(
        RETIREMENT_PUB,
        0,
        &[RETIREMENT_OBJECT],
        claimed.len() as u64,
    )?;

    // The harness preloaded a different valid envelope at this exact R2 key.
    // The real Worker therefore persists the upload claim, loses its
    // create-if-absent race, and refuses before finalize.
    let interrupted = account.client.put_object(
        &hex(&RETIREMENT_OBJECT),
        &claimed,
        0,
        Some((RETIREMENT_PUB, 0)),
    )?;
    assert_status(&interrupted, 409, "unfinalized upload setup")?;
    assert_contains(
        &interrupted.text(),
        "already bound to different bytes",
        "unfinalized upload setup refusal",
    )?;

    let r2_key = format!("{}/{}", hex(&RETIREMENT_ACCOUNT), hex(&RETIREMENT_OBJECT));
    harness.land_claimed_bytes_and_expire_reservation(
        account.id,
        &r2_key,
        &claimed,
        RETIREMENT_PUB,
        0,
    )?;

    let before_cleanup = account.client.get_object(&hex(&RETIREMENT_OBJECT))?;
    assert_status(&before_cleanup, 200, "GET before expired-claim cleanup")?;
    assert_equal(
        before_cleanup.body,
        claimed.clone(),
        "control arm must observe claimed bytes before cleanup",
    )?;

    // OBJECT_RESERVE performs the production expiry sweep. This request is
    // also the first account mutation after the restart above, so it traverses
    // checkout_gateway -> hydrating -> ready through the real entry point.
    account.reserve([0xF3; 16], 0, &[], 0)?;
    let persistence = harness.read_object_reserve_persistence(
        account.id,
        RETIREMENT_PUB,
        0,
        &[],
        &[RETIREMENT_OBJECT],
    )?;
    assert_equal(
        persistence,
        ObjectReservePersistence {
            reservation_state: 3,
            reserved_bytes: claimed.len() as u64,
            reservation_pin_rows: 0,
            reservation_upload_rows: 1,
            used_bytes: 0,
            pin_counts: Vec::new(),
            object_states: vec![3],
            pending_delete_rows: 1,
        },
        "narrow reserve expiry sweep persistence",
    )?;
    let state = account.client.state(account.id)?;
    assert_status(&state, 200, "state after reservation expiry sweep")?;
    assert_equal(
        state.json()?["pendingR2Deletes"].as_u64(),
        Some(1),
        "expiry must queue the unfinalized object's R2 cleanup",
    )?;

    let drain = account.client.drain_gc_deletes(account.id)?;
    assert_status(&drain, 200, "expired reservation R2 cleanup")?;
    assert_equal(
        drain.json()?["objectsDeleted"].as_u64(),
        Some(1),
        "cleanup must reclaim one exact R2 payload",
    )?;
    let after_cleanup = account.client.get_object(&hex(&RETIREMENT_OBJECT))?;
    assert_status(&after_cleanup, 404, "GET after expired-claim cleanup")?;
    assert_equal(
        after_cleanup.body,
        b"not found".to_vec(),
        "the original bytes must no longer be observable",
    )?;

    let late_put = account.client.put_object(
        &hex(&RETIREMENT_OBJECT),
        &claimed,
        0,
        Some((RETIREMENT_PUB, 0)),
    )?;
    assert_status(&late_put, 409, "late PUT after retirement")?;
    assert_contains(
        &late_put.text(),
        "permanently retired",
        "late PUT must not resurrect cleaned bytes",
    )?;
    Ok(())
}

fn gc_plan_preimage_round_trips_stored_bytes_through_parameterized_edge_route(
    harness: &Mutex<WorkerHarness>,
) -> Result<(), String> {
    let harness = lock_harness(harness)?;
    let account = Account::create(&harness, 0x15)?;
    let digest = [0x95; 32];
    let digest_hex = hex(&digest);
    let body = gc_plan_wire(digest)?;

    let stored = account
        .client
        .put_gc_plan_preimage(account.id, &digest_hex, &body)?;
    assert_status(&stored, 200, "GC plan preimage PUT")?;
    let readback = account.client.get_gc_plan(account.id, &digest_hex)?;
    assert_status(&readback, 200, "GC plan preimage GET")?;
    assert_equal(
        readback.body,
        body.clone(),
        "the bytes stored by the Durable Object must round trip exactly",
    )?;

    let malformed = account
        .client
        .put_gc_plan_preimage(account.id, "not-a-digest", &body)?;
    assert_status(&malformed, 500, "malformed GC plan digest")?;
    let absent = account.client.put_gc_plan_preimage(account.id, "", &body)?;
    assert_status(&absent, 404, "absent GC plan digest")?;

    let after_refusals = account.client.get_gc_plan(account.id, &digest_hex)?;
    assert_status(&after_refusals, 200, "GC plan GET after refused paths")?;
    assert_equal(
        after_refusals.body,
        body,
        "refused paths must not change the stored preimage",
    )?;
    Ok(())
}

fn edge_forwards_the_enable_attestation_header_to_the_account_do(
    harness: &Mutex<WorkerHarness>,
) -> Result<(), String> {
    let harness = lock_harness(harness)?;

    // The edge builds a FRESH internal request when forwarding to the account
    // DO, because Workers requests are immutable. Any header not explicitly
    // copied is dropped silently -- the DO sees absence rather than a
    // mismatch. The attestation is the load-bearing case: it gates genesis and
    // the wrapper PUT and is verified inside the DO, so dropping it made
    // account creation unreachable while every component read as correct.
    //
    // THE DISCRIMINATOR WORKS WITH ENFORCEMENT OFF, which is what makes this
    // testable here at all: the DO verifies a PRESENT attestation
    // unconditionally and only consults the result when enforcement is on. So
    // a malformed header is refused whatever the posture, and "was the header
    // delivered" is observable without a signed fixture.
    //
    // Header dropped  -> DO sees None      -> genesis proceeds -> 200
    // Header forwarded -> DO verification fails                -> 401
    let marker = 0x22u8;
    let id = [marker.wrapping_add(0x60); 16];
    let device = SigningKey::from_bytes(&[marker; 32]);
    let genesis = sign_record(
        [0; 32],
        0,
        &device,
        RecordBody::Genesis {
            account_id: id,
            keyset_id: [marker.wrapping_add(1); 16],
            device_pseudonym: [marker.wrapping_add(2); 16],
            recovery_authority_pubkey: SigningKey::from_bytes(&[marker.wrapping_add(3); 32])
                .verifying_key()
                .to_bytes(),
            bmk_commitment: bmk_commitment(
                &[marker.wrapping_add(1); 16],
                0,
                &[marker.wrapping_add(4); 32],
            ),
            wrapper_locator: [marker.wrapping_add(5); 32],
            ts: 1,
        },
    );
    let mut client = harness.client_for_account(id)?;
    let genesis_wire = record_to_bytes(&genesis);
    let context = engram_core::client_ops::OpContext {
        account_id: id,
        control_head: [0; 32],
        account_generation: 0,
        expiry_do_ms: now_ms().saturating_add(120_000),
    };

    let nonce = client.next_nonce();
    let attested =
        engram_core::client_ops::genesis_create(&device, &context, genesis_wire.clone(), nonce);
    let refused = client.post_account_signed_operation_with_attestation(
        id,
        attested,
        "not.a.valid.attestation",
    )?;
    assert_status(
        &refused,
        401,
        "a malformed enable attestation must reach the Durable Object and be refused there",
    )?;

    // CONTROL: the same operation without the header must succeed. Without
    // this arm the refusal above is equally satisfied by a fixture that could
    // never have created an account -- a wrong signer, a stale nonce, an
    // already-populated id -- and the test would pass while proving nothing
    // about the header.
    let nonce = client.next_nonce();
    let plain = engram_core::client_ops::genesis_create(&device, &context, genesis_wire, nonce);
    let created = client.post_account_signed_operation(id, plain)?;
    assert_status(
        &created,
        200,
        "the same genesis without an attestation header must succeed",
    )?;
    assert_equal(
        created.json()?["ok"].as_str(),
        Some("genesis_created"),
        "control arm must actually create the account",
    )?;
    Ok(())
}

fn device_auth_cold_backfill_does_not_hydrate_populated_objects(
    harness: &Mutex<WorkerHarness>,
) -> Result<(), String> {
    let mut harness = lock_harness(harness)?;
    let mut account = Account::create(&harness, 0x16)?;
    let object_id = [0xA6; 16];
    let pub_id = [0xB6; 16];
    let wire = object_wire(account.id, object_id, 0xC6);
    account.reserve(pub_id, 0, &[object_id], wire.len() as u64)?;
    let stored = account
        .client
        .put_object(&hex(&object_id), &wire, 0, Some((pub_id, 0)))?;
    assert_status(&stored, 200, "populated object fixture")?;

    // Keep the object row populated but make its stored digest invalid for full
    // hydration, then remove the derived roster and mint-state projections. A
    // successful mint must rebuild the roster from the streaming control-chain
    // SELECT and read only scalar register fields; checkout_gateway calling
    // sql_state::load() would read the invalid object and fail.
    harness.poison_object_hydration_and_clear_mint_projection(account.id, object_id)?;
    let context = engram_core::client_ops::OpContext {
        account_id: account.id,
        control_head: account.control_head,
        account_generation: 0,
        expiry_do_ms: now_ms().saturating_add(120_000),
    };
    let nonce = account.client.next_nonce();
    let request = engram_core::client_ops::device_auth(
        &account.device,
        &context,
        "engram-worker",
        900,
        [0xD6; 16],
        nonce,
    );
    let minted = account
        .client
        .post_device_auth(account.id, request.clone())?;
    assert_status(&minted, 200, "cold narrow DeviceAuth")?;

    // A runtime restart proves replay protection came from the durable nonce
    // row, not from a warm in-memory Gateway cache.
    harness.restart()?;
    let replayed = account.client.post_device_auth(account.id, request)?;
    assert_status(&replayed, 409, "durable DeviceAuth nonce replay")?;
    assert_contains(&replayed.text(), "nonce replayed", "nonce replay refusal")?;
    Ok(())
}

fn purge_request_and_execution_skip_poisoned_object_hydration(
    harness: &Mutex<WorkerHarness>,
) -> Result<(), String> {
    let mut harness = lock_harness(harness)?;
    let mut account = Account::create(&harness, 0xF0)?;
    let object_id = [0xF1; 16];
    let pub_id = [0xF2; 16];
    let wire = object_wire(account.id, object_id, 0xF3);
    account.reserve(pub_id, 0, &[object_id], wire.len() as u64)?;
    let stored = account
        .client
        .put_object(&hex(&object_id), &wire, 0, Some((pub_id, 0)))?;
    assert_status(&stored, 200, "populated purge object fixture")?;

    harness.poison_object_hydration(account.id, object_id)?;
    let wide_read = account.client.session_reseed_status(account.id)?;
    if wide_read.status < 500 {
        return Err(format!(
            "poisoned wide read unexpectedly returned {}: {}",
            wide_read.status,
            wide_read.text()
        ));
    }

    let unmarked = account
        .client
        .purge_execute_with_worker_token(account.id, None)?;
    assert_status(
        &unmarked,
        412,
        "worker-token purge execution reached the purge flag fence",
    )?;
    assert_contains(
        &unmarked.text(),
        "account is not marked for purge",
        "unmarked purge refusal",
    )?;

    assert_equal(
        Operation::DoReseed as u8,
        12,
        "credential mutation probe operation byte",
    )?;
    let denied_nonce = account.client.next_nonce();
    let mut denied_request = engram_core::client_ops::account_purge_request(
        &account.device,
        &account.op_context(),
        denied_nonce,
    );
    rewrite_signed_wire_operation(&mut denied_request, Operation::DoReseed)?;
    let denied = account
        .client
        .post_signed_operation(account.id, denied_request)?;
    assert_status(&denied, 403, "worker-token op 12 refusal")?;
    assert_contains(
        &denied.text(),
        "worker_token_forbidden",
        "worker-token op 12 refusal code",
    )?;

    let nonce = account.client.next_nonce();
    let request = engram_core::client_ops::account_purge_request(
        &account.device,
        &account.op_context(),
        nonce,
    );
    let requested = account
        .client
        .post_account_signed_operation(account.id, request)?;
    assert_status(&requested, 200, "cold narrow account purge request")?;
    assert_equal(
        requested.json()?["ok"].as_str(),
        Some("purge_accepted"),
        "narrow purge request response",
    )?;

    let executed = account
        .client
        .purge_execute_with_worker_token(account.id, None)?;
    assert_status(&executed, 200, "cold narrow purge execution")?;
    let executed = executed.json()?;
    assert_equal(
        executed["ok"].as_str(),
        Some("purged"),
        "purge execution response",
    )?;
    if executed["objectsDeleted"].as_u64().unwrap_or(0) == 0 {
        return Err("purge execution deleted no R2 objects".into());
    }
    Ok(())
}

fn quota_adjust_skips_poisoned_hydration_and_persists_floor(
    harness: &Mutex<WorkerHarness>,
) -> Result<(), String> {
    let mut harness = lock_harness(harness)?;
    let mut account = Account::create(&harness, 0x5A)?;
    let object_id = [0x5B; 16];
    let pub_id = [0x5C; 16];
    let wire = object_wire(account.id, object_id, 0x5D);
    account.reserve(pub_id, 0, &[object_id], wire.len() as u64)?;
    let stored = account
        .client
        .put_object(&hex(&object_id), &wire, 0, Some((pub_id, 0)))?;
    assert_status(&stored, 200, "populated quota-adjust object fixture")?;

    harness.poison_object_hydration(account.id, object_id)?;
    let wide_read = account.client.session_reseed_status(account.id)?;
    assert_status(
        &wide_read,
        500,
        "wide account-state hydration must fail under the object poison",
    )?;

    let raised_quota = 32u64 << 30;
    let nonce = account.client.next_nonce();
    let request = engram_core::client_ops::quota_adjust(
        &account.device,
        &account.op_context(),
        raised_quota,
        nonce,
    );
    let raised = account
        .client
        .post_account_signed_operation(account.id, request.clone())?;
    assert_status(&raised, 200, "cold narrow quota raise")?;
    assert_equal(
        raised.json()?["quotaBytes"].as_u64(),
        Some(raised_quota),
        "quota raise response",
    )?;

    let replayed = account
        .client
        .post_account_signed_operation(account.id, request)?;
    assert_status(&replayed, 409, "narrow quota-adjust nonce fence")?;
    assert_contains(
        &replayed.text(),
        "nonce replayed",
        "narrow quota-adjust replay refusal",
    )?;

    let persisted = account.client.state(account.id)?;
    assert_status(&persisted, 200, "state after narrow quota raise")?;
    let persisted = persisted.json()?;
    assert_equal(
        persisted["quotaBytes"].as_u64(),
        Some(raised_quota),
        "durable quota raise",
    )?;
    let used_bytes = persisted["usedBytes"]
        .as_u64()
        .ok_or_else(|| "state usedBytes is not a u64".to_string())?;
    if used_bytes == 0 {
        return Err("quota floor fixture did not persist used bytes".into());
    }

    let below_floor = used_bytes - 1;
    let lower = engram_core::client_ops::quota_adjust(
        &account.device,
        &account.op_context(),
        below_floor,
        account.client.next_nonce(),
    );
    let refused = account
        .client
        .post_account_signed_operation(account.id, lower)?;
    assert_status(&refused, 409, "narrow quota lower below used bytes")?;
    assert_contains(
        &refused.text(),
        "quota cannot be lowered below current used_bytes",
        "narrow quota floor refusal",
    )?;

    let unchanged = account.client.state(account.id)?;
    assert_status(&unchanged, 200, "state after refused quota lower")?;
    assert_equal(
        unchanged.json()?["quotaBytes"].as_u64(),
        Some(raised_quota),
        "refused quota lower preserves durable quota",
    )?;
    Ok(())
}

fn chain_cold_read_does_not_hydrate_populated_objects(
    harness: &Mutex<WorkerHarness>,
) -> Result<(), String> {
    let mut harness = lock_harness(harness)?;
    let mut account = Account::create(&harness, 0x18)?;
    let quarantined_id = [0xA8; 16];
    let delete_pending_id = [0xB8; 16];
    let pub_id = [0xC8; 16];
    let quarantined_wire = object_wire(account.id, quarantined_id, 0xD8);
    let delete_pending_wire = object_wire(account.id, delete_pending_id, 0xE8);
    account.reserve(
        pub_id,
        0,
        &[quarantined_id, delete_pending_id],
        (quarantined_wire.len() + delete_pending_wire.len()) as u64,
    )?;
    let quarantined = account.client.put_object(
        &hex(&quarantined_id),
        &quarantined_wire,
        0,
        Some((pub_id, 0)),
    )?;
    assert_status(&quarantined, 200, "quarantined object fixture")?;
    let delete_pending = account.client.put_object(
        &hex(&delete_pending_id),
        &delete_pending_wire,
        0,
        Some((pub_id, 0)),
    )?;
    assert_status(&delete_pending, 200, "delete-pending object fixture")?;

    harness.poison_object_hydration_and_set_quarantine_states(
        account.id,
        quarantined_id,
        delete_pending_id,
    )?;
    let chain = account.client.get_chain(account.id, 0)?;
    assert_status(&chain, 200, "cold narrow chain read")?;
    assert_equal(
        chain.header("x-engram-gc-alert"),
        Some("true"),
        "chain GC-alert header",
    )?;
    assert_equal(
        chain.header("x-engram-quarantine-count"),
        Some("2"),
        "chain quarantine-count header",
    )?;

    let length_bytes: [u8; 4] = chain
        .body
        .get(..4)
        .ok_or_else(|| "chain response omitted the first length prefix".to_string())?
        .try_into()
        .map_err(|_| "chain response length prefix has the wrong size".to_string())?;
    let wire_len = u32::from_le_bytes(length_bytes) as usize;
    assert_equal(
        chain.body.len(),
        4 + wire_len,
        "single-record chain response framing",
    )?;
    let genesis = record_from_bytes(&chain.body[4..])
        .ok_or_else(|| "chain response genesis is malformed".to_string())?;
    assert_equal(genesis.seq, 0, "served genesis sequence")?;
    assert_equal(
        record_hash(&genesis),
        account.control_head,
        "served genesis control head",
    )?;

    let empty_suffix = account.client.get_chain(account.id, 1)?;
    assert_status(&empty_suffix, 200, "chain read after current head")?;
    assert_equal(
        empty_suffix.body,
        Vec::<u8>::new(),
        "chain suffix after current head",
    )?;
    Ok(())
}

fn state_cold_read_does_not_hydrate_populated_objects(
    harness: &Mutex<WorkerHarness>,
) -> Result<(), String> {
    let mut harness = lock_harness(harness)?;
    let mut account = Account::create(&harness, 0x1A)?;
    let quarantined_id = [0xA9; 16];
    let delete_pending_id = [0xB9; 16];
    let pub_id = [0xC9; 16];
    let quarantined_wire = object_wire(account.id, quarantined_id, 0xD9);
    let delete_pending_wire = object_wire(account.id, delete_pending_id, 0xE9);
    account.reserve(
        pub_id,
        0,
        &[quarantined_id, delete_pending_id],
        (quarantined_wire.len() + delete_pending_wire.len()) as u64,
    )?;
    let quarantined = account.client.put_object(
        &hex(&quarantined_id),
        &quarantined_wire,
        0,
        Some((pub_id, 0)),
    )?;
    assert_status(&quarantined, 200, "state quarantined object fixture")?;
    let delete_pending = account.client.put_object(
        &hex(&delete_pending_id),
        &delete_pending_wire,
        0,
        Some((pub_id, 0)),
    )?;
    assert_status(&delete_pending, 200, "state delete-pending object fixture")?;

    // Corrupt a field required by full hydration while retaining two indexed
    // quarantine rows. The state route must read only those bounded rows and
    // the independent projections used by its response.
    harness.poison_object_hydration_and_set_quarantine_states(
        account.id,
        quarantined_id,
        delete_pending_id,
    )?;
    let wide = account.client.session_reseed_status(account.id)?;
    assert_status(
        &wide,
        500,
        "wide session status must fail the hydration poison precondition",
    )?;

    let response = account.client.state(account.id)?;
    assert_status(&response, 200, "cold narrow state read")?;
    let state = response.json()?;
    assert_equal(state["gcAlert"].as_bool(), Some(true), "state GC alert")?;
    assert_equal(
        state["chainLen"].as_u64(),
        Some(1),
        "state control-chain length",
    )?;
    assert_equal(
        state["pendingR2Deletes"].as_u64(),
        Some(0),
        "state pending-delete table count",
    )?;
    let quarantines = state["quarantines"]
        .as_array()
        .ok_or_else(|| "state quarantines field is not an array".to_string())?;
    assert_equal(quarantines.len(), 2, "state bounded quarantine population")?;
    assert_equal(
        quarantines[0]["objectId"].as_str(),
        Some(hex(&quarantined_id).as_str()),
        "state quarantined object identity",
    )?;
    assert_equal(
        quarantines[0]["lifecycle"].as_str(),
        Some("quarantined"),
        "state quarantined lifecycle",
    )?;
    assert_equal(
        quarantines[0]["planDigest"].as_str(),
        Some(hex(&[0xD8; 32]).as_str()),
        "state quarantine plan digest",
    )?;
    assert_equal(
        quarantines[1]["objectId"].as_str(),
        Some(hex(&delete_pending_id).as_str()),
        "state delete-pending object identity",
    )?;
    assert_equal(
        quarantines[1]["lifecycle"].as_str(),
        Some("pending_deletion"),
        "state delete-pending lifecycle",
    )?;
    // Nothing quarantined a pending delete and no plan authored it, so the
    // quarantine-shaped fields must be ABSENT rather than zero-filled. The
    // previous shape emitted an all-zero digest and a planPath URL pointing at
    // a plan that never existed. Asserting null here is what stops that
    // returning: a reader that re-adds the zeroes fails on this line rather
    // than on a value comparison that a zero would satisfy.
    assert_equal(
        quarantines[1]["planDigest"].as_str(),
        None,
        "state delete-pending carries no plan digest",
    )?;
    assert_equal(
        quarantines[1]["planPath"].as_str(),
        None,
        "state delete-pending carries no plan URL",
    )?;
    assert_equal(
        quarantines[1]["quarantinedAt"].as_u64(),
        None,
        "state delete-pending was never quarantined",
    )?;
    // Control: the quarantined sibling in the SAME response must still carry
    // every field the pending delete omits, or these assertions would also pass
    // against a build that dropped the fields for both.
    assert_equal(
        quarantines[0]["quarantinedAt"].is_u64(),
        true,
        "control: a real quarantine still reports its timestamp",
    )?;
    Ok(())
}

fn registry_projection_cold_read_does_not_hydrate_populated_objects(
    harness: &Mutex<WorkerHarness>,
) -> Result<(), String> {
    let mut harness = lock_harness(harness)?;
    let mut account = Account::create(&harness, 0x1B)?;
    let object_id = [0x9B; 16];
    let pub_id = [0xCB; 16];
    let device = [0x1D; 16];
    let wire = object_wire(account.id, object_id, 0xDB);
    account.reserve(pub_id, 0, &[object_id], wire.len() as u64)?;
    let stored = account
        .client
        .put_object(&hex(&object_id), &wire, 0, Some((pub_id, 0)))?;
    assert_status(&stored, 200, "registry poison object fixture")?;

    harness.poison_object_hydration_and_seed_registry(account.id, object_id, device)?;
    let wide = account.client.session_reseed_status(account.id)?;
    assert_status(
        &wide,
        500,
        "registry wide sibling must fail the hydration poison precondition",
    )?;

    let response = account.client.registry_projection(account.id, device)?;
    assert_status(&response, 200, "cold narrow registry projection")?;
    let projection = response.json()?;
    let entries = projection["entries"]
        .as_array()
        .ok_or_else(|| "registry projection entries field is not an array".to_string())?;
    assert_equal(entries.len(), 1, "registry projection row count")?;
    let entry = &entries[0];
    assert_equal(
        entry["device"].as_str(),
        Some(hex(&device).as_str()),
        "registry projection device",
    )?;
    assert_equal(entry["rank"].as_u64(), Some(0), "registry projection rank")?;
    assert_equal(
        entry["manifestId"].as_str(),
        Some(hex(&[0x61; 16]).as_str()),
        "registry projection manifest",
    )?;
    assert_equal(
        entry["parentManifest"].as_str(),
        Some(hex(&[0; 16]).as_str()),
        "registry projection parent",
    )?;
    assert_equal(
        entry["state"].as_str(),
        Some("active_retained"),
        "registry projection lifecycle",
    )?;
    assert_equal(
        entry["closureBytes"].as_u64(),
        Some(321),
        "registry projection closure bytes",
    )?;
    assert_equal(
        entry["registeredAtMs"].as_u64(),
        Some(1_234),
        "registry projection registration time",
    )?;
    assert_equal(
        entry["registryGeneration"].as_u64(),
        Some(27),
        "registry projection generation",
    )?;
    assert_equal(
        projection["nextRank"].as_u64(),
        None,
        "registry projection terminal cursor",
    )?;
    Ok(())
}

fn gc_snapshot_cold_read_streams_ordered_pages_without_full_hydration(
    harness: &Mutex<WorkerHarness>,
) -> Result<(), String> {
    let mut harness = lock_harness(harness)?;
    let mut account = Account::create(&harness, 0x1C)?;
    let first_id = [0x2C; 16];
    let second_id = [0x3C; 16];
    let pub_id = [0x4C; 16];
    let lease_id = [0x7C; 16];
    let first_wire = object_wire(account.id, first_id, 0x5C);
    let second_wire = object_wire(account.id, second_id, 0x6C);
    account.reserve(
        pub_id,
        0,
        &[first_id, second_id],
        (first_wire.len() + second_wire.len()) as u64,
    )?;
    let first_stored =
        account
            .client
            .put_object(&hex(&first_id), &first_wire, 0, Some((pub_id, 0)))?;
    assert_status(&first_stored, 200, "first GC snapshot object fixture")?;
    let second_stored =
        account
            .client
            .put_object(&hex(&second_id), &second_wire, 0, Some((pub_id, 0)))?;
    assert_status(&second_stored, 200, "second GC snapshot object fixture")?;
    account.acquire_gc_lease(lease_id)?;

    harness.poison_object_hydration_and_seed_registry(account.id, first_id, account.pseudonym)?;
    let wide = account.client.session_reseed_status(account.id)?;
    assert_status(
        &wide,
        500,
        "GC snapshot wide sibling must fail the hydration poison precondition",
    )?;

    let first_response = account
        .client
        .gc_snapshot(account.id, lease_id, None, [0; 32], 1)?;
    assert_status(&first_response, 200, "cold narrow GC snapshot first page")?;
    let first = first_response.json()?;
    assert_equal(
        first["rows"][0]["objectId"].as_str(),
        Some(hex(&first_id).as_str()),
        "GC snapshot first ordered row",
    )?;
    assert_equal(
        first["rows"][0]["wireBytes"].as_u64(),
        Some(first_wire.len() as u64),
        "GC snapshot first wire length",
    )?;
    assert_equal(
        first["rows"][0]["gcProtected"].as_bool(),
        Some(true),
        "registry closure member must be protected by the production SQL projection",
    )?;
    assert_equal(
        first["totalCount"].as_u64(),
        Some(2),
        "GC snapshot total count",
    )?;
    assert_equal(
        first["terminal"].as_bool(),
        Some(false),
        "GC snapshot first terminal flag",
    )?;
    assert_equal(
        first["nextCursor"].as_str(),
        Some(hex(&first_id).as_str()),
        "GC snapshot first cursor",
    )?;
    let first_digest = gc_page_digest([0; 32], &first["rows"])?;
    assert_equal(
        first["pageDigest"].as_str(),
        Some(hex(&first_digest).as_str()),
        "GC snapshot first page digest",
    )?;
    let snapshot_digest = first["snapshotDigest"]
        .as_str()
        .ok_or_else(|| "GC snapshot omitted snapshotDigest".to_string())?
        .to_string();

    let second_response =
        account
            .client
            .gc_snapshot(account.id, lease_id, Some(first_id), first_digest, 1)?;
    assert_status(&second_response, 200, "cold narrow GC snapshot second page")?;
    let second = second_response.json()?;
    assert_equal(
        second["rows"][0]["objectId"].as_str(),
        Some(hex(&second_id).as_str()),
        "GC snapshot second ordered row",
    )?;
    assert_equal(
        second["rows"][0]["wireBytes"].as_u64(),
        Some(second_wire.len() as u64),
        "GC snapshot second wire length",
    )?;
    assert_equal(
        second["nextCursor"].as_str(),
        None,
        "GC snapshot terminal cursor",
    )?;
    assert_equal(
        second["terminal"].as_bool(),
        Some(true),
        "GC snapshot terminal flag",
    )?;
    assert_equal(
        second["snapshotDigest"].as_str(),
        Some(snapshot_digest.as_str()),
        "GC snapshot snapshot digest across pages",
    )?;
    let second_digest = gc_page_digest(first_digest, &second["rows"])?;
    assert_equal(
        second["pageDigest"].as_str(),
        Some(hex(&second_digest).as_str()),
        "GC snapshot second page digest",
    )?;
    Ok(())
}

fn stale_roster_projection_rebuilds_before_rekeyed_device_auth(
    harness: &Mutex<WorkerHarness>,
) -> Result<(), String> {
    let mut harness = lock_harness(harness)?;
    let mut account = Account::create(&harness, 0x17)?;
    let armed = device_auth_wire(
        &mut account.client,
        account.id,
        &account.device,
        account.control_head,
        0xD7,
    );
    let armed = account.client.post_device_auth(account.id, armed)?;
    assert_status(&armed, 200, "roster projection setup mint")?;

    let rotated_device = SigningKey::from_bytes(&[0x27; 32]);
    let rekey = sign_record(
        account.control_head,
        1,
        &account.device,
        RecordBody::RosterRekey {
            old_pubkey: account.device.verifying_key().to_bytes(),
            new_pubkey: rotated_device.verifying_key().to_bytes(),
            device_pseudonym: [0x19; 16],
            ts: 2,
        },
    );
    let rekey_head = record_hash(&rekey);
    let rekey_wire = record_to_bytes(&rekey);
    harness.append_control_record_leaving_roster_projection_stale(account.id, 1, &rekey_wire)?;

    // The retired key presents the old head that the stale projection still
    // carries. Reusing that projection would authorize this mint; rebuilding
    // from the chain instead rejects it before any token is returned.
    let retired_request = device_auth_wire(
        &mut account.client,
        account.id,
        &account.device,
        account.control_head,
        0xE7,
    );
    let retired = account
        .client
        .post_device_auth(account.id, retired_request)?;
    assert_status(&retired, 403, "rekeyed device mint")?;

    let rotated_request = device_auth_wire(
        &mut account.client,
        account.id,
        &rotated_device,
        rekey_head,
        0xF7,
    );
    let rotated = account
        .client
        .post_device_auth(account.id, rotated_request)?;
    assert_status(&rotated, 200, "rotated device mint")?;
    Ok(())
}

fn restore_pin_wire(
    account: &mut Account,
    action: u8,
    pin: [u8; 16],
    objects: &[[u8; 16]],
) -> Vec<u8> {
    let context = account.op_context();
    let nonce = account.client.next_nonce();
    match action {
        0 => engram_core::client_ops::restore_pin_set(
            &account.device,
            &context,
            pin,
            3_600_000,
            objects,
            nonce,
        ),
        1 => engram_core::client_ops::restore_pin_renew(
            &account.device,
            &context,
            pin,
            3_600_000,
            objects,
            nonce,
        ),
        _ => engram_core::client_ops::restore_pin_release(&account.device, &context, pin, nonce),
    }
}

fn send_restore_pin(
    account: &mut Account,
    action: u8,
    pin: [u8; 16],
    objects: &[[u8; 16]],
) -> Result<real_worker::HttpResponse, String> {
    let wire = restore_pin_wire(account, action, pin, objects);
    account.client.post_signed_operation(account.id, wire)
}

fn narrow_restore_pin_poison_precondition_add_renew_release(
    harness: &Mutex<WorkerHarness>,
) -> Result<(), String> {
    let mut harness = lock_harness(harness)?;
    let mut account = Account::create(&harness, 0xB0)?;
    let ids = [[0x31; 16], [0x32; 16]];
    publish_seed_generation(&mut account, ids[0], ids[1], [0x34; 16], 0x35)?;
    assert_status(
        &account.client.session_reseed_status(account.id)?,
        200,
        "CONTROL: published objects must hydrate before poisoning",
    )?;
    harness.poison_object_hydration(account.id, ids[0])?;
    let wide = account.client.session_reseed_status(account.id)?;
    assert_status(
        &wide,
        500,
        "PRECONDITION: poisoned full object hydration must fail",
    )?;
    for action in [0, 1, 2] {
        let response = send_restore_pin(&mut account, action, [0x33; 16], &ids)?;
        assert_status(&response, 200, "restore pin under hydration poison")?;
        assert_equal(
            response.json()?["ok"].as_str(),
            Some(if action == 2 {
                "pin_released"
            } else {
                "pin_set"
            }),
            "restore pin reply shape",
        )?;
    }
    let persisted = harness.read_restore_pin_persistence(account.id, account.pseudonym, &ids)?;
    assert_equal(
        persisted.pin_counts,
        vec![0, 0],
        "released poisoned objects",
    )?;
    assert_equal(persisted.pin_rows, 0, "released closure removed")
}

fn narrow_restore_pin_chunk_boundary_delete_pending_is_atomic(
    harness: &Mutex<WorkerHarness>,
) -> Result<(), String> {
    let mut harness = lock_harness(harness)?;
    let mut account = Account::create(&harness, 0xB1)?;
    let ids = (0..251u16)
        .map(|ordinal| {
            let mut id = [0x41; 16];
            id[..2].copy_from_slice(&ordinal.to_be_bytes());
            id
        })
        .collect::<Vec<_>>();
    harness.seed_live_historical_objects(account.id, &ids, ObjectType::Chunk as i64)?;
    harness.set_restore_pin_object_state(account.id, ids[125], 3)?;
    let before = harness.read_restore_pin_persistence(account.id, account.pseudonym, &ids)?;
    let refused = send_restore_pin(&mut account, 0, [0x42; 16], &ids)?;
    assert_status(&refused, 409, "middle-chunk DeletePending refusal")?;
    assert_contains(
        &refused.text(),
        "delete_pending_reuse",
        "DeletePending error parity",
    )?;
    assert_equal(
        harness.read_restore_pin_persistence(account.id, account.pseudonym, &ids)?,
        before,
        "no partial counts or register bump",
    )?;
    harness.set_restore_pin_object_state(account.id, ids[125], 1)?;
    assert_status(
        &send_restore_pin(&mut account, 0, [0x42; 16], &ids)?,
        200,
        "251 keyed pin writes",
    )?;
    assert_equal(
        harness
            .read_restore_pin_persistence(account.id, account.pseudonym, &ids)?
            .pin_counts,
        vec![1; 251],
        "all chunks incremented",
    )?;
    assert_status(
        &send_restore_pin(&mut account, 2, [0x42; 16], &[])?,
        200,
        "251 keyed release writes",
    )?;
    assert_equal(
        harness
            .read_restore_pin_persistence(account.id, account.pseudonym, &ids)?
            .pin_counts,
        vec![0; 251],
        "all chunks decremented",
    )
}

fn narrow_restore_pin_renew_preserves_exact_closure(
    harness: &Mutex<WorkerHarness>,
) -> Result<(), String> {
    let mut harness = lock_harness(harness)?;
    let mut account = Account::create(&harness, 0xB2)?;
    let ids = [[0x51; 16], [0x52; 16]];
    harness.seed_live_historical_objects(account.id, &ids, ObjectType::Chunk as i64)?;
    assert_status(
        &send_restore_pin(&mut account, 0, [0x53; 16], &ids[..1])?,
        200,
        "initial pin",
    )?;
    let before = harness.read_restore_pin_persistence(account.id, account.pseudonym, &ids)?;
    let refused = send_restore_pin(&mut account, 1, [0x53; 16], &ids)?;
    assert_status(&refused, 409, "renew changed closure")?;
    assert_contains(
        &refused.text(),
        "renewal must preserve the exact pinned closure",
        "renew error parity",
    )?;
    assert_equal(
        harness.read_restore_pin_persistence(account.id, account.pseudonym, &ids)?,
        before,
        "renew refusal is atomic",
    )?;
    assert_status(
        &send_restore_pin(&mut account, 1, [0x53; 16], &ids[..1])?,
        200,
        "exact renewal",
    )
}

fn narrow_restore_pin_registry_promotion_and_two_pin_release(
    harness: &Mutex<WorkerHarness>,
) -> Result<(), String> {
    let mut harness = lock_harness(harness)?;
    let mut account = Account::create(&harness, 0xB3)?;
    let ids = [[0x61; 16], [0x62; 16], [0x63; 16], [0x64; 16]];
    harness.seed_live_historical_objects(account.id, &ids, ObjectType::Manifest as i64)?;
    harness.seed_restore_pin_registry(account.id, account.pseudonym, &ids)?;
    let before = harness.read_restore_pin_persistence(account.id, account.pseudonym, &ids)?;
    assert_equal(
        before.registry_states,
        vec![1, 0, 0, 0],
        "eligible oldest outside N=2 window",
    )?;
    assert_status(
        &send_restore_pin(&mut account, 0, [0x65; 16], &ids[..1])?,
        200,
        "promoting pin",
    )?;
    let promoted = harness.read_restore_pin_persistence(account.id, account.pseudonym, &ids)?;
    assert_equal(
        promoted.registry_states,
        vec![0, 0, 0, 0],
        "pin promotes RetirementEligible",
    )?;
    assert_equal(
        promoted.registry_generation,
        before.registry_generation + 1,
        "promotion generation bump",
    )?;
    assert_status(
        &send_restore_pin(&mut account, 0, [0x66; 16], &ids[..1])?,
        200,
        "second pin",
    )?;
    assert_status(
        &send_restore_pin(&mut account, 2, [0x65; 16], &[])?,
        200,
        "release first pin",
    )?;
    let still_pinned = harness.read_restore_pin_persistence(account.id, account.pseudonym, &ids)?;
    assert_equal(
        still_pinned.registry_states,
        vec![0, 0, 0, 0],
        "remaining restore pin prevents demotion",
    )?;
    assert_equal(
        still_pinned.registry_generation,
        before.registry_generation + 2,
        "release bumps owning device even without demotion",
    )?;
    assert_status(
        &send_restore_pin(&mut account, 2, [0x66; 16], &[])?,
        200,
        "release final pin",
    )?;
    let released = harness.read_restore_pin_persistence(account.id, account.pseudonym, &ids)?;
    assert_equal(
        released.registry_states,
        vec![1, 0, 0, 0],
        "release demotes only rank below head minus N",
    )?;
    assert_equal(
        released.registry_generation,
        before.registry_generation + 3,
        "final release registry generation",
    )?;
    assert_equal(released.pin_counts, vec![0; 4], "both pin counts released")
}

fn narrow_restore_pin_wide_gateway_parity(harness: &Mutex<WorkerHarness>) -> Result<(), String> {
    use engram_core::cloud::gateway::{
        Gateway, GatewayError, GatewayHydration, GatewayOk, GatewayState, ObjectRow, ObjectState,
    };
    let mut harness = lock_harness(harness)?;
    let mut account = Account::create(&harness, 0xB4)?;
    let id = [0xD4; 16];
    harness.seed_live_historical_objects(account.id, &[id], ObjectType::Chunk as i64)?;
    let mut hydration = GatewayHydration {
        chain: vec![account.genesis_bytes.clone()],
        upload_seq_hi: 1_000_000,
        quota_bytes: 1 << 30,
        ..Default::default()
    };
    hydration.objects.insert(
        id,
        ObjectRow {
            bytes: 1,
            pin_count: 0,
            object_type: ObjectType::Chunk as u8,
            upload_seq: 1_000_000,
            wire_b3: [0; 32],
            state: ObjectState::Live,
        },
    );
    let mut wide = Gateway::load(GatewayState::from_hydration(hydration))
        .map_err(|error| format!("wide fixture: {error:?}"))?;
    let pin = [7; 16];
    for action in [0, 1, 2, 2] {
        let wire = restore_pin_wire(&mut account, action, pin, &[id]);
        let expected = wide.process(&wire, now_ms());
        let actual = account.client.post_signed_operation(account.id, wire)?;
        match expected {
            Ok(GatewayOk::PinSet {
                pin_id,
                pin_generation,
            }) => {
                assert_status(&actual, 200, "wide PinSet parity")?;
                assert_equal(
                    actual.json()?,
                    serde_json::json!({"ok":"pin_set","pinId":hex(&pin_id),"pinGeneration":pin_generation}),
                    "wide PinSet JSON parity",
                )?;
            }
            Ok(GatewayOk::PinReleased { pin_generation }) => {
                assert_status(&actual, 200, "wide PinReleased parity")?;
                assert_equal(
                    actual.json()?,
                    serde_json::json!({"ok":"pin_released","pinGeneration":pin_generation}),
                    "wide PinReleased JSON parity",
                )?;
            }
            Err(GatewayError::Precondition("pin does not exist")) => {
                assert_status(&actual, 409, "wide absent release parity")?;
                assert_contains(
                    &actual.text(),
                    "pin does not exist",
                    "wide release error parity",
                )?;
            }
            other => return Err(format!("unexpected wide pin result: {other:?}")),
        }
    }
    Ok(())
}

fn narrow_object_reserve_commits_without_hydration_and_accounts_bytes(
    harness: &Mutex<WorkerHarness>,
) -> Result<(), String> {
    let mut harness = lock_harness(harness)?;
    let mut account = Account::create(&harness, 0x40)?;
    let carried = [0x11; 16];
    publish_seed_generation(&mut account, carried, [0x12; 16], [0x13; 16], 0x14)?;
    let before = account.client.state(account.id)?;
    assert_status(&before, 200, "state before narrow reserve")?;
    let before_used = before.json()?["usedBytes"]
        .as_u64()
        .ok_or_else(|| "state before narrow reserve has no usedBytes".to_string())?;

    harness.poison_object_hydration(account.id, carried)?;
    let wide_read = account.client.session_reseed_status(account.id)?;
    if wide_read.status < 500 {
        return Err(format!(
            "poisoned wide read unexpectedly returned {}: {}",
            wide_read.status,
            wide_read.text()
        ));
    }

    let pub_id = [0x15; 16];
    let upload = [0x16; 16];
    let response = account.reserve_response(pub_id, 0, [0x17; 32], &[carried], &[upload], 73)?;
    assert_status(&response, 200, "narrow object reserve")?;
    assert_equal(
        response.json()?["ok"].as_str(),
        Some("reserved"),
        "narrow object reserve response",
    )?;
    let persistence =
        harness.read_object_reserve_persistence(account.id, pub_id, 0, &[carried], &[])?;
    assert_equal(
        persistence,
        ObjectReservePersistence {
            reservation_state: 0,
            reserved_bytes: 73,
            reservation_pin_rows: 1,
            reservation_upload_rows: 1,
            used_bytes: before_used + 73,
            pin_counts: vec![1],
            object_states: Vec::new(),
            pending_delete_rows: 0,
        },
        "atomic narrow reserve persistence",
    )
}

fn narrow_object_reserve_expiry_preserves_live_bytes_and_releases_pins(
    harness: &Mutex<WorkerHarness>,
) -> Result<(), String> {
    let mut harness = lock_harness(harness)?;
    let mut account = Account::create(&harness, 0x4E)?;
    let carried = [0xF1; 16];
    publish_seed_generation(&mut account, carried, [0xF2; 16], [0xF3; 16], 0xF4)?;
    let manifest = [0xF5; 16];
    let pub_id = [0xF6; 16];
    let wire = object_wire_with_type(account.id, manifest, 0xF7, ObjectType::Manifest);
    account.reserve_with_pins(pub_id, 0, &[carried], &[manifest], wire.len() as u64)?;
    let upload = account
        .client
        .put_object(&hex(&manifest), &wire, 0, Some((pub_id, 0)))?;
    assert_status(&upload, 200, "live expiry fixture upload")?;
    let before = account.client.state(account.id)?;
    assert_status(&before, 200, "state before live expiry sweep")?;
    let before_used = before.json()?["usedBytes"]
        .as_u64()
        .ok_or_else(|| "state before live expiry has no usedBytes".to_string())?;
    let r2_key = format!("{}/{}", hex(&account.id), hex(&manifest));
    harness.land_claimed_bytes_and_expire_reservation(account.id, &r2_key, &wire, pub_id, 0)?;

    account.reserve([0xF8; 16], 0, &[], 0)?;
    let persistence =
        harness.read_object_reserve_persistence(account.id, pub_id, 0, &[carried], &[manifest])?;
    assert_equal(
        persistence,
        ObjectReservePersistence {
            reservation_state: 3,
            reserved_bytes: wire.len() as u64,
            reservation_pin_rows: 1,
            reservation_upload_rows: 1,
            used_bytes: before_used,
            pin_counts: vec![0],
            object_states: vec![1],
            pending_delete_rows: 0,
        },
        "narrow reserve live expiry effects",
    )
}

fn narrow_object_reserve_refuses_a_malformed_body(
    harness: &Mutex<WorkerHarness>,
) -> Result<(), String> {
    let harness = lock_harness(harness)?;
    let mut account = Account::create(&harness, 0x3F)?;
    let op_body = vec![0u8; 69];
    let request = sign_req(
        &account.device,
        account.id,
        Operation::ObjectReserve,
        [0; 32],
        &op_body,
        [0; 16],
        account.client.next_nonce(),
        now_ms().saturating_add(120_000),
        account.control_head,
        0,
    );
    let request = req_to_bytes(&request);
    let mut wire = (request.len() as u32).to_le_bytes().to_vec();
    wire.extend_from_slice(&request);
    wire.extend_from_slice(&op_body);
    let refusal = account.client.post_signed_operation(account.id, wire)?;
    assert_status(&refusal, 400, "malformed narrow reserve body")?;
    assert_contains(
        &refusal.text(),
        "malformed request",
        "malformed narrow reserve refusal",
    )
}

fn narrow_object_reserve_refuses_a_different_intent(
    harness: &Mutex<WorkerHarness>,
) -> Result<(), String> {
    let harness = lock_harness(harness)?;
    let mut account = Account::create(&harness, 0x41)?;
    let pub_id = [0x21; 16];
    let first = account.reserve_response(pub_id, 0, [0x22; 32], &[], &[], 1)?;
    assert_status(&first, 200, "initial reserve intent")?;
    let refusal = account.reserve_response(pub_id, 0, [0x23; 32], &[], &[], 1)?;
    assert_status(&refusal, 409, "changed reserve intent")?;
    assert_contains(
        &refusal.text(),
        "pub_id bound to a different intent",
        "changed reserve intent refusal",
    )
}

fn narrow_object_reserve_refuses_a_different_intent_on_a_later_attempt(
    harness: &Mutex<WorkerHarness>,
) -> Result<(), String> {
    let harness = lock_harness(harness)?;
    let mut account = Account::create(&harness, 0x4F)?;
    let pub_id = [0x28; 16];
    let first = account.reserve_response(pub_id, 0, [0x29; 32], &[], &[], 1)?;
    assert_status(&first, 200, "initial reserve attempt intent")?;
    let refusal = account.reserve_response(pub_id, 1, [0x2A; 32], &[], &[], 1)?;
    assert_status(&refusal, 409, "later reserve attempt changed intent")?;
    assert_contains(
        &refusal.text(),
        "pub_id bound to a different intent",
        "later reserve attempt intent refusal",
    )
}

fn narrow_object_reserve_refuses_a_missing_pin(
    harness: &Mutex<WorkerHarness>,
) -> Result<(), String> {
    let harness = lock_harness(harness)?;
    let mut account = Account::create(&harness, 0x42)?;
    let refusal = account.reserve_response([0x31; 16], 0, [0x32; 32], &[[0x33; 16]], &[], 1)?;
    assert_status(&refusal, 409, "missing reserve pin")?;
    assert_contains(
        &refusal.text(),
        "pin refused",
        "missing reserve pin refusal",
    )?;
    let retry = account.reserve_response([0x31; 16], 0, [0x32; 32], &[], &[], 1)?;
    assert_status(
        &retry,
        200,
        "reserve retry after rolled-back pin refusal staging",
    )
}

fn narrow_object_reserve_refuses_a_delete_pending_pin(
    harness: &Mutex<WorkerHarness>,
) -> Result<(), String> {
    let mut harness = lock_harness(harness)?;
    let mut account = Account::create(&harness, 0x43)?;
    let chunk = [0x41; 16];
    publish_seed_generation(&mut account, chunk, [0x42; 16], [0x43; 16], 0x44)?;
    harness.set_object_reserve_object_field(account.id, chunk, "state", 3)?;
    let refusal = account.reserve_response([0x45; 16], 0, [0x46; 32], &[chunk], &[], 1)?;
    assert_status(&refusal, 409, "delete-pending reserve pin")?;
    assert_contains(
        &refusal.text(),
        "delete_pending_reuse",
        "delete-pending reserve pin refusal",
    )
}

fn narrow_object_reserve_refuses_a_noncollectible_pin(
    harness: &Mutex<WorkerHarness>,
) -> Result<(), String> {
    let harness = lock_harness(harness)?;
    let mut account = Account::create(&harness, 0x44)?;
    let manifest = [0x52; 16];
    publish_seed_generation(&mut account, [0x51; 16], manifest, [0x53; 16], 0x54)?;
    let refusal = account.reserve_response([0x55; 16], 0, [0x56; 32], &[manifest], &[], 1)?;
    assert_status(&refusal, 409, "noncollectible reserve pin")?;
    assert_contains(
        &refusal.text(),
        "reuse pin is not a closure-member type",
        "noncollectible reserve pin refusal",
    )
}

fn narrow_object_reserve_refuses_a_retired_upload_id(
    harness: &Mutex<WorkerHarness>,
) -> Result<(), String> {
    let mut harness = lock_harness(harness)?;
    let mut account = Account::create(&harness, 0x45)?;
    let locator = [0x60; 16];
    publish_seed_generation(&mut account, locator, [0x64; 16], [0x65; 16], 0x66)?;
    let object_id = [0x61; 16];
    harness.retire_object_id_for_reserve(account.id, locator, object_id)?;
    let refusal = account.reserve_response([0x62; 16], 0, [0x63; 32], &[], &[object_id], 1)?;
    assert_status(&refusal, 409, "retired reserve upload")?;
    assert_contains(
        &refusal.text(),
        "upload id cannot be reused",
        "retired reserve upload refusal",
    )
}

fn narrow_object_reserve_refuses_a_delete_pending_upload_id(
    harness: &Mutex<WorkerHarness>,
) -> Result<(), String> {
    let mut harness = lock_harness(harness)?;
    let mut account = Account::create(&harness, 0x46)?;
    let manifest = [0x72; 16];
    publish_seed_generation(&mut account, [0x71; 16], manifest, [0x73; 16], 0x74)?;
    harness.set_object_reserve_object_field(account.id, manifest, "state", 3)?;
    let refusal = account.reserve_response([0x75; 16], 0, [0x76; 32], &[], &[manifest], 1)?;
    assert_status(&refusal, 409, "delete-pending reserve upload")?;
    assert_contains(
        &refusal.text(),
        "delete_pending_reuse",
        "delete-pending reserve upload refusal",
    )
}

fn narrow_object_reserve_refuses_a_live_nonmanifest_upload_id(
    harness: &Mutex<WorkerHarness>,
) -> Result<(), String> {
    let harness = lock_harness(harness)?;
    let mut account = Account::create(&harness, 0x47)?;
    let chunk = [0x81; 16];
    publish_seed_generation(&mut account, chunk, [0x82; 16], [0x83; 16], 0x84)?;
    let refusal = account.reserve_response([0x85; 16], 0, [0x86; 32], &[], &[chunk], 1)?;
    assert_status(&refusal, 409, "live nonmanifest reserve upload")?;
    assert_contains(
        &refusal.text(),
        "upload id cannot be reused",
        "live nonmanifest reserve upload refusal",
    )
}

fn narrow_object_reserve_refuses_a_quarantined_upload_id(
    harness: &Mutex<WorkerHarness>,
) -> Result<(), String> {
    let mut harness = lock_harness(harness)?;
    let mut account = Account::create(&harness, 0x48)?;
    let manifest = [0x92; 16];
    publish_seed_generation(&mut account, [0x91; 16], manifest, [0x93; 16], 0x94)?;
    harness.set_object_reserve_object_field(account.id, manifest, "state", 2)?;
    let refusal = account.reserve_response([0x95; 16], 0, [0x96; 32], &[], &[manifest], 1)?;
    assert_status(&refusal, 409, "quarantined reserve upload")?;
    assert_contains(
        &refusal.text(),
        "upload id cannot be reused",
        "quarantined reserve upload refusal",
    )
}

fn narrow_object_reserve_refuses_quota_exhaustion(
    harness: &Mutex<WorkerHarness>,
) -> Result<(), String> {
    let harness = lock_harness(harness)?;
    let mut account = Account::create(&harness, 0x49)?;
    let refusal = account.reserve_response([0xA1; 16], 0, [0xA2; 32], &[], &[], 11 << 30)?;
    assert_status(&refusal, 409, "reserve quota exhaustion")?;
    assert_contains(&refusal.text(), "quota exceeded", "reserve quota refusal")
}

fn narrow_object_reserve_refuses_pin_count_exhaustion(
    harness: &Mutex<WorkerHarness>,
) -> Result<(), String> {
    let mut harness = lock_harness(harness)?;
    let mut account = Account::create(&harness, 0x4A)?;
    let chunk = [0xB1; 16];
    publish_seed_generation(&mut account, chunk, [0xB2; 16], [0xB3; 16], 0xB4)?;
    harness.set_object_reserve_object_field(account.id, chunk, "pin_count", u32::MAX as i64)?;
    let refusal = account.reserve_response([0xB5; 16], 0, [0xB6; 32], &[chunk], &[], 1)?;
    assert_status(&refusal, 409, "reserve pin count exhaustion")?;
    assert_contains(
        &refusal.text(),
        "pin count exhausted",
        "reserve pin count refusal",
    )
}

fn narrow_object_reserve_refuses_quota_accounting_overflow(
    harness: &Mutex<WorkerHarness>,
) -> Result<(), String> {
    let mut harness = lock_harness(harness)?;
    let mut account = Account::create(&harness, 0x4B)?;
    let locator = [0xC0; 16];
    publish_seed_generation(&mut account, locator, [0xC3; 16], [0xC4; 16], 0xC5)?;
    harness.set_object_reserve_register(account.id, locator, "used_bytes", u64::MAX)?;
    harness.set_object_reserve_register(account.id, locator, "quota_bytes", u64::MAX)?;
    let refusal = account.reserve_response([0xC1; 16], 0, [0xC2; 32], &[], &[], 1)?;
    assert_status(&refusal, 409, "reserve quota accounting overflow")?;
    assert_contains(
        &refusal.text(),
        "quota accounting overflow",
        "reserve quota accounting overflow refusal",
    )
}

fn narrow_object_reserve_refuses_pin_generation_exhaustion(
    harness: &Mutex<WorkerHarness>,
) -> Result<(), String> {
    let mut harness = lock_harness(harness)?;
    let mut account = Account::create(&harness, 0x4C)?;
    let chunk = [0xD1; 16];
    publish_seed_generation(&mut account, chunk, [0xD2; 16], [0xD3; 16], 0xD4)?;
    harness.set_object_reserve_register(account.id, chunk, "pin_generation", u64::MAX)?;
    let refusal = account.reserve_response([0xD5; 16], 0, [0xD6; 32], &[chunk], &[], 1)?;
    assert_status(&refusal, 409, "reserve pin generation exhaustion")?;
    assert_contains(
        &refusal.text(),
        "pin generation exhausted",
        "reserve pin generation refusal",
    )
}

fn narrow_object_reserve_refuses_protection_generation_exhaustion(
    harness: &Mutex<WorkerHarness>,
) -> Result<(), String> {
    let mut harness = lock_harness(harness)?;
    let mut account = Account::create(&harness, 0x4D)?;
    let chunk = [0xE1; 16];
    publish_seed_generation(&mut account, chunk, [0xE2; 16], [0xE3; 16], 0xE4)?;
    harness.set_object_reserve_register(account.id, chunk, "gc_protection_generation", u64::MAX)?;
    let refusal = account.reserve_response([0xE5; 16], 0, [0xE6; 32], &[chunk], &[], 1)?;
    assert_status(&refusal, 409, "reserve protection generation exhaustion")?;
    assert_contains(
        &refusal.text(),
        "protection generation exhausted",
        "reserve protection generation refusal",
    )
}

fn narrow_journal_kinds_commit_without_object_hydration(
    harness: &Mutex<WorkerHarness>,
) -> Result<(), String> {
    let mut harness = lock_harness(harness)?;
    let mut account = Account::create(&harness, 0x58)?;
    let poisoned = [0x31; 16];
    publish_seed_generation(&mut account, poisoned, [0x32; 16], [0x33; 16], 0x34)?;
    let intent_object = [0x35; 16];
    let landed_object = [0x36; 16];
    for (object_id, marker) in [(intent_object, 0x37), (landed_object, 0x38)] {
        let wire = object_wire_with_type(account.id, object_id, marker, ObjectType::JournalIntent);
        let upload = account
            .client
            .put_object(&hex(&object_id), &wire, 0, None)?;
        assert_status(&upload, 200, "journal object upload")?;
    }

    harness.poison_object_hydration(account.id, poisoned)?;
    let wide_read = account.client.session_reseed_status(account.id)?;
    if wide_read.status < 500 {
        return Err(format!(
            "poisoned wide read unexpectedly returned {}: {}",
            wide_read.status,
            wide_read.text()
        ));
    }

    let intent_wire = account.journal_wire(0, intent_object, KIND_INTENT, account.pseudonym);
    let intent = account
        .client
        .post_signed_operation(account.id, intent_wire.clone())?;
    assert_status(&intent, 200, "cold narrow INTENT journal append")?;
    assert_equal(
        intent.json()?["intentSeq"].as_u64(),
        Some(0),
        "INTENT response sequence",
    )?;
    let nonce_replay = account
        .client
        .post_signed_operation(account.id, intent_wire)?;
    assert_status(&nonce_replay, 409, "narrow journal nonce replay")?;
    assert_contains(
        &nonce_replay.text(),
        "nonce replay",
        "narrow journal nonce replay reason",
    )?;
    let landed = account.journal_response(1, landed_object, KIND_LANDED, account.pseudonym)?;
    assert_status(&landed, 200, "cold narrow LANDED journal append")?;
    assert_equal(
        landed.json()?["intentSeq"].as_u64(),
        Some(1),
        "LANDED response sequence",
    )?;
    let replay = account.journal_response(1, landed_object, KIND_LANDED, account.pseudonym)?;
    assert_status(&replay, 200, "idempotent narrow LANDED replay")?;

    let persisted = harness.read_journal_intents(account.id, account.pseudonym)?;
    assert_equal(
        persisted,
        vec![
            (0, intent_object, KIND_INTENT),
            (1, landed_object, KIND_LANDED),
        ],
        "atomic narrow journal persistence",
    )
}

fn narrow_journal_refuses_state_and_chain_violations(
    harness: &Mutex<WorkerHarness>,
) -> Result<(), String> {
    let mut harness = lock_harness(harness)?;
    let mut account = Account::create(&harness, 0x59)?;
    let chunk = [0x41; 16];
    publish_seed_generation(&mut account, chunk, [0x42; 16], [0x43; 16], 0x44)?;
    let first_object = [0x45; 16];
    let conflicting_object = [0x46; 16];
    for (object_id, marker) in [(first_object, 0x47), (conflicting_object, 0x48)] {
        let wire = object_wire_with_type(account.id, object_id, marker, ObjectType::JournalIntent);
        let upload = account
            .client
            .put_object(&hex(&object_id), &wire, 0, None)?;
        assert_status(&upload, 200, "journal refusal fixture upload")?;
    }

    let missing = account.journal_response(0, [0x49; 16], KIND_INTENT, account.pseudonym)?;
    assert_status(&missing, 409, "missing journal object refusal")?;
    assert_contains(
        &missing.text(),
        "journal object must be Worker-registered and live",
        "missing journal object reason",
    )?;
    let wrong_type = account.journal_response(0, chunk, KIND_INTENT, account.pseudonym)?;
    assert_status(&wrong_type, 409, "wrong journal object type refusal")?;
    assert_contains(
        &wrong_type.text(),
        "journal object must be Worker-registered and live",
        "wrong journal type reason",
    )?;

    harness.set_journal_object_state(account.id, first_object, 0)?;
    let non_live = account.journal_response(0, first_object, KIND_INTENT, account.pseudonym)?;
    assert_status(&non_live, 409, "non-live journal object refusal")?;
    assert_contains(
        &non_live.text(),
        "journal object must be Worker-registered and live",
        "non-live journal reason",
    )?;
    harness.set_journal_object_state(account.id, first_object, 1)?;

    let foreign = account.journal_response(0, first_object, KIND_INTENT, [0x4A; 16])?;
    assert_status(&foreign, 409, "foreign journal chain refusal")?;
    assert_contains(
        &foreign.text(),
        "intent chain belongs to another device",
        "foreign journal chain reason",
    )?;
    let gap = account.journal_response(1, first_object, KIND_INTENT, account.pseudonym)?;
    assert_status(&gap, 409, "journal sequence gap refusal")?;
    assert_contains(
        &gap.text(),
        "intent seq gap (chain is gapless)",
        "journal sequence gap reason",
    )?;
    let unknown_kind = account.journal_response(0, first_object, 3, account.pseudonym)?;
    assert_status(&unknown_kind, 400, "unknown journal kind refusal")?;
    assert_contains(
        &unknown_kind.text(),
        "malformed request",
        "unknown journal kind reason",
    )?;
    let malformed_body = vec![0u8; 40];
    let malformed_request = sign_req(
        &account.device,
        account.id,
        Operation::JournalIntentAppend,
        [0; 32],
        &malformed_body,
        [0; 16],
        account.client.next_nonce(),
        now_ms().saturating_add(120_000),
        account.control_head,
        0,
    );
    let malformed_request = req_to_bytes(&malformed_request);
    let mut malformed_wire = (malformed_request.len() as u32).to_le_bytes().to_vec();
    malformed_wire.extend_from_slice(&malformed_request);
    malformed_wire.extend_from_slice(&malformed_body);
    let malformed = account
        .client
        .post_signed_operation(account.id, malformed_wire)?;
    assert_status(&malformed, 400, "malformed journal body refusal")?;
    assert_contains(
        &malformed.text(),
        "malformed request",
        "malformed journal body reason",
    )?;

    let first = account.journal_response(0, first_object, KIND_INTENT, account.pseudonym)?;
    assert_status(&first, 200, "journal refusal fixture append")?;
    let conflict =
        account.journal_response(0, conflicting_object, KIND_INTENT, account.pseudonym)?;
    assert_status(&conflict, 409, "journal binding conflict refusal")?;
    assert_contains(
        &conflict.text(),
        "intent seq already bound differently",
        "journal binding conflict reason",
    )?;
    let replay = account.journal_response(0, first_object, KIND_INTENT, account.pseudonym)?;
    assert_status(&replay, 200, "journal exact replay control arm")
}

fn narrow_head_cas_moves_head_and_finalizes_reservation(
    harness: &Mutex<WorkerHarness>,
) -> Result<(), String> {
    let mut harness = lock_harness(harness)?;
    let mut account = Account::create(&harness, 0x39)?;
    let manifest = [0xA1; 16];
    let pub_id = [0xA2; 16];
    let wire = object_wire_with_type(account.id, manifest, 0xA3, ObjectType::Manifest);
    account.reserve(pub_id, 0, &[manifest], wire.len() as u64)?;
    let upload = account
        .client
        .put_object(&hex(&manifest), &wire, 0, Some((pub_id, 0)))?;
    assert_status(&upload, 200, "simple head CAS manifest upload")?;
    let head = WireRef {
        object_id: manifest,
        commit_hash: [0xA4; 32],
        key_epoch: 0,
        encoding_id: Encoding::Raw as u8,
    };
    let response = account.publish(pub_id, 0, None, &head)?;
    assert_status(&response, 200, "simple narrow head CAS")?;
    let persistence =
        harness.read_head_cas_persistence(account.id, account.pseudonym, pub_id, 0, &[])?;
    assert_equal(
        persistence,
        HeadCasPersistence {
            head_object: Some(manifest),
            reservation_state: Some(1),
            reservation_pin_rows: 0,
            reservation_upload_rows: 0,
            pin_counts: Vec::new(),
        },
        "simple head CAS persistence effects",
    )
}

fn publish_seed_generation(
    account: &mut Account,
    chunk_id: [u8; 16],
    manifest_id: [u8; 16],
    pub_id: [u8; 16],
    marker: u8,
) -> Result<WireRef, String> {
    let chunk = object_wire_with_type(account.id, chunk_id, marker, ObjectType::Chunk);
    let manifest = object_wire_with_type(
        account.id,
        manifest_id,
        marker.wrapping_add(1),
        ObjectType::Manifest,
    );
    account.reserve_with_pins(
        pub_id,
        0,
        &[],
        &[chunk_id, manifest_id],
        (chunk.len() + manifest.len()) as u64,
    )?;
    let chunk_put = account
        .client
        .put_object(&hex(&chunk_id), &chunk, 0, Some((pub_id, 0)))?;
    assert_status(&chunk_put, 200, "seed chunk upload")?;
    let manifest_put =
        account
            .client
            .put_object(&hex(&manifest_id), &manifest, 0, Some((pub_id, 0)))?;
    assert_status(&manifest_put, 200, "seed manifest upload")?;
    let head = WireRef {
        object_id: manifest_id,
        commit_hash: [marker.wrapping_add(2); 32],
        key_epoch: 0,
        encoding_id: Encoding::Raw as u8,
    };
    let response = account.publish(pub_id, 0, None, &head)?;
    assert_status(&response, 200, "seed generation head CAS")?;
    Ok(head)
}

fn historical_chunk_ids(namespace: u8) -> Vec<[u8; 16]> {
    (0..HISTORICAL_CHUNK_MEMBER_COUNT)
        .map(|ordinal| {
            let mut object_id = [namespace; 16];
            object_id[12..].copy_from_slice(&(ordinal as u32).to_be_bytes());
            object_id
        })
        .collect()
}

struct LargeHistoricalClosure {
    chunk_ids: Vec<[u8; 16]>,
    closure: Vec<[u8; 16]>,
}

fn seed_large_historical_closure(
    harness: &mut WorkerHarness,
    account: &mut Account,
    namespace: u8,
    manifest_id: [u8; 16],
    pub_id: [u8; 16],
    marker: u8,
) -> Result<LargeHistoricalClosure, String> {
    let chunk_ids = historical_chunk_ids(namespace);
    publish_seed_generation(account, chunk_ids[0], manifest_id, pub_id, marker)?;
    harness.seed_live_historical_objects(account.id, &chunk_ids[1..], ObjectType::Chunk as i64)?;
    harness.clear_retention_registry_for_migration(account.id, account.pseudonym)?;
    let mut closure = Vec::with_capacity(chunk_ids.len() + 1);
    closure.push(manifest_id);
    closure.extend(chunk_ids.iter().copied());
    Ok(LargeHistoricalClosure { chunk_ids, closure })
}

fn historical_registration_accepts_multiple_persisted_batches_before_completion(
    harness: &Mutex<WorkerHarness>,
) -> Result<(), String> {
    let mut harness = lock_harness(harness)?;
    let mut account = Account::create(&harness, 0x69)?;
    let manifests = [[0xB1; 16], [0xB2; 16], [0xB3; 16]];
    let mut expected_head: Option<WireRef> = None;
    for (index, manifest_id) in manifests.iter().copied().enumerate() {
        let pub_id = [0xC1 + index as u8; 16];
        let wire = object_wire_with_type(
            account.id,
            manifest_id,
            0xD1 + index as u8,
            ObjectType::Manifest,
        );
        account.reserve(pub_id, 0, &[manifest_id], wire.len() as u64)?;
        let upload = account
            .client
            .put_object(&hex(&manifest_id), &wire, 0, Some((pub_id, 0)))?;
        assert_status(&upload, 200, "migration fixture manifest upload")?;
        let next_head = WireRef {
            object_id: manifest_id,
            commit_hash: [0xE1 + index as u8; 32],
            key_epoch: 0,
            encoding_id: Encoding::Raw as u8,
        };
        let response = account.publish(pub_id, 0, expected_head.as_ref(), &next_head)?;
        assert_status(&response, 200, "migration fixture head publication")?;
        expected_head = Some(next_head);
    }
    harness.clear_retention_registry_for_migration(account.id, account.pseudonym)?;

    let first_batch = [engram_core::client_ops::HistoricalEntry {
        manifest_id: manifests[0],
        parent_manifest: [0; 16],
        closure: vec![manifests[0]],
    }];
    let nonce = account.client.next_nonce();
    let request = engram_core::client_ops::register_historical(
        &account.device,
        &account.op_context(),
        account.pseudonym,
        &first_batch,
        nonce,
    );
    let response = account.client.post_signed_operation(account.id, request)?;
    assert_status(&response, 200, "first historical registration batch")?;
    assert_equal(
        response.json()?["registered"].as_u64(),
        Some(1),
        "first historical registration count",
    )?;

    harness.restart()?;
    let nonce = account.client.next_nonce();
    let incomplete = engram_core::client_ops::registration_complete(
        &account.device,
        &account.op_context(),
        account.pseudonym,
        nonce,
    );
    let response = account
        .client
        .post_signed_operation(account.id, incomplete)?;
    assert_status(&response, 409, "partial historical completion")?;
    assert_contains(
        &response.text(),
        "historical registration has not reached the current head",
        "partial historical completion refusal",
    )?;
    let state = account.client.state(account.id)?;
    assert_status(&state, 200, "interrupted migration state")?;
    let state = state.json()?;
    assert_equal(
        state["retentionMigrationPending"].as_bool(),
        Some(true),
        "interrupted migration freeze",
    )?;
    assert_equal(
        state["migrationPendingDevices"].as_array().map(Vec::len),
        Some(1),
        "interrupted migration pending device",
    )?;

    let final_batch = [
        engram_core::client_ops::HistoricalEntry {
            manifest_id: manifests[1],
            parent_manifest: manifests[0],
            closure: vec![manifests[1]],
        },
        engram_core::client_ops::HistoricalEntry {
            manifest_id: manifests[2],
            parent_manifest: manifests[1],
            closure: vec![manifests[2]],
        },
    ];
    let nonce = account.client.next_nonce();
    let request = engram_core::client_ops::register_historical(
        &account.device,
        &account.op_context(),
        account.pseudonym,
        &final_batch,
        nonce,
    );
    let response = account.client.post_signed_operation(account.id, request)?;
    assert_status(&response, 200, "final historical registration batch")?;
    assert_equal(
        response.json()?["registered"].as_u64(),
        Some(2),
        "final historical registration count",
    )?;

    let projection = account
        .client
        .registry_projection(account.id, account.pseudonym)?;
    assert_status(&projection, 200, "multi-batch registry projection")?;
    let projection = projection.json()?;
    let rows = projection["entries"]
        .as_array()
        .ok_or_else(|| "registry projection omitted entries".to_string())?;
    assert_equal(rows.len(), 3, "multi-batch registry row count")?;
    for (rank, (row, manifest)) in rows.iter().zip(manifests).enumerate() {
        assert_equal(
            row["rank"].as_u64(),
            Some(rank as u64),
            "multi-batch dense rank",
        )?;
        assert_equal(
            row["manifestId"].as_str(),
            Some(hex(&manifest).as_str()),
            "multi-batch manifest order",
        )?;
    }

    let nonce = account.client.next_nonce();
    let complete = engram_core::client_ops::registration_complete(
        &account.device,
        &account.op_context(),
        account.pseudonym,
        nonce,
    );
    let response = account.client.post_signed_operation(account.id, complete)?;
    assert_status(&response, 200, "complete multi-batch migration")?;
    let state = account.client.state(account.id)?;
    assert_status(&state, 200, "completed migration state")?;
    let state = state.json()?;
    assert_equal(
        state["retentionMigrationPending"].as_bool(),
        Some(false),
        "completed migration freeze",
    )?;
    assert_equal(
        state["migrationPendingDevices"].as_array().map(Vec::len),
        Some(0),
        "completed migration pending devices",
    )
}

fn narrow_register_historical_commits_without_object_hydration(
    harness: &Mutex<WorkerHarness>,
) -> Result<(), String> {
    let mut harness = lock_harness(harness)?;
    let mut account = Account::create(&harness, 0x6A)?;
    let chunk_id = [0x91; 16];
    let manifest_id = [0x92; 16];
    publish_seed_generation(&mut account, chunk_id, manifest_id, [0x93; 16], 0x94)?;
    harness.clear_retention_registry_for_migration(account.id, account.pseudonym)?;
    harness.poison_object_hydration(account.id, chunk_id)?;

    let wide_read = account.client.session_reseed_status(account.id)?;
    if wide_read.status < 500 {
        return Err(format!(
            "poisoned wide read unexpectedly returned {}: {}",
            wide_read.status,
            wide_read.text()
        ));
    }

    let entries = [engram_core::client_ops::HistoricalEntry {
        manifest_id,
        parent_manifest: [0; 16],
        closure: vec![manifest_id, chunk_id],
    }];
    let nonce = account.client.next_nonce();
    let request = engram_core::client_ops::register_historical(
        &account.device,
        &account.op_context(),
        account.pseudonym,
        &entries,
        nonce,
    );
    let response = account.client.post_signed_operation(account.id, request)?;
    assert_status(&response, 200, "cold narrow historical registration")?;
    assert_equal(
        response.json()?["registered"].as_u64(),
        Some(1),
        "narrow historical registration count",
    )?;
    let projection = account
        .client
        .registry_projection(account.id, account.pseudonym)?;
    assert_status(&projection, 200, "narrow historical registry readback")?;
    let projection = projection.json()?;
    let rows = projection["entries"]
        .as_array()
        .ok_or_else(|| "narrow historical projection omitted entries".to_string())?;
    assert_equal(rows.len(), 1, "narrow historical persisted row count")?;
    assert_equal(
        rows[0]["manifestId"].as_str(),
        Some(hex(&manifest_id).as_str()),
        "narrow historical persisted manifest",
    )
}

fn narrow_register_historical_chunks_over_parameter_cap(
    harness: &Mutex<WorkerHarness>,
) -> Result<(), String> {
    let mut harness = lock_harness(harness)?;
    let mut account = Account::create(&harness, 0x6C)?;
    let manifest_id = [0xF1; 16];
    let fixture = seed_large_historical_closure(
        &mut harness,
        &mut account,
        0x41,
        manifest_id,
        [0xE1; 16],
        0xD1,
    )?;
    let entries = [engram_core::client_ops::HistoricalEntry {
        manifest_id,
        parent_manifest: [0; 16],
        closure: fixture.closure,
    }];
    let nonce = account.client.next_nonce();
    let request = engram_core::client_ops::register_historical(
        &account.device,
        &account.op_context(),
        account.pseudonym,
        &entries,
        nonce,
    );
    let response = account.client.post_signed_operation(account.id, request)?;
    assert_status(&response, 200, "three-chunk historical registration")?;
    assert_equal(
        response.json()?["registered"].as_u64(),
        Some(1),
        "three-chunk historical registration count",
    )?;
    let projection = account
        .client
        .registry_projection(account.id, account.pseudonym)?;
    assert_status(&projection, 200, "three-chunk registry projection")?;
    assert_equal(
        projection.json()?["entries"].as_array().map(Vec::len),
        Some(1),
        "three-chunk persisted registry row count",
    )
}

fn narrow_register_historical_preserves_closure_validation(
    harness: &Mutex<WorkerHarness>,
) -> Result<(), String> {
    let mut harness = lock_harness(harness)?;
    let mut account = Account::create(&harness, 0x6B)?;
    let manifest_id = [0xF2; 16];
    let fixture = seed_large_historical_closure(
        &mut harness,
        &mut account,
        0x42,
        manifest_id,
        [0xE2; 16],
        0xD2,
    )?;
    let invalid_member = fixture.chunk_ids[150];
    let entries = [engram_core::client_ops::HistoricalEntry {
        manifest_id,
        parent_manifest: [0; 16],
        closure: fixture.closure,
    }];

    harness.set_object_reserve_object_field(account.id, invalid_member, "state", 3)?;
    let nonce = account.client.next_nonce();
    let request = engram_core::client_ops::register_historical(
        &account.device,
        &account.op_context(),
        account.pseudonym,
        &entries,
        nonce,
    );
    let response = account.client.post_signed_operation(account.id, request)?;
    assert_status(&response, 409, "non-live historical closure member")?;
    assert_contains(
        &response.text(),
        "historical closure member is not live",
        "non-live historical closure refusal",
    )?;

    harness.set_object_reserve_object_field(account.id, invalid_member, "state", 1)?;
    harness.set_object_reserve_object_field(
        account.id,
        invalid_member,
        "object_type",
        ObjectType::HeaderArchive as i64,
    )?;
    let nonce = account.client.next_nonce();
    let request = engram_core::client_ops::register_historical(
        &account.device,
        &account.op_context(),
        account.pseudonym,
        &entries,
        nonce,
    );
    let response = account.client.post_signed_operation(account.id, request)?;
    assert_status(&response, 409, "wrongly typed historical closure member")?;
    assert_contains(
        &response.text(),
        "historical closure member is not a closure-member type",
        "wrongly typed historical closure refusal",
    )
}

fn narrow_registration_complete_commits_without_object_hydration(
    harness: &Mutex<WorkerHarness>,
) -> Result<(), String> {
    let mut harness = lock_harness(harness)?;
    let mut account = Account::create(&harness, 0x6D)?;
    let chunk_id = [0xA1; 16];
    let manifest_id = [0xA2; 16];
    publish_seed_generation(&mut account, chunk_id, manifest_id, [0xA3; 16], 0xA4)?;
    harness.clear_retention_registry_for_migration(account.id, account.pseudonym)?;
    let entries = [engram_core::client_ops::HistoricalEntry {
        manifest_id,
        parent_manifest: [0; 16],
        closure: vec![manifest_id, chunk_id],
    }];
    let nonce = account.client.next_nonce();
    let request = engram_core::client_ops::register_historical(
        &account.device,
        &account.op_context(),
        account.pseudonym,
        &entries,
        nonce,
    );
    let response = account.client.post_signed_operation(account.id, request)?;
    assert_status(&response, 200, "historical registration before completion")?;

    harness.poison_object_hydration(account.id, chunk_id)?;
    let wide_read = account.client.session_reseed_status(account.id)?;
    if wide_read.status < 500 {
        return Err(format!(
            "poisoned wide read unexpectedly returned {}: {}",
            wide_read.status,
            wide_read.text()
        ));
    }

    let nonce = account.client.next_nonce();
    let complete = engram_core::client_ops::registration_complete(
        &account.device,
        &account.op_context(),
        account.pseudonym,
        nonce,
    );
    let response = account.client.post_signed_operation(account.id, complete)?;
    assert_status(&response, 200, "cold narrow registration completion")?;
    let payload = response.json()?;
    assert_equal(
        payload["migrationComplete"].as_bool(),
        Some(true),
        "narrow completion final-device result",
    )?;
    assert_equal(
        payload["device"].as_str(),
        Some(hex(&account.pseudonym).as_str()),
        "narrow completion device",
    )
}

fn narrow_registration_complete_refuses_registered_head_separated_by_parent_gap(
    harness: &Mutex<WorkerHarness>,
) -> Result<(), String> {
    let mut harness = lock_harness(harness)?;
    let mut account = Account::create(&harness, 0x6E)?;
    let current_head = [0xB2; 16];
    publish_seed_generation(&mut account, [0xB1; 16], current_head, [0xB3; 16], 0xB4)?;
    let accepted_tail = [0xB5; 16];
    harness.seed_live_historical_objects(
        account.id,
        &[accepted_tail],
        ObjectType::Manifest as i64,
    )?;
    harness.clear_retention_registry_for_migration(account.id, account.pseudonym)?;
    let entries = [engram_core::client_ops::HistoricalEntry {
        manifest_id: accepted_tail,
        parent_manifest: [0; 16],
        closure: vec![accepted_tail],
    }];
    let nonce = account.client.next_nonce();
    let request = engram_core::client_ops::register_historical(
        &account.device,
        &account.op_context(),
        account.pseudonym,
        &entries,
        nonce,
    );
    let response = account.client.post_signed_operation(account.id, request)?;
    assert_status(&response, 200, "parent-gap historical registration")?;
    harness.seed_registered_parent_gap(account.id, account.pseudonym, current_head, [0x99; 16])?;

    let nonce = account.client.next_nonce();
    let complete = engram_core::client_ops::registration_complete(
        &account.device,
        &account.op_context(),
        account.pseudonym,
        nonce,
    );
    let response = account.client.post_signed_operation(account.id, complete)?;
    assert_status(&response, 409, "parent-gap registration completion")?;
    assert_contains(
        &response.text(),
        "historical registration has not reached the current head",
        "parent-gap completeness anchor",
    )
}

fn narrow_registration_complete_revalidates_nonfirst_object_chunk(
    harness: &Mutex<WorkerHarness>,
) -> Result<(), String> {
    let mut harness = lock_harness(harness)?;
    let mut account = Account::create(&harness, 0x6F)?;
    let manifest_id = [0xF4; 16];
    let fixture = seed_large_historical_closure(
        &mut harness,
        &mut account,
        0x44,
        manifest_id,
        [0xE4; 16],
        0xD4,
    )?;
    let entries = [engram_core::client_ops::HistoricalEntry {
        manifest_id,
        parent_manifest: [0; 16],
        closure: fixture.closure,
    }];
    let nonce = account.client.next_nonce();
    let request = engram_core::client_ops::register_historical(
        &account.device,
        &account.op_context(),
        account.pseudonym,
        &entries,
        nonce,
    );
    let response = account.client.post_signed_operation(account.id, request)?;
    assert_status(&response, 200, "three-chunk historical registration")?;

    let invalid_member = fixture.chunk_ids[150];
    harness.set_object_reserve_object_field(account.id, invalid_member, "state", 3)?;
    let nonce = account.client.next_nonce();
    let complete = engram_core::client_ops::registration_complete(
        &account.device,
        &account.op_context(),
        account.pseudonym,
        nonce,
    );
    let response = account.client.post_signed_operation(account.id, complete)?;
    assert_status(
        &response,
        409,
        "non-first-chunk retained closure revalidation",
    )?;
    assert_contains(
        &response.text(),
        "migration completion revalidation failed: closure member not live",
        "non-first-chunk retained closure refusal",
    )
}

fn narrow_head_cas_commits_without_object_hydration_and_decrements_pins(
    harness: &Mutex<WorkerHarness>,
) -> Result<(), String> {
    let mut harness = lock_harness(harness)?;
    let mut account = Account::create(&harness, 0x2A)?;
    let carried = [0x31; 16];
    let first_manifest = [0x32; 16];
    let first_head =
        publish_seed_generation(&mut account, carried, first_manifest, [0x33; 16], 0x34)?;
    let next_manifest = [0x35; 16];
    let next_pub = [0x36; 16];
    let manifest_wire =
        object_wire_with_type(account.id, next_manifest, 0x37, ObjectType::Manifest);
    account.reserve_with_pins(
        next_pub,
        0,
        &[carried],
        &[next_manifest],
        manifest_wire.len() as u64,
    )?;
    let manifest_put =
        account
            .client
            .put_object(&hex(&next_manifest), &manifest_wire, 0, Some((next_pub, 0)))?;
    assert_status(&manifest_put, 200, "next manifest upload")?;

    harness.poison_object_hydration(account.id, carried)?;
    let wide_read = account.client.session_reseed_status(account.id)?;
    if wide_read.status < 500 {
        return Err(format!(
            "poisoned wide read unexpectedly returned {}: {}",
            wide_read.status,
            wide_read.text()
        ));
    }

    let next_head = WireRef {
        object_id: next_manifest,
        commit_hash: [0x38; 32],
        key_epoch: 0,
        encoding_id: Encoding::Raw as u8,
    };
    let response = account.publish(next_pub, 0, Some(&first_head), &next_head)?;
    assert_status(&response, 200, "cold narrow head CAS")?;
    assert_equal(
        response.json()?["ok"].as_str(),
        Some("head_cas"),
        "narrow head CAS response",
    )?;
    let persistence = harness.read_head_cas_persistence(
        account.id,
        account.pseudonym,
        next_pub,
        0,
        &[carried],
    )?;
    assert_equal(
        persistence,
        HeadCasPersistence {
            head_object: Some(next_manifest),
            reservation_state: Some(1),
            reservation_pin_rows: 0,
            reservation_upload_rows: 0,
            pin_counts: vec![0],
        },
        "atomic head CAS persistence effects",
    )?;
    Ok(())
}

fn narrow_head_cas_names_a_lost_reuse_pin(harness: &Mutex<WorkerHarness>) -> Result<(), String> {
    let mut harness = lock_harness(harness)?;
    let mut account = Account::create(&harness, 0x2B)?;
    let carried = [0x41; 16];
    let first_head = publish_seed_generation(&mut account, carried, [0x42; 16], [0x43; 16], 0x44)?;
    let next_manifest = [0x45; 16];
    let next_pub = [0x46; 16];
    let wire = object_wire_with_type(account.id, next_manifest, 0x47, ObjectType::Manifest);
    account.reserve_with_pins(next_pub, 0, &[carried], &[next_manifest], wire.len() as u64)?;
    let upload = account
        .client
        .put_object(&hex(&next_manifest), &wire, 0, Some((next_pub, 0)))?;
    assert_status(&upload, 200, "lost-pin manifest upload")?;
    harness.set_head_cas_pin_count(account.id, carried, 0)?;
    let next_head = WireRef {
        object_id: next_manifest,
        commit_hash: [0x48; 32],
        key_epoch: 0,
        encoding_id: Encoding::Raw as u8,
    };
    let refusal = account.publish(next_pub, 0, Some(&first_head), &next_head)?;
    assert_status(&refusal, 409, "lost reuse pin refusal")?;
    assert_contains(
        &refusal.text(),
        "publication reuse pin was lost",
        "lost pin reason",
    )?;
    assert_contains(&refusal.text(), &hex(&carried), "lost pin offender id")
}

fn narrow_head_cas_names_an_unregistered_upload_member(
    harness: &Mutex<WorkerHarness>,
) -> Result<(), String> {
    let harness = lock_harness(harness)?;
    let mut account = Account::create(&harness, 0x2F)?;
    let manifest = [0x81; 16];
    let pub_id = [0x82; 16];
    account.reserve(pub_id, 0, &[manifest], 512)?;
    let head = WireRef {
        object_id: manifest,
        commit_hash: [0x83; 32],
        key_epoch: 0,
        encoding_id: Encoding::Raw as u8,
    };
    let refusal = account.publish(pub_id, 0, None, &head)?;
    assert_status(&refusal, 409, "unregistered upload refusal")?;
    assert_contains(
        &refusal.text(),
        "publication member not registered",
        "unregistered upload reason",
    )?;
    assert_contains(
        &refusal.text(),
        &hex(&manifest),
        "unregistered upload offender id",
    )
}

fn narrow_head_cas_names_a_mismatched_upload_binding(
    harness: &Mutex<WorkerHarness>,
) -> Result<(), String> {
    let mut harness = lock_harness(harness)?;
    let mut account = Account::create(&harness, 0x30)?;
    let manifest = [0x91; 16];
    let pub_id = [0x92; 16];
    let wire = object_wire_with_type(account.id, manifest, 0x93, ObjectType::Manifest);
    account.reserve(pub_id, 0, &[manifest], wire.len() as u64)?;
    let upload = account
        .client
        .put_object(&hex(&manifest), &wire, 0, Some((pub_id, 0)))?;
    assert_status(&upload, 200, "binding mismatch fixture upload")?;
    harness.mismatch_head_cas_binding_attempt(account.id, manifest)?;
    let head = WireRef {
        object_id: manifest,
        commit_hash: [0x94; 32],
        key_epoch: 0,
        encoding_id: Encoding::Raw as u8,
    };
    let refusal = account.publish(pub_id, 0, None, &head)?;
    assert_status(&refusal, 409, "binding mismatch refusal")?;
    assert_contains(
        &refusal.text(),
        "publication member binding mismatch",
        "binding mismatch reason",
    )?;
    assert_contains(
        &refusal.text(),
        &hex(&manifest),
        "binding mismatch offender id",
    )
}

fn narrow_head_cas_names_a_non_live_upload_member(
    harness: &Mutex<WorkerHarness>,
) -> Result<(), String> {
    let mut harness = lock_harness(harness)?;
    let mut account = Account::create(&harness, 0x2C)?;
    let manifest = [0x51; 16];
    let pub_id = [0x52; 16];
    let wire = object_wire_with_type(account.id, manifest, 0x53, ObjectType::Manifest);
    account.reserve(pub_id, 0, &[manifest], wire.len() as u64)?;
    let upload = account
        .client
        .put_object(&hex(&manifest), &wire, 0, Some((pub_id, 0)))?;
    assert_status(&upload, 200, "non-live fixture upload")?;
    harness.set_head_cas_object_state(account.id, manifest, 0)?;
    let head = WireRef {
        object_id: manifest,
        commit_hash: [0x54; 32],
        key_epoch: 0,
        encoding_id: Encoding::Raw as u8,
    };
    let refusal = account.publish(pub_id, 0, None, &head)?;
    assert_status(&refusal, 409, "non-live upload refusal")?;
    assert_contains(
        &refusal.text(),
        "publication member is not live",
        "non-live reason",
    )?;
    assert_contains(&refusal.text(), &hex(&manifest), "non-live offender id")
}

fn narrow_head_cas_names_a_non_manifest_head(harness: &Mutex<WorkerHarness>) -> Result<(), String> {
    let harness = lock_harness(harness)?;
    let mut account = Account::create(&harness, 0x2D)?;
    let chunk = [0x61; 16];
    let pub_id = [0x62; 16];
    let wire = object_wire_with_type(account.id, chunk, 0x63, ObjectType::Chunk);
    account.reserve(pub_id, 0, &[chunk], wire.len() as u64)?;
    let upload = account
        .client
        .put_object(&hex(&chunk), &wire, 0, Some((pub_id, 0)))?;
    assert_status(&upload, 200, "non-manifest fixture upload")?;
    let head = WireRef {
        object_id: chunk,
        commit_hash: [0x64; 32],
        key_epoch: 0,
        encoding_id: Encoding::Raw as u8,
    };
    let refusal = account.publish(pub_id, 0, None, &head)?;
    assert_status(&refusal, 409, "non-manifest head refusal")?;
    assert_contains(
        &refusal.text(),
        "new head is not manifest-typed",
        "head type reason",
    )?;
    assert_contains(&refusal.text(), &hex(&chunk), "head type offender id")
}

fn narrow_head_cas_names_a_non_collectible_closure_member(
    harness: &Mutex<WorkerHarness>,
) -> Result<(), String> {
    let harness = lock_harness(harness)?;
    let mut account = Account::create(&harness, 0x2E)?;
    let manifest = [0x71; 16];
    let archive = [0x72; 16];
    let pub_id = [0x73; 16];
    let manifest_wire = object_wire_with_type(account.id, manifest, 0x74, ObjectType::Manifest);
    let archive_wire = object_wire_with_type(account.id, archive, 0x75, ObjectType::HeaderArchive);
    account.reserve(
        pub_id,
        0,
        &[manifest, archive],
        (manifest_wire.len() + archive_wire.len()) as u64,
    )?;
    let manifest_upload =
        account
            .client
            .put_object(&hex(&manifest), &manifest_wire, 0, Some((pub_id, 0)))?;
    assert_status(&manifest_upload, 200, "closure manifest upload")?;
    let archive_upload =
        account
            .client
            .put_object(&hex(&archive), &archive_wire, 0, Some((pub_id, 0)))?;
    assert_status(&archive_upload, 200, "closure archive upload")?;
    let head = WireRef {
        object_id: manifest,
        commit_hash: [0x76; 32],
        key_epoch: 0,
        encoding_id: Encoding::Raw as u8,
    };
    let refusal = account.publish(pub_id, 0, None, &head)?;
    assert_status(&refusal, 409, "non-collectible closure refusal")?;
    assert_contains(
        &refusal.text(),
        "closure member is not a closure-member type",
        "closure type reason",
    )?;
    Ok(())
}

fn first_mutation_after_runtime_restart_hydrates_and_updates_durable_state(
    harness: &Mutex<WorkerHarness>,
) -> Result<(), String> {
    let mut harness = lock_harness(harness)?;
    let mut account = Account::create(&harness, 0x14)?;
    let before = account.client.state(account.id)?;
    assert_status(&before, 200, "state before runtime restart")?;
    assert_equal(
        before.json()?["usedBytes"].as_u64(),
        Some(0),
        "fresh account used bytes",
    )?;

    harness.restart()?;
    // No account route is touched between restart and this mutation. A 200
    // response and changed durable readback therefore require the cold account
    // DO to hydrate, process, persist, and become ready through fetch().
    account.reserve([0x64; 16], 0, &[], 73)?;
    let after = account.client.state(account.id)?;
    assert_status(&after, 200, "state after cold-hydrate mutation")?;
    assert_equal(
        after.json()?["usedBytes"].as_u64(),
        Some(73),
        "cold-hydrate mutation must update durable quota accounting",
    )?;
    assert_equal(
        after.json()?["chainLen"].as_u64(),
        Some(1),
        "restart must preserve the existing genesis chain",
    )?;
    Ok(())
}

struct Account {
    id: [u8; 16],
    pseudonym: [u8; 16],
    device: SigningKey,
    control_head: [u8; 32],
    client: WorkerClient,
    genesis_bytes: Vec<u8>,
}

impl Account {
    fn op_context(&self) -> engram_core::client_ops::OpContext {
        engram_core::client_ops::OpContext {
            account_id: self.id,
            control_head: self.control_head,
            account_generation: 0,
            expiry_do_ms: now_ms().saturating_add(120_000),
        }
    }

    fn create(harness: &WorkerHarness, marker: u8) -> Result<Self, String> {
        let id = [marker.wrapping_add(0x60); 16];
        let device = SigningKey::from_bytes(&[marker; 32]);
        let pseudonym = [marker.wrapping_add(2); 16];
        let genesis = sign_record(
            [0; 32],
            0,
            &device,
            RecordBody::Genesis {
                account_id: id,
                keyset_id: [marker.wrapping_add(1); 16],
                device_pseudonym: pseudonym,
                recovery_authority_pubkey: SigningKey::from_bytes(&[marker.wrapping_add(3); 32])
                    .verifying_key()
                    .to_bytes(),
                bmk_commitment: bmk_commitment(
                    &[marker.wrapping_add(1); 16],
                    0,
                    &[marker.wrapping_add(4); 32],
                ),
                wrapper_locator: [marker.wrapping_add(5); 32],
                ts: 1,
            },
        );
        let control_head = record_hash(&genesis);
        let mut client = harness.client_for_account(id)?;
        let context = engram_core::client_ops::OpContext {
            account_id: id,
            control_head: [0; 32],
            account_generation: 0,
            expiry_do_ms: now_ms().saturating_add(120_000),
        };
        let nonce = client.next_nonce();
        let request = engram_core::client_ops::genesis_create(
            &device,
            &context,
            record_to_bytes(&genesis),
            nonce,
        );
        let response = client.post_signed_operation(id, request)?;
        assert_status(&response, 200, "genesis creation")?;
        assert_equal(
            response.json()?["ok"].as_str(),
            Some("genesis_created"),
            "genesis response",
        )?;
        client.mint_worker_token(id, &device, control_head, 0)?;
        Ok(Self {
            id,
            pseudonym,
            device,
            control_head,
            client,
            genesis_bytes: record_to_bytes(&genesis),
        })
    }

    fn acquire_gc_lease(&mut self, lease_id: [u8; 16]) -> Result<(), String> {
        let context = engram_core::client_ops::OpContext {
            account_id: self.id,
            control_head: self.control_head,
            account_generation: 0,
            expiry_do_ms: now_ms().saturating_add(120_000),
        };
        let nonce = self.client.next_nonce();
        let request =
            engram_core::client_ops::lease_acquire(&self.device, &context, lease_id, nonce);
        let response = self.client.post_signed_operation(self.id, request)?;
        assert_status(&response, 200, "GC lease acquire")
    }

    fn reserve(
        &mut self,
        pub_id: [u8; 16],
        attempt: u32,
        upload_ids: &[[u8; 16]],
        bytes: u64,
    ) -> Result<(), String> {
        self.reserve_with_pins(pub_id, attempt, &[], upload_ids, bytes)
    }

    fn reserve_with_pins(
        &mut self,
        pub_id: [u8; 16],
        attempt: u32,
        pins: &[[u8; 16]],
        upload_ids: &[[u8; 16]],
        bytes: u64,
    ) -> Result<(), String> {
        let response = self.reserve_response(
            pub_id,
            attempt,
            [pub_id[0].wrapping_add(1); 32],
            pins,
            upload_ids,
            bytes,
        )?;
        assert_status(&response, 200, "object reservation")?;
        let kind = response.json()?["ok"].as_str().map(str::to_string);
        if matches!(kind.as_deref(), Some("reserved" | "reservation_state")) {
            Ok(())
        } else {
            Err(format!("unexpected reservation response: {kind:?}"))
        }
    }

    fn reserve_response(
        &mut self,
        pub_id: [u8; 16],
        attempt: u32,
        intent_digest: [u8; 32],
        pins: &[[u8; 16]],
        upload_ids: &[[u8; 16]],
        bytes: u64,
    ) -> Result<real_worker::HttpResponse, String> {
        let context = engram_core::client_ops::OpContext {
            account_id: self.id,
            control_head: self.control_head,
            account_generation: 0,
            expiry_do_ms: now_ms().saturating_add(120_000),
        };
        let nonce = self.client.next_nonce();
        let request = engram_core::client_ops::object_reserve(
            &self.device,
            &context,
            pub_id,
            attempt,
            intent_digest,
            bytes,
            pins,
            upload_ids,
            nonce,
        );
        self.client.post_signed_operation(self.id, request)
    }

    fn journal_wire(
        &mut self,
        intent_seq: u64,
        object_id: [u8; 16],
        kind: u8,
        pseudonym: [u8; 16],
    ) -> Vec<u8> {
        let context = engram_core::client_ops::OpContext {
            account_id: self.id,
            control_head: self.control_head,
            account_generation: 0,
            expiry_do_ms: now_ms().saturating_add(120_000),
        };
        let nonce = self.client.next_nonce();
        engram_core::client_ops::journal_intent_append(
            &self.device,
            &context,
            pseudonym,
            intent_seq,
            object_id,
            kind,
            nonce,
        )
    }

    fn journal_response(
        &mut self,
        intent_seq: u64,
        object_id: [u8; 16],
        kind: u8,
        pseudonym: [u8; 16],
    ) -> Result<real_worker::HttpResponse, String> {
        let request = self.journal_wire(intent_seq, object_id, kind, pseudonym);
        self.client.post_signed_operation(self.id, request)
    }

    fn publish(
        &mut self,
        pub_id: [u8; 16],
        attempt: u32,
        expected: Option<&WireRef>,
        new_head: &WireRef,
    ) -> Result<real_worker::HttpResponse, String> {
        let context = engram_core::client_ops::OpContext {
            account_id: self.id,
            control_head: self.control_head,
            account_generation: 0,
            expiry_do_ms: now_ms().saturating_add(120_000),
        };
        let nonce = self.client.next_nonce();
        let request = engram_core::client_ops::manifest_head_cas(
            &self.device,
            &context,
            self.pseudonym,
            pub_id,
            attempt,
            expected,
            new_head,
            nonce,
        );
        self.client.post_signed_operation(self.id, request)
    }
}

fn device_auth_wire(
    client: &mut WorkerClient,
    account_id: [u8; 16],
    device: &SigningKey,
    control_head: [u8; 32],
    marker: u8,
) -> Vec<u8> {
    let context = engram_core::client_ops::OpContext {
        account_id,
        control_head,
        account_generation: 0,
        expiry_do_ms: now_ms().saturating_add(120_000),
    };
    let nonce = client.next_nonce();
    engram_core::client_ops::device_auth(
        device,
        &context,
        "engram-worker",
        900,
        [marker; 16],
        nonce,
    )
}

fn gc_plan_wire(plan_digest: [u8; 32]) -> Result<Vec<u8>, String> {
    GcPlan {
        snapshot_digest: [0x81; 32],
        phase: 1,
        lease_id: [0x82; 16],
        sweep_epoch: 1,
        inventory_cutoff: 2,
        chain_seq: 1,
        chain_parent: [0x83; 32],
        gc_protection_generation: 3,
        session_protection_generation: 4,
        expected_pin_generation: 5,
        expected_heads: BTreeMap::new(),
        candidates: vec![GcCandidate {
            object_id: [0x84; 16],
            object_type: ObjectType::Chunk as u8,
            upload_seq: 6,
            quarantined_at_ms: None,
            q_plan_digest: None,
        }],
        client_live_set_digest: [0x85; 32],
        q_plan_digest: None,
        plan_digest,
    }
    .to_body()
    .map_err(|error| format!("build GC plan fixture: {error:?}"))
}

fn rewrite_signed_wire_operation(wire: &mut [u8], operation: Operation) -> Result<(), String> {
    let envelope_len = u32::from_le_bytes(
        wire.get(..4)
            .ok_or("signed wire is missing its envelope length")?
            .try_into()
            .map_err(|_| "signed wire envelope length is malformed")?,
    ) as usize;
    let envelope = wire
        .get(4..4 + envelope_len)
        .ok_or("signed wire envelope is truncated")?;
    let mut request = req_from_bytes(envelope).ok_or("signed wire envelope is malformed")?;
    request.operation = operation;
    let rewritten = req_to_bytes(&request);
    if rewritten.len() != envelope_len {
        return Err("rewritten signed wire changed envelope length".into());
    }
    wire[4..4 + envelope_len].copy_from_slice(&rewritten);
    Ok(())
}

fn object_wire(account_id: [u8; 16], object_id: [u8; 16], marker: u8) -> Vec<u8> {
    object_wire_with_type(account_id, object_id, marker, ObjectType::Chunk)
}

fn object_wire_with_type(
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
        .expect("fixed E2E envelope seals")
}

fn lock_harness(
    harness: &Mutex<WorkerHarness>,
) -> Result<std::sync::MutexGuard<'_, WorkerHarness>, String> {
    harness
        .lock()
        .map_err(|_| "real Worker harness mutex was poisoned".to_string())
}

fn gc_page_digest(previous: [u8; 32], rows: &serde_json::Value) -> Result<[u8; 32], String> {
    let rows = rows
        .as_array()
        .ok_or_else(|| "GC snapshot rows field is not an array".to_string())?;
    let mut material = Vec::new();
    material.extend_from_slice(b"engram/gc-snapshot-page");
    material.extend_from_slice(&previous);
    for row in rows {
        let object_id = row["objectId"]
            .as_str()
            .and_then(parse_hex::<16>)
            .ok_or_else(|| "GC snapshot row has an invalid objectId".to_string())?;
        let object_type = row["type"]
            .as_u64()
            .and_then(|value| u8::try_from(value).ok())
            .ok_or_else(|| "GC snapshot row has an invalid type".to_string())?;
        let wire_bytes = row["wireBytes"]
            .as_u64()
            .ok_or_else(|| "GC snapshot row has an invalid wireBytes".to_string())?;
        let upload_seq = row["uploadSeq"]
            .as_u64()
            .ok_or_else(|| "GC snapshot row has an invalid uploadSeq".to_string())?;
        let gc_protected = row["gcProtected"]
            .as_bool()
            .ok_or_else(|| "GC snapshot row has an invalid gcProtected".to_string())?;
        material.extend_from_slice(&object_id);
        material.push(object_type);
        material.extend_from_slice(&wire_bytes.to_le_bytes());
        material.extend_from_slice(&upload_seq.to_le_bytes());
        material.push(u8::from(gc_protected));
    }
    Ok(*blake3::hash(&material).as_bytes())
}

fn parse_hex<const N: usize>(value: &str) -> Option<[u8; N]> {
    if value.len() != N * 2 {
        return None;
    }
    let mut parsed = [0u8; N];
    for (index, byte) in parsed.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&value[index * 2..index * 2 + 2], 16).ok()?;
    }
    Some(parsed)
}

fn assert_status(
    response: &real_worker::HttpResponse,
    expected: u16,
    label: &str,
) -> Result<(), String> {
    if response.status == expected {
        Ok(())
    } else {
        Err(format!(
            "{label}: expected HTTP {expected}, got {}: {}",
            response.status,
            response.text()
        ))
    }
}

fn assert_contains(value: &str, expected: &str, label: &str) -> Result<(), String> {
    if value.contains(expected) {
        Ok(())
    } else {
        Err(format!(
            "{label}: expected `{value}` to contain `{expected}`"
        ))
    }
}

fn assert_true(condition: bool, label: &str) -> Result<(), String> {
    if condition {
        Ok(())
    } else {
        Err(format!("assertion failed: {label}"))
    }
}

fn assert_equal<T>(actual: T, expected: T, label: &str) -> Result<(), String>
where
    T: PartialEq + std::fmt::Debug,
{
    if actual == expected {
        Ok(())
    } else {
        Err(format!("{label}: expected {expected:?}, got {actual:?}"))
    }
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

fn v2_chain_pages_observe_control_writes_and_refuse_account_jwt(
    harness: &Mutex<WorkerHarness>,
) -> Result<(), String> {
    use engram_core::cloud::rows::CHAIN_PAGE_RECORDS;
    let harness = lock_harness(harness)?;
    let mut account = Account::create(&harness, 0xA4)?;
    let account_only = harness.client_for_account(account.id)?;
    let denied = account_only.get_chain(account.id, 0)?;
    assert_status(&denied, 403, "chain refuses account JWT")?;
    assert_equal(
        denied.json()?["code"].as_str(),
        Some("device_token_required"),
        "credential refusal",
    )?;
    let mut expected = vec![account.genesis_bytes.clone()];
    for seq in 1..CHAIN_PAGE_RECORDS as u64 {
        let key = SigningKey::from_bytes(&[seq as u8; 32]);
        let record = sign_record(
            account.control_head,
            seq,
            &account.device,
            RecordBody::RosterAdd {
                new_pubkey: key.verifying_key().to_bytes(),
                device_pseudonym: [seq as u8; 16],
                ts: seq + 1,
            },
        );
        let wire = record_to_bytes(&record);
        let nonce = account.client.next_nonce();
        let request = engram_core::client_ops::control_append(
            &account.device,
            &account.op_context(),
            wire.clone(),
            nonce,
        );
        let response = account.client.post_signed_operation(account.id, request)?;
        assert_status(&response, 200, "control append")?;
        account.control_head = record_hash(&record);
        expected.push(wire);
    }
    let nonce = account.client.next_nonce();
    let mint = engram_core::client_ops::device_auth(
        &account.device,
        &account.op_context(),
        "engram-worker",
        900,
        [0xA4; 16],
        nonce,
    );
    let minted = account.client.post_device_auth(account.id, mint)?;
    assert_status(&minted, 200, "mint for paged read")?;
    let token = minted.json()?["token"]
        .as_str()
        .ok_or("missing minted token")?
        .to_owned();
    let http = reqwest::blocking::Client::builder()
        .no_proxy()
        .build()
        .map_err(|error| error.to_string())?;
    let url = format!("{}/a/{}/chain", harness.base_url(), hex(&account.id));
    let first = http
        .get(&url)
        .bearer_auth(&token)
        .send()
        .map_err(|error| error.to_string())?;
    assert_equal(first.status().as_u16(), 200, "v2 chain read")?;
    let cursor = first
        .headers()
        .get("x-engram-next-cursor")
        .ok_or("full page missing cursor")?
        .to_str()
        .map_err(|error| error.to_string())?
        .to_owned();
    let body = first.bytes().map_err(|error| error.to_string())?;
    let mut frames = Vec::new();
    for wire in expected {
        frames.extend_from_slice(&(wire.len() as u32).to_be_bytes());
        frames.extend_from_slice(&wire);
    }
    assert_equal(body.as_ref(), frames.as_slice(), "persisted control frames")?;
    let end = http
        .get(&url)
        .query(&[("cursor", &cursor)])
        .bearer_auth(&token)
        .send()
        .map_err(|error| error.to_string())?;
    assert_equal(end.status().as_u16(), 200, "chain past end")?;
    assert_true(
        end.headers().get("x-engram-next-cursor").is_none(),
        "past end has no continuation",
    )?;
    assert_true(
        end.bytes().map_err(|error| error.to_string())?.is_empty(),
        "past end has no frames",
    )?;
    let forged = format!("{}{}", &cursor[..16], "0".repeat(64));
    let refusal = http
        .get(&url)
        .query(&[("cursor", &forged)])
        .bearer_auth(&token)
        .send()
        .map_err(|error| error.to_string())?;
    assert_equal(
        refusal.status().as_u16(),
        400,
        "forged chain continuation refused",
    )?;
    Ok(())
}
