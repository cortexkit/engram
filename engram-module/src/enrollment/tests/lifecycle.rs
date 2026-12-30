use crate::test_support::*;
use crate::*;

#[test]
fn quota_raise_explains_the_workers_refusal_using_its_limit() {
    let _slot = kdf();
    let Some((mut worker, path, state, _target, _params)) = session_worker_fixture_with_quota(
        [0xD4; 16],
        engram_worker_harness::HarnessBindings::default(),
        1_000_000,
    ) else {
        return;
    };
    let ks = state.enrollment().unwrap();
    worker
        .restart_with_account_limits(Some(format!(
            "{}:200000000000",
            engram_core::ulid::encode(ks.account_id),
        )))
        .unwrap();
    // Call the post-confirmation operation directly: the Worker still decides
    // if the limit was unknown or changed when the question was asked.
    let (code, message) = state
        .quota_set(
            &json!({
                "quotaBytes": 200_000_000_001u64, "workerUrl": worker.base_url(),
            }),
            true,
        )
        .unwrap_err();
    assert_eq!(code, "quota_above_account_limit");
    let reply = route_error_body(&code, &message).unwrap();
    assert_eq!(reply["message"], "One account can store at most 200 GB for now. Write to help@cortexkit.io if you need more.");
    assert_eq!(
        reply["detail"],
        json!({"maxQuotaBytes":200_000_000_000u64,"quotaBytes":200_000_000_001u64})
    );
    close_state_and_remove_dir(state, &path);
}

#[test]
fn retention_policy_params_accept_worker_range_and_reject_zero_by_field() {
    let _kdf_slot = crate::test_support::kdf();
    assert_eq!(
        retention_policy_params(&json!({"keepGenerations": 30, "keepDays": 30})).unwrap(),
        (30, Some(30))
    );
    assert_eq!(
        retention_policy_params(&json!({"keepGenerations": 30})).unwrap(),
        (30, None)
    );
    for (params, field) in [
        (json!({"keepGenerations": 0}), "keepGenerations"),
        (json!({"keepGenerations": 30, "keepDays": 0}), "keepDays"),
        (
            json!({"keepGenerations": 30, "keepDays": 4294967296_u64}),
            "keepDays",
        ),
        (json!({"retentionN": 3}), "keepGenerations"),
    ] {
        let (code, message) = retention_policy_params(&params).unwrap_err();
        assert_eq!(code, "invalid_request");
        assert!(message.contains(field), "{message}");
    }
}

#[test]
fn purge_incomplete_slices_back_off_to_a_bounded_delay() {
    let _kdf_slot = crate::test_support::kdf();
    let delays: Vec<_> = (0..8).map(purge_slice_backoff).collect();
    assert_eq!(
        delays.iter().map(|d| d.as_millis()).collect::<Vec<_>>(),
        vec![250, 500, 1000, 2000, 4000, 5000, 5000, 5000]
    );
    assert_eq!(
        purge_slice_backoff(u32::MAX),
        std::time::Duration::from_secs(5)
    );
}

#[test]
fn purge_wrong_phrase_names_the_required_confirmation() {
    let _kdf_slot = crate::test_support::kdf();
    let error = EngramState::default()
        .purge(&json!({ "confirmPhrase": "no" }))
        .unwrap_err();
    assert_eq!(error.0, "confirmation_required");
    assert!(error.1.contains("delete my cloud backups permanently"));
}

#[test]
fn purge_response_lost_before_commit_keeps_markers_clear_and_retryable() {
    let _kdf_slot = crate::test_support::kdf();
    let (path, state, account_id) = enrolled_local_state();
    let store = state.store.as_ref().unwrap();
    store
        .put_pending_purge(engram_store::PendingPurge { account_id })
        .unwrap();
    assert_eq!(
        store.pending_purge().unwrap().unwrap().account_id,
        account_id
    );
    assert!(!store.cloud_purged().unwrap());
    assert!(!state.enrollment().unwrap().cloud_purged);
    drop(state);
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn purge_response_lost_after_commit_finalizes_both_local_markers_and_status() {
    let _kdf_slot = crate::test_support::kdf();
    let (path, state, account_id) = enrolled_local_state();
    let store = state.store.as_ref().unwrap();
    store
        .put_pending_purge(engram_store::PendingPurge { account_id })
        .unwrap();
    let result = complete_local_purge(
        &state,
        state.keystore.as_ref().unwrap(),
        store,
        account_id,
        json!({"ok":"purged"}),
    )
    .unwrap();
    assert_eq!(result["status"], json!("purged"));
    assert!(store.cloud_purged().unwrap());
    assert!(state.enrollment().unwrap().cloud_purged);
    assert!(store.pending_purge().unwrap().is_none());
    drop(state);
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn clean_purge_still_marks_both_local_markers() {
    let _kdf_slot = crate::test_support::kdf();
    purge_response_lost_after_commit_finalizes_both_local_markers_and_status();
}

#[test]
fn absent_account_without_dispatched_purge_is_not_marked_purged() {
    let _kdf_slot = crate::test_support::kdf();
    let (path, state, _) = enrolled_local_state();
    let store = state.store.as_ref().unwrap();
    assert!(store.pending_purge().unwrap().is_none());
    assert!(!store.cloud_purged().unwrap());
    assert!(!state.enrollment().unwrap().cloud_purged);
    drop(state);
    let _ = std::fs::remove_dir_all(path);
}
