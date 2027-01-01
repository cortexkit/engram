use super::*;
use crate::{
    backup_enable::contract_samples::Route,
    test_support::{ceremony_test_state_at, desktop_management_bind_frame, management_bind_frame},
};
use std::collections::BTreeMap;

const OVERVIEW: &str = "backup.overview";
const A: &str = "11111111111111111111111111111111";

async fn start_sample(app: &mut Route, params: Value) -> Value {
    // Other unit fixtures may briefly hold the process-wide ceremony lock.
    tokio::time::timeout(Duration::from_secs(60), async {
        loop {
            let frame = app.send(JOIN, params.clone()).await;
            if frame["reply"]["code"] != "busy"
                || frame["reply"]["message"] != "Recovery or enrollment is running on this computer"
            {
                return frame;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("test ceremony lock did not become available")
}

#[tokio::test]
async fn backup_join_app_samples_match_management_frames() {
    let mut replies = BTreeMap::new();
    let mut untrusted = Route::new(
        EngramState::default(),
        management_bind_frame(json!({"kind":"direct"}), Value::Null),
    )
    .await;
    replies.insert(
        "join_untrusted",
        untrusted.send(JOIN, json!({"requestKey":"request"})).await,
    );
    let directory = tempfile::tempdir().unwrap();
    let (_, mut state) = ceremony_test_state_at(directory.path().into());
    state.keystore.as_mut().unwrap().machine =
        Some("22222222222222222222222222222222".parse().unwrap());
    let mut no_identity = Route::new(EngramState::default(), desktop_management_bind_frame()).await;
    replies.insert(
        "join_no_identity",
        no_identity
            .send(JOIN, json!({"requestKey":"request"}))
            .await,
    );
    let mut no_store = Route::new(
        EngramState {
            keystore: state.keystore.clone(),
            ..EngramState::default()
        },
        desktop_management_bind_frame(),
    )
    .await;
    replies.insert(
        "join_no_storage",
        no_store.send(JOIN, json!({"requestKey":"request"})).await,
    );
    let mut app = Route::new(state, desktop_management_bind_frame()).await;
    // The sample supplies the account checks and setup transitions itself.
    // Do not race them with a vault read from the real overview handler.
    assert!(app.state.backup_setup.start_read().is_some());
    replies.insert(
        "join_invalid",
        app.send(JOIN, json!({"requestKey":"request","computer":"invalid"}))
            .await,
    );
    app.state
        .backup_setup
        .transition(Setup::new(State::NeedsAccount));
    replies.insert(
        "join_not_ready",
        app.send(JOIN, json!({"requestKey":"request","computer":A}))
            .await,
    );
    app.state
        .backup_setup
        .transition(Setup::new(State::NeedsApproval));
    replies.insert(
        "join_no_computer_ready",
        app.send(JOIN, json!({"requestKey":"request"})).await,
    );
    app.state.backup_setup.finish_computers_read(Some(vec![
        Computer {
            id: A.into(),
            name: "Home Desk".into(),
            state: ComputerState::Ready,
            last_seen_ms: None,
        },
        Computer {
            id: "33333333333333333333333333333333".into(),
            name: "Work Desk".into(),
            state: ComputerState::Away,
            last_seen_ms: Some(1_790_000_000_000),
        },
        Computer {
            id: "44444444444444444444444444444444".into(),
            name: "Study".into(),
            state: ComputerState::Unavailable,
            last_seen_ms: None,
        },
    ]));
    replies.insert("overview_computers", app.send(OVERVIEW, json!({})).await);
    let params = json!({"requestKey":"request","computer":A});
    replies.insert("join_started", start_sample(&mut app, params.clone()).await);
    app.state.backup_setup.stop();
    let (scope, mut pending, mut attempt) = journal(&app.state).unwrap().unwrap();
    app.state
        .backup_setup
        .transition(attempt.progress(Some(COMPUTER_AWAY)));
    replies.insert(
        "overview_setting_up_away",
        app.send(OVERVIEW, json!({})).await,
    );
    attempt.confirm_by_ms = Some(1_790_086_400_000);
    attempt.fingerprint = Some("28dd3344abcdef000000000000000000".into());
    app.state.backup_setup.transition(attempt.progress(None));
    replies.insert("join_replay_waiting", app.send(JOIN, params.clone()).await);
    replies.insert(
        "join_key_reused",
        app.send(
            JOIN,
            json!({"requestKey":"request","computer":"33333333333333333333333333333333"}),
        )
        .await,
    );
    replies.insert("overview_waiting", app.send(OVERVIEW, json!({})).await);
    let original_name = attempt.name.replace("Studio".into());
    app.state.backup_setup.transition(attempt.progress(None));
    replies.insert(
        "overview_waiting_with_fingerprint",
        app.send(OVERVIEW, json!({})).await,
    );
    attempt.name = original_name;
    app.state.backup_setup.transition(attempt.progress(None));
    replies.insert(
        "join_different_attempt",
        app.send(JOIN, json!({"requestKey":"different","computer":A}))
            .await,
    );
    replies.insert(
        "cancel_different_attempt",
        app.send(calls::CANCEL, json!({"requestKey":"different"}))
            .await,
    );
    attempt.request = Some("in-flight-request".into());
    attempt.confirm_by_ms = None;
    advance(&scope, &mut pending, &attempt).unwrap();
    replies.insert(
        "cancel_while_other_computer_is_away",
        app.send(calls::CANCEL, json!({"requestKey":"request"}))
            .await,
    );
    replies.insert(
        "cancel_after_attempt_ended",
        app.send(calls::CANCEL, json!({"requestKey":"request"}))
            .await,
    );
    replies.insert("join_replay_after_cancel", app.send(JOIN, params).await);

    let key = "approved-request";
    replies.insert(
        "join_another_attempt",
        start_sample(&mut app, json!({"requestKey":key,"computer":A})).await,
    );
    app.state.backup_setup.stop();
    let (scope, mut pending, mut attempt) = journal(&app.state).unwrap().unwrap();
    attempt.authorized = true;
    advance(&scope, &mut pending, &attempt).unwrap();
    app.state.backup_setup.transition(attempt.progress(None));
    app.state.backup_setup.mark_uploading();
    replies.insert(
        "cancel_too_late",
        app.send(calls::CANCEL, json!({"requestKey":key})).await,
    );
    app.state
        .backup_setup
        .transition(attempt.progress(Some(VAULT_UNAVAILABLE)));
    replies.insert(
        "overview_setting_up_vault_unavailable",
        app.send(OVERVIEW, json!({})).await,
    );
    for (fault, sample) in [
        (
            LocalFault::Unreachable,
            "overview_setting_up_cloud_proxy_unreachable",
        ),
        (
            LocalFault::Refused,
            "overview_setting_up_cloud_proxy_refused",
        ),
        (
            LocalFault::SignIn,
            "overview_setting_up_cloud_proxy_sign_in",
        ),
    ] {
        let failure = ("cloud_unreachable".into(), fault.mark("no tunnel"));
        app.state
            .backup_setup
            .transition(attempt.progress(waiting_on(&failure)));
        replies.insert(sample, app.send(OVERVIEW, json!({})).await);
    }
    for (reason, sample) in [
        ("declined", "overview_declined"),
        ("timed_out", "overview_timed_out"),
        ("cancelled", "overview_cancelled"),
        ("interrupted", "overview_interrupted"),
        ("not_paired", "overview_not_paired"),
    ] {
        app.state
            .backup_setup
            .finished(attempt.setup(needs_approval(reason)));
        replies.insert(sample, app.send(OVERVIEW, json!({})).await);
    }
    for (reason, sample) in [
        ("internal", "overview_internal"),
        ("update_required", "overview_update_required"),
        ("vault_unavailable", "overview_vault_unavailable"),
        ("cloud_unavailable", "overview_cloud_unavailable"),
    ] {
        app.state
            .backup_setup
            .finished(attempt.setup(needs_approval(reason)));
        replies.insert(sample, app.send(OVERVIEW, json!({})).await);
    }
    crate::test_support::enroll_local_only(&app.state);
    replies.insert(
        "join_local_only",
        app.send(JOIN, json!({"requestKey":"enrolled","computer":A}))
            .await,
    );
    crate::test_support::mark_cloud_enrollment(&app.state);
    replies.insert("overview_on", app.send(OVERVIEW, json!({})).await);
    replies.insert(
        "join_already_on",
        app.send(JOIN, json!({"requestKey":"enrolled","computer":A}))
            .await,
    );
    replies.insert("cancel_on", app.send(calls::CANCEL, json!({})).await);
    app.state.backup_setup.stop();
    crate::backup_join::record_samples("app.json", replies);
}
