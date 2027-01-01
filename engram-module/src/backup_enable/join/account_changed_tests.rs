use super::way_back_tests::{setup_of, Samples, OVERVIEW};
use super::*;
use crate::backup_enable::{account::FirstComputer, contract_samples::Route};
use crate::enrollment::account_change::tests::{apply, install, recording, OLD};
use crate::test_support::{ceremony_test_state_at, desktop_management_bind_frame, stop_as_a_copy};

async fn enrolled() -> (tempfile::TempDir, Route) {
    let dir = tempfile::tempdir().unwrap();
    let (_, state) = ceremony_test_state_at(dir.path().into());
    install(&state, OLD);
    state.refresh_health_cache();
    (
        dir,
        Route::new(state, desktop_management_bind_frame()).await,
    )
}

fn tell_eligibility(state: &EngramState, setup: Setup) {
    assert!(state.backup_setup.start_read().is_some());
    state.backup_setup.finish_read_sample(setup);
}

#[tokio::test]
async fn backup_account_change_samples_match_management_frames() {
    let (_dir, mut app) = enrolled().await;
    let mut samples = Samples::default();
    apply(&app.state, recording("left_or_removed"));
    samples.add(
        "left_in_no_account",
        "The computer left the backup account and is in no account.",
        app.send(OVERVIEW, json!({})).await,
    );

    apply(&app.state, recording("in_another_account"));
    tell_eligibility(&app.state, Setup::new(State::Off));
    samples.add(
        "another_account_without_backup",
        "The computer is in another account that has no backup.",
        app.send(OVERVIEW, json!({})).await,
    );

    let (_dir, mut app) = enrolled().await;
    apply(&app.state, recording("in_another_account"));
    tell_eligibility(
        &app.state,
        Setup {
            first_computer: Some(Box::new(FirstComputer {
                name: Some("Study computer".into()),
                since_ms: Some(1_797_930_000_000),
                fingerprint: None,
            })),
            ..Setup::new(State::NeedsApproval)
        },
    );
    // The sample is about what the account has, before paired computers answer.
    assert!(app.state.backup_setup.start_computers_read());
    samples.add(
        "another_account_with_backup",
        "Another computer started backup in the account the computer is in now.",
        app.send(OVERVIEW, json!({})).await,
    );

    apply(&app.state, recording("in_an_account"));
    samples.add(
        "back_in_backup_account",
        "The computer is back in the backup account and does not have to set up again.",
        app.send(OVERVIEW, json!({})).await,
    );

    let (_dir, mut app) = enrolled().await;
    let old = app.state.enrollment().unwrap();
    app.state
        .membership
        .note_admission((old.account_id, old.keyset_id, old.device_pseudonym), false);
    tell_eligibility(&app.state, Setup::new(State::Off));
    samples.add(
        "service_reports_departure",
        "Only the backup service says this computer left the backup account.",
        app.send(OVERVIEW, json!({})).await,
    );
    apply(&app.state, recording("in_an_account"));
    samples.add(
        "service_has_not_confirmed_return",
        "Connected Devices says the computer is back, but the backup service has not let it back up.",
        app.send(OVERVIEW, json!({})).await,
    );

    let actual = json!({"contract": "engram-backup-enable-v1", "replies": samples.0});
    let expected: Value = serde_json::from_str(include_str!(
        "../../../contract-samples/engram-backup-enable-v1/account-changed.json"
    ))
    .unwrap();
    assert_eq!(
        actual,
        expected,
        "{}",
        serde_json::to_string_pretty(&actual).unwrap()
    );
}

#[tokio::test]
async fn another_account_replaces_removed_lost_and_copied_setup_with_fresh_setup() {
    for (before, fell_out) in [
        (
            "removed",
            (|state: &EngramState| {
                let device = state
                    .reporting_enrollment(false)
                    .unwrap()
                    .unwrap()
                    .state
                    .device_pseudonym;
                let refused = crate::cloud::CloudError::Rejected(
                    403,
                    r#"{"code":"device_not_enrolled"}"#.into(),
                );
                state.membership.observe(device, Some(&refused));
            }) as fn(&EngramState),
        ),
        ("keys_lost", |state: &EngramState| {
            state.keystore.as_ref().unwrap().lose_keys_for_test()
        }),
        ("copied", stop_as_a_copy),
    ] {
        let (_dir, mut app) = enrolled().await;
        fell_out(&app.state);
        assert_eq!(
            serde_json::to_value(calls::overview_setup(&app.state)).unwrap()["state"],
            before
        );

        apply(&app.state, recording("in_another_account"));
        tell_eligibility(&app.state, Setup::new(State::Off));
        let page = app.send(OVERVIEW, json!({})).await;
        assert_eq!(page["reply"]["result"]["code"], "account_changed");
        assert_eq!(setup_of(&page)["state"], "off", "old state: {before}");
        assert!(calls::way_back(&app.state).is_none());

        apply(&app.state, recording("in_an_account"));
        assert_eq!(
            serde_json::to_value(calls::overview_setup(&app.state)).unwrap()["state"],
            before,
            "coming back does not undo the old backup's roster or repair its keys"
        );
    }
}
