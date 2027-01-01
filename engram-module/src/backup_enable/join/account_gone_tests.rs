//! The setup page of a computer whose backup account was deleted.

use super::way_back_tests::{
    enrolled, other_computers_answer, setup_of, start_join, Samples, OVERVIEW,
};
use super::*;
use crate::{
    backup_app::{ACCOUNT_GONE_CODE, ACCOUNT_GONE_SENTENCE},
    backup_enable::{
        account::{recorded_offer, FirstComputer},
        contract_samples::Route,
    },
    cloud::CloudError,
};

const QUOTA: u64 = 50_000_000_000;

/// Press "Turn on backup", and stop before the attempt does anything.
async fn enable(app: &mut Route) -> Value {
    let args = json!({"requestKey":"example-setup", "quotaBytes":QUOTA});
    let deadline = std::time::Instant::now() + Duration::from_secs(60);
    loop {
        let frame = app.send(calls::ENABLE, args.clone()).await;
        if frame["reply"]["code"] != "busy" {
            app.state.backup_setup.stop();
            return frame;
        }
        // Other tests hold the process-wide lock in real time. Waiting for them
        // must not advance the sample's account refresh clock.
        assert!(
            std::time::Instant::now() < deadline,
            "test ceremony lock did not become available"
        );
        tokio::task::spawn_blocking(|| std::thread::sleep(Duration::from_millis(5)))
            .await
            .unwrap();
    }
}

/// What the attempt does with the old setup once it may. The purge stands in for
/// the cloud's second answer.
async fn make_room(app: &Route) {
    let file = app.state.keystore.as_ref().unwrap();
    file.mark_cloud_purged().unwrap();
    let state = Arc::clone(&app.state);
    tokio::task::spawn_blocking(move || state.set_old_setup_aside().unwrap())
        .await
        .unwrap();
}

fn device(app: &Route) -> [u8; 16] {
    let found = app.state.reporting_enrollment(false).unwrap().unwrap();
    found.state.device_pseudonym
}

/// The cloud says that the account doesn't exist. A read about the account that
/// the person is signed in to now is on its way, and never answers.
pub(super) async fn gone() -> (tempfile::TempDir, Route) {
    let (directory, app) = enrolled().await;
    let refusal = CloudError::Rejected(403, r#"{"code":"account_deleted"}"#.into());
    app.state.membership.observe(device(&app), Some(&refusal));
    let _ = calls::overview_setup(&app.state);
    assert!(app.state.backup_setup.start_read().is_some());
    (directory, app)
}

fn read_ends(app: &Route, setup: Setup) {
    app.state.backup_setup.finish_read_sample(Setup {
        offer: Some(Box::new(recorded_offer())),
        ..setup
    });
}

fn started_elsewhere() -> Setup {
    Setup {
        first_computer: Some(Box::new(FirstComputer {
            name: Some("Study computer".into()),
            since_ms: Some(1_797_930_000_000),
            fingerprint: None,
        })),
        ..Setup::new(State::NeedsApproval)
    }
}

/// The vault passes on what the account service answers.
fn still_signed_in_with_the_deleted_account() -> Setup {
    flow::vault_failure(vault::Error::Refused {
        code: "account_deleted".into(),
        reason: None,
        retry_after_ms: None,
    })
}

/// The page keeps saying what happened above every state of the setup.
#[tokio::test(start_paused = true)]
async fn backup_enable_account_gone_samples_match_management_frames() {
    // The fixture supplies account reads. Keep overview from starting a live
    // refresh that can replace the fixture's offer before the frame is built.
    let mut samples = Samples::default();
    let (_directory, mut app) = gone().await;
    samples.add(
        "overview_checking",
        "The account is gone, and it isn't known yet what the person can do next.",
        app.send(OVERVIEW, json!({})).await,
    );
    for (name, when, setup) in [
        (
            "overview_off",
            "The account that the person is signed in to has no backup. Backup can be turned on.",
            Setup::new(State::Off),
        ),
        (
            "overview_needs_account",
            "Nobody is signed in on this computer, or it is still signed in with the deleted account.",
            still_signed_in_with_the_deleted_account(),
        ),
        (
            "overview_needs_credit",
            "The new account has no credit.",
            Setup::new(State::NeedsCredit),
        ),
        (
            "overview_needs_recovery_key",
            "The vault of this computer has no recovery key.",
            Setup::new(State::NeedsRecoveryKey),
        ),
        (
            "overview_old_backup_cleanup",
            "It is the same account, and the cloud still removes the deleted backups.",
            Setup::old_backup_cleanup(Some(1_798_100_000_000)),
        ),
        (
            "overview_needs_approval",
            "Another computer has started a backup in this account since then.",
            started_elsewhere(),
        ),
    ] {
        read_ends(&app, setup);
        samples.add(name, when, app.send(OVERVIEW, json!({})).await);
    }

    let (_directory, mut app) = gone().await;
    read_ends(&app, Setup::new(State::Off));
    let started = enable(&mut app).await;
    samples.add("enable", "Backup is turned on.", started);
    samples.add(
        "overview_setting_up",
        "The same moment on the page.",
        app.send(OVERVIEW, json!({})).await,
    );
    app.state.backup_setup.transition(Setup {
        confirm_by_ms: std::num::NonZeroU64::new(1_797_930_290_000),
        ..Setup::new(State::WaitingForPerson)
    });
    samples.add(
        "overview_waiting_for_person",
        "The question on this computer is open. The old setup is still here.",
        app.send(OVERVIEW, json!({})).await,
    );
    let key = "example-setup";
    for (name, when, setup) in [
        (
            "overview_declined",
            "The person said no. Nothing has changed.",
            Setup::stopped("declined"),
        ),
        (
            "overview_cloud_unavailable",
            "The cloud didn't confirm that the account is gone. Nothing has changed.",
            Setup::failure("cloud_unavailable"),
        ),
    ] {
        app.state.backup_setup.finished(setup.request(key, QUOTA));
        samples.add(name, when, app.send(OVERVIEW, json!({})).await);
    }

    // The person says yes, and the old setup makes room.
    assert!(app.state.backup_setup.begin(key, QUOTA).is_ok());
    make_room(&app).await;
    samples.add(
        "overview_setting_up_after_yes",
        "The person said yes. From here on this is a computer without a setup, also at the top.",
        app.send(OVERVIEW, json!({})).await,
    );
    app.state
        .backup_setup
        .finished(Setup::stopped("interrupted").request(key, QUOTA));
    samples.add(
        "overview_interrupted_after_yes",
        "The attempt ended after that. Backup is simply off.",
        app.send(OVERVIEW, json!({})).await,
    );
    for frame in samples.0.values() {
        let result = &frame["reply"]["result"];
        if result["state"] == "failing" {
            assert_eq!(result["code"], ACCOUNT_GONE_CODE);
            assert_eq!(result["sentence"], ACCOUNT_GONE_SENTENCE);
        }
    }
    crate::backup_enable::contract_samples::record("account-gone.json", &samples.0);
}

#[tokio::test]
async fn backup_join_account_gone_samples_match_management_frames() {
    let mut samples = Samples::default();
    let (_directory, mut app) = gone().await;
    read_ends(&app, started_elsewhere());
    other_computers_answer(&app.state);
    samples.add(
        "overview_computers",
        "Another computer started a backup in this account, and the paired computers have answered.",
        app.send(OVERVIEW, json!({})).await,
    );
    samples.add(
        "join",
        "The button was pressed.",
        start_join(&mut app, "request").await,
    );
    let (scope, pending, mut attempt) = journal(&app.state).unwrap().unwrap();
    assert_eq!(attempt.fell_out, None, "no way back, a fresh start");
    app.state
        .backup_setup
        .transition(attempt.progress(Some(VAULT_UNAVAILABLE)));
    samples.add(
        "overview_vault_unavailable",
        "This computer's vault is locked, so the old setup can't make room. It goes on by itself.",
        app.send(OVERVIEW, json!({})).await,
    );

    make_room(&app).await;
    let state = Arc::clone(&app.state);
    assert!(journal(&state).unwrap().is_some(), "the attempt goes on");
    attempt.confirm_by_ms = Some(1_790_086_400_000);
    attempt.fingerprint = Some("28dd3344abcdef000000000000000000".into());
    app.state.backup_setup.transition(attempt.progress(None));
    samples.add(
        "overview_waiting",
        "The old setup made room, and the card is open on the other computer and on the phone.",
        app.send(OVERVIEW, json!({})).await,
    );
    let ended = finish(
        &state,
        &scope,
        &pending,
        &attempt,
        needs_approval("declined"),
    )
    .await
    .unwrap();
    assert!(ended.state == State::NeedsApproval);
    samples.add(
        "overview_declined",
        "The person said no. The computer is one without a setup.",
        app.send(OVERVIEW, json!({})).await,
    );
    crate::backup_join::record_samples("account-gone.json", samples.0);
}

/// A computer that joins as a removed one can find out on the way that its
/// account is gone. It then has no setup to go back to.
#[tokio::test]
async fn backup_join_of_a_removed_computer_ends_without_a_setup_if_the_account_is_gone() {
    for made_room in [false, true] {
        let (_directory, app) = gone().await;
        let attempt = Attempt {
            fell_out: Some(State::Removed),
            ..super::tests::attempt()
        };
        if made_room {
            make_room(&app).await;
        }
        let ended = attempt.ended(needs_approval("declined"), &app.state);
        assert!(ended.state == State::NeedsApproval);
        assert_eq!(ended.reason, Some("declined"));
    }
}

#[tokio::test]
async fn backup_join_and_enable_start_afresh_when_the_account_is_gone() {
    let (_directory, mut app) = gone().await;
    read_ends(&app, Setup::new(State::Off));
    let started = enable(&mut app).await;
    assert_eq!(setup_of(&started)["state"], "setting_up", "{started}");
    // The cloud takes its word back: this computer is in the backup.
    let (_directory, mut app) = gone().await;
    app.state.membership.observe(device(&app), None);
    app.state
        .backup_setup
        .finish_read_sample(Setup::new(State::Off));
    let answered = enable(&mut app).await;
    assert_eq!(setup_of(&answered), &json!({"state":"on"}));
}
