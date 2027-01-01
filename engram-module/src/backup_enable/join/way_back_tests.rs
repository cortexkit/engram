//! The setup page of a computer that fell out of the backup.

use super::*;
use crate::{
    backup_enable::{contract_samples::Route, own_entry},
    cloud::CloudError,
    enrollment::tests::{
        household::{Home, Household},
        test_cloud::TestCloud,
    },
    keystore::vault::VaultError,
    operator_confirm,
    test_support::{ceremony_test_state_at, desktop_management_bind_frame, kdf, stop_as_a_copy},
};
use engram_core::control::RecordBody;
use std::{collections::BTreeMap, future};

pub(super) const OVERVIEW: &str = "backup.overview";
const DESK: &str = "11111111111111111111111111111111";

/// A computer that is set up for cloud backup, together with another one.
pub(super) async fn enrolled() -> (tempfile::TempDir, Route) {
    let directory = tempfile::tempdir().unwrap();
    let (_, mut state) = ceremony_test_state_at(directory.path().into());
    state.keystore.as_mut().unwrap().machine =
        Some("22222222222222222222222222222222".parse().unwrap());
    crate::test_support::enroll_local_only(&state);
    crate::test_support::mark_cloud_enrollment(&state);
    list_other_computer(&state, true);
    // Nobody listens there. The address only makes this a cloud backup.
    state.settings.test_cloud_url("http://127.0.0.1:9");
    state.refresh_health_cache();
    let app = Route::new(state, desktop_management_bind_frame()).await;
    // Nothing here asks the real Connected Devices.
    app.state
        .backup_setup
        .transition(Setup::new(State::NeedsApproval));
    assert!(app.state.backup_setup.start_computers_read());
    app.state.backup_setup.transition(Setup::new(State::On));
    (directory, app)
}

fn list_other_computer(state: &EngramState, listed: bool) {
    let file = state.keystore.as_ref().unwrap();
    let ks = file.load().unwrap().unwrap();
    let own = ed25519_dalek::SigningKey::from_bytes(&ks.device_seed)
        .verifying_key()
        .to_bytes();
    let mut devices = vec![(own, ks.device_pseudonym)];
    if listed {
        devices.push(([7; 32], [8; 16]));
    }
    file.advance_synced_root([0xCC; 32], ks.control_seq + 1, 0, devices)
        .unwrap();
}

/// How the cloud answers the sign-in of this computer.
fn cloud_says(state: &EngramState, removed: bool) {
    let device = state.reporting_enrollment(false).unwrap().unwrap().state;
    let refusal = CloudError::Rejected(403, r#"{"code":"device_not_enrolled"}"#.into());
    state
        .membership
        .observe(device.device_pseudonym, removed.then_some(&refusal));
}

pub(super) fn other_computers_answer(state: &EngramState) {
    let computer = |id: &str, name: &str, state, last_seen_ms| Computer {
        id: id.into(),
        name: name.into(),
        state,
        last_seen_ms,
    };
    let study = "44444444444444444444444444444444";
    state.backup_setup.finish_computers_read(Some(vec![
        computer(DESK, "Home Desk", ComputerState::Ready, None),
        computer(
            "33333333333333333333333333333333",
            "Work Desk",
            ComputerState::Away,
            Some(1_790_000_000_000),
        ),
        computer(study, "Study", ComputerState::Unavailable, None),
    ]));
}

/// Leave this computer as a crash does while a new enrollment takes the place
/// of the old one.
fn note_a_replacement(data: &std::path::Path) {
    std::fs::copy(
        data.join("keystore.json"),
        data.join("keystore.replacing.json"),
    )
    .unwrap();
}

#[tokio::test]
async fn own_entry_with_an_unfinished_key_cannot_claim_no_start() {
    use crate::management::app_causes::AppContext;
    use crate::test_support::bind_operator;

    let _kdf = kdf();
    let (directory, app) = enrolled().await;
    let state = app.state;
    let params = json!({"requestKey":"unfinished-own-entry"});
    let key = RequestKey::parse(JOIN, &mut params.clone()).unwrap();
    let scope = calls::ledger(&state).unwrap();
    let attempt = Attempt::own_entry(&state, "unfinished-own-entry".into(), Vec::new());
    key.record_pending(&scope, serde_json::to_vec(&attempt).unwrap())
        .unwrap();
    assert!(key.replay(&scope).unwrap().is_none());
    assert!(!state.backup_setup.busy());
    note_a_replacement(directory.path());
    let mut refusal = own_entry::start(&state, params, |_| async {
        panic!("a computer with a pending replacement cannot ask for another entry")
    })
    .await
    .unwrap_err();
    assert_eq!(refusal.code, "busy");
    assert_eq!(refusal.stage, None);

    // Neither an attributed duplicate nor a subordinate can prove the stage
    // of the keyed join. Only the duplicate moves to the first position.
    let mut duplicate =
        json!({"module":"engram", "code":"busy", "group":"other", "started":"no", "extension":42});
    let subordinate = json!({"module":"notes", "code":"busy", "group":"other", "started":"no"});
    refusal.detail["causes"] = json!([subordinate, duplicate]);
    let header = subc_protocol::Frame::build(
        subc_protocol::FrameType::Request,
        crate::control_flags(),
        9,
        3,
        73,
        vec![],
    )
    .unwrap()
    .header;
    bind_operator(&state, 9, 3);
    let app = AppContext::for_request(
        &header,
        Some(JOIN),
        state.management_routes.lock().unwrap().get(&9),
    );
    assert!(app.is_some());
    let (tx, mut rx) = tokio::sync::mpsc::channel(1);
    jobs::refuse(&tx, &header, refusal, app).await.unwrap();
    let reply: Value = serde_json::from_slice(&rx.recv().await.unwrap().body).unwrap();
    duplicate.as_object_mut().unwrap().remove("started");
    assert_eq!(reply["detail"]["causes"], json!([duplicate, subordinate]));
}

pub(super) async fn start_join(app: &mut Route, key: &str) -> Value {
    // Other unit fixtures may briefly hold the process-wide ceremony lock.
    let frame = tokio::time::timeout(Duration::from_secs(60), async {
        loop {
            let frame = app.send(JOIN, json!({"requestKey":key})).await;
            if frame["reply"]["message"] != "Recovery or enrollment is running on this computer" {
                return frame;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("test ceremony lock did not become available");
    app.state.backup_setup.stop();
    frame
}

pub(super) fn setup_of(frame: &Value) -> &Value {
    &frame["reply"]["result"]["setup"]
}

/// Recorded replies, each with the moment when it comes.
#[derive(Default)]
pub(super) struct Samples(pub(super) BTreeMap<&'static str, Value>);

impl Samples {
    pub(super) fn add(&mut self, name: &'static str, when: &str, mut frame: Value) {
        frame["when"] = json!(when);
        assert!(self.0.insert(name, frame).is_none(), "{name}");
    }
}

/// The page can say from when the backup is that getting back in replaces.
#[tokio::test]
async fn backup_join_says_whether_a_backup_waits_here_beside_the_way_back() {
    for fall_out in [
        (|state| cloud_says(state, true)) as fn(&EngramState),
        |state| state.keystore.as_ref().unwrap().lose_keys_for_test(),
        stop_as_a_copy,
    ] {
        let (_directory, mut app) = enrolled().await;
        let before = crate::backup_app::now_ms();
        stage_a_backup(&app.state, 1);
        // Nothing is replaced as long as this computer is in the backup.
        let overview = app.send(OVERVIEW, json!({})).await;
        assert_eq!(setup_of(&overview), &json!({"state":"on"}));

        fall_out(&app.state);
        let overview = app.send(OVERVIEW, json!({})).await;
        let waiting = setup_of(&overview)["waitingBackups"].clone();
        assert_eq!(waiting["count"], 1, "{overview}");
        let newest = waiting["newestAtMs"].as_u64().unwrap();
        assert!((before - 1_000..=crate::backup_app::now_ms()).contains(&newest));
        assert_eq!(waiting.as_object().unwrap().len(), 2, "{waiting}");

        // It stays right without another change of the state.
        stage_a_backup(&app.state, 2);
        let overview = app.send(OVERVIEW, json!({})).await;
        assert_eq!(setup_of(&overview)["waitingBackups"]["count"], 2);
        let store = app.state.store.as_ref().unwrap();
        for backup in store.list_unpublished_generations().unwrap() {
            store
                .delete_generation(backup.device_seq, "uploaded elsewhere")
                .unwrap();
        }
        let overview = app.send(OVERVIEW, json!({})).await;
        assert!(
            setup_of(&overview).get("waitingBackups").is_none(),
            "{overview}"
        );
    }
}

/// Every state that the setup page draws for the way back.
#[tokio::test]
async fn backup_join_way_back_samples_match_management_frames() {
    let mut samples = Samples::default();
    let (_directory, mut app) = enrolled().await;
    cloud_says(&app.state, true);
    samples.add(
        "overview_removed",
        "The cloud refused this computer as removed. Which computers can help isn't known yet.",
        app.send(OVERVIEW, json!({})).await,
    );
    app.state.backup_setup.finish_computers_read(Some(vec![]));
    samples.add(
        "overview_removed_no_computer",
        "Removed, and none of the account's other computers is paired with this one.",
        app.send(OVERVIEW, json!({})).await,
    );
    other_computers_answer(&app.state);
    samples.add(
        "overview_removed_computers",
        "Removed, and the paired computers have answered. The button can be offered.",
        app.send(OVERVIEW, json!({})).await,
    );
    samples.add(
        "join_removed",
        "The button was pressed on a removed computer.",
        start_join(&mut app, "request").await,
    );
    let (_, _, mut attempt) = journal(&app.state).unwrap().unwrap();
    assert_eq!(attempt.fell_out, Some(State::Removed));
    app.state
        .backup_setup
        .transition(attempt.progress(Some(COMPUTER_AWAY)));
    samples.add(
        "overview_removed_computer_away",
        "The button was pressed, and the other computer went off before it got the request.",
        app.send(OVERVIEW, json!({})).await,
    );
    attempt.confirm_by_ms = Some(1_790_086_400_000);
    attempt.fingerprint = Some("28dd3344abcdef000000000000000000".into());
    app.state.backup_setup.transition(attempt.progress(None));
    samples.add(
        "overview_removed_waiting",
        "The card is open on the other computer and on the phone.",
        app.send(OVERVIEW, json!({})).await,
    );
    attempt.authorized = true;
    app.state
        .backup_setup
        .transition(attempt.progress(Some(VAULT_UNAVAILABLE)));
    samples.add(
        "overview_removed_vault_unavailable",
        "The person said yes, and this computer's vault is locked. It goes on by itself.",
        app.send(OVERVIEW, json!({})).await,
    );
    for (reason, name, when) in [
        (
            "declined",
            "overview_removed_declined",
            "The person said no.",
        ),
        (
            "timed_out",
            "overview_removed_timed_out",
            "Nobody answered the card in time.",
        ),
        (
            "cancelled",
            "overview_removed_cancelled",
            "The attempt was cancelled on this computer.",
        ),
        (
            "not_paired",
            "overview_removed_not_paired",
            "The other computer is no longer paired with this one.",
        ),
        (
            "interrupted",
            "overview_removed_interrupted",
            "The other computer no longer knows the request.",
        ),
        (
            "update_required",
            "overview_removed_update_required",
            "The other computer runs a version that can't let computers in.",
        ),
        (
            "cloud_unavailable",
            "overview_removed_cloud_unavailable",
            "The other computer couldn't reach the cloud.",
        ),
        (
            "vault_unavailable",
            "overview_removed_vault_refused",
            "This computer's vault couldn't name the account.",
        ),
        (
            COMPUTERS_DISAGREE,
            "overview_removed_computers_disagree",
            "The other computer's signed history doesn't continue the one this computer knows, or still lists its old key. Nothing here was changed.",
        ),
        (
            "internal",
            "overview_removed_internal",
            "Something else failed. The log says what.",
        ),
    ] {
        let ended = attempt.setup(attempt.ended(needs_approval(reason), &app.state));
        app.state.backup_setup.finished(ended);
        samples.add(name, when, app.send(OVERVIEW, json!({})).await);
    }

    let ended = attempt.setup(attempt.ended(needs_approval("declined"), &app.state));
    stage_a_backup(&app.state, 1);
    app.state.backup_setup.finished(Setup {
        reason: None,
        request_key: None,
        ..ended
    });
    other_computers_answer(&app.state);
    let mut waiting = app.send(OVERVIEW, json!({})).await;
    let at = &mut waiting["reply"]["result"]["setup"]["waitingBackups"]["newestAtMs"];
    assert!(at.is_u64(), "{at}");
    *at = json!(1_790_000_000_000_u64);
    samples.add(
        "overview_removed_backup_waits",
        "Removed, and a backup still waits here for its upload. Getting back in replaces it with a new one.",
        waiting,
    );

    let (_directory, mut app) = enrolled().await;
    app.state.keystore.as_ref().unwrap().lose_keys_for_test();
    let _ = app.send(OVERVIEW, json!({})).await;
    other_computers_answer(&app.state);
    samples.add(
        "overview_keys_lost",
        "The vault has answered for a minute that it has no backup keys, and another computer can help.",
        app.send(OVERVIEW, json!({})).await,
    );
    samples.add(
        "join_keys_lost",
        "The button was pressed on a computer that lost its keys.",
        start_join(&mut app, "request").await,
    );
    samples.add(
        "cancel_keys_lost",
        "That attempt was cancelled. Every other end looks the same, with its own reason.",
        app.send(calls::CANCEL, json!({"requestKey":"request"}))
            .await,
    );

    let (_directory, mut app) = enrolled().await;
    list_other_computer(&app.state, false);
    app.state.keystore.as_ref().unwrap().lose_keys_for_test();
    samples.add(
        "overview_keys_lost_alone",
        "The keys are lost, and the account lists no other computer. Only the recovery key helps.",
        app.send(OVERVIEW, json!({})).await,
    );

    let (directory, mut app) = enrolled().await;
    note_a_replacement(directory.path());
    samples.add(
        "overview_replacing",
        "The new keys are checked and wait for the vault, after a restart or after a recovery. There is nothing to press.",
        app.send(OVERVIEW, json!({})).await,
    );
    crate::backup_join::record_samples("way-back.json", samples.0);
}

/// The other computer takes only three requests per hour that nobody allows.
#[tokio::test]
async fn backup_join_asked_too_often_samples_match_management_frames() {
    let mut samples = Samples::default();
    let (_directory, mut app) = enrolled().await;
    cloud_says(&app.state, true);
    app.send(OVERVIEW, json!({})).await;
    other_computers_answer(&app.state);
    start_join(&mut app, "request").await;
    let (scope, mut pending, mut attempt) = journal(&app.state).unwrap().unwrap();
    attempt.retry_at_ms = Some(1_790_003_600_000);
    advance(&scope, &mut pending, &attempt).unwrap();
    app.state
        .backup_setup
        .transition(attempt.progress(Some(ASKED_TOO_OFTEN)));
    samples.add(
        "overview_asked_too_often",
        "The other computer takes no request before retryAtMs, because three in the last hour weren't allowed. Then this one goes on by itself.",
        app.send(OVERVIEW, json!({})).await,
    );
    samples.add(
        "cancel_asked_too_often",
        "Cancel works while it waits.",
        app.send(calls::CANCEL, json!({"requestKey":"request"}))
            .await,
    );
    crate::backup_join::record_samples("asked-too-often.json", samples.0);
}

#[tokio::test]
async fn backup_enable_way_back_samples_match_management_frames() {
    let mut samples = Samples::default();
    let args = json!({"requestKey":"example-setup","quotaBytes":50_000_000_000_u64});
    let (_directory, mut app) = enrolled().await;
    cloud_says(&app.state, true);
    samples.add(
        "enable_removed",
        "An app asks a removed computer to turn backup on. The way back in is the join.",
        app.send(calls::ENABLE, args.clone()).await,
    );
    let (_directory, mut app) = enrolled().await;
    app.state.keystore.as_ref().unwrap().lose_keys_for_test();
    samples.add(
        "enable_keys_lost",
        "The same on a computer that lost its keys.",
        app.send(calls::ENABLE, args.clone()).await,
    );
    let (directory, mut app) = enrolled().await;
    note_a_replacement(directory.path());
    samples.add(
        "enable_replacing",
        "The computer is just getting its place in the backup back.",
        app.send(calls::ENABLE, args).await,
    );
    crate::backup_enable::contract_samples::record("way-back.json", &samples.0);
}

#[tokio::test]
async fn backup_join_offers_a_way_back_only_while_the_computer_is_out() {
    let (_directory, mut app) = enrolled().await;
    let overview = app.send(OVERVIEW, json!({})).await;
    assert_eq!(setup_of(&overview), &json!({"state":"on"}));
    let refused = start_join(&mut app, "too-early").await;
    assert_eq!(setup_of(&refused), &json!({"state":"on"}));
    assert!(journal(&app.state).unwrap().is_none(), "nothing started");

    // The page shows what the cloud says, and takes it back with the cloud.
    cloud_says(&app.state, true);
    let overview = app.send(OVERVIEW, json!({})).await;
    assert_eq!(setup_of(&overview)["state"], "removed");
    assert_eq!(
        overview["reply"]["result"]["sentence"],
        "This computer was removed from your backups."
    );
    cloud_says(&app.state, false);
    let overview = app.send(OVERVIEW, json!({})).await;
    assert_eq!(setup_of(&overview), &json!({"state":"on"}));
}

#[tokio::test]
async fn backup_join_offers_nothing_for_a_locked_or_a_starting_vault() {
    let (_directory, mut app) = enrolled().await;
    let file = app.state.keystore.clone().unwrap();
    let vault = file.test_vault();
    vault.state().refuse_all = Some(VaultError::Unavailable("vault_locked".into()));
    file.forget_cached_keys();
    let locked = app.send(OVERVIEW, json!({})).await;
    vault.state().refuse_all = None;
    vault.state().items.clear();
    file.backdate_missing_for_test();
    // The first time that the vault lists nothing.
    let _ = file.retry_keys();
    file.forget_cached_keys();
    let _ = file.load();
    let starting = app.send(OVERVIEW, json!({})).await;
    for (what, overview) in [("locked", locked), ("starting", starting)] {
        let reply = &overview["reply"]["result"];
        assert_eq!(reply["state"], "failing", "{what}: {reply}");
        assert!(reply.get("setup").is_none(), "{what}: {reply}");
        assert_eq!(
            reply["sentence"], "The backup keys are unavailable from the vault.",
            "{what}"
        );
    }
}

#[tokio::test]
async fn backup_join_that_ends_without_success_goes_back_to_where_it_came_from() {
    let (_directory, mut app) = enrolled().await;
    cloud_says(&app.state, true);
    let _ = app.send(OVERVIEW, json!({})).await;
    other_computers_answer(&app.state);
    let started = start_join(&mut app, "request").await;
    assert_eq!(setup_of(&started)["state"], "setting_up", "{started}");
    let cancelled = app
        .send(calls::CANCEL, json!({"requestKey":"request"}))
        .await;
    let expected = json!({"state":"removed", "reason":"cancelled", "requestKey":"request"});
    assert_eq!(setup_of(&cancelled), &expected);
    let overview = app.send(OVERVIEW, json!({})).await;
    assert_eq!(setup_of(&overview), &expected);
}

#[tokio::test]
async fn backup_join_cancel_after_restart_keeps_its_reason_until_membership_is_restored() {
    let (_directory, mut app) = enrolled().await;
    let mut attempt = tests::attempt();
    attempt.fell_out = Some(State::Removed);
    attempt.retry_at_ms = Some(now_ms() + HOUR_MS);
    // Resume from the journal before the restarted process learns its membership.
    assert!(step_after_restart(&app.state, &mut attempt).await.is_none());
    let waiting = app.send(OVERVIEW, json!({})).await;
    assert_eq!(setup_of(&waiting)["reason"], ASKED_TOO_OFTEN);
    let cancelled = app
        .send(calls::CANCEL, json!({"requestKey": attempt.key}))
        .await;
    let expected = json!({"state":"removed", "reason":"cancelled", "requestKey":"attempt"});
    assert_eq!(setup_of(&cancelled), &expected);

    let overview = app.send(OVERVIEW, json!({})).await;
    assert_eq!(setup_of(&overview), &expected, "membership still unknown");
    cloud_says(&app.state, true);
    let overview = app.send(OVERVIEW, json!({})).await;
    assert_eq!(setup_of(&overview), &expected, "removal confirmed");
    cloud_says(&app.state, false);
    let overview = app.send(OVERVIEW, json!({})).await;
    assert_eq!(setup_of(&overview), &json!({"state":"on"}));
}

/// Take one step of an attempt that is recorded, as after a restart.
pub(super) async fn step_after_restart(
    state: &Arc<EngramState>,
    attempt: &mut Attempt,
) -> Option<Setup> {
    let scope = calls::ledger(state).unwrap();
    let mut pending = attempt
        .binding()
        .unwrap()
        .record_pending(&scope, serde_json::to_vec(attempt).unwrap())
        .unwrap();
    let token = state
        .backup_setup
        .begin_join(&attempt.key, false)
        .ok()
        .unwrap();
    let mut poll = Poll {
        state,
        token: &token,
        admission: Some(state.backup_setup.admission.lock().await),
    };
    let modules = LiveModules::new(state);
    step(&mut poll, &modules, &scope, &mut pending, attempt)
        .await
        .unwrap()
}

/// Only the other computer's answer says whether the vault has to keep this
/// computer's keys beside those of earlier setups.
#[tokio::test]
async fn backup_join_of_a_removed_computer_does_not_end_for_unreadable_earlier_keys() {
    let (_directory, app) = enrolled().await;
    cloud_says(&app.state, true);
    let vault = app.state.keystore.as_ref().unwrap().test_vault();
    vault.set_item("earlier-keys", 3, b"not the keys".to_vec());
    let mut attempt = Attempt {
        fell_out: Some(State::Removed),
        ..super::tests::attempt()
    };
    // There is no service to talk to, so it can wait for a long time.
    let step = step_after_restart(&app.state, &mut attempt);
    let ended = tokio::time::timeout(Duration::from_secs(3), step).await;
    let reason = ended.ok().flatten().and_then(|setup| setup.reason);
    assert_ne!(reason, Some("old_keys_unreadable"));
}

/// After the other computer said yes, Engram restarts, and no request is noted
/// any more. The attempt succeeded only if this computer's enrollment is a new
/// one, not the one it had before.
#[tokio::test]
async fn backup_join_is_not_done_while_the_old_enrollment_is_still_here() {
    for replaced in [false, true] {
        let (_directory, app) = enrolled().await;
        let here = calls::enrolled_id(&app.state);
        let before = Some("66666666666666666666666666666666".to_owned());
        let mut attempt = Attempt {
            account: calls::enrolled_account(&app.state),
            authorized: true,
            collecting_keys: true,
            fell_out: Some(State::Removed),
            old_id: if replaced { before } else { here },
            ..super::tests::attempt()
        };
        let ended = step_after_restart(&app.state, &mut attempt).await.unwrap();
        if replaced {
            assert!(ended.state == State::On);
        } else {
            assert_eq!(ended.reason, Some("internal"));
            assert!(attempt.ended(ended, &app.state).state == State::Removed);
        }
    }
}

/// A computer that gets back in keeps its pause. Its first backup must not break
/// it, for example on a metered connection.
#[tokio::test]
async fn backup_join_leaves_the_first_backup_to_the_schedule_during_a_pause() {
    for paused in [true, false] {
        let (_directory, app) = enrolled().await;
        let account = calls::enrolled_account(&app.state).unwrap();
        if paused {
            let pause = engram_store::BackupPause {
                started_at_ms: now_ms(),
                until_at_ms: None,
            };
            let store = app.state.store.as_ref().unwrap();
            store
                .with_backup_app_write(account, |write| write.put_pause(pause))
                .unwrap();
        }
        app.state.run_acquisitions.lock().unwrap().clear();
        calls::first_backup(&app.state).await;
        let runs = app.state.run_acquisitions.lock().unwrap().len();
        assert_eq!(runs == 0, paused, "{runs} runs");
    }
}

/// A copied computer can be removed before it has an entry of its own. The
/// shared key can't add one then, so there is nothing to wait for.
#[tokio::test]
async fn backup_join_of_a_copied_computer_ends_if_the_shared_entry_was_removed() {
    for removed in [false, true] {
        let (_directory, app) = enrolled().await;
        stop_as_a_copy(&app.state);
        let mut attempt = Attempt::own_entry(&app.state, "request".into(), Vec::new());
        cloud_says(&app.state, removed);
        let ended = step_after_restart(&app.state, &mut attempt).await;
        let Some(ended) = ended else {
            assert!(!removed);
            continue;
        };
        assert!(removed, "the cloud is only away: {}", json!(ended));
        assert_eq!(ended.reason, Some("interrupted"));
        assert!(attempt.ended(ended, &app.state).state == State::Removed);
    }
}

/// While the new keys wait for the vault, the computer has no enrollment. It
/// must not look like one that never had backup.
#[tokio::test]
async fn backup_join_and_enable_wait_for_a_replacement_that_has_begun() {
    let (directory, mut app) = enrolled().await;
    note_a_replacement(directory.path());
    let overview = app.send(OVERVIEW, json!({})).await;
    assert_eq!(
        setup_of(&overview),
        &json!({"state":"setting_up", "reason":"vault_unavailable"})
    );
    let args = json!({"requestKey":"example-setup","quotaBytes":50_000_000_000_u64});
    for (method, params) in [
        (calls::ENABLE, args),
        (JOIN, json!({"requestKey":"request","computer":DESK})),
    ] {
        let refused = app.send(method, params).await;
        assert_eq!(refused["reply"]["code"], "busy", "{method}: {refused}");
    }
}

/// The daemon's refusal of a question, with the reason it gives.
fn refused(code: &str, reason: &str) -> operator_confirm::Refusal {
    let mut body = subc_protocol::ErrorBody::new(code, "refused");
    body.detail = Some(json!({"reason": reason}));
    operator_confirm::Refusal::from_daemon(body)
}

fn copied(reason: &str, key: &str) -> Value {
    json!({"state":"copied", "reason":reason, "requestKey":key})
}

/// Every state that the setup page draws for a copied computer.
#[tokio::test]
async fn backup_join_copied_samples_match_management_frames() {
    let mut samples = Samples::default();
    let (_directory, mut app) = enrolled().await;
    stop_as_a_copy(&app.state);
    samples.add(
        "overview_copied",
        "Another computer backs up under this one's entry, so this one stopped. The button can be offered.",
        app.send(OVERVIEW, json!({})).await,
    );
    app.state
        .backup_setup
        .begin_question("request")
        .ok()
        .unwrap();
    samples.add(
        "overview_copied_question",
        "The button was pressed, and this computer asks the person. The call is still open.",
        app.send(OVERVIEW, json!({})).await,
    );
    samples.add(
        "join_copied_twice",
        "The app repeats its call while the question is open.",
        app.send(JOIN, json!({"requestKey":"request"})).await,
    );
    samples.add(
        "join_copied_other_key",
        "Another press while the question is open.",
        app.send(JOIN, json!({"requestKey":"different"})).await,
    );
    samples.add(
        "cancel_copied",
        "The question was withdrawn.",
        app.send(calls::CANCEL, json!({"requestKey":"request"}))
            .await,
    );
    for (reason, name, when) in [
        (
            "declined",
            "overview_copied_declined",
            "The person said no.",
        ),
        (
            "timed_out",
            "overview_copied_timed_out",
            "Nobody answered in time.",
        ),
        (
            "cancelled",
            "overview_copied_cancelled",
            "The question was withdrawn.",
        ),
        (
            "interrupted",
            "overview_copied_interrupted",
            "The app closed while the question was open.",
        ),
        (
            "nobody_can_confirm",
            "overview_copied_nobody_can_confirm",
            "This computer can't check that it's the person.",
        ),
        (
            "internal",
            "overview_copied_internal",
            "Something else failed. The log says what.",
        ),
    ] {
        app.state.backup_setup.finished(Setup {
            reason: Some(reason),
            request_key: Some("request".into()),
            ..Setup::new(State::Copied)
        });
        samples.add(name, when, app.send(OVERVIEW, json!({})).await);
    }
    let params = json!({"requestKey":"request"});
    let agreed = own_entry::start(&app.state, params.clone(), |_| future::ready(Ok(()))).await;
    app.state.backup_setup.stop();
    assert_eq!(
        agreed.unwrap()["setup"],
        json!({"state":"setting_up", "requestKey":"request"})
    );
    samples.add(
        "join_copied",
        "The person agreed. The rest goes on in the background, with or without the app.",
        app.send(JOIN, params).await,
    );
    crate::backup_join::record_samples("copied.json", samples.0);
}

/// Let a backup of this computer wait for its upload.
fn stage_a_backup(state: &EngramState, id: u8) {
    let store = state.store.as_ref().unwrap();
    store
        .record_generation_full(
            store.reserve_generation().unwrap(),
            [id; 16],
            [id; 32],
            [id; 16],
            0,
            engram_store::ChunkPolicy::ContentDefined,
            1,
            1,
            &[],
            None,
        )
        .unwrap();
}

/// The new entry can't take over a backup that still waits here. The person has
/// to agree to lose it, so one that is made after they were asked stops the
/// change, and the next question counts it.
#[tokio::test]
async fn backup_join_says_which_waiting_backups_an_entry_of_its_own_deletes() {
    let (_directory, app) = enrolled().await;
    stop_as_a_copy(&app.state);
    stage_a_backup(&app.state, 1);
    let answer = own_entry::start(&app.state, json!({"requestKey":"request"}), |question| {
        assert!(
            question.contains("1 backup not yet uploaded is deleted"),
            "{question}"
        );
        stage_a_backup(&app.state, 2);
        future::ready(Ok(()))
    })
    .await
    .unwrap();
    let mut setup = answer["setup"].clone();
    let waiting = setup.as_object_mut().unwrap().remove("waitingBackups");
    assert_eq!(waiting.unwrap()["count"], 2);
    assert_eq!(setup, copied("backup_added", "request"));
    assert!(journal(&app.state).unwrap().is_none());

    let answer = own_entry::start(&app.state, json!({"requestKey":"request"}), |question| {
        assert!(
            question.contains("2 backups not yet uploaded are deleted"),
            "{question}"
        );
        future::ready(Ok(()))
    })
    .await
    .unwrap();
    app.state.backup_setup.stop();
    assert_eq!(answer["setup"]["state"], "setting_up", "{answer}");
}

/// The entry can be made long after the yes, for example once the internet is
/// back. A backup that was made meanwhile must not go with the others.
#[tokio::test]
async fn backup_join_deletes_no_backup_that_was_made_after_the_yes() {
    for added in [false, true] {
        let (_directory, app) = enrolled().await;
        stop_as_a_copy(&app.state);
        stage_a_backup(&app.state, 1);
        let mut attempt = Attempt::own_entry(&app.state, "request".into(), vec![[1; 16]]);
        if added {
            stage_a_backup(&app.state, 2);
        }
        cloud_says(&app.state, false);
        let ended = step_after_restart(&app.state, &mut attempt).await;
        let store = app.state.store.as_ref().unwrap();
        let left = store.list_unpublished_generations().unwrap().len();
        if added {
            let ended = attempt.ended(ended.unwrap(), &app.state);
            assert!(ended.state == State::Copied);
            assert_eq!(ended.reason, Some("backup_added"));
            assert_eq!(left, 2);
        } else {
            assert!(ended.is_none(), "it only waits for the cloud");
            assert_eq!(left, 1);
        }
    }
}

/// A copied computer whose attempt has added an entry to the account's history, and
/// then ended for a backup that was made after the yes.
async fn with_an_entry_that_it_does_not_use_yet() -> (tempfile::TempDir, TestCloud, Arc<EngramState>)
{
    let home = tokio::task::spawn_blocking(|| {
        let _slot = kdf();
        let mut home = Household::new();
        home.b.state.keystore.as_mut().unwrap().machine =
            Some("22222222222222222222222222222222".parse().unwrap());
        stop_as_a_copy(&home.b.state);
        stage_a_backup(&home.b.state, 1);
        home.b.add_own_entry_and_stop();
        stage_a_backup(&home.b.state, 2);
        home
    })
    .await
    .unwrap();
    let Household { cloud, b, .. } = home;
    let Home {
        directory, state, ..
    } = b;
    let state = Arc::new(state);
    let mut attempt = Attempt::own_entry(&state, "first".into(), vec![[1; 16]]);
    let ended = step_after_restart(&state, &mut attempt).await.unwrap();
    assert_eq!(ended.reason, Some("backup_added"));
    let (scope, pending, _) = journal(&state).unwrap().unwrap();
    let shown = finish(&state, &scope, &pending, &attempt, ended)
        .await
        .unwrap();
    assert!(shown.state == State::Copied);
    (directory, cloud, state)
}

/// Nobody else has the key of that entry. If the next yes made another one, it would
/// stay in the list as a computer that doesn't exist.
#[tokio::test(flavor = "multi_thread")]
async fn backup_join_goes_on_with_the_entry_that_an_ended_attempt_has_added() {
    let (_directory, cloud, state) = with_an_entry_that_it_does_not_use_yet().await;
    let entries = || cloud.state.lock().unwrap().chain.len();
    let (before, shared) = (entries(), calls::enrolled_id(&state));
    // So that the new place doesn't begin with a backup.
    let pause = engram_store::BackupPause {
        started_at_ms: now_ms(),
        until_at_ms: None,
    };
    let account = calls::enrolled_account(&state).unwrap();
    let store = state.store.as_ref().unwrap();
    store
        .with_backup_app_write(account, |write| write.put_pause(pause))
        .unwrap();

    let answer = own_entry::start(&state, json!({"requestKey":"second"}), |question| {
        assert!(
            question.contains("2 backups not yet uploaded are deleted"),
            "{question}"
        );
        future::ready(Ok(()))
    })
    .await
    .unwrap();
    assert_eq!(answer["setup"]["state"], "setting_up", "{answer}");
    tokio::time::timeout(Duration::from_secs(120), async {
        while [None, shared.clone()].contains(&calls::enrolled_id(&state)) {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("the entry was not taken");
    state.backup_setup.stop();

    assert_eq!(entries(), before, "no second entry");
    let own = state.keystore.as_ref().unwrap().load().unwrap().unwrap();
    let own = ed25519_dalek::SigningKey::from_bytes(&own.device_seed).verifying_key();
    let cloud = cloud.state.lock().unwrap();
    let RecordBody::RosterAdd { new_pubkey, .. } = &cloud.chain.last().unwrap().body else {
        panic!("the newest record adds the entry");
    };
    assert_eq!(new_pubkey, own.as_bytes());
}

/// The shared key signs nothing any more once another computer has taken the shared
/// entry off the list. What it began must not keep this computer from asking there.
#[tokio::test(flavor = "multi_thread")]
async fn backup_join_forgets_an_entry_that_the_shared_key_can_no_longer_finish() {
    let (_directory, _cloud, state) = with_an_entry_that_it_does_not_use_yet().await;
    let store = state.store.as_ref().unwrap();
    assert!(store.pending_enrollment().unwrap().is_some());
    cloud_says(&state, true);
    let _ = calls::overview_setup(&state);
    other_computers_answer(&state);
    let params = json!({"requestKey":"other"});
    let started = super::tests::start_without_test_contention(&state, params).await;
    state.backup_setup.stop();
    assert_eq!(started.unwrap()["setup"]["state"], "setting_up");
    assert!(store.pending_enrollment().unwrap().is_none());
}

#[tokio::test]
async fn backup_join_changes_nothing_on_a_copied_computer_without_a_yes() {
    let (directory, mut app) = enrolled().await;
    stop_as_a_copy(&app.state);
    let state_file = || std::fs::read(directory.path().join("keystore.json")).unwrap();
    let vault = app.state.keystore.as_ref().unwrap().test_vault();
    let (file, keys) = (state_file(), vault.item("keys"));
    for (refusal, reason) in [
        (refused("operator_declined", "person"), "declined"),
        (refused("operator_declined", "backoff"), "declined"),
        (refused("operator_declined", "route_closed"), "interrupted"),
        (
            refused("operator_presence_unavailable", "timeout"),
            "timed_out",
        ),
        (
            operator_confirm::Refusal::new(
                "operator_presence_unavailable",
                operator_confirm::TIMED_OUT,
            ),
            "timed_out",
        ),
        (
            refused("operator_presence_unavailable", "provider_error"),
            "nobody_can_confirm",
        ),
    ] {
        // The same key can ask again, because nothing was recorded.
        let answer = own_entry::start(&app.state, json!({"requestKey":"request"}), |question| {
            assert!(
                question.ends_with("the backups made so far stay."),
                "{question}"
            );
            future::ready(Err(refusal))
        })
        .await
        .unwrap();
        assert_eq!(answer["setup"], copied(reason, "request"));
        assert!(!app.state.backup_setup.busy());
        assert!(journal(&app.state).unwrap().is_none());
        let overview = app.send(OVERVIEW, json!({})).await;
        assert_eq!(setup_of(&overview), &copied(reason, "request"));
    }
    assert_eq!(state_file(), file);
    assert_eq!(vault.item("keys"), keys);
    assert!(vault.item("engram.ceremony").is_none());
}

/// The call was let through as one from a copied computer, but meanwhile an
/// upload has shown that this one has its entry for itself.
#[tokio::test]
async fn backup_join_asks_nobody_on_a_computer_with_an_entry_of_its_own() {
    let (_directory, app) = enrolled().await;
    let answer = own_entry::start(&app.state, json!({"requestKey":"request"}), |_| {
        future::ready(Err(refused("operator_declined", "person")))
    })
    .await;
    assert_eq!(answer.unwrap_err().code, "not_ready");
    assert!(!app.state.backup_setup.busy());
}

#[tokio::test]
async fn backup_join_question_ends_with_the_app_or_with_a_cancel() {
    let (_directory, mut app) = enrolled().await;
    stop_as_a_copy(&app.state);
    let ask = |state: &Arc<EngramState>| {
        let state = Arc::clone(state);
        tokio::spawn(async move {
            own_entry::start(&state, json!({"requestKey":"request"}), |_| {
                future::pending()
            })
            .await
        })
    };
    let shows = |frame: &Value, wanted: &str| setup_of(frame)["state"] == wanted;

    let call = ask(&app.state);
    let open = loop {
        let overview = app.send(OVERVIEW, json!({})).await;
        if shows(&overview, "waiting_for_person") {
            break overview;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    };
    let open = setup_of(&open);
    assert_eq!(open["onlyHere"], true, "{open}");
    assert!(open.get("waitingFor").is_none(), "{open}");
    assert!(open.get("confirmByMs").is_none(), "{open}");
    // The app is gone, and with it the call.
    call.abort();
    assert!(call.await.unwrap_err().is_cancelled());
    let overview = app.send(OVERVIEW, json!({})).await;
    assert_eq!(setup_of(&overview), &copied("interrupted", "request"));

    let call = ask(&app.state);
    while !app.state.backup_setup.busy() {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let cancelled = app
        .send(calls::CANCEL, json!({"requestKey":"request"}))
        .await;
    assert_eq!(setup_of(&cancelled), &copied("cancelled", "request"));
    assert_eq!(
        call.await.unwrap().unwrap()["setup"],
        copied("cancelled", "request")
    );
    assert!(journal(&app.state).unwrap().is_none());
}
