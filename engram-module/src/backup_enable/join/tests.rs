use super::*;

const COMPUTER: &str = "22222222222222222222222222222222";

fn fixture() -> (tempfile::TempDir, Arc<EngramState>) {
    let dir = tempfile::tempdir().unwrap();
    let (_, mut state) = crate::test_support::ceremony_test_state_at(dir.path().into());
    state.keystore.as_mut().unwrap().machine =
        Some("11111111111111111111111111111111".parse().unwrap());
    (dir, Arc::new(state))
}

pub(super) fn attempt() -> Attempt {
    Attempt {
        key: "attempt".into(),
        named: Some(COMPUTER.into()),
        computer: COMPUTER.into(),
        name: Some("Other desk".into()),
        fingerprint: None,
        started_ms: now_ms(),
        account: None,
        request: None,
        confirm_by_ms: None,
        authorized: false,
        collecting_keys: false,
        fell_out: None,
        old_id: None,
        own_entry: false,
        agreed_to_lose: None,
        retry_at_ms: None,
    }
}

pub(super) async fn start_without_test_contention(
    state: &Arc<EngramState>,
    params: Value,
) -> Answer {
    // Independent fixtures share the process-wide ceremony lock. A busy
    // result from that lock does not say anything about this fixture's setup.
    tokio::time::timeout(Duration::from_secs(60), async {
        loop {
            let result = start(state, params.clone()).await;
            if !result.as_ref().is_err_and(|error| {
                error.code == "busy"
                    && error.detail["message"]
                        == "Recovery or enrollment is running on this computer"
            }) {
                return result;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("test ceremony lock did not become available")
}

#[tokio::test]
async fn backup_join_without_a_ready_computer_does_not_consume_the_key() {
    let (_directory, state) = fixture();
    state
        .backup_setup
        .transition(Setup::new(State::NeedsApproval));
    state
        .backup_setup
        .finish_computers_read(Some(vec![Computer {
            id: COMPUTER.into(),
            name: "Other desk".into(),
            state: ComputerState::Away,
            last_seen_ms: None,
        }]));
    let params = json!({"requestKey":"try"});
    assert_eq!(
        start(&state, params).await.unwrap_err().code,
        "computer_away"
    );
    assert!(journal(&state).unwrap().is_none());
    assert!(!state.backup_setup.busy());
}

#[tokio::test]
async fn backup_join_uses_the_same_ledger_after_restart_and_a_replayed_key_does_not_start_again() {
    let (directory, state) = fixture();
    let attempt = attempt();
    let binding = attempt.binding().unwrap();
    let scope = calls::ledger(&state).unwrap();
    let pending = binding
        .record_pending(&scope, serde_json::to_vec(&attempt).unwrap())
        .unwrap();
    let outcome = finish(
        &state,
        &scope,
        &pending,
        &attempt,
        needs_approval("declined"),
    )
    .await
    .unwrap();
    drop(scope);
    drop(state);
    let (_, mut restarted) = crate::test_support::ceremony_test_state_at(directory.path().into());
    restarted.keystore.as_mut().unwrap().machine =
        Some("11111111111111111111111111111111".parse().unwrap());
    let restarted = Arc::new(restarted);
    let reply = start(
        &restarted,
        call_params(&attempt.key, attempt.named.as_deref()),
    )
    .await
    .unwrap();
    assert_eq!(reply, calls::reply(outcome));
    assert_eq!(
        start(&restarted, call_params(&attempt.key, None))
            .await
            .unwrap_err()
            .code,
        "request_key_reused"
    );
    assert!(!restarted.backup_setup.busy());
}

#[tokio::test]
async fn backup_join_uses_the_first_computer_selected_before_it_restarts() {
    let (_directory, state) = fixture();
    state
        .backup_setup
        .transition(Setup::new(State::NeedsApproval));
    state.backup_setup.finish_computers_read(Some(vec![
        Computer {
            id: "33333333333333333333333333333333".into(),
            name: "Away".into(),
            state: ComputerState::Away,
            last_seen_ms: None,
        },
        Computer {
            id: COMPUTER.into(),
            name: "Other desk".into(),
            state: ComputerState::Ready,
            last_seen_ms: None,
        },
        Computer {
            id: "44444444444444444444444444444444".into(),
            name: "Later".into(),
            state: ComputerState::Ready,
            last_seen_ms: None,
        },
    ]));
    let reply = start_without_test_contention(&state, json!({"requestKey":"selected"}))
        .await
        .unwrap();
    assert_eq!(reply["setup"]["state"], "setting_up");
    let (_, _, saved) = journal(&state).unwrap().unwrap();
    assert_eq!(saved.computer, COMPUTER);
    state.backup_setup.stop();
}

#[test]
fn backup_join_only_reports_away_before_the_card_and_keeps_its_deadline() {
    let mut attempt = attempt();
    assert_eq!(
        calls::reply(attempt.progress(Some(COMPUTER_AWAY)))["setup"]["reason"],
        "computer_away"
    );
    attempt.confirm_by_ms = Some(42);
    let waiting = calls::reply(attempt.progress(Some(COMPUTER_AWAY)));
    assert_eq!(
        waiting,
        json!({"setup":{"state":"waiting_for_person", "confirmByMs":42,
        "requestKey":"attempt", "waitingFor":{"name":"Other desk"}}})
    );
    attempt.authorized = true;
    assert_eq!(
        calls::reply(attempt.progress(Some(COMPUTER_AWAY)))["setup"]["reason"],
        "computer_away"
    );
    assert_eq!(
        calls::reply(attempt.progress(None)),
        json!({"setup":{"state":"setting_up", "requestKey":"attempt"}})
    );
    assert_eq!(
        calls::reply(terminal(&json!({"state":"not_found"})).unwrap())["setup"]["reason"],
        "interrupted"
    );
}

#[test]
fn waiting_for_passes_on_a_saved_fingerprint_and_accepts_an_older_attempt() {
    let mut attempt = attempt();
    attempt.confirm_by_ms = Some(42);
    let legacy = serde_json::to_value(&attempt).unwrap();
    assert!(legacy.get("fingerprint").is_none());
    let mut attempt: Attempt = serde_json::from_value(legacy).unwrap();
    assert_eq!(
        calls::reply(attempt.progress(None))["setup"]["waitingFor"],
        json!({"name":"Other desk"})
    );

    let fingerprint = "28dd3344abcdef000000000000000000";
    attempt.fingerprint = Some(fingerprint.into());
    let attempt: Attempt = serde_json::from_value(serde_json::to_value(&attempt).unwrap()).unwrap();
    assert_eq!(
        calls::reply(attempt.progress(None))["setup"]["waitingFor"],
        json!({"name":"Other desk","fingerprint":fingerprint})
    );
}

#[test]
fn backup_join_asks_every_five_seconds_as_long_as_the_card_is_open() {
    let mut attempt = attempt();
    assert_eq!(attempt.poll(), Duration::from_secs(5));
    attempt.started_ms = now_ms() - DAY_MS / 2;
    assert_eq!(attempt.poll(), Duration::from_secs(30));
    attempt.confirm_by_ms = Some(now_ms() + DAY_MS / 2);
    assert_eq!(attempt.poll(), Duration::from_secs(5));
    attempt.authorized = true;
    assert_eq!(attempt.poll(), Duration::from_secs(30));
}

#[test]
fn backup_join_says_until_when_the_other_computer_takes_no_request() {
    let mut attempt = attempt();
    assert!(attempt.put_off(Some(600_000)));
    assert_eq!(attempt.poll(), Duration::from_secs(30));
    assert_eq!(
        calls::reply(attempt.progress(Some(ASKED_TOO_OFTEN))),
        json!({"setup":{"state":"setting_up", "reason":"asked_too_often",
        "requestKey":"attempt", "retryAtMs":attempt.retry_at_ms}})
    );
    assert_eq!(
        calls::reply(attempt.progress(Some(COMPUTER_AWAY))),
        json!({"setup":{"state":"setting_up", "reason":"computer_away", "requestKey":"attempt"}})
    );
    assert!(attempt.put_off(Some(8_000)));
    let next = attempt.poll();
    assert!(
        (6..=8).contains(&next.as_millis().div_ceil(1_000)),
        "{next:?}"
    );
    // An answer without a time, and one that nobody can mean.
    assert!(attempt.put_off(None));
    assert!(attempt.pause().unwrap() <= Duration::from_secs(60));
    assert!(attempt.put_off(Some(u64::MAX)));
    assert!(attempt.pause().unwrap() <= Duration::from_secs(3_600));

    attempt.retry_at_ms = Some(now_ms() - 1);
    assert_eq!(attempt.poll(), Duration::from_secs(5));
    // The clock was put back.
    attempt.retry_at_ms = Some(now_ms() + 2 * HOUR_MS);
    assert_eq!(attempt.pause(), None);

    // Five minutes are left of the day that an attempt lasts.
    attempt.started_ms = now_ms() - DAY_MS + 300_000;
    assert!(attempt.put_off(Some(60_000)));
    assert!(!attempt.put_off(Some(600_000)));
}

#[tokio::test]
async fn backup_join_asks_nobody_while_the_other_computer_takes_no_request() {
    for (wait, reason) in [(600_000, Some(ASKED_TOO_OFTEN)), (0, None)] {
        let (_directory, state) = fixture();
        let mut attempt = attempt();
        attempt.retry_at_ms = Some(now_ms() + wait);
        let ended = way_back_tests::step_after_restart(&state, &mut attempt).await;
        assert!(ended.is_none());
        let shown = state.backup_setup.snapshot();
        assert!(shown.state == State::SettingUp);
        // Without the pause it gets as far as asking for the list of computers.
        assert_eq!(shown.reason, reason);
    }
}

#[tokio::test]
async fn backup_join_keeps_a_sent_request_when_the_first_read_after_absence_fails() {
    for confirm_by_known in [false, true] {
        let (_directory, state) = fixture();
        let mut attempt = attempt();
        attempt.started_ms -= 3 * DAY_MS;
        attempt.request = Some("already-sent".into());
        attempt.confirm_by_ms = confirm_by_known.then_some(attempt.started_ms + DAY_MS);
        assert!(way_back_tests::step_after_restart(&state, &mut attempt)
            .await
            .is_none());
        let (_, _, saved) = journal(&state).unwrap().unwrap();
        assert_eq!(saved.request, attempt.request);
    }

    let (_directory, state) = fixture();
    let mut attempt = attempt();
    attempt.started_ms -= 10 * DAY_MS;
    attempt.request = Some("already-sent".into());
    let ended = way_back_tests::step_after_restart(&state, &mut attempt)
        .await
        .unwrap();
    assert_eq!(ended.reason, Some("timed_out"));
}

#[tokio::test]
async fn backup_join_cancel_while_away_releases_setup_for_a_different_computer() {
    let (_directory, state) = fixture();
    let mut attempt = attempt();
    attempt.request = Some("already-sent".into());
    let scope = calls::ledger(&state).unwrap();
    attempt
        .binding()
        .unwrap()
        .record_pending(&scope, serde_json::to_vec(&attempt).unwrap())
        .unwrap();
    assert!(state.backup_setup.begin_join(&attempt.key, false).is_ok());
    let cancelled = calls::handle(
        &state,
        calls::CANCEL,
        json!({"requestKey":attempt.key}),
        None,
    )
    .await
    .unwrap();
    assert_eq!(cancelled["setup"]["reason"], "cancelled");
    let another = "44444444444444444444444444444444";
    let started =
        start_without_test_contention(&state, json!({"requestKey":"another", "computer":another}))
            .await
            .unwrap();
    assert_eq!(started["setup"]["state"], "setting_up");
    assert_eq!(journal(&state).unwrap().unwrap().2.computer, another);
    state.backup_setup.stop();
}

#[tokio::test]
async fn backup_join_cancel_that_waited_for_the_keys_to_arrive_erases_nothing() {
    let (_directory, state) = fixture();
    let mut attempt = attempt();
    attempt.request = Some("already-sent".into());
    let scope = calls::ledger(&state).unwrap();
    attempt
        .binding()
        .unwrap()
        .record_pending(&scope, serde_json::to_vec(&attempt).unwrap())
        .unwrap();
    assert!(state.backup_setup.begin_join(&attempt.key, false).is_ok());
    // The keys arrive while the cancellation waits for its turn. From then on
    // the other computer has added this one, and its keys must stay.
    let admission = state.backup_setup.admission.lock().await;
    let params = json!({"requestKey":attempt.key});
    let cancel = calls::handle(&state, calls::CANCEL, params, None);
    let keys_arrive = async {
        tokio::task::yield_now().await;
        state.backup_setup.mark_uploading();
        drop(admission);
    };
    let (refused, ()) = tokio::join!(cancel, keys_arrive);
    assert_eq!(refused.unwrap_err().code, "too_late");
    assert_eq!(journal(&state).unwrap().unwrap().2.key, attempt.key);
    state.backup_setup.stop();
}

#[test]
fn backup_join_does_not_display_an_empty_list_before_discovery() {
    let setup = Setup::new(State::NeedsApproval);
    assert!(json!(setup).get("computers").is_none());
}

#[tokio::test]
async fn backup_join_keeps_a_paired_computer_that_cannot_answer_about_backup() {
    let row = serde_json::from_value(
        json!({"machine_id":COMPUTER,"name":"Desk","fingerprint":COMPUTER,
        "verified_by_person":true,"same_account":true,"connected":true}),
    )
    .unwrap();
    let computer = classify_computer(row, |_| {
        std::future::ready(Err(Refusal::new("fed_not_exposed", "Disabled")))
    })
    .await;
    assert_eq!(json!(computer)["state"], "unavailable");
}

#[tokio::test]
async fn backup_join_cancels_an_away_computer_during_a_poll_and_can_start_on_another() {
    let (_directory, state) = fixture();
    let mut attempt = attempt();
    let account = [6; 16];
    let requested = jobs::blocking(&state, move |state| {
        state.enroll_request(&json!({"accountId":crate::hex16(&account)}))
    })
    .await
    .unwrap()
    .unwrap();
    attempt.account = Some(account);
    attempt.request = Some(requested["requestDigest"].as_str().unwrap().into());
    let scope = calls::ledger(&state).unwrap();
    let digest = scope
        .store
        .pending_enrollment()
        .unwrap()
        .unwrap()
        .request_digest;
    attempt
        .binding()
        .unwrap()
        .record_pending(&scope, serde_json::to_vec(&attempt).unwrap())
        .unwrap();
    let token = state
        .backup_setup
        .begin_join(&attempt.key, false)
        .ok()
        .unwrap();
    let (waiting, started) = tokio::sync::oneshot::channel();
    let in_flight = tokio::spawn({
        let state = Arc::clone(&state);
        async move {
            let admission = state.backup_setup.admission.lock().await;
            let mut poll = Poll {
                state: &state,
                token: &token,
                admission: Some(admission),
            };
            poll.call(async {
                waiting.send(()).unwrap();
                std::future::pending::<()>().await
            })
            .await
        }
    });
    started.await.unwrap();
    // The read above never ends. The limit leaves room for other tests that hold
    // the process-wide ceremony lock.
    let cancelled = tokio::time::timeout(
        Duration::from_secs(60),
        calls::handle(
            &state,
            calls::CANCEL,
            json!({"requestKey":attempt.key}),
            None,
        ),
    )
    .await
    .expect("cancellation must not wait for a read from the other computer")
    .unwrap();
    assert_eq!(cancelled["setup"]["state"], "needs_approval");
    assert_eq!(cancelled["setup"]["reason"], "cancelled");
    assert!(in_flight.await.unwrap().is_err());
    assert!(scope.store.pending_enrollment().unwrap().is_none());
    jobs::blocking(&state, move |state| {
        let lock = crate::keystore::ceremony::lock();
        let ceremonies = lock.open(state.keystore.as_ref().unwrap()).unwrap();
        assert!(ceremonies.requester(digest).is_err());
    })
    .await
    .unwrap();
    let next = "44444444444444444444444444444444";
    assert_eq!(
        start_without_test_contention(&state, json!({"requestKey":"retry", "computer":next}))
            .await
            .unwrap()["setup"]["state"],
        "setting_up"
    );
    assert_eq!(journal(&state).unwrap().unwrap().2.computer, next);
    state.backup_setup.stop();
}

#[test]
fn backup_join_incomplete_pairing_is_not_an_empty_inventory() {
    let base = json!({"machine_id":COMPUTER,"name":"Desk","fingerprint":COMPUTER,
        "verified_by_person":true,"same_account":true,"connected":true});
    for missing in ["same_account", "verified_by_person"] {
        let mut row = base.clone();
        row.as_object_mut().unwrap().remove(missing);
        assert!(discovery_candidates(vec![serde_json::from_value(row).unwrap()]).is_none());
    }
}

#[test]
fn backup_join_can_ask_a_computer_that_another_one_introduced() {
    let upstream: Value = serde_json::from_str(include_str!(
        "../../../tests/fixtures/backup-join-upstream/callosum-computers-read-v1.4-engram.json"
    ))
    .unwrap();
    let recorded = |name: &str| {
        let mut cases = upstream["cases"].as_array().unwrap().iter();
        cases.find(|case| case["name"] == name).unwrap()["reply"]["computers"].clone()
    };
    // The ids of the computers to ask, or `None` if that isn't known yet.
    let asks = |rows: &Value| {
        discovery_candidates(serde_json::from_value(rows.clone()).unwrap())
            .map(|rows| rows.map(|row| row.machine_id).collect::<Vec<_>>())
    };
    let introduced = "33333333333333333333333333333333";
    for (case, wanted) in [
        ("engram_introduced", vec![COMPUTER, introduced]),
        ("engram_introducer_gone", vec![introduced]),
        ("engram_introducer_without_name", vec![COMPUTER, introduced]),
        (
            "engram_paired_by_code_afterwards",
            vec![COMPUTER, introduced],
        ),
        ("engram_org_grant", vec![]),
    ] {
        assert_eq!(asks(&recorded(case)).unwrap(), wanted, "{case}");
    }

    let introducer_gone = recorded("engram_introducer_gone");
    for (field, value, wanted) in [
        ("introduced_by", None, Some(vec![])),
        ("same_account", Some(json!(false)), Some(vec![])),
        ("removed", Some(json!(true)), Some(vec![])),
        ("same_account", None, None),
        (
            "verified_by_person",
            None,
            Some(vec![introduced.to_owned()]),
        ),
    ] {
        let mut rows = introducer_gone.clone();
        let row = rows[0].as_object_mut().unwrap();
        match &value {
            Some(value) => row.insert(field.into(), value.clone()),
            None => row.remove(field),
        };
        assert_eq!(asks(&rows), wanted, "{field}: {value:?}");
    }
}

#[test]
fn backup_join_discovery_distinguishes_not_read_empty_and_unknown_pairing() {
    let coordinator = super::super::coordinator::SetupCoordinator::default();
    coordinator.transition(Setup::new(State::NeedsApproval));
    assert!(json!(coordinator.snapshot()).get("computers").is_none());
    coordinator.finish_computers_read(Some(Vec::new()));
    assert_eq!(json!(coordinator.snapshot())["computers"], json!([]));
    coordinator.finish_computers_read(None);
    assert_eq!(json!(coordinator.snapshot())["computers"], json!([]));
}

#[tokio::test]
async fn backup_join_and_recovery_cannot_start_over_each_other() {
    let (_directory, state) = fixture();
    let account = [6; 16];
    let params = json!({"accountId":crate::hex16(&account), "accountJwt":"test",
        "workerUrl":"http://127.0.0.1:9", "recoveryCode":"test"});
    assert!(state.backup_setup.begin_join("joining", false).is_ok());
    assert_eq!(
        jobs::blocking(&state, move |state| state.recover(&params))
            .await
            .unwrap()
            .unwrap_err()
            .0,
        "busy"
    );
    let enable = super::super::calls::handle(
        &state,
        super::super::calls::ENABLE,
        json!({"requestKey":"first", "quotaBytes":1_000_000_000_u64}),
        None,
    )
    .await
    .unwrap_err();
    assert_eq!(enable.code, "already_running");
    state.backup_setup.finished(Setup::new(State::Off));
    jobs::blocking(&state, move |state| {
        state.enroll_request(&json!({"accountId":crate::hex16(&account)}))
    })
    .await
    .unwrap()
    .unwrap();
    assert_eq!(
        start(
            &state,
            json!({"requestKey":"already-enrolling", "computer":COMPUTER})
        )
        .await
        .unwrap_err()
        .code,
        "busy"
    );
    assert!(journal(&state).unwrap().is_none());
}

#[tokio::test]
async fn backup_join_computer_discovery_obeys_connected_devices_and_only_shows_last_seen_for_away()
{
    let sample: Value = serde_json::from_str(include_str!(
        "../../../tests/fixtures/backup-join-upstream/callosum-computers-read-v1.3.json"
    ))
    .unwrap();
    let row = sample["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|case| case["name"] == "engram_account")
        .unwrap()["reply"]["computers"][0]
        .clone();
    for (connected, verdict, state) in [
        (Some(true), Ok(json!({"inBackup": true})), Some("ready")),
        (None, Ok(json!({"inBackup": true})), Some("ready")),
        (
            Some(true),
            Err(Refusal::new("fed_peer_away", "Asleep")),
            Some("away"),
        ),
        (Some(true), Ok(json!({"inBackup": false})), None),
        (
            Some(true),
            Err(Refusal::new("fed_not_exposed", "Disabled")),
            Some("unavailable"),
        ),
        (Some(false), Ok(json!({"inBackup": true})), Some("away")),
    ] {
        let mut wire = row.clone();
        if let Some(connected) = connected {
            wire["connected"] = json!(connected);
        } else {
            wire.as_object_mut().unwrap().remove("connected");
        }
        let computer = classify_computer(serde_json::from_value(wire).unwrap(), |address| {
            assert_ne!(
                connected,
                Some(false),
                "an offline computer must not be queried"
            );
            assert_eq!(address, row["fingerprint"]);
            std::future::ready(verdict)
        })
        .await;
        let encoded = json!(computer);
        assert_eq!(encoded["state"].as_str(), state);
        assert_eq!(
            encoded.get("lastSeenMs").and_then(Value::as_u64),
            (state == Some("away")).then_some(1_790_000_000_000)
        );
    }
}

/// A join whose answer has arrived, with the cloud and the answer's blobs. Its keys
/// aren't installed yet.
struct Answered {
    _directory: tempfile::TempDir,
    approver_path: std::path::PathBuf,
    state: Arc<EngramState>,
    cloud: crate::enrollment::tests::test_cloud::TestCloud,
    attempt: Attempt,
    blobs: Value,
}

impl Drop for Answered {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.approver_path);
    }
}

impl Answered {
    async fn new() -> Self {
        use crate::{enrollment::tests::test_cloud::TestCloud, test_support::enrolled_local_state};
        use engram_core::{control, enrollment::EnrollmentRequest, jwt::b64url_decode};

        let slot = crate::test_support::kdf();
        let (approver_path, approver, account) = enrolled_local_state();
        drop(slot);
        let (directory, state) = fixture();
        let requested = jobs::blocking(&state, move |state| {
            state.enroll_request(&json!({"accountId":crate::hex16(&account)}))
        })
        .await
        .unwrap()
        .unwrap();
        let wire = b64url_decode(requested["requestBlob"].as_str().unwrap()).unwrap();
        let genesis = approver.enrollment().unwrap().genesis_wire.clone();
        let cloud = TestCloud::start(
            vec![control::record_from_bytes(&genesis).unwrap()],
            Some(
                EnrollmentRequest::decode(&wire)
                    .unwrap()
                    .initiator_signing_public,
            ),
        );
        state.settings.test_cloud_url(&cloud.url);
        let url = cloud.url.clone();
        let blobs = tokio::task::spawn_blocking(move || {
            let challenge = approver.enroll_challenge(&requested).unwrap();
            let mut reply = approver
                .enroll_approve(&json!({
                    "challengeId":challenge["challengeId"], "confirm":true, "workerUrl":url,
                }))
                .unwrap();
            json!({"challengeBlob":challenge["challengeBlob"], "approveBlob":reply["approveBlob"].take()})
        })
        .await
        .unwrap();
        let attempt = Attempt {
            account: Some(account),
            authorized: true,
            collecting_keys: true,
            ..attempt()
        };
        assert!(state.backup_setup.begin_join(&attempt.key, false).is_ok());
        Self {
            _directory: directory,
            approver_path,
            state,
            cloud,
            attempt,
            blobs,
        }
    }

    /// Try to install the keys. A try that fails says why on the page.
    async fn install(&self) -> Option<Setup> {
        install_keys(&self.state, &self.attempt, self.blobs.clone())
            .await
            .unwrap()
    }
}

#[tokio::test]
async fn backup_join_names_a_locked_vault_while_it_waits_and_finishes_once_it_opens() {
    let join = Answered::new().await;
    let vault = join.state.keystore.as_ref().unwrap().test_vault();
    vault.state().refuse_all = Some(crate::keystore::vault::VaultError::Unavailable(
        "locked".into(),
    ));
    assert!(join.install().await.is_none());
    assert_eq!(
        json!(join.state.backup_setup.snapshot()),
        json!({"state":"setting_up", "reason":"vault_unavailable", "requestKey":"attempt"})
    );
    vault.state().refuse_all = None;
    assert!(join.install().await.unwrap().state == State::On);
}

/// Trying again doesn't make the old keys readable, so the attempt must not go on for
/// days.
#[tokio::test]
async fn backup_join_ends_when_the_answer_has_no_place_beside_unreadable_old_keys() {
    let join = Answered::new().await;
    let vault = join.state.keystore.as_ref().unwrap().test_vault();
    vault.set_item("keys", 7, br#"{"format":2}"#.to_vec());
    let ended = join.install().await.expect("the join must not go on");
    assert_eq!(ended.reason, Some("old_keys_unreadable"));
}

#[test]
fn backup_join_names_the_proxy_while_it_waits() {
    use crate::https::test_proxy::{refusing_proxy, run_child, server, EXPECTED_CODE};
    for (status, code) in [
        ("403 Forbidden", "cloud_proxy_refused"),
        ("407 Proxy Authentication Required", "cloud_proxy_sign_in"),
    ] {
        let (server, proxy) = (server(), refusing_proxy(status));
        run_child(
            "backup_enable::join::tests::joins_behind_a_proxy",
            server.address,
            &[
                ("HTTPS_PROXY", &proxy.proxy_url("http")),
                ("HOME", "/tmp"),
                (EXPECTED_CODE, code),
            ],
        );
    }
}

#[tokio::test]
#[ignore = "runs in a child process with a proxy"]
async fn joins_behind_a_proxy() {
    use crate::https::test_proxy::{server_url, EXPECTED_CODE};
    let code = std::env::var(EXPECTED_CODE).unwrap();

    // Before the other computer is asked, the cloud has to say once more that the
    // account of the old setup is gone.
    let (_directory, app) = account_gone_tests::gone().await;
    app.state.settings.test_cloud_url(&server_url());
    let failure = jobs::blocking(&app.state, |state| state.make_room_for_a_join(None))
        .await
        .unwrap()
        .unwrap_err();
    assert_eq!(waiting_on(&failure), Some(code.as_str()), "{failure:?}");

    // The answer has arrived, and the keys are checked against the cloud.
    let join = Answered::new().await;
    join.state.settings.test_cloud_url(&server_url());
    assert!(join.install().await.is_none());
    assert_eq!(
        json!(join.state.backup_setup.snapshot()),
        json!({"state":"setting_up", "reason":code, "requestKey":"attempt"})
    );
    // An ordinary outage has no reason that a person could help with.
    join.state
        .settings
        .test_cloud_url(crate::test_support::UNREACHABLE_WORKER_URL);
    assert!(join.install().await.is_none());
    assert_eq!(join.state.backup_setup.snapshot().reason, None);

    join.state.settings.test_cloud_url(&join.cloud.url);
    assert!(join.install().await.unwrap().state == State::On);
}

#[tokio::test]
async fn setup_ends_before_anybody_is_asked_when_the_folder_can_never_take_the_keys() {
    let (directory, state) = fixture();
    crate::keystore::WITHOUT_HARD_LINKS
        .lock()
        .unwrap()
        .push(directory.path().into());
    let mut attempt = attempt();
    let scope = calls::ledger(&state).unwrap();
    let mut pending = attempt
        .binding()
        .unwrap()
        .record_pending(&scope, serde_json::to_vec(&attempt).unwrap())
        .unwrap();
    let token = state
        .backup_setup
        .begin_join(&attempt.key, false)
        .ok()
        .unwrap();
    let mut poll = Poll {
        state: &state,
        token: &token,
        admission: Some(state.backup_setup.admission.lock().await),
    };
    // There is no service to talk to, so any call would only wait.
    let ended = step(
        &mut poll,
        &LiveModules::new(&state),
        &scope,
        &mut pending,
        &mut attempt,
    )
    .await
    .unwrap()
    .expect("the join must not go on");
    assert_eq!(ended.reason, Some("internal"));
    assert!(attempt.request.is_none());
    drop(poll);
    state.backup_setup.finished(ended);

    let ended = flow::attempt(
        Arc::clone(&state),
        "enable".into(),
        1_000_000_000,
        None,
        CancellationToken::new(),
    )
    .await;
    assert!(ended.setup.state == State::Failed);
    assert_eq!(ended.setup.reason, Some("internal"));
    assert!(ended.pending.is_none());
}

/// Backup keys that only a newer version can read must not be deleted, so the new
/// ones would find no place after the cloud has the new backup.
#[tokio::test]
async fn setup_ends_before_anybody_is_asked_when_the_vault_has_unreadable_old_keys() {
    let (_directory, state) = fixture();
    let vault = state.keystore.as_ref().unwrap().test_vault();
    vault.set_item("keys", 7, br#"{"format":2}"#.to_vec());
    // There is no service to talk to, so any call would only wait.
    let mut attempt = attempt();
    let ended = way_back_tests::step_after_restart(&state, &mut attempt)
        .await
        .expect("the join must not go on");
    assert_eq!(ended.reason, Some("old_keys_unreadable"));
    assert!(attempt.request.is_none());
    state.backup_setup.finished(ended);

    let ended = flow::attempt(
        Arc::clone(&state),
        "enable".into(),
        1_000_000_000,
        None,
        CancellationToken::new(),
    )
    .await;
    assert!(ended.setup.state == State::Failed);
    assert_eq!(ended.setup.reason, Some("old_keys_unreadable"));
    assert!(ended.pending.is_none());

    // An operator who carries the messages is told before there is one.
    let refused = state
        .enroll_request(&json!({"accountId": "11".repeat(16)}))
        .unwrap_err();
    assert_eq!(refused.0, "old_keys_unreadable");
    let store = state.store.as_ref().unwrap();
    assert!(store.pending_enrollment().unwrap().is_none());
}
