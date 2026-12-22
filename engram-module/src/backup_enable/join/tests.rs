use super::*;

const COMPUTER: &str = "22222222222222222222222222222222";

fn fixture() -> (tempfile::TempDir, Arc<EngramState>) {
    let dir = tempfile::tempdir().unwrap();
    let (_, mut state) = crate::test_support::ceremony_test_state_at(dir.path().into());
    state.keystore.as_mut().unwrap().machine =
        Some("11111111111111111111111111111111".parse().unwrap());
    (dir, Arc::new(state))
}

fn attempt() -> Attempt {
    Attempt {
        key: "attempt".into(),
        named: Some(COMPUTER.into()),
        computer: COMPUTER.into(),
        name: Some("Other desk".into()),
        started_ms: now_ms(),
        account: None,
        request: None,
        confirm_by_ms: None,
        authorized: false,
        cancel_requested: false,
    }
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
    let reply = start(&state, json!({"requestKey":"selected"}))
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
        calls::reply(attempt.progress(true))["setup"]["reason"],
        "computer_away"
    );
    attempt.confirm_by_ms = Some(42);
    let waiting = calls::reply(attempt.progress(true));
    assert_eq!(
        waiting,
        json!({"setup":{"state":"waiting_for_person", "confirmByMs":42,
        "requestKey":"attempt", "waitingFor":{"name":"Other desk"}}})
    );
    attempt.authorized = true;
    assert_eq!(
        calls::reply(attempt.progress(false)),
        json!({"setup":{"state":"setting_up", "requestKey":"attempt"}})
    );
    assert_eq!(
        calls::reply(terminal(&json!({"state":"not_found"})).unwrap())["setup"]["reason"],
        "interrupted"
    );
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
        (Some(false), Ok(json!({"inBackup": true})), Some("away")),
    ] {
        let mut wire = row.clone();
        if let Some(connected) = connected {
            wire["connected"] = json!(connected);
        } else {
            wire.as_object_mut().unwrap().remove("connected");
        }
        let computer = classify_computer(serde_json::from_value(wire).unwrap(), |id| {
            assert_ne!(
                connected,
                Some(false),
                "an offline computer must not be queried"
            );
            assert_eq!(id, COMPUTER);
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
