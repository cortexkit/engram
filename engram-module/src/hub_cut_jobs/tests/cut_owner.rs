use std::{path::Path, time::Instant};

use super::*;

mod daemon;
pub(crate) use daemon::Daemon;

pub(crate) const AGENT: &str = "agent_0000000000000042";
const UNKNOWN: &str = "agent_ffffffffffffffff";
const SECOND: [u8; 16] = [0x33; 16];
const PREFIX: &[u8] = b"before the move";

pub(crate) fn waiting() -> Value {
    let rows: Vec<Value> = serde_json::from_str(include_str!(
        "cut_owner/fixtures/agent-waiting-v2-where.json"
    ))
    .unwrap();
    rows[0]["reply"].clone()
}

fn unknown() -> Value {
    let rows: Vec<Value> = serde_json::from_str(include_str!(
        "cut_owner/fixtures/agent-sessions-v1-where.json"
    ))
    .unwrap();
    rows[1]["reply"].clone()
}

fn admit(state: &EngramState, session: [u8; 16], from: usize, bytes: &[u8]) -> DoorResult<Value> {
    session_door::execute(
        state,
        A,
        "session.admit",
        &json!({
            "sessionRef":crate::hex16(&session),"fromOffset":from,"bytes":crate::hex_bytes(bytes)
        }),
    )
}

fn cut(state: &EngramState, method: &str, id: [u8; 16]) -> DoorResult<Value> {
    cut_ops::execute_with_identity(
        state,
        "reserved:entorhinal",
        method,
        &json!({"cutId":crate::hex16(&id)}),
        || Ok(AUTHOR),
    )
}

fn seal_owned(
    state: &EngramState,
    id: [u8; 16],
    items: &[CutItem],
    owner: Option<(&str, u64)>,
) -> DoorResult<Value> {
    let mut params = params(id, items);
    if let Some((agent, epoch)) = owner {
        params["agentId"] = json!(agent);
        params["claimEpoch"] = json!(epoch);
    }
    cut_ops::execute_with_identity(state, "reserved:entorhinal", "cut.seal", &params, || {
        Ok(AUTHOR)
    })
}

pub(crate) fn hand_off(
    state: &EngramState,
    id: [u8; 16],
    items: &[CutItem],
    owner: Option<(&str, u64)>,
) {
    hand_off_with(state, id, items, owner, Driver::default());
}

pub(crate) fn hand_off_cloud(
    state: &mut EngramState,
    id: [u8; 16],
    items: &[CutItem],
    owner: (&str, u64),
) {
    let source = Arc::new(std::mem::take(state));
    let driver = Driver {
        source_state: Some(Arc::clone(&source)),
        ..Default::default()
    };
    hand_off_with(&source, id, items, Some(owner), driver);
    *state =
        Arc::try_unwrap(source).unwrap_or_else(|_| panic!("the hub upload still holds the source"));
}

fn hand_off_with(
    state: &EngramState,
    id: [u8; 16],
    items: &[CutItem],
    owner: Option<(&str, u64)>,
    mut driver: Driver,
) {
    seal_owned(state, id, items, owner).unwrap();
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(driver.tick(state.store.as_ref().unwrap(), &FixtureHub::default()))
        .unwrap();
    cut(state, "cut.handoff", id).unwrap();
}

pub(crate) fn finish_handoff(state: &EngramState) {
    crate::hub_cut_jobs::handoff::pass(state, state.store.as_ref().unwrap()).unwrap();
}

pub(crate) fn snapshot(dir: &Path) {
    let db = rusqlite::Connection::open(dir.join("store.db")).unwrap();
    let busy: i64 = db
        .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |row| row.get(0))
        .unwrap();
    assert_eq!(busy, 0);
    std::fs::copy(dir.join("store.db"), dir.join("handed-off.db")).unwrap();
}

pub(crate) fn rewind(dir: &Path) {
    for suffix in ["-wal", "-shm"] {
        let file = dir.join(format!("store.db{suffix}"));
        if file.exists() {
            std::fs::remove_file(file).unwrap();
        }
    }
    std::fs::copy(dir.join("handed-off.db"), dir.join("store.db")).unwrap();
}

fn old_source(owner: Option<(&str, u64)>) -> (crate::session::TestDirectory, EngramState, Daemon) {
    let (dir, descriptor, state) = setup();
    let store = state.store.as_ref().unwrap();
    let items = [
        append(store, A, PREFIX),
        append_to(store, SECOND, A, PREFIX),
    ];
    hand_off(&state, ID, &items, owner);
    snapshot(&dir.0);
    // This write after the snapshot must disappear when the store is rewound.
    append_to(store, [0x44; 16], A, b"a different chat");
    drop(state);
    rewind(&dir.0);
    let state = EngramState {
        store: Some(EngramStore::open(&descriptor).unwrap()),
        connection_file_path: dir.0.join("run/connection.json"),
        ..Default::default()
    };
    let store = state.store.as_ref().unwrap();
    assert!(!store.session_has_local_state([0x44; 16]).unwrap());
    assert_eq!(store.session_cut_fence(SESSION).unwrap(), Some((ID, true)));
    let daemon = Daemon::start(&state.connection_file_path);
    (dir, state, daemon)
}

pub(crate) fn wait_for<T>(mut poll: impl FnMut() -> Option<T>) -> T {
    let deadline = Instant::now() + Duration::from_secs(8);
    loop {
        if let Some(value) = poll() {
            return value;
        }
        assert!(
            Instant::now() < deadline,
            "the cut owner check did not settle"
        );
        std::thread::sleep(Duration::from_millis(5));
    }
}

fn try_write(state: &EngramState, session: [u8; 16]) -> DoorResult<Value> {
    admit(state, session, PREFIX.len(), b"welcome back")
}

fn refused(state: &EngramState, code: &str) {
    assert_eq!(try_write(state, SESSION).unwrap_err()["error"], code);
}

#[test]
fn returned_owner_lifts_the_whole_cut_in_a_rewound_store() {
    let (_dir, state, daemon) = old_source(Some((AGENT, 1)));
    let store = state.store.as_ref().unwrap();
    assert!(store.locally_held_containers().unwrap().is_empty());
    refused(&state, "lease_acquiring");
    let mut reply = waiting();
    reply["result"]["epoch"] = json!(2);
    reply["result"]["moving"] = Value::Null;
    reply["result"].as_object_mut().unwrap().remove("stale");
    daemon.answer(AGENT, Some(reply));
    wait_for(|| {
        store
            .session_cut_fence(SESSION)
            .unwrap()
            .is_none()
            .then_some(())
    });
    assert_eq!(
        store.locally_held_containers().unwrap(),
        vec![SESSION, SECOND]
    );
    for session in [SESSION, SECOND] {
        assert_eq!(
            try_write(&state, session).unwrap()["durableOffset"],
            PREFIX.len() + 12
        );
        assert!(store.session_reserving_cuts(session).unwrap().is_empty());
    }
    assert!(store.pending_hub_handoffs().unwrap().is_empty());
    daemon.expect_no_question();
}

#[test]
fn owned_seal_needs_both_fields_and_never_replaces_the_owner_on_replay() {
    let (_dir, _, state) = setup();
    let mut input = params(ID, &[]);
    let seal = |input: &Value| {
        cut_ops::execute_with_identity(&state, "reserved:entorhinal", "cut.seal", input, || {
            Ok(AUTHOR)
        })
    };
    input["agentId"] = json!(AGENT);
    assert_eq!(seal(&input).unwrap_err()["error"], "invalid_request");
    input["claimEpoch"] = json!(-1);
    assert_eq!(seal(&input).unwrap_err()["error"], "invalid_request");
    input["claimEpoch"] = json!(u64::MAX);
    input["agentId"] = json!("é".repeat(65));
    assert_eq!(seal(&input).unwrap_err()["error"], "invalid_request");
    input["agentId"] = json!(AGENT);
    seal(&input).unwrap();
    seal_owned(&state, ID, &[], Some((UNKNOWN, 5))).unwrap();
    seal_owned(&state, ID, &[], None).unwrap();
    let stored = state
        .store
        .as_ref()
        .unwrap()
        .session_cut_owner(ID)
        .unwrap()
        .unwrap();
    assert_eq!(stored.agent_id, AGENT);
    assert_eq!(stored.claim_epoch, u64::MAX);
}

fn stays_marked(owner: &str, reply: Value) {
    let (_dir, state, daemon) = old_source(Some((owner, 1)));
    refused(&state, "lease_acquiring");
    daemon.answer(owner, Some(reply));
    let checks = &state.session_background.cut_owners;
    let (_, retryable) = wait_for(|| checks.backoff(ID));
    assert!(!retryable);
    refused(&state, "container_handed_off");
    assert_eq!(
        state
            .store
            .as_ref()
            .unwrap()
            .session_cut_fence(SESSION)
            .unwrap(),
        Some((ID, true))
    );
}

#[test]
fn a_claim_at_the_sealed_epoch_leaves_the_mark() {
    stays_marked(AGENT, waiting());
}

#[test]
fn a_claim_that_is_moving_leaves_the_mark() {
    let mut reply = waiting();
    reply["result"]["epoch"] = json!(2);
    reply["result"]["moving"] = json!({"cut_id":"later-move"});
    stays_marked(AGENT, reply);
}

#[test]
fn a_stale_claim_leaves_the_mark() {
    let mut reply = waiting();
    reply["result"]["epoch"] = json!(2);
    reply["result"]["stale"] = json!(true);
    stays_marked(AGENT, reply);
}

#[test]
fn a_claim_without_an_epoch_leaves_the_mark() {
    let mut reply = waiting();
    reply["result"].as_object_mut().unwrap().remove("epoch");
    stays_marked(AGENT, reply);
}

#[test]
fn a_claim_not_held_here_leaves_the_mark() {
    let mut reply = waiting();
    reply["result"]["epoch"] = json!(2);
    reply["result"]["status"] = json!("held_elsewhere");
    stays_marked(AGENT, reply);
}

#[test]
fn an_unknown_claim_leaves_the_mark() {
    stays_marked(UNKNOWN, unknown());
}

#[test]
fn unreachable_owner_leaves_the_mark_and_asks_again_no_earlier_than_a_minute() {
    let (_dir, state, daemon) = old_source(Some((AGENT, 1)));
    refused(&state, "lease_acquiring");
    let before = Instant::now();
    daemon.answer(AGENT, None);
    let checks = &state.session_background.cut_owners;
    let (until, retryable) = wait_for(|| checks.backoff(ID));
    assert!(retryable);
    assert!(
        (before + Duration::from_secs(60)..=Instant::now() + Duration::from_secs(60))
            .contains(&until)
    );
    refused(&state, "lease_acquiring");
    daemon.expect_no_question();
    assert_eq!(
        state
            .store
            .as_ref()
            .unwrap()
            .session_cut_fence(SESSION)
            .unwrap(),
        Some((ID, true))
    );
}

#[test]
fn a_refusal_that_says_nothing_about_the_owner_remains_retryable() {
    let (_dir, state, daemon) = old_source(Some((AGENT, 1)));
    refused(&state, "lease_acquiring");
    let mut reply = unknown();
    reply["code"] = json!("store_busy");
    daemon.answer(AGENT, Some(reply));
    let checks = &state.session_background.cut_owners;
    let (_, retryable) = wait_for(|| checks.backoff(ID));
    assert!(retryable);
    refused(&state, "lease_acquiring");
}

#[test]
fn a_silent_owner_question_is_cut_off_and_remains_retryable() {
    let (_dir, state, daemon) = old_source(Some((AGENT, 1)));
    refused(&state, "lease_acquiring");
    let _unanswered = daemon.question(AGENT);
    let checks = &state.session_background.cut_owners;
    let (_, retryable) = wait_for(|| checks.backoff(ID));
    assert!(retryable);
    refused(&state, "lease_acquiring");
    assert_eq!(
        state
            .store
            .as_ref()
            .unwrap()
            .session_cut_fence(SESSION)
            .unwrap(),
        Some((ID, true))
    );
}

#[test]
fn a_mark_without_an_owner_does_not_send_a_question() {
    let (_dir, state, daemon) = old_source(None);
    refused(&state, "container_handed_off");
    daemon.expect_no_question();
}

#[test]
fn a_cut_shares_one_question_and_keeps_a_refusal_for_ten_minutes() {
    let (_dir, state, daemon) = old_source(Some((AGENT, 1)));
    refused(&state, "lease_acquiring");
    let call = daemon.question(AGENT);
    for session in [SESSION, SECOND] {
        assert_eq!(
            try_write(&state, session).unwrap_err()["error"],
            "lease_acquiring"
        );
    }
    daemon.expect_no_question();
    let before = Instant::now();
    call.answer.send(Some(waiting())).unwrap();
    let checks = &state.session_background.cut_owners;
    let (until, retryable) = wait_for(|| checks.backoff(ID));
    assert!(!retryable);
    assert!(
        (before + Duration::from_secs(600)..=Instant::now() + Duration::from_secs(600))
            .contains(&until)
    );
    for session in [SESSION, SECOND] {
        assert_eq!(
            try_write(&state, session).unwrap_err()["error"],
            "container_handed_off"
        );
    }
    daemon.expect_no_question();
}

#[test]
fn a_late_answer_does_not_lift_a_replaced_mark_or_the_other_chats_of_its_cut() {
    let (dir, state, daemon) = old_source(Some((AGENT, 1)));
    refused(&state, "lease_acquiring");
    let call = daemon.question(AGENT);
    let db = rusqlite::Connection::open(dir.0.join("store.db")).unwrap();
    // Let this one chat come back, then seal and hand it off again before
    // the answer to the old question arrives. The other chat never came back.
    for table in [
        "session_handed_off",
        "session_hub_latches",
        "session_cut_containers",
    ] {
        db.execute(
            &format!("DELETE FROM {table} WHERE session_ref=?1"),
            [SESSION],
        )
        .unwrap();
    }
    let newer = [0x55; 16];
    let item = CutItem {
        session_ref: SESSION,
        stream: A.into(),
        end_offset: PREFIX.len() as u64,
        digest: Sha256::digest(PREFIX).into(),
    };
    hand_off(&state, newer, &[item], Some((AGENT, 2)));
    let mut reply = waiting();
    reply["result"]["epoch"] = json!(2);
    call.answer.send(Some(reply)).unwrap();
    wait_for(|| (!state.session_background.cut_owners.is_asking(ID)).then_some(()));
    let store = state.store.as_ref().unwrap();
    assert_eq!(
        store.session_cut_fence(SESSION).unwrap(),
        Some((newer, true))
    );
    assert_eq!(store.session_cut_fence(SECOND).unwrap(), Some((ID, true)));
}

#[test]
fn a_chat_whose_writer_was_not_stopped_keeps_the_whole_cut_marked() {
    let (_dir, state, _daemon) = old_source(Some((AGENT, 1)));
    let store = state.store.as_ref().unwrap();
    let owner = store.session_cut_owner(ID).unwrap().unwrap();
    let lifted = |locked: &[[u8; 16]]| {
        store
            .lift_returned_cut(SESSION, ID, &owner, locked)
            .unwrap()
    };
    assert_eq!(lifted(&[SESSION]), 0);
    for session in [SESSION, SECOND] {
        assert_eq!(store.session_cut_fence(session).unwrap(), Some((ID, true)));
    }
    assert_eq!(lifted(&[SESSION, SECOND]), 2);
}

#[test]
fn the_owner_is_checked_again_after_the_answer() {
    let (dir, state, daemon) = old_source(Some((AGENT, 1)));
    refused(&state, "lease_acquiring");
    let call = daemon.question(AGENT);
    let db = rusqlite::Connection::open(dir.0.join("store.db")).unwrap();
    db.execute(
        "UPDATE session_cut_owners SET agent_id=?1 WHERE cut_id=?2",
        rusqlite::params![UNKNOWN, ID],
    )
    .unwrap();
    let mut reply = waiting();
    reply["result"]["epoch"] = json!(2);
    call.answer.send(Some(reply)).unwrap();
    wait_for(|| (!state.session_background.cut_owners.is_asking(ID)).then_some(()));
    assert_eq!(
        state
            .store
            .as_ref()
            .unwrap()
            .session_cut_fence(SESSION)
            .unwrap(),
        Some((ID, true))
    );
}
