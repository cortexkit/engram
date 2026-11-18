//! Session operator ops during a vault outage. A key failure must come back
//! under its own code (`keys_unavailable` here), never as "not enrolled", a
//! missing cloud target, or a local-only answer that skips the cloud.

use crate::test_support::*;
use crate::*;

const SESSION: [u8; 16] = [0x5A; 16];

/// An enrolled device whose vault has stopped answering, holding a lease row
/// for SESSION in `lease`.
fn outage(lease: engram_store::LeaseState) -> (std::path::PathBuf, EngramState) {
    let (path, state) = ceremony_test_state();
    let kf = state.keystore.as_ref().unwrap();
    kf.enroll_for_test();
    state
        .store
        .as_ref()
        .unwrap()
        .put_lease_state(&engram_store::LeaseRow {
            session_ref: SESSION,
            state: lease,
            pub_ok: engram_store::LeasePubOk::Ok,
            classification_term: Some(1),
            classification_token_hash: Some([0; 32]),
            classification_cloud_durable: Some(false),
            last_token_hash: None,
            acquire_id: None,
            ack_through_seq: 0,
            renewal_deadline_unix_ms: None,
        })
        .unwrap();
    kf.simulate_vault_outage();
    (path, state)
}

/// Names a cloud target, so a refusal cannot be blamed on a missing one. The
/// key failure must be answered before any request is sent to it.
fn params() -> serde_json::Value {
    json!({
        "sessionRef": hex16(&SESSION),
        "workerUrl": "http://offline-session-fixture",
    })
}

fn assert_keys_unavailable(result: Result<serde_json::Value, (String, String)>, op: &str) {
    let error = result.unwrap_err();
    assert_eq!(
        error.0, "keys_unavailable",
        "{op} must pass a key failure through under its own code: {error:?}"
    );
}

#[test]
fn session_read_reports_a_key_failure_not_not_enrolled() {
    let _kdf_slot = kdf();
    let (path, state) = outage(engram_store::LeaseState::Active);
    assert_keys_unavailable(state.session_read(&params()), "session.read");
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn admit_refuses_a_key_failure_and_writes_nothing() {
    let _kdf_slot = kdf();
    let (path, state) = outage(engram_store::LeaseState::Active);
    let store = state.store.as_ref().unwrap();
    let seeded = store.get_lease_state(SESSION).unwrap();
    // SESSION already has a lease row; FRESH has none, so admission would
    // have to create one.
    const FRESH: [u8; 16] = [0x5B; 16];
    for session in [SESSION, FRESH] {
        let mut admit = params();
        admit["sessionRef"] = json!(hex16(&session));
        admit["stream"] = json!("host");
        admit["fromOffset"] = json!(0);
        admit["walBytes"] = json!("ff");
        assert_keys_unavailable(state.session_admit(&admit), "session.admit");
        assert_eq!(
            store.session_wal_watermark(session).unwrap(),
            0,
            "a refused admission must append no WAL record"
        );
        assert!(
            store.session_stream_offsets(session).unwrap().is_empty(),
            "a refused admission must move no stream offset"
        );
    }
    assert_eq!(
        store.get_lease_state(SESSION).unwrap(),
        seeded,
        "a refused admission must leave the existing lease row as it was"
    );
    assert_eq!(
        store.get_lease_state(FRESH).unwrap(),
        None,
        "a refused admission must create no lease row"
    );
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn handoff_and_park_repair_report_a_key_failure_not_a_missing_cloud_target() {
    let _kdf_slot = kdf();
    let (path, state) = outage(engram_store::LeaseState::Active);
    assert_keys_unavailable(state.session_handoff(&params()), "session.handoff");
    let _ = std::fs::remove_dir_all(path);

    let (path, state) = outage(engram_store::LeaseState::Parked);
    let mut repair = params();
    repair["retryGeneration"] = json!(1);
    assert_keys_unavailable(state.session_park_repair(&repair), "session.park_repair");
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn force_take_refuses_a_key_failure_and_records_no_local_takeover() {
    let _kdf_slot = kdf();
    let (path, state) = outage(engram_store::LeaseState::Active);
    let mut force = params();
    force["confirm"] = json!(true);
    assert_keys_unavailable(state.session_force_take(&force), "session.force_take");
    let row = state
        .store
        .as_ref()
        .unwrap()
        .get_lease_state(SESSION)
        .unwrap()
        .unwrap();
    assert_eq!(
        (row.state, row.acquire_id),
        (engram_store::LeaseState::Active, None),
        "a refused force take must leave the lease row as it was"
    );
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn stop_eval_and_seed_fence_report_a_key_failure() {
    let _kdf_slot = kdf();
    let (path, state) = outage(engram_store::LeaseState::Active);
    assert_keys_unavailable(state.session_stop_eval(&params()), "session.stop_eval");
    assert_keys_unavailable(state.session_seed_fence(&params()), "session.seed_fence");
    let _ = std::fs::remove_dir_all(path);
}
