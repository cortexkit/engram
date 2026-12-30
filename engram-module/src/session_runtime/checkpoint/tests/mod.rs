use super::*;
use crate::test_support::*;
use engram_core::{client_ops::PublishClaim, envelope::ObjectType};
use engram_worker_harness::proxy::{ProxiedRequest, ProxyFault, RecordingProxy};

fn operation(request: &ProxiedRequest, op: &str) -> bool {
    request
        .json_body
        .as_ref()
        .is_some_and(|body| body["operation"] == op)
}

fn object_claims(requests: &[ProxiedRequest]) -> Vec<PublishClaim> {
    requests
        .iter()
        .filter(|r| operation(r, "v3.session_claim_batch"))
        .flat_map(|r| {
            serde_json::from_value::<Vec<PublishClaim>>(
                r.json_body.as_ref().unwrap()["claims"].clone(),
            )
            .unwrap()
        })
        .collect()
}

const ID: [u8; 16] = *b"checkpoint-tests";
const PAYLOAD: &[u8] = b"checkpoint records";

fn prepare(state: &EngramState, target: &cloud::CloudTarget, ks: &keystore::Keystore) {
    target.ensure_worker_token(ks).unwrap();
    assert_eq!(
        session_door::require_writable_lease(state, ID, Some(target.clone())).unwrap_err()["error"],
        "lease_acquiring"
    );
    let bytes = session::records::encode(&session::records::Record {
        stream: "reserved:mc".into(),
        offset: 0,
        bytes: PAYLOAD.to_vec(),
    })
    .unwrap();
    state
        .store
        .as_ref()
        .unwrap()
        .append_session_wal(ID, &bytes)
        .unwrap();
}

fn drive(
    state: &EngramState,
    target: &cloud::CloudTarget,
    ks: &keystore::Keystore,
) -> WriterResult<()> {
    state
        .store
        .as_ref()
        .unwrap()
        .put_writer_schedule(ID, 0, 250)
        .unwrap();
    state
        .drive_session_writer_once(target, ks, ID, false)
        .map(|_| ())
}

fn recover_binding(state: &EngramState, target: &cloud::CloudTarget, ks: &keystore::Keystore) {
    target.ensure_worker_token(ks).unwrap();
    let transport = session::lease_driver::CloudLeaseTransport {
        target: target.clone(),
        account_id: ks.account_id,
        session_ref: ID,
        holder: ks.device_pseudonym,
    };
    let mut driver =
        session::lease_driver::LeaseDriver::load(state.store.as_ref().unwrap(), ID, transport)
            .unwrap();
    driver.recover_binding().unwrap();
    state.complete_takeover_verify(target, ks, ID).unwrap();
    session_fix_pub(state, ID, engram_store::LeasePubOk::Ok);
}

fn interrupt_at(
    state: &EngramState,
    target: &cloud::CloudTarget,
    ks: &keystore::Keystore,
    point: &'static str,
) {
    WRITER_FOLD_CRASH.set(Some(point));
    let result = drive(state, target, ks);
    WRITER_FOLD_CRASH.set(None);
    assert_eq!(result, Err(("injected_crash".into(), point.into())));
}

#[test]
fn checkpoint_reuses_the_recorded_claim_and_only_puts_the_missing_object() {
    for kind in [ObjectType::Token, ObjectType::Slab] {
        let _serial = SESSION_FIX_TESTS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let (worker, path, state, original, _) =
            session_v3_worker(ID).expect("local Worker fixture");
        let _dir = session::TestDirectory(path);
        let proxy = RecordingProxy::start(worker.base_url()).unwrap();
        let target = cloud::CloudTarget::new(proxy.url(), original.jwt, None);
        let ks = state.enrollment().unwrap();
        prepare(&state, &target, &ks);
        proxy.take_requests();
        interrupt_at(&state, &target, &ks, "after_checkpoint_claim");
        let requests = proxy.take_requests();
        let claims = object_claims(&requests);
        assert_eq!(
            requests
                .iter()
                .filter(|r| operation(r, "v3.session_claim_batch"))
                .count(),
            1
        );
        assert_eq!(claims.len(), 2);
        assert!(!requests.iter().any(|r| r.method == "PUT"));
        let failed = claims
            .iter()
            .find(|c| c.object_type == kind as u8)
            .unwrap()
            .object_id;
        let accepted = claims
            .iter()
            .find(|c| c.object_id != failed)
            .unwrap()
            .object_id;
        let failed_path = format!("/o/{}", hex16(&failed));
        proxy.set_fault(Some(Box::new(move |r| {
            (r.method == "PUT" && r.path == failed_path).then_some(ProxyFault::Status(400))
        })));
        assert!(drive(&state, &target, &ks).is_err());
        let requests = proxy.take_requests();
        assert!(object_claims(&requests).is_empty());
        assert!(!requests.iter().any(|r| operation(r, "v3.session_cas")));
        let store = state.store.as_ref().unwrap();
        let journal = read_fold_journal(store, ID)
            .unwrap()
            .checkpoint_batch
            .unwrap();
        assert_eq!(journal.proofs.len(), 1);
        assert_eq!(journal.proofs[0].object_id.0, accepted);
        assert!(store.session_cas_intent_v3(ID).unwrap().is_none());
        assert!(store.completed_tail_uploads(ID).unwrap().is_empty());
        assert_eq!(store.writer_uploaded_through(ID).unwrap().unwrap_or(0), 0);

        proxy.set_fault(None);
        interrupt_at(&state, &target, &ks, "before_checkpoint_cas");
        let requests = proxy.take_requests();
        assert!(object_claims(&requests).is_empty());
        assert_eq!(
            requests
                .iter()
                .filter(|r| r.method == "PUT")
                .map(|r| r.path.clone())
                .collect::<Vec<_>>(),
            [format!("/o/{}", hex16(&failed))]
        );
        assert!(!requests.iter().any(|r| operation(r, "v3.session_cas")));
        assert!(store.session_cas_intent_v3(ID).unwrap().is_some());

        drive(&state, &target, &ks).unwrap();
        let requests = proxy.take_requests();
        assert!(!requests
            .iter()
            .any(|r| r.method == "PUT" || operation(r, "v3.session_claim_batch")));
        let body = requests
            .iter()
            .find(|r| operation(r, "v3.session_cas"))
            .unwrap()
            .json_body
            .as_ref()
            .unwrap();
        let proofs: Vec<Uploaded> = serde_json::from_value(body["receipts"].clone()).unwrap();
        assert_eq!(proofs.len(), 2);
        assert_eq!(proofs[0].batch_id, proofs[1].batch_id);
        for id in [failed, accepted] {
            assert!(proofs.iter().any(|proof| proof.object_id.0 == id));
        }
        assert_eq!(
            target.session_status(ks.account_id, ID).unwrap()["tokenSeq"],
            1
        );
    }
}

fn lose_save_answer(proxy: &RecordingProxy) {
    let mut sent = false;
    proxy.set_fault(Some(Box::new(move |r| {
        if operation(r, "v3.session_cas") {
            sent = true;
            Some(ProxyFault::DropResponse)
        } else if sent && operation(r, "v3.container_read") {
            Some(ProxyFault::Status(400))
        } else {
            None
        }
    })));
}

fn assert_checkpoint_contents(target: &cloud::CloudTarget, ks: &keystore::Keystore) {
    let (_, token) = read_current_session_token(target, ks, ID, ObjectReadCaller::Other)
        .unwrap()
        .unwrap();
    assert_eq!((token.body.token_seq, token.body.last_seq), (1, 1));
    let (records, offsets) =
        session::state::read_records(target, ks, &token.body, ObjectReadCaller::Other).unwrap();
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].bytes, PAYLOAD);
    assert_eq!(offsets["reserved:mc"], PAYLOAD.len() as u64);
}

#[test]
fn checkpoint_save_answer_lost_or_not_recorded_is_read_back_without_a_second_send() {
    for lost in [true, false] {
        let _serial = SESSION_FIX_TESTS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let (worker, path, state, original, _) =
            session_v3_worker(ID).expect("local Worker fixture");
        let proxy = RecordingProxy::start(worker.base_url()).unwrap();
        let target = cloud::CloudTarget::new(proxy.url(), original.jwt, None);
        let ks = state.enrollment().unwrap();
        prepare(&state, &target, &ks);
        if lost {
            lose_save_answer(&proxy);
        } else {
            WRITER_FOLD_CRASH.set(Some("after_checkpoint_cas_reply"));
        }
        let outcome = drive(&state, &target, &ks);
        WRITER_FOLD_CRASH.set(None);
        proxy.set_fault(None);
        assert!(outcome.is_err(), "{outcome:?}");
        let requests = proxy.take_requests();
        assert!(requests.iter().any(|r| operation(r, "v3.session_cas")
            && (!lost || r.fault == Some(ProxyFault::DropResponse))));
        assert_checkpoint_contents(&target, &ks);
        let store = state.store.as_ref().unwrap();
        assert_eq!(store.writer_uploaded_through(ID).unwrap().unwrap_or(0), 0);
        assert!(store.session_cas_intent_v3(ID).unwrap().is_some());

        drop(state);
        let (path, reopened) = ceremony_test_state_at(path);
        let _dir = session::TestDirectory(path);
        proxy.take_requests();
        drive(&reopened, &target, &ks).unwrap();
        assert!(!proxy.take_requests().iter().any(|r| r.method == "PUT"
            || operation(r, "v3.session_claim_batch")
            || operation(r, "v3.session_cas")));
        assert!(reopened
            .store
            .as_ref()
            .unwrap()
            .session_cas_intent_v3(ID)
            .unwrap()
            .is_none());
        assert_checkpoint_contents(&target, &ks);
    }
}

#[test]
fn checkpoint_whole_claim_refusal_sends_no_put_and_replays_its_membership() {
    let _serial = SESSION_FIX_TESTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let (worker, path, state, original, _) = session_v3_worker(ID).expect("local Worker fixture");
    let _dir = session::TestDirectory(path);
    let proxy = RecordingProxy::start(worker.base_url()).unwrap();
    let target = cloud::CloudTarget::new(proxy.url(), original.jwt, None);
    let ks = state.enrollment().unwrap();
    prepare(&state, &target, &ks);
    proxy.take_requests();
    proxy.set_fault(Some(Box::new(|r| {
        operation(r, "v3.session_claim_batch").then_some(ProxyFault::Status(403))
    })));
    assert!(drive(&state, &target, &ks).is_err());
    let refused = proxy.take_requests();
    assert!(!refused
        .iter()
        .any(|r| r.method == "PUT" || operation(r, "v3.session_cas")));
    let first = refused
        .iter()
        .find(|r| operation(r, "v3.session_claim_batch"))
        .unwrap()
        .json_body
        .as_ref()
        .unwrap();
    proxy.set_fault(None);
    drive(&state, &target, &ks).unwrap();
    let succeeded = proxy.take_requests();
    let replay = succeeded
        .iter()
        .find(|r| operation(r, "v3.session_claim_batch"))
        .unwrap()
        .json_body
        .as_ref()
        .unwrap();
    assert_eq!(first, replay);
    assert_eq!(succeeded.iter().filter(|r| r.method == "PUT").count(), 2);
    assert_eq!(
        succeeded
            .iter()
            .filter(|r| operation(r, "v3.session_cas"))
            .count(),
        1
    );
    assert_checkpoint_contents(&target, &ks);
}

#[test]
fn checkpoint_term_change_keeps_the_slab_grant_and_replaces_the_token() {
    struct ResetClock;
    impl Drop for ResetClock {
        fn drop(&mut self) {
            cloud::SESSION_TEST_NOW_MS.set(None);
            session::device_lease::TEST_INSTANCE_ID.set(None);
        }
    }
    let _serial = SESSION_FIX_TESTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let _clock = ResetClock;
    let (worker, path, state, original, _) = session_v3_worker(ID).expect("local Worker fixture");
    let proxy = RecordingProxy::start(worker.base_url()).unwrap();
    let target = cloud::CloudTarget::new(proxy.url(), original.jwt, None);
    let ks = state.enrollment().unwrap();
    let started = session_wall_now_ms();
    cloud::SESSION_TEST_NOW_MS.set(Some(started));
    session::device_lease::TEST_INSTANCE_ID.set(Some([0x12; 16]));
    prepare(&state, &target, &ks);
    proxy.take_requests();
    interrupt_at(&state, &target, &ks, "after_checkpoint_claim");
    let first = object_claims(&proxy.take_requests());
    let slab = first
        .iter()
        .find(|claim| claim.object_type == ObjectType::Slab as u8)
        .unwrap()
        .object_id;
    let old_token = first
        .iter()
        .find(|claim| claim.object_type == ObjectType::Token as u8)
        .unwrap()
        .object_id;
    release_store_device_leases(&state);
    drop(state);

    session::device_lease::TEST_INSTANCE_ID.set(Some([0x13; 16]));
    cloud::SESSION_TEST_NOW_MS.set(Some(
        started + engram_core::cloud::session_lease::LEASE_TTL_MS + 1_000,
    ));
    let (path, reopened) = ceremony_test_state_at(path);
    let _dir = session::TestDirectory(path);
    recover_binding(&reopened, &target, &ks);
    proxy.take_requests();
    drive(&reopened, &target, &ks).unwrap();
    let requests = proxy.take_requests();
    let fresh = object_claims(&requests);
    assert_eq!(fresh.len(), 1, "{requests:?}");
    assert_eq!(fresh[0].object_type, ObjectType::Token as u8);
    assert_ne!(fresh[0].object_id, old_token);
    assert!(requests
        .iter()
        .any(|r| r.method == "PUT" && r.path.ends_with(&hex16(&slab))));
    assert!(!requests
        .iter()
        .any(|r| r.method == "PUT" && r.path.ends_with(&hex16(&old_token))));
    assert_checkpoint_contents(&target, &ks);
}

#[test]
#[ignore = "requires a helper built from the released v0.1.3 source"]
fn checkpoint_released_writer_rolls_back_and_reupgrades() {
    let released =
        std::env::var_os("ENGRAM_RELEASE_CHECKPOINT_HELPER").expect("v0.1.3 helper binary");
    for boundary in [
        "after_checkpoint_claim",
        "slab_only",
        "token_only",
        "after_tail",
        "before_checkpoint_cas",
        "send_not_landed",
        "send_landed",
    ] {
        let _serial = SESSION_FIX_TESTS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let (worker, path, state, original, _) =
            session_v3_worker(ID).expect("local Worker fixture");
        let proxy = RecordingProxy::start(worker.base_url()).unwrap();
        let target = cloud::CloudTarget::new(proxy.url(), original.jwt, None);
        let current_instance = session::device_lease::instance_id();
        let ks = state.enrollment().unwrap();
        prepare(&state, &target, &ks);
        proxy.take_requests();
        match boundary {
            "slab_only" | "token_only" => {
                interrupt_at(&state, &target, &ks, "after_checkpoint_claim");
                let claims = object_claims(&proxy.take_requests());
                let fail = if boundary == "slab_only" {
                    ObjectType::Token
                } else {
                    ObjectType::Slab
                };
                let path = format!(
                    "/o/{}",
                    hex16(
                        &claims
                            .iter()
                            .find(|claim| claim.object_type == fail as u8)
                            .unwrap()
                            .object_id
                    )
                );
                proxy.set_fault(Some(Box::new(move |r| {
                    (r.method == "PUT" && r.path == path).then_some(ProxyFault::Status(400))
                })));
                assert!(drive(&state, &target, &ks).is_err());
                let store = state.store.as_ref().unwrap();
                assert_eq!(
                    read_fold_journal(store, ID)
                        .unwrap()
                        .checkpoint_batch
                        .unwrap()
                        .proofs
                        .len(),
                    1
                );
            }
            "send_not_landed" | "send_landed" => {
                if boundary == "send_landed" {
                    lose_save_answer(&proxy);
                } else {
                    proxy.set_fault(Some(Box::new(|r| {
                        operation(r, "v3.session_cas").then_some(ProxyFault::DropRequest)
                    })));
                }
                assert!(drive(&state, &target, &ks).is_err());
            }
            point => interrupt_at(&state, &target, &ks, point),
        }
        proxy.set_fault(None);
        let store = state.store.as_ref().unwrap();
        assert_eq!(store.writer_uploaded_through(ID).unwrap().unwrap_or(0), 0);
        assert_eq!(store.session_wal_watermark(ID).unwrap(), 1);
        assert_eq!(
            target.session_status(ks.account_id, ID).unwrap()["tokenSeq"],
            u64::from(boundary == "send_landed")
        );
        proxy.take_requests();
        release_store_device_leases(&state);
        state.keystore.as_ref().unwrap().write_legacy_for_test(&ks);
        drop(state);

        let output = std::process::Command::new(&released)
            .args(["released_checkpoint_writer", "--nocapture"])
            .env("ENGRAM_CHECKPOINT_PATH", &path)
            .env("ENGRAM_CHECKPOINT_URL", proxy.url())
            .env("ENGRAM_CHECKPOINT_JWT", &target.jwt)
            .env("ENGRAM_CHECKPOINT_INSTANCE", hex16(&current_instance))
            .output()
            .unwrap();
        assert!(
            output.status.success() && String::from_utf8_lossy(&output.stdout).contains("1 passed"),
            "{boundary}: {}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        let requests = proxy.take_requests();
        let sends = requests
            .iter()
            .filter(|r| operation(r, "v3.session_cas"))
            .count();
        assert_eq!(
            sends,
            usize::from(boundary != "send_landed"),
            "{boundary}: {requests:?}"
        );
        let claims = object_claims(&requests);
        if matches!(
            boundary,
            "after_checkpoint_claim" | "slab_only" | "token_only" | "after_tail"
        ) {
            assert_eq!(claims.len(), 2, "{boundary}: {requests:?}");
        } else {
            assert!(claims.is_empty(), "{boundary}: {requests:?}");
        }
        assert_checkpoint_contents(&target, &ks);

        // Reopening with the combined writer must not resurrect the discarded
        // proposal or send a duplicate save over the released writer's head.
        let (path, reopened) = ceremony_test_state_at(path);
        let _dir = session::TestDirectory(path);
        recover_binding(&reopened, &target, &ks);
        proxy.take_requests();
        drive(&reopened, &target, &ks).unwrap();
        assert!(
            !proxy.take_requests().iter().any(|r| r.method == "PUT"
                || operation(r, "v3.session_claim_batch")
                || operation(r, "v3.session_cas")),
            "{boundary}"
        );
        assert!(reopened.session_history_errors().is_empty());
        eprintln!("released checkpoint rollback and re-upgrade: {boundary}");
    }
}

#[test]
#[ignore = "requires a helper built from the released v0.1.3 source"]
fn checkpoint_released_two_claim_state_finishes_after_upgrade() {
    let released =
        std::env::var_os("ENGRAM_RELEASE_CHECKPOINT_HELPER").expect("v0.1.3 helper binary");
    let _serial = SESSION_FIX_TESTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let (worker, path, state, original, _) = session_v3_worker(ID).expect("local Worker fixture");
    let proxy = RecordingProxy::start(worker.base_url()).unwrap();
    let target = cloud::CloudTarget::new(proxy.url(), original.jwt, None);
    let instance = session::device_lease::instance_id();
    let ks = state.enrollment().unwrap();
    prepare(&state, &target, &ks);
    release_store_device_leases(&state);
    state.keystore.as_ref().unwrap().write_legacy_for_test(&ks);
    drop(state);
    proxy.take_requests();
    proxy.set_fault(Some(Box::new(|r| {
        operation(r, "v3.session_cas").then_some(ProxyFault::DropRequest)
    })));
    let output = std::process::Command::new(released)
        .args(["released_checkpoint_writer", "--nocapture"])
        .env("ENGRAM_CHECKPOINT_PATH", &path)
        .env("ENGRAM_CHECKPOINT_URL", proxy.url())
        .env("ENGRAM_CHECKPOINT_JWT", &target.jwt)
        .env("ENGRAM_CHECKPOINT_INSTANCE", hex16(&instance))
        .env("ENGRAM_CHECKPOINT_STAGE_OLD", "1")
        .output()
        .unwrap();
    assert!(
        output.status.success() && String::from_utf8_lossy(&output.stdout).contains("1 passed"),
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    proxy.set_fault(None);
    let requests = proxy.take_requests();
    assert_eq!(
        requests
            .iter()
            .filter(|r| operation(r, "v3.session_claim_batch"))
            .count(),
        2
    );
    assert_eq!(
        target.session_status(ks.account_id, ID).unwrap()["tokenSeq"],
        0
    );

    let (path, reopened) = ceremony_test_state_at(path);
    let _dir = session::TestDirectory(path);
    recover_binding(&reopened, &target, &ks);
    proxy.take_requests();
    drive(&reopened, &target, &ks).unwrap();
    let requests = proxy.take_requests();
    assert!(!requests
        .iter()
        .any(|r| r.method == "PUT" || operation(r, "v3.session_claim_batch")));
    assert_eq!(
        requests
            .iter()
            .filter(|r| operation(r, "v3.session_cas"))
            .count(),
        1
    );
    assert_checkpoint_contents(&target, &ks);
}
