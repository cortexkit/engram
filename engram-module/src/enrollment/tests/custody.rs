use super::ceremonies::assert_no_ceremony_bytes;
use crate::keystore::ceremony::{lock, RequesterSecrets, ITEM};
use crate::keystore::vault::VaultError;
use crate::test_support::{
    ceremony_test_state, ceremony_test_state_at, enrolled_local_state, ChainOnlyServer,
};
use crate::{decode_fixed_blob, hex16};
use serde_json::json;
use zeroize::Zeroizing;

fn canary() -> Zeroizing<[u8; 32]> {
    let mut secret = Zeroizing::new([0; 32]);
    getrandom::getrandom(&mut *secret).unwrap();
    secret
}

fn unavailable() -> VaultError {
    VaultError::Unavailable("test vault is temporarily unavailable".into())
}

#[test]
fn request_vault_failure_writes_no_row_and_boot_erases_a_vault_only_request() {
    let (path, state) = ceremony_test_state();
    let store = state.store.as_ref().unwrap();
    let kf = state.keystore.as_ref().unwrap();
    let vault = kf.test_vault();
    let params = json!({"accountId": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"});
    vault.state().fail_next.push_back(("put", unavailable()));
    assert_eq!(
        state.enroll_request(&params).unwrap_err().0,
        "keys_unavailable"
    );
    assert!(store.pending_enrollment().unwrap().is_none());

    let seed = canary();
    let dh = canary();
    lock()
        .open(kf)
        .unwrap()
        .insert_requester(
            [1; 32],
            RequesterSecrets {
                device_seed: seed.clone(),
                ephemeral_secret: dh.clone(),
            },
        )
        .unwrap();
    assert_no_ceremony_bytes(
        &path,
        "request vault write before row",
        &[seed.as_slice(), dh.as_slice()],
    );
    drop(state);
    let (_, restarted) = ceremony_test_state_at(path.clone());
    restarted.reconcile_ceremony_vault().unwrap();
    assert!(!vault.state().items.contains_key(ITEM));
    assert_no_ceremony_bytes(
        &path,
        "boot after vault-only request",
        &[seed.as_slice(), dh.as_slice()],
    );
    let first = restarted.enroll_request(&params).unwrap();
    vault.state().unreachable = Some(unavailable());
    assert_eq!(
        restarted.enroll_request(&params).unwrap_err().0,
        "keys_unavailable"
    );
    vault.state().unreachable = None;
    let retried = restarted.enroll_request(&params).unwrap();
    assert_eq!(first["requestBlob"], retried["requestBlob"]);
    drop(restarted);
    std::fs::remove_dir_all(path).unwrap();
}

#[test]
fn approval_vault_secret_survives_challenge_to_intent_and_boot_without_entering_sqlite() {
    let _slot = crate::test_support::kdf();
    let (approver_path, approver, account) = enrolled_local_state();
    let (requester_path, requester) = ceremony_test_state();
    let request = requester
        .enroll_request(&json!({"accountId": hex16(&account)}))
        .unwrap();
    let params = json!({"requestBlob": request["requestBlob"]});
    let kf = approver.keystore.as_ref().unwrap();
    let vault = kf.test_vault();
    let orphan = canary();
    lock()
        .open(kf)
        .unwrap()
        .insert_responder([1; 32], orphan.clone())
        .unwrap();
    assert_no_ceremony_bytes(
        &approver_path,
        "responder vault write before challenge row",
        &[orphan.as_slice()],
    );
    vault.state().fail_next.push_back(("put", unavailable()));
    assert_eq!(
        approver.enroll_challenge(&params).unwrap_err().0,
        "keys_unavailable"
    );
    let request_id = decode_fixed_blob(&request, "requestDigest").unwrap();
    assert!(approver
        .store
        .as_ref()
        .unwrap()
        .enrollment_challenge_for_request(request_id)
        .unwrap()
        .is_none());

    let issued = approver.enroll_challenge(&params).unwrap();
    let id = decode_fixed_blob(&issued, "challengeId").unwrap();
    let dh = Zeroizing::new(*lock().open(kf).unwrap().responder(id).unwrap());
    assert_no_ceremony_bytes(&approver_path, "pending challenge", &[dh.as_slice()]);
    let ks = approver.enrollment().unwrap();
    drop(approver);
    let (_, approver) = ceremony_test_state_at(approver_path.clone());
    approver.reconcile_ceremony_vault().unwrap();
    let resumed = approver.enroll_challenge(&params).unwrap();
    assert_eq!(issued["challengeBlob"], resumed["challengeBlob"]);
    let sas = requester
        .enroll_complete(&json!({"challengeBlob": issued["challengeBlob"]}))
        .unwrap();
    assert_eq!(sas["sas"], issued["sas"]);

    let before_append = ChainOnlyServer::start(vec![ks.genesis_wire.clone()]);
    let approve = |url: &str| json!({"challengeId": issued["challengeId"], "workerUrl": url, "confirm": true});
    vault.state().unreachable = Some(unavailable());
    assert_eq!(
        approver
            .enroll_approve(&approve(&before_append.url))
            .unwrap_err()
            .0,
        "keys_unavailable"
    );
    assert!(before_append.requests.lock().unwrap().is_empty());
    vault.state().unreachable = None;
    assert!(approver
        .enroll_approve(&approve(&before_append.url))
        .is_err());
    let store = approver.store.as_ref().unwrap();
    let intent = store
        .enrollment_intent(id)
        .unwrap()
        .expect("intent must land before append");
    assert!(store.enrollment_challenge(id).unwrap().is_none());
    assert_no_ceremony_bytes(
        &approver_path,
        "durable intent, no append reply",
        &[dh.as_slice()],
    );
    drop(approver);

    let (_, approver) = ceremony_test_state_at(approver_path.clone());
    approver.reconcile_ceremony_vault().unwrap();
    let after_append = ChainOnlyServer::start(vec![ks.genesis_wire.clone(), intent.record_wire]);
    let approved = approver
        .enroll_approve(&approve(&after_append.url))
        .unwrap();
    assert!(approved["approveBlob"].as_str().is_some());
    assert_no_ceremony_bytes(
        &approver_path,
        "approval sealed and returned",
        &[dh.as_slice()],
    );

    let (other_path, other_requester) = ceremony_test_state();
    let other_request = other_requester
        .enroll_request(&json!({"accountId": hex16(&account)}))
        .unwrap();
    let other_challenge = approver
        .enroll_challenge(&json!({"requestBlob": other_request["requestBlob"]}))
        .unwrap();
    let other_id = decode_fixed_blob(&other_challenge, "challengeId").unwrap();
    let kf = approver.keystore.as_ref().unwrap();
    let other_dh = Zeroizing::new(*lock().open(kf).unwrap().responder(other_id).unwrap());
    let db = rusqlite::Connection::open(approver_path.join("store.db")).unwrap();
    db.execute(
        "UPDATE enrollment_intents SET committed_at=0 WHERE challenge_id=?1",
        [id],
    )
    .unwrap();
    approver.reconcile_ceremony_vault().unwrap();
    {
        let guard = lock();
        let ceremonies = guard.open(kf).unwrap();
        assert!(ceremonies.responder(id).is_err());
        assert!(
            ceremonies.responder(other_id).unwrap() == &*other_dh,
            "unrelated challenge secret changed"
        );
    }
    db.execute(
        "UPDATE enrollment_challenges SET expires_at=0 WHERE challenge_id=?1",
        [other_id],
    )
    .unwrap();
    drop(db);
    approver.reconcile_ceremony_vault().unwrap();
    assert!(!vault.state().items.contains_key(ITEM));
    assert!(!approver
        .store
        .as_ref()
        .unwrap()
        .has_approval_ceremony(id)
        .unwrap());
    assert_no_ceremony_bytes(
        &approver_path,
        "expired approval cleaned up",
        &[dh.as_slice(), other_dh.as_slice()],
    );
    drop((approver, requester, other_requester));
    std::fs::remove_dir_all(approver_path).unwrap();
    std::fs::remove_dir_all(requester_path).unwrap();
    std::fs::remove_dir_all(other_path).unwrap();
}

#[test]
fn promotion_boundaries_put_only_public_roots_and_witnesses_in_sqlite() {
    let _slot = crate::test_support::kdf();
    let (approver_path, approver, account) = enrolled_local_state();
    let roots = engram_core::roots::RootSet::default()
        .canonical_bytes()
        .unwrap();
    let stages = [
        "operational put",
        "root installation",
        "request deletion",
        "vault erasure",
        "completed",
    ];
    for (stage, label) in stages.into_iter().enumerate() {
        let (path, requester) = ceremony_test_state();
        let request = requester
            .enroll_request(&json!({"accountId": hex16(&account)}))
            .unwrap();
        let id = decode_fixed_blob(&request, "requestDigest").unwrap();
        let kf = requester.keystore.as_ref().unwrap();
        let store = requester.store.as_ref().unwrap();
        let vault = kf.test_vault();
        let db = rusqlite::Connection::open(path.join("store.db")).unwrap();
        match stage {
            0 => vault.state().fail_next.push_back(("put", unavailable())),
            1 => db.execute_batch("CREATE TRIGGER stop_on_roots BEFORE INSERT ON root_store BEGIN SELECT RAISE(ABORT, 'interrupted before roots'); END;").unwrap(),
            2 => db.execute_batch("CREATE TRIGGER stop_on_request BEFORE DELETE ON pending_enrollment BEGIN SELECT RAISE(ABORT, 'interrupted before request delete'); END;").unwrap(),
            3 => vault.state().fail_next.push_back(("delete", unavailable())),
            _ => (),
        }
        let (seed, dh) = {
            let guard = lock();
            let mut ceremonies = guard.open(kf).unwrap();
            let secrets = ceremonies.requester(id).unwrap();
            let seed = secrets.device_seed.clone();
            let dh = secrets.ephemeral_secret.clone();
            let mut ks = approver.enrollment().unwrap();
            ks.device_seed = *seed;
            let result = super::super::ceremony::promote_request(
                kf,
                store,
                &mut ceremonies,
                &ks,
                &roots,
                id,
            );
            assert_eq!(result.is_ok(), stage == 4, "{label}: {result:?}");
            (seed, dh)
        };
        assert_eq!(requester.enrollment().is_some(), stage >= 1, "{label}");
        assert_eq!(
            store.root_set().unwrap().as_deref(),
            (stage >= 2).then_some(roots.as_slice()),
            "{label}"
        );
        assert_eq!(
            store.pending_enrollment().unwrap().is_none(),
            stage >= 3,
            "{label}"
        );
        assert_eq!(vault.state().items.contains_key(ITEM), stage < 4, "{label}");
        assert_no_ceremony_bytes(&path, label, &[seed.as_slice(), dh.as_slice()]);
        drop((db, requester));
        let (_, restarted) = ceremony_test_state_at(path.clone());
        restarted.reconcile_ceremony_vault().unwrap();
        assert_eq!(
            vault.state().items.contains_key(ITEM),
            stage < 3,
            "boot after {label}"
        );
        assert_no_ceremony_bytes(&path, label, &[seed.as_slice(), dh.as_slice()]);
        drop(restarted);
        std::fs::remove_dir_all(path).unwrap();
    }
    drop(approver);
    std::fs::remove_dir_all(approver_path).unwrap();
}
