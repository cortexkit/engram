use super::test_cloud::TestCloud;
use crate::keystore::ceremony::{lock, ITEM};
use crate::keystore::vault::VaultError;
use crate::test_support::{ceremony_test_state, ceremony_test_state_at, enrolled_local_state};
use crate::{decode_blob, decode_fixed_blob, hex16, hex_bytes};
use ed25519_dalek::{Signer, SigningKey, VerifyingKey};
use engram_core::enrollment::{open_approve_blob, seal_approve_blob, EnrollmentRequest};
use engram_core::jwt::b64url_encode;
use engram_core::{control, roots};
use serde_json::json;

enum InterruptedBefore {
    InstallRoots { legacy_default: bool },
    DeleteRequest,
    EraseRequester,
}

#[test]
fn promotion_retries_offline_after_keystore_write() {
    retry_promotion(InterruptedBefore::InstallRoots {
        legacy_default: false,
    });
}

#[test]
fn promotion_retries_over_a_legacy_default_root_row() {
    retry_promotion(InterruptedBefore::InstallRoots {
        legacy_default: true,
    });
}

#[test]
fn promotion_retries_offline_after_root_install_without_replacing_newer_roots() {
    retry_promotion(InterruptedBefore::DeleteRequest);
}

#[test]
fn promotion_retry_after_request_delete_erases_requester_and_answers_already_enrolled() {
    retry_promotion(InterruptedBefore::EraseRequester);
}

fn retry_promotion(stop: InterruptedBefore) {
    let _slot = crate::test_support::kdf();
    let (approver_path, approver, account) = enrolled_local_state();
    let (path, requester) = ceremony_test_state();
    let request = requester
        .enroll_request(&json!({"accountId": hex16(&account)}))
        .unwrap();
    let digest = decode_fixed_blob(&request, "requestDigest").unwrap();
    let public = EnrollmentRequest::decode(&decode_blob(&request, "requestBlob").unwrap())
        .unwrap()
        .initiator_signing_public;
    let approver_keys = approver.enrollment().unwrap();
    let cloud = TestCloud::start(
        vec![control::record_from_bytes(&approver_keys.genesis_wire).unwrap()],
        Some(public),
    );
    let roots_at = |token_seq| {
        roots::RootSet {
            live: vec![roots::TokenRoot {
                session_ref: [7; 16],
                token_hash: [token_seq as u8; 32],
                token_seq,
            }],
            retired: Vec::new(),
        }
        .canonical_bytes()
        .unwrap()
    };
    let transfer_roots = roots_at(1);
    let challenge = approver
        .enroll_challenge(&json!({"requestBlob": request["requestBlob"]}))
        .unwrap();
    let approve = approver
        .enroll_approve(&json!({
            "challengeId": challenge["challengeId"], "confirm": true, "workerUrl": cloud.url,
        }))
        .unwrap();
    let kf = requester.keystore.as_ref().unwrap();
    // An approver with an older version sends the roots of its conversations.
    // Seal the same answer with some, so that installing them stays covered.
    let approve = {
        let blob = |value, field| decode_blob(value, field).unwrap();
        let (request, sent) = (
            blob(&request, "requestBlob"),
            blob(&challenge, "challengeBlob"),
        );
        let mut transfer = open_approve_blob(
            &request,
            *lock()
                .open(kf)
                .unwrap()
                .requester(digest)
                .unwrap()
                .ephemeral_secret,
            &sent,
            &blob(&approve, "approveBlob"),
        )
        .unwrap();
        transfer.last_data_root.clone_from(&transfer_roots);
        let responder = *lock()
            .open(approver.keystore.as_ref().unwrap())
            .unwrap()
            .responder(decode_fixed_blob(&challenge, "challengeId").unwrap())
            .unwrap();
        b64url_encode(&seal_approve_blob(&request, &sent, responder, &transfer).unwrap())
    };
    let params = json!({
        "challengeBlob": challenge["challengeBlob"], "approveBlob": approve,
        "workerUrl": cloud.url,
    });
    let vault = kf.test_vault();
    let db = rusqlite::Connection::open(path.join("store.db")).unwrap();
    let (trigger, error) = match stop {
        InterruptedBefore::InstallRoots { .. } => (Some(("INSERT", "root_store")), "store_error"),
        InterruptedBefore::DeleteRequest => (Some(("DELETE", "pending_enrollment")), "store_error"),
        InterruptedBefore::EraseRequester => {
            vault.state().fail_next.push_back((
                "delete",
                VaultError::Unavailable("interrupted before requester erasure".into()),
            ));
            (None, "keys_unavailable")
        }
    };
    if let Some((op, table)) = trigger {
        db.execute_batch(&format!(
            "CREATE TRIGGER interrupt_promotion BEFORE {op} ON {table}
             BEGIN SELECT RAISE(ABORT, 'interrupted promotion'); END;"
        ))
        .unwrap();
    }
    assert_eq!(requester.enroll_complete(&params).unwrap_err().0, error);
    let store = requester.store.as_ref().unwrap();
    assert!(requester.enrollment().is_some());
    assert_eq!(
        store.root_set().unwrap().as_deref(),
        (!matches!(stop, InterruptedBefore::InstallRoots { .. }))
            .then_some(transfer_roots.as_slice())
    );
    assert_eq!(
        store.pending_enrollment().unwrap().is_none(),
        matches!(stop, InterruptedBefore::EraseRequester)
    );
    assert!(lock().open(kf).unwrap().requester(digest).is_ok());
    if trigger.is_some() {
        db.execute_batch("DROP TRIGGER interrupt_promotion")
            .unwrap();
    }
    let default_was_persisted = if let InterruptedBefore::InstallRoots { legacy_default } = stop {
        let empty = roots::RootSet::default().canonical_bytes().unwrap();
        if legacy_default {
            store.put_root_set(&empty).unwrap();
        }
        let reply = requester.roots(&json!({})).unwrap();
        assert_eq!(reply["encoded"], hex_bytes(&empty));
        !legacy_default && store.root_set().unwrap().is_some()
    } else {
        false
    };
    let expected_roots = if matches!(stop, InterruptedBefore::DeleteRequest) {
        let session_ref = [7; 16];
        requester
            .session_register(&json!({"sessionRef": hex16(&session_ref)}))
            .unwrap();
        for token_seq in [1, 2] {
            store
                .put_session_root(&engram_store::SessionRootRow {
                    session_ref,
                    last_verified_token_hash: [token_seq as u8; 32],
                    token_seq,
                })
                .unwrap();
        }
        let newer = roots_at(2);
        let reply = requester
            .roots(&json!({"peerRoots": hex_bytes(&newer)}))
            .unwrap();
        assert_eq!(reply["encoded"], hex_bytes(&newer));
        assert_eq!(store.root_set().unwrap().as_deref(), Some(newer.as_slice()));
        newer
    } else {
        transfer_roots
    };
    let roster = control::verify_chain(&cloud.state.lock().unwrap().chain).unwrap();
    drop((db, requester, cloud));

    let (_, restarted) = ceremony_test_state_at(path.clone());
    let retry = restarted.enroll_complete(&params);
    if matches!(stop, InterruptedBefore::EraseRequester) {
        assert_eq!(retry.unwrap_err().0, "already_enrolled");
    } else {
        assert_eq!(retry.unwrap()["enrolled"], true);
    }
    let store = restarted.store.as_ref().unwrap();
    assert_eq!(store.root_set().unwrap().unwrap(), expected_roots);
    assert!(!default_was_persisted, "a roots read installed the default");
    assert!(store.pending_enrollment().unwrap().is_none());
    assert!(!vault.state().items.contains_key(ITEM));
    let ks = restarted.enrollment().unwrap();
    assert_eq!(roster.devices.get(&public), Some(&ks.device_pseudonym));
    let message = b"sign after enrollment restart";
    let signature = SigningKey::from_bytes(&ks.device_seed).sign(message);
    VerifyingKey::from_bytes(&public)
        .unwrap()
        .verify_strict(message, &signature)
        .unwrap();
    drop((restarted, approver));
    std::fs::remove_dir_all(path).unwrap();
    std::fs::remove_dir_all(approver_path).unwrap();
}
