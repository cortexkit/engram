use crate::keystore::ceremony::ITEM as CEREMONY;
use crate::keystore::erasure::BEFORE_VAULT_DELETES;
use crate::keystore::vault::VaultError;
use crate::keystore::{crash_at, CrashPoint};
use crate::test_support::{ceremony_test_state, ceremony_test_state_at, kdf};
use crate::*;
use std::sync::mpsc;
use std::time::Duration;

const KEYS: &str = "keys";
const MARKER: &str = "keystore.erasing.json";
const STATE: &str = "keystore.json";

fn confirmed() -> serde_json::Value {
    json!({"confirmPhrase": "delete my local engram enrollment"})
}

/// The prompt says that staged backups not yet uploaded are deleted, and how
/// many, because unenrolling removes the staging folder with them.
#[test]
fn unenroll_prompt_counts_the_staged_backups_it_deletes() {
    let _slot = kdf();
    let (path, state, source, descriptor) = crate::test_support::backup_test_fixture();
    for _ in 0..2 {
        state
            .backup_run_management(&json!({
                "descriptorPath": descriptor,
                "sourceRoot": source,
                "captureOnly": true,
            }))
            .unwrap();
    }
    assert_eq!(
        state.store.as_ref().unwrap().unpublished_count().unwrap(),
        2
    );
    state
        .keystore
        .as_ref()
        .unwrap()
        .mark_cloud_purged()
        .unwrap();
    let prompt = crate::approval::prepare(&state, "engram.unenroll", &confirmed())
        .unwrap()
        .unwrap();
    assert!(
        prompt.contains("its 2 staged backups not yet uploaded"),
        "{prompt}"
    );
    drop(state);
    std::fs::remove_dir_all(path).unwrap();
}

#[test]
fn removed_device_can_unenroll_and_request_to_rejoin_real_worker() {
    let _slot = kdf();
    let account = [0xC0; 16];
    let Some((worker, path_a, a, _)) = super::wrapper_signed::enrolled_worker(account) else {
        return;
    };
    let (path_b, b) = ceremony_test_state();
    let client = worker.client_for_account(account).unwrap();
    let params = json!({"confirmPhrase": "delete my local engram enrollment", "workerUrl": worker.base_url(), "accountJwt": client.account_jwt()});
    let request = b
        .enroll_request(&json!({"accountId": hex16(&account)}))
        .unwrap();
    let challenge = a
        .enroll_challenge(&json!({"requestBlob": request["requestBlob"]}))
        .unwrap();
    let approval = a.enroll_approve(&json!({"confirm": true, "challengeId": challenge["challengeId"], "workerUrl": worker.base_url()})).unwrap();
    b.enroll_complete(&json!({"challengeBlob": challenge["challengeBlob"], "approveBlob": approval["approveBlob"], "workerUrl": worker.base_url()})).unwrap();
    assert_eq!(b.unenroll(&params).unwrap_err().0, "account_still_live");
    let revoke = a.revoke(&json!({"confirm": true, "devicePseudonym": approval["devicePseudonym"], "workerUrl": worker.base_url()})).unwrap();
    assert_eq!(revoke["rotation"], "landed");

    let prepared = crate::approval::prepare_call(&b, UNENROLL_OP, &params).unwrap();
    let prompt = prepared.summary.unwrap();
    assert!(
        prompt.contains("account stays live")
            && prompt.contains("long conversations can't be moved or archived from here"),
        "{prompt}"
    );
    b.unenroll_prepared(&params, prepared.unenroll.as_ref())
        .unwrap();
    assert!(b.enrollment_checked().unwrap().is_none());
    assert_eq!(a.unenroll(&params).unwrap_err().0, "account_still_live");
    let second = b
        .enroll_request(&json!({"accountId": hex16(&account)}))
        .unwrap();
    assert_ne!(second["requestBlob"], request["requestBlob"]);
    drop((a, b));
    std::fs::remove_dir_all(path_a).unwrap();
    std::fs::remove_dir_all(path_b).unwrap();
}

#[test]
fn unenroll_vault_refusal_leaves_a_marker_before_any_delete() {
    let _slot = kdf();
    let (path, state) = ceremony_test_state();
    let file = state.keystore.as_ref().unwrap();
    file.enroll_for_test();
    file.mark_cloud_purged().unwrap();
    let keys = state.enrollment().unwrap();
    let vault = file.test_vault();
    vault.set_item(CEREMONY, 19, b"unreadable ceremony item".to_vec());
    file.forget_cached_keys();
    vault.state().calls.clear();
    assert!(
        crate::approval::prepare(&state, "engram.unenroll", &confirmed())
            .unwrap()
            .is_some()
    );
    assert!(
        vault.state().calls.is_empty(),
        "confirmation must not read operational keys"
    );
    vault.state().fail_next.push_back((
        "delete",
        VaultError::Unavailable("injected vault outage".into()),
    ));

    assert_eq!(
        state.unenroll(&confirmed()).unwrap_err().0,
        "keys_not_erased"
    );
    let marker: serde_json::Value =
        serde_json::from_slice(&std::fs::read(path.join(MARKER)).unwrap()).unwrap();
    assert_eq!(
        marker,
        json!({
            "account_id": keys.account_id,
            "keyset_id": keys.keyset_id,
            "earlier_keys_too": true,
            "for_new_setup": false,
        })
    );
    assert!(path.join(STATE).exists());
    assert!(vault.item(CEREMONY).is_some());
    assert!(vault.item(KEYS).is_some());
    assert_eq!(
        vault.state().calls.as_slice(),
        [("list", None), ("delete", Some(19))]
    );
    assert!(state.enrollment_checked().unwrap().is_none());
    assert_eq!(
        state.unenroll(&confirmed()).unwrap()["account"],
        hex16(&keys.account_id)
    );
    drop(state);
    std::fs::remove_dir_all(path).unwrap();
}

fn assert_restart_after_erasure_step(point: CrashPoint, keys_left: bool, state_left: bool) {
    let _slot = kdf();
    let (path, state) = ceremony_test_state();
    let file = state.keystore.as_ref().unwrap();
    file.enroll_for_test();
    file.mark_cloud_purged().unwrap();
    let ks = state.enrollment().unwrap();
    let account = hex16(&ks.account_id);
    let vault = file.test_vault();
    vault.set_item(CEREMONY, 19, b"unreadable ceremony item".to_vec());
    vault.set_item("other-item", 99, vec![77]);
    crash_at(point);
    let (code, detail) = state.unenroll(&confirmed()).unwrap_err();
    assert_eq!(code, "keys_not_erased");
    assert!(
        detail.contains(&format!("injected crash {point:?}")),
        "{detail}"
    );
    assert!(path.join(MARKER).exists());
    assert_eq!(path.join(STATE).exists(), state_left);
    assert_eq!(vault.item(KEYS).is_some(), keys_left);
    assert!(vault.item(CEREMONY).is_none());
    let keys = vault.item(KEYS);
    file.forget_cached_keys();
    vault.state().calls.clear();
    drop(ks);
    drop(state);

    let (_, restarted) = ceremony_test_state_at(path.clone());
    crate::startup::boot_recovery(&restarted).unwrap();
    assert!(
        vault.state().calls.is_empty(),
        "boot must not open vault items while erasing"
    );
    assert!(restarted.enrollment_checked().unwrap().is_none());
    assert!(
        crate::approval::prepare(&restarted, "engram.unenroll", &confirmed())
            .unwrap()
            .is_some(),
        "a retry must reach the lifecycle call through management"
    );
    for method in [
        "engram.enroll",
        "engram.enroll_approve",
        "engram.enroll_complete",
        "engram.recover",
        "engram.recovery_confirm",
    ] {
        assert_eq!(
            crate::approval::prepare(&restarted, method, &json!({}))
                .unwrap_err()
                .0,
            "keys_not_erased",
            "{method}"
        );
    }
    assert_eq!(
        restarted.enroll(&json!({"localOnly": true})).unwrap_err().0,
        "keys_not_erased"
    );
    assert_eq!(
        restarted
            .enroll_request(&json!({"accountId": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}))
            .unwrap_err()
            .0,
        "keys_not_erased"
    );
    assert_eq!(
        vault.item(KEYS),
        keys,
        "enrollment changed keys before erasure finished"
    );
    assert!(
        vault.state().calls.is_empty(),
        "enrollment contacted the vault with a marker present"
    );
    assert_eq!(
        restarted.unenroll(&confirmed()).unwrap()["account"],
        account
    );
    assert!(!path.join(STATE).exists());
    assert!(!path.join(MARKER).exists());
    assert!(vault.item(CEREMONY).is_none());
    assert!(vault.item(KEYS).is_none());
    assert_eq!(vault.item("other-item"), Some((99, vec![77])));
    assert!(
        vault
            .state()
            .calls
            .iter()
            .all(|(op, _)| matches!(*op, "list" | "delete")),
        "a retry must not read or recreate vault keys"
    );
    drop(restarted);
    std::fs::remove_dir_all(path).unwrap();
}

#[test]
fn unenroll_restarts_between_the_two_vault_deletes() {
    assert_restart_after_erasure_step(CrashPoint::EraseCeremony, true, true);
}

#[test]
fn unenroll_restarts_after_keys_delete_before_state_unlink() {
    assert_restart_after_erasure_step(CrashPoint::EraseKeys, false, true);
}

#[test]
fn unenroll_restarts_after_state_unlink_before_marker_unlink() {
    assert_restart_after_erasure_step(CrashPoint::RemoveFile, false, false);
}

#[test]
fn unenroll_overlapping_retries_cannot_erase_a_fresh_enrollment() {
    let _slot = kdf();
    let (path, state) = ceremony_test_state();
    let file = state.keystore.as_ref().unwrap();
    file.enroll_for_test();
    let old = state.enrollment().unwrap();
    let old_account = hex16(&old.account_id);
    let vault = file.test_vault();
    // A retry must not inspect the old state file for identity or purge flags.
    std::fs::write(path.join(STATE), b"no usable state file").unwrap();
    std::fs::write(
        path.join(MARKER),
        serde_json::to_vec(&json!({"account_id": old.account_id, "keyset_id": old.keyset_id}))
            .unwrap(),
    )
    .unwrap();
    vault.state().calls.clear();

    let (deletion_ready, first_waiting) = mpsc::channel();
    let (allow_deletion, continue_first) = mpsc::channel();
    std::thread::scope(|scope| {
        let state = &state;
        let first = scope.spawn(move || {
            BEFORE_VAULT_DELETES.with(|hook| {
                *hook.borrow_mut() = Some(Box::new(move || {
                    deletion_ready.send(()).unwrap();
                    continue_first
                        .recv_timeout(Duration::from_secs(10))
                        .unwrap();
                }));
            });
            state.unenroll(&confirmed())
        });
        first_waiting.recv_timeout(Duration::from_secs(10)).unwrap();

        let (starting, started) = mpsc::channel();
        let (done, finished) = mpsc::channel();
        let retry = scope.spawn({
            let starting = starting.clone();
            let done = done.clone();
            move || {
                starting.send(()).unwrap();
                let result = state.unenroll(&confirmed());
                done.send(()).unwrap();
                result
            }
        });
        let enroll = scope.spawn(move || {
            starting.send(()).unwrap();
            let result = state.enroll(&json!({"localOnly": true}));
            done.send(()).unwrap();
            result
        });
        started.recv_timeout(Duration::from_secs(10)).unwrap();
        started.recv_timeout(Duration::from_secs(10)).unwrap();
        let early = finished.recv_timeout(Duration::from_millis(100));
        allow_deletion.send(()).unwrap();
        assert!(
            early.is_err(),
            "a lifecycle call passed the in-flight erasure"
        );
        assert_eq!(first.join().unwrap().unwrap()["account"], old_account);
        let refusal = retry.join().unwrap().unwrap_err().0;
        assert!(
            matches!(refusal.as_str(), "not_enrolled" | "account_still_live"),
            "{refusal}"
        );
        let enrolled = enroll.join().unwrap().unwrap();
        assert_ne!(enrolled["account"], old_account);
    });

    file.forget_cached_keys();
    let fresh = state
        .enrollment_checked()
        .unwrap()
        .expect("new keys survived both retries");
    assert_ne!(hex16(&fresh.account_id), old_account);
    let vault_state = vault.state();
    let deletes: Vec<_> = vault_state
        .calls
        .iter()
        .filter(|(op, _)| *op == "delete")
        .collect();
    assert_eq!(deletes, vec![&("delete", Some(1))]);
    drop(vault_state);
    drop(state);
    std::fs::remove_dir_all(path).unwrap();
}
