//! Backup keys that changed because of another computer reach this one.

use super::household::{addition, append, removal, Home, Household, ACCOUNT};
use super::replace::recovery;
use crate::enrollment::key_refresh::{KeyRequest, HISTORY_MISMATCH, NOT_LISTED};
use crate::test_support::kdf;
use crate::*;
use ed25519_dalek::SigningKey;
use engram_core::control::{self, record_to_bytes, ControlRecord, RecordBody};
use engram_core::enrollment::{refresh, EnrollmentTransfer};
use engram_core::jwt::b64url_encode;

/// A removed C, and B knows from the signed history that it lacks a key.
fn keys_changed() -> Household {
    let home = Household::new();
    assert!(!home.b.state.lacks_backup_keys());
    home.a_removes(&home.c);
    home.b.state.check_membership();
    assert!(home.b.state.lacks_backup_keys());
    home
}

fn blob(request: &KeyRequest) -> String {
    request.params()["refreshBlob"].as_str().unwrap().to_owned()
}

fn request_by(key: &SigningKey, account: [u8; 16], head: [u8; 32]) -> String {
    b64url_encode(&refresh::sign_request(account, key, head, [5; 32]))
}

#[test]
fn a_computer_that_stayed_gets_the_keys_and_keeps_everything_else() {
    let _slot = kdf();
    let home = keys_changed();
    let (state_file, chain) = (home.b.state_file(), home.chain());
    let before = home.b.load();
    let request = home.b.state.request_backup_keys().unwrap();
    let answer = home.a.state.answer_key_request(&blob(&request)).unwrap();
    home.b.state.add_answered_keys(&request, &answer).unwrap();

    assert!(!home.b.state.lacks_backup_keys());
    let after = home.b.load();
    assert_eq!(after.bmks, home.a.load().bmks);
    assert_eq!(after.bmks.len(), 2);
    assert_eq!(after.device_seed, before.device_seed);
    assert_eq!(home.b.state_file(), state_file, "it keeps its identity");
    assert_eq!(home.chain(), chain, "nobody signed anything new");
    assert_eq!(
        home.a
            .state
            .store
            .as_ref()
            .unwrap()
            .unsettled_backup_join_offers()
            .unwrap()
            .len(),
        0,
        "no card, and nothing stored about the request"
    );
    for home in [&home.a, &home.b] {
        home.assert_key_not_in_files(&after.bmks[1].1, "refreshed backup key");
        home.assert_key_not_in_files(&request.one_time, "one-time key");
    }
    // The same answer again is no news.
    home.b.state.add_answered_keys(&request, &answer).unwrap();
}

#[test]
fn keys_go_only_to_a_key_that_an_up_to_date_history_lists() {
    let _slot = kdf();
    let home = keys_changed();
    let refused = |blob: &str| home.a.state.answer_key_request(blob).unwrap_err().0;
    let head = home.a.load().control_head;
    let b = home.b.signer();
    assert_eq!(refused(&request_by(&home.c, ACCOUNT, head)), NOT_LISTED);
    assert_eq!(
        refused(&request_by(
            &SigningKey::from_bytes(&[9; 32]),
            ACCOUNT,
            head
        )),
        NOT_LISTED
    );
    assert_eq!(refused(&request_by(&b, [9; 16], head)), "account_mismatch");
    assert_eq!(refused(&request_by(&b, ACCOUNT, [9; 32])), HISTORY_MISMATCH);
    assert_eq!(refused("AAAA"), "invalid_request");
    assert!(home
        .a
        .state
        .answer_key_request(&request_by(&b, ACCOUNT, head))
        .is_ok());

    // The person has confirmed on A that B goes, and the cloud doesn't know yet.
    let store = home.a.state.store.as_ref().unwrap();
    store
        .put_revoke_journal(&engram_store::RevokeJournal {
            id: [4; 32],
            account_id: ACCOUNT,
            target: home.b.load().device_pseudonym,
            attempts: vec![vec![7]],
            derivation_seed: None,
            seal_format: None,
            recovery_key_id: None,
            decline_rotation: true,
            capacity_blocked: false,
        })
        .unwrap();
    assert_eq!(refused(&request_by(&b, ACCOUNT, head)), NOT_LISTED);
}

#[test]
fn a_computer_that_was_removed_elsewhere_gets_nothing_from_a_stale_one() {
    let _slot = kdf();
    let home = Household::new();
    let b = home.b.signer();
    let head = home.a.load().control_head;
    // C removes B a moment ago. A has a list on disk that still names B.
    home.append(&home.c, removal(&b));
    assert!(home
        .a
        .load()
        .roster_devices
        .iter()
        .any(|(key, _)| *key == b.verifying_key().to_bytes()));
    assert_eq!(
        home.a
            .state
            .answer_key_request(&request_by(&b, ACCOUNT, head))
            .unwrap_err()
            .0,
        NOT_LISTED
    );
}

#[test]
fn without_the_cloud_no_key_is_handed_over() {
    let _slot = kdf();
    let home = keys_changed();
    let Household { cloud, a, b, .. } = home;
    let head = a.load().control_head;
    let request = request_by(&b.signer(), ACCOUNT, head);
    drop(cloud);
    assert_eq!(
        a.state.answer_key_request(&request).unwrap_err().0,
        "unavailable"
    );
    a.file().simulate_vault_outage();
    assert_eq!(
        a.state.answer_key_request(&request).unwrap_err().0,
        "unavailable"
    );
}

fn transfer(ks: &keystore::Keystore, chain: &[ControlRecord]) -> EnrollmentTransfer {
    EnrollmentTransfer {
        account_id: ks.account_id,
        keyset_id: ks.keyset_id,
        bmks: ks.bmks.clone(),
        genesis_wire: record_to_bytes(&chain[0]),
        control_records: chain.iter().map(record_to_bytes).collect(),
        last_data_root: Vec::new(),
        last_control_root: control::record_hash(chain.last().unwrap()),
        token_roots: Vec::new(),
        retired_terminal_roots: Vec::new(),
    }
}

#[test]
fn an_answer_that_contradicts_what_this_computer_knows_changes_nothing() {
    let _slot = kdf();
    let home = keys_changed();
    let (a, b) = (home.a.load(), home.b.load());
    let (a_key, b_key) = (home.a.signer(), home.b.signer());
    let chain = home.chain();
    let good = || transfer(&a, &chain);
    let state_file = home.b.state_file();
    let try_answer = |what: &str, signer: &SigningKey, transfer: &EnrollmentTransfer| {
        let request = home.b.state.request_backup_keys().unwrap();
        let answer = refresh::seal_answer(&request.wire, signer, [6; 32], transfer).unwrap();
        let result = home
            .b
            .state
            .add_answered_keys(&request, &b64url_encode(&answer));
        if what == "good" {
            return result.unwrap();
        }
        assert_eq!(result.unwrap_err().0, HISTORY_MISMATCH, "{what}");
        unchanged(&home.b, &b, &state_file, what);
    };

    try_answer("signed by a computer that was removed", &home.c, &good());
    try_answer(
        "signed by a computer that was never there",
        &SigningKey::from_bytes(&[9; 32]),
        &good(),
    );
    // Validly signed, but it parts from what B knows after the first entries.
    let mut fork = chain[..2].to_vec();
    let rotated = chain
        .iter()
        .find(|record| matches!(record.body, RecordBody::KeyRotate { .. }))
        .unwrap();
    append(&mut fork, &a_key, rotated.body.clone());
    while fork.len() < chain.len() {
        let filler = SigningKey::from_bytes(&[fork.len() as u8; 32]);
        append(&mut fork, &a_key, addition(&filler));
    }
    try_answer("a fork", &a_key, &transfer(&a, &fork));
    try_answer(
        "older than what B knows",
        &a_key,
        &transfer(&a, &chain[..chain.len() - 1]),
    );
    let mut longer = chain.clone();
    append(&mut longer, &a_key, removal(&b_key));
    try_answer("B is off the list", &a_key, &transfer(&a, &longer));
    let mut forged = good();
    let entry = forged.control_records.last_mut().unwrap();
    *entry.last_mut().unwrap() ^= 1;
    try_answer("a forged entry", &a_key, &forged);
    let mut wrong = good();
    wrong.bmks[1].1 = [0x33; 32];
    try_answer("a key that the history doesn't name", &a_key, &wrong);
    let mut fewer = good();
    fewer.bmks.pop();
    try_answer("the new key is missing", &a_key, &fewer);
    let mut more = good();
    more.bmks.push((7, [0x33; 32]));
    try_answer("a key for a time that never was", &a_key, &more);

    // An answer to an earlier request.
    let earlier = home.b.state.request_backup_keys().unwrap();
    let answer = home.a.state.answer_key_request(&blob(&earlier)).unwrap();
    let request = home.b.state.request_backup_keys().unwrap();
    assert_eq!(
        home.b
            .state
            .add_answered_keys(&request, &answer)
            .unwrap_err()
            .0,
        HISTORY_MISMATCH
    );
    unchanged(&home.b, &b, &state_file, "an answer to an earlier request");

    // The store has a last word of its own, whatever its caller checked.
    let held = b.bmks[0];
    let refused = home.b.state.keystore.as_ref().unwrap().add_received_keys(
        b.account_id,
        b.keyset_id,
        &[a.bmks[1], (held.0, [0x33; 32])],
    );
    assert!(
        matches!(refused, Err(keystore::KeystoreError::Conflict(_))),
        "{refused:?}"
    );
    unchanged(
        &home.b,
        &b,
        &state_file,
        "another key for a time that B has one for",
    );

    try_answer("good", &a_key, &good());
    assert_eq!(home.b.load().bmks, a.bmks);
}

fn unchanged(home: &Home, before: &keystore::Keystore, state_file: &[u8], what: &str) {
    home.file().forget_cached_keys();
    let now = home.load();
    assert_eq!(now.bmks, before.bmks, "{what}");
    assert_eq!(now.device_seed, before.device_seed, "{what}");
    assert_eq!(home.state_file(), state_file, "{what}");
}

#[test]
fn new_keys_open_a_halted_schedule_again() {
    let _slot = kdf();
    let home = keys_changed();
    // Without a descriptor, the other tests' folders beside this one count, too.
    let nothing = json!({"descriptorPath": "/nonexistent/catalog", "sourceRoot": "/nonexistent"});
    let token = || capture::capture_environment_token(&home.b.state, &nothing);
    let halted = token();
    assert_eq!(halted, token());
    let request = home.b.state.request_backup_keys().unwrap();
    let answer = home.a.state.answer_key_request(&blob(&request)).unwrap();
    home.b.state.add_answered_keys(&request, &answer).unwrap();
    assert_ne!(halted, token());
}

/// Nobody else has the new keys any more, but the person has the recovery key.
#[test]
fn the_recovery_key_adds_the_missing_keys_and_changes_nothing_else() {
    let _slot = kdf();
    let home = keys_changed();
    let (before, state_file, chain) = (home.b.load(), home.b.state_file(), home.chain());
    let prompt = crate::approval::prepare(&home.b.state, RECOVER_OP, &recovery(&home))
        .unwrap()
        .unwrap();
    assert!(
        prompt.ends_with("and add the backup keys that this computer lacks"),
        "{prompt}"
    );
    let sent = home.cloud.state.lock().unwrap().sent.len();

    let reply = home.b.state.recover(&recovery(&home)).unwrap();

    assert_eq!(reply["complete"], true, "{reply}");
    assert_eq!(reply["recoveredEpochs"], json!([1]), "{reply}");
    assert_eq!(
        reply["devicePseudonym"],
        hex16(&before.device_pseudonym),
        "{reply}"
    );
    home.b.file().forget_cached_keys();
    let after = home.b.load();
    assert_eq!(after.bmks, home.a.load().bmks);
    assert_eq!(after.device_seed, before.device_seed);
    assert_eq!(home.b.state_file(), state_file);
    assert_eq!(home.chain(), chain);
    assert_eq!(
        home.cloud.state.lock().unwrap().sent.len(),
        sent,
        "no record goes out"
    );
    let store = home.b.state.store.as_ref().unwrap();
    assert!(store.pending_recovery_confirm().unwrap().is_none());
    home.b
        .assert_key_not_in_files(&after.bmks[1].1, "recovered backup key");
    assert!(!reply.to_string().contains(&hex32(&after.bmks[1].1)));
    assert!(!home.b.state.lacks_backup_keys());

    // With all its keys, it is a computer like any other again.
    let refused = home.b.state.recover(&recovery(&home)).unwrap_err();
    assert_eq!(refused.0, "already_enrolled");
    let prompt = crate::approval::prepare(&home.b.state, RECOVER_OP, &recovery(&home));
    assert!(prompt.unwrap().unwrap().contains("fresh device key"));
}

#[test]
fn the_recovery_key_adds_nothing_unless_everything_fits() {
    let _slot = kdf();
    let refused = |home: &Household, params: &serde_json::Value, code: &str| {
        let (state_file, keys) = (home.b.state_file(), home.b.file().test_vault().item("keys"));
        let chain = home.chain();
        assert_eq!(home.b.state.recover(params).unwrap_err().0, code);
        assert_eq!(home.b.state_file(), state_file, "{code}");
        assert_eq!(home.b.file().test_vault().item("keys"), keys, "{code}");
        assert_eq!(home.chain(), chain, "{code}");
    };
    let home = keys_changed();
    let mut wrong_key = recovery(&home);
    wrong_key["derivedKey"] = json!(b64url_encode(&[2; 32]));
    refused(&home, &wrong_key, "recovery_key_wrong");
    let mut other_account = recovery(&home);
    other_account["accountId"] = json!(hex16(&[9; 16]));
    refused(&home, &other_account, "already_enrolled");

    // The copy that the history names is older than its newest key.
    let copies = home.cloud.state.lock().unwrap().wrappers.clone();
    let old_copy = home.b.load().wrapper_wire.clone();
    let newest = control::verify_chain(&home.chain())
        .unwrap()
        .wrapper_locator;
    let serve = |copies| home.cloud.state.lock().unwrap().wrappers = copies;
    let mut swapped = copies.clone();
    let old_one = copies
        .values()
        .find(|copy| **copy != copies[&hex32(&newest)]);
    let old_one = old_one.cloned().unwrap_or(old_copy);
    swapped.insert(hex32(&newest), old_one);
    serve(swapped);
    refused(&home, &recovery(&home), "recovery_rejected");
    assert!(home.b.state.lacks_backup_keys());
    serve(copies);

    // This computer knows an entry that the cloud's history lacks.
    let path = home.b.directory.path().join("keystore.json");
    let good = home.b.state_file();
    let mut state: serde_json::Value = serde_json::from_slice(&good).unwrap();
    state["control_head"] = json!(vec![9; 32]);
    std::fs::write(&path, serde_json::to_vec_pretty(&state).unwrap()).unwrap();
    refused(&home, &recovery(&home), HISTORY_MISMATCH);
    std::fs::write(&path, &good).unwrap();
}

/// The yes covers only what the question named. Nothing else happens under it, also
/// if the computer has changed since the question was asked.
#[test]
fn a_recovery_does_only_what_the_person_was_asked_about() {
    let _slot = kdf();
    let ask = |home: &Household| {
        crate::approval::prepare_call(&home.b.state, RECOVER_OP, &recovery(home)).unwrap()
    };
    let refused = |home: &Household, approval: &crate::approval::PreparedApproval, code: &str| {
        let (state_file, keys) = (home.b.state_file(), home.b.file().test_vault().item("keys"));
        let chain = home.chain();
        let answer = home
            .b
            .state
            .recover_prepared(&recovery(home), approval.recovery);
        assert_eq!(answer.unwrap_err().0, code);
        assert_eq!(home.b.state_file(), state_file, "{code}");
        assert_eq!(home.b.file().test_vault().item("keys"), keys, "{code}");
        assert_eq!(home.chain(), chain, "{code}");
        let store = home.b.state.store.as_ref().unwrap();
        assert!(store.pending_recovery_confirm().unwrap().is_none());
    };
    let names_keys = |approval: &crate::approval::PreparedApproval| {
        let question = approval.summary.as_ref().unwrap();
        assert_ne!(question.contains("lacks"), question.contains("device key"));
        question.contains("lacks")
    };

    // The question named missing keys. Then the vault loses all of them, which
    // would call for a new device key.
    let home = keys_changed();
    let missing = ask(&home);
    assert!(names_keys(&missing));
    let items = home.b.file().test_vault().state().items.clone();
    home.b.file().lose_keys_for_test();
    refused(&home, &missing, "recovery_changed");

    // The other way round.
    let new_key = ask(&home);
    assert!(!names_keys(&new_key));
    home.b.file().test_vault().state().items = items;
    home.b.load();
    refused(&home, &new_key, "recovery_changed");

    // Another computer brings the keys while the question is open.
    let missing = ask(&home);
    assert!(names_keys(&missing));
    let request = home.b.state.request_backup_keys().unwrap();
    let answer = home.a.state.answer_key_request(&blob(&request)).unwrap();
    home.b.state.add_answered_keys(&request, &answer).unwrap();
    refused(&home, &missing, "recovery_changed");

    // Another computer takes this one off the list while the question is open, or
    // starts the backup again. The next question is about a new device key.
    for started_again in [false, true] {
        let home = keys_changed();
        let missing = ask(&home);
        assert!(names_keys(&missing));
        if started_again {
            home.a_starts_again();
        } else {
            home.append(&home.a.signer(), removal(&home.b.signer()));
        }
        refused(&home, &missing, "recovery_changed");
        let new_key = ask(&home);
        assert!(!names_keys(&new_key));
        let old = home.b.load().device_pseudonym;
        let reply = home
            .b
            .state
            .recover_prepared(&recovery(&home), new_key.recovery)
            .unwrap();
        assert_eq!(reply["complete"], true, "{reply}");
        assert_ne!(home.b.load().device_pseudonym, old);
    }
}
