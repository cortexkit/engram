//! Removing a computer while the vault's recovery key, the account's recovery
//! copy and a pending removal do not all name the same key.

use super::test_cloud::TestCloud;
use crate::approval::prepare_call;
use crate::enrollment::recovery_renewal::{check, RecoveryHealth};
use crate::enrollment::recovery_seal::{vault_genesis, with_test_reply, RecoverySealKey};
use crate::test_support::{ceremony_test_state, ceremony_test_state_at, kdf};
use crate::*;
use ed25519_dalek::SigningKey;
use engram_core::control::{self, RecordBody};
use engram_core::wrapper::{open_wrapper_v2, parse_wrapper_frame, seal_wrapper_v2};
use std::path::PathBuf;
use zeroize::Zeroizing;

type Reply = Result<serde_json::Value, (String, String)>;

fn key(tag: u8) -> RecoverySealKey {
    RecoverySealKey {
        id: [tag; 16],
        key: Zeroizing::new([tag; 32]),
    }
}

/// Run with a vault whose recovery key is `key(tag)`.
fn with_vault<T>(tag: u8, run: impl FnOnce() -> T) -> T {
    let reply = json!({"result": {
        "key_b64url": engram_core::jwt::b64url_encode(&[tag; 32]),
        "recovery_key_id": hex16(&[tag; 16]),
    }});
    with_test_reply(
        Box::leak(reply.to_string().into_bytes().into_boxed_slice()),
        run,
    )
}

fn pseudonym(key: &SigningKey) -> [u8; 16] {
    engram_core::cloud::sync::device_pseudonym(&key.verifying_key().to_bytes())
}

/// This computer, two others, and a recovery copy sealed with `key(1)`.
struct Account {
    path: PathBuf,
    state: EngramState,
    cloud: TestCloud,
    peer: SigningKey,
    victim: SigningKey,
}

impl Account {
    fn new() -> Self {
        Self::with(|_| {})
    }

    fn with(change: impl FnOnce(&mut keystore::Keystore)) -> Self {
        let (path, state) = ceremony_test_state();
        let mut ks = vault_genesis([0x96; 16], Some(10_000_000), key(1)).unwrap();
        ks.cloud_account = true;
        let signer = SigningKey::from_bytes(&ks.device_seed);
        let peer = SigningKey::from_bytes(&[0x72; 32]);
        let victim = SigningKey::from_bytes(&[0x73; 32]);
        let mut chain = vec![control::record_from_bytes(&ks.genesis_wire).unwrap()];
        for key in [&peer, &victim] {
            chain.push(control::sign_record(
                control::record_hash(chain.last().unwrap()),
                chain.len() as u64,
                &signer,
                RecordBody::RosterAdd {
                    new_pubkey: key.verifying_key().to_bytes(),
                    device_pseudonym: pseudonym(key),
                    ts: 1,
                },
            ));
        }
        let cloud = TestCloud::start(chain, Some(signer.verifying_key().to_bytes()));
        cloud
            .state
            .lock()
            .unwrap()
            .wrappers
            .insert(hex32(&ks.wrapper_locator), ks.wrapper_wire.clone());
        change(&mut ks);
        state.keystore.as_ref().unwrap().install(&ks).unwrap();
        Self {
            path,
            state,
            cloud,
            peer,
            victim,
        }
    }

    fn restart(self) -> Self {
        let Self {
            path,
            state,
            cloud,
            peer,
            victim,
        } = self;
        drop(state);
        let (path, state) = ceremony_test_state_at(path);
        Self {
            path,
            state,
            cloud,
            peer,
            victim,
        }
    }

    fn params(&self, target: &SigningKey) -> serde_json::Value {
        json!({"confirm": true, "workerUrl": self.cloud.url, "devicePseudonym": hex16(&pseudonym(target))})
    }

    /// Show the question, then answer it with yes.
    fn remove(&self, params: &serde_json::Value) -> Reply {
        let approval = prepare_call(&self.state, REVOKE_OP, params)?;
        self.state.revoke_prepared(params, approval.revoke.as_ref())
    }

    fn load(&self) -> keystore::Keystore {
        self.state
            .keystore
            .as_ref()
            .unwrap()
            .load()
            .unwrap()
            .unwrap()
    }

    fn store(&self) -> &engram_store::EngramStore {
        self.state.store.as_ref().unwrap()
    }

    fn journal(&self) -> Option<engram_store::RevokeJournal> {
        self.store().revoke_journal().unwrap()
    }

    fn health(&self) -> Option<RecoveryHealth> {
        self.state.refresh_health_cache();
        self.state.health_cache.read().unwrap().recovery_health
    }

    /// The start-up and daily check.
    fn daily_check(&self, tag: u8) -> Result<(), (String, String)> {
        let kf = self.state.keystore.as_ref().unwrap();
        let target = cloud::CloudTarget::new(self.cloud.url.clone(), String::new(), None);
        ensure_worker_token_resyncing(&target, &self.load(), Some(kf)).unwrap();
        check(&target, kf, self.store(), self.load(), || Ok(key(tag)))
    }

    fn sent(&self, wanted: fn(&RecordBody) -> bool) -> usize {
        self.cloud
            .state
            .lock()
            .unwrap()
            .sent
            .iter()
            .filter(|wire| wanted(&control::record_from_bytes(wire).unwrap().body))
            .count()
    }

    /// The key id of the current recovery copy, after checking that this key
    /// opens it and that it holds this computer's keys.
    fn copy_key(&self) -> [u8; 16] {
        let ks = self.load();
        let cloud = self.cloud.state.lock().unwrap();
        let roster = control::verify_chain(&cloud.chain).unwrap();
        let wire = &cloud.wrappers[&hex32(&roster.wrapper_locator)];
        let id = parse_wrapper_frame(wire).unwrap().recovery_key_id.unwrap();
        let (epoch, payload) =
            open_wrapper_v2(&key(id[0]).key, &ks.account_id, &ks.keyset_id, wire).unwrap();
        assert_eq!(epoch, roster.key_epoch);
        assert_eq!(
            engram_core::account::parse_wrapper_payload(&payload)
                .unwrap()
                .bmks,
            ks.bmks
        );
        id
    }

    /// The other computer locks the recovery copy to `key(tag)`.
    fn peer_renews(&self, tag: u8) {
        let ks = self.load();
        let mut cloud = self.cloud.state.lock().unwrap();
        let roster = control::verify_chain(&cloud.chain).unwrap();
        let recovery = SigningKey::from_bytes(&[tag ^ 0xA0; 32]);
        let bmks: Vec<_> = ks
            .bmks
            .iter()
            .filter(|(epoch, _)| *epoch <= roster.key_epoch)
            .copied()
            .collect();
        let payload = engram_core::account::build_wrapper_payload(
            &ks.keyset_id,
            &bmks,
            &recovery,
            &control::record_hash(&cloud.chain[0]),
        );
        let wire = seal_wrapper_v2(
            &key(tag).key,
            &ks.account_id,
            &ks.keyset_id,
            roster.key_epoch,
            key(tag).id,
            [tag; 24],
            &payload,
        )
        .unwrap();
        let record = control::sign_record(
            roster.head,
            roster.head_seq + 1,
            &self.peer,
            RecordBody::RecoveryRenew {
                new_recovery_authority_pubkey: recovery.verifying_key().to_bytes(),
                new_wrapper_locator: [tag ^ 0xB0; 32],
                new_wrapper_ct_hash: *blake3::hash(&wire).as_bytes(),
                wrapper_epoch: roster.key_epoch,
                ts: 2,
            },
        );
        cloud.wrappers.insert(hex32(&[tag ^ 0xB0; 32]), wire);
        cloud.chain.push(record);
        control::verify_chain(&cloud.chain).unwrap();
    }

    /// Start removing the third computer with `key(1)`, and lose the key
    /// rotation that follows.
    fn interrupted_removal() -> Self {
        let a = Self::new();
        a.cloud.state.lock().unwrap().refuse_rotation = true;
        assert_eq!(
            with_vault(1, || a.remove(&a.params(&a.victim)))
                .unwrap_err()
                .0,
            "rotation_not_committed"
        );
        a.cloud.state.lock().unwrap().refuse_rotation = false;
        a.restart()
    }

    fn clear(self) {
        drop(self.state);
        std::fs::remove_dir_all(self.path).unwrap();
    }
}

fn is_rotation(body: &RecordBody) -> bool {
    matches!(body, RecordBody::KeyRotate { .. })
}

fn is_renewal(body: &RecordBody) -> bool {
    matches!(body, RecordBody::RecoveryRenew { .. })
}

#[test]
fn a_removal_is_refused_while_this_computer_has_an_outdated_recovery_key() {
    let _kdf = kdf();
    let a = Account::new();
    a.peer_renews(2);
    let before = a.cloud.state.lock().unwrap().chain.len();

    let refusal = with_vault(1, || a.remove(&a.params(&a.victim))).unwrap_err();
    assert_eq!(refusal.0, "recovery_key_outdated", "{refusal:?}");
    assert!(
        refusal.1.contains("Import the current recovery key"),
        "{refusal:?}"
    );
    assert!(a.cloud.state.lock().unwrap().sent.is_empty());
    assert!(a.journal().is_none());
    assert_eq!(a.copy_key(), [2; 16]);
    assert_eq!(a.health(), Some(RecoveryHealth::DifferentKey));

    // Keeping the account keys leaves the recovery copy alone.
    let mut keep_keys = a.params(&a.victim);
    keep_keys["declineRotation"] = json!(true);
    assert_eq!(
        with_vault(1, || a.remove(&keep_keys)).unwrap()["rotationDeclined"],
        true
    );
    assert_eq!(a.cloud.state.lock().unwrap().chain.len(), before + 1);
    assert_eq!(a.copy_key(), [2; 16]);

    // Nothing has to run between the import and the next try.
    assert_eq!(
        with_vault(2, || a.remove(&a.params(&a.peer))).unwrap()["complete"],
        true
    );
    assert_eq!(a.copy_key(), [2; 16]);
    a.clear();
}

#[test]
fn a_newer_recovery_key_on_this_computer_does_not_block_a_removal() {
    let _kdf = kdf();
    let a = Account::new();
    assert_eq!(
        with_vault(2, || a.remove(&a.params(&a.victim))).unwrap()["complete"],
        true
    );
    assert_eq!(a.copy_key(), [2; 16]);
    a.clear();
}

/// This computer's own renewal reached the account, but its reply was lost and
/// the vault's key changed again before the daily check could record it.
#[test]
fn an_unrecorded_renewal_is_settled_before_a_key_is_called_outdated() {
    let _kdf = kdf();
    let a = Account::new();
    a.cloud.state.lock().unwrap().drop_append_and_readback = true;
    a.daily_check(2).unwrap_err();
    a.cloud.state.lock().unwrap().unreadable = false;
    assert_eq!(a.copy_key(), [2; 16]);
    assert_eq!(
        a.load().recovery_renewal().last_matched_id,
        Some([1; 16]),
        "the renewal must still be unrecorded here"
    );

    assert_eq!(
        with_vault(3, || a.remove(&a.params(&a.victim))).unwrap()["complete"],
        true
    );
    assert_eq!(a.copy_key(), [3; 16]);
    a.clear();
}

#[test]
fn a_pending_removal_finishes_after_the_recovery_key_changed() {
    let _kdf = kdf();
    let a = Account::interrupted_removal();
    let journal = a.journal().unwrap();
    let wal = a.store().rotation_wal().unwrap().unwrap();
    let state_file = std::fs::read(a.path.join("keystore.json")).unwrap();
    a.cloud.state.lock().unwrap().requests.clear();
    let params = a.params(&a.victim);

    let old_question = with_vault(1, || prepare_call(&a.state, REVOKE_OP, &params)).unwrap();
    assert!(!old_question.summary.unwrap().contains("changed since"));
    let question = with_vault(2, || prepare_call(&a.state, REVOKE_OP, &params)).unwrap();
    let text = question.summary.unwrap();
    assert!(
        text.contains("recovery key changed since the removal started"),
        "{text}"
    );
    assert!(a.cloud.state.lock().unwrap().requests.is_empty());
    assert_eq!(a.journal().unwrap(), journal);
    assert_eq!(
        std::fs::read(a.path.join("keystore.json")).unwrap(),
        state_file,
        "asking must change nothing"
    );

    // An answer given before the key changed does not cover the new key.
    assert_eq!(
        with_vault(2, || a
            .state
            .revoke_prepared(&params, old_question.revoke.as_ref()))
        .unwrap_err()
        .0,
        "revoke_changed"
    );
    assert_eq!(a.journal().unwrap(), journal);

    let reply = with_vault(2, || {
        a.state.revoke_prepared(&params, question.revoke.as_ref())
    })
    .unwrap();
    assert_eq!(reply["complete"], true);
    assert_eq!(a.copy_key(), [2; 16]);
    assert!(a.journal().is_none());
    assert!(a.store().rotation_wal().unwrap().is_none());
    assert_eq!(a.health(), None);
    {
        let cloud = a.cloud.state.lock().unwrap();
        assert_eq!(
            control::record_to_bytes(&cloud.chain[4]),
            wal.control_record,
            "the rotation that was already signed is the one that lands"
        );
        assert_eq!(cloud.chain.len(), 6);
        assert!(is_renewal(&cloud.chain[5].body));
        assert_eq!(
            cloud.wrappers.len(),
            3,
            "the first copy, the rotation's and the renewed one"
        );
    }
    a.clear();
}

#[test]
fn a_pending_removal_that_uploaded_nothing_takes_the_new_recovery_key() {
    let _kdf = kdf();
    let a = Account::new();
    let params = a.params(&a.victim);
    let first_copy = hex32(&a.load().wrapper_locator);
    let forget_uploads = || {
        a.cloud
            .state
            .lock()
            .unwrap()
            .wrappers
            .retain(|locator, _| *locator == first_copy);
    };
    a.cloud.state.lock().unwrap().refuse_append = true;
    assert_eq!(
        with_vault(1, || a.remove(&params)).unwrap_err().0,
        "revoke_not_committed"
    );
    // As if this computer had stopped after writing its journal and before
    // uploading the copy.
    forget_uploads();
    let started = a.journal().unwrap();

    assert_eq!(
        with_vault(2, || a.remove(&params)).unwrap_err().0,
        "revoke_not_committed"
    );
    let replaced = a.journal().unwrap();
    assert_eq!(replaced.id, started.id);
    assert_eq!(replaced.recovery_key_id, Some([2; 16]));
    assert_ne!(replaced.derivation_seed, started.derivation_seed);

    // The copy sealed with the second key is uploaded now, so a third key
    // finishes with it and renews it afterwards.
    a.cloud.state.lock().unwrap().refuse_append = false;
    let a = a.restart();
    assert_eq!(
        with_vault(3, || a.remove(&params)).unwrap()["complete"],
        true
    );
    assert_eq!(a.copy_key(), [3; 16]);
    assert_eq!((a.sent(is_rotation), a.sent(is_renewal)), (1, 1));
    assert_eq!(a.cloud.state.lock().unwrap().wrappers.len(), 3);
    a.clear();
}

#[test]
fn a_rotation_that_landed_is_finished_even_after_the_recovery_key_changed() {
    let _kdf = kdf();
    let a = Account::new();
    let params = a.params(&a.victim);
    // Lose the reply to the removal, then the reply to the key rotation.
    for refused in ["revoke_reconcile_failed", "rotation_reconcile_failed"] {
        a.cloud.state.lock().unwrap().drop_append_and_readback = true;
        assert_eq!(with_vault(1, || a.remove(&params)).unwrap_err().0, refused);
        a.cloud.state.lock().unwrap().unreadable = false;
    }
    assert_eq!(a.sent(is_rotation), 1);
    let a = a.restart();
    assert_eq!(
        with_vault(2, || a.remove(&params)).unwrap()["complete"],
        true
    );
    assert_eq!(
        a.sent(is_rotation),
        1,
        "a landed rotation is not sent again"
    );
    assert_eq!(a.load().bmks.len(), 2);
    assert_eq!(a.copy_key(), [2; 16]);
    a.clear();
}

#[test]
fn a_renewal_that_could_not_follow_the_rotation_stays_due_until_the_daily_check() {
    let _kdf = kdf();
    let a = Account::interrupted_removal();
    a.cloud.state.lock().unwrap().readers_pending = vec![pseudonym(&a.peer)];
    assert_eq!(
        with_vault(2, || a.remove(&a.params(&a.victim))).unwrap()["complete"],
        true
    );
    assert!(a.journal().is_none());
    assert_eq!(a.copy_key(), [1; 16]);
    let a = a.restart();
    assert_eq!(a.health(), Some(RecoveryHealth::Due));

    a.cloud.state.lock().unwrap().readers_pending.clear();
    a.daily_check(2).unwrap();
    assert_eq!(a.copy_key(), [2; 16]);
    assert_eq!(a.health(), None);
    a.clear();
}

#[test]
fn a_pending_removal_is_refused_while_this_computer_has_an_outdated_recovery_key() {
    let _kdf = kdf();
    let a = Account::interrupted_removal();
    a.peer_renews(2);
    let journal = a.journal().unwrap();
    let sent = a.cloud.state.lock().unwrap().sent.len();
    assert_eq!(
        with_vault(1, || a.remove(&a.params(&a.victim)))
            .unwrap_err()
            .0,
        "recovery_key_outdated"
    );
    assert_eq!(a.cloud.state.lock().unwrap().sent.len(), sent);
    assert_eq!(a.journal().unwrap(), journal);
    assert_eq!(a.copy_key(), [2; 16]);

    assert_eq!(
        with_vault(2, || a.remove(&a.params(&a.victim))).unwrap()["complete"],
        true
    );
    assert_eq!(a.copy_key(), [2; 16]);
    a.clear();
}

#[test]
fn a_changed_copy_in_the_cloud_never_finishes_a_signed_rotation() {
    let _kdf = kdf();
    let a = Account::interrupted_removal();
    let wal = a.store().rotation_wal().unwrap().unwrap();
    let RecordBody::KeyRotate {
        new_wrapper_locator,
        ..
    } = control::record_from_bytes(&wal.control_record)
        .unwrap()
        .body
    else {
        panic!("the journaled record is not a rotation")
    };
    {
        let mut cloud = a.cloud.state.lock().unwrap();
        let wire = cloud
            .wrappers
            .get_mut(&hex32(&new_wrapper_locator))
            .unwrap();
        *wire.last_mut().unwrap() ^= 1;
    }
    let sent = a.cloud.state.lock().unwrap().sent.len();
    assert_eq!(
        with_vault(2, || a.remove(&a.params(&a.victim)))
            .unwrap_err()
            .0,
        "recovery_key_unavailable"
    );
    assert_eq!(a.cloud.state.lock().unwrap().sent.len(), sent);
    assert!(a.journal().is_some());
    a.clear();
}

/// A join installs the account's keys without its recovery copy, which this
/// computer first reads at its next start or daily check.
#[test]
fn the_first_removal_from_a_computer_that_just_joined_matches_its_question() {
    let _kdf = kdf();
    let a = Account::with(|ks| {
        ks.wrapper_wire = Vec::new();
        ks.unknown = Default::default();
    });
    let params = a.params(&a.victim);
    let state_file = std::fs::read(a.path.join("keystore.json")).unwrap();
    let question = with_vault(1, || prepare_call(&a.state, REVOKE_OP, &params)).unwrap();
    let text = question.summary.unwrap();
    assert!(
        !text.contains("moves backup recovery"),
        "nothing moves here: {text}"
    );
    assert!(text.contains("your vault's recovery key"), "{text}");
    assert!(a.cloud.state.lock().unwrap().requests.is_empty());
    assert_eq!(
        std::fs::read(a.path.join("keystore.json")).unwrap(),
        state_file,
        "asking must change nothing"
    );
    let reply = with_vault(1, || {
        a.state.revoke_prepared(&params, question.revoke.as_ref())
    })
    .unwrap();
    assert_eq!(reply["complete"], true);
    assert_eq!(a.copy_key(), [1; 16]);
    a.clear();
}
