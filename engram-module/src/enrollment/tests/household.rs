//! Three computers of one account at one test cloud. Two of them run Engram;
//! of the third there is only its key.

use super::test_cloud::TestCloud;
use crate::enrollment::recovery_seal::{vault_genesis, with_test_reply, RecoverySealKey};
use crate::enrollment::Joining;
use crate::secret_scan::{
    assert_store_lease_present, scan_live_tree, scan_tree, sqlite_store_lease,
};
use crate::test_support::{ceremony_test_state_at, ceremony_test_storage_descriptor};
use crate::*;
use ed25519_dalek::SigningKey;
use engram_core::control::{self, ControlRecord, RecordBody};
use std::path::PathBuf;
use std::sync::{Mutex, OnceLock};
use zeroize::Zeroizing;

pub(super) const ACCOUNT: [u8; 16] = [0x96; 16];

pub(crate) struct Home {
    // Drop the store before the final scan, but keep the fixture's files until
    // the scan finishes. Struct fields are dropped in declaration order.
    pub state: EngramState,
    scan_after_close: ScanAfterClose,
    pub directory: tempfile::TempDir,
}

#[derive(Default)]
struct ScanAfterClose {
    lease: OnceLock<PathBuf>,
    keys: Mutex<Vec<(String, Zeroizing<Vec<u8>>)>>,
}

impl Drop for ScanAfterClose {
    fn drop(&mut self) {
        // A failed live assertion is already a test failure.
        if std::thread::panicking() {
            return;
        }
        let keys = self.keys.get_mut().unwrap();
        if !keys.is_empty() {
            let lease = self.lease.get().unwrap();
            assert_store_lease_present(lease);
            let found = scan_tree(lease.parent().unwrap(), keys);
            assert!(
                found.is_empty(),
                "keys in files after store close: {found:?}"
            );
        }
    }
}

impl Home {
    fn new(cloud: Option<&TestCloud>) -> Self {
        let directory = tempfile::tempdir().unwrap();
        let (_, state) = ceremony_test_state_at(directory.path().to_owned());
        if let Some(cloud) = cloud {
            state.settings.test_cloud_url(&cloud.url);
        }
        Self {
            state,
            scan_after_close: ScanAfterClose::default(),
            directory,
        }
    }

    /// Start again, as Engram does: records without an enrollment go first.
    fn restart(&mut self, cloud: &TestCloud) {
        self.state = EngramState::default();
        let (_, state) = ceremony_test_state_at(self.directory.path().to_owned());
        state.settings.test_cloud_url(&cloud.url);
        state.clear_replaced_records().unwrap();
        self.state = state;
    }

    pub fn file(&self) -> &keystore::KeystoreFile {
        self.state.keystore.as_ref().unwrap()
    }

    pub fn load(&self) -> keystore::Keystore {
        self.file().load().unwrap().unwrap()
    }

    pub fn signer(&self) -> SigningKey {
        SigningKey::from_bytes(&self.load().device_seed)
    }

    /// Get an entry beside the shared one into the account's history, and stop
    /// before this computer has taken it.
    pub fn add_own_entry_and_stop(&self) {
        let own = Joining::Own;
        let account = json!({"accountId": hex16(&ACCOUNT)});
        let request = self.state.enroll_request_for(&account, own).unwrap();
        let blob = json!({"requestBlob": request["requestBlob"]});
        let challenge = self.state.enroll_challenge_for(&blob, own).unwrap();
        let approval = json!({"challengeId": challenge["challengeId"], "confirm": true});
        self.state.enroll_approve_for(&approval, own).unwrap();
    }

    pub fn state_file(&self) -> Vec<u8> {
        std::fs::read(self.directory.path().join("keystore.json")).unwrap()
    }

    /// Check the running fixture now and scan all its files again after close.
    pub fn assert_key_not_in_files(&self, secret: &[u8; 32], what: &str) {
        let root = self.directory.path();
        let lease = self.scan_after_close.lease.get_or_init(|| {
            let descriptor = ceremony_test_storage_descriptor(root);
            sqlite_store_lease(root, &descriptor.module_id, &descriptor.storage_namespace)
        });
        let key = [(what.to_owned(), Zeroizing::new(secret.to_vec()))];
        let found = scan_live_tree(root, &key, lease);
        assert!(found.is_empty(), "a key is in a file: {found:?}");
        self.scan_after_close.keys.lock().unwrap().extend(key);
    }
}

pub(crate) struct Household {
    pub cloud: TestCloud,
    pub a: Home,
    pub b: Home,
    pub c: SigningKey,
}

pub(super) fn pseudonym(key: &SigningKey) -> [u8; 16] {
    engram_core::cloud::sync::device_pseudonym(&key.verifying_key().to_bytes())
}

pub(super) fn append(chain: &mut Vec<ControlRecord>, signer: &SigningKey, body: RecordBody) {
    let head = chain.last().unwrap();
    let record = control::sign_record(control::record_hash(head), head.seq + 1, signer, body);
    chain.push(record);
    control::verify_chain(chain).unwrap();
}

pub(super) fn addition(key: &SigningKey) -> RecordBody {
    RecordBody::RosterAdd {
        new_pubkey: key.verifying_key().to_bytes(),
        device_pseudonym: pseudonym(key),
        ts: 1,
    }
}

pub(super) fn removal(key: &SigningKey) -> RecordBody {
    RecordBody::RosterRevoke {
        revoked_pubkey: key.verifying_key().to_bytes(),
        reason_class: 0,
        ts: 2,
    }
}

/// Run with a vault that has this account's recovery key.
pub(super) fn with_recovery_key<T>(run: impl FnOnce() -> T) -> T {
    let reply = json!({"result": {
        "key_b64url": engram_core::jwt::b64url_encode(&[1; 32]),
        "recovery_key_id": hex16(&[1; 16]),
    }});
    with_test_reply(
        Box::leak(reply.to_string().into_bytes().into_boxed_slice()),
        run,
    )
}

impl Household {
    /// All three are on the list, and A and B know its newest state.
    pub fn new() -> Self {
        let key = RecoverySealKey {
            id: [1; 16],
            key: Zeroizing::new([1; 32]),
        };
        let mut ks = vault_genesis(ACCOUNT, Some(10_000_000), key).unwrap();
        ks.cloud_account = true;
        let a_key = SigningKey::from_bytes(&ks.device_seed);
        let b_key = SigningKey::from_bytes(&[0x72; 32]);
        let c = SigningKey::from_bytes(&[0x73; 32]);
        let mut chain = vec![control::record_from_bytes(&ks.genesis_wire).unwrap()];
        append(&mut chain, &a_key, addition(&b_key));
        append(&mut chain, &a_key, addition(&c));
        let cloud = TestCloud::start(chain, None);
        {
            let mut served = cloud.state.lock().unwrap();
            served.judge_by_key = true;
            served
                .wrappers
                .insert(hex32(&ks.wrapper_locator), ks.wrapper_wire.clone());
        }
        let a = Home::new(Some(&cloud));
        a.file().install(&ks).unwrap();
        ks.device_seed = b_key.to_bytes();
        ks.device_pseudonym = pseudonym(&b_key);
        ks.cloud_quota_bytes = None;
        let b = Home::new(Some(&cloud));
        b.file().install(&ks).unwrap();
        for home in [&a, &b] {
            home.state.check_membership();
            assert_eq!(home.load().control_seq, 2);
        }
        Self { cloud, a, b, c }
    }

    pub fn chain(&self) -> Vec<ControlRecord> {
        self.cloud.state.lock().unwrap().chain.clone()
    }

    pub fn append(&self, signer: &SigningKey, body: RecordBody) {
        append(&mut self.cloud.state.lock().unwrap().chain, signer, body);
    }

    /// The person deletes the account's backup, and A starts a new one in the
    /// same account.
    pub fn a_starts_again(&self) {
        let key = RecoverySealKey {
            id: [1; 16],
            key: Zeroizing::new([1; 32]),
        };
        let mut ks = vault_genesis(ACCOUNT, Some(10_000_000), key).unwrap();
        ks.cloud_account = true;
        {
            let mut served = self.cloud.state.lock().unwrap();
            served.chain = vec![control::record_from_bytes(&ks.genesis_wire).unwrap()];
            served
                .wrappers
                .insert(hex32(&ks.wrapper_locator), ks.wrapper_wire.clone());
        }
        self.a.file().mark_cloud_purged().unwrap();
        self.a.state.set_old_setup_aside().unwrap();
        self.a.file().install(&ks).unwrap();
        self.a.state.check_membership();
    }

    /// Another computer that runs with a copy of B's disk.
    pub fn copy_of_b(&self) -> Home {
        let copy = Home::new(Some(&self.cloud));
        copy.file().install(&self.b.load()).unwrap();
        copy
    }

    pub fn restart_a(&mut self) {
        self.a.restart(&self.cloud);
    }

    pub fn restart_b(&mut self) {
        self.b.restart(&self.cloud);
    }

    /// The person removes a computer on A, which changes the backup keys.
    pub fn a_removes(&self, key: &SigningKey) {
        let params = json!({"confirm": true, "devicePseudonym": hex16(&pseudonym(key))});
        let reply = with_recovery_key(|| self.a.state.revoke(&params)).unwrap();
        assert_eq!(reply["revoked"], true, "{reply}");
        self.a.state.check_membership();
    }
}
