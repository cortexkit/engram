//! Three computers of one account at one test cloud. Two of them run Engram;
//! of the third there is only its key.

use super::test_cloud::TestCloud;
use crate::enrollment::recovery_seal::{vault_genesis, with_test_reply, RecoverySealKey};
use crate::enrollment::Joining;
use crate::test_support::ceremony_test_state_at;
use crate::*;
use ed25519_dalek::SigningKey;
use engram_core::control::{self, ControlRecord, RecordBody};
use std::path::Path;
use zeroize::Zeroizing;

pub(super) const ACCOUNT: [u8; 16] = [0x96; 16];

pub(crate) struct Home {
    pub directory: tempfile::TempDir,
    pub state: EngramState,
}

impl Home {
    fn new(cloud: Option<&TestCloud>) -> Self {
        let directory = tempfile::tempdir().unwrap();
        let (_, state) = ceremony_test_state_at(directory.path().to_owned());
        if let Some(cloud) = cloud {
            state.settings.test_cloud_url(&cloud.url);
        }
        Self { directory, state }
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

    /// Whether any file here holds these bytes, as they are or in a text form.
    pub fn holds(&self, secret: &[u8; 32]) -> bool {
        let forms = [
            secret.to_vec(),
            hex32(secret).into_bytes(),
            engram_core::jwt::b64url_encode(secret).into_bytes(),
        ];
        fn walk(path: &Path, forms: &[Vec<u8>]) -> bool {
            std::fs::read_dir(path).unwrap().any(|entry| {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    return walk(&path, forms);
                }
                if crate::secret_scan::is_held_lease(&path) {
                    return false;
                }
                let bytes = std::fs::read(&path).unwrap();
                forms
                    .iter()
                    .any(|form| bytes.windows(form.len()).any(|window| window == form))
            })
        }
        walk(self.directory.path(), &forms)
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
        let reply = with_recovery_key(|| self.a.state.revoke_prepared(&params, None)).unwrap();
        assert_eq!(reply["revoked"], true, "{reply}");
        self.a.state.check_membership();
    }
}
