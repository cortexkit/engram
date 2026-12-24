//! A conversation written by a computer that was removed from the account
//! afterwards goes on on the computers that are left.

use super::*;
use crate::{
    cloud::{CloudTarget, SESSION_TEST_NOW_MS},
    keystore::Keystore,
    session::{self, device_lease::TEST_INSTANCE_ID},
    test_support,
};
use engram_core::control::{record_hash, record_to_bytes, sign_record, RecordBody};
use engram_store::LeaseState;
use engram_worker_harness::WorkerHarness;
use std::path::PathBuf;

/// Studio wrote and folded `SESSION`; Laptop is in the account as well.
struct Account {
    worker: WorkerHarness,
    jwt: String,
    studio: Keystore,
    laptop: Keystore,
    _paths: Vec<session::TestDirectory>,
    _clock: Clock,
}

struct Clock;
impl Drop for Clock {
    fn drop(&mut self) {
        SESSION_TEST_NOW_MS.set(None);
        TEST_INSTANCE_ID.set(None);
    }
}

struct Laptop {
    path: PathBuf,
    state: EngramState,
    target: CloudTarget,
    scheduler: crate::SessionWriterScheduler,
}

impl Account {
    fn new() -> Option<Self> {
        use session::lease_driver::{CloudLeaseTransport, LeaseTransport};
        let FoldedSource {
            worker,
            path,
            source,
            target,
            ..
        } = folded_source()?;
        let laptop = crate::fold_scale_worker::second_device(&worker, &source);
        let studio = source.enrollment().unwrap();
        // Studio stops writing, so that Laptop can take the conversation.
        let row = source.store.as_ref().unwrap().get_lease_state(SESSION);
        let term = row.unwrap().unwrap().classification_term.unwrap();
        target.ensure_worker_token(&studio).unwrap();
        CloudLeaseTransport {
            target: target.clone(),
            account_id: studio.account_id,
            session_ref: SESSION,
            holder: studio.device_pseudonym,
        }
        .release(SESSION, term)
        .unwrap();
        Some(Self {
            worker,
            jwt: target.jwt.clone(),
            studio,
            laptop,
            _paths: vec![session::TestDirectory(path)],
            _clock: Clock,
        })
    }

    fn remove_studio(&mut self) {
        let by = &mut self.laptop;
        let signer = ed25519_dalek::SigningKey::from_bytes(&by.device_seed);
        let revoked_pubkey = ed25519_dalek::SigningKey::from_bytes(&self.studio.device_seed)
            .verifying_key()
            .to_bytes();
        let mut client = self.worker.client_for_account(by.account_id).unwrap();
        client
            .mint_worker_token(
                by.account_id,
                &signer,
                by.control_head,
                by.account_generation,
            )
            .unwrap();
        let record = sign_record(
            by.control_head,
            by.control_seq + 1,
            &signer,
            RecordBody::RosterRevoke {
                revoked_pubkey,
                reason_class: 0,
                ts: crate::session_wall_now_ms(),
            },
        );
        let head = record_hash(&record);
        let reply = client
            .post_v2(
                by.account_id,
                "roster",
                &json!({"operation":"control_head_cas","expected_head":by.control_head,
                    "new_head":head,"seq":by.control_seq+1,"record":record_to_bytes(&record),
                    "devices":[by.device_pseudonym]}),
                engram_worker_harness::V2Credential::WorkerToken,
            )
            .unwrap();
        assert_eq!(reply.status, 200, "{}", reply.text());
        by.control_head = head;
        by.control_seq += 1;
        by.roster_devices.retain(|(key, _)| *key != revoked_pubkey);
    }

    /// Start Laptop's program, on the data of an earlier run if there is one.
    /// That run is gone then, and its device lease has ended.
    fn start_laptop(&mut self, earlier: Option<Laptop>, instance: u8) -> Laptop {
        TEST_INSTANCE_ID.set(Some([instance; 16]));
        let (path, state) = if let Some(earlier) = earlier {
            let old = earlier.path.clone();
            drop(earlier);
            SESSION_TEST_NOW_MS.set(Some(
                crate::session_wall_now_ms()
                    + engram_core::cloud::session_lease::LEASE_TTL_MS
                    + 1_000,
            ));
            let copy = old.with_extension(format!("{instance}"));
            std::fs::create_dir(&copy).unwrap();
            for file in std::fs::read_dir(&old).unwrap().flatten() {
                let is_file = file.file_type().unwrap().is_file();
                if is_file && !file.file_name().to_string_lossy().ends_with(".lease") {
                    std::fs::copy(file.path(), copy.join(file.file_name())).unwrap();
                }
            }
            test_support::ceremony_test_state_at(copy)
        } else {
            test_support::ceremony_test_state()
        };
        self._paths.push(session::TestDirectory(path.clone()));
        state.settings.test_cloud_url(&self.worker.base_url());
        state
            .keystore
            .as_ref()
            .unwrap()
            .write_legacy_for_test(&self.laptop);
        let target = CloudTarget::new(self.worker.base_url(), self.jwt.clone(), None);
        target.ensure_worker_token(&self.laptop).unwrap();
        Laptop {
            path,
            state,
            target,
            scheduler: Default::default(),
        }
    }
}

impl Laptop {
    fn door(&self, method: &str, mut params: Value) -> Result<Value, Value> {
        params["sessionRef"] = json!(crate::hex16(&SESSION));
        session_door::execute(&self.state, A, method, &params)
    }

    fn end(&self) -> u64 {
        self.door("session.offsets", json!({})).unwrap()["durableOffset"]
            .as_u64()
            .unwrap()
    }

    fn admit(&self) -> Result<Value, Value> {
        self.door(
            "session.admit",
            json!({"fromOffset":self.end(),"bytes":"ab"}),
        )
    }

    fn tick(&mut self) {
        self.state
            .session_writer_scheduler_tick(&self.target, &mut self.scheduler);
    }

    fn lease(&self) -> LeaseState {
        let store = self.state.store.as_ref().unwrap();
        store.get_lease_state(SESSION).unwrap().unwrap().state
    }

    /// Everything a module does with a conversation works, including a read of
    /// its oldest part, which only the cloud holds after the fold.
    fn assert_usable(&mut self) {
        assert_eq!(self.admit().unwrap_err()["error"], "lease_acquiring");
        self.tick();
        assert_eq!(self.lease(), LeaseState::Active);
        self.admit().unwrap();
        let end = self.end();
        assert_eq!(
            self.door("session.cover", json!({})).unwrap()["cloudOffset"],
            end
        );
        let ks = self.state.enrollment().unwrap();
        self.state
            .drive_session_writer(&self.target, &ks, SESSION, true)
            .unwrap();
        let store = self.state.store.as_ref().unwrap();
        assert!(store.session_wal_held_range(SESSION).unwrap().unwrap().0 > 1);
        let old = self.door("session.read", json!({"fromOffset":0,"limit":4}));
        assert_eq!(old.unwrap()["bytes"], "01010101");
    }
}

macro_rules! account {
    ($account:ident) => {
        let _kdf = test_support::kdf();
        let _serial = test_support::SESSION_FIX_TESTS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(mut $account) = Account::new() else {
            return;
        };
    };
}

#[test]
fn a_removed_computers_conversation_goes_on_here_real_worker() {
    account!(account);
    account.remove_studio();
    let mut laptop = account.start_laptop(None, 0x41);
    laptop.assert_usable();
    let mut laptop = account.start_laptop(Some(laptop), 0x42);
    laptop.assert_usable();
}

#[test]
fn a_conversation_parked_by_an_older_program_recovers_by_itself_real_worker() {
    account!(account);
    // Taken from Studio and only read here, so its head is still Studio's.
    let mut laptop = account.start_laptop(None, 0x51);
    test_support::goes_on_for(&laptop.state, account.studio.device_pseudonym);
    assert_eq!(laptop.admit().unwrap_err()["error"], "lease_acquiring");
    laptop.tick();
    assert_eq!(laptop.lease(), LeaseState::Active);
    account.remove_studio();
    let store = laptop.state.store.as_ref().unwrap();
    let mut row = store.get_lease_state(SESSION).unwrap().unwrap();
    row.state = LeaseState::Parked;
    row.acquire_id = None;
    row.renewal_deadline_unix_ms = None;
    store.put_lease_state(&row).unwrap();

    let mut laptop = account.start_laptop(Some(laptop), 0x52);
    laptop.assert_usable();
}
