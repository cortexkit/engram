//! An idle conversation in which everything was discarded: its cloud container
//! goes away, and nothing on this computer notices.
use super::fold::fold_scale_worker::stored_closure;
use super::scheduler::RecoveryClock;
use crate::test_support::*;
use crate::*;
use engram_core::cloud::session_lease::LEASE_TTL_MS;
use engram_worker_harness::{
    proxy::{ProxiedRequest, ProxyFault, RecordingProxy},
    HarnessBindings, V2Credential, WorkerClient, WorkerHarness,
};

const DAY: u64 = 86_400_000;
const PAYLOAD: &[u8] = b"a quick question and its answer";
const REMOVE: &str = "v3.container_discard";

pub(super) fn operation(request: &ProxiedRequest) -> Option<&str> {
    request.json_body.as_ref()?["operation"].as_str()
}

pub(super) fn is_remove(request: &ProxiedRequest) -> bool {
    operation(request) == Some(REMOVE)
}

pub(super) struct Rig {
    pub(super) worker: WorkerHarness,
    client: WorkerClient,
    pub(super) path: PathBuf,
    pub(super) state: EngramState,
    pub(super) proxy: RecordingProxy,
    pub(super) target: cloud::CloudTarget,
    pub(super) id: [u8; 16],
}

impl Rig {
    pub(super) fn new(id: [u8; 16]) -> Option<Self> {
        Self::with_bindings(id, false)
    }

    /// An account whose uploads depend on its credit, and that has some.
    pub(super) fn with_credit(id: [u8; 16]) -> Option<Self> {
        Self::with_bindings(id, true)
    }

    fn with_bindings(id: [u8; 16], credit: bool) -> Option<Self> {
        let (worker, path, state, direct, _) = session_fix_worker_with_bindings(
            id,
            HarnessBindings {
                cloud_plane_version: 3,
                credit,
                ..Default::default()
            },
        )?;
        let proxy = RecordingProxy::start(worker.base_url()).unwrap();
        state.settings.test_cloud_url(&proxy.url());
        let target = cloud::CloudTarget::new(proxy.url(), direct.jwt.clone(), None);
        target
            .ensure_worker_token(&state.enrollment().unwrap())
            .unwrap();
        let client = worker
            .client_for_account(state.enrollment().unwrap().account_id)
            .unwrap();
        Some(Self {
            worker,
            client,
            path,
            state,
            proxy,
            target,
            id,
        })
    }

    pub(super) fn store(&self) -> &engram_store::EngramStore {
        self.state.store.as_ref().unwrap()
    }

    pub(super) fn ks(&self) -> keystore::Keystore {
        self.state.enrollment().unwrap()
    }

    pub(super) fn door(&self, method: &str, extra: serde_json::Value) -> serde_json::Value {
        let mut params = json!({"sessionRef":hex16(&self.id)});
        for (name, value) in extra.as_object().unwrap() {
            params[name] = value.clone();
        }
        session_door::execute(&self.state, "reserved:mc", method, &params)
            .unwrap_or_else(|error| error)
    }

    /// Everything a module can ask about the conversation.
    fn answers(&self) -> Vec<serde_json::Value> {
        let end = PAYLOAD.len();
        vec![
            self.door("session.offsets", json!({})),
            self.door("session.cover", json!({})),
            self.door("session.digest", json!({})),
            self.door("session.digest", json!({"end":end})),
            self.door("session.digest", json!({"end":1})),
            self.door("session.read", json!({"fromOffset":0,"limit":100})),
            self.door("session.read", json!({"fromOffset":end,"limit":100})),
            self.door("session.discard", json!({})),
        ]
    }

    /// Upload one record, discard it, and let the writer sign that.
    fn discarded(&self) {
        session_fix_acquire(&self.state, &self.target, self.id);
        session_fix_pub(&self.state, self.id, engram_store::LeasePubOk::Ok);
        door_admit(&self.state, self.id, 0, PAYLOAD).unwrap();
        session_idle_settle(&self.state, &self.target, self.id);
        assert_eq!(
            self.door("session.discard", json!({})),
            json!({"floor":PAYLOAD.len()})
        );
        self.settle();
    }

    pub(super) fn settle(&self) {
        for _ in 0..8 {
            self.state
                .drive_session_writer(&self.target, &self.ks(), self.id, false)
                .unwrap();
            if !session_trim_pending(self.store(), self.id).unwrap() {
                session_idle_settle(&self.state, &self.target, self.id);
                return;
            }
        }
        panic!("the discard was never signed");
    }

    /// The pass that finds the session idle.
    pub(super) fn idle_pass(&self) -> Result<IdleSessionRelease, String> {
        session_idle_age(&self.state, self.id);
        let lane = self.state.session_lane_for(self.id);
        let _lane = lane.lock().unwrap();
        self.state
            .release_idle_session(&self.target, &self.ks(), self.id)
    }

    pub(super) fn tick(&self) {
        self.state
            .session_writer_scheduler_tick(&self.target, &mut SessionWriterScheduler::default());
    }

    pub(super) fn container(&self) -> Option<engram_core::cloud::v3::session::Container> {
        session::device_lease::read(&self.target, self.ks().account_id, self.id)
            .unwrap()
            .1
    }

    pub(super) fn lease(&self) -> Option<engram_store::LeaseState> {
        self.store()
            .get_lease_state(self.id)
            .unwrap()
            .map(|row| row.state)
    }

    pub(super) fn removal_pending(&self) -> bool {
        !self
            .store()
            .due_container_removals(u64::MAX >> 1, 9)
            .unwrap()
            .is_empty()
    }

    /// Everything after `run` that reached the cloud through the proxy.
    pub(super) fn requests(&self, run: impl FnOnce()) -> Vec<ProxiedRequest> {
        self.proxy.take_requests();
        run();
        self.proxy.take_requests()
    }

    /// The next process, on the store of the last one.
    pub(super) fn restart(self) -> Self {
        self.restart_with(|_| ())
    }

    /// The next process, after `change` had the data folder to itself.
    pub(super) fn restart_with(self, change: impl FnOnce(&std::path::Path)) -> Self {
        let Self {
            worker,
            client,
            path,
            state,
            proxy,
            target,
            id,
        } = self;
        release_store_device_leases(&state);
        drop((target, state));
        session::device_lease::worker_features::forget_answers();
        change(&path);
        let (path, state) = ceremony_test_state_at(path);
        state.settings.test_cloud_url(&proxy.url());
        let target = state.cloud_target(&json!({})).unwrap();
        Self {
            worker,
            client,
            path,
            state,
            proxy,
            target,
            id,
        }
    }

    /// Another computer of the account.
    pub(super) fn second_computer(&self) -> Computer {
        let keys = super::fold::fold_scale_worker::second_device(&self.worker, &self.state);
        let (path, state) = ceremony_test_state();
        state
            .keystore
            .as_ref()
            .unwrap()
            .write_legacy_for_test(&keys);
        self.computer(path, state)
    }

    /// This computer's disk again, with `store` as engram's local records or
    /// without any.
    pub(super) fn copy(&self, store: Option<&std::path::Path>) -> Computer {
        let path = ceremony_test_dir();
        for entry in std::fs::read_dir(&self.path).unwrap() {
            let entry = entry.unwrap();
            let name = entry.file_name().into_string().unwrap();
            // `.db` files come from the consistent snapshot below. `.lease` files
            // are lock files held by the running store, not data on its disk.
            if entry.file_type().unwrap().is_file()
                && !name.contains(".db")
                && !name.ends_with(".lease")
            {
                // A plain Windows copy can inherit the test runner's owner
                // instead of the user who owns the enrollment file.
                let destination = path.join(name);
                let mut source = std::fs::File::open(entry.path()).unwrap();
                let mut copy = engram_core::private_fs::create_file(&destination).unwrap();
                std::io::copy(&mut source, &mut copy).unwrap();
                drop(copy);
                #[cfg(windows)]
                engram_core::private_fs::verify_private(&destination).unwrap();
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let mode = destination.metadata().unwrap().permissions().mode();
                    assert_eq!(mode & 0o777, 0o600);
                }
            }
        }
        if let Some(store) = store {
            snapshot_sqlite_db(store, &path.join("store.db"));
        }
        let (path, state) = ceremony_test_state_at(path);
        let vault = |state: &EngramState| state.keystore.as_ref().unwrap().test_vault();
        let keys = vault(&self.state).state().items.clone();
        vault(&state).state().items = keys;
        self.computer(path, state)
    }

    pub(super) fn computer(&self, path: PathBuf, state: EngramState) -> Computer {
        state.settings.test_cloud_url(&self.proxy.url());
        let target = cloud::CloudTarget::new(self.proxy.url(), self.target.jwt.clone(), None);
        let enrollment = state
            .enrollment_checked()
            .unwrap_or_else(|(code, _)| panic!("fixture enrollment refused: {code}"))
            .expect("fixture has no enrollment");
        target.ensure_worker_token(&enrollment).unwrap();
        Computer {
            path,
            state,
            target,
        }
    }

    /// Continue on the other computer.
    pub(super) fn switch(&mut self, other: &mut Computer) {
        std::mem::swap(&mut self.path, &mut other.path);
        std::mem::swap(&mut self.state, &mut other.state);
        std::mem::swap(&mut self.target, &mut other.target);
    }

    pub(super) fn snapshot(&self) -> PathBuf {
        let copy = self.path.join("old.db");
        snapshot_sqlite_db(&self.path.join("store.db"), &copy);
        copy
    }

    /// What the cloud alone knows of the session.
    pub(super) fn read_from_cloud(&mut self, from: usize) -> serde_json::Value {
        let mut empty = self.copy(None);
        self.switch(&mut empty);
        let read = self.door("session.read", json!({"fromOffset":from,"limit":100}));
        self.switch(&mut empty);
        empty.close();
        read
    }

    /// Admit as a module does, which repeats a call that has to wait for a lease.
    pub(super) fn admit(&self, from: usize, bytes: &[u8]) -> serde_json::Value {
        for _ in 0..5 {
            match door_admit(&self.state, self.id, from as u64, bytes) {
                Ok(admitted) => return admitted,
                Err(refusal) => assert_eq!(refusal["error"], "lease_acquiring", "{refusal}"),
            }
            self.tick();
        }
        panic!("the session never became writable");
    }

    pub(super) fn assert_healthy(&self) {
        let (_, reason, detail) = self.state.health_report();
        assert_eq!(detail["sessionBackupBlocked"], false, "{reason}");
    }

    fn hook(&self, body: serde_json::Value) -> serde_json::Value {
        let reply = self
            .client
            .post_v2(
                self.ks().account_id,
                "test-v3",
                &body,
                V2Credential::AccountJwt,
            )
            .unwrap();
        assert_eq!(reply.status, 200, "{}", reply.text());
        reply.json().unwrap_or(serde_json::Value::Null)
    }

    fn sql(&self, sql: &str) -> u64 {
        self.hook(json!({"operation":"sweep_fixture","data":{
            "action":"query","sql":format!("SELECT ({sql}) AS n")}}))[0]["n"]
            .as_u64()
            .unwrap()
    }

    pub(super) fn change_cloud(&self, sql: &str) {
        self.hook(json!({"operation":"sweep_fixture","data":{"action":"sql","sql":sql}}));
    }

    pub(super) fn used(&self) -> u64 {
        self.sql("SELECT used_bytes FROM v2_registers WHERE id=1")
    }

    fn stored(&self, object: &[u8; 16]) -> bool {
        let key = format!("{}/{}", hex16(&self.ks().account_id), hex16(object));
        self.hook(json!({"operation":"sweep_fixture","data":{"action":"head","key":key}}))["exists"]
            == true
    }

    pub(super) fn sweep(&self, day: u64) {
        self.hook(json!({"operation":"clock_offset","offset_ms":day * DAY}));
        for phase in ["Mark", "Scan", "Delete", "Verify"] {
            let reply = self
                .client
                .post_v2(
                    self.ks().account_id,
                    "test-v3",
                    &json!({"operation":"run_sweep_phase","phase":phase}),
                    V2Credential::AccountJwt,
                )
                .unwrap();
            assert_eq!(reply.status, 200, "{phase}: {}", reply.text());
        }
        assert_eq!(self.sql("SELECT halted FROM v2_registers WHERE id=1"), 0);
    }

    pub(super) fn reset_sweep_clock(&self) {
        self.hook(json!({"operation":"clock_offset","offset_ms":0}));
    }

    pub(super) fn close(self) {
        let Self {
            worker,
            client,
            path,
            state,
            proxy,
            target,
            id: _,
        } = self;
        drop((proxy, target, client, worker));
        close_state_and_remove_dir(state, &path);
    }
}

pub(super) struct Computer {
    pub(super) path: PathBuf,
    pub(super) state: EngramState,
    pub(super) target: cloud::CloudTarget,
}

impl Computer {
    pub(super) fn close(self) {
        let Self {
            path,
            state,
            target,
        } = self;
        drop(target);
        close_state_and_remove_dir(state, &path);
    }
}

macro_rules! rig {
    ($id:expr) => {{
        let Some(rig) = Rig::new($id) else {
            return;
        };
        rig
    }};
}

pub(super) fn serial() -> impl Drop {
    SESSION_FIX_TESTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

#[test]
fn a_lost_idle_release_reply_lets_the_module_try_again_real_worker() {
    let _kdf = kdf();
    let _serial = serial();
    let rig = rig!(*b"lost-idle-reply!");
    session_fix_acquire(&rig.state, &rig.target, rig.id);
    session_fix_pub(&rig.state, rig.id, engram_store::LeasePubOk::Ok);
    rig.admit(0, PAYLOAD);
    rig.settle();

    let active = rig.store().get_lease_state(rig.id).unwrap().unwrap();
    let mut handoff = active.clone();
    handoff.state = engram_store::LeaseState::Handoff;
    rig.store().put_lease_state(&handoff).unwrap();
    let write = || door_admit(&rig.state, rig.id, PAYLOAD.len() as u64, b"next");
    assert_eq!(write().unwrap_err()["error"], "lease_not_writable");
    rig.store().put_lease_state(&active).unwrap();

    let mut down = false;
    rig.proxy.set_fault(Some(Box::new(move |request| {
        down |= operation(request) == Some("v3.container_release");
        down.then_some(ProxyFault::DropRequest)
    })));
    assert!(rig.idle_pass().is_err());
    assert!(matches!(
        rig.lease(),
        Some(engram_store::LeaseState::Handoff | engram_store::LeaseState::Ambiguous)
    ));
    let journal = || read_fold_journal(rig.store(), rig.id).unwrap();
    assert!(journal().idle_release_retry.is_some());

    let refused = write().unwrap_err();
    rig.proxy.set_fault(None);
    assert_eq!(refused["error"], "lease_acquiring");
    assert!(journal().idle_release_retry.is_none());
    rig.tick();
    rig.admit(PAYLOAD.len(), b"next");
    rig.close();
}

#[test]
fn a_discarded_idle_session_leaves_nothing_in_the_cloud_real_worker() {
    let _kdf = kdf();
    let _serial = serial();
    let rig = rig!(*b"container-remove");
    let before = rig.used();
    rig.discarded();
    let objects = {
        let (db, _) =
            engram_worker_harness::open_account_do(rig.worker.persist_dir(), rig.ks().account_id)
                .unwrap();
        stored_closure(&db, rig.id)
    };
    assert!(objects.iter().all(|object| rig.stored(object)));
    assert!(rig.used() > before);
    // What a module hears while the emptied container is still there.
    let answers = rig.answers();
    assert_eq!(
        answers[0],
        json!({"durableOffset":PAYLOAD.len(),"cloudOffset":PAYLOAD.len(),"cloudBackup":true})
    );

    let sent = rig.requests(|| {
        assert_eq!(rig.idle_pass().unwrap(), IdleSessionRelease::Released);
    });
    // One request finds out that the Worker knows the operation, one removes.
    assert_eq!(sent.iter().filter(|r| is_remove(r)).count(), 2);
    assert!(!sent
        .iter()
        .any(|r| operation(r) == Some("v3.container_release")));
    assert_eq!(rig.container(), None);
    assert_eq!(rig.lease(), None);
    assert!(!rig.removal_pending());
    for table in [
        "v3_containers",
        "v3_session_headers",
        "v3_index_sets WHERE finalized=0",
    ] {
        assert_eq!(rig.sql(&format!("SELECT COUNT(*) FROM {table}")), 0);
    }

    let asked = rig.requests(|| assert_eq!(rig.answers(), answers));
    assert!(asked.is_empty(), "the local answers need no cloud");

    // Finished removals cost a new process nothing, however many there are.
    let rig = rig.restart();
    let db = rusqlite::Connection::open(rig.path.join("store.db")).unwrap();
    for n in 0..400u32 {
        db.execute(
            "INSERT INTO session_container_removals(session_ref,pending,token_object_id,floors)
             VALUES(randomblob(16),0,randomblob(16),?1)",
            [format!("{{\"reserved:mc\":{n}}}")],
        )
        .unwrap();
    }
    drop(db);
    let started = rig.requests(|| {
        rig.tick();
        rig.tick();
    });
    assert!(started.is_empty(), "{started:?}");
    assert_eq!(rig.answers(), answers);

    for day in 1..=6 {
        rig.sweep(day);
    }
    assert!(!objects.iter().any(|object| rig.stored(object)));
    assert_eq!(rig.used(), before);
    for table in [
        "v3_containers",
        "v3_session_headers",
        "v3_index_sets",
        "v3_session_indexes",
        "v3_session_index_chunks",
        "v3_claim_batches",
        "v3_set_chunks WHERE substr(owner_key,1,1) IN (x'02',x'03',x'82',x'83',x'11')",
        "v2_tasks WHERE kind BETWEEN 120 AND 129",
    ] {
        assert_eq!(
            rig.sql(&format!("SELECT COUNT(*) FROM {table}")),
            0,
            "{table}"
        );
    }

    // A computer of the account that never held the session has no trace of it.
    rig.reset_sweep_clock();
    let mut rig = rig;
    let mut other = rig.second_computer();
    rig.switch(&mut other);
    let removed = rig.id;
    for (method, extra) in [
        ("session.offsets", json!({})),
        ("session.digest", json!({})),
        ("session.read", json!({"fromOffset":0,"limit":100})),
        ("session.read", json!({"fromOffset":4,"limit":100})),
    ] {
        let answer = rig.door(method, extra.clone());
        assert_ne!(answer["error"], "unavailable", "{method}");
        rig.id = [0xfe; 16];
        assert_eq!(answer, rig.door(method, extra), "{method}");
        rig.id = removed;
    }
    assert_eq!(
        rig.door("session.offsets", json!({})),
        json!({"durableOffset":0,"cloudOffset":0,"cloudBackup":true})
    );
    other.close();
    rig.close();
}

/// Offsets go on, the hash chain goes on, and the first copy in the fresh
/// container starts at the floor.
#[test]
fn admit_after_a_removal_continues_the_stream_in_a_fresh_container_real_worker() {
    let _kdf = kdf();
    let _serial = serial();
    let _clock = RecoveryClock;
    let rig = rig!(*b"container-readmt");
    let started = session_wall_now_ms();
    session::device_lease::TEST_INSTANCE_ID.set(Some([0x31; 16]));
    cloud::SESSION_TEST_NOW_MS.set(Some(started));
    rig.discarded();
    assert_eq!(rig.idle_pass().unwrap(), IdleSessionRelease::Released);
    assert_eq!(rig.container(), None);

    let floor = PAYLOAD.len() as u64;
    let added = b" - and one more";
    let whole = [PAYLOAD, added.as_slice()].concat();
    assert_eq!(
        door_admit(&rig.state, rig.id, 0, added).unwrap_err()["expectedOffset"],
        floor,
        "offsets don't start again"
    );
    let mut admitted = door_admit(&rig.state, rig.id, floor, added);
    for _ in 0..4 {
        if admitted.is_ok() {
            break;
        }
        assert_eq!(
            admitted.as_ref().unwrap_err()["error"],
            "lease_acquiring",
            "{admitted:?}"
        );
        rig.tick();
        admitted = door_admit(&rig.state, rig.id, floor, added);
    }
    assert_eq!(
        admitted.unwrap(),
        json!({"durableOffset":whole.len(),"cloudOffset":floor})
    );
    assert_eq!(rig.lease(), Some(engram_store::LeaseState::Active));
    assert_eq!(
        rig.door("session.digest", json!({}))["digest"],
        hex_bytes(&{
            use sha2::Digest;
            sha2::Sha256::digest(&whole)
        })
    );

    session_idle_settle(&rig.state, &rig.target, rig.id);
    assert_eq!(
        rig.door("session.offsets", json!({}))["cloudOffset"],
        whole.len()
    );
    let signed = rig
        .store()
        .session_confirmed_state(rig.id)
        .unwrap()
        .unwrap();
    assert_eq!(
        (signed.streams[0].floor, signed.streams[0].end),
        (floor, whole.len() as u64)
    );
    // The container now holds bytes, so the next idle pass only releases it.
    assert_eq!(rig.idle_pass().unwrap(), IdleSessionRelease::Released);
    assert!(rig.container().unwrap().released);

    // The next process trusts the new container's history.
    session::device_lease::TEST_INSTANCE_ID.set(Some([0x32; 16]));
    cloud::SESSION_TEST_NOW_MS.set(Some(started + LEASE_TTL_MS + 1_000));
    let rig = rig.restart();
    let end = whole.len() as u64;
    let mut admitted = door_admit(&rig.state, rig.id, end, b"!");
    for _ in 0..4 {
        if admitted.is_ok() {
            break;
        }
        rig.tick();
        admitted = door_admit(&rig.state, rig.id, end, b"!");
    }
    assert_eq!(admitted.unwrap()["durableOffset"], end + 1);
    assert_eq!(
        rig.door("session.read", json!({"fromOffset":floor,"limit":100}))["bytes"],
        hex_bytes(&[added.as_slice(), b"!"].concat())
    );
    rig.close();
}

#[test]
fn a_restart_before_or_after_the_request_finishes_the_removal_real_worker() {
    let _kdf = kdf();
    let _serial = serial();
    let _clock = RecoveryClock;
    for landed in [false, true] {
        let rig = rig!(if landed {
            *b"container-landed"
        } else {
            *b"container-unsent"
        });
        let started = session_wall_now_ms();
        session::device_lease::TEST_INSTANCE_ID.set(Some([0x41; 16]));
        cloud::SESSION_TEST_NOW_MS.set(Some(started));
        rig.discarded();
        let answers = rig.answers();
        if landed {
            // Both the discard reply and its immediate reconciliation are
            // lost, so only the next process can confirm the deletion.
            assert!(
                session::device_lease::removal::supported(&rig.target, rig.ks().account_id)
                    .unwrap()
            );
            let mut attempted = false;
            rig.proxy.set_fault(Some(Box::new(move |request| {
                if is_remove(request) {
                    attempted = true;
                    Some(ProxyFault::DropResponse)
                } else {
                    (attempted && operation(request) == Some("v3.container_read"))
                        .then_some(ProxyFault::DropRequest)
                }
            })));
            assert_eq!(rig.idle_pass().unwrap(), IdleSessionRelease::Released);
            rig.proxy.set_fault(None);
        } else {
            // The process ends between recording the intent and sending it.
            let term = rig
                .store()
                .get_lease_state(rig.id)
                .unwrap()
                .unwrap()
                .classification_term
                .unwrap();
            assert!(rig
                .store()
                .begin_container_removal(rig.id, engram_store::LeaseState::Active, term)
                .unwrap());
        }
        assert_eq!(rig.container().is_none(), landed);
        assert!(rig.removal_pending());
        assert_eq!(rig.answers(), answers);

        session::device_lease::TEST_INSTANCE_ID.set(Some([0x42; 16]));
        cloud::SESSION_TEST_NOW_MS.set(Some(started + LEASE_TTL_MS + 60_000));
        let rig = rig.restart();
        rig.tick();
        assert_eq!(rig.container(), None);
        assert!(!rig.removal_pending(), "landed={landed}");
        assert_eq!(rig.lease(), None);
        assert_eq!(rig.answers(), answers);
        assert_eq!(rig.state.health_report().2["sessionBackupBlocked"], false);
        let later = rig.requests(|| rig.tick());
        assert!(later.is_empty(), "{later:?}");
        rig.close();
    }
}

/// The request never succeeds, and the conversation is used again. `forgotten`
/// is the same store under a program that doesn't know the recorded removal.
#[test]
fn a_bind_after_a_failed_removal_takes_the_old_head_up_again_real_worker() {
    let _kdf = kdf();
    let _serial = serial();
    let _clock = RecoveryClock;
    for forgotten in [false, true] {
        let rig = rig!(if forgotten {
            *b"container-olddmn"
        } else {
            *b"container-refusd"
        });
        let started = session_wall_now_ms();
        session::device_lease::TEST_INSTANCE_ID.set(Some([0x51; 16]));
        cloud::SESSION_TEST_NOW_MS.set(Some(started));
        rig.discarded();
        assert!(
            session::device_lease::removal::supported(&rig.target, rig.ks().account_id).unwrap()
        );
        let head = rig.container().unwrap().head;
        let refuse = || -> engram_worker_harness::proxy::FaultRule {
            Box::new(|request| is_remove(request).then_some(ProxyFault::Status(409)))
        };
        rig.proxy.set_fault(Some(refuse()));
        assert_eq!(rig.idle_pass().unwrap(), IdleSessionRelease::Released);
        assert!(rig.removal_pending());
        assert_eq!(rig.state.health_report().2["sessionBackupBlocked"], false);

        let rig = if forgotten {
            rusqlite::Connection::open(rig.path.join("store.db"))
                .unwrap()
                .execute("DELETE FROM session_container_removals", [])
                .unwrap();
            session::device_lease::TEST_INSTANCE_ID.set(Some([0x52; 16]));
            cloud::SESSION_TEST_NOW_MS.set(Some(started + LEASE_TTL_MS + 1_000));
            rig.restart()
        } else {
            rig
        };
        let floor = PAYLOAD.len() as u64;
        let sent = rig.requests(|| {
            // An admit takes the lease, and the scheduler verifies the head.
            assert_eq!(
                door_admit(&rig.state, rig.id, floor, b"more").unwrap_err()["error"],
                "lease_acquiring"
            );
            for _ in 0..4 {
                if rig.lease() == Some(engram_store::LeaseState::Active) {
                    break;
                }
                rig.tick();
            }
        });
        assert_eq!(
            rig.lease(),
            Some(engram_store::LeaseState::Active),
            "the old head is neither foreign nor rolled back"
        );
        assert!(
            !sent.iter().any(|r| r.method == "PUT"
                || is_remove(r)
                || operation(r) == Some("v3.session_cas")),
            "nothing is uploaded again, and nothing is removed under the new lease"
        );
        assert_eq!(rig.container().unwrap().head, head);
        assert!(!rig.removal_pending());
        assert_eq!(rig.state.health_report().2["sessionBackupBlocked"], false);

        // Idle again without a new record, the container goes after all.
        rig.proxy.set_fault(None);
        session_fix_pub(&rig.state, rig.id, engram_store::LeasePubOk::Ok);
        rig.settle();
        assert_eq!(rig.idle_pass().unwrap(), IdleSessionRelease::Released);
        assert_eq!(rig.container(), None);
        assert!(!rig.removal_pending());
        rig.close();
    }
}

/// Without a new record, the scheduler tries again on its own.
#[test]
fn a_removal_whose_device_lease_ended_is_tried_again_later_real_worker() {
    let _kdf = kdf();
    let _serial = serial();
    let _clock = RecoveryClock;
    let rig = rig!(*b"container-lapsed");
    let started = session_wall_now_ms();
    cloud::SESSION_TEST_NOW_MS.set(Some(started));
    rig.discarded();
    // The device lease ends between the read and the removal.
    let mut removals = 0;
    rig.proxy.set_fault(Some(Box::new(move |request| {
        removals += u32::from(is_remove(request));
        (is_remove(request) && removals == 2)
            .then_some(ProxyFault::ForwardAt(started + LEASE_TTL_MS + 1))
    })));
    assert_eq!(rig.idle_pass().unwrap(), IdleSessionRelease::Released);
    assert!(rig.container().is_some());
    assert!(rig.removal_pending());

    let early = rig.requests(|| rig.tick());
    assert!(early.is_empty(), "the retry waits: {early:?}");
    cloud::SESSION_TEST_NOW_MS.set(Some(started + 60_000));
    rig.tick();
    assert_eq!(rig.container(), None);
    assert!(!rig.removal_pending());
    rig.close();
}

#[test]
fn an_older_worker_gets_one_ordinary_release_real_worker() {
    let _kdf = kdf();
    let _serial = serial();
    let rig = rig!(*b"container-oldwrk");
    rig.discarded();
    let answers = rig.answers();
    rig.proxy.set_fault(Some(Box::new(|request| {
        is_remove(request).then_some(ProxyFault::UnknownOperation)
    })));
    let sent = rig.requests(|| {
        assert_eq!(rig.idle_pass().unwrap(), IdleSessionRelease::Released);
    });
    let count = |name| {
        sent.iter()
            .filter(|request| operation(request) == Some(name))
            .count()
    };
    assert_eq!((count(REMOVE), count("v3.container_release")), (1, 1));
    assert!(rig.container().unwrap().released);
    assert_eq!(rig.lease(), Some(engram_store::LeaseState::Inactive));
    assert!(!rig.removal_pending());
    assert_eq!(rig.answers(), answers);
    let later = rig.requests(|| {
        rig.tick();
        rig.tick();
    });
    assert!(later.is_empty(), "{later:?}");
    let (_, reason, detail) = rig.state.health_report();
    assert_eq!(detail["sessionBackupBlocked"], false, "{reason}");
    rig.close();
}

/// The Worker is rolled back after it answered that it knows the operation.
#[test]
fn a_worker_rolled_back_in_between_gets_one_release_and_a_late_retry_real_worker() {
    let _kdf = kdf();
    let _serial = serial();
    let _clock = RecoveryClock;
    let rig = rig!(*b"container-rolled");
    let started = session_wall_now_ms();
    cloud::SESSION_TEST_NOW_MS.set(Some(started));
    rig.discarded();
    assert!(session::device_lease::removal::supported(&rig.target, rig.ks().account_id).unwrap());
    rig.proxy.set_fault(Some(Box::new(|request| {
        is_remove(request).then_some(ProxyFault::UnknownOperation)
    })));
    assert_eq!(rig.idle_pass().unwrap(), IdleSessionRelease::Released);
    assert!(rig.container().unwrap().released);
    assert!(rig.removal_pending());
    let later = rig.requests(|| {
        cloud::SESSION_TEST_NOW_MS.set(Some(started + 5 * 3_600_000));
        rig.tick();
    });
    assert!(later.is_empty(), "{later:?}");
    assert_eq!(rig.state.health_report().2["sessionBackupBlocked"], false);
    rig.close();
}

/// Only an unknown operation means an older Worker. Any other refusal leaves
/// the lease and the records as they are, and the Worker is asked again.
#[test]
fn a_refused_question_does_not_mark_the_worker_as_older_real_worker() {
    let _kdf = kdf();
    let _serial = serial();
    let rig = rig!(*b"container-asking");
    rig.discarded();
    rig.proxy.set_fault(Some(Box::new(|request| {
        is_remove(request).then_some(ProxyFault::Status(409))
    })));
    assert!(rig.idle_pass().is_err());
    assert_eq!(rig.lease(), Some(engram_store::LeaseState::Active));
    assert!(!rig.removal_pending());
    assert!(!rig.container().unwrap().released);
    rig.proxy.set_fault(None);
    assert_eq!(rig.idle_pass().unwrap(), IdleSessionRelease::Released);
    assert_eq!(rig.container(), None);
    rig.close();
}

pub(super) fn unknown_operation() -> engram_worker_harness::proxy::FaultRule {
    Box::new(|request| is_remove(request).then_some(ProxyFault::UnknownOperation))
}

/// Sessions that were discarded and released before anything could remove their
/// containers have no lease that would lead an idle pass to them.
#[test]
fn containers_released_earlier_are_removed_after_a_start_real_worker() {
    let _kdf = kdf();
    let _serial = serial();
    let _clock = RecoveryClock;
    let mut rig = rig!(*b"container-earlir");
    let started = session_wall_now_ms();
    session::device_lease::TEST_INSTANCE_ID.set(Some([0x61; 16]));
    cloud::SESSION_TEST_NOW_MS.set(Some(started));
    rig.proxy.set_fault(Some(unknown_operation()));
    let sessions: Vec<[u8; 16]> = (1..=5)
        .map(|n| {
            let mut id = *b"container-early0";
            id[15] = n;
            id
        })
        .collect();
    for id in &sessions {
        rig.id = *id;
        rig.discarded();
        assert_eq!(rig.idle_pass().unwrap(), IdleSessionRelease::Released);
        assert!(rig.container().unwrap().released);
    }
    let answers = rig.answers();
    // Inactive as well, but this computer never gave that container back.
    let lost = *b"container-lostls";
    rig.id = lost;
    rig.discarded();
    let mut row = rig.store().get_lease_state(lost).unwrap().unwrap();
    row.state = engram_store::LeaseState::Inactive;
    rig.store().put_lease_state(&row).unwrap();
    let kept = rig.container().unwrap().head;

    session::device_lease::TEST_INSTANCE_ID.set(Some([0x62; 16]));
    cloud::SESSION_TEST_NOW_MS.set(Some(started + LEASE_TTL_MS + 1_000));
    rig.proxy.set_fault(None);
    let mut rig = rig.restart();
    let left = |rig: &Rig| {
        sessions
            .iter()
            .filter(|id| rig.store().get_lease_state(**id).unwrap().is_some())
            .count()
    };
    let mut scheduler = SessionWriterScheduler::default();
    let mut tick = |rig: &Rig| {
        rig.state
            .session_writer_scheduler_tick(&rig.target, &mut scheduler);
    };
    tick(&rig);
    assert_eq!(left(&rig), 1, "four containers in one tick");
    tick(&rig);
    assert_eq!(left(&rig), 0);
    for id in &sessions {
        rig.id = *id;
        assert_eq!(rig.container(), None);
        assert_eq!(rig.answers(), answers);
    }
    let later = rig.requests(|| {
        tick(&rig);
        tick(&rig);
    });
    assert!(later.is_empty(), "{later:?}");
    rig.id = lost;
    assert_eq!(rig.lease(), Some(engram_store::LeaseState::Inactive));
    assert_eq!(rig.container().unwrap().head, kept);
    rig.assert_healthy();
    rig.close();
}

/// The Worker is updated while the daemon keeps running.
#[test]
fn a_worker_that_learns_the_operation_removes_what_it_only_released_real_worker() {
    let _kdf = kdf();
    let _serial = serial();
    let rig = rig!(*b"container-learnt");
    rig.discarded();
    rig.proxy.set_fault(Some(unknown_operation()));
    assert_eq!(rig.idle_pass().unwrap(), IdleSessionRelease::Released);
    let mut scheduler = SessionWriterScheduler::default();
    let mut tick = || {
        rig.state
            .session_writer_scheduler_tick(&rig.target, &mut scheduler);
    };
    let quiet = rig.requests(&mut tick);
    assert!(quiet.is_empty(), "{quiet:?}");

    // Still the old Worker when its answer expires: one question, no change.
    session::device_lease::worker_features::forget_answers();
    let asked = rig.requests(|| {
        tick();
        tick();
    });
    assert_eq!(asked.iter().filter(|r| is_remove(r)).count(), 1);
    assert_eq!(rig.lease(), Some(engram_store::LeaseState::Inactive));

    rig.proxy.set_fault(None);
    session::device_lease::worker_features::forget_answers();
    tick();
    assert_eq!(rig.container(), None);
    assert_eq!(rig.lease(), None);
    assert!(!rig.removal_pending());
    rig.assert_healthy();
    rig.close();
}

/// A chat that comes back with the module's restored data. Engram's own store
/// is not part of a backup, so it has never seen the session.
#[test]
fn a_removed_session_restored_by_its_module_is_a_new_one_real_worker() {
    let _kdf = kdf();
    let _serial = serial();
    let mut rig = rig!(*b"container-restor");
    rig.discarded();
    assert_eq!(rig.idle_pass().unwrap(), IdleSessionRelease::Released);
    assert_eq!(rig.container(), None);

    let mut restored = rig.second_computer();
    rig.switch(&mut restored);
    assert_eq!(
        rig.door("session.offsets", json!({})),
        json!({"durableOffset":0,"cloudOffset":0,"cloudBackup":true})
    );
    rig.admit(0, PAYLOAD);
    session_idle_settle(&rig.state, &rig.target, rig.id);
    assert_eq!(
        rig.door("session.offsets", json!({}))["cloudOffset"],
        PAYLOAD.len()
    );
    rig.assert_healthy();
    assert_eq!(rig.read_from_cloud(0)["bytes"], hex_bytes(PAYLOAD));
    restored.close();
    rig.close();
}

/// The conversation went on at another computer, which discarded it. The
/// records here still name the head that is gone.
#[test]
fn a_new_message_in_a_session_discarded_elsewhere_reaches_the_cloud_real_worker() {
    let _kdf = kdf();
    let _serial = serial();
    let mut rig = rig!(*b"container-movedb");
    session_fix_acquire(&rig.state, &rig.target, rig.id);
    session_fix_pub(&rig.state, rig.id, engram_store::LeasePubOk::Ok);
    door_admit(&rig.state, rig.id, 0, PAYLOAD).unwrap();
    session_idle_settle(&rig.state, &rig.target, rig.id);
    assert_eq!(rig.idle_pass().unwrap(), IdleSessionRelease::Released);
    assert!(rig.container().unwrap().released);

    let mut other = rig.second_computer();
    rig.switch(&mut other);
    let end = PAYLOAD.len();
    session_fix_acquire(&rig.state, &rig.target, rig.id);
    session_fix_pub(&rig.state, rig.id, engram_store::LeasePubOk::Ok);
    door_admit(&rig.state, rig.id, end as u64, b" elsewhere").unwrap();
    session_idle_settle(&rig.state, &rig.target, rig.id);
    assert_eq!(
        rig.door("session.discard", json!({}))["floor"],
        end + b" elsewhere".len()
    );
    rig.settle();
    assert_eq!(rig.idle_pass().unwrap(), IdleSessionRelease::Released);
    assert_eq!(rig.container(), None);

    rig.switch(&mut other);
    rig.admit(end, b" and here");
    session_idle_settle(&rig.state, &rig.target, rig.id);
    let whole = [PAYLOAD, b" and here".as_slice()].concat();
    assert_eq!(
        rig.door("session.offsets", json!({})),
        json!({"durableOffset":whole.len(),"cloudOffset":whole.len(),"cloudBackup":true})
    );
    rig.assert_healthy();
    assert_eq!(rig.read_from_cloud(0)["bytes"], hex_bytes(&whole));
    other.close();
    rig.close();
}

/// Only an empty container that this computer has bound itself says that the
/// uploaded copy is gone. Any other answer keeps the records and grants nothing.
#[test]
fn records_of_an_upload_are_kept_unless_the_container_is_bound_here_real_worker() {
    let _kdf = kdf();
    let _serial = serial();
    let rig = rig!(*b"container-notour");
    session_fix_acquire(&rig.state, &rig.target, rig.id);
    session_fix_pub(&rig.state, rig.id, engram_store::LeasePubOk::Ok);
    door_admit(&rig.state, rig.id, 0, PAYLOAD).unwrap();
    session_idle_settle(&rig.state, &rig.target, rig.id);
    let record = || rig.store().session_cloud_record(rig.id).unwrap();
    let uploaded = record();
    assert!(uploaded.confirmed.is_some());
    let answer = |changed: serde_json::Value| {
        let mut status = json!({
            "holder": hex16(&rig.ks().device_pseudonym),
            "unexpired": true,
            "tokenSeq": 0,
            "handoffTo": null,
        });
        for (name, value) in changed.as_object().unwrap() {
            status[name] = value.clone();
        }
        rig.state
            .forget_missing_cloud_copy(&rig.ks(), rig.id, rig.store(), &status)
            .unwrap_err()
            .0
    };
    for other in [
        json!({"holder": hex16(&[0x77; 16])}),
        json!({"holder": null}),
        json!({"unexpired": false}),
        json!({"tokenSeq": 1}),
        json!({"handoffTo": hex16(&[0x77; 16])}),
    ] {
        assert_eq!(answer(other.clone()), "lease_acquiring");
        assert_eq!(record(), uploaded, "{other}");
    }
    assert_eq!(answer(json!({})), "lease_acquiring");
    assert_eq!(record().confirmed, None);
    rig.close();
}

/// A copy of the whole disk from before the discard brings back engram's own
/// records about a container that no longer exists. `pruned` is a payload that
/// was already dropped here, because the cloud had it.
#[test]
fn an_older_engram_store_uploads_what_it_still_has_again_real_worker() {
    let _kdf = kdf();
    let _serial = serial();
    let _clock = RecoveryClock;
    for pruned in [false, true] {
        let rig = rig!(if pruned {
            *b"container-oldprn"
        } else {
            *b"container-oldsto"
        });
        let started = session_wall_now_ms();
        session::device_lease::TEST_INSTANCE_ID.set(Some([0x71; 16]));
        cloud::SESSION_TEST_NOW_MS.set(Some(started));
        session_fix_acquire(&rig.state, &rig.target, rig.id);
        session_fix_pub(&rig.state, rig.id, engram_store::LeasePubOk::Ok);
        door_admit(&rig.state, rig.id, 0, PAYLOAD).unwrap();
        session_idle_settle(&rig.state, &rig.target, rig.id);
        let old = rig.snapshot();
        rig.door("session.discard", json!({}));
        rig.settle();
        assert_eq!(rig.idle_pass().unwrap(), IdleSessionRelease::Released);
        assert_eq!(rig.container(), None);

        session::device_lease::TEST_INSTANCE_ID.set(Some([0x72; 16]));
        cloud::SESSION_TEST_NOW_MS.set(Some(started + LEASE_TTL_MS + 1_000));
        let mut rig = rig.restart_with(|path| {
            for suffix in ["", "-wal", "-shm"] {
                let _ = std::fs::remove_file(path.join(format!("store.db{suffix}")));
            }
            std::fs::rename(&old, path.join("store.db")).unwrap();
            if pruned {
                rusqlite::Connection::open(path.join("store.db"))
                    .unwrap()
                    .execute(
                        &format!(
                            "DELETE FROM {records}",
                            records = engram_store::test_history_tables().records
                        ),
                        [],
                    )
                    .unwrap();
            }
        });
        for _ in 0..4 {
            rig.tick();
        }
        assert_eq!(rig.lease(), Some(engram_store::LeaseState::Active));
        rig.assert_healthy();
        let end = PAYLOAD.len();
        rig.admit(end, b" and more");
        session_idle_settle(&rig.state, &rig.target, rig.id);
        let whole = [PAYLOAD, b" and more".as_slice()].concat();
        assert_eq!(
            rig.door("session.offsets", json!({}))["cloudOffset"],
            whole.len()
        );
        rig.assert_healthy();
        let lost = rusqlite::Connection::open(rig.path.join("store.db"))
            .unwrap()
            .query_row(
                "SELECT COALESCE(SUM(lost_through),0) FROM session_lost_prefixes",
                [],
                |row| row.get::<_, i64>(0),
            )
            .unwrap();
        if pruned {
            assert_eq!(lost, end as i64);
            assert_eq!(rig.read_from_cloud(0)["error"], "below_floor");
            assert_eq!(rig.read_from_cloud(end)["bytes"], hex_bytes(b" and more"));
        } else {
            assert_eq!(lost, 0);
            assert_eq!(rig.read_from_cloud(0)["bytes"], hex_bytes(&whole));
        }
        rig.close();
    }
}

/// A copied disk has the same identity, so nothing but the head tells that its
/// upload isn't the emptied container that this computer wants removed.
#[test]
fn a_newer_head_of_the_same_device_survives_a_recorded_removal_real_worker() {
    let _kdf = kdf();
    let _serial = serial();
    let mut rig = rig!(*b"container-twinhd");
    rig.discarded();
    assert!(session::device_lease::removal::supported(&rig.target, rig.ks().account_id).unwrap());
    let mut twin = rig.copy(Some(&rig.snapshot()));
    let term = rig
        .store()
        .get_lease_state(rig.id)
        .unwrap()
        .unwrap()
        .classification_term
        .unwrap();
    assert!(rig
        .store()
        .begin_container_removal(rig.id, engram_store::LeaseState::Active, term)
        .unwrap());

    let emptied = rig.container().unwrap().head;
    rig.switch(&mut twin);
    rig.admit(PAYLOAD.len(), b" and more");
    session_idle_settle(&rig.state, &rig.target, rig.id);
    let newer = rig.container().unwrap().head;
    assert_ne!(newer, emptied);

    rig.switch(&mut twin);
    rig.tick();
    assert_eq!(rig.container().unwrap().head, newer);
    assert!(!rig.removal_pending(), "the removal is called off");
    twin.close();
    rig.close();
}
