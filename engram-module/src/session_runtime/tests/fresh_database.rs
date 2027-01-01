use crate::test_support::*;
use crate::*;
use engram_core::cloud::session_lease::LEASE_TTL_MS;
use engram_store::LeaseState;
use engram_worker_harness::{proxy::RecordingProxy, HarnessBindings, WorkerHarness};
use serde_json::Value;
use sha2::Digest;
use std::time::Duration;

pub(super) const CHAT: [u8; 16] = *b"fresh-db-chat!!!";
pub(super) const PREFIX: &[u8] = b"first message\n";
pub(super) const SECOND: &[u8] = b"second message\n";
pub(super) const LATER: &[u8] = b"third message\n";

pub(super) struct Computer {
    worker: WorkerHarness,
    proxy: RecordingProxy,
    home: PathBuf,
    running: Option<Arc<EngramState>>,
    params: Value,
    published: engram_store::GenerationRow,
    initial_uploads: usize,
}

impl Computer {
    pub(super) fn new(marker: u8) -> Option<Self> {
        Self::with_bindings(marker, HarnessBindings::default())
    }

    pub(super) fn with_retention(marker: u8) -> Option<Self> {
        Self::with_bindings(
            marker,
            HarnessBindings {
                cloud_plane_version: 3,
                ..Default::default()
            },
        )
    }

    fn with_bindings(marker: u8, bindings: HarnessBindings) -> Option<Self> {
        let (worker, home, state, mut params) =
            fleet_worker_fixture_with_bindings([marker; 16], bindings)?;
        let proxy = RecordingProxy::start(worker.base_url()).unwrap();
        state.settings.test_cloud_url(&proxy.url());
        params["workerUrl"] = json!(proxy.url());
        params["sessionRef"] = json!(hex16(&CHAT));
        let target = worker_target(&state);
        session_fix_acquire(&state, &target, CHAT);
        session_fix_pub(&state, CHAT, engram_store::LeasePubOk::Ok);
        door_admit(&state, CHAT, 0, PREFIX).unwrap();
        door_admit(&state, CHAT, PREFIX.len() as u64, SECOND).unwrap();
        session_idle_settle(&state, &target, CHAT);

        for (module, byte) in [
            ("alpha", 0x11),
            ("notes", 0x22),
            ("tools", 0x33),
            ("ideas", 0x44),
        ] {
            write_fleet_module(&home, module, &format!("{module}/tree"), byte);
        }
        proxy.take_requests();
        let published = backup(&state, &params);
        let initial_uploads = object_puts(&proxy);
        assert_eq!(published.device_seq, 1);
        assert_eq!(published.entry_count, 4);
        Some(Self {
            worker,
            proxy,
            home,
            running: Some(Arc::new(state)),
            params,
            published,
            initial_uploads,
        })
    }

    pub(super) fn state(&self) -> &EngramState {
        self.running.as_deref().unwrap()
    }

    pub(super) fn store(&self) -> &engram_store::EngramStore {
        self.state().store.as_ref().unwrap()
    }

    pub(super) fn target(&self) -> cloud::CloudTarget {
        worker_target(self.state())
    }

    pub(super) fn cloud_status(&self) -> Value {
        let account = self.state().enrollment().unwrap().account_id;
        self.target().session_status(account, CHAT).unwrap()
    }

    pub(super) fn data_dir(&self) -> PathBuf {
        self.home.join("engram")
    }

    pub(super) fn stop(&mut self, release_lease: bool) {
        let state = self.running.take().unwrap();
        if release_lease {
            let ks = state.enrollment().unwrap();
            let target = worker_target(&state);
            let status = target.session_status(ks.account_id, CHAT).unwrap();
            // Use the shutdown request without setting the process-wide stop
            // flag: the new instance and other tests share this process.
            target.release_device_lease_once(
                ks.account_id,
                ks.device_pseudonym,
                status["term"].as_u64().unwrap(),
                session::device_lease::instance_id(),
                std::time::Instant::now() + std::time::Duration::from_secs(10),
            );
            assert_eq!(
                target.session_status(ks.account_id, CHAT).unwrap()["unexpired"],
                false
            );
        }
        release_store_device_leases(&state);
        drop(state);
    }

    fn restart_without_database(&mut self) {
        assert!(self.running.is_none());
        let data = self.data_dir();
        let saved = self.home.join("saved-database");
        std::fs::create_dir(&saved).unwrap();
        for name in ["store.db", "store.db-wal", "store.db-shm"] {
            match std::fs::rename(data.join(name), saved.join(name)) {
                Ok(()) => {}
                Err(e) if name != "store.db" && e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => panic!("moving {name}: {e}"),
            }
        }
        assert!(data.join("keystore.json").is_file());
        assert!(data.join("newest-backup.json").is_file());
        self.start_again(|store| {
            assert_eq!(store.newest_published_generation().unwrap(), None);
        });
        assert!(self.store().get_lease_state(CHAT).unwrap().is_none());
    }

    /// Start the program with the database that lies there now. `check` sees it before
    /// the program's first steps.
    pub(super) fn start_again(&mut self, check: impl FnOnce(&engram_store::EngramStore)) {
        session::device_lease::TEST_INSTANCE_ID.set(Some([2; 16]));
        let (_, state) = ceremony_test_state_at(self.data_dir());
        state.settings.test_cloud_url(&self.proxy.url());
        check(state.store.as_ref().unwrap());
        hub_cut_jobs::archive::clean_up_at_startup(
            &state,
            state.store.as_ref().unwrap(),
            &self.data_dir(),
        );
        boot_recovery(&state).unwrap();
        self.running = Some(Arc::new(state));
    }

    pub(super) fn door(&self, method: &str, mut params: Value) -> Result<Value, Value> {
        params["sessionRef"] = json!(hex16(&CHAT));
        session_door::execute(self.state(), "reserved:mc", method, &params)
    }

    fn offsets(&self) -> Value {
        self.door("session.offsets", json!({})).unwrap()
    }

    pub(super) fn admit(&self, from: u64, bytes: &[u8]) -> Result<Value, Value> {
        door_admit(self.state(), CHAT, from, bytes)
    }

    pub(super) fn writer_tick(&self) {
        self.state()
            .session_writer_scheduler_tick(&self.target(), &mut SessionWriterScheduler::default());
    }

    /// The keys of another computer of the same account.
    pub(super) fn second_device(&self) -> keystore::Keystore {
        fold_scale_worker::second_device(&self.worker, self.state())
    }

    /// The records of the chat in the cloud.
    pub(super) fn cloud_records(&self) -> Value {
        self.state().session_read(&self.params).unwrap()["records"].clone()
    }

    fn detached_tick(&self, scheduler: &mut SessionWriterScheduler) {
        self.running
            .as_ref()
            .unwrap()
            .session_writer_scheduler_tick_detached(&self.target(), scheduler);
    }

    fn finish_discards(&self, sessions: &[[u8; 16]]) {
        let target = self.target();
        let ks = self.state().enrollment().unwrap();
        for &session in sessions {
            for _ in 0..8 {
                self.state()
                    .drive_session_writer(&target, &ks, session, false)
                    .unwrap();
                if !session_trim_pending(self.store(), session).unwrap() {
                    break;
                }
            }
            assert!(!session_trim_pending(self.store(), session).unwrap());
        }
    }
}

impl Drop for Computer {
    fn drop(&mut self) {
        if let Some(state) = self.running.take() {
            release_store_device_leases(&state);
            drop(state);
        }
        session::device_lease::TEST_INSTANCE_ID.set(None);
        cloud::SESSION_TEST_NOW_MS.set(None);
        let _ = std::fs::remove_dir_all(&self.home);
    }
}

pub(super) fn serial() -> (impl Drop, std::sync::MutexGuard<'static, ()>) {
    (
        kdf(),
        SESSION_FIX_TESTS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner),
    )
}

fn worker_target(state: &EngramState) -> cloud::CloudTarget {
    use crate::enrollment::WorkerTargetUnavailable::*;

    state
        .session_door_cloud_target(&state.enrollment().unwrap())
        .unwrap_or_else(|error| match error {
            NotConfigured => panic!("Worker is not configured"),
            ConfigInvalid(reason) => panic!("Worker configuration: {reason}"),
            MintFailed(error) => panic!("Worker token mint: {error:?}"),
        })
}

fn backup(state: &EngramState, params: &Value) -> engram_store::GenerationRow {
    let result = state.backup_run_management(params).unwrap();
    assert_eq!(result["published"], true, "{result}");
    state
        .store
        .as_ref()
        .unwrap()
        .generation(result["generation"].as_u64())
        .unwrap()
        .unwrap()
}

fn object_puts(proxy: &RecordingProxy) -> usize {
    proxy
        .take_requests()
        .iter()
        .filter(|r| {
            r.method == "PUT"
                && r.path.starts_with("/o/")
                && r.upstream_status.is_some_and(|s| (200..300).contains(&s))
        })
        .count()
}

pub(super) fn uploaded_end() -> u64 {
    (PREFIX.len() + SECOND.len()) as u64
}

pub(super) fn assert_offsets(computer: &Computer, durable: u64, cloud: u64) {
    assert_eq!(
        computer.offsets(),
        json!({"durableOffset":durable,"cloudOffset":cloud,"cloudBackup":true})
    );
}

pub(super) fn assert_cloud_records(computer: &Computer, records: &[(u64, &[u8])]) {
    let expected: Vec<_> = records.iter().map(|(offset, bytes)| json!({"stream":"reserved:mc","offset":offset,"walBytes":hex_bytes(bytes)})).collect();
    let read = computer.state().session_read(&computer.params).unwrap();
    assert_eq!(read["records"], json!(expected));
}

pub(super) fn recover_and_admit(computer: &Computer) {
    assert_offsets(computer, 0, 0);
    let digest = computer.door("session.digest", json!({"end":0})).unwrap();
    assert_eq!(digest["end"], 0);
    assert_eq!(digest["floor"], 0);
    assert_eq!(digest["digest"], hex_bytes(&sha2::Sha256::digest([])));
    // At the reported offset, admission must first bind and verify the cloud
    // history, not append (or overwrite) the first record.
    let response = computer.admit(0, PREFIX).unwrap_err();
    assert_eq!(response["error"], "lease_acquiring", "{response}");
    computer.writer_tick();
    finish_recovered_chat(computer, computer.admit(0, PREFIX).unwrap_err());
}

fn finish_recovered_chat(computer: &Computer, response: Value) {
    assert_eq!(response["error"], "offset_mismatch", "{response}");
    assert_eq!(response["expectedOffset"], uploaded_end());
    assert_offsets(computer, uploaded_end(), uploaded_end());
    let restored = [PREFIX, SECOND].concat();
    let digest = computer
        .door("session.digest", json!({"end":uploaded_end()}))
        .unwrap();
    assert_eq!(digest["floor"], 0);
    assert_eq!(
        digest["digest"],
        hex_bytes(&sha2::Sha256::digest(&restored))
    );
    let read = computer
        .door(
            "session.read",
            json!({"fromOffset":0,"limit":uploaded_end()}),
        )
        .unwrap();
    assert_eq!(read["bytes"], hex_bytes(&restored));
    assert_eq!(
        computer
            .store()
            .get_lease_state(CHAT)
            .unwrap()
            .unwrap()
            .state,
        LeaseState::Active
    );
    assert_eq!(
        computer.admit(uploaded_end(), LATER).unwrap()["durableOffset"],
        uploaded_end() + LATER.len() as u64
    );
    assert_offsets(
        computer,
        uploaded_end() + LATER.len() as u64,
        uploaded_end(),
    );
    session_idle_settle(computer.state(), &computer.target(), CHAT);
    assert_offsets(
        computer,
        uploaded_end() + LATER.len() as u64,
        uploaded_end() + LATER.len() as u64,
    );
    assert_cloud_records(
        computer,
        &[
            (0, PREFIX),
            (PREFIX.len() as u64, SECOND),
            (uploaded_end(), LATER),
        ],
    );
}

#[test]
fn backup_reuses_objects_and_both_generations_restore() {
    let _guards = serial();
    let Some(mut computer) = Computer::new(0x71) else {
        return;
    };
    let changed = computer.home.join("alpha/tree/data.bin");
    std::fs::write(&changed, vec![0x55; 96_000]).unwrap();
    computer.stop(true);
    computer.restart_without_database();
    assert_eq!(
        computer.store().newest_published_generation().unwrap(),
        Some(computer.published.clone())
    );
    computer.proxy.take_requests();
    let second = backup(computer.state(), &computer.params);
    let next_uploads = object_puts(&computer.proxy);
    assert_eq!(second.device_seq, 2);
    assert_eq!(second.entry_count, 4);
    assert!(
        (1..=3).contains(&next_uploads),
        "second backup PUTs: {next_uploads}"
    );
    assert!(
        computer.initial_uploads >= next_uploads + 3,
        "first backup PUTs: {} vs {next_uploads}",
        computer.initial_uploads
    );
    for (number, alpha) in [(1, 0x11), (2, 0x55)] {
        let target = computer.home.join(format!("restored-{number}"));
        let mut params = computer.params.clone();
        params["generation"] = json!(number);
        params["targetRoot"] = json!(target);
        computer.state().restore_run(&params).unwrap();
        for (dir, byte) in [
            ("alpha", alpha),
            ("notes", 0x22),
            ("tools", 0x33),
            ("ideas", 0x44),
        ] {
            assert_eq!(
                std::fs::read(target.join(format!("{dir}_tree/data.bin"))).unwrap(),
                vec![byte; 96_000],
                "generation {number}: {dir}"
            );
        }
    }
}

#[test]
fn continuing_chat_imports_cloud_prefix_before_admitting_new_bytes() {
    let _guards = serial();
    let Some(mut computer) = Computer::new(0x72) else {
        return;
    };
    computer.stop(true);
    computer.restart_without_database();
    recover_and_admit(&computer);
}

#[test]
fn admitted_but_unuploaded_message_can_be_resent() {
    let _guards = serial();
    let Some(mut computer) = Computer::new(0x73) else {
        return;
    };
    computer.admit(uploaded_end(), LATER).unwrap();
    assert_offsets(
        &computer,
        uploaded_end() + LATER.len() as u64,
        uploaded_end(),
    );
    assert_cloud_records(&computer, &[(0, PREFIX), (PREFIX.len() as u64, SECOND)]);
    computer.stop(true);
    computer.restart_without_database();
    recover_and_admit(&computer);
}

#[test]
fn quiet_chat_is_visible_and_readable_without_admission() {
    let _guards = serial();
    let Some(mut computer) = Computer::new(0x74) else {
        return;
    };
    computer.stop(true);
    computer.restart_without_database();
    let status = computer.door("session.status", json!({})).unwrap();
    assert_eq!(status["place"], "free", "{status}");
    assert_eq!(status["inUse"], false);
    let read = computer
        .door(
            "session.read",
            json!({"fromOffset":0,"limit":uploaded_end()}),
        )
        .unwrap();
    assert_eq!(read["bytes"], hex_bytes(&[PREFIX, SECOND].concat()));
    assert_eq!(read["streamEnd"], uploaded_end());
    assert_eq!(read["endOffset"], uploaded_end());
    assert_offsets(&computer, 0, 0);
    assert!(computer.store().get_lease_state(CHAT).unwrap().is_none());
}

#[test]
fn previous_instance_lease_blocks_writes_only_until_expiry() {
    let _guards = serial();
    let Some(mut computer) = Computer::new(0x75) else {
        return;
    };
    let lease = computer.cloud_status();
    assert_eq!(lease["unexpired"], true);
    let expires = lease["expiryDoMs"].as_u64().unwrap();
    computer.stop(false);

    cloud::SESSION_TEST_NOW_MS.set(Some(expires - LEASE_TTL_MS / 2));
    computer.restart_without_database();
    assert_eq!(computer.cloud_status()["unexpired"], true);
    let status = computer.door("session.status", json!({})).unwrap();
    assert_eq!(status["place"], "free");
    assert_eq!(status["inUse"], true);
    assert_offsets(&computer, 0, 0);
    let response = computer.admit(0, PREFIX).unwrap_err();
    assert_eq!(response["error"], "lease_acquiring", "{response}");
    let mut scheduler = SessionWriterScheduler::default();
    computer
        .state()
        .session_writer_scheduler_tick(&computer.target(), &mut scheduler);
    assert_offsets(&computer, 0, 0);
    assert_eq!(computer.cloud_status()["term"], lease["term"]);
    assert_cloud_records(&computer, &[(0, PREFIX), (PREFIX.len() as u64, SECOND)]);

    cloud::SESSION_TEST_NOW_MS.set(Some(expires + 1_000));
    assert_eq!(computer.cloud_status()["unexpired"], false);
    // Let the scheduler retry on its own deadlines. Acquiring the new term
    // and finishing verification do not have to happen in the same tick.
    for now in [expires + 1_000, expires + 6_000, expires + 36_000] {
        cloud::SESSION_TEST_NOW_MS.set(Some(now));
        computer
            .state()
            .session_writer_scheduler_tick(&computer.target(), &mut scheduler);
        let response = computer.admit(0, PREFIX).unwrap_err();
        if response["error"] == "offset_mismatch" {
            finish_recovered_chat(&computer, response);
            assert!(computer.cloud_status()["term"].as_u64() > lease["term"].as_u64());
            return;
        }
        assert_eq!(response["error"], "lease_acquiring", "{response}");
    }
    panic!(
        "did not resume after expiry: lease {:?}, offsets {}, cloud {}, health {}",
        computer.store().get_lease_state(CHAT).unwrap(),
        computer.offsets(),
        computer.cloud_status(),
        computer.state().health_report().1,
    );
}

#[test]
fn a_restart_after_the_previous_lease_expired_can_recover_on_first_admission() {
    let _guards = serial();
    let Some(mut computer) = Computer::new(0x7b) else {
        return;
    };
    let lease = computer.cloud_status();
    computer.stop(false);
    cloud::SESSION_TEST_NOW_MS.set(Some(lease["expiryDoMs"].as_u64().unwrap() + 1_000));
    computer.restart_without_database();
    assert_eq!(computer.cloud_status()["unexpired"], false);
    recover_and_admit(&computer);
}

fn chat_item() -> engram_core::cut::CutItem {
    engram_core::cut::CutItem {
        session_ref: CHAT,
        stream: "reserved:mc".into(),
        end_offset: uploaded_end(),
        digest: sha2::Sha256::digest([PREFIX, SECOND].concat()).into(),
    }
}

const BOX: [u8; 16] = [3; 16];
const PEER: [u8; 16] = [4; 16];
const CUT: [u8; 16] = [5; 16];

fn hub_call(
    state: &EngramState,
    own_box: [u8; 16],
    method: &str,
    params: &Value,
) -> Result<Value, Value> {
    cut_ops::execute_with_identity(state, "reserved:entorhinal", method, params, || Ok(own_box))
}

fn hub_seal_params() -> Value {
    let mut params = cut_ops::view(BOX, &[chat_item()]);
    params["receiver"] = json!(hex16(&PEER));
    params["cutId"] = json!(hex16(&CUT));
    params
}

#[test]
fn trimmed_module_can_continue_without_replaying_the_prefix() {
    let _guards = serial();
    let Some(mut computer) = Computer::new(0x76) else {
        return;
    };
    computer.stop(true);
    computer.restart_without_database();
    assert_offsets(&computer, 0, 0);
    // The module has no bytes at offset zero. The first record it can send
    // is the new message at its original offset, not relabeled history.
    let first = computer.admit(uploaded_end(), LATER).unwrap_err();
    assert_eq!(first["error"], "lease_acquiring", "{first}");
    computer.writer_tick();
    assert!(
        computer.admit(uploaded_end(), LATER).is_ok(),
        "admission must use the imported end"
    );
    session_idle_settle(computer.state(), &computer.target(), CHAT);
    assert_cloud_records(
        &computer,
        &[
            (0, PREFIX),
            (PREFIX.len() as u64, SECOND),
            (uploaded_end(), LATER),
        ],
    );
}

#[test]
fn quiet_chat_can_be_sealed_and_discarded_without_admission() {
    let _guards = serial();
    let Some(mut computer) = Computer::with_retention(0x77) else {
        return;
    };
    let seal_params = hub_seal_params();
    computer.stop(true);
    computer.restart_without_database();
    let discard = computer.door("session.discard", json!({})).unwrap_err();
    assert_eq!(discard["error"], "lease_acquiring", "{discard}");
    let seal = hub_call(computer.state(), BOX, "cut.seal", &seal_params).unwrap_err();
    assert_eq!(seal["error"], "unavailable", "{seal}");
    assert!(computer.store().session_cut(CUT).unwrap().is_none());
    assert!(computer.cloud_status()["cutId"].is_null());
    computer.writer_tick();
    hub_call(computer.state(), BOX, "cut.seal", &seal_params).unwrap();
    hub_call(computer.state(), BOX, "cut.abort", &seal_params).unwrap();
    assert_eq!(
        computer.door("session.discard", json!({})).unwrap(),
        json!({"floor":uploaded_end()})
    );
    computer.finish_discards(&[CHAT]);
    assert_cloud_records(&computer, &[]);
}

#[test]
fn cloud_only_discard_retries_offline_and_deletes_when_reachable() {
    use engram_worker_harness::proxy::ProxyFault;

    let _guards = serial();
    let Some(mut computer) = Computer::with_retention(0x87) else {
        return;
    };
    computer.stop(true);
    computer.restart_without_database();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let pin = |name| {
        runtime.block_on(session_door::tests::discard_samples::pin_sample(
            computer.running.as_ref().unwrap(),
            "reserved:mc",
            name,
            "session.discard",
            json!({"sessionRef":hex16(&CHAT)}),
        ))
    };
    computer
        .proxy
        .set_fault(Some(Box::new(|_| Some(ProxyFault::InternalError))));
    pin("10-cloud-unreachable.json");
    // The same if the sign-in works and only the look at the chat fails.
    computer.proxy.set_fault(Some(Box::new(|request| {
        (!request.path.ends_with("/auth") && !request.path.contains("/sync"))
            .then_some(ProxyFault::InternalError)
    })));
    pin("10-cloud-unreachable.json");
    computer.proxy.set_fault(None);
    assert_cloud_records(&computer, &[(0, PREFIX), (PREFIX.len() as u64, SECOND)]);
    pin("11-cloud-only.json");
    computer.writer_tick();
    pin("12-cloud-only-imported.json");
    computer.finish_discards(&[CHAT]);
    assert_cloud_records(&computer, &[]);
}

#[test]
fn absent_or_empty_container_needs_no_history_import() {
    let _guards = serial();
    let Some(computer) = Computer::new(0x88) else {
        return;
    };
    let empty = [0x19; 16];
    session_fix_acquire(computer.state(), &computer.target(), empty);
    let target = computer.target();
    let ks = computer.state().enrollment().unwrap();
    let snapshot = target.session_status(ks.account_id, empty).unwrap();
    assert!(snapshot["currentObjectId"].is_null());
    for session in [[0x18; 16], empty] {
        let params = json!({"sessionRef":hex16(&session)});
        let call = |method, params: &Value| {
            session_door::execute(computer.state(), "reserved:mc", method, params)
        };
        assert_eq!(
            call("session.discard", &params).unwrap(),
            json!({"floor":0})
        );
        assert_eq!(
            door_admit(computer.state(), session, 14, LATER).unwrap_err(),
            json!({"error":"offset_mismatch","expectedOffset":0})
        );
        let mut seal = hub_seal_params();
        seal["items"][0]["sessionRef"] = json!(hex16(&session));
        assert_eq!(
            hub_call(computer.state(), BOX, "cut.seal", &seal).unwrap_err()["error"],
            "cut_item_unknown"
        );
    }
    assert!(computer
        .store()
        .get_lease_state([0x18; 16])
        .unwrap()
        .is_none());
    assert!(computer
        .state()
        .session_background
        .cloud_history()
        .is_empty());
}

#[test]
fn discard_does_not_take_a_conversation_from_another_computer() {
    use super::container_removal::Rig;

    let _guards = serial();
    let Some(mut rig) = Rig::new(CHAT) else {
        return;
    };
    rig.said(0, PREFIX);
    let before = rig.container().unwrap();
    let mut other = rig.join(0xb7);
    rig.switch(&mut other);
    assert_eq!(rig.status()["place"], "another_computer");
    assert_eq!(rig.door("session.discard", json!({})), json!({"floor":0}));
    rig.tick();
    assert!(rig.lease().is_none());
    assert_eq!(rig.container().unwrap().head, before.head);
    // Restoring this module's data makes the conversation eligible to be
    // continued here once the previous holder is no longer writing.
    rig.restored_from(before.holder_device.0);
    assert_eq!(rig.status()["place"], "free");
    assert_eq!(
        door_admit(&rig.state, CHAT, PREFIX.len() as u64, LATER).unwrap_err()["error"],
        "lease_held_elsewhere"
    );
}

#[test]
fn discard_waits_for_a_previous_instance_before_it_can_import() {
    let _guards = serial();
    let Some(mut computer) = Computer::with_retention(0x8d) else {
        return;
    };
    let lease = computer.cloud_status();
    let expiry = lease["expiryDoMs"].as_u64().unwrap();
    computer.stop(false);
    cloud::SESSION_TEST_NOW_MS.set(Some(expiry - LEASE_TTL_MS / 2));
    computer.restart_without_database();
    assert_eq!(
        computer.door("session.discard", json!({})).unwrap_err()["error"],
        "lease_acquiring"
    );
    let mut scheduler = SessionWriterScheduler::default();
    computer
        .state()
        .session_writer_scheduler_tick(&computer.target(), &mut scheduler);
    assert!(computer
        .state()
        .session_progress_health
        .lock()
        .unwrap()
        .previous_lease_waits
        .contains(&CHAT));
    assert_eq!(computer.cloud_status()["term"], lease["term"]);
    assert_offsets(&computer, 0, 0);
    cloud::SESSION_TEST_NOW_MS.set(Some(expiry + 6_000));
    assert_eq!(
        computer.door("session.discard", json!({})).unwrap_err()["error"],
        "lease_acquiring"
    );
    computer
        .state()
        .session_writer_scheduler_tick(&computer.target(), &mut scheduler);
    assert_eq!(
        computer.door("session.discard", json!({})).unwrap(),
        json!({"floor":uploaded_end()})
    );
    computer.finish_discards(&[CHAT]);
    assert_cloud_records(&computer, &[]);
}

#[test]
fn cloud_only_discard_preserves_the_other_modules_stream() {
    let _guards = serial();
    let Some(mut computer) = Computer::with_retention(0x89) else {
        return;
    };
    let params = json!({"sessionRef":hex16(&CHAT),"fromOffset":0,"bytes":hex_bytes(LATER)});
    session_door::execute(computer.state(), "reserved:peer", "session.admit", &params).unwrap();
    session_idle_settle(computer.state(), &computer.target(), CHAT);
    computer.stop(true);
    computer.restart_without_database();
    let waiting = session_door::execute(
        computer.state(),
        "reserved:entorhinal",
        "cut.discard_waiting",
        &json!({"sessionRef":hex16(&CHAT),"module":"mc"}),
    )
    .unwrap_err();
    assert_eq!(waiting["error"], "not_waiting");
    let discard =
        |module| session_door::execute(computer.state(), module, "session.discard", &params);
    assert_eq!(
        discard("reserved:absent").unwrap_err()["error"],
        "lease_acquiring"
    );
    assert_eq!(
        discard("reserved:mc").unwrap_err()["error"],
        "lease_acquiring"
    );
    computer.writer_tick();
    assert_eq!(discard("reserved:absent").unwrap(), json!({"floor":0}));
    assert_eq!(
        discard("reserved:mc").unwrap(),
        json!({"floor":uploaded_end()})
    );
    computer.finish_discards(&[CHAT]);
    let read = computer.state().session_read(&computer.params).unwrap();
    assert_eq!(
        read["records"],
        json!([{"stream":"reserved:peer","offset":0,"walBytes":hex_bytes(LATER)}])
    );
}

#[test]
fn quiet_move_can_seal_without_waiting_for_a_held_download() {
    use super::later_enrollment::{record_hub_source_published, take_verified_hub_stream};
    use std::sync::mpsc;

    let _guards = serial();
    let Some(mut computer) = Computer::new(0x8a) else {
        return;
    };
    let seal_params = hub_seal_params();
    computer.stop(true);
    computer.restart_without_database();
    let (blocked, download) = mpsc::channel();
    let (release, resume) = mpsc::channel::<()>();
    let mut resume = Some(resume);
    computer.proxy.hold_responses(Box::new(move |request| {
        if request.method != "GET" || !request.path.starts_with("/o/") {
            return None;
        }
        let resume = resume.take()?;
        let blocked = blocked.clone();
        Some(Box::new(move || {
            blocked.send(()).unwrap();
            let _ = resume.recv_timeout(Duration::from_secs(30));
        }))
    }));
    let seal = || hub_call(computer.state(), BOX, "cut.seal", &seal_params);
    assert_eq!(seal().unwrap_err()["error"], "unavailable");
    computer.detached_tick(&mut SessionWriterScheduler::default());
    download.recv_timeout(Duration::from_secs(10)).unwrap();
    assert_offsets(&computer, 0, 0);
    let retry = std::thread::scope(|scope| {
        let (send, receive) = mpsc::channel();
        let seal = &seal;
        scope.spawn(move || send.send(seal()).unwrap());
        let reply = receive.recv_timeout(Duration::from_secs(2));
        drop(release);
        reply
    });
    assert_eq!(
        retry.expect("seal waited for the download").unwrap_err()["error"],
        "unavailable"
    );
    computer
        .state()
        .session_background
        .verification
        .wait_until_idle();
    assert!(computer.store().session_cut(CUT).unwrap().is_none());
    assert!(computer.cloud_status()["cutId"].is_null());

    seal().unwrap();
    // Model the completed hub transfer at its verified-import boundary.
    record_hub_source_published(computer.store(), CUT, BOX, PEER);
    let (_, receiver) = ceremony_test_state_at(computer.home.join("peer"));
    take_verified_hub_stream(&receiver, CUT, CHAT, &[PREFIX, SECOND], (BOX, PEER));
    let cut = |method| hub_call(computer.state(), BOX, method, &seal_params);
    hub_call(&receiver, PEER, "cut.accept", &seal_params).unwrap();
    assert_eq!(cut("cut.handoff").unwrap()["state"], "in_progress");
    assert!(hub_cut_jobs::test_handoff_pass(computer.state(), computer.store()).unwrap());
    assert!(computer.store().pending_hub_handoffs().unwrap().is_empty());
    cut("cut.release").unwrap();
    assert_eq!(
        computer.door("session.status", json!({})).unwrap()["place"],
        "moved_away"
    );
    let read = session_door::execute(
        &receiver,
        "reserved:mc",
        "session.read",
        &json!({"sessionRef":hex16(&CHAT),"fromOffset":0,"limit":uploaded_end()}),
    )
    .unwrap();
    assert_eq!(read["bytes"], hex_bytes(&[PREFIX, SECOND].concat()));
}

#[test]
fn archive_seal_imports_history_before_creating_a_job() {
    let _guards = serial();
    let Some(mut computer) = Computer::new(0x8b) else {
        return;
    };
    computer.stop(true);
    computer.restart_without_database();
    let mut params = cut_ops::view(BOX, &[chat_item()]);
    params["cutId"] = json!(hex16(&CUT));
    params["archive"] = json!({"label":{"agentId":"chat","name":"Chat","computerName":"Desk","participants":[{"module":"mc","format":"chat/1"}]}});
    let seal = || hub_call(computer.state(), BOX, "cut.seal", &params);
    let mut absent = params.clone();
    let mut extra = absent["items"][0].clone();
    extra["stream"] = json!("reserved:absent");
    absent["items"].as_array_mut().unwrap().push(extra);
    let absent = || hub_call(computer.state(), BOX, "cut.seal", &absent);
    assert_eq!(absent().unwrap_err()["error"], "unavailable");
    assert!(computer.store().session_cut(CUT).unwrap().is_none());
    assert!(computer
        .store()
        .writing_archive_source(CUT)
        .unwrap()
        .is_none());
    computer.writer_tick();
    assert_eq!(absent().unwrap_err()["error"], "cut_item_unknown");
    assert_eq!(seal().unwrap()["archive"]["state"], "writing");
}

#[test]
fn simultaneous_discards_share_the_bounded_verification_queue() {
    use std::sync::{mpsc, Mutex};

    let _guards = serial();
    let Some(mut computer) = Computer::with_retention(0x8c) else {
        return;
    };
    let width = crate::session_runtime::background::RECOVERY_WIDTH;
    let sessions: Vec<_> = (1..=9).map(|id| [id; 16]).collect();
    assert!(sessions.len() > width * 2);
    {
        let target = computer.target();
        for &session in &sessions {
            session_fix_acquire(computer.state(), &target, session);
            session_fix_pub(computer.state(), session, engram_store::LeasePubOk::Ok);
            door_admit(computer.state(), session, 0, PREFIX).unwrap();
            session_idle_settle(computer.state(), &target, session);
        }
    }
    computer.stop(true);
    computer.restart_without_database();
    let discard = |session| {
        session_door::execute(
            computer.state(),
            "reserved:mc",
            "session.discard",
            &json!({"sessionRef":hex16(&session)}),
        )
    };
    std::thread::scope(|scope| {
        for &session in &sessions {
            let discard = &discard;
            scope.spawn(move || {
                assert_eq!(discard(session).unwrap_err()["error"], "lease_acquiring")
            });
        }
    });
    let (started, running) = mpsc::channel();
    let (release, resume) = mpsc::channel::<()>();
    let resume = Mutex::new(resume);
    let mut scheduler = SessionWriterScheduler::default();
    scheduler.before_verification = Some(Arc::new(move || {
        started.send(()).unwrap();
        let _ = resume.lock().unwrap().recv_timeout(Duration::from_secs(30));
    }));
    computer.detached_tick(&mut scheduler);
    for _ in 0..width {
        running.recv_timeout(Duration::from_secs(10)).unwrap();
    }
    let jobs = &computer.state().session_background.verification;
    assert_eq!(jobs.running_count(), width);
    for &session in &sessions {
        assert_eq!(discard(session).unwrap_err()["error"], "lease_acquiring");
        assert!(computer.store().get_lease_state(session).unwrap().is_none());
    }
    assert!(running.try_recv().is_err());
    drop(release);
    jobs.wait_until_idle();
    assert_eq!(running.try_iter().count(), sessions.len() - width);
    for &session in &sessions {
        assert_eq!(discard(session).unwrap(), json!({"floor":PREFIX.len()}));
    }
    computer.finish_discards(&sessions);
    for session in sessions {
        let mut read = computer.params.clone();
        read["sessionRef"] = json!(hex16(&session));
        assert_eq!(
            computer.state().session_read(&read).unwrap()["records"],
            json!([])
        );
    }
}

#[test]
fn unfinished_archive_temp_is_reclaimed_without_its_job() {
    struct Interrupted;
    let _guards = serial();
    let Some(mut computer) = Computer::new(0x78) else {
        return;
    };
    let data = computer.data_dir();
    let paths = crate::archive::cleanup::Paths::new(&data, CUT);
    let mut params = cut_ops::view(BOX, &[chat_item()]);
    params["cutId"] = json!(hex16(&CUT));
    params["archive"] = json!({"label":{"agentId":"chat","name":"Chat","computerName":"Desk","participants":[{"module":"mc","format":"chat/1"}]}});
    let sealed = hub_call(computer.state(), BOX, "cut.seal", &params).unwrap();
    assert_eq!(sealed["archive"]["state"], "writing");
    let interrupted = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        hub_cut_jobs::archive::write_and_observe_temp_for_test(
            computer.state(),
            &data,
            CUT,
            |path| {
                assert_eq!(path, paths.temp);
                assert!(path.metadata().unwrap().len() > 0);
                std::panic::panic_any(Interrupted);
            },
        );
    }));
    assert!(interrupted.unwrap_err().is::<Interrupted>());
    assert!(paths.temp.is_file());
    assert!(!paths.published.exists());
    assert!(computer
        .store()
        .writing_archive_source(CUT)
        .unwrap()
        .is_some());
    assert!(computer.cloud_status()["cutId"].is_null());

    computer.stop(true);
    computer.restart_without_database();
    assert!(!paths.temp.exists());
    assert!(!paths.published.exists());
    assert!(!hub_cut_jobs::archive::cleanup_pending(computer.state()));
    assert_eq!(
        hub_call(computer.state(), BOX, "cut.status", &params).unwrap_err()["error"],
        "not_found"
    );
    assert!(computer.cloud_status()["cutId"].is_null());
    assert_cloud_records(&computer, &[(0, PREFIX), (PREFIX.len() as u64, SECOND)]);
}

#[test]
#[ignore = "Removing the source database loses its pending handoff and move fence."]
fn an_accepted_move_stays_fenced_when_its_source_database_is_replaced() {
    use super::later_enrollment::{sealed_hub_source, take_verified_hub_stream};

    let _guards = serial();
    let Some(mut computer) = Computer::new(0x79) else {
        return;
    };
    let (_, receiver) = ceremony_test_state_at(computer.home.join("peer"));
    let params = json!({"cutId":hex16(&CUT)});
    sealed_hub_source(computer.store(), CUT, &chat_item(), BOX, PEER);
    take_verified_hub_stream(&receiver, CUT, CHAT, &[PREFIX, SECOND], (BOX, PEER));
    assert_eq!(
        hub_call(&receiver, PEER, "cut.accept", &params).unwrap(),
        json!({"lifted":[]})
    );
    let handoff = hub_call(computer.state(), BOX, "cut.handoff", &params).unwrap();
    assert_eq!(handoff["state"], "in_progress", "{handoff}");
    assert_eq!(computer.store().pending_hub_handoffs().unwrap().len(), 1);
    assert!(computer.cloud_status()["cutId"].is_null());

    computer.stop(true);
    computer.restart_without_database();
    let status = computer.door("session.status", json!({})).unwrap();
    let progress = hub_call(computer.state(), BOX, "cut.status", &params);
    let release = hub_call(computer.state(), BOX, "cut.release", &params);
    let remaining = computer.store().pending_hub_handoffs().unwrap().len();
    let recipient = session_door::execute(
        &receiver,
        "reserved:mc",
        "session.read",
        &json!({"sessionRef":hex16(&CHAT),"fromOffset":0,"limit":uploaded_end()}),
    )
    .unwrap();
    assert_eq!(recipient["bytes"], hex_bytes(&[PREFIX, SECOND].concat()));
    assert!(status["place"] == "moved_away" && progress.is_ok() && release.is_ok(), "status {status}; cut status {progress:?}; cut release {release:?}; pending handoffs {remaining}");
}

#[test]
#[ignore = "Restore startup cannot identify a swapped target or parked original without its journal."]
fn interrupted_restore_rolls_back_even_after_the_database_is_replaced() {
    struct Interrupted;
    let _guards = serial();
    let Some(mut computer) = Computer::new(0x7a) else {
        return;
    };
    let target = computer.home.join("restore-target");
    let live = target.join("alpha_tree/data.bin");
    let original = b"local original, not in the backup";
    std::fs::create_dir_all(live.parent().unwrap()).unwrap();
    std::fs::write(&live, original).unwrap();
    let scratch = std::rc::Rc::new(std::cell::RefCell::new(None));
    let seen = scratch.clone();
    restore_runtime::RESTORE_AFTER_ENTRY_SWAP.with(|hook| {
        hook.replace(Some(Box::new(move |_, path| {
            seen.replace(Some(path.to_owned()));
            std::panic::panic_any(Interrupted);
        })));
    });
    let mut request = computer.params.clone();
    request["generation"] = json!(1);
    request["targetRoot"] = json!(target);
    request["paths"] = json!(["alpha/tree"]);
    request["overwrite"] = json!(true);
    let interrupted = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        computer.state().restore_run(&request)
    }));
    restore_runtime::RESTORE_AFTER_ENTRY_SWAP.with(|hook| hook.borrow_mut().take());
    assert!(interrupted
        .expect_err("restore should reach the after-swap hook")
        .is::<Interrupted>());
    let scratch = scratch.take().unwrap();
    let undo = scratch.join("undo/alpha_tree/data.bin");
    assert_eq!(std::fs::read(&live).unwrap(), vec![0x11; 96_000]);
    assert_eq!(std::fs::read(&undo).unwrap(), original);
    assert!(computer
        .store()
        .restore_run_summaries()
        .unwrap()
        .iter()
        .any(|row| row.states.contains("installed")));

    computer.stop(true);
    computer.restart_without_database();
    let restored_original = std::fs::read(&live).unwrap() == original;
    let left_undo = undo.exists();
    let journal = computer.store().restore_run_summaries().unwrap();
    assert!(
        restored_original && !left_undo,
        "rolled back: {restored_original}; parked original remains: {left_undo}; journal rows: {}",
        journal.len()
    );
}
