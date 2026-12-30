use crate::test_support::*;
use crate::*;
use engram_core::cloud::session_lease::LEASE_TTL_MS;
use engram_store::LeaseState;
use engram_worker_harness::{proxy::RecordingProxy, WorkerHarness};
use serde_json::Value;
use sha2::Digest;

const CHAT: [u8; 16] = *b"fresh-db-chat!!!";
const PREFIX: &[u8] = b"first message\n";
const SECOND: &[u8] = b"second message\n";
const LATER: &[u8] = b"third message\n";

struct Computer {
    _worker: WorkerHarness,
    proxy: RecordingProxy,
    home: PathBuf,
    running: Option<EngramState>,
    params: Value,
    published: engram_store::GenerationRow,
    initial_uploads: usize,
}

impl Computer {
    fn new(marker: u8) -> Option<Self> {
        let (worker, home, state, mut params) = fleet_worker_fixture([marker; 16])?;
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
            _worker: worker,
            proxy,
            home,
            running: Some(state),
            params,
            published,
            initial_uploads,
        })
    }

    fn state(&self) -> &EngramState {
        self.running.as_ref().unwrap()
    }

    fn store(&self) -> &engram_store::EngramStore {
        self.state().store.as_ref().unwrap()
    }

    fn target(&self) -> cloud::CloudTarget {
        worker_target(self.state())
    }

    fn cloud_status(&self) -> Value {
        let account = self.state().enrollment().unwrap().account_id;
        self.target().session_status(account, CHAT).unwrap()
    }

    fn data_dir(&self) -> PathBuf {
        self.home.join("engram")
    }

    fn stop(&mut self, release_lease: bool) {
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
        session::device_lease::TEST_INSTANCE_ID.set(Some([2; 16]));
        let (_, state) = ceremony_test_state_at(data);
        state.settings.test_cloud_url(&self.proxy.url());
        assert_eq!(
            state
                .store
                .as_ref()
                .unwrap()
                .newest_published_generation()
                .unwrap(),
            None
        );
        hub_cut_jobs::archive::clean_up_at_startup(
            &state,
            state.store.as_ref().unwrap(),
            &self.data_dir(),
        );
        boot_recovery(&state).unwrap();
        self.running = Some(state);
        assert!(self.store().get_lease_state(CHAT).unwrap().is_none());
    }

    fn door(&self, method: &str, mut params: Value) -> Result<Value, Value> {
        params["sessionRef"] = json!(hex16(&CHAT));
        session_door::execute(self.state(), "reserved:mc", method, &params)
    }

    fn offsets(&self) -> Value {
        self.door("session.offsets", json!({})).unwrap()
    }

    fn admit(&self, from: u64, bytes: &[u8]) -> Result<Value, Value> {
        door_admit(self.state(), CHAT, from, bytes)
    }

    fn writer_tick(&self) {
        self.state()
            .session_writer_scheduler_tick(&self.target(), &mut SessionWriterScheduler::default());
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

fn serial() -> (impl Drop, std::sync::MutexGuard<'static, ()>) {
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

fn uploaded_end() -> u64 {
    (PREFIX.len() + SECOND.len()) as u64
}

fn assert_offsets(computer: &Computer, durable: u64, cloud: u64) {
    assert_eq!(
        computer.offsets(),
        json!({"durableOffset":durable,"cloudOffset":cloud,"cloudBackup":true})
    );
}

fn assert_cloud_records(computer: &Computer, records: &[(u64, &[u8])]) {
    let expected: Vec<_> = records.iter().map(|(offset, bytes)| json!({"stream":"reserved:mc","offset":offset,"walBytes":hex_bytes(bytes)})).collect();
    let read = computer.state().session_read(&computer.params).unwrap();
    assert_eq!(read["records"], json!(expected));
}

fn recover_and_admit(computer: &Computer) {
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
#[ignore = "The offset mismatch path does not hydrate a cloud-only stream for a module that trimmed its own prefix."]
fn trimmed_module_can_continue_without_replaying_the_prefix() {
    let _guards = serial();
    let Some(mut computer) = Computer::new(0x76) else {
        return;
    };
    computer.stop(true);
    computer.restart_without_database();
    let reported = computer.offsets();
    // The module has no bytes at offset zero. The first record it can send
    // is the new message at its original offset, not relabeled history.
    let first = computer.admit(uploaded_end(), LATER);
    computer.writer_tick();
    let retry = if first.is_ok() {
        first.clone()
    } else {
        computer.admit(uploaded_end(), LATER)
    };
    assert!(
        retry.is_ok(),
        "offsets {reported}; first admission {first:?}; retry {retry:?}"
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
#[ignore = "A quiet cloud-only chat has no local index for a hub move or end offset for discard."]
fn quiet_chat_can_be_sealed_and_discarded_without_admission() {
    let _guards = serial();
    let Some(mut computer) = Computer::new(0x77) else {
        return;
    };
    let seal_params = hub_seal_params();
    computer.stop(true);
    computer.restart_without_database();
    let seal = hub_call(computer.state(), BOX, "cut.seal", &seal_params);
    if seal.is_ok() {
        hub_call(computer.state(), BOX, "cut.abort", &seal_params).unwrap();
    }
    let discard = computer.door("session.discard", json!({}));
    computer.writer_tick();
    let read = computer.door(
        "session.read",
        json!({"fromOffset":0,"limit":uploaded_end()}),
    );
    assert!(
        seal.is_ok()
            && discard.as_ref().is_ok_and(|d| d["floor"] == uploaded_end())
            && read.is_err(),
        "seal {seal:?}; discard {discard:?}; read after discard {read:?}"
    );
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
