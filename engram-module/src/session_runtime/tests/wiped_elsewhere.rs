//! The cloud is wiped, by another computer of the account or by this one, while
//! this one keeps uploading conversations.

use crate::test_support::*;
use crate::*;
use engram_worker_harness::{
    proxy::{ProxyFault, RecordingProxy},
    V2Credential, WorkerHarness,
};
use serde_json::Value;
use sha2::{Digest, Sha256};

const OLD: [u8; 16] = [0xa1; 16];
const LATER: [u8; 16] = [0xa2; 16];

struct Computers {
    worker: WorkerHarness,
    home: PathBuf,
    /// This computer.
    state: Arc<EngramState>,
    target: cloud::CloudTarget,
    params: Value,
    other_home: PathBuf,
    /// The computer that wipes the cloud.
    other: EngramState,
}

impl Computers {
    /// This computer has uploaded the conversation `OLD`: "old" and "kept".
    fn new(marker: u8) -> Option<Self> {
        fleet_worker_fixture([marker; 16]).map(Self::on)
    }

    fn on(fixture: UploadRetryFixture) -> Self {
        let (worker, home, state, params) = fixture;
        write_fleet_module(&home, "mod-a", "mod-a/tree", 1);
        let target = cloud::CloudTarget::new(
            worker.base_url(),
            params["accountJwt"].as_str().unwrap().into(),
            None,
        );
        let (other_home, other) = ceremony_test_state();
        let keys = crate::fold_scale_worker::second_device(&worker, &state);
        other
            .keystore
            .as_ref()
            .unwrap()
            .write_legacy_for_test(&keys);
        let computers = Self {
            worker,
            home,
            state: Arc::new(state),
            target,
            params,
            other_home,
            other,
        };
        computers.start(OLD);
        computers.say(OLD, 0, b"old");
        computers.say(OLD, 3, b"kept");
        computers.upload(OLD).unwrap();
        assert_eq!(computers.offsets(OLD), (7, 7));
        computers
    }

    fn store(&self) -> &engram_store::EngramStore {
        self.state.store.as_ref().unwrap()
    }

    fn start(&self, session: [u8; 16]) {
        session_fix_acquire(&self.state, &self.target, session);
        session_fix_pub(&self.state, session, engram_store::LeasePubOk::Ok);
    }

    fn say(&self, session: [u8; 16], from: u64, bytes: &[u8]) {
        door_admit(&self.state, session, from, bytes).unwrap();
    }

    fn upload(&self, session: [u8; 16]) -> Result<(), (String, String)> {
        let ks = self.state.enrollment().unwrap();
        self.state
            .drive_session_writer(&self.target, &ks, session, true)
            .map(drop)
    }

    /// The end of a conversation on this computer, and how much of it this
    /// computer reports as stored in the cloud.
    fn offsets(&self, session: [u8; 16]) -> (u64, u64) {
        let reply = session_door::execute(
            &self.state,
            "reserved:mc",
            "session.offsets",
            &json!({"sessionRef": hex16(&session)}),
        )
        .unwrap();
        (
            reply["durableOffset"].as_u64().unwrap(),
            reply["cloudOffset"].as_u64().unwrap(),
        )
    }

    /// The newest record of a conversation that the cloud holds, and the id of
    /// the head that names it.
    fn in_cloud(&self, session: [u8; 16]) -> Option<(u64, [u8; 16])> {
        let ks = self.state.enrollment().unwrap();
        self.target.ensure_worker_token(&ks).unwrap();
        read_current_session_token(&self.target, &ks, session, ObjectReadCaller::Other)
            .unwrap()
            .map(|(blob, token)| (token.body.last_seq, blob.object_id))
    }

    /// What runs at start-up and once a day.
    fn daily_check(&self) {
        // The harness has no vault, so the recovery key part of the check
        // can fail. It comes after the signed history was read.
        let _ = enrollment::recovery_renewal::check_enrollment(&self.state);
    }

    fn tick(&self) {
        self.state
            .session_writer_scheduler_tick(&self.target, &mut SessionWriterScheduler::default());
    }

    /// A restarted process asks the cloud for a new device lease.
    fn forget_lease(&self) {
        let ks = self.state.enrollment().unwrap();
        session::device_lease::forget_account(ks.account_id, ks.device_pseudonym);
    }

    fn wipe_waiting(&self) -> bool {
        self.state.keystore.as_ref().unwrap().cloud_wipe_waiting()
    }

    /// Leave this computer as a build did that took no notice of wipes.
    fn forget_wipes(&self) {
        let kf = self.state.keystore.as_ref().unwrap();
        let mut ks = kf.load().unwrap().unwrap();
        ks.unknown.remove("cloud_wipe");
        kf.write_legacy_for_test(&ks);
        kf.load().unwrap();
        assert!(!self.wipe_waiting());
    }

    /// Start the daemon and read the signed history, then let the background
    /// work run a few rounds. No wipe may wait, and the conversation must look
    /// stored all the time. Returns how often the cloud was asked about a
    /// conversation: every start does that, to get the leases back.
    fn restart_unnoticed(&self, offsets: (u64, u64)) -> usize {
        backup_wipe::settle_adopted_wipe(&self.state);
        assert_eq!(self.offsets(OLD), offsets, "after the start");
        self.daily_check();
        assert!(!self.wipe_waiting());
        assert_eq!(self.offsets(OLD), offsets, "after reading the history");
        let proxy = RecordingProxy::start(self.worker.base_url()).unwrap();
        let target = cloud::CloudTarget::new(proxy.url(), self.target.jwt.clone(), None);
        for _ in 0..3 {
            self.state
                .session_writer_scheduler_tick(&target, &mut SessionWriterScheduler::default());
            assert_eq!(self.offsets(OLD), offsets, "after a round");
        }
        proxy
            .take_requests()
            .iter()
            .filter_map(|request| request.json_body.as_ref())
            .filter(|body| body["operation"] == "v3.container_read")
            .count()
    }

    /// One round of a build that took no notice of wipes, nor of a session whose
    /// head was missing in the cloud.
    fn older_build_round(&self) {
        use std::sync::atomic::Ordering::Relaxed;
        super::super::lease::KEEP_RECORDS_OF_MISSING_HEADS.store(true, Relaxed);
        self.forget_wipes();
        self.tick();
        let _ = self.upload(OLD);
        super::super::lease::KEEP_RECORDS_OF_MISSING_HEADS.store(false, Relaxed);
    }

    /// Let the background work run until the cloud holds `last_seq`.
    fn tick_until(&self, session: [u8; 16], last_seq: u64) {
        for _ in 0..20 {
            self.tick();
            // The writer leaves time between two uploads of a conversation.
            std::thread::sleep(std::time::Duration::from_millis(300));
            if self
                .in_cloud(session)
                .is_some_and(|(seq, _)| seq == last_seq)
            {
                return;
            }
        }
        panic!(
            "not stored again: cloud {:?}, offsets {:?}",
            self.in_cloud(session),
            self.offsets(session)
        );
    }

    /// Sign the wipe on the other computer. Returns when the cloud reopens if
    /// it still waits for uploads that were allowed before the wipe.
    fn start_wipe(&self) -> Option<u64> {
        self.start_wipe_on(&self.other)
    }

    fn start_wipe_on(&self, computer: &EngramState) -> Option<u64> {
        let mut params = self.params.clone();
        params["fresh"] = json!(true);
        let reply = dispatch_management_op(computer, BACKUP_WIPE_OP, &params).unwrap();
        (reply["complete"] != true).then(|| reply["readyAtMs"].as_u64().unwrap())
    }

    fn finish_wipe(&self, deadline: u64) {
        self.finish_wipe_on(&self.other, deadline);
    }

    fn finish_wipe_on(&self, computer: &EngramState, deadline: u64) {
        self.reopen_cloud(deadline);
        self.complete_wipe_on(computer);
    }

    /// Start the wipe again once the cloud is open.
    fn complete_wipe_on(&self, computer: &EngramState) {
        let reply = dispatch_management_op(computer, BACKUP_WIPE_OP, &self.params).unwrap();
        assert_eq!(reply["complete"], true, "{reply}");
    }

    /// Let the time pass that the cloud waits for earlier uploads.
    fn reopen_cloud(&self, deadline: u64) {
        let account = self.state.enrollment().unwrap().account_id;
        let client = self.worker.client_for_account(account).unwrap();
        assert!((0..16).any(|_| {
            let reply = client
                .post_v2_with_header(
                    account,
                    "test-v3?quiet_wipe=1",
                    &json!({"operation": "wipe_fixture", "data": {"action": "drain"}}),
                    V2Credential::AccountJwt,
                    "x-engram-test-now-ms",
                    &deadline.to_string(),
                )
                .unwrap();
            assert_eq!(reply.status, 200, "{}", reply.text());
            reply.json().unwrap()["drained"] == true
        }));
    }

    /// Several nights on which a backup is due.
    fn nights(&self) {
        let runtime = tokio::runtime::Runtime::new().unwrap();
        for _ in 0..=CAPTURE_FAILURE_CEILING {
            let params = self.params.clone();
            runtime.block_on(capture_scheduler_tick(
                Arc::clone(&self.state),
                &due_capture_inputs(),
                move |_| params,
            ));
        }
    }

    /// Check that nobody is told of a copied computer, and that waiting for the
    /// wipe counts neither as a failure nor as a backup.
    fn waits_for_the_wipe(&self, code: &str) -> Value {
        let attempt = self.store().capture_attempt().unwrap().unwrap();
        assert_eq!(attempt.outcome_code.as_deref(), Some(code), "{attempt:?}");
        assert_eq!(attempt.consecutive_failures, 0);
        let (_, detail, metrics) = self.state.health_report();
        assert!(!detail.contains("Another computer"), "{detail}");
        assert_eq!(metrics["captureHalted"], false, "{metrics}");
        self.state.backup_overview(&self.params).unwrap()
    }

    fn wipe(&self) {
        if let Some(deadline) = self.start_wipe() {
            self.finish_wipe(deadline);
        }
    }

    fn back_up(&self) {
        let done = self.state.backup_run_management(&self.params).unwrap();
        assert_eq!(done["published"], true, "{done}");
        assert!(self.newest_backup_note().exists());
    }

    /// The note from which the next start would bring a wiped backup back.
    fn newest_backup_note(&self) -> PathBuf {
        let data_dir = self.state.keystore.as_ref().unwrap().data_dir();
        data_dir.join(crate::publication::newest_backup::FILE)
    }

    fn close(self) {
        release_store_device_leases(&self.state);
        release_store_device_leases(&self.other);
        drop(self.state);
        drop(self.other);
        std::fs::remove_dir_all(self.home).unwrap();
        std::fs::remove_dir_all(self.other_home).unwrap();
    }
}

/// The time that a sentence names, for a cloud that opens again at `deadline`.
fn time_left(deadline: u64) -> String {
    crate::health::time_left_short(deadline.saturating_sub(backup_app::now_ms()))
}

fn serial() -> std::sync::MutexGuard<'static, ()> {
    SESSION_FIX_TESTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

#[test]
fn a_computer_without_a_backup_uploads_its_conversations_again_after_each_wipe_real_worker() {
    let _kdf = kdf();
    let _serial = serial();
    let Some(this) = Computers::new(0xb1) else {
        return;
    };
    let deadline = this.start_wipe().expect("this computer just uploaded");
    this.daily_check();
    assert_eq!(this.offsets(OLD), (7, 0), "the cloud is being emptied");
    this.tick();
    assert_eq!(this.offsets(OLD), (7, 0), "the cloud isn't open again yet");
    this.finish_wipe(deadline);
    // A second wipe before this computer has dealt with the first.
    this.wipe();
    this.tick_until(OLD, 2);
    assert_eq!(this.offsets(OLD), (7, 7));

    this.say(OLD, 7, b"new");
    this.upload(OLD).unwrap();
    assert_eq!(this.in_cloud(OLD).unwrap().0, 3);
    assert_eq!(this.offsets(OLD), (10, 10));

    // And one after it.
    this.wipe();
    this.daily_check();
    assert_eq!(this.offsets(OLD), (10, 0));
    this.tick_until(OLD, 3);
    assert_eq!(this.offsets(OLD), (10, 10));
    assert!(this
        .store()
        .newest_published_generation()
        .unwrap()
        .is_none());
    this.close();
}

/// The payload of a long conversation's older part is only in the cloud, so any
/// wipe loses it. What is left is uploaded again, and that copy must not make
/// the conversation look complete.
#[test]
fn a_long_conversation_is_not_sealed_after_a_wipe_here_or_elsewhere_real_worker() {
    const LONG: [u8; 16] = [0xa3; 16];
    const SIZE: usize = 900_000;
    let _kdf = kdf();
    let _serial = serial();
    for (marker, wiped_here) in [(0xb8, true), (0xb9, false)] {
        // A copy that starts above zero needs the cloud plane that production
        // runs, not the harness's older default.
        let bindings = engram_worker_harness::HarnessBindings {
            cloud_plane_version: 3,
            ..Default::default()
        };
        let Some(this) =
            fleet_worker_fixture_with_bindings([marker; 16], bindings).map(Computers::on)
        else {
            return;
        };
        this.start(LONG);
        let mut bytes = Vec::new();
        for seed in 1..=4 {
            let payload = vec![seed; SIZE];
            this.store()
                .append_session_record(
                    LONG,
                    "reserved:mc",
                    Some(bytes.len() as u64),
                    SIZE as u64,
                    |offset| {
                        engram_core::session_index::encode_record_frame(
                            "reserved:mc",
                            offset,
                            &payload,
                        )
                        .map_err(|error| error.to_string())
                    },
                )
                .unwrap();
            bytes.extend(payload);
        }
        this.upload(LONG).unwrap();
        let held = this.store().session_wal_held_range(LONG).unwrap();
        assert_eq!(held, Some((4, 4)), "the older part is only in the cloud");

        let wiping = if wiped_here { &this.state } else { &this.other };
        if let Some(deadline) = this.start_wipe_on(wiping) {
            this.finish_wipe_on(wiping, deadline);
        }
        this.daily_check();
        let item = engram_core::cut::CutItem {
            session_ref: LONG,
            stream: "reserved:mc".into(),
            end_offset: bytes.len() as u64,
            digest: Sha256::digest(&bytes).into(),
        };
        let refusal = |archive: [u8; 16]| {
            let mut request = cut_ops::view([0; 16], std::slice::from_ref(&item));
            request["cutId"] = json!(hex16(&archive));
            request["archive"] = json!({"label": {"agentId": "agent-1", "name": "Casey",
                "computerName": "Desk", "participants": []}});
            session_door::execute(&this.state, "reserved:entorhinal", "cut.seal", &request)
                .unwrap_err()["error"]
                .take()
        };
        if wiped_here {
            assert_eq!(refusal([0xc1; 16]), "cut_history_lost");
        }
        // The rest is stored again, and the refusal stays.
        this.tick_until(LONG, 4);
        assert_eq!(this.offsets(LONG), (item.end_offset, item.end_offset));
        assert_eq!(
            refusal([0xc2; 16]),
            "cut_history_lost",
            "wiped here: {wiped_here}"
        );
        this.close();
    }
}

#[test]
fn a_wipe_clears_no_backup_and_no_conversation_uploaded_after_it_real_worker() {
    let _kdf = kdf();
    let _serial = serial();
    let Some(this) = Computers::new(0xb2) else {
        return;
    };
    this.wipe();
    // The first nightly backup and a new conversation reach the emptied cloud
    // before this computer deals with the wipe.
    this.back_up();
    let backup = this.store().newest_published_generation().unwrap().unwrap();
    this.forget_lease();
    this.start(LATER);
    this.say(LATER, 0, b"later");
    this.upload(LATER).unwrap();
    let later = this.in_cloud(LATER).unwrap();
    assert_eq!(this.in_cloud(OLD), None);

    this.tick_until(OLD, 2);
    assert_eq!(this.offsets(OLD), (7, 7));
    this.say(OLD, 7, b"new");
    this.upload(OLD).unwrap();
    assert_eq!(this.in_cloud(OLD).unwrap().0, 3);
    assert_eq!(this.offsets(OLD), (10, 10));

    assert_eq!(this.in_cloud(LATER), Some(later), "uploaded once");
    assert_eq!(this.offsets(LATER), (5, 5));
    let kept = this.store().newest_published_generation().unwrap().unwrap();
    assert_eq!(kept.manifest_object_id, backup.manifest_object_id);
    let ks = this.state.enrollment().unwrap();
    assert_eq!(
        this.target
            .read_publish_head(&ks.account_id, &ks.device_pseudonym)
            .unwrap(),
        (Some(backup.manifest_object_id), Some(backup.commit_hash))
    );
    this.back_up();
    this.close();
}

/// The wipe is noticed during a pause, too. What it deleted uploads again when
/// the pause is over, like everything else that waits.
#[test]
fn a_computer_with_paused_backups_uploads_its_conversations_again_after_the_pause_real_worker() {
    let _kdf = kdf();
    let _serial = serial();
    let Some(this) = Computers::new(0xb3) else {
        return;
    };
    this.back_up();
    let account = this.state.enrollment().unwrap().account_id;
    this.store()
        .with_backup_app_write(account, |write| {
            write.put_pause(engram_store::BackupPause {
                started_at_ms: 1,
                until_at_ms: None,
            })
        })
        .unwrap();
    this.wipe();
    this.daily_check();
    assert_eq!(this.offsets(OLD), (7, 0));
    for _ in 0..5 {
        this.tick();
    }
    assert!(!this.wipe_waiting(), "a pause doesn't hold up the cleanup");
    assert_eq!(this.offsets(OLD), (7, 0));
    assert_eq!(this.in_cloud(OLD), None);
    assert!(this
        .store()
        .newest_published_generation()
        .unwrap()
        .is_none());
    assert!(!this.newest_backup_note().exists());
    assert!(this.store().backup_pause(account, 2).unwrap().is_some());

    this.store()
        .with_backup_app_write(account, |write| write.clear_pause())
        .unwrap();
    this.tick_until(OLD, 2);
    assert_eq!(this.offsets(OLD), (7, 7));
    this.close();
}

/// Older builds passed such a wipe without noticing it and then failed every
/// further upload of the conversation.
#[test]
fn a_conversation_an_older_build_left_stuck_after_a_wipe_uploads_again_real_worker() {
    let _kdf = kdf();
    let _serial = serial();
    let Some(this) = Computers::new(0xb4) else {
        return;
    };
    this.wipe();
    this.say(OLD, 7, b"new");
    for _ in 0..20 {
        this.older_build_round();
        std::thread::sleep(std::time::Duration::from_millis(300));
        if this.in_cloud(OLD).is_some() {
            break;
        }
    }
    assert_eq!(this.in_cloud(OLD).unwrap().0, 3);
    this.say(OLD, 10, b"more");
    this.older_build_round();
    this.older_build_round();
    assert_eq!(this.in_cloud(OLD).unwrap().0, 3, "stuck");
    assert_eq!(this.store().writer_uploaded_through(OLD).unwrap(), Some(2));

    this.daily_check();
    assert_eq!(this.offsets(OLD), (14, 0));
    this.tick_until(OLD, 4);
    assert_eq!(this.offsets(OLD), (14, 14));
    this.say(OLD, 14, b"last");
    this.upload(OLD).unwrap();
    assert_eq!(this.in_cloud(OLD).unwrap().0, 5);
    assert_eq!(this.offsets(OLD), (18, 18));
    this.close();
}

#[test]
fn an_upgrade_does_not_check_a_wipe_that_an_older_build_adopted_real_worker() {
    let _kdf = kdf();
    let _serial = serial();
    let Some(this) = Computers::new(0xb5) else {
        return;
    };
    this.back_up();
    this.wipe();
    this.daily_check();
    this.tick_until(OLD, 2);
    // Adopting the wipe clears the same records and leaves the same journal in
    // every build. Only the note in the keystore is new.
    this.forget_wipes();
    let upgrade = this.restart_unnoticed((7, 7));
    let ordinary = this.restart_unnoticed((7, 7));
    assert_eq!(upgrade, ordinary, "container reads");

    // The journal says nothing about a newer wipe.
    this.wipe();
    this.forget_wipes();
    backup_wipe::settle_adopted_wipe(&this.state);
    this.daily_check();
    assert_eq!(this.offsets(OLD), (7, 0));
    this.tick_until(OLD, 2);
    assert_eq!(this.offsets(OLD), (7, 7));
    this.close();
}

/// Such a wipe can have finished without clearing anything, because a backup
/// had already reached the emptied cloud.
#[test]
fn a_wipe_run_here_that_kept_its_records_is_checked_once_real_worker() {
    let _kdf = kdf();
    let _serial = serial();
    let Some(this) = Computers::new(0xb6) else {
        return;
    };
    this.wipe();
    this.back_up();
    let account = this.state.enrollment().unwrap().account_id;
    let mut journal = this
        .other
        .store
        .as_ref()
        .unwrap()
        .backup_wipe_journal()
        .unwrap()
        .unwrap();
    this.store()
        .prepare_backup_wipe(account, &journal.record_wire, true)
        .unwrap();
    journal.phase = "prepared".into();
    this.store().advance_backup_wipe(&journal, None).unwrap();
    let done = dispatch_management_op(&this.state, BACKUP_WIPE_OP, &this.params).unwrap();
    assert_eq!(done["complete"], true, "{done}");
    assert!(this
        .store()
        .newest_published_generation()
        .unwrap()
        .is_some());
    assert!(this.newest_backup_note().exists(), "it was uploaded later");
    assert_eq!(this.in_cloud(OLD), None);
    assert_eq!(
        this.offsets(OLD),
        (7, 0),
        "this build knows that it kept them"
    );

    // An older build left the same journal and said that all was stored.
    this.forget_wipes();
    assert_eq!(this.offsets(OLD), (7, 7));
    backup_wipe::settle_adopted_wipe(&this.state);
    this.daily_check();
    assert_eq!(this.offsets(OLD), (7, 0));
    this.tick_until(OLD, 2);
    assert_eq!(this.offsets(OLD), (7, 7));
    this.restart_unnoticed((7, 7));
    this.close();
}

#[test]
fn a_wipe_run_here_that_cleared_its_records_is_not_checked_real_worker() {
    let _kdf = kdf();
    let _serial = serial();
    let Some(this) = Computers::new(0xb7) else {
        return;
    };
    this.back_up();
    let deadline = this
        .start_wipe_on(&this.state)
        .expect("this computer just uploaded");
    this.finish_wipe_on(&this.state, deadline);
    assert!(!this.newest_backup_note().exists());
    assert!(!this.wipe_waiting());
    assert_eq!(this.offsets(OLD), (7, 0), "not uploaded again yet");
    this.tick_until(OLD, 2);
    this.restart_unnoticed((7, 7));
    this.close();
}

/// The wipe removed this computer's head, and the cloud stays closed for up to
/// two days. That is neither a failure nor a sign of a copied computer.
#[test]
fn nightly_backups_wait_while_a_wipe_is_finishing_real_worker() {
    let _kdf = kdf();
    let _serial = serial();
    let Some(this) = Computers::new(0xb8) else {
        return;
    };
    this.back_up();
    let deadline = this
        .start_wipe()
        .expect("the uploads just now keep the cloud closed");
    this.nights();
    let shown = this.waits_for_the_wipe(engram_store::BACKUP_WIPE_DRAINING_PUBLISH_CODE);
    assert_eq!(shown["state"], "behind", "{shown}");
    assert_eq!(
        shown["code"],
        engram_store::BACKUP_WIPE_DRAINING_PUBLISH_CODE
    );
    assert_eq!(
        shown["sentence"],
        format!(
            "Cloud backup paused: a backup wipe is finishing; backups resume in {}",
            time_left(deadline)
        )
    );
    assert!(shown.get("lastBackupAt").is_none(), "{shown}");
    assert!(
        shown["nextBackupAt"].as_u64().unwrap() >= deadline,
        "{shown}"
    );
    let history = this.state.backup_history(&json!({})).unwrap();
    let items = history["items"].as_array().unwrap();
    assert_eq!(items.len(), 2, "one row for all nights: {history}");
    assert_eq!(items[0]["outcome"], "skipped");
    assert_eq!(
        items[0]["reason"],
        "Cloud backup paused: a backup wipe is finishing"
    );

    // The daily check finds nothing left of the backup, and that is no damage.
    let check = this
        .state
        .scheduled_verify_tick(&this.params, backup_app::now_ms() / 1000, true)
        .unwrap();
    assert_eq!(
        check.outcome,
        engram_store::ScheduledVerifyOutcome::Skipped,
        "{check:?}"
    );
    let noted = this.store().publication_replan_exclusions().unwrap();
    assert!(noted.is_empty(), "{noted:?}");

    this.finish_wipe(deadline);
    this.back_up();
    let shown = this.state.backup_overview(&this.params).unwrap();
    assert_eq!(shown["state"], "up_to_date", "{shown}");
    this.close();
}

/// The computer that started the wipe has to finish it, and its page says so.
#[test]
fn backups_wait_until_a_wipe_started_here_is_finished_real_worker() {
    let _kdf = kdf();
    let _serial = serial();
    let Some(this) = Computers::new(0xb9) else {
        return;
    };
    this.back_up();
    let deadline = this
        .start_wipe_on(&this.state)
        .expect("the uploads just now keep the cloud closed");
    // Before any backup was due.
    let shown = this.state.backup_overview(&this.params).unwrap();
    assert_eq!(
        shown["code"],
        engram_store::BACKUP_WIPE_DRAINING_PUBLISH_CODE
    );
    this.reopen_cloud(deadline);
    this.nights();
    let shown = this.waits_for_the_wipe(engram_store::BACKUP_WIPE_PENDING_PUBLISH_CODE);
    assert_eq!(shown["state"], "failing", "{shown}");
    assert_eq!(
        shown["sentence"],
        "Cloud backup paused: a backup wipe didn't finish. Start the wipe again to complete it"
    );

    this.complete_wipe_on(&this.state);
    this.back_up();
    this.close();
}

/// The wipe takes the other computer's backup along. An entry of its own, which the
/// page offers a copied computer, would be the wrong way out then.
#[test]
fn a_wipe_ends_the_state_of_a_copied_computer_real_worker() {
    use crate::enrollment::replace::FellOut;
    let _kdf = kdf();
    let _serial = serial();
    for (marker, started_here) in [(0xc5, true), (0xc6, false)] {
        let Some(this) = Computers::new(marker) else {
            return;
        };
        this.back_up();
        // A backup was refused, and so was an upload.
        let refused = engram_store::COPIED_COMPUTER_CODE;
        this.store()
            .record_capture_attempt_with_cost(
                Some(refused),
                None,
                None,
                None,
                engram_store::CaptureCaller::Scheduler,
            )
            .unwrap();
        let upload = Err((refused.to_owned(), String::new()));
        this.state.record_publish_outcome(1, &upload, None);
        this.state.refresh_health_cache();
        assert_eq!(this.state.fell_out(), Some(FellOut::Copied));

        let wiping = if started_here {
            &*this.state
        } else {
            &this.other
        };
        let deadline = this
            .start_wipe_on(wiping)
            .expect("the uploads just now keep the cloud closed");
        this.reopen_cloud(deadline);
        if started_here {
            this.nights();
            let shown = this.waits_for_the_wipe(engram_store::BACKUP_WIPE_PENDING_PUBLISH_CODE);
            assert_eq!(
                shown["sentence"],
                "Cloud backup paused: a backup wipe didn't finish. Start the wipe again to \
                 complete it"
            );
            assert_eq!(this.state.fell_out(), None);
            this.complete_wipe_on(&this.state);
        } else {
            this.complete_wipe_on(&this.other);
            let ks = this.state.enrollment().unwrap();
            ensure_worker_token_resyncing(&this.target, &ks, this.state.keystore.as_ref()).unwrap();
            let ks = this.state.enrollment().unwrap();
            let adopted = backup_wipe::adopt_wipe_by_another_device(&this.state, &this.target, &ks);
            assert!(adopted.is_ok_and(|adopted| adopted));
            assert_eq!(this.state.fell_out(), None);
            // An upload that fails for another reason is named again.
            let upload = Err(("cloud_publish_terminal".to_owned(), String::new()));
            this.state.record_publish_outcome(1, &upload, None);
            let (_, _, metrics) = this.state.health_report();
            assert_eq!(
                metrics["lastPublishFailure"]["code"], "publish_cloud_publish_terminal",
                "{metrics}"
            );
        }
        this.back_up();
        this.close();
    }
}

/// Nobody should have to read the cloud's reply to learn why nothing works
/// while the backups are being deleted.
#[test]
fn what_a_person_asks_for_during_a_wipe_is_refused_in_plain_words_real_worker() {
    let _kdf = kdf();
    let _serial = serial();
    let Some(this) = Computers::new(0xba) else {
        return;
    };
    this.back_up();
    let deadline = this
        .start_wipe()
        .expect("the uploads just now keep the cloud closed");
    let target_root = this.home.join("restored");
    let ask = |method: &str, extra: Value| {
        let mut params = this.params.clone();
        let extra = extra.as_object().unwrap().clone();
        params.as_object_mut().unwrap().extend(extra);
        dispatch_management_op(&this.state, method, &params).unwrap_err()
    };
    let device = hex16(&this.state.enrollment().unwrap().device_pseudonym);
    for (method, params) in [
        ("restore.run", json!({"targetRoot": target_root})),
        ("backup.list", json!({})),
        ("backup.verify", json!({"source": "cloud"})),
        (
            "restore.run",
            json!({"targetRoot": target_root, "device": device, "generation": 1}),
        ),
    ] {
        assert_eq!(
            ask(method, params),
            (
                "backup_wipe_in_progress".to_string(),
                format!(
                    "The backups of this account are being deleted, so none can be read. New \
                     backups start in {}.",
                    time_left(deadline)
                )
            ),
            "{method}"
        );
    }
    assert!(!target_root.exists());

    this.finish_wipe(deadline);
    this.close();
}

/// The first backup compares no head, so it can be uploaded before this computer
/// has dealt with the wipe. The next start must not take it for a wiped one.
#[test]
fn a_first_backup_right_after_a_wipe_stays_noted_real_worker() {
    let _kdf = kdf();
    let _serial = serial();
    let Some(this) = Computers::new(0xc7) else {
        return;
    };
    this.wipe();
    this.back_up();
    this.daily_check();
    assert!(this.wipe_waiting(), "nobody has looked at the wipe yet");
    let ks = this.state.enrollment().unwrap();
    this.target.ensure_worker_token(&ks).unwrap();
    let waits =
        backup_wipe::adopt_pending_wipe(&this.state, &this.target, this.store(), &ks).unwrap();
    assert_eq!(waits, None);
    assert!(!this.wipe_waiting());

    this.state.adopt_newest_backup();
    assert!(this.newest_backup_note().exists());
    let newest = this.store().newest_published_generation().unwrap();
    assert_eq!(newest.unwrap().device_seq, 1);
    this.close();
}

/// The first backup is published after this computer asked the cloud for its
/// newest one, and before it read which wipe there was. The backup is newer than
/// the wipe, so its records have to stay.
#[test]
fn a_first_backup_that_finishes_during_the_look_at_a_wipe_keeps_its_records_real_worker() {
    let _kdf = kdf();
    let _serial = serial();
    let Some(this) = Computers::new(0xc9) else {
        return;
    };
    this.wipe();
    this.daily_check();
    assert!(this.wipe_waiting());
    let ks = this.state.enrollment().unwrap();
    this.target.ensure_worker_token(&ks).unwrap();
    let proxy = RecordingProxy::start(this.worker.base_url()).unwrap();
    let looks = cloud::CloudTarget::new(proxy.url(), String::new(), None);
    looks.ensure_worker_token(&ks).unwrap();
    let (state, params) = (Arc::clone(&this.state), this.params.clone());
    let mut first_backup = Some(move || state.backup_run_management(&params).unwrap());
    let (done, published) = std::sync::mpsc::channel();
    proxy.set_fault(Some(Box::new(move |request| {
        if request.path.contains("/chain") {
            if let Some(back_up) = first_backup.take() {
                done.send(back_up()).unwrap();
            }
        }
        None
    })));

    let adopt = || backup_wipe::adopt_pending_wipe(&this.state, &looks, this.store(), &ks).unwrap();
    assert_eq!(adopt(), Some(backup_wipe::WIPE_RECHECK));
    assert_eq!(published.try_recv().unwrap()["published"], true);
    let kept = || {
        assert!(this.newest_backup_note().exists());
        let newest = this.store().newest_published_generation().unwrap();
        assert_eq!(newest.unwrap().device_seq, 1);
    };
    kept();
    // The next look finds the backup in the cloud.
    assert_eq!(adopt(), None);
    assert!(!this.wipe_waiting());
    this.state.adopt_newest_backup();
    kept();
    this.close();
}

/// A computer without a backup in the cloud finds out only at the upload.
#[test]
fn a_first_backup_during_a_wipe_is_refused_in_plain_words_real_worker() {
    let _kdf = kdf();
    let _serial = serial();
    let Some(this) = Computers::new(0xbb) else {
        return;
    };
    let deadline = this
        .start_wipe()
        .expect("the upload just now keeps the cloud closed");
    // Only minutes are left, and one can pass during the call.
    let before = time_left(deadline);
    let (code, sentence) = this.state.backup_run_management(&this.params).unwrap_err();
    assert_eq!(code, engram_store::BACKUP_WIPE_DRAINING_PUBLISH_CODE);
    assert!(
        [before, time_left(deadline)].iter().any(|left| sentence
            == format!(
                "Cloud backup paused: a backup wipe is finishing; backups resume in {left}"
            )),
        "{sentence}"
    );
    this.close();
}

/// This computer has a backup that is newer than a deletion for lack of credit
/// at the time 2000, which no computer of the account has noted.
fn after_a_credit_deletion(marker: u8) -> Option<Computers> {
    let bindings = engram_worker_harness::HarnessBindings {
        credit: true,
        ..Default::default()
    };
    let mut this = fleet_worker_fixture_with_bindings([marker; 16], bindings).map(Computers::on)?;
    let account = this.state.enrollment().unwrap().account_id;
    // As the cloud notes a finished deletion, after credit was added again.
    this.worker
        .with_worker_stopped(|persist| {
            let (db, _) = engram_worker_harness::open_account_do(persist, account)?;
            db.execute_batch(
                r#"CREATE TABLE IF NOT EXISTS v3_credit (id INTEGER PRIMARY KEY CHECK(id=1),
                    body TEXT NOT NULL, last_read_ms INTEGER, deleted_since_ms INTEGER,
                    deleted_at_ms INTEGER);
                INSERT OR REPLACE INTO v3_credit VALUES(1,
                    '{"mode":"prepaid","state":"ok","since_ms":null,"delete_after_ms":null,"version":9}',
                    NULL, 1000, 2000);"#,
            )
            .map_err(|error| error.to_string())
        })
        .unwrap();
    this.back_up();
    Some(this)
}

/// Ask `computer` for a wipe over `proxy`.
fn ask_for_wipe(
    this: &Computers,
    computer: &EngramState,
    proxy: &RecordingProxy,
    fresh: bool,
) -> Result<Value, (String, String)> {
    let mut params = this.params.clone();
    params["workerUrl"] = json!(proxy.url());
    params["fresh"] = json!(fresh);
    dispatch_management_op(computer, BACKUP_WIPE_OP, &params)
}

/// How many signed acts went through `proxy` since the last look.
fn acts_sent(proxy: &RecordingProxy) -> usize {
    proxy
        .take_requests()
        .iter()
        .filter(|request| request.method == "POST" && request.path.ends_with("/lifecycle"))
        .count()
}

/// Finish a wipe that was just accepted, and check that it left no backup.
fn finish_and_find_nothing_left(
    this: &mut Computers,
    asking_here: bool,
    proxy: &RecordingProxy,
    ready_at_ms: u64,
) {
    this.reopen_cloud(ready_at_ms);
    let asking = if asking_here {
        &*this.state
    } else {
        &this.other
    };
    let finished = ask_for_wipe(this, asking, proxy, false).unwrap();
    assert_eq!(finished["complete"], true, "{finished}");
    assert_eq!(acts_sent(proxy), 0);
    let account = this.state.enrollment().unwrap().account_id;
    let left = this
        .worker
        .account_rows(account, "SELECT COUNT(*) FROM v3_generations")
        .unwrap();
    assert_eq!(left[0][0].as_deref(), Some("0"));
}

/// A deletion for lack of credit leaves no record in the signed history, so an
/// act that was signed before it still has its place there. It removed what the
/// person agreed to lose. What the cloud has by now is newer than the person's
/// answer and has to stay, and this computer has to be able to back up again.
#[test]
fn an_unsent_wipe_ends_unsent_after_a_deletion_for_lack_of_credit_real_worker() {
    let _kdf = kdf();
    let _serial = serial();
    for (marker, waits_on_the_uploading_computer, history_went_on, fresh_at_once) in [
        (0xbc, false, false, false),
        // Older versions also uploaded while a wipe was unfinished, so the
        // computer with the unsent wipe can itself have a newer backup.
        (0xbd, true, false, false),
        (0xbe, false, true, false),
        (0xbf, false, false, true),
    ] {
        let Some(mut this) = after_a_credit_deletion(marker) else {
            return;
        };
        let account = this.state.enrollment().unwrap().account_id;
        let waiting = if waits_on_the_uploading_computer {
            &*this.state
        } else {
            &this.other
        };
        let store = waiting.store.as_ref().unwrap();
        let key = ed25519_dalek::SigningKey::from_bytes(&waiting.enrollment().unwrap().device_seed);
        let unsent = this.target.prepare_backup_wipe(account, &key).unwrap();
        store.prepare_backup_wipe(account, &unsent, false).unwrap();
        if history_went_on {
            let mut params = this.params.clone();
            params["keepGenerations"] = json!(5);
            this.state.retention_set(&params).unwrap();
        }

        let proxy = RecordingProxy::start(this.worker.base_url()).unwrap();
        if !fresh_at_once {
            let closed = ask_for_wipe(&this, waiting, &proxy, false).unwrap();
            assert_eq!(closed["complete"], true, "{closed}");
            assert_eq!(acts_sent(&proxy), 0, "nothing may be deleted for this");
            let saved = store.backup_wipe_journal().unwrap().unwrap();
            assert_eq!(
                (saved.phase.as_str(), saved.record_wire),
                ("complete", unsent),
                "no new act was signed"
            );
            assert_eq!(store.adopted_credit_wipe_at(account).unwrap(), Some(2000));
            let ks = this.state.enrollment().unwrap();
            this.target.ensure_worker_token(&ks).unwrap();
            let backup = this.store().newest_published_generation().unwrap().unwrap();
            assert_eq!(
                this.target
                    .read_publish_head(&account, &ks.device_pseudonym)
                    .unwrap(),
                (Some(backup.manifest_object_id), Some(backup.commit_hash))
            );
            let again = ask_for_wipe(&this, waiting, &proxy, false).unwrap();
            assert_eq!(again, closed);
            // Without the unsent wipe this computer uploads again.
            if waits_on_the_uploading_computer {
                this.back_up();
            }
        }

        // A new answer covers what was backed up since.
        let started = ask_for_wipe(&this, waiting, &proxy, true).unwrap();
        assert_eq!(started["status"], "draining", "{started}");
        assert_eq!(acts_sent(&proxy), 1);
        finish_and_find_nothing_left(
            &mut this,
            waits_on_the_uploading_computer,
            &proxy,
            started["readyAtMs"].as_u64().unwrap(),
        );
        this.close();
    }
}

/// The person agreed after that deletion, so this wipe has to delete what was
/// backed up in between, also if the first attempt to send it was lost.
#[test]
fn a_wipe_recorded_after_a_deletion_for_lack_of_credit_is_still_sent_real_worker() {
    let _kdf = kdf();
    let _serial = serial();
    let Some(mut this) = after_a_credit_deletion(0xc0) else {
        return;
    };
    let proxy = RecordingProxy::start(this.worker.base_url()).unwrap();
    proxy.set_fault(Some(Box::new(|request| {
        (request.method == "POST" && request.path.ends_with("/lifecycle"))
            .then_some(ProxyFault::DropRequest)
    })));
    ask_for_wipe(&this, &this.other, &proxy, true).unwrap_err();
    let store = this.other.store.as_ref().unwrap();
    assert!(store.backup_wipe_unfinished().unwrap());
    proxy.set_fault(None);
    acts_sent(&proxy);

    let started = ask_for_wipe(&this, &this.other, &proxy, false).unwrap();
    assert_eq!(started["status"], "draining", "{started}");
    assert_eq!(acts_sent(&proxy), 1);
    let ready_at_ms = started["readyAtMs"].as_u64().unwrap();
    finish_and_find_nothing_left(&mut this, false, &proxy, ready_at_ms);
    this.close();
}

/// An older version recorded the wipe and didn't note that deletion, so the
/// person may have agreed after it. The backups must not be reported as deleted
/// while they are all there, and they must not be deleted without a new answer.
#[test]
fn a_wipe_that_an_older_version_recorded_is_not_reported_as_done_real_worker() {
    let _kdf = kdf();
    let _serial = serial();
    for (marker, history_went_on) in [(0xc2, false), (0xc3, true)] {
        let Some(mut this) = after_a_credit_deletion(marker) else {
            return;
        };
        let account = this.state.enrollment().unwrap().account_id;
        let store = this.other.store.as_ref().unwrap();
        let key =
            ed25519_dalek::SigningKey::from_bytes(&this.other.enrollment().unwrap().device_seed);
        let unsent = this.target.prepare_backup_wipe(account, &key).unwrap();
        store.prepare_backup_wipe(account, &unsent, false).unwrap();
        rusqlite::Connection::open(this.other_home.join("store.db"))
            .unwrap()
            .execute("UPDATE backup_wipe_journal SET credit_noted_act=NULL", [])
            .unwrap();
        if history_went_on {
            let mut params = this.params.clone();
            params["keepGenerations"] = json!(5);
            this.state.retention_set(&params).unwrap();
        }
        let backups = |worker: &mut WorkerHarness| {
            let rows = worker
                .account_rows(account, "SELECT COUNT(*) FROM v3_generations")
                .unwrap();
            rows[0][0].clone()
        };

        let proxy = RecordingProxy::start(this.worker.base_url()).unwrap();
        let recorded = store.backup_wipe_journal().unwrap();
        let refused = ask_for_wipe(&this, &this.other, &proxy, false).unwrap_err();
        assert_eq!(refused.0, "backup_wipe_fresh_required", "{refused:?}");
        assert_eq!(acts_sent(&proxy), 0);
        assert_eq!(store.backup_wipe_journal().unwrap(), recorded);
        assert_eq!(backups(&mut this.worker).as_deref(), Some("1"));

        // A new answer that doesn't reach the cloud leaves it just as open.
        proxy.set_fault(Some(Box::new(|request| {
            (request.method == "POST" && request.path.ends_with("/lifecycle"))
                .then_some(ProxyFault::DropRequest)
        })));
        ask_for_wipe(&this, &this.other, &proxy, true).unwrap_err();
        proxy.set_fault(None);
        let refused = ask_for_wipe(&this, &this.other, &proxy, false).unwrap_err();
        assert_eq!(refused.0, "backup_wipe_fresh_required", "{refused:?}");
        assert_eq!(backups(&mut this.worker).as_deref(), Some("1"));
        acts_sent(&proxy);

        let started = ask_for_wipe(&this, &this.other, &proxy, true).unwrap();
        assert_eq!(started["status"], "draining", "{started}");
        assert_eq!(acts_sent(&proxy), 1);
        let ready_at_ms = started["readyAtMs"].as_u64().unwrap();
        finish_and_find_nothing_left(&mut this, false, &proxy, ready_at_ms);
        let store = this.other.store.as_ref().unwrap();
        assert_eq!(
            store.adopted_credit_wipe_at(account).unwrap(),
            Some(2000),
            "it must not clear anything after the wipe"
        );
        this.close();
    }
}

/// That deletion was before the other computer's wipe. If it were taken for a new one
/// later, it would clear what this computer makes from now on.
#[test]
fn a_wipe_by_another_computer_settles_an_older_deletion_for_lack_of_credit_real_worker() {
    let _kdf = kdf();
    let _serial = serial();
    let Some(this) = after_a_credit_deletion(0xc8) else {
        return;
    };
    let account = this.state.enrollment().unwrap().account_id;
    this.wipe();
    this.daily_check();
    assert_eq!(this.store().adopted_credit_wipe_at(account).unwrap(), None);
    let ks = this.state.enrollment().unwrap();
    this.target.ensure_worker_token(&ks).unwrap();
    let waits =
        backup_wipe::adopt_pending_wipe(&this.state, &this.target, this.store(), &ks).unwrap();
    assert_eq!(waits, None);
    assert_eq!(
        this.store().adopted_credit_wipe_at(account).unwrap(),
        Some(2000)
    );
    this.back_up();
    this.close();
}

/// A call during such a deletion joins it, and there is no signed act that the
/// record of that could be completed with.
#[test]
fn a_wipe_that_joined_a_deletion_for_lack_of_credit_ends_with_it_real_worker() {
    let _kdf = kdf();
    let _serial = serial();
    let Some(this) = after_a_credit_deletion(0xc1) else {
        return;
    };
    let account = this.state.enrollment().unwrap().account_id;
    let store = this.other.store.as_ref().unwrap();
    store.prepare_backup_wipe(account, b"", false).unwrap();
    let proxy = RecordingProxy::start(this.worker.base_url()).unwrap();
    let ended = ask_for_wipe(&this, &this.other, &proxy, false).unwrap();
    assert_eq!(ended["complete"], true, "{ended}");
    assert_eq!(acts_sent(&proxy), 0);
    assert!(!store.backup_wipe_unfinished().unwrap());
    this.close();
}

/// The deletion for lack of credit was long before the wipe that the call
/// joined. Everything was wiped, so the reply must not say that later backups
/// stay.
#[test]
fn a_call_that_joined_a_signed_wipe_does_not_name_an_older_deletion_real_worker() {
    let _kdf = kdf();
    let _serial = serial();
    let Some(this) = after_a_credit_deletion(0xc4) else {
        return;
    };
    let account = this.state.enrollment().unwrap().account_id;
    // This computer asks while the other one's wipe is running.
    let deadline = this.start_wipe().expect("this computer just uploaded");
    let waiting = dispatch_management_op(&this.state, BACKUP_WIPE_OP, &this.params).unwrap();
    assert_eq!(waiting["status"], "draining", "{waiting}");
    let journal = || this.store().backup_wipe_journal().unwrap().unwrap();
    assert_eq!(journal().phase, "joining");
    this.finish_wipe(deadline);
    assert_eq!(this.store().adopted_credit_wipe_at(account).unwrap(), None);
    let ks = this.state.enrollment().unwrap();
    ensure_worker_token_resyncing(&this.target, &ks, this.state.keystore.as_ref()).unwrap();
    let cloud = this.target.get_state(&account).unwrap();
    assert_eq!(cloud["credit"]["deletedForCreditAtMs"], 2000, "{cloud}");

    let ended = dispatch_management_op(&this.state, BACKUP_WIPE_OP, &this.params).unwrap();
    assert_eq!(ended["complete"], true, "{ended}");
    let detail = ended["detail"].as_str().unwrap();
    assert!(!detail.contains("lack of credit"), "{detail}");
    let theirs = this.other.store.as_ref().unwrap().backup_wipe_journal();
    let theirs = theirs.unwrap().unwrap();
    assert_eq!(journal().record_wire, theirs.record_wire);
    assert_eq!(journal().phase, "complete");
    assert!(!this.wipe_waiting(), "the signed wipe is dealt with");
    assert_eq!(
        this.store().adopted_credit_wipe_at(account).unwrap(),
        Some(2000),
        "it must not clear anything after the wipe"
    );
    assert!(this
        .store()
        .newest_published_generation()
        .unwrap()
        .is_none());
    this.close();
}
