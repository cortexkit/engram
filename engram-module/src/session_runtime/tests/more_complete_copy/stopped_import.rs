//! The program ends while a takeover brings in a conversation. The signed state
//! of the cloud's copy is stored by then, and its records follow one by one.
use super::*;

impl Rig {
    /// Take the conversation over, and return the disk as it was right before
    /// the import would have stored record `next`, counted from one.
    fn taken_until(&self, next: usize) -> PathBuf {
        let copy = Rc::new(RefCell::new(None));
        let (taken, path) = (Rc::clone(&copy), self.path.clone());
        let mut records = 0;
        TAKEOVER_VERIFY_BEFORE_RECORD.with(|hook| {
            *hook.borrow_mut() = Some(Box::new(move || {
                records += 1;
                if records == next {
                    let disk = path.join("stopped.db");
                    rusqlite::Connection::open(path.join("store.db"))
                        .unwrap()
                        .execute("VACUUM INTO ?1", [disk.to_str().unwrap()])
                        .unwrap();
                    *taken.borrow_mut() = Some(disk);
                }
            }));
        });
        session_fix_acquire(&self.state, &self.target, self.id);
        TAKEOVER_VERIFY_BEFORE_RECORD.with(|hook| hook.borrow_mut().take());
        let disk = copy.borrow_mut().take();
        disk.expect("the import never came that far")
    }

    /// The next process on this computer, on the disk of the one that ended.
    fn started_again(&mut self, disk: &std::path::Path, started: u64) -> Computer {
        after_previous_leases_expire(started);
        let mut next = self.copy(Some(disk));
        self.switch(&mut next);
        assert_eq!(
            self.lease(),
            Some(engram_store::LeaseState::TakeoverVerify),
            "the takeover isn't finished"
        );
        next
    }

    fn assert_requested_takes_survive(&self, disk: &std::path::Path) {
        use session::lease_driver::{CloudLeaseTransport, DriverError, LeaseDriver};

        for incoming in [false, true] {
            let pending = self.copy(Some(disk));
            let store = pending.state.store.as_ref().unwrap();
            let row = store.get_lease_state(self.id).unwrap().unwrap();
            if incoming {
                let cut = [0xb1; 16];
                store.seal_session_cut(cut, &[], [0xb2; 16]).unwrap();
                rusqlite::Connection::open(pending.path.join("store.db"))
                    .unwrap()
                    .execute(
                        "INSERT INTO session_accepted_hub_imports(session_ref,cut_id) VALUES (?1,?2)",
                        rusqlite::params![self.id, cut],
                    )
                    .unwrap();
            } else {
                assert!(store.compare_forced_lease_acquisition(&row, &row).unwrap());
            }
            let ks = pending.state.enrollment().unwrap();
            let transport = CloudLeaseTransport {
                target: pending.target.clone(),
                account_id: ks.account_id,
                session_ref: self.id,
                holder: ks.device_pseudonym,
            };
            let mut driver = LeaseDriver::load(store, self.id, transport).unwrap();
            assert!(matches!(
                driver.recover_binding(),
                Err(DriverError::ForeignHolder)
            ));
            assert_eq!(store.get_lease_state(self.id).unwrap(), Some(row));
            assert_eq!(store.lease_loss_cause(self.id).unwrap(), None);
            assert!(store.session_takeover_is_requested(self.id).unwrap());
            drop(driver);
            pending.close();
        }
    }

    fn ends(&self) -> (usize, usize) {
        let stream = "reserved:mc";
        let store = self.store();
        (
            store.session_stream_offsets(self.id).unwrap()[stream] as usize / LEN,
            store.session_stream_arrived_ends(self.id).unwrap()[stream] as usize / LEN,
        )
    }
}

fn first_process() -> u64 {
    let started = session_wall_now_ms();
    cloud::SESSION_TEST_NOW_MS.set(Some(started));
    session::device_lease::TEST_INSTANCE_ID.set(Some([0x81; 16]));
    started
}

fn after_previous_leases_expire(started: u64) {
    session::device_lease::TEST_INSTANCE_ID.set(Some([0x82; 16]));
    cloud::SESSION_TEST_NOW_MS.set(Some(started + LEASE_TTL_MS + 60_000));
}

#[test]
fn a_takeover_goes_on_after_its_import_was_stopped_real_worker() {
    let _kdf = kdf();
    let _serial = serial();
    let _folds = SmallFolds::new();
    let _clock = RecoveryClock;
    // How many records the second computer has when its process ends, and
    // whether it had the first ones before the takeover.
    for (n, (known, arrived)) in [(false, 0), (false, 3), (true, OLD), (true, OLD + 1)]
        .into_iter()
        .enumerate()
    {
        let case = format!("known={known} arrived={arrived}");
        let mut id = *b"stopped-import-0";
        id[15] += n as u8;
        let started = first_process();
        let (mut rig, mut second) = computers!(id);
        if known {
            rig.on_both(&mut second);
            rig.goes_on(OLD, OLD + 2);
        } else {
            session_fix_acquire(&rig.state, &rig.target, rig.id);
            session_fix_pub(&rig.state, rig.id, engram_store::LeasePubOk::Ok);
            rig.goes_on(0, OLD + 2);
        }
        rig.released();
        let mut end = OLD + 2;

        rig.switch(&mut second);
        let disk = rig.taken_until(arrived + 1);
        let ended = rig.started_again(&disk, started);
        assert_eq!(rig.ends(), (end, arrived), "{case}");
        let head = rig.container().unwrap().head;
        rig.bound();
        assert_eq!(rig.container().unwrap().head, head, "{case}");
        assert_eq!(rig.ends(), (end, end), "{case}");
        assert_eq!(rig.held(), Some((1, end as u64)), "{case}");
        rig.assert_whole(end);
        rig.goes_on(end, end + 1);
        end += 1;
        rig.assert_whole(end);
        rig.assert_stays_whole(&mut second, end);
        ended.close();
        second.close();
        rig.close();
        cloud::SESSION_TEST_NOW_MS.set(None);
        session::device_lease::TEST_INSTANCE_ID.set(None);
    }
}

/// A record that did arrive, but isn't the one that the cloud has.
#[test]
fn a_stopped_import_does_not_hide_a_different_record_real_worker() {
    let _kdf = kdf();
    let _serial = serial();
    let _folds = SmallFolds::new();
    let _clock = RecoveryClock;
    let started = first_process();
    let (mut rig, mut second) = computers!(*b"stopped-diverged");
    session_fix_acquire(&rig.state, &rig.target, rig.id);
    session_fix_pub(&rig.state, rig.id, engram_store::LeasePubOk::Ok);
    rig.goes_on(0, OLD);
    rig.released();

    rig.switch(&mut second);
    let disk = rig.taken_until(4);
    rusqlite::Connection::open(&disk)
        .unwrap()
        .execute_batch(
            "DELETE FROM session_wal_records WHERE seq=2;
             UPDATE session_record_index SET sha_chaining=zeroblob(32) WHERE seq=2;",
        )
        .unwrap();
    let ended = rig.started_again(&disk, started);
    assert_eq!(rig.ends(), (OLD, 3));
    let head = rig.container().unwrap().head;
    for _ in 0..3 {
        rig.tick();
    }
    assert_eq!(rig.lease(), Some(engram_store::LeaseState::TakeoverVerify));
    let refused = rig
        .state
        .complete_takeover_verify(&rig.target, &rig.ks(), rig.id)
        .unwrap_err();
    assert!(refused.1.contains("diverge"), "{refused:?}");
    assert_eq!(rig.ends(), (OLD, 3), "nothing is imported over it");
    assert_eq!(rig.container().unwrap().head, head);
    ended.close();
    second.close();
    rig.close();
    cloud::SESSION_TEST_NOW_MS.set(None);
    session::device_lease::TEST_INSTANCE_ID.set(None);
}

/// Another computer deletes all backups before the import runs again. That also
/// clears what is recorded here about the cloud's copy, and only that said how
/// much of the conversation is still missing.
#[test]
fn a_stopped_import_goes_on_after_a_wipe_cleared_its_records_real_worker() {
    let _kdf = kdf();
    let _serial = serial();
    let _folds = SmallFolds::new();
    let _clock = RecoveryClock;
    let started = first_process();
    let (mut rig, mut second) = computers!(*b"stopped-and-wipe");
    rig.on_both(&mut second);
    let mut end = OLD + 2;
    rig.goes_on(OLD, end);
    rig.released();

    // The last record is still missing.
    rig.switch(&mut second);
    let disk = rig.taken_until(end);
    let ended = rig.started_again(&disk, started);
    assert_eq!(rig.ends(), (end, end - 1));
    rig.switch(&mut second);
    rig.wipes(&second.state);
    rig.switch(&mut second);
    let waits =
        crate::backup_wipe::adopt_pending_wipe(&rig.state, &rig.target, rig.store(), &rig.ks())
            .unwrap();
    assert_eq!(waits, None, "the wipe is dealt with");
    assert_eq!(rig.store().session_confirmed_state(rig.id).unwrap(), None);
    // What a module hears until the next import.
    let offsets = json!({"durableOffset":(end - 1) * LEN,"cloudOffset":0,"cloudBackup":true});
    assert_eq!(rig.door("session.offsets", json!({})), offsets);

    // The other computer uploads the conversation again.
    rig.switch(&mut second);
    rig.bound();
    rig.settle();
    rig.released();
    rig.switch(&mut second);
    rig.bound();
    assert_eq!(rig.ends(), (end, end));
    rig.assert_whole(end);
    rig.goes_on(end, end + 1);
    end += 1;
    rig.assert_whole(end);
    rig.assert_stays_whole(&mut second, end);
    ended.close();
    second.close();
    rig.close();
    cloud::SESSION_TEST_NOW_MS.set(None);
    session::device_lease::TEST_INSTANCE_ID.set(None);
}

/// The conversation was deleted on the other computer, and its copy in the cloud
/// is gone. What had arrived here is kept and goes on right behind it.
#[test]
fn a_stopped_import_keeps_what_arrived_if_the_copy_is_gone_real_worker() {
    let _kdf = kdf();
    let _serial = serial();
    let _folds = SmallFolds::new();
    let _clock = RecoveryClock;
    let started = first_process();
    let (mut rig, mut second) = computers!(*b"stopped-and-gone");
    session_fix_acquire(&rig.state, &rig.target, rig.id);
    session_fix_pub(&rig.state, rig.id, engram_store::LeasePubOk::Ok);
    rig.goes_on(0, OLD);
    rig.released();

    rig.switch(&mut second);
    let disk = rig.taken_until(4);
    rig.released();
    rig.switch(&mut second);
    rig.bound();
    assert_eq!(
        rig.door("session.discard", json!({})),
        json!({"floor":OLD * LEN})
    );
    rig.settle();
    rig.released();
    assert_eq!(rig.container(), None);

    rig.switch(&mut second);
    let ended = rig.started_again(&disk, started);
    assert_eq!(rig.ends(), (OLD, 3));
    rig.bound();
    assert_eq!(rig.ends(), (3, 3));
    rig.goes_on(3, 4);
    rig.assert_whole(4);
    assert_eq!(
        rig.read_from_cloud(0)["bytes"],
        hex_bytes(&said(0, 4))[..200]
    );
    ended.close();
    second.close();
    rig.close();
    cloud::SESSION_TEST_NOW_MS.set(None);
    session::device_lease::TEST_INSTANCE_ID.set(None);
}

/// The computer has never seen a finished head of the conversation, so only the
/// signed state shows that the cloud's copy was replaced by one that starts
/// earlier.
#[test]
fn a_stopped_import_goes_on_with_a_copy_that_starts_earlier_real_worker() {
    let _kdf = kdf();
    let _serial = serial();
    let _folds = SmallFolds::new();
    let _clock = RecoveryClock;
    let started = first_process();
    let (mut rig, mut second) = computers!(*b"stopped-replaced");
    rig.on_both(&mut second);
    rig.wipes(&second.state);
    let floor = rig.makes_a_short_copy(&second);

    // First loses its own records and brings in the short copy.
    let mut empty = rig.copy(None);
    rig.switch(&mut empty);
    let disk = rig.taken_until(1);
    // Let the scheduler settle the imported floor and release the lease without a write.
    session_fix_pub(&rig.state, rig.id, engram_store::LeasePubOk::Ok);
    session_idle_age(&rig.state, rig.id);
    rig.ticks_until(|| rig.lease() == Some(engram_store::LeaseState::Inactive));
    // Second replaces the short copy after the previous instance's lease has
    // expired, and still holds the new copy when the old disk starts up.
    after_previous_leases_expire(started);
    rig.switch(&mut second);
    rig.bound();
    let mut end = OLD + 1;
    rig.goes_on(OLD, end);
    assert_eq!((rig.floor(), rig.signed_floor()), (0, 0));
    let holder = rig.ks().device_pseudonym;

    rig.switch(&mut second);
    let ended = rig.started_again(&disk, started);
    assert_eq!(rig.ends(), (OLD, floor));
    let record = rig.store().session_cloud_record(rig.id).unwrap();
    assert_eq!(record.confirmed, None);
    rig.assert_requested_takes_survive(&disk);
    let imported = rig.store().session_confirmed_state(rig.id).unwrap();
    assert!(imported.is_some());
    rig.tick();
    assert_eq!(rig.lease(), Some(engram_store::LeaseState::LocalOnly));
    assert_eq!(
        rig.store().lease_loss_cause(rig.id).unwrap(),
        Some(engram_store::LeaseLossCause::ForeignHolder)
    );
    assert_eq!(rig.ends(), (OLD, floor));
    assert_eq!(
        rig.store().session_confirmed_state(rig.id).unwrap(),
        imported
    );
    assert_eq!(
        rig.door("session.digest", json!({}))["error"],
        "digest_unindexed"
    );
    let quiet = rig.requests(|| (0..3).for_each(|_| rig.tick()));
    assert!(
        !quiet.iter().any(|r| matches!(
            operation(r),
            Some("v3.container_read" | "v3.container_bind" | "v3.container_take")
        )),
        "{quiet:?}"
    );
    assert_eq!(
        door_admit(&rig.state, rig.id, (OLD * LEN) as u64, b"x").unwrap_err()["error"],
        "lease_held_elsewhere"
    );
    assert_eq!(rig.container().unwrap().holder_device.0, holder);

    rig.switch(&mut second);
    rig.released();
    rig.switch(&mut second);
    let take = rig.requests(|| rig.bound());
    assert!(take.iter().any(|request| {
        operation(request) == Some("v3.container_take")
            && request
                .json_body
                .as_ref()
                .is_some_and(|body| body["force"] == false)
    }));
    assert_eq!(rig.ends(), (end, end));
    rig.goes_on(end, end + 1);
    end += 1;
    assert_eq!(rig.signed_floor(), 0);
    assert_eq!(
        rig.door(
            "session.read",
            json!({"fromOffset":floor * LEN,"limit":end * LEN})
        )["bytes"],
        hex_bytes(&said(floor, end))
    );
    rig.released();
    rig.switch(&mut second);
    rig.bound();
    rig.assert_whole(end);
    for computer in [ended, empty, second] {
        computer.close();
    }
    rig.close();
    cloud::SESSION_TEST_NOW_MS.set(None);
    session::device_lease::TEST_INSTANCE_ID.set(None);
}
