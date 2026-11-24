use super::{fold::fold_scale_worker::second_device, scheduler::RecoveryClock};
use crate::session::device_lease;
use crate::test_support::*;
use crate::*;
use engram_core::cloud::v3::session::Container;
use engram_store::{LeaseLossCause, LeaseState};
use sha2::{Digest, Sha256};

#[derive(Clone, Copy, PartialEq)]
enum Mode {
    /// The handoff job runs after the sessions' local rows lapsed.
    Handoff,
    /// An older daemon already marked the handoff terminal without releasing,
    /// as in production; only the background repair can release.
    Repair,
    /// The move was taken back before either job ran.
    LiftedLatch,
}

#[test]
fn cloud_cut_handoff_releases_own_binding_after_local_loss_real_worker() {
    cloud_cut(Mode::Handoff, true);
}

#[test]
fn cloud_cut_repair_recovers_both_production_rows_real_worker() {
    cloud_cut(Mode::Repair, false);
}

#[test]
fn cloud_cut_repair_rebinds_and_releases_after_restart_real_worker() {
    cloud_cut(Mode::Repair, true);
}

#[test]
fn cloud_cut_lifted_latch_and_active_sibling_keep_their_bindings_real_worker() {
    cloud_cut(Mode::LiftedLatch, true);
}

fn cut(state: &EngramState, method: &str, params: &serde_json::Value) -> serde_json::Value {
    cut_ops::execute(state, "reserved:entorhinal", method, params).unwrap()
}

fn container(target: &cloud::CloudTarget, account: [u8; 16], id: [u8; 16]) -> Container {
    let (_, row) = device_lease::read(target, account, id).unwrap();
    let row = row.unwrap();
    eprintln!(
        "container {}: holder={} term={} bind_gen={} released={} live={}",
        hex16(&id),
        hex16(&row.holder_device.0),
        row.holder_term,
        row.bind_gen,
        row.released,
        row.holder_lease_unexpired,
    );
    row
}

fn forced(path: &std::path::Path, id: [u8; 16]) -> bool {
    rusqlite::Connection::open(path.join("store.db"))
        .unwrap()
        .query_row(
            "SELECT forced FROM lease_state WHERE session_ref=?1",
            [id],
            |row| row.get(0),
        )
        .unwrap()
}

fn cloud_cut(mode: Mode, restart: bool) {
    let _kdf = kdf();
    let _serial = SESSION_FIX_TESTS.lock().unwrap_or_else(|e| e.into_inner());
    let first = [0xc1; 16];
    let second = [0xc2; 16];
    let sibling = [0xc3; 16];
    let cut_id = [0xc5; 16];
    let Some((worker, source_path, mut source, target, _)) = session_fix_worker(first) else {
        return;
    };
    let (receiver_path, mut receiver) = ceremony_test_state();
    let config = config::EngramConfig {
        worker_url: Some(target.base_url.clone()),
        ..Default::default()
    };
    source.settings = settings::Current::for_test(config.clone());
    receiver.settings = settings::Current::for_test(config.clone());
    let b = second_device(&worker, &source);
    receiver
        .keystore
        .as_ref()
        .unwrap()
        .store_recovered(&b)
        .unwrap();
    let a = source.enrollment().unwrap();
    let b_target = cloud::CloudTarget::new(target.base_url.clone(), target.jwt.clone(), None);
    b_target.ensure_worker_token(&b).unwrap();
    let _clock = RecoveryClock;
    let started = session_wall_now_ms();
    cloud::SESSION_TEST_NOW_MS.set(Some(started));
    let a_store = source.store.as_ref().unwrap();
    for id in [first, second] {
        session_fix_acquire(&source, &target, id);
        session_fix_pub(&source, id, engram_store::LeasePubOk::Ok);
        door_admit(&source, id, 0, b"prefix").unwrap();
    }
    let lookup = json!({"cutId":hex16(&cut_id)});
    let item = |id| {
        json!({"sessionRef":hex16(&id),"stream":"reserved:mc","endOffset":6,
                          "digest":hex_bytes(&Sha256::digest(b"prefix"))})
    };
    assert_eq!(
        cut(
            &source,
            "cut.seal",
            &json!({"cutId":lookup["cutId"], "items":[item(first),item(second)]})
        )["state"],
        "pending"
    );
    for _ in 0..10 {
        cut_ops::tick(&source, &target, &a);
        if cut(&source, "cut.status", &lookup)["state"] == "published" {
            break;
        }
    }
    assert_eq!(cut(&source, "cut.status", &lookup)["state"], "published");
    let before = [first, second].map(|id| {
        let cloud = container(&target, a.account_id, id);
        assert_eq!(cloud.holder_device.0, a.device_pseudonym);
        assert!(!cloud.released && cloud.holder_lease_unexpired);
        let local = a_store.get_lease_state(id).unwrap().unwrap();
        assert!(a_store
            .record_cut_lease_loss(&local, cloud.holder_term, [0; 32], false)
            .unwrap());
        let local = a_store.get_lease_state(id).unwrap().unwrap();
        assert_eq!(local.state, LeaseState::LocalOnly);
        assert!(!forced(&source_path, id));
        assert_eq!(
            a_store.lease_loss_cause(id).unwrap(),
            Some(LeaseLossCause::Expired)
        );
        cloud
    });
    if restart {
        drop(source);
        let old_instance = device_lease::instance_id();
        let mut new_instance = old_instance;
        new_instance[0] ^= 1;
        device_lease::TEST_INSTANCE_ID.set(Some(new_instance));
        cloud::SESSION_TEST_NOW_MS.set(Some(started + 61_000));
        (_, source) = ceremony_test_state_at(source_path.clone());
        source.settings = settings::Current::for_test(config);
    }
    // The active sibling keeps the device lease live without rebinding either
    // session in the cut. A receiver must still see the older bindings as live.
    session_fix_acquire(&source, &target, sibling);
    door_admit(&source, sibling, 0, b"prefix").unwrap();
    let sibling_before = container(&target, a.account_id, sibling);
    for (id, old) in [first, second].into_iter().zip(&before) {
        let row = container(&target, a.account_id, id);
        assert_eq!(row.holder_term, old.holder_term);
        assert_eq!(row.bind_gen, old.bind_gen);
        assert!(!row.released && row.holder_lease_unexpired);
        assert_eq!(
            sibling_before.holder_term,
            old.holder_term + u64::from(restart)
        );
        assert_eq!(
            sibling_before.holder_instance_id != old.holder_instance_id,
            restart
        );
    }
    let a_store = source.store.as_ref().unwrap();
    assert_eq!(cut(&source, "cut.handoff", &lookup)["state"], "in_progress");
    if mode == Mode::LiftedLatch {
        // Accepting a returned move deletes the latch; neither the pending
        // handoff job nor the background repair may release afterwards.
        let db = rusqlite::Connection::open(source_path.join("store.db")).unwrap();
        for id in [first, second] {
            db.execute("DELETE FROM session_handed_off WHERE session_ref=?1", [id])
                .unwrap();
        }
        source.session_writer_scheduler_tick(&target, &mut SessionWriterScheduler::default());
        for (id, old) in [first, second].into_iter().zip(before) {
            let row = container(&target, a.account_id, id);
            assert_eq!(row.holder_device, old.holder_device);
            assert_eq!(row.holder_term, old.holder_term);
            assert_eq!(row.bind_gen, old.bind_gen);
            assert!(
                !row.released,
                "released a binding after the latch was lifted"
            );
        }
    } else {
        if mode == Mode::Repair {
            // Mark the handoff finished without a release, as builds before
            // this fix left it, so only the background repair can act.
            for id in [first, second] {
                a_store
                    .advance_cut_move(cut_id, false, id, "in_progress", "released")
                    .unwrap();
            }
        }
        let paths = (source_path.as_path(), receiver_path.as_path());
        receive(
            &source,
            &receiver,
            paths,
            (&target, &b_target),
            (&a, &b),
            cut_id,
            mode,
            sibling_before.holder_term,
            before,
        );
    }
    let sibling_after = container(&target, a.account_id, sibling);
    assert_eq!(sibling_after.holder_device, sibling_before.holder_device);
    assert_eq!(sibling_after.bind_gen, sibling_before.bind_gen);
    assert_eq!(sibling_after.holder_term, sibling_before.holder_term);
    assert!(!sibling_after.released && sibling_after.holder_lease_unexpired);
    door_admit(&source, sibling, 6, b"suffix").unwrap();
    drop((source, receiver));
    std::fs::remove_dir_all(source_path).unwrap();
    std::fs::remove_dir_all(receiver_path).unwrap();
}

#[allow(clippy::too_many_arguments)]
fn receive(
    source: &EngramState,
    receiver: &EngramState,
    (source_path, receiver_path): (&std::path::Path, &std::path::Path),
    (target, b_target): (&cloud::CloudTarget, &cloud::CloudTarget),
    (a, b): (&keystore::Keystore, &keystore::Keystore),
    cut_id: [u8; 16],
    mode: Mode,
    term: u64,
    before: [Container; 2],
) {
    let first = [0xc1; 16];
    let second = [0xc2; 16];
    let foreign = [0xc4; 16];
    let a_store = source.store.as_ref().unwrap();
    let b_store = receiver.store.as_ref().unwrap();
    let lookup = json!({"cutId":hex16(&cut_id)});
    assert_eq!(cut(receiver, "cut.accept", &lookup)["lifted"], json!([]));
    let acquire = |id| session_door::require_writable_lease(receiver, id, Some(b_target.clone()));
    // The production state on the receiver: its first acquire was refused and
    // left a local-only row, while the second session has no row at all
    // because cut.accept imports nothing until the first write or acquire.
    let blocked = acquire(first).unwrap_err();
    eprintln!("receiver acquire before sender release: {blocked}");
    assert_eq!(blocked["error"], "lease_held_elsewhere");
    let local = b_store.get_lease_state(first).unwrap().unwrap();
    assert_eq!(local.state, LeaseState::LocalOnly);
    assert!(!forced(receiver_path, first));
    assert_eq!(
        b_store.lease_loss_cause(first).unwrap(),
        Some(LeaseLossCause::ForeignHolder)
    );
    for id in [first, second] {
        assert_eq!(b_store.accepted_hub_import_cut(id).unwrap(), None);
        assert_eq!(a_store.session_cut_fence(id).unwrap(), Some((cut_id, true)));
    }
    assert!(b_store.get_lease_state(second).unwrap().is_none());

    if mode == Mode::Repair {
        // A latched session the receiver has since taken: its binding belongs
        // to the receiver and must survive this computer's repair.
        session_fix_acquire(receiver, b_target, foreign);
        let foreign_before = container(b_target, b.account_id, foreign);
        let mut lost = a_store.get_lease_state(first).unwrap().unwrap();
        lost.session_ref = foreign;
        a_store.put_lease_state(&lost).unwrap();
        rusqlite::Connection::open(source_path.join("store.db"))
            .unwrap()
            .execute(
                "INSERT INTO session_handed_off(session_ref,cut_id) VALUES(?1,?2)",
                rusqlite::params![foreign, cut_id],
            )
            .unwrap();
        source.session_writer_scheduler_tick(target, &mut SessionWriterScheduler::default());
        let foreign_after = container(b_target, b.account_id, foreign);
        assert_eq!(foreign_after.holder_device, foreign_before.holder_device);
        assert_eq!(foreign_after.bind_gen, foreign_before.bind_gen);
        assert!(!foreign_after.released);
    } else {
        cut_ops::tick(source, target, a);
        eprintln!(
            "source handoff result: {}",
            cut(source, "cut.status", &lookup)
        );
    }
    for (id, old) in [first, second].into_iter().zip(before) {
        let row = container(target, a.account_id, id);
        let result = acquire(id);
        eprintln!(
            "receiver acquire after sender tick for {}: {result:?}",
            hex16(&id)
        );
        assert_eq!(
            result.unwrap_err()["error"],
            "lease_acquiring",
            "sender left an own binding behind"
        );
        assert_eq!(row.holder_device, old.holder_device);
        assert_eq!(row.holder_term, term);
        let released_gen = old.bind_gen + 1 + u64::from(old.holder_term != term);
        assert_eq!(row.bind_gen, released_gen);
        assert_eq!(row.head, old.head);
        assert!(row.released);
        acquire(id).unwrap();
        let taken = container(b_target, b.account_id, id);
        assert_eq!(taken.holder_device.0, b.device_pseudonym);
        assert_eq!(taken.bind_gen, released_gen + 1);
        assert!(!forced(receiver_path, id));
        assert!(!taken.released);
        assert_eq!(
            b_store.session_stream_offsets(id).unwrap()["reserved:mc"],
            6
        );
    }
}
