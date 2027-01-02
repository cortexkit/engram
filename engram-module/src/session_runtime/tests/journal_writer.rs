use super::container_removal::Rig;
use super::repaired_database::{destroy_pages, repair_damaged};
use crate::{
    session, session_wall_now_ms,
    test_support::{
        door_admit, door_offsets, release_store_device_leases, session_fix_acquire,
        session_fix_pub, SESSION_FIX_TESTS,
    },
    SessionWriterScheduler,
};
use engram_store::LeasePubOk;
use engram_worker_harness::proxy::{ProxiedRequest, ProxyFault};

const FIVE_MIN: u64 = 5 * 60 * 1000;

struct RestartClock;

impl Drop for RestartClock {
    fn drop(&mut self) {
        crate::cloud::SESSION_TEST_NOW_MS.set(None);
        session::device_lease::TEST_INSTANCE_ID.set(None);
    }
}

fn expire_holder(rig: &Rig, id: [u8; 16]) {
    let status = rig.target.session_status(rig.ks().account_id, id).unwrap();
    crate::cloud::SESSION_TEST_NOW_MS.set(Some(status["expiryDoMs"].as_u64().unwrap() + 1_000));
}

fn operation(request: &ProxiedRequest, name: &str) -> bool {
    request
        .json_body
        .as_ref()
        .is_some_and(|body| body["operation"] == name)
}

fn tick(rig: &Rig, scheduler: &mut SessionWriterScheduler) -> Vec<ProxiedRequest> {
    rig.requests(|| {
        rig.state
            .session_writer_scheduler_tick(&rig.target, scheduler)
    })
}

fn acquire(rig: &Rig, id: [u8; 16]) {
    session_fix_acquire(&rig.state, &rig.target, id);
    session_fix_pub(&rig.state, id, LeasePubOk::Ok);
}

fn recover(rig: &Rig, id: [u8; 16]) {
    use session::lease_driver::{CloudLeaseTransport, LeaseDriver};
    let ks = rig.ks();
    rig.target.ensure_worker_token(&ks).unwrap();
    LeaseDriver::load(
        rig.store(),
        id,
        CloudLeaseTransport {
            target: rig.target.clone(),
            account_id: ks.account_id,
            session_ref: id,
            holder: ks.device_pseudonym,
        },
    )
    .unwrap()
    .recover_binding()
    .unwrap();
    rig.state
        .complete_takeover_verify(&rig.target, &ks, id)
        .unwrap();
    session_fix_pub(&rig.state, id, LeasePubOk::Ok);
}

fn age_cycle(rig: &Rig, id: [u8; 16]) {
    let mut journal = crate::read_fold_journal(rig.store(), id).unwrap();
    journal.cycle_started_unix_ms = Some(session_wall_now_ms().saturating_sub(FIVE_MIN));
    crate::write_fold_journal(rig.store(), id, &journal).unwrap();
}

#[derive(Default, Debug)]
struct Cost {
    requests: usize,
    objects: usize,
    writes: u64,
}

impl Cost {
    fn add(&mut self, requests: &[ProxiedRequest]) {
        self.requests += requests.len();
        self.objects += requests
            .iter()
            .filter(|request| request.method == "PUT")
            .count();
        self.writes += requests
            .iter()
            .filter_map(|request| request.upstream_sql.map(|(_, written, _)| written))
            .sum::<u64>();
    }
}

#[test]
fn journal_writer_groups_fifteen_sessions_in_one_real_worker_pass() {
    let _kdf = crate::test_support::kdf();
    let _serial = SESSION_FIX_TESTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let _clock = RestartClock;
    let Some(rig) = Rig::new(*b"journal-writer-1") else {
        return;
    };
    let chats: Vec<_> = (1..=15).map(|id| [id; 16]).collect();
    for &id in &chats {
        acquire(&rig, id);
        door_admit(&rig.state, id, 0, &[id[0], 31, 32]).unwrap();
    }
    let requests = tick(&rig, &mut SessionWriterScheduler::default());
    let writes: u64 = requests
        .iter()
        .filter_map(|request| request.upstream_sql.map(|(_, written, _)| written))
        .sum();
    let uploads = requests
        .iter()
        .filter(|request| request.method == "PUT")
        .count();
    let appends: Vec<_> = requests
        .iter()
        .filter(|request| operation(request, "v3.tail_append"))
        .collect();
    println!(
        "journal grouped: requests={} objects={uploads} rows={writes}",
        requests.len()
    );
    assert_eq!(uploads, 1, "{requests:#?}");
    assert_eq!(appends.len(), 1);
    assert_eq!(
        appends[0].json_body.as_ref().unwrap()["entries"]
            .as_array()
            .unwrap()
            .len(),
        chats.len()
    );
    assert_eq!(appends[0].upstream_status, Some(200));
    assert!(
        (15..=70).contains(&writes),
        "unexpected SQL write count: {writes}"
    );
    assert!(requests.len() <= 8, "{requests:#?}");
    assert!(!requests
        .iter()
        .any(|request| operation(request, "v3.session_cas")));
    for &id in &chats {
        assert_eq!(door_offsets(&rig.state, id).unwrap()["cloudOffset"], 3);
        assert_eq!(
            crate::read_fold_journal(rig.store(), id)
                .unwrap()
                .confirmed_last_seq,
            0
        );
        assert!(rig.store().read_session_wal(id, 1, 1).is_ok());
    }
    assert!(!rig.state.session_backup_status().uploads_waiting);
    expire_holder(&rig, chats[0]);
    let rig = rig.restart();
    session::device_lease::TEST_INSTANCE_ID.set(Some([0xC4; 16]));
    let restart = rig.requests(|| {
        for &id in &chats {
            assert_eq!(door_offsets(&rig.state, id).unwrap()["cloudOffset"], 0);
            recover(&rig, id);
            assert_eq!(door_offsets(&rig.state, id).unwrap()["cloudOffset"], 3);
        }
    });
    assert!(
        !restart
            .iter()
            .any(|request| request.method == "GET" && request.path.starts_with("/o/")),
        "{restart:#?}"
    );
    // Let the old holder's lease expire without making a container save or a
    // release request, as when its machine becomes unreachable.
    expire_holder(&rig, chats[0]);
    session::device_lease::TEST_INSTANCE_ID.set(None);

    let second = rig.second_computer();
    for id in chats {
        session_fix_acquire(&second.state, &second.target, id);
        let store = second.state.store.as_ref().unwrap();
        let records = session::records::decode(&store.read_session_wal(id, 1, 1).unwrap()).unwrap();
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].bytes, [id[0], 31, 32]);
        assert_eq!(store.session_wal_watermark(id).unwrap(), 1);
        assert_eq!(door_offsets(&second.state, id).unwrap()["cloudOffset"], 0);
    }
    second.close();
    rig.close();
}

#[test]
fn journal_writer_repeats_a_lost_reply_and_covers_only_on_container_save_real_worker() {
    let _kdf = crate::test_support::kdf();
    let _serial = SESSION_FIX_TESTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let Some(rig) = Rig::new(*b"journal-writer-2") else {
        return;
    };
    acquire(&rig, rig.id);
    door_admit(&rig.state, rig.id, 0, b"one").unwrap();
    let mut drop_one = true;
    rig.proxy.set_fault(Some(Box::new(move |request| {
        (operation(request, "v3.tail_append") && std::mem::take(&mut drop_one))
            .then_some(ProxyFault::DropResponse)
    })));
    let mut scheduler = SessionWriterScheduler::default();
    let requests = tick(&rig, &mut scheduler);
    let appends: Vec<_> = requests
        .iter()
        .filter(|request| operation(request, "v3.tail_append"))
        .collect();
    assert_eq!(appends.len(), 2, "{requests:#?}");
    assert_eq!(appends[0].json_body, appends[1].json_body);
    assert_eq!(door_offsets(&rig.state, rig.id).unwrap()["cloudOffset"], 3);
    assert_eq!(rig.container().unwrap().head.seq, 0);
    session::device_lease::TEST_INSTANCE_ID.set(Some([0xD4; 16]));
    assert_eq!(door_offsets(&rig.state, rig.id).unwrap()["cloudOffset"], 0);
    session::device_lease::TEST_INSTANCE_ID.set(None);

    let mut journal = crate::read_fold_journal(rig.store(), rig.id).unwrap();
    journal.outside_container_since_unix_ms =
        Some(session_wall_now_ms().saturating_sub(3 * 60 * 60 * 1000));
    crate::write_fold_journal(rig.store(), rig.id, &journal).unwrap();
    let requests = tick(&rig, &mut scheduler);
    assert!(
        requests
            .iter()
            .any(|request| operation(request, "v3.session_cas")),
        "{requests:#?}"
    );
    assert_eq!(
        crate::read_fold_journal(rig.store(), rig.id)
            .unwrap()
            .confirmed_last_seq,
        1
    );
    assert_eq!(door_offsets(&rig.state, rig.id).unwrap()["cloudOffset"], 3);
    let status = rig
        .target
        .session_status(rig.ks().account_id, rig.id)
        .unwrap();
    assert!(status["tail"]["object"].is_null());
    rig.close();
}

/// Agents write without a break, so a record arrives during nearly every save.
#[test]
fn journal_writer_saves_a_busy_chat_once_when_its_two_hours_are_over_real_worker() {
    use std::{sync::mpsc::channel, time::Duration};
    let _kdf = crate::test_support::kdf();
    let _serial = SESSION_FIX_TESTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let Some(rig) = Rig::new(*b"journal-writer-b") else {
        return;
    };
    acquire(&rig, rig.id);
    door_admit(&rig.state, rig.id, 0, b"one").unwrap();
    let mut scheduler = SessionWriterScheduler::default();
    tick(&rig, &mut scheduler);
    let mut journal = crate::read_fold_journal(rig.store(), rig.id).unwrap();
    assert_eq!(journal.outside_container_through, Some(1));
    *journal.outside_container_since_unix_ms.as_mut().unwrap() -= 3 * 60 * 60 * 1000;
    crate::write_fold_journal(rig.store(), rig.id, &journal).unwrap();

    let (reached, saving) = channel();
    let (release, resume) = channel();
    let mut pause = Some((reached, resume));
    rig.proxy.hold_responses(Box::new(move |request| {
        if !operation(request, "v3.session_cas") {
            return None;
        }
        let (reached, resume) = pause.take()?;
        Some(Box::new(move || {
            let _ = reached.send(());
            let _ = resume.recv_timeout(Duration::from_secs(30));
        }))
    }));
    rig.proxy.take_requests();
    std::thread::scope(|scope| {
        let writer = scope.spawn(|| {
            for _ in 0..5 {
                rig.tick();
                std::thread::sleep(Duration::from_millis(300));
            }
        });
        saving.recv_timeout(Duration::from_secs(30)).unwrap();
        door_admit(&rig.state, rig.id, 3, b"two").unwrap();
        let _ = release.send(());
        writer.join().unwrap();
    });
    let requests = rig.proxy.take_requests();
    let saves = requests
        .iter()
        .filter(|request| operation(request, "v3.session_cas"));
    assert_eq!(saves.count(), 1, "{requests:#?}");
    let journal = crate::read_fold_journal(rig.store(), rig.id).unwrap();
    assert_eq!(journal.confirmed_last_seq, 1);
    assert_eq!(journal.outside_container_through, Some(2));
    let age = session_wall_now_ms() - journal.outside_container_since_unix_ms.unwrap();
    assert!(age < 60_000, "{age}");
    rig.close();
}

/// The file with the day's uploads only limits costs, so nothing in it may end the
/// journals for good.
#[test]
fn journal_writer_goes_on_with_a_damaged_or_future_day_count_real_worker() {
    let _kdf = crate::test_support::kdf();
    let _serial = SESSION_FIX_TESTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let Some(rig) = Rig::new(*b"journal-writer-c") else {
        return;
    };
    let ks = rig.ks();
    let file = rig
        .state
        .keystore
        .as_ref()
        .unwrap()
        .data_dir()
        .join(format!(
            "journal-upload-{}.json",
            crate::hex16(&ks.device_pseudonym)
        ));
    acquire(&rig, rig.id);
    let mut scheduler = SessionWriterScheduler::default();
    let contents = ["not json", r#"{"day":4000000,"bytes":200000000}"#];
    for (offset, contents) in contents.into_iter().enumerate() {
        std::fs::write(&file, contents).unwrap();
        door_admit(&rig.state, rig.id, offset as u64, b"a").unwrap();
        rig.state
            .session_background
            .journal_cadence
            .age_for_test(&ks, FIVE_MIN);
        let requests = tick(&rig, &mut scheduler);
        assert!(
            requests
                .iter()
                .any(|request| operation(request, "v3.tail_append")),
            "{contents}: {requests:#?}"
        );
    }
    rig.close();
}

#[test]
fn journal_writer_legacy_reader_closes_one_hour_of_fifteen_chat_passes_real_worker() {
    let _kdf = crate::test_support::kdf();
    let _serial = SESSION_FIX_TESTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let Some(rig) = Rig::new(*b"journal-writer-3") else {
        return;
    };
    let ks = rig.ks();
    let older = rig.second_computer();
    let older_key =
        ed25519_dalek::SigningKey::from_bytes(&older.state.enrollment().unwrap().device_seed)
            .verifying_key()
            .to_bytes();
    let older_key = crate::hex_bytes(&older_key);
    let chats: Vec<_> = (32..47).map(|id| [id; 16]).collect();
    for &id in &chats {
        acquire(&rig, id);
    }
    rig.change_cloud(&format!(
        "UPDATE v2_control_readers SET control_reader=3 WHERE pubkey=X'{older_key}'"
    ));
    let mut old = Cost::default();
    let mut journal = Cost::default();
    let mut scheduler = SessionWriterScheduler::default();
    for round in 0..24 {
        // Move only the writer's five-minute clocks; the tests do not age
        // the Worker tokens or the time bound into either device's lease.
        if round > 0 {
            rig.state
                .session_background
                .journal_cadence
                .age_for_test(&ks, FIVE_MIN);
        }
        if round == 2 {
            rig.change_cloud(&format!(
                "UPDATE v2_control_readers SET control_reader=4 WHERE pubkey=X'{older_key}'"
            ));
        }
        for &id in &chats {
            age_cycle(&rig, id);
            door_admit(&rig.state, id, round, b"x").unwrap();
        }
        let requests = tick(&rig, &mut scheduler);
        let claims: Vec<_> = requests
            .iter()
            .filter(|request| operation(request, "v3.journal_claim"))
            .collect();
        let appends = requests
            .iter()
            .filter(|request| operation(request, "v3.tail_append"))
            .count();
        if round < 12 {
            old.add(&requests);
            assert_eq!(claims.len(), usize::from(round == 0));
            if round == 0 {
                assert_eq!(claims[0].upstream_status, Some(409));
            }
            assert_eq!(appends, 0);
            assert_eq!(
                requests
                    .iter()
                    .filter(|request| operation(request, "v3.session_cas"))
                    .count(),
                15
            );
        } else {
            journal.add(&requests);
            assert_eq!(claims.len(), 1, "round {round}: {requests:#?}");
            assert_eq!(appends, 1, "round {round}: {requests:#?}");
            assert!(!requests
                .iter()
                .any(|request| operation(request, "v3.session_cas")));
        }
        for &id in &chats {
            assert_eq!(
                door_offsets(&rig.state, id).unwrap()["cloudOffset"],
                round + 1
            );
        }
    }
    println!("writer hour: ordinary={old:?}; journal={journal:?}");
    assert_eq!(journal.objects, 12);
    assert!(journal.requests <= 12 * 8 && journal.writes <= 12 * 70);
    assert!(
        old.objects > journal.objects
            && old.requests > journal.requests
            && old.writes > journal.writes
    );
    older.close();
    rig.close();
}

#[test]
fn journal_writer_does_not_hold_lanes_and_saves_rejected_entries_real_worker() {
    use std::{sync::mpsc::channel, time::Duration};
    let _kdf = crate::test_support::kdf();
    let _serial = SESSION_FIX_TESTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let Some(rig) = Rig::new(*b"journal-writer-4") else {
        return;
    };
    let rejected = [0x68; 16];
    let kept = [0x69; 16];
    let discarded = [0x6A; 16];
    let handed = [0x6C; 16];
    for id in [rig.id, rejected, kept, discarded, handed] {
        acquire(&rig, id);
        door_admit(&rig.state, id, 0, b"one").unwrap();
    }
    let trimmed = [0x6B; 16];
    acquire(&rig, trimmed);
    door_admit(&rig.state, trimmed, 0, b"a").unwrap();
    door_admit(&rig.state, trimmed, 1, b"b").unwrap();
    rig.state
        .drive_session_writer(&rig.target, &rig.ks(), trimmed, true)
        .unwrap();
    door_admit(&rig.state, trimmed, 2, b"c").unwrap();
    age_cycle(&rig, trimmed);
    let (reached, uploaded) = channel();
    let (release, resume) = channel();
    let mut pause = Some((reached, resume));
    rig.proxy.hold_responses(Box::new(move |request| {
        if request.method != "PUT" {
            return None;
        }
        let (reached, resume) = pause.take()?;
        Some(Box::new(move || {
            let _ = reached.send(());
            let _ = resume.recv_timeout(Duration::from_secs(30));
        }))
    }));
    rig.proxy.take_requests();
    std::thread::scope(|scope| {
        let writer = scope.spawn(|| rig.tick());
        uploaded.recv_timeout(Duration::from_secs(30)).unwrap();
        // The changed empty tail pointer invalidates the append without
        // changing either the chat's current head or writer binding.
        rig.change_cloud(&format!(
            "INSERT INTO v3_chat_tails(session_ref,copy_id,last_seq) VALUES(X'{}',X'01010101010101010101010101010101',0) ON CONFLICT(session_ref) DO UPDATE SET copy_id=excluded.copy_id",
            crate::hex16(&rejected)
        ));
        assert_eq!(
            door_admit(&rig.state, kept, 3, b"two").unwrap()["cloudOffset"],
            0
        );
        let cover = rig.door("session.cover", serde_json::json!({}));
        assert_eq!(cover["cloudOffset"], 3, "{cover}");
        let discard = crate::session_door::execute(
            &rig.state,
            "reserved:mc",
            "session.discard",
            &serde_json::json!({"sessionRef":crate::hex16(&discarded)}),
        )
        .unwrap();
        assert_eq!(discard["floor"], 3);
        crate::session_door::execute(
            &rig.state,
            "reserved:mc",
            "session.checkpoint",
            &serde_json::json!({"sessionRef":crate::hex16(&trimmed),"start":1,"end":2}),
        )
        .unwrap();
        let trim = crate::session_door::execute(
            &rig.state,
            "reserved:mc",
            "session.trim",
            &serde_json::json!({"sessionRef":crate::hex16(&trimmed),"floor":1}),
        )
        .unwrap();
        assert_eq!(trim["requestedFloor"], 1);
        let handoff = rig.state.session_handoff(&serde_json::json!({
            "sessionRef": crate::hex16(&handed), "workerUrl":rig.proxy.url(), "accountJwt":rig.target.jwt,
        })).unwrap();
        assert_eq!(handoff["leaseState"], "inactive");
        let _ = release.send(());
        writer.join().unwrap();
    });
    let requests = rig.proxy.take_requests();
    let append = requests
        .iter()
        .find(|request| operation(request, "v3.tail_append"))
        .expect("one append");
    assert_eq!(
        append.json_body.as_ref().unwrap()["entries"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
    assert_eq!(
        rig.store()
            .session_trim_status(trimmed, "reserved:mc")
            .unwrap()
            .requested_floor,
        1
    );
    assert_eq!(
        door_offsets(&rig.state, rejected).unwrap()["cloudOffset"],
        3
    );
    assert_eq!(
        crate::read_fold_journal(rig.store(), rejected)
            .unwrap()
            .confirmed_last_seq,
        1
    );
    let offset = door_offsets(&rig.state, kept).unwrap();
    assert_eq!(offset["durableOffset"], 6);
    assert_eq!(offset["cloudOffset"], 3);
    assert_eq!(
        crate::read_fold_journal(rig.store(), kept)
            .unwrap()
            .confirmed_last_seq,
        0
    );
    rig.state
        .session_background
        .journal_cadence
        .age_for_test(&rig.ks(), FIVE_MIN);
    rig.tick();
    assert_eq!(door_offsets(&rig.state, kept).unwrap()["cloudOffset"], 6);
    rig.close();
}

#[test]
fn journal_writer_limits_entry_count_and_plaintext_before_upload_real_worker() {
    let _kdf = crate::test_support::kdf();
    let _serial = SESSION_FIX_TESTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let Some(rig) = Rig::new(*b"journal-writer-5") else {
        return;
    };
    let chats: Vec<_> = (1..=66).map(|id| [id; 16]).collect();
    for (n, &id) in chats.iter().enumerate() {
        acquire(&rig, id);
        let size = match n {
            64 => 1_000,
            65 => 256 * 1024,
            _ => 1,
        };
        door_admit(&rig.state, id, 0, &vec![b'a'; size]).unwrap();
    }
    let mut scheduler = SessionWriterScheduler::default();
    let requests = tick(&rig, &mut scheduler);
    let append = requests
        .iter()
        .find(|request| operation(request, "v3.tail_append"))
        .unwrap();
    assert_eq!(
        append.json_body.as_ref().unwrap()["entries"]
            .as_array()
            .unwrap()
            .len(),
        64
    );
    for &id in &chats[64..] {
        assert_eq!(
            crate::read_fold_journal(rig.store(), id)
                .unwrap()
                .confirmed_last_seq,
            1
        );
    }
    for &id in &chats[..20] {
        door_admit(&rig.state, id, 1, &vec![b'b'; 225_000]).unwrap();
    }
    rig.state
        .session_background
        .journal_cadence
        .age_for_test(&rig.ks(), FIVE_MIN);
    let requests = tick(&rig, &mut scheduler);
    let append = requests
        .iter()
        .find(|request| operation(request, "v3.tail_append"))
        .unwrap();
    assert_eq!(
        append.json_body.as_ref().unwrap()["entries"]
            .as_array()
            .unwrap()
            .len(),
        18
    );
    assert_eq!(
        requests
            .iter()
            .filter(|request| operation(request, "v3.session_cas"))
            .count(),
        2
    );
    for &id in &chats[..20] {
        assert_eq!(
            door_offsets(&rig.state, id).unwrap()["cloudOffset"],
            225_001
        );
    }
    rig.close();
}

#[test]
fn journal_writer_respects_pause_metered_and_persisted_daily_limit_real_worker() {
    let _kdf = crate::test_support::kdf();
    let _serial = SESSION_FIX_TESTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let Some(rig) = Rig::new(*b"journal-writer-6") else {
        return;
    };
    let ks = rig.ks();
    acquire(&rig, rig.id);
    door_admit(&rig.state, rig.id, 0, b"one").unwrap();
    rig.store()
        .with_backup_app_write(ks.account_id, |write| {
            write.put_pause(engram_store::BackupPause {
                started_at_ms: session_wall_now_ms(),
                until_at_ms: None,
            })
        })
        .unwrap();
    let mut scheduler = SessionWriterScheduler::default();
    let assert_held = |requests: &[ProxiedRequest]| {
        assert!(!requests.iter().any(|request| request.method == "PUT"
            || operation(request, "v3.journal_claim")
            || operation(request, "v3.session_claim_batch")));
        assert_eq!(door_offsets(&rig.state, rig.id).unwrap()["cloudOffset"], 0);
    };
    assert_held(&tick(&rig, &mut scheduler));
    rig.store()
        .with_backup_app_write(ks.account_id, |write| write.clear_pause())
        .unwrap();
    *rig.state.signals.test_network.lock().unwrap() =
        Some(Box::new(|| crate::signals::Network::Metered));
    rig.state.signals.age();
    assert_held(&tick(&rig, &mut scheduler));

    let rig = rig.restart_with(|path| {
        let usage = path.join(format!(
            "journal-upload-{}.json",
            crate::hex16(&ks.device_pseudonym)
        ));
        let day = session_wall_now_ms() / (24 * 60 * 60 * 1000);
        std::fs::write(usage, format!(r#"{{"day":{day},"bytes":200000000}}"#)).unwrap();
    });
    recover(&rig, rig.id);
    let requests = tick(&rig, &mut scheduler);
    assert!(!requests
        .iter()
        .any(|request| operation(request, "v3.journal_claim")));
    assert!(requests
        .iter()
        .any(|request| operation(request, "v3.session_cas")));
    assert_eq!(door_offsets(&rig.state, rig.id).unwrap()["cloudOffset"], 3);
    rig.close();
}

#[test]
fn journal_writer_recovers_pending_notes_on_both_sides_of_append_real_worker() {
    use super::super::journal_writer::{AppendStop, TEST_APPEND_STOP};
    use std::panic::{catch_unwind, AssertUnwindSafe};
    let _kdf = crate::test_support::kdf();
    let _serial = SESSION_FIX_TESTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    for (index, stop, drop_reply) in [
        (0, AppendStop::BeforeSend, false),
        (1, AppendStop::BeforeConfirmation, true),
        (2, AppendStop::BeforeConfirmation, false),
    ] {
        let Some(rig) = Rig::new([0xA0 + index; 16]) else {
            return;
        };
        acquire(&rig, rig.id);
        door_admit(&rig.state, rig.id, 0, b"base").unwrap();
        rig.state
            .drive_session_writer(&rig.target, &rig.ks(), rig.id, false)
            .unwrap();
        assert_eq!(door_offsets(&rig.state, rig.id).unwrap()["cloudOffset"], 4);
        let rig = rig.restart();
        recover(&rig, rig.id);
        door_admit(&rig.state, rig.id, 4, b"tail").unwrap();
        // Compare rebinds over identical local WAL extensions. A covered WAL
        // and a WAL with an unsaved suffix use different existing head paths.
        let rig = rig.restart();
        let baseline = rig.requests(|| recover(&rig, rig.id));
        let earlier = (index == 2).then(|| rig.snapshot());
        let counts = |requests: &[ProxiedRequest]| {
            requests
                .iter()
                .filter(|request| request.method == "GET" && request.path.starts_with("/o/"))
                .count()
        };
        age_cycle(&rig, rig.id);
        if drop_reply {
            rig.proxy.set_fault(Some(Box::new(|request| {
                operation(request, "v3.tail_append").then_some(ProxyFault::DropResponse)
            })));
        }
        TEST_APPEND_STOP.set(Some(stop));
        assert!(
            catch_unwind(AssertUnwindSafe(|| rig.tick())).is_err(),
            "append did not reach the crash point"
        );
        rig.proxy.set_fault(None);
        assert_eq!(door_offsets(&rig.state, rig.id).unwrap()["cloudOffset"], 4);
        let mut rig = rig.restart();
        let restart = rig.requests(|| recover(&rig, rig.id));
        let expected = if stop == AppendStop::BeforeSend { 4 } else { 8 };
        assert_eq!(
            door_offsets(&rig.state, rig.id).unwrap()["cloudOffset"],
            expected
        );
        assert_eq!(
            counts(&baseline),
            counts(&restart),
            "the tail must not add an object GET: {restart:#?}"
        );
        age_cycle(&rig, rig.id);
        door_admit(&rig.state, rig.id, 8, b"next").unwrap();
        rig.tick();
        assert_eq!(door_offsets(&rig.state, rig.id).unwrap()["cloudOffset"], 12);
        let records =
            session::records::decode(&rig.store().read_session_wal(rig.id, 2, 3).unwrap()).unwrap();
        assert_eq!(
            records
                .iter()
                .map(|record| record.bytes.as_slice())
                .collect::<Vec<_>>(),
            [b"tail", b"next"]
        );
        if let Some(earlier) = earlier {
            let mut older = rig.copy(Some(&earlier));
            release_store_device_leases(&rig.state);
            rig.switch(&mut older);
            let restore = rig.requests(|| recover(&rig, rig.id));
            assert!(
                counts(&restore) > counts(&baseline),
                "the older database lacks the note for this journal"
            );
            assert_eq!(rig.store().session_wal_watermark(rig.id).unwrap(), 3);
            let imported =
                session::records::decode(&rig.store().read_session_wal(rig.id, 2, 3).unwrap())
                    .unwrap();
            assert_eq!(imported, records);
            assert_eq!(door_offsets(&rig.state, rig.id).unwrap()["cloudOffset"], 4);
            rig.switch(&mut older);
            older.close();
        }
        rig.close();
    }
}

#[test]
fn journal_writer_unknown_operation_uses_containers_across_restart_real_worker() {
    let _kdf = crate::test_support::kdf();
    let _serial = SESSION_FIX_TESTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let Some(rig) = Rig::new(*b"journal-writer-8") else {
        return;
    };
    acquire(&rig, rig.id);
    door_admit(&rig.state, rig.id, 0, b"one").unwrap();
    rig.proxy.set_fault(Some(Box::new(|request| {
        operation(request, "v3.tail_append").then_some(ProxyFault::UnknownOperation)
    })));
    let requests = tick(&rig, &mut SessionWriterScheduler::default());
    assert!(requests
        .iter()
        .any(|request| operation(request, "v3.tail_append")));
    assert!(requests
        .iter()
        .any(|request| operation(request, "v3.session_cas")));
    assert_eq!(door_offsets(&rig.state, rig.id).unwrap()["cloudOffset"], 3);
    rig.proxy.set_fault(None);

    let rig = rig.restart();
    recover(&rig, rig.id);
    door_admit(&rig.state, rig.id, 3, b"two").unwrap();
    age_cycle(&rig, rig.id);
    let requests = tick(&rig, &mut SessionWriterScheduler::default());
    assert!(!requests
        .iter()
        .any(|request| operation(request, "v3.journal_claim")));
    assert!(requests
        .iter()
        .any(|request| operation(request, "v3.session_cas")));
    assert_eq!(door_offsets(&rig.state, rig.id).unwrap()["cloudOffset"], 6);
    rig.close();
}

#[test]
fn journal_writer_restart_skips_local_floor_after_mismatched_note_real_worker() {
    let _kdf = crate::test_support::kdf();
    let _serial = SESSION_FIX_TESTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let Some(rig) = Rig::new(*b"journal-floor---") else {
        return;
    };
    acquire(&rig, rig.id);
    crate::session_door::execute(
        &rig.state,
        "reserved:other",
        "session.admit",
        &serde_json::json!({"sessionRef":crate::hex16(&rig.id),"fromOffset":0,"bytes":"61"}),
    )
    .unwrap();
    rig.state
        .drive_session_writer(&rig.target, &rig.ks(), rig.id, true)
        .unwrap();
    let saved = rig.container().unwrap().head;
    assert!(saved.seq > 0);
    door_admit(&rig.state, rig.id, 0, b"old").unwrap();
    age_cycle(&rig, rig.id);
    let appended = tick(&rig, &mut SessionWriterScheduler::default());
    let append = appended
        .iter()
        .find(|r| operation(r, "v3.tail_append"))
        .unwrap();
    let object = append.json_body.as_ref().unwrap()["object"]["object_id"]
        .as_str()
        .unwrap();
    assert_eq!(door_offsets(&rig.state, rig.id).unwrap()["cloudOffset"], 3);
    assert_eq!(rig.container().unwrap().head, saved);
    let earlier = rig.snapshot();

    // Keep the discard pending so that the cloud still names the old tail.
    assert_eq!(
        rig.door("session.discard", serde_json::json!({}))["floor"],
        3
    );
    assert_eq!(
        rig.store()
            .session_stream_read_floor(rig.id, "reserved:mc")
            .unwrap()
            .unwrap()
            .0,
        3
    );
    let id = rig.id;
    let rig = rig.restart_with(|path| {
        let db = rusqlite::Connection::open(path.join("store.db")).unwrap();
        db.execute("ATTACH DATABASE ?1 AS earlier", [earlier.to_str().unwrap()])
            .unwrap();
        // A restored tail note with a different cloud copy ID forces read-back.
        db.execute(
            "INSERT INTO session_cloud_tails
                    SELECT session_ref,object_id,?1,base_head,last_seq,stream_ends,checked_instance
                    FROM earlier.session_cloud_tails",
            [[0xEE; 16]],
        )
        .unwrap();
        // Keep the WAL slot but make its hidden bytes disagree with the
        // journal, so incorrectly comparing below the floor fails the bind.
        let hidden = session::records::encode(&session::records::Record {
            stream: "reserved:mc".into(),
            offset: 0,
            bytes: b"xxx".to_vec(),
        })
        .unwrap();
        let changed: usize = [
            "session_original_wal_records",
            "session_generation_wal_records",
        ]
        .into_iter()
        .map(|table| {
            db.execute(
                &format!("UPDATE {table} SET bytes=?2 WHERE session_ref=?1 AND seq=2"),
                rusqlite::params![id, hidden],
            )
            .unwrap()
        })
        .sum();
        assert_eq!(changed, 1);
    });
    let requests = rig.requests(|| recover(&rig, rig.id));
    assert!(requests
        .iter()
        .any(|r| r.method == "GET" && r.path == format!("/o/{object}")));
    assert_eq!(
        rig.store()
            .session_stream_read_floor(rig.id, "reserved:mc")
            .unwrap()
            .unwrap()
            .0,
        3
    );
    assert_eq!(
        door_admit(&rig.state, rig.id, 3, b"new").unwrap()["durableOffset"],
        6
    );
    rig.close();
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum DamagedJournal {
    TailOnly,
    ContainerAndTail,
    NoteOnly,
    MiddleAndNote,
    EndAndNote,
    HigherWatermark,
}

fn repair_journal(case: DamagedJournal) {
    use engram_store::repair::{Circumstances, EnrolledComputer};
    use serde_json::json;

    const SIZE: usize = 3000;
    let _kdf = crate::test_support::kdf();
    let _serial = SESSION_FIX_TESTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let _clock = RestartClock;
    let Some(rig) = Rig::new([0xA0 + case as u8; 16]) else {
        return;
    };
    let id = rig.id;
    let ks = rig.ks();
    let circumstances = Circumstances {
        enrolled: Some(EnrolledComputer {
            account_id: ks.account_id,
            device: ks.device_pseudonym,
        }),
        newest_backup: None,
    };
    acquire(&rig, id);
    let records = [
        vec![0x31; SIZE],
        vec![0x42; SIZE],
        vec![0x53; SIZE],
        vec![0x64; SIZE],
    ];
    for (n, record) in records.iter().enumerate() {
        door_admit(&rig.state, id, (n * SIZE) as u64, record).unwrap();
        if n == 0 && case == DamagedJournal::ContainerAndTail {
            rig.state
                .drive_session_writer(&rig.target, &ks, id, true)
                .unwrap();
        }
    }
    age_cycle(&rig, id);
    let requests = tick(&rig, &mut SessionWriterScheduler::default());
    let append = requests
        .iter()
        .find(|r| operation(r, "v3.tail_append"))
        .unwrap();
    let object = append.json_body.as_ref().unwrap()["object"]["object_id"]
        .as_str()
        .unwrap();
    assert_eq!(
        door_offsets(&rig.state, id).unwrap()["cloudOffset"],
        4 * SIZE
    );
    let object_bytes = crate::hex_to_16(object).unwrap();
    let has_note = |db: &rusqlite::Connection| {
        db.query_row(
        "SELECT EXISTS(SELECT 1 FROM session_cloud_tails WHERE session_ref=?1 AND checked_instance IS NOT NULL)",
        [id], |row| row.get::<_, bool>(0),
    ).unwrap()
    };
    let snapshot = rig.snapshot();
    expire_holder(&rig, id);
    let rig = rig.restart_with(|path| {
        let db_path = path.join("store.db");
        {
            let db = rusqlite::Connection::open(&db_path).unwrap();
            assert!(has_note(&db));
            if case == DamagedJournal::EndAndNote {
                // A sequence floor can outlive a record when a damaged
                // stream now starts after zero. The last record falls under it.
                db.execute("INSERT INTO session_sequence_floors(session_ref,floor) VALUES(?1,4)
                            ON CONFLICT(session_ref) DO UPDATE SET floor=4", [id]).unwrap();
            }
        }
        let wal = engram_store::test_history_tables().records;
        if matches!(case, DamagedJournal::MiddleAndNote | DamagedJournal::EndAndNote | DamagedJournal::HigherWatermark) {
            destroy_pages(path, wal, &records[1][..128]);
        }
        if matches!(case, DamagedJournal::TailOnly | DamagedJournal::ContainerAndTail | DamagedJournal::EndAndNote) {
            destroy_pages(path, wal, &records[3][..128]);
        }
        if matches!(case, DamagedJournal::NoteOnly | DamagedJournal::MiddleAndNote | DamagedJournal::EndAndNote) {
            destroy_pages(path, "session_cloud_tails", &object_bytes);
        }
        let counts = repair_damaged(path, circumstances);
        let db = rusqlite::Connection::open(&db_path).unwrap();
        assert!(!has_note(&db), "{case:?}, {counts:?}");
        if matches!(case, DamagedJournal::TailOnly | DamagedJournal::ContainerAndTail | DamagedJournal::HigherWatermark) {
            assert_eq!(counts.only_in_cloud, 1, "{case:?}, {counts:?}");
        }
        if case == DamagedJournal::NoteOnly {
            assert_eq!(counts.compared_with_cloud, 1, "{counts:?}");
        }
        if matches!(case, DamagedJournal::MiddleAndNote | DamagedJournal::EndAndNote) {
            assert_eq!(counts.missing_earlier_part, 1, "{case:?}, {counts:?}");
        }
        if case == DamagedJournal::HigherWatermark {
            // Restore a stale note and sequence floor. Lease verification
            // must confirm that the actual records, not just numbers, are here.
            db.execute("ATTACH DATABASE ?1 AS earlier", [snapshot.to_str().unwrap()]).unwrap();
            db.execute("INSERT INTO session_cloud_tails SELECT * FROM earlier.session_cloud_tails WHERE session_ref=?1", [id]).unwrap();
            db.execute("INSERT INTO session_sequence_floors VALUES(?1,4)
                        ON CONFLICT(session_ref) DO UPDATE SET floor=4", [id]).unwrap();
        }
    });
    session::device_lease::TEST_INSTANCE_ID.set(Some([0xBD; 16]));
    assert_eq!(door_offsets(&rig.state, id).unwrap()["cloudOffset"], 0);
    if matches!(
        case,
        DamagedJournal::EndAndNote | DamagedJournal::HigherWatermark
    ) {
        assert_eq!(rig.store().session_wal_watermark(id).unwrap(), 4);
        assert!(rig.store().read_held_session_wal(id, 4).unwrap().is_none());
    }
    let requests = rig.requests(|| acquire(&rig, id));
    assert!(requests
        .iter()
        .any(|r| r.method == "GET" && r.path == format!("/o/{object}")));
    let first = if matches!(
        case,
        DamagedJournal::MiddleAndNote | DamagedJournal::EndAndNote
    ) {
        2
    } else {
        0
    };
    if first != 0 {
        let below = crate::session_door::execute(
            &rig.state,
            "reserved:mc",
            "session.read",
            &json!({"sessionRef":crate::hex16(&id),"fromOffset":0,"limit":1}),
        )
        .unwrap_err();
        assert_eq!(below["error"], "below_floor");
    }
    let read = rig.door(
        "session.read",
        json!({"fromOffset":first * SIZE,"limit":4 * SIZE}),
    );
    assert_eq!(
        read["bytes"],
        crate::hex_bytes(&records[first..].concat()),
        "{case:?}"
    );
    assert_eq!(read["streamEnd"], 4 * SIZE);
    assert!(
        door_offsets(&rig.state, id).unwrap()["cloudOffset"]
            .as_u64()
            .unwrap()
            < (4 * SIZE) as u64
    );
    assert_eq!(
        door_admit(&rig.state, id, (4 * SIZE) as u64, b"next").unwrap()["durableOffset"],
        4 * SIZE + 4
    );
    rig.close();
}

#[test]
fn journal_repair_recovers_tail_only_chat_real_worker() {
    repair_journal(DamagedJournal::TailOnly);
}

#[test]
fn journal_repair_recovers_saved_head_and_tail_real_worker() {
    repair_journal(DamagedJournal::ContainerAndTail);
}

#[test]
fn journal_repair_compares_tail_when_only_note_is_lost_real_worker() {
    repair_journal(DamagedJournal::NoteOnly);
}

#[test]
fn journal_repair_resumes_above_middle_loss_without_note_real_worker() {
    repair_journal(DamagedJournal::MiddleAndNote);
}

#[test]
fn journal_repair_recovers_end_below_sequence_floor_without_note_real_worker() {
    repair_journal(DamagedJournal::EndAndNote);
}

#[test]
fn journal_repair_does_not_count_stale_note_with_higher_watermark_real_worker() {
    repair_journal(DamagedJournal::HigherWatermark);
}
