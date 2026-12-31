use super::*;

fn age_last_write(rig: &Rig) -> rusqlite::Connection {
    let db = rusqlite::Connection::open(rig.path.join("store.db")).unwrap();
    db.execute(
        "UPDATE session_activity_v3 SET written_at_ms=1000 WHERE session_ref=?1",
        [rig.id],
    )
    .unwrap();
    db
}

impl Rig {
    /// What a person does on the backup page.
    pub(super) fn pause(&self, on: bool) {
        self.store()
            .with_backup_app_write(self.ks().account_id, |write| {
                if on {
                    write.put_pause(engram_store::BackupPause {
                        started_at_ms: cloud::SESSION_TEST_NOW_MS.get().unwrap(),
                        until_at_ms: None,
                    })
                } else {
                    write.clear_pause().map(drop)
                }
            })
            .unwrap();
    }
}

#[test]
fn a_lapsed_idle_chat_releases_for_the_other_computer_real_worker() {
    let _kdf = kdf();
    let _serial = serial();
    let _folds = SmallFolds::new();
    let (mut rig, mut second) = computers!(*b"lapsed-idle-chat");
    rig.on_both(&mut second);
    rig.goes_on(OLD, OLD + 1);
    rig.lapse();
    drop(age_last_write(&rig));
    session_fix_acquire(&rig.state, &rig.target, *b"other-lease-chat");
    let start = cloud::SESSION_TEST_NOW_MS.get().unwrap();
    let ticks = |start: u64| {
        let mut scheduler = SessionWriterScheduler::default();
        for seconds in [0, 31, 62, 93] {
            cloud::SESSION_TEST_NOW_MS.set(Some(start + seconds * 1_000));
            rig.state
                .session_writer_scheduler_tick(&rig.target, &mut scheduler);
        }
    };
    ticks(start);
    assert_eq!(rig.lease(), Some(engram_store::LeaseState::Inactive));

    // If the answer to that release had been lost, the next look finds that
    // nobody holds the chat, and doesn't bind it only to release it again.
    rusqlite::Connection::open(rig.path.join("store.db"))
        .unwrap()
        .execute(
            "UPDATE lease_state SET state='local_only',loss_cause='expired' WHERE session_ref=?1",
            [rig.id],
        )
        .unwrap();
    let sent = rig.requests(|| ticks(start + 100_000));
    let sent: Vec<_> = sent.iter().filter_map(operation).collect();
    assert!(!sent.is_empty());
    assert!(!sent.contains(&"v3.container_bind"), "{sent:?}");
    rig.switch(&mut second);
    rig.bound();
    rig.admit((OLD + 1) * LEN, &said(OLD + 1, OLD + 2));
    second.close();
    rig.close();
}

#[test]
fn lapsed_idle_recovery_does_not_take_a_foreign_lease_real_worker() {
    let _kdf = kdf();
    let _serial = serial();
    let _folds = SmallFolds::new();
    let (mut rig, mut second) = computers!(*b"lapsed-now-owned");
    rig.on_both(&mut second);
    rig.goes_on(OLD, OLD + 1);
    rig.lapse();
    drop(age_last_write(&rig));
    rig.switch(&mut second);
    rig.bound();
    rig.goes_on(OLD + 1, OLD + 2);

    rig.switch(&mut second);
    rig.tick();
    assert_eq!(rig.lease(), Some(engram_store::LeaseState::LocalOnly));
    assert_eq!(
        rig.container().unwrap().holder_device.0,
        second.state.enrollment().unwrap().device_pseudonym
    );
    rig.switch(&mut second);
    rig.admit((OLD + 2) * LEN, &said(OLD + 2, OLD + 3));
    second.close();
    rig.close();
}

#[test]
fn lapsed_idle_recovery_paces_600_chats_and_obeys_upload_holds_real_worker() {
    use crate::backup_app::credit::Exhausted;

    let _kdf = kdf();
    let _serial = serial();
    let Some(rig) = Rig::new(*b"lapsed-idle-600!") else {
        return;
    };
    session_fix_acquire(&rig.state, &rig.target, rig.id);
    rig.goes_on(0, 1);
    rig.lapse();
    let mut db = age_last_write(&rig);
    let tx = db.transaction().unwrap();
    for session in 0..599u16 {
        let mut id = [0xaa; 16];
        id[..2].copy_from_slice(&session.to_le_bytes());
        tx.execute(
            "INSERT INTO lease_state(session_ref,state,classification_term,updated_at,loss_cause)
                    VALUES(?1,'local_only',1,0,'expired')",
            [id],
        )
        .unwrap();
    }
    tx.commit().unwrap();

    let account = rig.ks().account_id;
    let start = cloud::SESSION_TEST_NOW_MS.get().unwrap();
    let tick = |scheduler: &mut SessionWriterScheduler| {
        rig.state
            .session_writer_scheduler_tick(&rig.target, scheduler)
    };
    let assert_held = || {
        assert!(rig
            .requests(|| tick(&mut SessionWriterScheduler::default()))
            .is_empty());
        assert_eq!(rig.lease(), Some(engram_store::LeaseState::LocalOnly));
    };
    rig.pause(true);
    assert_held();
    rig.pause(false);
    *rig.state.signals.test_network.lock().unwrap() = Some(Box::new(|| signals::Network::Metered));
    rig.state.signals.last.lock().unwrap().take();
    assert_held();
    *rig.state.signals.test_network.lock().unwrap() =
        Some(Box::new(|| signals::Network::Unmetered));
    rig.state.signals.last.lock().unwrap().take();
    let refusal = json!({"code":"credit_exhausted","detail":{"sinceMs":1,"deleteAfterMs":2_000_000_000_000u64}});
    let credit = &rig.state.backup_usage_cache.credit;
    credit.refused(
        account,
        start,
        Exhausted::parse(402, &refusal.to_string()).unwrap(),
    );
    assert_held();

    let mut scheduler = SessionWriterScheduler::default();
    let before = rig.store().test_sql_total_changes().unwrap();
    let sent = rig.requests(|| {
        for seconds in [61, 62, 91, 120] {
            cloud::SESSION_TEST_NOW_MS.set(Some(start + seconds * 1_000));
            tick(&mut scheduler);
        }
    });
    let written = rig.store().test_sql_total_changes().unwrap() - before;
    println!(
        "600 lapsed chats, first minute: {} cloud requests, {written} local rows written",
        sent.len()
    );
    assert_eq!(rig.lease(), Some(engram_store::LeaseState::Inactive));
    assert_eq!(
        db.query_row(
            "SELECT count(*) FROM lease_state WHERE loss_cause='expired' AND state='local_only'",
            [],
            |row| row.get::<_, i64>(0)
        )
        .unwrap(),
        599
    );
    assert!(sent.len() < 60 && written < 60);
    drop(db);
    rig.close();
}
