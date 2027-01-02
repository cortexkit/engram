use super::*;
use cortexkit_store_types::{Isolation, StorageBackend};

const SESSION: [u8; 16] = [0x71; 16];
const STREAM: &str = "reserved:mc";

#[test]
fn journal_tail_import_and_admission_commit_together_without_cloud_coverage() {
    let f = Fixture::new();
    let s = &f.store;
    append(s, STREAM, b"head");
    s.put_writer_uploaded_through(SESSION, 1).unwrap();
    lease(s, LeaseState::TakeoverVerify);
    let first = frame(STREAM, 4, b"tail");
    let bad = frame(STREAM, 20, b"gap");
    assert!(s
        .finish_verified_takeover_with_tail(
            SESSION,
            1,
            None,
            Some(1),
            LeasePubOk::Ok,
            None,
            &[(2, first.clone()), (3, bad)],
        )
        .is_err());
    assert_eq!(
        s.get_lease_state(SESSION).unwrap().unwrap().state,
        LeaseState::TakeoverVerify
    );
    assert!(s.session_wal_page(SESSION, 2, 1).unwrap().is_empty());
    assert!(s
        .finish_verified_takeover_with_tail(
            SESSION,
            1,
            None,
            Some(1),
            LeasePubOk::Ok,
            None,
            &[(2, first.clone())],
        )
        .unwrap());
    assert_eq!(
        s.get_lease_state(SESSION).unwrap().unwrap().state,
        LeaseState::Active
    );
    assert_eq!(s.session_wal_page(SESSION, 2, 2).unwrap(), [(2, first)]);
    assert_eq!(s.durable_watermark(SESSION).unwrap(), Some(2));
    assert_eq!(s.writer_uploaded_through(SESSION).unwrap(), Some(1));
}

#[test]
fn journal_loss_observation_and_pending_confirmation_survive_restart() {
    let reopen = |mut fixture: Fixture| {
        fixture.keep_dir = true;
        let dir = fixture.dir.clone();
        drop(fixture);
        Fixture {
            store: EngramStore::open(&descriptor(&dir)).unwrap(),
            dir,
            keep_dir: false,
        }
    };
    let f = Fixture::new();
    let object = [4; 16];
    let elapsed = 86_400_000;
    assert_eq!(
        f.store
            .first_missing_journal_observation(SESSION, object, 5)
            .unwrap(),
        5
    );
    let f = reopen(f);
    let reopened = &f.store;
    assert_eq!(
        reopened
            .first_missing_journal_observation(SESSION, object, 5 + elapsed)
            .unwrap(),
        5
    );
    let next = [5; 16];
    assert_eq!(
        reopened
            .first_missing_journal_observation(SESSION, next, 10 + elapsed)
            .unwrap(),
        10 + elapsed
    );
    let loss = JournalLoss {
        copy_id: Some([6; 16]),
        object_id: next,
        head_hash: None,
        first_seq: 1,
        last_seq: 2,
        reason: JournalLossReason::Missing,
        time_ms: 10 + 2 * elapsed,
    };
    reopened.stage_journal_loss(SESSION, &loss).unwrap();
    assert!(reopened.session_journal_losses(SESSION).unwrap().is_empty());
    let f = reopen(f);
    let reopened = &f.store;
    assert_eq!(
        reopened.pending_journal_loss(SESSION).unwrap(),
        Some(loss.clone())
    );
    assert!(reopened.confirm_journal_loss(SESSION, next).unwrap());
    assert!(!reopened.confirm_journal_loss(SESSION, next).unwrap());
    assert_eq!(reopened.session_journal_losses(SESSION).unwrap(), [loss]);
}

#[test]
fn session_has_local_state_detects_each_table_independently() {
    let f = Fixture::new();
    let s = &f.store;
    assert!(!s.session_has_local_state(SESSION).unwrap());
    for (table, columns, values) in [
        ("lease_state", "state,updated_at", "'inactive',0"),
        (crate::test_history_tables().records, "seq,bytes", "1,X'00'"),
        (
            crate::test_history_tables().index,
            "seq,stream,start_offset,end_offset,sha_chaining,sha_tail",
            "1,'S',0,1,zeroblob(32),X'00'",
        ),
        (
            crate::test_history_tables().offsets,
            "stream,end_offset",
            "'S',1",
        ),
        (
            "session_roots",
            "last_verified_token_hash,token_seq",
            "zeroblob(32),1",
        ),
        (
            "session_protected_unions",
            "token_object_id,token_seq,roots",
            "zeroblob(16),1,X''",
        ),
        ("session_confirmed_state", "data", "X'00'"),
        ("session_watermarks", "durable_watermark,updated_at", "1,0"),
        ("writer_upload_watermarks", "uploaded_through", "1"),
        ("writer_fold_state", "barrier_count", "0"),
        (
            "writer_fold_watermarks",
            "covered_through,retention_floor,completed_token_seq,completed_header_hash",
            "1,1,1,zeroblob(32)",
        ),
    ] {
        s.inner
            .with_conn(|conn| {
                conn.execute(
                    &format!("INSERT INTO {table}(session_ref,{columns}) VALUES(?1,{values})"),
                    [SESSION],
                )?;
                Ok(())
            })
            .unwrap();
        assert!(s.session_has_local_state(SESSION).unwrap(), "{table}");
        assert!(!s.session_has_local_state([0x72; 16]).unwrap(), "{table}");
        s.inner
            .with_conn(|conn| {
                conn.execute(
                    &format!("DELETE FROM {table} WHERE session_ref=?1"),
                    [SESSION],
                )?;
                Ok(())
            })
            .unwrap();
        assert!(!s.session_has_local_state(SESSION).unwrap(), "{table}");
    }
}

struct Fixture {
    dir: std::path::PathBuf,
    store: EngramStore,
    keep_dir: bool,
}

#[test]
fn offsets_signals_cover_trim_prune_takeover_and_compaction_journals() {
    let f = fixture();
    let s = &f.store;
    let check = |path: &str, action: &dyn Fn()| {
        crate::tests::expect_offsets_wake(s, SESSION, path, action);
    };
    check("trim request", &|| {
        s.request_session_trim(SESSION, STREAM, 100, 3).unwrap();
    });
    let compact = plan(s, 100);
    check("compaction publication", &|| {
        s.put_writer_compaction_plan(SESSION, &compact, b"{}")
            .unwrap();
    });
    check("compaction discard", &|| {
        s.discard_writer_compaction_plan(SESSION, compact.token_header_hash, b"{}")
            .unwrap();
    });
    s.put_writer_compaction_plan(SESSION, &compact, b"{}")
        .unwrap();
    check("compaction confirmation", &|| {
        s.complete_writer_fold_plan(SESSION, compact.token_header_hash)
            .unwrap();
    });
    s.put_session_root(&SessionRootRow {
        session_ref: SESSION,
        last_verified_token_hash: [1; 32],
        token_seq: 2,
    })
    .unwrap();
    check("prune", &|| {
        assert!(s.prune_session_below_floors(SESSION, 2).unwrap() > 0);
    });
    lease(s, LeaseState::TakeoverVerify);
    let confirmed = s.session_confirmed_state(SESSION).unwrap().unwrap();
    check("takeover confirmation", &|| {
        s.begin_takeover_import(SESSION, Some(&confirmed), &Default::default())
            .unwrap();
    });
}
impl Fixture {
    fn new() -> Self {
        Self::with_chain(MIGRATIONS)
    }

    fn with_chain(chain: &'static [Migration]) -> Self {
        // A per-process counter keeps parallel fixtures apart: the system clock
        // on macOS ticks in microseconds, so two tests can read the same time.
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "engram-retention-{}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos(),
            NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let store = EngramStore::open_with_chain(&descriptor(&dir), chain).unwrap();
        Self {
            dir,
            store,
            keep_dir: false,
        }
    }
}

#[test]
fn discard_migration_upgrades_v72_without_changing_session_history() {
    let old = &MIGRATIONS[..MIGRATIONS.partition_point(|m| m.version <= 72)];
    assert_eq!(old.last().unwrap().version, 72);
    let mut f = Fixture::with_chain(old);
    append(&f.store, STREAM, b"existing v72 record");
    let dir = f.dir.clone();
    f.keep_dir = true;
    drop(f);
    let f = Fixture {
        store: EngramStore::open(&descriptor(&dir)).unwrap(),
        dir,
        keep_dir: false,
    };
    assert_eq!(held_seqs(&f.store), [1]);
    assert_eq!(f.store.session_stream_offsets(SESSION).unwrap()[STREAM], 19);
    assert!(f.store.pending_session_discard_prunes().unwrap().is_empty());
    assert_eq!(
        f.store
            .discard_session_stream(SESSION, STREAM, false, false)
            .unwrap(),
        19
    );
}

#[test]
fn discard_prune_resumes_from_its_saved_cursor_after_restart() {
    let mut f = Fixture::new();
    for _ in 0..96 {
        append(&f.store, STREAM, b"d");
        append(&f.store, "other", b"p");
    }
    f.store
        .discard_session_stream(SESSION, STREAM, false, false)
        .unwrap();
    assert!(f
        .store
        .prune_session_discard_batch(SESSION, STREAM)
        .unwrap());
    let cursor = |s: &EngramStore| {
        s.inner
            .with_conn(|conn| {
                conn.query_row(
        "SELECT prune_cursor FROM session_discard_requests WHERE session_ref=?1 AND stream=?2",
        params![SESSION, STREAM], |row| row.get::<_, Option<i64>>(0))
            })
            .unwrap()
    };
    assert_eq!(cursor(&f.store), Some(65));
    assert_eq!(held_seqs(&f.store).len(), 160);
    let dir = f.dir.clone();
    f.keep_dir = true;
    drop(f);
    let f = Fixture {
        store: EngramStore::open(&descriptor(&dir)).unwrap(),
        dir,
        keep_dir: false,
    };
    assert_eq!(
        f.store.pending_session_discard_prunes().unwrap(),
        vec![(SESSION, STREAM.into())]
    );
    assert_eq!(cursor(&f.store), Some(65));
    assert!(f
        .store
        .prune_session_discard_batch(SESSION, STREAM)
        .unwrap());
    assert_eq!(cursor(&f.store), Some(129));
    while f
        .store
        .prune_session_discard_batch(SESSION, STREAM)
        .unwrap()
    {}
    assert!(f.store.pending_session_discard_prunes().unwrap().is_empty());
    assert_eq!(
        held_seqs(&f.store),
        (2..=192).step_by(2).collect::<Vec<_>>()
    );
    assert_eq!(f.store.session_wal_watermark(SESSION).unwrap(), 192);
    assert_eq!(
        f.store
            .session_stream_digest(SESSION, STREAM, 96)
            .unwrap()
            .unwrap()
            .digest,
        running(&[b'd'; 96]).finish()
    );
}

#[test]
fn cloud_discard_without_a_live_lease_queues_new_work_and_upgrades_local_only_replays() {
    for (held, replay) in [LeaseState::Inactive, LeaseState::LocalOnly]
        .into_iter()
        .flat_map(|held| [(held, true), (held, false)])
    {
        let f = Fixture::new();
        let s = &f.store;
        lease(s, held);
        append(s, STREAM, b"already durable");
        if replay {
            s.discard_session_stream(SESSION, STREAM, false, false)
                .unwrap();
            while s.prune_session_discard_batch(SESSION, STREAM).unwrap() {}
            assert!(!s.session_discard_upload_pending(SESSION).unwrap());
        }
        assert_eq!(
            s.discard_session_stream(SESSION, STREAM, true, false)
                .unwrap(),
            15
        );
        assert!(
            s.session_discard_upload_pending(SESSION).unwrap(),
            "{held:?} replay={replay}"
        );
        assert_eq!(
            s.session_cloud_discard_target(SESSION, STREAM).unwrap(),
            Some(15)
        );
        if replay {
            assert!(s.pending_session_discard_prunes().unwrap().is_empty());
        }
    }
}

#[test]
fn unqueued_discards_are_repaired_in_bounded_pages_only_for_backed_up_sessions() {
    let f = Fixture::new();
    let s = &f.store;
    let streams: Vec<_> = (0..65).map(|i| format!("reserved:s{i:02}")).collect();
    for stream in &streams {
        append(s, stream, b"message");
        s.discard_session_stream(SESSION, stream, false, false)
            .unwrap();
    }
    assert_eq!(s.requeue_unqueued_session_discards(None).unwrap(), None);
    assert!(!s.session_discard_upload_pending(SESSION).unwrap());

    s.put_writer_uploaded_through(SESSION, 65).unwrap();
    let mut after = None;
    for bound in [32, 64, 65] {
        after = s
            .requeue_unqueued_session_discards(
                after
                    .as_ref()
                    .map(|(id, stream): &([u8; 16], String)| (*id, stream.as_str())),
            )
            .unwrap();
        for (i, stream) in streams.iter().enumerate() {
            assert_eq!(
                s.session_cloud_discard_target(SESSION, stream).unwrap(),
                (i < bound).then_some(7)
            );
        }
    }
    assert!(after.is_none());
    assert!(s.requeue_unqueued_session_discards(None).unwrap().is_none());
}

#[test]
fn a_later_cloud_start_is_familiar_only_with_the_same_running_hash() {
    let signed = |chaining: u8, tail: &[u8]| SessionStream {
        label: STREAM.into(),
        floor: 100,
        end: 200,
        sha_chaining: [chaining; 32],
        sha_tail: tail.to_vec(),
    };
    let state = SessionConfirmedState {
        last_seq: 2,
        streams: vec![signed(1, b"tail")],
        reservations: Vec::new(),
    };
    let familiar = |other: &SessionStream| {
        confirmed_split_start(Some(&state), STREAM, 40, Some(other)).is_some()
    };
    assert!(familiar(&signed(1, b"tail")));
    assert!(!familiar(&signed(2, b"tail")));
    assert!(!familiar(&signed(1, b"other")));
}

#[test]
fn only_lapsed_chats_that_have_been_quiet_are_due_newest_first() {
    let f = Fixture::new();
    f.store
        .inner
        .with_conn_fenced(|conn| {
            for (id, written_at_ms) in [(1u8, 100), (2, 200), (3, 300), (4, 200)] {
                conn.execute(
                    "INSERT INTO lease_state(session_ref,state,classification_term,updated_at,loss_cause)
                     VALUES(?1,'local_only',1,0,'expired')",
                    [[id; 16]],
                )?;
                conn.execute(
                    "INSERT INTO session_activity_v3(session_ref,written_at_ms) VALUES(?1,?2)",
                    params![[id; 16], written_at_ms],
                )?;
            }
            Ok(())
        })
        .unwrap();
    let mut due = Vec::new();
    let mut after = None;
    while let Some(next) = f.store.next_idle_lapsed_session(200, after).unwrap() {
        due.push((next.0, next.1[0]));
        after = Some(next);
    }
    assert_eq!(due, [(200, 2), (200, 4), (100, 1)]);
}

#[test]
fn an_unqueued_discard_of_a_chat_that_was_handed_over_stays_local() {
    let f = Fixture::new();
    let s = &f.store;
    append(s, STREAM, b"message");
    s.discard_session_stream(SESSION, STREAM, false, false)
        .unwrap();
    s.put_writer_uploaded_through(SESSION, 1).unwrap();
    let handed_off = |sql: &str| {
        s.inner
            .with_conn_fenced(|conn| conn.execute(sql, params![SESSION, [40u8; 16]]))
            .unwrap()
    };
    handed_off("INSERT INTO session_handed_off(session_ref,cut_id) VALUES(?1,?2)");
    s.requeue_unqueued_session_discards(None).unwrap();
    assert_eq!(
        s.session_cloud_discard_target(SESSION, STREAM).unwrap(),
        None
    );

    handed_off("DELETE FROM session_handed_off WHERE session_ref=?1 AND cut_id=?2");
    s.requeue_unqueued_session_discards(None).unwrap();
    assert_eq!(
        s.session_cloud_discard_target(SESSION, STREAM).unwrap(),
        Some(7)
    );
}

#[test]
fn a_discard_requests_a_covering_fold_only_for_an_uploaded_unfolded_target() {
    let f = Fixture::new();
    let s = &f.store;
    append(s, STREAM, b"a");
    mirror(s, &state(1, 1));
    append(s, STREAM, b"b");
    append(s, STREAM, b"c");
    s.discard_session_stream(SESSION, STREAM, true, false)
        .unwrap();
    append(s, "reserved:peer", b"still local");

    assert!(!s.session_discard_needs_covering_fold(SESSION, 2).unwrap());
    assert!(s.session_discard_needs_covering_fold(SESSION, 3).unwrap());
    mirror(s, &state(3, 3));
    assert!(s.session_discard_upload_pending(SESSION).unwrap());
    assert!(!s.session_discard_needs_covering_fold(SESSION, 3).unwrap());
}

#[test]
fn discard_handed_off_source_still_respects_local_hub_reservations() {
    let f = Fixture::new();
    let s = &f.store;
    append(s, STREAM, b"cut bytes");
    let cut = [40; 16];
    assert!(matches!(
        s.seal_hub_session_cut(cut, &[item(s)], [2; 16], [3; 16])
            .unwrap()
            .outcome,
        CutOutcome::Row(_)
    ));
    s.inner
        .with_conn_fenced(|conn| {
            conn.execute(
                "INSERT INTO session_handed_off(session_ref,cut_id) VALUES(?1,?2)",
                params![SESSION, cut],
            )?;
            Ok(())
        })
        .unwrap();
    assert_code(
        s.discard_session_stream(SESSION, STREAM, true, false),
        "trim_cut_reserved",
    );
    assert!(s
        .session_stream_read_floor(SESSION, STREAM)
        .unwrap()
        .is_none());
}
impl Drop for Fixture {
    fn drop(&mut self) {
        if !self.keep_dir {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }
}

#[test]
fn verified_takeover_activation_failure_rolls_back_confirmed_mirror() {
    let f = Fixture::new();
    let s = &f.store;
    lease(s, LeaseState::TakeoverVerify);
    let cut = seed_accepted_import(s);
    assert_eq!(s.accepted_hub_import_cut(SESSION).unwrap(), Some(cut));
    let before = s.get_lease_state(SESSION).unwrap();
    let db = rusqlite::Connection::open(f.dir.join("store.db")).unwrap();
    db.execute_batch(
        "CREATE TRIGGER fail_activation BEFORE UPDATE OF state ON lease_state
         WHEN NEW.state='active' BEGIN SELECT RAISE(ABORT,'injected activation failure'); END;",
    )
    .unwrap();
    let mirror = SessionConfirmedState {
        last_seq: 70,
        streams: vec![stream(STREAM, b"abc", 3)],
        reservations: vec![],
    };
    let error = s
        .finish_verified_takeover(SESSION, 1, Some(&mirror), Some(70), LeasePubOk::Ok)
        .unwrap_err();
    assert!(
        error.to_string().contains("injected activation failure"),
        "{error}"
    );
    assert_eq!(s.get_lease_state(SESSION).unwrap(), before);
    assert_eq!(s.session_confirmed_state(SESSION).unwrap(), None);
    assert_eq!(s.session_stream_read_floor(SESSION, STREAM).unwrap(), None);
    assert_eq!(s.writer_uploaded_through(SESSION).unwrap(), None);
    assert_eq!(s.accepted_hub_import_cut(SESSION).unwrap(), Some(cut));

    db.execute_batch("DROP TRIGGER fail_activation;").unwrap();
    s.finish_verified_takeover(SESSION, 1, Some(&mirror), Some(70), LeasePubOk::Ok)
        .unwrap();
    assert_eq!(
        s.get_lease_state(SESSION).unwrap().unwrap().state,
        LeaseState::Active
    );
    assert_eq!(s.session_confirmed_state(SESSION).unwrap(), Some(mirror));
    assert_eq!(s.accepted_hub_import_cut(SESSION).unwrap(), None);
}

fn seed_accepted_import(s: &EngramStore) -> [u8; 16] {
    let cut = [0xb1; 16];
    s.seal_session_cut(cut, &[], [0xb2; 16]).unwrap();
    s.inner
        .with_conn(|conn| {
            conn.execute(
                "INSERT INTO session_accepted_hub_imports(session_ref,cut_id) VALUES (?1,?2)",
                params![SESSION, cut],
            )?;
            Ok(())
        })
        .unwrap();
    cut
}

#[test]
fn forced_lease_intent_survives_resume_but_not_leaving_takeover() {
    let mut f = Fixture::new();
    f.keep_dir = true;
    let s = &f.store;
    let cut = seed_accepted_import(s);
    lease(s, LeaseState::Parked);
    let parked = s.get_lease_state(SESSION).unwrap().unwrap();
    let mut pending = parked.clone();
    pending.state = LeaseState::TakeoverVerify;
    pending.acquire_id = Some([1; 16]);
    assert!(s
        .compare_forced_lease_acquisition(&parked, &pending)
        .unwrap());
    assert!(s
        .finish_verified_takeover(SESSION, 1, None, None, LeasePubOk::Ok)
        .is_err());
    assert_eq!(s.accepted_hub_import_cut(SESSION).unwrap(), Some(cut));
    let mut ambiguous = pending.clone();
    ambiguous.state = LeaseState::AcquireAmbiguous;
    assert!(s.compare_lease_state(&pending, &ambiguous).unwrap());
    let mut landed = pending.clone();
    landed.acquire_id = None;
    assert!(s.compare_lease_state(&ambiguous, &landed).unwrap());

    let dir = f.dir.clone();
    drop(f);
    let reopened = EngramStore::open(&descriptor(&dir)).unwrap();
    reopened
        .finish_verified_takeover(SESSION, 1, None, None, LeasePubOk::Ok)
        .unwrap();
    assert_eq!(
        reopened.accepted_hub_import_cut(SESSION).unwrap(),
        Some(cut)
    );
    let active = reopened.get_lease_state(SESSION).unwrap().unwrap();
    assert_eq!(active.state, LeaseState::Active);
    let forced = || {
        reopened
            .inner
            .with_conn(|conn| {
                conn.query_row(
                    "SELECT forced FROM lease_state WHERE session_ref=?1",
                    [SESSION],
                    |row| row.get::<_, bool>(0),
                )
            })
            .unwrap()
    };
    assert!(!forced());
    assert!(reopened
        .compare_forced_lease_acquisition(&active, &pending)
        .unwrap());
    assert!(forced());
    assert!(reopened.compare_lease_state(&pending, &parked).unwrap());
    assert!(!forced());
    drop(reopened);
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn migration_62_defaults_old_lease_rows_to_unforced_and_older_reader_still_opens() {
    let mut f = Fixture::new();
    f.keep_dir = true;
    let dir = f.dir.clone();
    let descriptor = descriptor(&dir);
    drop(f);
    // Use a separate, genuinely pre-migration database for the upgrade.
    let mut old_descriptor = descriptor.clone();
    old_descriptor.backend = StorageBackend::Sqlite {
        path: dir.join("old.db").to_string_lossy().into(),
    };
    let old_chain = &crate::MIGRATIONS
        [..crate::MIGRATIONS.partition_point(|migration| migration.version <= 61)];
    assert_eq!(old_chain.last().unwrap().version, 61);
    let old = EngramStore::open_with_chain(&old_descriptor, old_chain).unwrap();
    old.inner.with_conn(|conn| {
        conn.execute("INSERT INTO lease_state(session_ref,state,classification_term,updated_at) VALUES(?1,'takeover_verify',1,0)", [SESSION])?;
        Ok(())
    }).unwrap();
    let before = old.get_lease_state(SESSION).unwrap();
    drop(old);
    let upgraded = EngramStore::open(&old_descriptor).unwrap();
    assert_eq!(upgraded.get_lease_state(SESSION).unwrap(), before);
    assert!(!upgraded
        .inner
        .with_conn(|conn| {
            conn.query_row(
                "SELECT forced FROM lease_state WHERE session_ref=?1",
                [SESSION],
                |row| row.get::<_, bool>(0),
            )
        })
        .unwrap());
    drop(upgraded);
    let old_reader = EngramStore::open_with_chain(&old_descriptor, old_chain).unwrap();
    assert_eq!(old_reader.get_lease_state(SESSION).unwrap(), before);
    drop(old_reader);
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn session_wal_page_seeks_over_a_sparse_sequence_gap() {
    let f = Fixture::new();
    let s = &f.store;
    append(s, STREAM, b"a");
    let far = i64::MAX as u64 - 2;
    let raw = frame(STREAM, 1, b"b");
    s.import_session_record(SESSION, far, &raw).unwrap();
    assert_eq!(
        s.session_wal_page(SESSION, 1, 1).unwrap(),
        [(1, frame(STREAM, 0, b"a"))]
    );
    assert_eq!(s.session_wal_page(SESSION, 2, 1).unwrap(), [(far, raw)]);
    assert!(s.session_wal_page(SESSION, far + 1, 1).unwrap().is_empty());
}
fn descriptor(dir: &std::path::Path) -> StorageDescriptor {
    StorageDescriptor {
        module_id: "engram-test".into(),
        storage_namespace: "engram".into(),
        isolation: Isolation::Module,
        backend: StorageBackend::Sqlite {
            path: dir.join("store.db").to_string_lossy().into(),
        },
    }
}
fn lease(s: &EngramStore, state: LeaseState) {
    s.put_lease_state(&LeaseRow {
        session_ref: SESSION,
        state,
        classification_term: Some(1),
        classification_token_hash: Some([0; 32]),
        classification_cloud_durable: Some(true),
        last_token_hash: None,
        acquire_id: None,
        pub_ok: LeasePubOk::Ok,
        renewal_deadline_unix_ms: None,
        ack_through_seq: 0,
    })
    .unwrap();
}
fn frame(stream: &str, offset: u64, bytes: &[u8]) -> Vec<u8> {
    engram_core::session_index::encode_record_frame(stream, offset, bytes).unwrap()
}
fn append(s: &EngramStore, stream: &str, bytes: &[u8]) {
    s.append_session_record(SESSION, stream, None, bytes.len() as u64, |offset| {
        Ok(frame(stream, offset, bytes))
    })
    .unwrap();
}

fn install_history_receipt(s: &EngramStore) -> SessionHistoryReceipt {
    lease(s, LeaseState::Active);
    append(s, STREAM, b"covered");
    let receipt = SessionHistoryReceipt {
        token_id: [0x10; 16],
        token_seq: 1,
        token_hash: [0x20; 32],
        header_hash: [0x30; 32],
        closure_digest: [0x40; 16],
        device: [0x50; 16],
        covered_seq: 1,
        streams: s
            .settled_writer_history_streams(SESSION, 0, 1)
            .unwrap()
            .unwrap(),
    };
    s.complete_session_cas_with_history(
        SESSION,
        b"cas",
        receipt.token_id,
        receipt.token_seq,
        &[],
        b"{}",
        Some(&receipt),
    )
    .unwrap();
    assert_eq!(
        s.session_history_receipt(SESSION).unwrap().as_ref(),
        Some(&receipt)
    );
    receipt
}

#[test]
fn history_receipt_survives_own_restart_but_is_rechecked_atomically_at_activation() {
    let f = Fixture::new();
    let s = &f.store;
    let receipt = install_history_receipt(s);
    for state in [
        LeaseState::Uncertain,
        LeaseState::AcquireAmbiguous,
        LeaseState::TakeoverVerify,
    ] {
        lease(s, state);
        assert!(s
            .inner
            .with_conn(|conn| session_verified_head::read(conn, SESSION))
            .unwrap()
            .is_some());
    }
    s.invalidate_session_history(SESSION).unwrap();
    assert!(!s
        .finish_verified_takeover_with_history(
            SESSION,
            1,
            None,
            Some(1),
            LeasePubOk::Ok,
            Some(TakeoverHistory::Exact(&receipt))
        )
        .unwrap());
    assert_eq!(
        s.get_lease_state(SESSION).unwrap().unwrap().state,
        LeaseState::TakeoverVerify
    );
}

#[test]
fn an_exact_rebind_keeps_a_restore_only_while_its_comparison_waits_for_this_head() {
    use crate::container_replacement::archive_restore;
    for waits_for_this_head in [true, false] {
        let f = Fixture::new();
        let s = &f.store;
        let receipt = install_history_receipt(s);
        let head = if waits_for_this_head {
            receipt.token_id
        } else {
            [0x11; 16]
        };
        s.with_conn_fenced(|conn| {
            let cut = [0x73; 16];
            crate::hub_cuts::insert_takeover(
                conn,
                cut,
                &crate::HubTakeoverRequest {
                    author: [0; 16],
                    manifest_sha256: [3; 32],
                    sealed_key: vec![0; 81],
                },
                [1; 16],
                crate::hub_cuts::receiver_mode::ReceiverMode::Staged,
            )?;
            archive_restore::accept(conn, SESSION, cut, true)?;
            conn.execute(
                "INSERT INTO session_deferred_receiver_replacements VALUES(?1,?2)",
                params![SESSION, head],
            )
        })
        .unwrap();
        lease(s, LeaseState::TakeoverVerify);
        assert!(s
            .finish_verified_takeover_with_history(
                SESSION,
                1,
                None,
                Some(1),
                LeasePubOk::Ok,
                Some(TakeoverHistory::Exact(&receipt))
            )
            .unwrap());
        assert_eq!(
            s.has_archive_restore_proof(SESSION).unwrap(),
            waits_for_this_head
        );
    }
}

#[test]
fn history_receipt_is_deleted_after_ownership_or_history_changes() {
    for action in [
        "handoff",
        "inactive",
        "forced",
        "foreign",
        "import",
        "accepted import",
        "trim",
        "prune",
        "clear",
        "wipe",
        "different head",
    ] {
        let f = Fixture::new();
        let s = &f.store;
        install_history_receipt(s);
        match action {
            "handoff" => lease(s, LeaseState::Handoff),
            "inactive" => lease(s, LeaseState::Inactive),
            "forced" => s.with_conn_fenced(|conn| {
                conn.execute("UPDATE lease_state SET forced=1 WHERE session_ref=?1", params![SESSION])?;
                Ok(())
            }).unwrap(),
            "foreign" => {
                let row = s.get_lease_state(SESSION).unwrap().unwrap();
                s.record_cut_lease_loss(&row, 2, [0; 32], true).unwrap();
            }
            "import" => s.import_session_record(SESSION, 1, &frame(STREAM, 0, b"covered")).unwrap(),
            "accepted import" => { seed_accepted_import(s); }
            "trim" => s.with_conn_fenced(|conn| {
                conn.execute("INSERT INTO session_trim_requests(session_ref,stream,requested_floor) VALUES(?1,?2,7)", params![SESSION,STREAM])?;
                Ok(())
            }).unwrap(),
            "prune" => s.with_conn_fenced(|conn| hub_cuts::prune_uploaded_wal(conn, SESSION, 2, &[]).map(|_| ())).unwrap(),
            "clear" => s.clear_for_unenroll().unwrap(),
            "wipe" => s.wipe_backup_plane().unwrap(),
            "different head" => s.put_session_protected_union(SESSION, [0x90; 16], 2, &[]).unwrap(),
            _ => unreachable!(),
        }
        assert!(
            s.inner
                .with_conn(|conn| session_verified_head::read(conn, SESSION))
                .unwrap()
                .is_none(),
            "{action} retained the receipt"
        );
    }
}

#[test]
fn history_receipt_idle_release_guard_is_transaction_local() {
    let f = Fixture::new();
    let s = &f.store;
    let receipt = install_history_receipt(s);
    let active = s.get_lease_state(SESSION).unwrap().unwrap();
    let mut handoff = active.clone();
    handoff.state = LeaseState::Handoff;
    let guard_is_empty = || {
        s.inner
            .with_conn(|conn| {
                conn.query_row("SELECT count(*) FROM session_idle_release_guard", [], |r| {
                    r.get::<_, u32>(0)
                })
            })
            .unwrap()
            == 0
    };
    let raw_receipt = || {
        s.inner
            .with_conn(|conn| session_verified_head::read(conn, SESSION))
            .unwrap()
    };

    let mut stale = active.clone();
    stale.classification_token_hash = Some([0xee; 32]);
    assert!(!s.compare_idle_lease_release(&stale, &handoff).unwrap());
    assert!(guard_is_empty(), "a no-op CAS left its guard behind");

    for action in ["ABORT", "ROLLBACK"] {
        s.inner.with_conn(|conn| {
            conn.execute_batch(&format!("CREATE TRIGGER refuse_idle_transition BEFORE UPDATE ON lease_state
                WHEN EXISTS (SELECT 1 FROM session_idle_release_guard WHERE session_ref=NEW.session_ref)
                BEGIN SELECT RAISE({action}, 'idle transition rejected'); END;"))
        }).unwrap();
        let err = s.compare_idle_lease_release(&active, &handoff).unwrap_err();
        assert!(
            err.to_string().contains("idle transition rejected"),
            "{err}"
        );
        assert!(guard_is_empty(), "{action} left the guard behind");
        assert_eq!(s.get_lease_state(SESSION).unwrap(), Some(active.clone()));
        assert_eq!(raw_receipt().as_ref(), Some(&receipt));
        s.inner
            .with_conn(|conn| conn.execute_batch("DROP TRIGGER refuse_idle_transition"))
            .unwrap();
    }

    assert!(s.compare_idle_lease_release(&active, &handoff).unwrap());
    assert!(guard_is_empty());
    assert_eq!(raw_receipt().as_ref(), Some(&receipt));
    let mut inactive = handoff.clone();
    inactive.state = LeaseState::Inactive;
    assert!(s.compare_idle_lease_release(&handoff, &inactive).unwrap());
    assert!(guard_is_empty());
    assert_eq!(raw_receipt().as_ref(), Some(&receipt));

    lease(s, LeaseState::Active);
    lease(s, LeaseState::Handoff);
    assert!(
        raw_receipt().is_none(),
        "a later handoff retained the receipt"
    );
}

#[test]
fn history_receipt_survives_renewal_deadline_write_after_idle_release() {
    for state in [LeaseState::Inactive, LeaseState::Handoff] {
        let f = Fixture::new();
        let s = &f.store;
        let receipt = install_history_receipt(s);
        let active = s.get_lease_state(SESSION).unwrap().unwrap();
        let mut handoff = active.clone();
        handoff.state = LeaseState::Handoff;
        assert!(s.compare_idle_lease_release(&active, &handoff).unwrap());
        let mut released = handoff.clone();
        if state == LeaseState::Inactive {
            released.state = state;
            assert!(s.compare_idle_lease_release(&handoff, &released).unwrap());
        }
        let raw_receipt = || {
            s.inner
                .with_conn(|conn| session_verified_head::read(conn, SESSION))
                .unwrap()
        };
        assert_eq!(raw_receipt().as_ref(), Some(&receipt));

        // A deadline update must be harmless even if a caller attempts it
        // after the lease has entered handoff or inactive.
        let mut renewed = released.clone();
        renewed.renewal_deadline_unix_ms = Some(123);
        assert!(s.compare_lease_state(&released, &renewed).unwrap());
        assert_eq!(s.get_lease_state(SESSION).unwrap().as_ref(), Some(&renewed));
        assert!(
            raw_receipt().as_ref() == Some(&receipt),
            "renewal deadline write lost the receipt for {state:?}"
        );
    }
}

#[test]
fn local_authority_append_is_atomic_and_fenced_without_a_lease() {
    let f = Fixture::new();
    let s = &f.store;
    let append = |from, bytes: &[u8]| {
        s.append_session_local_record(SESSION, STREAM, from, bytes.len() as u64, |offset| {
            Ok(frame(STREAM, offset, bytes))
        })
    };
    assert!(matches!(
        append(1, b"abc").unwrap(),
        DoorAppend::Record(SessionRecordAppend::OffsetMismatch { expected_offset: 0 })
    ));
    assert!(s.locally_held_containers().unwrap().is_empty());
    s.inner
        .with_conn(|conn| {
            conn.execute_batch(
                "CREATE TRIGGER refuse_authority BEFORE INSERT ON session_local_authority
             BEGIN SELECT RAISE(ABORT, 'cannot save local authority'); END;",
            )
        })
        .unwrap();
    assert!(append(0, b"abc").is_err());
    assert_eq!(s.session_wal_watermark(SESSION).unwrap(), 0);
    assert!(s.session_stream_offsets(SESSION).unwrap().is_empty());
    assert!(s
        .session_stream_digest(SESSION, STREAM, 3)
        .unwrap()
        .is_none());
    s.inner
        .with_conn(|conn| conn.execute_batch("DROP TRIGGER refuse_authority"))
        .unwrap();

    assert!(matches!(
        append(0, b"abc").unwrap(),
        DoorAppend::Record(SessionRecordAppend::Appended {
            seq: 1,
            end_offset: 3,
            ..
        })
    ));
    assert!(s.get_lease_state(SESSION).unwrap().is_none());
    assert_eq!(s.locally_held_containers().unwrap(), vec![SESSION]);
    let digest = running(b"abc").finish();
    assert_eq!(
        s.session_stream_digest(SESSION, STREAM, 3)
            .unwrap()
            .unwrap()
            .digest,
        digest
    );
    let cut_id = [4; 16];
    let cut_item = engram_core::cut::CutItem {
        session_ref: SESSION,
        stream: STREAM.into(),
        end_offset: 3,
        digest,
    };
    s.seal_session_cut(cut_id, &[cut_item], [5; 16]).unwrap();
    assert!(
        matches!(append(3, b"def").unwrap(), DoorAppend::Fenced { cut_id: id, handed_off: false } if id == cut_id)
    );
    s.resolve_session_cut(cut_id, CutState::Published, None)
        .unwrap();
    s.start_cut_handoff(cut_id).unwrap();
    assert!(
        matches!(append(3, b"def").unwrap(), DoorAppend::Fenced { cut_id: id, handed_off: true } if id == cut_id)
    );
    assert_eq!(s.session_wal_watermark(SESSION).unwrap(), 1);
}

fn set_local_only_floor(s: &EngramStore) {
    let prefix = stream(STREAM, b"abc", 6);
    s.inner
        .with_conn(|conn| {
            conn.execute(
                &format!(
                    "INSERT INTO {floors} VALUES(?1,?2,?3,?4,?5)",
                    floors = crate::test_history_tables().floors
                ),
                params![
                    SESSION,
                    STREAM,
                    prefix.floor as i64,
                    prefix.sha_chaining,
                    prefix.sha_tail
                ],
            )?;
            conn.execute(
                "INSERT INTO session_local_only_floors VALUES(?1,?2)",
                params![SESSION, STREAM],
            )?;
            Ok(())
        })
        .unwrap();
}

#[test]
fn local_authority_floor_is_not_cloud_coverage_or_a_committed_trim_floor() {
    let f = Fixture::new();
    let s = &f.store;
    append(s, STREAM, b"abc");
    append(s, STREAM, b"def");
    set_local_only_floor(s);
    assert_eq!(
        s.session_stream_covered_offset(SESSION, STREAM, 0).unwrap(),
        None
    );
    assert_eq!(
        s.session_trim_status(SESSION, STREAM)
            .unwrap()
            .committed_floor,
        0
    );
    mirror(s, &state(6, 2));
    s.declare_session_checkpoint(SESSION, STREAM, 3, 6, 3)
        .unwrap();
    let trim = s.request_session_trim(SESSION, STREAM, 3, 3).unwrap();
    assert_eq!((trim.requested_floor, trim.committed_floor), (3, 0));
}

#[test]
fn local_authority_floor_mark_clears_only_on_sufficient_signed_floor() {
    let f = Fixture::new();
    let s = &f.store;
    set_local_only_floor(s);
    mirror(s, &state(6, 1));
    assert!(s.session_floor_is_local_only(SESSION, STREAM).unwrap());
    assert_eq!(
        s.session_stream_read_floor(SESSION, STREAM)
            .unwrap()
            .unwrap()
            .0,
        3
    );
    mirror(
        s,
        &SessionConfirmedState {
            streams: vec![stream(STREAM, b"abc", 6)],
            ..state(6, 2)
        },
    );
    assert!(!s.session_floor_is_local_only(SESSION, STREAM).unwrap());
    assert_eq!(
        s.session_stream_covered_offset(SESSION, STREAM, 2).unwrap(),
        Some(3)
    );
    assert_eq!(
        s.session_trim_status(SESSION, STREAM)
            .unwrap()
            .committed_floor,
        3
    );
}

#[test]
fn local_authority_clear_marks_an_already_signed_floor_without_rewinding_it() {
    let f = Fixture::new();
    let s = &f.store;
    mirror(
        s,
        &SessionConfirmedState {
            streams: vec![stream(STREAM, b"abc", 3)],
            ..state(3, 1)
        },
    );
    assert_eq!(
        s.session_stream_covered_offset(SESSION, STREAM, 0).unwrap(),
        Some(3)
    );
    assert_eq!(
        s.session_trim_status(SESSION, STREAM)
            .unwrap()
            .committed_floor,
        3
    );
    s.wipe_backup_plane().unwrap();
    assert_eq!(
        s.session_stream_covered_offset(SESSION, STREAM, 0).unwrap(),
        None
    );
    assert_eq!(
        s.session_trim_status(SESSION, STREAM)
            .unwrap()
            .committed_floor,
        0
    );
    mirror(s, &state(3, 1));
    assert!(s.session_floor_is_local_only(SESSION, STREAM).unwrap());
    assert_eq!(
        s.session_stream_read_floor(SESSION, STREAM)
            .unwrap()
            .unwrap()
            .0,
        3
    );
}

fn running(bytes: &[u8]) -> RunningSha256 {
    let mut hash = RunningSha256::new();
    hash.update(bytes);
    hash
}
fn stream(label: &str, prefix: &[u8], end: u64) -> SessionStream {
    let hash = running(prefix);
    SessionStream {
        label: label.into(),
        floor: prefix.len() as u64,
        sha_chaining: hash.chaining_value(),
        sha_tail: hash.tail().to_vec(),
        end,
    }
}
fn mirror(s: &EngramStore, state: &SessionConfirmedState) {
    lease(s, LeaseState::TakeoverVerify);
    s.begin_takeover_import(SESSION, Some(state), &Default::default())
        .unwrap();
    lease(s, LeaseState::Active);
}
fn state(end: u64, seq: u64) -> SessionConfirmedState {
    SessionConfirmedState {
        last_seq: seq,
        streams: vec![stream(STREAM, b"", end)],
        reservations: vec![],
    }
}
fn fixture() -> Fixture {
    let f = Fixture::new();
    for _ in 0..4 {
        append(&f.store, STREAM, &[b'a'; 50]);
    }
    mirror(&f.store, &state(200, 4));
    for start in [50, 100, 150] {
        f.store
            .declare_session_checkpoint(SESSION, STREAM, start, 200, 3)
            .unwrap();
    }
    f
}
fn item(s: &EngramStore) -> engram_core::cut::CutItem {
    let end = s
        .session_stream_offsets(SESSION)
        .unwrap()
        .into_iter()
        .find(|v| v.0 == STREAM)
        .unwrap()
        .1;
    engram_core::cut::CutItem {
        session_ref: SESSION,
        stream: STREAM.into(),
        end_offset: end,
        digest: s
            .session_stream_digest(SESSION, STREAM, end)
            .unwrap()
            .unwrap()
            .digest,
    }
}
fn assert_code<T: std::fmt::Debug>(result: Result<T, EngramStoreError>, expected: &str) {
    let Err(EngramStoreError::Conflict(conflict)) = result else {
        panic!("expected {expected}, got {result:?}")
    };
    assert_eq!(conflict.reason, expected);
}
fn cut_code(outcome: CutOutcome, expected: &str) {
    let CutOutcome::Refused { code, .. } = outcome else {
        panic!("expected {expected}, got {outcome:?}")
    };
    assert_eq!(code, expected);
}
fn held_seqs(s: &EngramStore) -> Vec<u64> {
    s.inner
        .with_conn(|conn| {
            let mut q = conn.prepare(&format!(
                "SELECT seq FROM {records} WHERE session_ref=?1 ORDER BY seq",
                records = crate::test_history_tables().records
            ))?;
            let rows = q
                .query_map(params![SESSION], |r| Ok(r.get::<_, i64>(0)? as u64))?
                .collect();
            rows
        })
        .unwrap()
}
fn plan(s: &EngramStore, floor: u64) -> WriterFoldPlan {
    let mut confirmed = s.session_confirmed_state(SESSION).unwrap().unwrap();
    confirmed.streams[0] = stream(STREAM, &vec![b'a'; floor as usize], 200);
    WriterFoldPlan {
        kind: WriterFoldKind::Compaction,
        plane_version: 3,
        confirmed_state: Some(confirmed),
        dropped_entries: vec![],
        written_summaries: vec![],
        bytes_verified: BTreeSet::new(),
        next_compaction_seq: Some(7),
        covered_through: 4,
        last_seq: 4,
        retention_floor: 3,
        lease_term: 1,
        account_generation: 1,
        token_seq: 2,
        token_header_hash: [9; 32],
        signed_token_header: vec![7],
        objects: vec![],
        memberships: vec![],
    }
}

#[test]
fn trim_reserved_cut_blocks_below_equal_and_above_its_end_offline() {
    let f = Fixture::new();
    let s = &f.store;
    append(s, STREAM, &[b'a'; 50]);
    append(s, STREAM, &[b'a'; 50]);
    let cut = item(s);
    assert!(matches!(
        s.seal_session_cut([1; 16], &[cut], [2; 16]).unwrap(),
        CutOutcome::Row(_)
    ));
    s.resolve_session_cut([1; 16], CutState::Published, None)
        .unwrap();
    s.start_cut_handoff([1; 16]).unwrap();
    s.accept_cut_containers(&[item(s)]).unwrap();
    append(s, STREAM, &[b'a'; 50]);
    append(s, STREAM, &[b'a'; 50]);
    let mut confirmed = state(200, 4);
    confirmed.reservations.push([1; 16]);
    mirror(s, &confirmed);
    for floor in [50, 100, 150] {
        s.declare_session_checkpoint(SESSION, STREAM, floor, 200, 3)
            .unwrap();
        assert_code(
            s.request_session_trim(SESSION, STREAM, floor, 3),
            "trim_cut_reserved",
        );
    }
    s.record_session_cut_release([1; 16], ReleasedCutOutcome::Published, 3)
        .unwrap();
    assert_eq!(
        s.request_session_trim(SESSION, STREAM, 150, 3)
            .unwrap()
            .requested_floor,
        150
    );
    assert_eq!(
        s.request_session_trim(SESSION, STREAM, 50, 3)
            .unwrap()
            .requested_floor,
        150
    );
    assert!(s.session_reserving_cuts(SESSION).unwrap().is_empty());
}

#[test]
fn trim_handed_off_source_stops_before_stale_cut_reservation() {
    let f = fixture();
    let s = &f.store;
    let id = [0x31; 16];
    assert!(matches!(
        s.seal_session_cut(id, &[item(s)], [2; 16]).unwrap(),
        CutOutcome::Row(_)
    ));
    s.resolve_session_cut(id, CutState::Published, None)
        .unwrap();
    let mut confirmed = state(200, 4);
    confirmed.reservations.push(id);
    mirror(s, &confirmed);
    assert_code(
        s.request_session_trim(SESSION, STREAM, 50, 3),
        "trim_cut_reserved",
    );
    s.start_cut_handoff(id).unwrap();
    assert_eq!(
        s.session_reserving_cuts(SESSION).unwrap(),
        std::collections::BTreeSet::from([id]),
        "the source still has a stale signed reservation"
    );
    for floor in [50, 100, 150] {
        assert_code(
            s.request_session_trim(SESSION, STREAM, floor, 3),
            "container_handed_off",
        );
    }
}

#[test]
fn seal_cancels_unplanned_floors_and_refuses_a_persisted_compaction() {
    let f = fixture();
    let s = &f.store;
    s.request_session_trim(SESSION, STREAM, 100, 3).unwrap();
    let reply = s
        .seal_session_cut_with_cancelled_floors([1; 16], &[item(s)], [2; 16])
        .unwrap();
    assert_eq!(
        reply.cancelled_floors,
        vec![CancelledSessionFloor {
            session_ref: SESSION,
            stream: STREAM.into(),
            requested_floor: 100,
            committed_floor: 0
        }]
    );
    assert_eq!(
        s.session_trim_status(SESSION, STREAM)
            .unwrap()
            .requested_floor,
        0
    );
    assert_eq!(
        s.seal_session_cut_with_cancelled_floors([1; 16], &[item(s)], [2; 16])
            .unwrap(),
        reply
    );
    assert_code(
        s.request_session_trim(SESSION, STREAM, 100, 3),
        "trim_cut_reserved",
    );
    let mut ordinary = plan(s, 0);
    ordinary.kind = WriterFoldKind::Fold;
    ordinary.covered_through = 0;
    s.put_writer_fold_plan(SESSION, &ordinary, &[]).unwrap();
    s.complete_writer_fold_plan(SESSION, ordinary.token_header_hash)
        .unwrap();
    assert_eq!(
        s.session_confirmed_state(SESSION).unwrap().unwrap().streams[0].floor,
        0
    );
    s.record_session_cut_release([1; 16], ReleasedCutOutcome::Aborted, 3)
        .unwrap();
    s.request_session_trim(SESSION, STREAM, 100, 3).unwrap();
    let mut compact = plan(s, 100);
    compact.token_seq = 3;
    s.put_writer_compaction_plan(SESSION, &compact, b"publication")
        .unwrap();
    cut_code(
        s.seal_session_cut([3; 16], &[item(s)], [2; 16]).unwrap(),
        "cut_trim_in_flight",
    );
}

#[test]
fn compaction_plan_rechecks_seal_atomically_without_orphan_publication() {
    let f = fixture();
    let s = &f.store;
    s.request_session_trim(SESSION, STREAM, 100, 3).unwrap();
    let compact = plan(s, 100);
    let journal_before = s.writer_fold_recovery_journal(SESSION).unwrap();
    let concurrent = EngramStore::clone(s);
    COMPACTION_PLAN_INTERLEAVE.with(|hook| {
        *hook.borrow_mut() = Some(Box::new(move || {
            assert!(matches!(
                concurrent
                    .seal_session_cut([3; 16], &[item(&concurrent)], [2; 16])
                    .unwrap(),
                CutOutcome::Row(_)
            ));
        }))
    });
    assert_code(
        s.put_writer_compaction_plan(SESSION, &compact, b"publication"),
        "trim_cut_reserved",
    );
    assert!(s.pending_writer_fold_plan(SESSION).unwrap().is_none());
    assert_eq!(
        s.writer_fold_recovery_journal(SESSION).unwrap(),
        journal_before
    );
    s.record_session_cut_release([3; 16], ReleasedCutOutcome::Aborted, 3)
        .unwrap();
    s.request_session_trim(SESSION, STREAM, 100, 3).unwrap();
    let concurrent = EngramStore::clone(s);
    let (join_tx, join_rx) = std::sync::mpsc::channel();
    COMPACTION_CHECKED_INTERLEAVE.with(|hook| {
        *hook.borrow_mut() = Some(Box::new(move || {
            let (started_tx, started_rx) = std::sync::mpsc::channel();
            let sealer = std::thread::spawn(move || {
                started_tx.send(()).unwrap();
                concurrent
                    .seal_session_cut([4; 16], &[item(&concurrent)], [2; 16])
                    .unwrap()
            });
            started_rx
                .recv_timeout(std::time::Duration::from_secs(5))
                .unwrap();
            join_tx.send(sealer).unwrap();
        }))
    });
    s.put_writer_compaction_plan(SESSION, &compact, b"publication")
        .unwrap();
    cut_code(
        join_rx
            .recv_timeout(std::time::Duration::from_secs(5))
            .unwrap()
            .join()
            .unwrap(),
        "cut_trim_in_flight",
    );
}

#[test]
fn checkpoint_validates_boundaries_midstate_and_confirmed_not_durable_coverage() {
    let f = fixture();
    let s = &f.store;
    assert_code(
        s.declare_session_checkpoint(SESSION, STREAM, 51, 200, 3),
        "checkpoint_unindexed",
    );
    for (start, end) in [(50, 199), (100, 100), (100, 201)] {
        assert_code(
            s.declare_session_checkpoint(SESSION, STREAM, start, end, 3),
            "checkpoint_invalid_offsets",
        );
    }
    s.inner
        .with_conn_fenced(|conn| {
            conn.execute(
                &format!(
                    "DELETE FROM {index} WHERE session_ref=?1 AND end_offset=50",
                    index = crate::test_history_tables().index
                ),
                params![SESSION],
            )?;
            Ok(())
        })
        .unwrap();
    assert_code(
        s.declare_session_checkpoint(SESSION, STREAM, 50, 200, 3),
        "checkpoint_unindexed",
    );
    let mut confirmed = state(200, 3);
    confirmed.streams[0].end = 150;
    s.inner
        .with_conn_fenced(|conn| {
            conn.execute("DELETE FROM session_confirmed_state", [])?;
            Ok(())
        })
        .unwrap();
    mirror(s, &confirmed);
    assert_code(
        s.request_session_trim(SESSION, STREAM, 150, 3),
        "trim_checkpoint_uncovered",
    );
    assert_code(
        s.request_session_trim(SESSION, STREAM, 25, 3),
        "trim_checkpoint_unknown",
    );
    lease(s, LeaseState::Uncertain);
    assert_code(
        s.request_session_trim(SESSION, STREAM, 100, 3),
        "lease_not_active",
    );
}

#[test]
fn tail_only_checkpoint_waits_for_a_fold_and_sweeps_need_no_checkpoint() {
    let f = fixture();
    let s = &f.store;
    s.inner
        .with_conn_fenced(|conn| {
            conn.execute("DELETE FROM session_confirmed_state", [])?;
            Ok(())
        })
        .unwrap();
    mirror(s, &state(100, 4));
    s.request_session_trim(SESSION, STREAM, 150, 3).unwrap();
    let mut compact = plan(s, 150);
    compact.confirmed_state.as_mut().unwrap().streams[0].end = 100;
    assert_code(
        s.put_writer_compaction_plan(SESSION, &compact, b"publication"),
        "session_stream_state_invalid",
    );
    compact = plan(s, 100);
    compact.confirmed_state.as_mut().unwrap().streams[0].end = 100;
    assert_code(
        s.put_writer_compaction_plan(SESSION, &compact, b"publication"),
        "trim_checkpoint_unfolded",
    );
    mirror(s, &state(200, 4));
    compact = plan(s, 150);
    s.put_writer_compaction_plan(SESSION, &compact, b"publication")
        .unwrap();
    s.complete_writer_fold_plan(SESSION, compact.token_header_hash)
        .unwrap();
    s.inner
        .with_conn_fenced(|conn| {
            conn.execute("DELETE FROM session_checkpoints", [])?;
            Ok(())
        })
        .unwrap();
    let mut sweep = compact;
    sweep.token_seq += 1;
    sweep.token_header_hash = [10; 32];
    sweep.next_compaction_seq = None;
    s.put_writer_compaction_plan(SESSION, &sweep, b"sweep")
        .unwrap();
}

#[test]
fn caps_refuse_33rd_stream_and_17th_reserving_cut_at_admission() {
    let f = Fixture::new();
    let s = &f.store;
    let mut confirmed = SessionConfirmedState {
        last_seq: 32,
        streams: vec![],
        reservations: vec![],
    };
    for n in 0..32 {
        let label = format!("s{n}");
        append(s, &label, b"x");
        confirmed.streams.push(stream(&label, b"", 1));
    }
    mirror(s, &confirmed);
    assert_code(
        s.append_session_record(SESSION, "s32", None, 1, |offset| {
            Ok(frame("s32", offset, b"x"))
        }),
        "stream_table_full",
    );
    append(s, "s0", b"y");
    let cut = engram_core::cut::CutItem {
        session_ref: SESSION,
        stream: "s0".into(),
        end_offset: 2,
        digest: running(b"xy").finish(),
    };
    for n in 0..16 {
        assert!(matches!(
            s.seal_session_cut([n; 16], std::slice::from_ref(&cut), [99; 16])
                .unwrap(),
            CutOutcome::Row(_)
        ));
    }
    cut_code(
        s.seal_session_cut([16; 16], &[cut], [99; 16]).unwrap(),
        "cut_reservations_full",
    );
}

#[test]
fn pending_and_confirmed_reservations_share_one_predicate_but_published_rows_do_not() {
    let f = fixture();
    let s = &f.store;
    for n in 0..2 {
        s.seal_session_cut([n; 16], &[item(s)], [99; 16]).unwrap();
    }
    s.inner
        .with_conn_fenced(|conn| {
            let mut foreign = cut_load(conn, [0; 16])?.unwrap();
            foreign.local = false;
            cut_save(conn, &foreign)
        })
        .unwrap();
    s.resolve_session_cut([1; 16], CutState::Published, None)
        .unwrap();
    let mut confirmed = state(200, 4);
    confirmed.reservations = vec![[2; 16]];
    mirror(s, &confirmed);
    assert_eq!(
        s.session_reserving_cuts(SESSION).unwrap(),
        BTreeSet::from([[0; 16], [2; 16]])
    );
    s.record_session_cut_release([2; 16], ReleasedCutOutcome::Aborted, 3)
        .unwrap();
    assert_eq!(
        s.session_reserving_cuts(SESSION).unwrap(),
        BTreeSet::from([[0; 16]])
    );
}

#[test]
fn signed_floor_overrides_stale_prefix_rows_including_an_exact_floor_row() {
    for stale_len in [100, 200] {
        let f = Fixture::new();
        let s = &f.store;
        append(s, STREAM, &vec![b'x'; stale_len]);
        let signed = SessionConfirmedState {
            last_seq: 8,
            streams: vec![stream(STREAM, &[b'a'; 200], 200)],
            reservations: vec![],
        };
        mirror(s, &signed);
        assert_eq!(
            s.session_stream_digest(SESSION, STREAM, 200)
                .unwrap()
                .unwrap()
                .digest,
            running(&[b'a'; 200]).finish()
        );
        assert!(s
            .session_stream_digest(SESSION, STREAM, 100)
            .unwrap()
            .is_none());
        assert_eq!(
            s.session_stream_covered_offset(SESSION, STREAM, 8).unwrap(),
            Some(200)
        );
        assert!(matches!(
            s.seal_session_cut([1; 16], &[item(s)], [2; 16]).unwrap(),
            CutOutcome::Row(_)
        ));
        let mut old = item(s);
        old.end_offset = 100;
        assert!(matches!(
            s.seal_session_cut([2; 16], &[old], [2; 16]).unwrap(),
            CutOutcome::Refused { .. }
        ));
        s.import_session_record(SESSION, 9, &frame(STREAM, 200, b"suffix"))
            .unwrap();
        let mut bytes = vec![b'a'; 200];
        bytes.extend(b"suffix");
        assert_eq!(
            s.session_stream_digest(SESSION, STREAM, 206)
                .unwrap()
                .unwrap()
                .digest,
            running(&bytes).finish()
        );
        assert_code(
            s.import_session_record(SESSION, 10, &frame(STREAM, 199, b"bad")),
            "record_straddles_floor",
        );
        assert_eq!(s.session_wal_watermark(SESSION).unwrap(), 9);
    }
}

#[test]
fn import_identical_records_changes_nothing_and_repairs_only_missing_rows() {
    let f = Fixture::new();
    let s = &f.store;
    let bytes = frame(STREAM, 0, b"abc");
    s.import_session_record(SESSION, 5, &bytes).unwrap();
    let changes = || {
        s.inner
            .with_conn(|conn| {
                conn.query_row("SELECT total_changes()", [], |row| row.get::<_, i64>(0))
            })
            .unwrap()
    };
    let before = changes();
    s.import_session_record(SESSION, 5, &bytes).unwrap();
    assert_eq!(changes() - before, 0);

    // Fold pruning keeps the digest but removes the payload. An equal digest
    // must not prevent restoring the missing WAL row.
    s.inner
        .with_conn(|conn| {
            conn.execute(
                &format!(
                    "DELETE FROM {records} WHERE session_ref=?1 AND seq=5",
                    records = crate::test_history_tables().records
                ),
                params![SESSION],
            )
        })
        .unwrap();
    let before = changes();
    s.import_session_record(SESSION, 5, &bytes).unwrap();
    assert_eq!(changes() - before, 1, "restore only the missing payload");
    assert_eq!(
        s.read_held_session_wal(SESSION, 5).unwrap(),
        Some(bytes.clone())
    );

    // Stores predating the index still need a byte comparison and index repair.
    s.inner
        .with_conn(|conn| {
            conn.execute(
                &format!(
                    "DELETE FROM {index} WHERE session_ref=?1 AND seq=5",
                    index = crate::test_history_tables().index
                ),
                params![SESSION],
            )
        })
        .unwrap();
    let before = changes();
    assert_code(
        s.import_session_record(SESSION, 5, &frame(STREAM, 0, b"xyz")),
        "import WAL bytes conflict",
    );
    assert_eq!(changes() - before, 0);
    s.import_session_record(SESSION, 5, &bytes).unwrap();
    assert_eq!(changes() - before, 1, "restore only the missing index");
}

#[test]
fn import_repairs_a_held_index_chained_from_a_stale_prefix() {
    let f = Fixture::new();
    let s = &f.store;
    s.import_session_record(SESSION, 1, &frame(STREAM, 0, &[b'x'; 200]))
        .unwrap();
    let suffix = frame(STREAM, 200, b"suffix");
    s.import_session_record(SESSION, 9, &suffix).unwrap();
    mirror(
        s,
        &SessionConfirmedState {
            last_seq: 9,
            streams: vec![stream(STREAM, &[b'a'; 200], 206)],
            reservations: vec![],
        },
    );
    s.import_session_record(SESSION, 9, &suffix).unwrap();
    let mut verified = vec![b'a'; 200];
    verified.extend_from_slice(b"suffix");
    assert_eq!(
        s.session_stream_digest(SESSION, STREAM, 206)
            .unwrap()
            .unwrap()
            .digest,
        running(&verified).finish()
    );
}

#[test]
fn import_keeps_visited_sequences_and_indexes_in_the_same_transaction() {
    let f = Fixture::new();
    let s = &f.store;
    s.import_session_record(SESSION, 5, &frame(STREAM, 0, b"abc"))
        .unwrap();
    s.import_session_record(SESSION, 8, &frame(STREAM, 3, b"def"))
        .unwrap();
    assert_eq!(held_seqs(s), vec![5, 8]);
    assert_eq!(
        s.session_stream_digest(SESSION, STREAM, 6)
            .unwrap()
            .unwrap()
            .seq,
        8
    );
    assert_code(
        s.import_session_record(SESSION, 8, &frame(STREAM, 3, b"xyz")),
        "import WAL bytes conflict",
    );
    s.inner.with_conn(|conn|conn.execute_batch(&format!("CREATE TRIGGER fail_import BEFORE INSERT ON {index} BEGIN SELECT RAISE(ABORT,'index failure'); END;", index = crate::test_history_tables().index))).unwrap();
    assert!(s
        .import_session_record(SESSION, 12, &frame(STREAM, 6, b"ghi"))
        .is_err());
    assert_eq!(s.session_wal_watermark(SESSION).unwrap(), 8);
    s.inner
        .with_conn(|conn| conn.execute_batch("DROP TRIGGER fail_import;"))
        .unwrap();
    append(s, STREAM, b"ghi");
    assert_eq!(s.session_wal_watermark(SESSION).unwrap(), 9);
}

#[test]
fn compaction_completion_preserves_wal_and_index_increments_barriers_and_saves_cursor() {
    let f = fixture();
    let s = &f.store;
    s.request_session_trim(SESSION, STREAM, 100, 3).unwrap();
    s.put_writer_fold_state(&WriterFoldState {
        session_ref: SESSION,
        barrier_count: 3,
        tail_bytes: 99,
        last_fold_unix_ms: 10,
    })
    .unwrap();
    let compact = plan(s, 100);
    s.put_writer_compaction_plan(SESSION, &compact, b"publication")
        .unwrap();
    s.mark_writer_fold_cas_sent(SESSION, compact.token_header_hash)
        .unwrap();
    assert!(s.writer_fold_cas_sent(SESSION).unwrap());
    assert_eq!(
        s.pending_writer_fold_plan(SESSION).unwrap().unwrap(),
        compact
    );
    s.inner.with_conn_fenced(|conn| {
        conn.execute("INSERT INTO writer_fold_watermarks(session_ref,covered_through,retention_floor,completed_token_seq,completed_header_hash) VALUES(?1,2,1,1,?2)",params![SESSION,[0u8;32]])?;
        Ok(())
    }).unwrap();
    s.complete_writer_fold_plan(SESSION, compact.token_header_hash)
        .unwrap();
    assert_eq!(
        s.writer_fold_watermarks(SESSION)
            .unwrap()
            .unwrap()
            .covered_through,
        2
    );
    assert_eq!(
        s.writer_fold_watermarks(SESSION)
            .unwrap()
            .unwrap()
            .retention_floor,
        1
    );
    assert_eq!(held_seqs(s), vec![1, 2, 3, 4]);
    let count = s
        .inner
        .with_conn(|conn| {
            conn.query_row(
                &format!(
                    "SELECT count(*) FROM {index}",
                    index = crate::test_history_tables().index
                ),
                [],
                |r| r.get::<_, i64>(0),
            )
        })
        .unwrap();
    assert_eq!(count, 4);
    let counters = s.writer_fold_state(SESSION).unwrap().unwrap();
    assert_eq!(counters.barrier_count, 4);
    assert_eq!(counters.tail_bytes, 99);
    assert_eq!(s.compaction_cursor(SESSION).unwrap(), Some(7));
    assert_eq!(
        s.session_confirmed_state(SESSION).unwrap().unwrap().streams[0].floor,
        100
    );
    s.complete_writer_fold_plan(SESSION, compact.token_header_hash)
        .unwrap();
    assert_eq!(
        s.writer_fold_state(SESSION).unwrap().unwrap().barrier_count,
        4
    );
    s.advance_compaction_cursor(SESSION, Some(7), None).unwrap();
    assert_eq!(s.compaction_cursor(SESSION).unwrap(), None);
}

#[test]
fn mirror_failure_rolls_back_fold_watermarks_pruning_and_plan_completion() {
    let f = fixture();
    let s = &f.store;
    let mut ordinary = plan(s, 0);
    ordinary.kind = WriterFoldKind::Fold;
    ordinary.covered_through = 0;
    s.put_writer_fold_plan(SESSION, &ordinary, &[]).unwrap();
    s.inner.with_conn(|conn|conn.execute_batch("CREATE TRIGGER fail_mirror BEFORE INSERT ON session_confirmed_state BEGIN SELECT RAISE(ABORT,'mirror failure'); END;")).unwrap();
    assert!(s
        .complete_writer_fold_plan(SESSION, ordinary.token_header_hash)
        .is_err());
    assert!(s.writer_fold_watermarks(SESSION).unwrap().is_none());
    assert_eq!(s.pending_writer_fold_plan(SESSION).unwrap(), Some(ordinary));
    assert_eq!(held_seqs(s), vec![1, 2, 3, 4]);
}

#[test]
fn plan_flag_release_outcome_and_cursor_survive_restart() {
    let mut f = fixture();
    f.keep_dir = true;
    let s = &f.store;
    s.request_session_trim(SESSION, STREAM, 100, 3).unwrap();
    let compact = plan(s, 100);
    s.put_writer_compaction_plan(SESSION, &compact, b"publication")
        .unwrap();
    s.mark_writer_fold_cas_sent(SESSION, compact.token_header_hash)
        .unwrap();
    s.inner
        .with_conn_fenced(|conn| save_released_cut(conn, [5; 16], ReleasedCutOutcome::Published))
        .unwrap();
    let dir = f.dir.clone();
    drop(f);
    let reopened = EngramStore::open(&descriptor(&dir)).unwrap();
    assert!(reopened.writer_fold_cas_sent(SESSION).unwrap());
    assert_eq!(
        reopened.pending_writer_fold_plan(SESSION).unwrap(),
        Some(compact.clone())
    );
    assert_eq!(
        reopened.released_session_cut([5; 16]).unwrap(),
        Some(ReleasedCutOutcome::Published)
    );
    reopened
        .complete_writer_fold_plan(SESSION, compact.token_header_hash)
        .unwrap();
    assert_eq!(reopened.compaction_cursor(SESSION).unwrap(), Some(7));
    drop(reopened);
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn omission_only_releases_previously_confirmed_reservations() {
    let f = fixture();
    let s = &f.store;
    for id in [[1; 16], [2; 16]] {
        s.seal_session_cut(id, &[item(s)], [2; 16]).unwrap();
    }
    s.resolve_session_cut([1; 16], CutState::Published, None)
        .unwrap();
    let mut confirmed = state(200, 4);
    confirmed.reservations = vec![[1; 16]];
    mirror(s, &confirmed);
    mirror(s, &state(200, 4));
    assert_eq!(
        s.released_session_cut([1; 16]).unwrap(),
        Some(ReleasedCutOutcome::Published)
    );
    assert_eq!(s.released_session_cut([2; 16]).unwrap(), None);
    assert_eq!(
        s.session_reserving_cuts(SESSION).unwrap(),
        BTreeSet::from([[2; 16]])
    );
}

#[test]
fn version_gate_refuses_every_local_retention_mutation_before_writing() {
    let f = fixture();
    let s = &f.store;
    assert_code(
        s.declare_session_checkpoint(SESSION, STREAM, 0, 200, 2),
        "plane_version_unsupported",
    );
    assert_code(
        s.request_session_trim(SESSION, STREAM, 100, 2),
        "plane_version_unsupported",
    );
    assert_code(
        s.record_session_cut_release([1; 16], ReleasedCutOutcome::Aborted, 2),
        "plane_version_unsupported",
    );
    let mut compact = plan(s, 100);
    compact.plane_version = 2;
    assert_code(
        s.put_writer_compaction_plan(SESSION, &compact, b"publication"),
        "plane_version_unsupported",
    );
    assert!(s.pending_writer_fold_plan(SESSION).unwrap().is_none());
    assert_eq!(
        s.session_trim_status(SESSION, STREAM)
            .unwrap()
            .requested_floor,
        0
    );
    assert_code(
        s.begin_takeover_import(SESSION, Some(&state(200, 4)), &Default::default()),
        "lease_not_takeover_verify",
    );
}

#[test]
fn confirmed_reservations_count_toward_the_seal_cap() {
    let f = fixture();
    let s = &f.store;
    let mut confirmed = state(200, 4);
    confirmed.reservations = (0..16).map(|n| [n; 16]).collect();
    mirror(s, &confirmed);
    cut_code(
        s.seal_session_cut([17; 16], &[item(s)], [99; 16]).unwrap(),
        "cut_reservations_full",
    );
    s.record_session_cut_release([0; 16], ReleasedCutOutcome::Aborted, 3)
        .unwrap();
    assert!(matches!(
        s.seal_session_cut([17; 16], &[item(s)], [99; 16]).unwrap(),
        CutOutcome::Row(_)
    ));
    assert_eq!(s.session_reserving_cuts(SESSION).unwrap().len(), 16);
}

#[test]
fn failed_plan_insertion_rolls_back_the_publication_and_discard_keeps_cursor() {
    let f = fixture();
    let s = &f.store;
    s.request_session_trim(SESSION, STREAM, 100, 3).unwrap();
    let compact = plan(s, 100);
    let journal_before = s.writer_fold_recovery_journal(SESSION).unwrap();
    s.inner.with_conn(|conn|conn.execute_batch("CREATE TRIGGER fail_plan BEFORE UPDATE OF pending_fold ON writer_fold_state WHEN NEW.pending_fold IS NOT NULL BEGIN SELECT RAISE(ABORT,'plan failure'); END;")).unwrap();
    assert!(s
        .put_writer_compaction_plan(SESSION, &compact, b"publication")
        .is_err());
    assert_eq!(
        s.writer_fold_recovery_journal(SESSION).unwrap(),
        journal_before
    );
    s.inner
        .with_conn(|conn| conn.execute_batch("DROP TRIGGER fail_plan;"))
        .unwrap();
    s.put_writer_compaction_plan(SESSION, &compact, b"publication")
        .unwrap();
    s.discard_writer_compaction_plan(SESSION, compact.token_header_hash, b"remaining journal")
        .unwrap();
    assert_eq!(s.compaction_cursor(SESSION).unwrap(), None);
    assert_eq!(
        s.writer_fold_recovery_journal(SESSION).unwrap(),
        Some(b"remaining journal".to_vec())
    );
    assert!(s.pending_writer_fold_plan(SESSION).unwrap().is_none());
}

#[test]
fn release_without_a_lease_changes_the_row_but_keeps_the_confirmed_reservation() {
    let f = fixture();
    let s = &f.store;
    s.seal_session_cut([1; 16], &[item(s)], [2; 16]).unwrap();
    let mut confirmed = state(200, 4);
    confirmed.reservations = vec![[1; 16]];
    mirror(s, &confirmed);
    lease(s, LeaseState::LocalOnly);
    s.record_session_cut_release([1; 16], ReleasedCutOutcome::Aborted, 3)
        .unwrap();
    assert_eq!(s.released_session_cut([1; 16]).unwrap(), None);
    assert!(s
        .session_reserving_cuts(SESSION)
        .unwrap()
        .contains(&[1; 16]));
    assert_code(
        s.record_session_cut_release([9; 16], ReleasedCutOutcome::Aborted, 3),
        "cut_release_unknown",
    );
    lease(s, LeaseState::Active);
    s.record_session_cut_release([1; 16], ReleasedCutOutcome::Aborted, 3)
        .unwrap();
    confirmed.reservations.clear();
    mirror(s, &confirmed);
    s.record_session_cut_release([1; 16], ReleasedCutOutcome::Aborted, 3)
        .unwrap();
    assert!(s.session_reserving_cuts(SESSION).unwrap().is_empty());
}

#[test]
fn cloud_retention_tables_are_account_scoped_and_checkpoint_rows_are_not_imported() {
    let f = fixture();
    let s = &f.store;
    s.seal_session_cut([1; 16], &[item(s)], [2; 16]).unwrap();
    s.record_session_cut_release([1; 16], ReleasedCutOutcome::Aborted, 3)
        .unwrap();
    s.request_session_trim(SESSION, STREAM, 100, 3).unwrap();
    s.clear_for_unenroll().unwrap();
    for table in [
        "session_confirmed_state",
        "session_checkpoints",
        "session_trim_requests",
        "session_released_cuts",
        "session_cut_cancelled_floors",
    ] {
        assert_eq!(
            s.inner
                .with_conn(|conn| conn.query_row(
                    &format!("SELECT count(*) FROM {table}"),
                    [],
                    |r| r.get::<_, i64>(0)
                ))
                .unwrap(),
            0,
            "{table}"
        );
    }
    assert_eq!(
        s.inner
            .with_conn_snapshot(|conn| floor_state(conn, SESSION, STREAM))
            .unwrap()
            .map(|floor| floor.0),
        Some(0),
        "the local floor survives unenroll"
    );
    mirror(
        s,
        &SessionConfirmedState {
            last_seq: 4,
            streams: vec![stream(STREAM, &[b'a'; 100], 200)],
            reservations: vec![],
        },
    );
    assert_eq!(s.compaction_cursor(SESSION).unwrap(), Some(1));
    assert_code(
        s.request_session_trim(SESSION, STREAM, 100, 3),
        "trim_checkpoint_unknown",
    );
}

#[test]
fn prune_below_floor_waits_for_settled_attested_unreserved_head_and_keeps_straddler() {
    let f = Fixture::new();
    let s = &f.store;
    const OTHER_SESSION: [u8; 16] = [0x72; 16];
    append(s, STREAM, &[b'a'; 50]); // seq 1 [0,50): wholly below the floor
    append(s, "other", &[b'o'; 10]); // seq 2: a stream with no floor
    append(s, STREAM, &[b'a'; 50]); // seq 3 [50,100): crosses floor 75
    append(s, STREAM, &[b'a'; 50]); // seq 4 [100,150)
    append(s, STREAM, &[b'a'; 50]); // seq 5 [150,200): at the retention floor
    s.append_session_record(OTHER_SESSION, STREAM, None, 50, |offset| {
        Ok(frame(STREAM, offset, &[b'a'; 50]))
    })
    .unwrap();
    // Exercise pruning after our own writer signed the floor. A takeover from
    // someone else's unknown floor holds the prefix out of live WAL instead.
    s.inner
        .with_conn_fenced(|conn| {
            write_confirmed_state(
                conn,
                SESSION,
                &SessionConfirmedState {
                    last_seq: 5,
                    streams: vec![stream(STREAM, &[b'a'; 75], 200), stream("other", b"", 10)],
                    reservations: vec![],
                },
            )
        })
        .unwrap();
    s.inner.with_conn_fenced(|conn| {
        conn.execute("INSERT INTO writer_fold_watermarks(session_ref,covered_through,retention_floor,completed_token_seq,completed_header_hash) VALUES(?1,5,5,3,?2)",params![SESSION,[0u8;32]])?;
        Ok(())
    }).unwrap();
    let digest = |s: &EngramStore| {
        s.session_stream_digest(SESSION, STREAM, 200)
            .unwrap()
            .unwrap()
            .digest
    };
    let snapshot = |s: &EngramStore| {
        (
            held_seqs(s),
            (3..=5)
                .map(|seq| s.read_held_session_wal(SESSION, seq).unwrap())
                .collect::<Vec<_>>(),
            s.session_wal_held_range(OTHER_SESSION).unwrap(),
            s.inner
                .with_conn(|conn| {
                    conn.query_row(
                        &format!(
                            "SELECT count(*) FROM {index} WHERE session_ref=?1",
                            index = crate::test_history_tables().index
                        ),
                        params![SESSION],
                        |r| r.get::<_, i64>(0),
                    )
                })
                .unwrap(),
        )
    };
    assert_eq!(digest(s), running(&[b'a'; 200]).finish());
    let before = snapshot(s);
    assert_eq!(before.0, vec![1, 2, 3, 4, 5]);
    assert_eq!(before.3, 5);
    // The head that signed the floor is not settled yet.
    assert_code(
        s.prune_session_below_floors(SESSION, 2),
        "prune_head_unsettled",
    );
    assert_eq!(snapshot(s), before);
    // Settled, but this device has not re-attested its roots at that head.
    assert_code(
        s.prune_session_below_floors(SESSION, 3),
        "prune_head_unattested",
    );
    assert_eq!(snapshot(s), before);
    s.put_session_root(&SessionRootRow {
        session_ref: SESSION,
        last_verified_token_hash: [4; 32],
        token_seq: 3,
    })
    .unwrap();
    // An unreleased cut names the whole prefix, including below-floor bytes.
    let cut = [0x31; 16];
    assert!(matches!(
        s.seal_session_cut(cut, &[item(s)], [2; 16]).unwrap(),
        CutOutcome::Row(_)
    ));
    assert_code(
        s.prune_session_below_floors(SESSION, 3),
        "trim_cut_reserved",
    );
    assert_eq!(snapshot(s), before);
    s.record_session_cut_release(cut, ReleasedCutOutcome::Aborted, 3)
        .unwrap();
    assert!(s.session_reserving_cuts(SESSION).unwrap().is_empty());
    // One index row (seq 1, ending at 50) and one WAL row (seq 1).
    assert_eq!(
        s.prune_session_below_floors(SESSION, 3).unwrap(),
        2,
        "only rows wholly below the floor are removed"
    );
    let after = snapshot(s);
    assert_eq!(
        after.0,
        vec![2, 3, 4, 5],
        "the floor-crossing record, other streams and the retention suffix stay"
    );
    assert_eq!(
        after.1, before.1,
        "bytes from the floor onward are unchanged"
    );
    assert_eq!(after.2, before.2, "another session is untouched");
    assert_eq!(after.3, 4);
    assert_eq!(digest(s), running(&[b'a'; 200]).finish());
    assert_eq!(
        s.session_stream_digest(SESSION, "other", 10)
            .unwrap()
            .unwrap()
            .digest,
        running(&[b'o'; 10]).finish()
    );
    assert_eq!(s.prune_session_below_floors(SESSION, 3).unwrap(), 0);
}

/// Two uploaded records that were deleted here while another computer has the
/// lease, so that the cloud can't confirm it.
fn deleted_while_held_elsewhere() -> Fixture {
    let f = Fixture::new();
    for _ in 0..2 {
        append(&f.store, STREAM, &[b'a'; 50]);
    }
    mirror(&f.store, &state(100, 2));
    lease(&f.store, LeaseState::Inactive);
    f.store
        .discard_session_stream(SESSION, STREAM, true, false)
        .unwrap();
    assert_eq!(deletion(&f.store), (100, Some(100)));
    f
}

/// Where the stream starts here, and which deletion waits for the cloud.
fn deletion(s: &EngramStore) -> (u64, Option<u64>) {
    (
        s.session_stream_read_floor(SESSION, STREAM)
            .unwrap()
            .map_or(0, |(floor, _)| floor),
        s.session_cloud_discard_target(SESSION, STREAM).unwrap(),
    )
}

fn ends(end: u64) -> std::collections::BTreeMap<String, u64> {
    [(STREAM.to_owned(), end)].into()
}

#[test]
fn newer_records_of_another_computer_win_against_a_deletion_the_cloud_never_got() {
    // The head lists no floors, or the stream starts at one of these.
    for signed in [None, Some(0), Some(50)] {
        let f = deleted_while_held_elsewhere();
        let s = &f.store;
        lease(s, LeaseState::TakeoverVerify);
        // The newer record isn't folded yet, so only the verified end shows it.
        let head = signed.map(|floor| SessionConfirmedState {
            last_seq: 3,
            streams: vec![stream(STREAM, &[b'a'; 100][..floor], 100)],
            reservations: vec![],
        });
        assert_eq!(
            s.begin_takeover_import(SESSION, head.as_ref(), &ends(150))
                .unwrap(),
            TakeoverImport {
                held_bytes: 0,
                reopened: true
            }
        );
        let floor = signed.unwrap_or(0) as u64;
        assert_eq!(deletion(s), (floor, None), "{signed:?}");
        assert_eq!(
            s.session_trim_status(SESSION, STREAM)
                .unwrap()
                .requested_floor,
            floor
        );
        assert!(!s.session_floor_is_local_only(SESSION, STREAM).unwrap());
        assert!(s.pending_session_discard_prunes().unwrap().is_empty());
        assert_eq!(held_seqs(s), [1, 2]);
        s.import_session_record(SESSION, 3, &frame(STREAM, 100, &[b'a'; 50]))
            .unwrap();
        assert_eq!(
            s.session_stream_digest(SESSION, STREAM, 150)
                .unwrap()
                .unwrap()
                .digest,
            running(&[b'a'; 150]).finish()
        );
    }
}

#[test]
fn a_deletion_stays_without_newer_records_or_once_the_cloud_confirmed_it() {
    #[derive(Debug, Clone, Copy, PartialEq)]
    enum Case {
        NothingNewer,
        WrittenHereAfterwards,
        Confirmed,
        /// The container that confirmed it is gone, and another computer began a
        /// new one with everything it still had.
        ConfirmedBefore,
    }
    for case in [
        Case::NothingNewer,
        Case::WrittenHereAfterwards,
        Case::Confirmed,
        Case::ConfirmedBefore,
    ] {
        let f = deleted_while_held_elsewhere();
        let s = &f.store;
        let (floor, end) = match case {
            Case::NothingNewer => (0, 100),
            Case::WrittenHereAfterwards => {
                append(s, STREAM, &[b'a'; 50]);
                (0, 150)
            }
            Case::Confirmed => (100, 150),
            Case::ConfirmedBefore => {
                let confirmed = SessionConfirmedState {
                    last_seq: 2,
                    streams: vec![stream(STREAM, &[b'a'; 100], 100)],
                    reservations: vec![],
                };
                mirror(s, &confirmed);
                s.clear_for_unenroll().unwrap();
                (0, 150)
            }
        };
        lease(s, LeaseState::TakeoverVerify);
        let head = SessionConfirmedState {
            last_seq: 3,
            streams: vec![stream(STREAM, &[b'a'; 100][..floor], end)],
            reservations: vec![],
        };
        let import = s
            .begin_takeover_import(SESSION, Some(&head), &ends(end))
            .unwrap();
        assert!(!import.reopened, "{case:?}");
        let queued = (case != Case::ConfirmedBefore).then_some(100);
        assert_eq!(deletion(s), (100, queued), "{case:?}");
    }
}

/// The module has a checkpoint for that, so it needs none of the older records.
#[test]
fn a_trim_above_a_forgotten_deletion_stays_requested() {
    let f = deleted_while_held_elsewhere();
    let s = &f.store;
    for _ in 0..2 {
        append(s, STREAM, &[b'a'; 50]);
    }
    mirror(s, &state(200, 4));
    s.declare_session_checkpoint(SESSION, STREAM, 150, 200, 3)
        .unwrap();
    s.request_session_trim(SESSION, STREAM, 150, 3).unwrap();
    lease(s, LeaseState::TakeoverVerify);
    let import = s
        .begin_takeover_import(SESSION, Some(&state(200, 5)), &ends(250))
        .unwrap();
    assert!(import.reopened);
    assert_eq!(deletion(s), (0, None));
    let trim = s.session_trim_status(SESSION, STREAM).unwrap();
    assert_eq!((trim.requested_floor, trim.committed_floor), (150, 0));
}

fn arrived(s: &EngramStore) -> u64 {
    s.session_stream_arrived_ends(SESSION).unwrap()[STREAM]
}

/// Adopting the signed state raises the durable end before the records are here.
#[test]
fn an_import_that_stopped_counts_only_the_records_that_arrived() {
    for known in [false, true] {
        let f = Fixture::new();
        let s = &f.store;
        if known {
            append(s, STREAM, &[b'a'; 50]);
        }
        mirror(s, &state(150, 3));
        assert_eq!(s.session_stream_offsets(SESSION).unwrap()[STREAM], 150);
        assert_eq!(arrived(s), if known { 50 } else { 0 });
        for (seq, end) in [(1, 50), (2, 100), (3, 150)] {
            s.import_session_record(SESSION, seq, &frame(STREAM, end - 50, &[b'a'; 50]))
                .unwrap();
            assert_eq!(arrived(s), end);
        }
        // Later records of this computer are here, whatever the cloud has signed.
        append(s, STREAM, b"more");
        assert_eq!(arrived(s), 154);
    }

    // A stream that starts at its signed floor has nothing before it.
    let f = Fixture::new();
    let s = &f.store;
    let mut trimmed = state(150, 3);
    trimmed.streams = vec![stream(STREAM, &[b'a'; 100], 150)];
    mirror(s, &trimmed);
    assert_eq!(arrived(s), 100);
}

/// An older version stopped during the import. It had raised the end, but it never
/// forgot the deletion that the cloud hadn't confirmed. The raised end must not
/// make the records of the other computer look known.
#[test]
fn a_deletion_loses_also_after_an_import_that_stopped() {
    let f = deleted_while_held_elsewhere();
    let s = &f.store;
    lease(s, LeaseState::TakeoverVerify);
    s.begin_takeover_import(SESSION, Some(&state(150, 3)), &Default::default())
        .unwrap();
    assert_eq!(deletion(s), (100, Some(100)));
    assert_eq!(s.session_stream_offsets(SESSION).unwrap()[STREAM], 150);
    let import = s
        .begin_takeover_import(SESSION, Some(&state(150, 3)), &ends(150))
        .unwrap();
    assert!(import.reopened);
    assert_eq!(deletion(s), (0, None));
}

/// Clearing the cloud's records deletes the signed state, and only that tells an
/// end which the import raised from a real one.
#[test]
fn a_clear_during_an_import_goes_back_to_the_records_that_arrived() {
    for clear in ["unenroll", "wipe", "missing copy"] {
        // How many of the three records were here before, and how many after the
        // import stopped.
        for (known, here) in [(0, 0), (0, 2), (1, 1), (1, 2)] {
            let case = format!("{clear}: {known} known, {here} here");
            let f = Fixture::new();
            let s = &f.store;
            for _ in 0..known {
                append(s, STREAM, &[b'a'; 50]);
            }
            lease(s, LeaseState::TakeoverVerify);
            s.begin_takeover_import(SESSION, Some(&state(150, 3)), &ends(150))
                .unwrap();
            for n in 0..here {
                s.import_session_record(SESSION, n + 1, &frame(STREAM, n * 50, &[b'a'; 50]))
                    .unwrap();
            }
            match clear {
                "unenroll" => s.clear_for_unenroll().unwrap(),
                "wipe" => s.wipe_backup_plane().unwrap(),
                _ => {
                    let record = s.session_cloud_record(SESSION).unwrap();
                    assert_eq!(record.confirmed, None, "{case}");
                    assert_eq!(
                        s.forget_missing_cloud_copy(&record).unwrap(),
                        Some(0),
                        "{case}"
                    );
                }
            }
            assert_eq!(s.session_confirmed_state(SESSION).unwrap(), None, "{case}");
            let end = here * 50;
            assert_eq!(
                s.session_stream_offsets(SESSION)
                    .unwrap()
                    .get(STREAM)
                    .copied(),
                (end > 0).then_some(end),
                "{case}"
            );
            assert_eq!(s.session_has_history(SESSION).unwrap(), end > 0, "{case}");
            // The next record goes on right there, with the right SHA-256 state.
            append(s, STREAM, &[b'a'; 50]);
            let digest = s.session_stream_digest(SESSION, STREAM, end + 50).unwrap();
            assert_eq!(
                digest.expect("the record is indexed").digest,
                running(&vec![b'a'; end as usize + 50]).finish(),
                "{case}"
            );
        }
    }
}

#[test]
fn a_clear_takes_no_end_below_a_floor_or_below_records_of_this_computer() {
    let end_after = |s: &EngramStore| {
        s.clear_for_unenroll().unwrap();
        s.session_stream_offsets(SESSION).unwrap()[STREAM]
    };
    // Nothing arrived behind the floor that the cloud had signed.
    let f = Fixture::new();
    let s = &f.store;
    let mut trimmed = state(150, 3);
    trimmed.streams = vec![stream(STREAM, &[b'a'; 100], 150)];
    mirror(s, &trimmed);
    assert_eq!(end_after(s), 100);
    append(s, STREAM, &[b'a'; 50]);
    let digest = s.session_stream_digest(SESSION, STREAM, 150).unwrap();
    assert_eq!(digest.unwrap().digest, running(&[b'a'; 150]).finish());

    // An older version wrote two records without an index.
    let f = Fixture::new();
    let s = &f.store;
    append(s, STREAM, &[b'a'; 50]);
    append(s, STREAM, &[b'a'; 50]);
    let sql = |s: &EngramStore, sql: &str| {
        s.inner
            .with_conn_fenced(|conn| conn.execute_batch(sql))
            .unwrap();
    };
    sql(
        s,
        &format!(
            "DELETE FROM {index}",
            index = crate::test_history_tables().index
        ),
    );
    mirror(s, &state(150, 3));
    assert_eq!(end_after(s), 100);

    // It has uploaded all three and keeps nothing that says so.
    let f = Fixture::new();
    let s = &f.store;
    for _ in 0..3 {
        append(s, STREAM, &[b'a'; 50]);
    }
    mirror(s, &state(150, 3));
    s.put_writer_uploaded_through(SESSION, 3).unwrap();
    sql(
        s,
        &format!(
            "DELETE FROM {index}; DELETE FROM {records};",
            index = crate::test_history_tables().index,
            records = crate::test_history_tables().records
        ),
    );
    assert_eq!(end_after(s), 150);
}
