use super::*;
use crate::{
    tests::{descriptor_at, store, store_dir},
    ChunkPolicy, GenerationScope, GenerationTrigger, MIGRATIONS,
};

const ACCOUNT: [u8; 16] = [1; 16];
const FOREIGN: [u8; 16] = [2; 16];
const DAY: u64 = 86_400_000;
const WEEK: u64 = 7 * DAY;

fn count(store: &EngramStore, table: &str, account: [u8; 16]) -> u64 {
    store
        .inner
        .with_conn(|conn| {
            conn.query_row(
                &format!("SELECT count(*) FROM {table} WHERE account_id=?1"),
                params![account],
                |row| get_unsigned(row, 0),
            )
        })
        .unwrap()
}

fn answer() -> BackupRequestAnswer {
    BackupRequestAnswer {
        params_hash: [9; 32],
        answer: b"answer".to_vec(),
    }
}

fn job(n: u8, at: u64) -> BackupJob {
    BackupJob {
        job_id: [n; 16],
        kind: BackupJobKind::Restore,
        started_at_ms: at,
        status: b"planning".to_vec(),
    }
}

fn run(start: u64) -> BackupRun {
    BackupRun {
        started_at_ms: start,
        ended_at_ms: start + 1,
        trigger: BackupRunTrigger::Capture(GenerationTrigger::Manual),
        outcome: BackupRunOutcome::Published,
        generation: Some(1),
        bytes_uploaded: 42,
        objects_uploaded: 3,
        code: None,
        reason: None,
    }
}

fn capture(store: &EngramStore, byte: u8, trigger: Option<GenerationTrigger>) -> u64 {
    let reservation = store.reserve_generation().unwrap();
    match trigger {
        Some(trigger) => store.record_generation_with_trigger(
            reservation,
            [byte; 16],
            [byte; 32],
            [byte; 16],
            0,
            ChunkPolicy::ContentDefined,
            1,
            50,
            &[],
            None,
            Some(trigger),
            GenerationScope::Full,
        ),
        None => store.record_generation_full(
            reservation,
            [byte; 16],
            [byte; 32],
            [byte; 16],
            0,
            ChunkPolicy::ContentDefined,
            1,
            50,
            &[],
            None,
        ),
    }
    .unwrap()
}

#[test]
fn schema_76_seed_survives_upgrade_and_legacy_reopen() {
    let original = store_dir();
    let copy = store_dir();
    let original_descriptor = descriptor_at(&original);
    let copy_descriptor = descriptor_at(&copy);
    let previous_chain = &MIGRATIONS[..MIGRATIONS.iter().position(|m| m.version == 77).unwrap()];
    let previous = EngramStore::open_with_chain(&original_descriptor, previous_chain).unwrap();
    assert_eq!(previous.schema_head().unwrap(), 76);
    assert_eq!(capture(&previous, 1, None), 1);
    // That schema has no column saying what a generation covered.
    let first = previous
        .inner
        .with_conn(|conn| {
            conn.query_row(
                &format!(
                    "SELECT {} FROM generations WHERE device_seq=1",
                    crate::GENERATION_COLUMNS.replace("full_backup", "1")
                ),
                [],
                crate::decode_generation,
            )
        })
        .unwrap();
    drop(previous);

    let source = Connection::open(original.join("store.db")).unwrap();
    let mut snapshot = Connection::open(copy.join("store.db")).unwrap();
    rusqlite::backup::Backup::new(&source, &mut snapshot)
        .unwrap()
        .run_to_completion(64, std::time::Duration::from_millis(1), None)
        .unwrap();
    drop(snapshot);
    drop(source);

    let head = u64::from(MIGRATIONS.last().unwrap().version);
    let migrated = EngramStore::open(&copy_descriptor).unwrap();
    assert_eq!(migrated.schema_head().unwrap(), head);
    assert_eq!(
        migrated.generation_with_trigger(1).unwrap(),
        Some((first.clone(), None))
    );
    assert_eq!(migrated.generation_with_trigger(2).unwrap(), None);
    assert_eq!(capture(&migrated, 2, Some(GenerationTrigger::Scheduled)), 2);
    assert_eq!(capture(&migrated, 3, Some(GenerationTrigger::Manual)), 3);
    drop(migrated);

    let previous = EngramStore::open_with_chain(&copy_descriptor, previous_chain).unwrap();
    assert_eq!(
        previous.schema_head().unwrap(),
        head,
        "reopen must not downgrade the schema"
    );
    assert_eq!(previous.generation(Some(1)).unwrap(), Some(first));
    assert_eq!(
        previous.generation(Some(2)).unwrap().unwrap().staged_bytes,
        50
    );
    assert_eq!(capture(&previous, 4, None), 4);
    drop(previous);

    let reopened = EngramStore::open(&copy_descriptor).unwrap();
    for (seq, expected) in [
        (2, Some(GenerationTrigger::Scheduled)),
        (3, Some(GenerationTrigger::Manual)),
        (4, None),
    ] {
        assert_eq!(
            reopened.generation_with_trigger(seq).unwrap().unwrap().1,
            expected
        );
    }
}

#[test]
fn schema_77_reopens_pending_deletion_and_can_still_write_ordinary_answers() {
    let path = store_dir();
    let descriptor = descriptor_at(&path);
    // Open with the migration chain ending at schema 77, as the build before
    // schema 78 did. Migrations after 78 don't touch these tables.
    let previous_chain = &MIGRATIONS[..MIGRATIONS.iter().position(|m| m.version == 78).unwrap()];
    assert_eq!(previous_chain.last().unwrap().version, 77);
    let now = 15 * DAY;
    let request = "backup.delete_restore_points";
    let pending = BackupRequestPending {
        params_hash: [9; 32],
        journal: b"signed wire".to_vec(),
    };
    let updated = BackupRequestPending {
        params_hash: pending.params_hash,
        journal: b"replacement wire".to_vec(),
    };
    let first = EngramStore::open_with_chain(&descriptor, previous_chain).unwrap();
    assert_eq!(first.schema_head().unwrap(), 77);
    drop(first);

    let migrated = EngramStore::open(&descriptor).unwrap();
    migrated
        .with_backup_app_write(ACCOUNT, |write| {
            write.record_request_pending(request, "p", &pending, now)?;
            write.mark_restore_point_deleted([2; 16], 8, [3; 16])
        })
        .unwrap();
    assert_eq!(
        migrated
            .backup_request_answer(ACCOUNT, request, "p", now)
            .unwrap(),
        None
    );
    assert_eq!(
        migrated
            .backup_request_pending(ACCOUNT, request, "p", now)
            .unwrap(),
        Some(pending.clone())
    );
    drop(migrated);

    let previous = EngramStore::open_with_chain(&descriptor, previous_chain).unwrap();
    assert_eq!(
        previous.schema_head().unwrap(),
        u64::from(MIGRATIONS.last().unwrap().version)
    );
    // Use the previous INSERT's column list: it does not know about pending.
    previous.inner.with_conn(|conn| {
        conn.execute(
            "INSERT INTO request_keys(account_id, operation, request_key, params_hash, answer, created_at_ms)
             VALUES (?1, 'backup.pause', 'prior-client', ?2, ?3, ?4)",
            params![ACCOUNT, [7u8;32], b"legacy answer".as_slice(), sql_u64(now)?],
        )
    }).unwrap();
    drop(previous);

    let reopened = EngramStore::open(&descriptor).unwrap();
    assert_eq!(
        reopened
            .backup_request_answer(ACCOUNT, "backup.pause", "prior-client", now)
            .unwrap()
            .unwrap()
            .answer,
        b"legacy answer"
    );
    assert!(reopened
        .restore_point_marked_deleted(ACCOUNT, [2; 16], 8, [3; 16])
        .unwrap());
    assert!(!reopened
        .restore_point_marked_deleted(FOREIGN, [2; 16], 8, [3; 16])
        .unwrap());
    reopened
        .with_backup_app_write(ACCOUNT, |write| {
            write.advance_request_pending(
                request,
                "p",
                &pending,
                BackupRequestUpdate::Pending(&updated.journal),
                now,
            )
        })
        .unwrap();
    assert!(reopened
        .with_backup_app_write(ACCOUNT, |write| {
            write.advance_request_pending(
                request,
                "p",
                &pending,
                BackupRequestUpdate::Answer(b"wrong"),
                now,
            )
        })
        .is_err());
    reopened
        .with_backup_app_write(ACCOUNT, |write| {
            write.advance_request_pending(
                request,
                "p",
                &updated,
                BackupRequestUpdate::Answer(b"first answer"),
                now,
            )
        })
        .unwrap();
    assert!(reopened
        .with_backup_app_write(ACCOUNT, |write| {
            write.advance_request_pending(
                request,
                "p",
                &updated,
                BackupRequestUpdate::Pending(&pending.journal),
                now,
            )
        })
        .is_err());
    assert_eq!(
        reopened
            .backup_request_pending(ACCOUNT, request, "p", now)
            .unwrap(),
        None
    );
    assert_eq!(
        reopened
            .backup_request_answer(ACCOUNT, request, "p", now)
            .unwrap()
            .unwrap()
            .answer,
        b"first answer"
    );
    assert_eq!(
        reopened
            .backup_request_answer(ACCOUNT, request, "p", now + WEEK)
            .unwrap(),
        None
    );
}

#[test]
fn usage_keeps_latest_read_of_each_day_and_at_most_ninety_days() {
    let (_dir, store) = store();
    store
        .with_backup_app_write(ACCOUNT, |tx| {
            for day in 0..=90 {
                tx.record_usage_sample(BackupUsageSample {
                    read_at_ms: day * DAY,
                    used_bytes: day,
                })?;
            }
            for (elapsed, used_bytes) in [(100, 1000), (50, 500)] {
                tx.record_usage_sample(BackupUsageSample {
                    read_at_ms: 90 * DAY + elapsed,
                    used_bytes,
                })?;
            }
            // A delayed write for the day that just aged out must not grow the table.
            tx.record_usage_sample(BackupUsageSample {
                read_at_ms: 0,
                used_bytes: 0,
            })
        })
        .unwrap();
    assert_eq!(count(&store, "backup_usage_samples", ACCOUNT), 90);
    let rows = store.backup_usage_samples(ACCOUNT, 90 * DAY + 100).unwrap();
    assert_eq!(rows.len(), 90);
    assert_eq!(rows.first().unwrap().read_at_ms, DAY);
    assert_eq!(rows.last().unwrap().used_bytes, 1000);
    assert!(store
        .backup_usage_samples(ACCOUNT, 180 * DAY)
        .unwrap()
        .is_empty());
    assert!(store
        .backup_usage_samples(FOREIGN, 90 * DAY + 100)
        .unwrap()
        .is_empty());
    store
        .with_backup_app_write(ACCOUNT, |tx| {
            tx.record_usage_sample(BackupUsageSample {
                read_at_ms: 180 * DAY,
                used_bytes: 180,
            })
        })
        .unwrap();
    assert_eq!(count(&store, "backup_usage_samples", ACCOUNT), 1);
}

#[test]
fn keys_are_immutable_scoped_capped_and_expire_at_seven_days() {
    let (_dir, store) = store();
    store
        .with_backup_app_write(ACCOUNT, |tx| {
            for n in 0..1001 {
                tx.record_request_answer("restore.start", &n.to_string(), &answer(), 0)?;
            }
            tx.record_request_answer("export.start", "1000", &answer(), 1)
        })
        .unwrap();
    assert_eq!(count(&store, "request_keys", ACCOUNT), 1_000);
    assert_eq!(
        store
            .backup_request_answer(ACCOUNT, "restore.start", "1", 1)
            .unwrap(),
        None
    );
    assert_eq!(
        store
            .backup_request_answer(ACCOUNT, "restore.start", "1000", WEEK - 1)
            .unwrap(),
        Some(answer())
    );
    assert_eq!(
        store
            .backup_request_answer(ACCOUNT, "restore.start", "1000", WEEK)
            .unwrap(),
        None
    );
    assert_eq!(
        store
            .backup_request_answer(FOREIGN, "restore.start", "1000", 1)
            .unwrap(),
        None
    );
    let replacement = BackupRequestAnswer {
        params_hash: [8; 32],
        answer: b"new answer".to_vec(),
    };
    store
        .with_backup_app_write(ACCOUNT, |tx| {
            tx.record_request_answer("restore.start", "1000", &replacement, WEEK)?;
            assert_eq!(
                tx.request_answer("restore.start", "1000", WEEK)?,
                Some(replacement.clone())
            );
            Ok(())
        })
        .unwrap();
    assert_eq!(count(&store, "request_keys", ACCOUNT), 2);
    assert_eq!(
        store
            .backup_request_answer(ACCOUNT, "export.start", "1000", WEEK)
            .unwrap(),
        Some(answer())
    );
}

#[test]
fn job_and_key_commit_together_and_a_duplicate_cannot_leave_a_second_job() {
    let (dir, store) = store();
    assert!(matches!(
        store.with_backup_app_write(ACCOUNT, |tx| {
            tx.insert_job(&job(1, 10), 10)?;
            tx.record_request_answer("restore.start", "key", &answer(), 10)?;
            Err::<(), _>(EngramStoreError::InvalidData("test abort".into()))
        }),
        Err(EngramStoreError::InvalidData(_))
    ));
    assert_eq!(count(&store, "backup_jobs", ACCOUNT), 0);
    assert_eq!(count(&store, "request_keys", ACCOUNT), 0);
    store
        .with_backup_app_write(ACCOUNT, |tx| {
            tx.insert_job(&job(1, 10), 10)?;
            tx.record_request_answer("restore.start", "key", &answer(), 10)
        })
        .unwrap();
    drop(store);

    let store = EngramStore::open(&descriptor_at(&dir)).unwrap();
    assert!(matches!(
        store.with_backup_app_write(ACCOUNT, |tx| {
            tx.insert_job(&job(2, 20), 20)?;
            tx.record_request_answer(
                "restore.start",
                "key",
                &BackupRequestAnswer {
                    params_hash: [7; 32],
                    answer: b"attempted replacement".to_vec(),
                },
                20,
            )
        }),
        Err(EngramStoreError::Conflict(crate::StoreConflict {
            reason: "request_key_already_recorded"
        }))
    ));
    assert_eq!(store.backup_jobs(ACCOUNT, 20).unwrap(), [job(1, 10)]);
    assert_eq!(
        store
            .backup_request_answer(ACCOUNT, "restore.start", "key", 20)
            .unwrap(),
        Some(answer())
    );
}

#[test]
fn jobs_keep_twenty_and_expired_jobs_are_not_revived_by_progress() {
    let (_dir, store) = store();
    store
        .with_backup_app_write(ACCOUNT, |tx| {
            for n in 0..21 {
                tx.insert_job(&job(n, 1), 1)?;
            }
            assert!(tx.update_job_status([20; 16], b"done", 2)?);
            Ok(())
        })
        .unwrap();
    let rows = store.backup_jobs(ACCOUNT, 2).unwrap();
    assert_eq!(rows.len(), 20);
    assert_eq!(rows.first().unwrap().job_id, [20; 16]);
    assert_eq!(rows.last().unwrap().job_id, [1; 16]);
    assert_eq!(
        store
            .backup_job(ACCOUNT, [20; 16], WEEK)
            .unwrap()
            .unwrap()
            .status,
        b"done"
    );
    assert!(store.backup_jobs(ACCOUNT, WEEK + 1).unwrap().is_empty());
    store
        .with_backup_app_write(ACCOUNT, |tx| {
            assert!(!tx.update_job_status([20; 16], b"still done", WEEK + 1)?);
            tx.insert_job(&job(21, WEEK + 1), WEEK + 1)
        })
        .unwrap();
    assert_eq!(count(&store, "backup_jobs", ACCOUNT), 1);
    assert_eq!(store.backup_job(ACCOUNT, [20; 16], WEEK + 1).unwrap(), None);
}

#[test]
fn history_caps_at_one_hundred_and_uses_a_stable_position() {
    let (_dir, store) = store();
    store
        .with_backup_app_write(ACCOUNT, |tx| {
            for generation in 1..=101 {
                tx.record_run(&BackupRun {
                    generation: Some(generation),
                    ..run(100)
                })?;
            }
            Ok(())
        })
        .unwrap();
    assert_eq!(count(&store, "backup_run_history", ACCOUNT), 100);
    let rows = store.backup_run_history(ACCOUNT, None, 100).unwrap();
    assert_eq!(rows.first().unwrap().run.generation, Some(101));
    assert_eq!(rows.last().unwrap().run.generation, Some(2));
    let boundary = store.backup_run_history(ACCOUNT, None, 1).unwrap()[0].position();
    store
        .with_conn_fenced(|conn| {
            conn.execute(
                "DELETE FROM backup_run_history WHERE id=?1",
                params![sql_u64(boundary.id)?],
            )?;
            Ok(())
        })
        .unwrap();
    assert_eq!(
        store
            .backup_run_history(ACCOUNT, Some(boundary), 1)
            .unwrap()[0]
            .run
            .generation,
        Some(100)
    );
    assert!(store
        .backup_run_history(FOREIGN, Some(boundary), 1)
        .unwrap()
        .is_empty());
}

#[test]
fn consecutive_identical_skips_extend_one_row_but_retry_has_its_own_row() {
    let (_dir, store) = store();
    let skip = BackupRun {
        trigger: BackupRunTrigger::Skipped,
        outcome: BackupRunOutcome::Skipped,
        generation: None,
        bytes_uploaded: 0,
        objects_uploaded: 0,
        code: Some("not_ready".into()),
        reason: Some("Not ready".into()),
        ..run(1)
    };
    let staged = BackupRun {
        outcome: BackupRunOutcome::Staged,
        ..run(5)
    };
    let retry = BackupRun {
        trigger: BackupRunTrigger::Retry,
        ..run(7)
    };
    store
        .with_backup_app_write(ACCOUNT, |tx| {
            tx.record_run(&skip)?;
            tx.record_run(&BackupRun {
                started_at_ms: 3,
                ended_at_ms: 4,
                ..skip.clone()
            })?;
            tx.record_run(&staged)?;
            tx.record_run(&retry)
        })
        .unwrap();
    let runs = store.backup_run_history(ACCOUNT, None, 100).unwrap();
    assert_eq!(
        runs.into_iter().map(|row| row.run).collect::<Vec<_>>(),
        [
            retry,
            staged,
            BackupRun {
                ended_at_ms: 4,
                ..skip
            }
        ]
    );
}

#[test]
fn pause_and_recovery_code_records_update_in_place_and_pause_expires() {
    let (dir, store) = store();
    store
        .with_backup_app_write(ACCOUNT, |tx| {
            tx.put_pause(BackupPause {
                started_at_ms: 10,
                until_at_ms: Some(20),
            })?;
            tx.put_pause(BackupPause {
                started_at_ms: 11,
                until_at_ms: Some(30),
            })?;
            assert!(!tx.clear_expired_pause(20)?);
            tx.record_recovery_code_set_at(12)?;
            tx.record_recovery_code_set_at(13)
        })
        .unwrap();
    drop(store);
    let store = EngramStore::open(&descriptor_at(&dir)).unwrap();
    assert_eq!(count(&store, "backup_pause", ACCOUNT), 1);
    assert_eq!(count(&store, "recovery_code_record", ACCOUNT), 1);
    assert_eq!(
        store.backup_pause(ACCOUNT, 29).unwrap(),
        Some(BackupPause {
            started_at_ms: 10,
            until_at_ms: Some(30)
        })
    );
    assert_eq!(store.backup_pause(ACCOUNT, 30).unwrap(), None);
    assert_eq!(store.backup_pause(FOREIGN, 29).unwrap(), None);
    assert_eq!(store.recovery_code_set_at(ACCOUNT).unwrap(), Some(13));
    assert_eq!(store.recovery_code_set_at(FOREIGN).unwrap(), None);
    store
        .with_backup_app_write(ACCOUNT, |tx| {
            assert!(tx.clear_expired_pause(30)?);
            Ok(())
        })
        .unwrap();
    assert_eq!(count(&store, "backup_pause", ACCOUNT), 0);
}

#[test]
fn pause_limits_are_checked_again_after_the_clock_moves_back() {
    let (_dir, store) = store();
    const MONTH: u64 = MAX_BACKUP_PAUSE_MS;
    let now = 2 * MONTH;
    let seed = |started_at_ms: u64, until_at_ms: Option<u64>| {
        store
            .with_backup_app_write(ACCOUNT, |tx| tx.clear_pause())
            .unwrap();
        if until_at_ms.is_some_and(|until| until <= started_at_ms) {
            // The table's CHECK constraint rejects until<=started, so seed
            // impossible rows directly to test the cleanup that finds them.
            store
                .inner
                .with_conn(|conn| {
                    conn.execute_batch("PRAGMA ignore_check_constraints=ON")?;
                    let result = conn.execute(
                        "INSERT INTO backup_pause(account_id, started_at_ms, until_at_ms) VALUES(?1, ?2, ?3)",
                        params![
                            ACCOUNT,
                            sql_u64(started_at_ms)?,
                            until_at_ms.map(sql_u64).transpose()?
                        ],
                    );
                    conn.execute_batch("PRAGMA ignore_check_constraints=OFF")?;
                    result.map(|_| ())
                })
                .unwrap();
        } else {
            store
                .with_backup_app_write(ACCOUNT, |tx| {
                    tx.put_pause(BackupPause {
                        started_at_ms,
                        until_at_ms,
                    })
                })
                .unwrap();
        }
    };

    // A backwards clock step can leave a timed pause starting in the future.
    // It still holds while its end is within 30 days of now and after its start;
    // only the remaining time, never the total length, is capped at 30 days.
    for (started_at_ms, until_at_ms) in [
        (now + 1, now + 2),
        (now + 5 * DAY, now + 6 * DAY),
        (now + DAY, now + MONTH),
        (now, now + MONTH),
        // Total lengths over 30 days remain valid when the time left fits.
        (now - 2 * DAY, now + 29 * DAY),
        (now - 40 * DAY, now + 20 * DAY),
    ] {
        seed(started_at_ms, Some(until_at_ms));
        let expected = Some(BackupPause {
            started_at_ms,
            until_at_ms: Some(until_at_ms),
        });
        assert_eq!(
            store.backup_pause(ACCOUNT, now).unwrap(),
            expected,
            "valid timed pause ({started_at_ms}, {until_at_ms}) read at {now}"
        );
        assert!(!store
            .with_backup_app_write(ACCOUNT, |tx| tx.clear_expired_pause(now))
            .unwrap());
        assert_eq!(count(&store, "backup_pause", ACCOUNT), 1);
        assert_eq!(
            store.backup_pause(ACCOUNT, until_at_ms - 1).unwrap(),
            expected
        );
        assert_eq!(store.backup_pause(ACCOUNT, until_at_ms).unwrap(), None);
        assert!(store
            .with_backup_app_write(ACCOUNT, |tx| tx.clear_expired_pause(until_at_ms))
            .unwrap());
        assert_eq!(count(&store, "backup_pause", ACCOUNT), 0);
    }

    for (started_at_ms, until_at_ms) in [
        (now + 2 * DAY, now + DAY),         // start after end
        (now + DAY, now + DAY),             // start equals end
        (now + DAY, now + MONTH + 1),       // remaining time beyond 30 days
        (now + 2 * MONTH, now + 3 * MONTH), // far-future start and end
        (now - 2 * DAY, now - DAY),         // already ended
        (now - DAY, now),                   // ends now
    ] {
        seed(started_at_ms, Some(until_at_ms));
        assert_eq!(
            store.backup_pause(ACCOUNT, now).unwrap(),
            None,
            "invalid timed pause ({started_at_ms}, {until_at_ms}) read at {now}"
        );
        assert!(store
            .with_backup_app_write(ACCOUNT, |tx| tx.clear_expired_pause(now))
            .unwrap());
        assert_eq!(count(&store, "backup_pause", ACCOUNT), 0);
        assert_eq!(store.backup_pause(ACCOUNT, now).unwrap(), None);
    }

    // Indefinite pauses never expire. One with a future start keeps its age
    // counted from the first look after the clock correction.
    seed(now - DAY, None);
    assert_eq!(
        store.backup_pause(ACCOUNT, now).unwrap(),
        Some(BackupPause {
            started_at_ms: now - DAY,
            until_at_ms: None,
        })
    );
    assert!(!store
        .with_backup_app_write(ACCOUNT, |tx| tx.clear_expired_pause(now))
        .unwrap());
    assert_eq!(count(&store, "backup_pause", ACCOUNT), 1);

    seed(now + MONTH, None);
    assert!(!store
        .with_backup_app_write(ACCOUNT, |tx| tx.clear_expired_pause(now))
        .unwrap());
    assert_eq!(count(&store, "backup_pause", ACCOUNT), 1);
    for look in [now, now + 1] {
        assert_eq!(
            store.backup_pause(ACCOUNT, look).unwrap(),
            Some(BackupPause {
                started_at_ms: now,
                until_at_ms: None,
            })
        );
    }
    assert!(!store
        .with_backup_app_write(ACCOUNT, |tx| tx.clear_expired_pause(now + 1))
        .unwrap());
    assert_eq!(count(&store, "backup_pause", ACCOUNT), 1);
}

#[test]
fn extended_and_converted_timed_pauses_keep_their_start_and_remaining_limits() {
    let (_dir, store) = store();
    const MONTH: u64 = MAX_BACKUP_PAUSE_MS;
    let now = 2 * MONTH;

    // Extending on day 20 for 20 more days through put_pause keeps the original
    // start, so the total length is 40 days while 20 days remain.
    let start = now - 20 * DAY;
    store
        .with_backup_app_write(ACCOUNT, |tx| {
            tx.put_pause(BackupPause {
                started_at_ms: start,
                until_at_ms: Some(now + 5 * DAY),
            })?;
            tx.put_pause(BackupPause {
                started_at_ms: now,
                until_at_ms: Some(now + 20 * DAY),
            })
        })
        .unwrap();
    let extended = Some(BackupPause {
        started_at_ms: start,
        until_at_ms: Some(now + 20 * DAY),
    });
    assert_eq!(store.backup_pause(ACCOUNT, now).unwrap(), extended);
    assert!(!store
        .with_backup_app_write(ACCOUNT, |tx| tx.clear_expired_pause(now))
        .unwrap());
    assert_eq!(count(&store, "backup_pause", ACCOUNT), 1);
    assert_eq!(
        store.backup_pause(ACCOUNT, now + 20 * DAY - 1).unwrap(),
        extended
    );
    assert_eq!(store.backup_pause(ACCOUNT, now + 20 * DAY).unwrap(), None);
    assert!(store
        .with_backup_app_write(ACCOUNT, |tx| tx.clear_expired_pause(now + 20 * DAY))
        .unwrap());
    assert_eq!(count(&store, "backup_pause", ACCOUNT), 0);

    // Turning an open-ended pause that began 40 days ago into 20 more days
    // through put_pause also keeps its start.
    let open_start = now - 40 * DAY;
    store
        .with_backup_app_write(ACCOUNT, |tx| {
            tx.put_pause(BackupPause {
                started_at_ms: open_start,
                until_at_ms: None,
            })?;
            tx.put_pause(BackupPause {
                started_at_ms: now,
                until_at_ms: Some(now + 20 * DAY),
            })
        })
        .unwrap();
    let converted = Some(BackupPause {
        started_at_ms: open_start,
        until_at_ms: Some(now + 20 * DAY),
    });
    assert_eq!(store.backup_pause(ACCOUNT, now).unwrap(), converted);
    assert!(!store
        .with_backup_app_write(ACCOUNT, |tx| tx.clear_expired_pause(now))
        .unwrap());
    assert_eq!(count(&store, "backup_pause", ACCOUNT), 1);
    assert!(store
        .with_backup_app_write(ACCOUNT, |tx| tx.clear_expired_pause(now + 20 * DAY))
        .unwrap());
    assert_eq!(count(&store, "backup_pause", ACCOUNT), 0);
}

#[test]
fn account_adoption_prunes_every_foreign_table_and_unenroll_clears_the_rest() {
    let (_dir, store) = store();
    // Keep an independent inventory so omitting a table from the pruner fails.
    let tables = [
        "backup_usage_samples",
        "request_keys",
        "backup_jobs",
        "backup_run_history",
        "backup_pause",
        "recovery_code_record",
    ];
    for account in [ACCOUNT, FOREIGN] {
        store
            .with_backup_app_write(account, |tx| {
                tx.record_usage_sample(BackupUsageSample {
                    read_at_ms: 11,
                    used_bytes: 20,
                })?;
                tx.record_request_answer("restore.start", "key", &answer(), 11)?;
                tx.insert_job(&job(1, 11), 11)?;
                tx.record_run(&run(11))?;
                tx.put_pause(BackupPause {
                    started_at_ms: 11,
                    until_at_ms: None,
                })?;
                tx.record_recovery_code_set_at(11)
            })
            .unwrap();
        for table in tables {
            assert_eq!(count(&store, table, account), 1, "{table} not seeded");
        }
    }
    store.prune_backup_app_accounts(ACCOUNT).unwrap();
    for table in tables {
        assert_eq!(
            count(&store, table, FOREIGN),
            0,
            "{table} leaked across enrollment"
        );
        assert_eq!(
            count(&store, table, ACCOUNT),
            1,
            "{table} lost adopted data"
        );
    }
    let old = store.enrollment_scope().unwrap();
    store.clear_for_unenroll().unwrap();
    assert!(matches!(
        old.with_backup_app_write(ACCOUNT, |tx| tx.record_recovery_code_set_at(22)),
        Err(EngramStoreError::Conflict(crate::StoreConflict {
            reason: "enrollment_changed"
        }))
    ));
    for table in tables {
        assert_eq!(
            count(&store, table, ACCOUNT),
            0,
            "{table} survived unenrollment"
        );
    }
}

#[test]
fn backup_join_prunes_foreign_rows_but_preserves_the_computers_setup_request_keys() {
    let (_directory, store) = store();
    let setup = [0x53; 16];
    let pending = BackupRequestPending {
        params_hash: [1; 32],
        journal: vec![2],
    };
    store
        .with_backup_app_write(setup, |tx| {
            tx.record_request_answer("engram.backup_enable", "enable", &answer(), 11)?;
            tx.record_request_pending("engram.backup_join", "join", &pending, 12)
        })
        .unwrap();
    store
        .with_backup_app_write(FOREIGN, |tx| {
            tx.record_request_answer("engram.backup_join", "join", &answer(), 12)
        })
        .unwrap();
    store
        .prune_backup_app_accounts_preserving_setup(ACCOUNT, Some(setup))
        .unwrap();
    assert_eq!(count(&store, "request_keys", FOREIGN), 0);
    assert_eq!(count(&store, "request_keys", setup), 2);
    assert_eq!(
        store
            .pending_backup_join_request(setup)
            .unwrap()
            .unwrap()
            .journal,
        vec![2]
    );
}

#[test]
fn same_account_backup_wipe_clears_usage_and_history_but_keeps_account_state() {
    let (_dir, store) = store();
    store
        .with_backup_app_write(ACCOUNT, |tx| {
            tx.record_usage_sample(BackupUsageSample {
                read_at_ms: 11,
                used_bytes: 20,
            })?;
            tx.record_request_answer("restore.start", "key", &answer(), 11)?;
            tx.insert_job(&job(1, 11), 11)?;
            tx.record_run(&run(11))?;
            tx.put_pause(BackupPause {
                started_at_ms: 11,
                until_at_ms: None,
            })?;
            tx.record_recovery_code_set_at(11)
        })
        .unwrap();
    store.wipe_backup_plane().unwrap();
    assert!(store.backup_usage_samples(ACCOUNT, 11).unwrap().is_empty());
    assert!(store
        .backup_run_history(ACCOUNT, None, 10)
        .unwrap()
        .is_empty());
    assert_eq!(
        store
            .backup_request_answer(ACCOUNT, "restore.start", "key", 11)
            .unwrap(),
        Some(answer())
    );
    assert_eq!(store.backup_jobs(ACCOUNT, 11).unwrap(), [job(1, 11)]);
    assert!(store.backup_pause(ACCOUNT, 11).unwrap().is_some());
    assert_eq!(store.recovery_code_set_at(ACCOUNT).unwrap(), Some(11));
}
