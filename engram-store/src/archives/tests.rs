use super::*;
use crate::{CutOutcome, HubTakeoverFailure, PendingPurge, StoreConflict, MIGRATIONS};
use cortexkit_store_types::{Isolation, StorageBackend, StorageDescriptor};
use engram_core::cut::CutItem;
use engram_core::session_index::{encode_record_frame, RunningSha256};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

const ARCHIVE: [u8; 16] = [1; 16];
const RESTORE: [u8; 16] = [2; 16];
const DEVICE: [u8; 16] = [3; 16];
const IMPORTED: [u8; 16] = [4; 16];
const UPLOAD: [u8; 16] = [5; 16];
const LABEL: &str = r#"{"agentId":"agent-1","name":"Agent","computerName":"Host","participants":[{"module":"reserved:a","format":1}]}"#;
const TABLES: [(&str, &[&str]); 4] = [
    (
        "session_archive_jobs",
        &[
            "cut_id",
            "protection",
            "account_id",
            "ticket_fingerprint",
            "label_json",
            "created_at",
            "state",
            "failure_code",
            "failure_detail",
        ],
    ),
    (
        "session_archive_records",
        &[
            "archive_id",
            "size",
            "sha256",
            "created_at",
            "protection",
            "spent",
            "writing_cut_id",
        ],
    ),
    (
        "session_archive_restore_links",
        &[
            "cut_id",
            "archive_id",
            "protection",
            "ticket_fingerprint",
            "agent_id",
            "participants_json",
        ],
    ),
    (
        "session_archive_import_uploads",
        &[
            "upload_id",
            "caller_key",
            "size",
            "landed",
            "state",
            "last_activity",
            "sha256",
            "archive_id",
        ],
    ),
];

struct Fixture(PathBuf);

impl Fixture {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "engram-archive-store-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir(&path).unwrap();
        Self(path)
    }

    fn descriptor(&self) -> StorageDescriptor {
        StorageDescriptor {
            module_id: "engram-test".into(),
            storage_namespace: "engram".into(),
            isolation: Isolation::Module,
            backend: StorageBackend::Sqlite {
                path: self.0.join("store.db").to_str().unwrap().into(),
            },
        }
    }

    fn open(&self) -> EngramStore {
        EngramStore::open(&self.descriptor()).unwrap()
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn hash(bytes: &[u8]) -> [u8; 32] {
    let mut sha = RunningSha256::new();
    sha.update(bytes);
    sha.finish()
}

fn password_request() -> ArchiveSealRequest<'static> {
    ArchiveSealRequest {
        protection: ArchiveSealProtection::Password {
            ticket_fingerprint: hash(b"seal ticket"),
        },
        label_json: LABEL,
        created_at: 1700000000000,
        owner: None,
    }
}

fn restore_link_for(archive_id: [u8; 16]) -> ArchiveRestoreLink {
    ArchiveRestoreLink {
        archive_id,
        ticket_fingerprint: Some(hash(b"restore ticket")),
        agent_id: "agent-1".into(),
        participants_json: r#"[{"module":"reserved:a","format":1}]"#.into(),
    }
}

fn seed_record(store: &EngramStore, id: [u8; 16], writing_cut_id: Option<[u8; 16]>) {
    store.with_conn_fenced(|conn| {
        conn.execute(
            "INSERT INTO session_archive_records(archive_id,size,sha256,created_at,protection,spent,writing_cut_id)
             VALUES(?1,10,?2,100,'password',1,?3)",
            params![id, hash(b"ciphertext"), writing_cut_id],
        )
    }).unwrap();
}

fn seed_open_upload(store: &EngramStore) {
    store.with_conn_fenced(|conn| {
        conn.execute(
            "INSERT INTO session_archive_import_uploads(upload_id,caller_key,size,landed,state,last_activity)
             VALUES(?1,'caller-key',10,10,'open',100)",
            params![UPLOAD],
        )
    }).unwrap();
}

fn expect_refused(outcome: CutOutcome, expected: &str) {
    assert!(
        matches!(outcome, CutOutcome::Refused { ref code, .. } if code == expected),
        "{outcome:?}"
    );
}

fn expect_conflict<T: std::fmt::Debug>(result: Result<T, EngramStoreError>, expected: &str) {
    let error = result.unwrap_err();
    assert!(
        matches!(error, EngramStoreError::Conflict(StoreConflict { reason }) if reason == expected),
        "{error:?}"
    );
}

#[test]
fn migration_adds_exact_columns_without_rewriting_existing_cuts() {
    let fixture = Fixture::new();
    let through_74 = MIGRATIONS.partition_point(|migration| migration.version <= 74);
    let old =
        EngramStore::open_with_chain(&fixture.descriptor(), &MIGRATIONS[..through_74]).unwrap();
    assert_eq!(old.schema_head().unwrap(), 74);
    let request = HubTakeoverRequest {
        author: DEVICE,
        manifest_sha256: [7; 32],
        sealed_key: vec![8; 80],
    };
    old.with_conn_fenced(|conn| {
        crate::session_history::tests::seed_legacy_takeover(conn, RESTORE, &request, [9; 16])
    })
    .unwrap();
    let hub = crate::HubTakeover {
        id: RESTORE,
        request,
        receiver: [9; 16],
        phase: crate::HubTakeoverPhase::Importing,
        manifest_verified: false,
        items: vec![],
        imported: vec![],
        failure: None,
    };
    let cloud = old.seal_session_cut(ARCHIVE, &[], DEVICE).unwrap();
    assert!(matches!(cloud, CutOutcome::Row(_)));
    drop(old);

    let through_75 = MIGRATIONS.partition_point(|migration| migration.version <= 75);
    let store =
        EngramStore::open_with_chain(&fixture.descriptor(), &MIGRATIONS[..through_75]).unwrap();
    assert_eq!(store.schema_head().unwrap(), 75);
    assert_eq!(store.hub_takeover(RESTORE).unwrap(), Some(hub));
    assert_eq!(
        store.session_cut_kind(RESTORE).unwrap(),
        Some(SessionCutKind::Hub)
    );
    assert_eq!(
        store.session_cut_kind(ARCHIVE).unwrap(),
        Some(SessionCutKind::Cloud)
    );
    assert_eq!(store.session_cut_kind(IMPORTED).unwrap(), None);
    store
        .inner
        .with_conn(|conn| {
            for (table, columns) in TABLES {
                let mut query =
                    conn.prepare("SELECT name FROM pragma_table_info(?1) ORDER BY cid")?;
                let actual: Vec<String> = query
                    .query_map([table], |row| row.get(0))?
                    .collect::<rusqlite::Result<_>>()?;
                assert_eq!(actual, columns, "{table}");
            }
            assert!(conn
                .execute(
                    "UPDATE session_cuts SET route='archive' WHERE cut_id=?1",
                    params![ARCHIVE]
                )
                .is_err());
            Ok(())
        })
        .unwrap();

    seed_open_upload(&store);
    let duplicate = store.with_conn_fenced(|conn| {
        conn.execute(
            "INSERT INTO session_archive_import_uploads(upload_id,caller_key,size,landed,state,last_activity)
             VALUES(?1,'caller-key',10,0,'open',101)",
            params![[0u8; 16]],
        )
    });
    assert!(duplicate
        .unwrap_err()
        .to_string()
        .contains("session_archive_import_uploads.caller_key"));
}

#[test]
fn archive_seal_reuses_hub_checks_without_starting_hub_upload() {
    let fixture = Fixture::new();
    let store = fixture.open();
    let session = [6; 16];
    let stream = "reserved:a";
    for (stream, bytes) in [(stream, b"abc"), ("reserved:b", b"def")] {
        store
            .append_session_local_record(session, stream, Some(0), 3, |offset| {
                encode_record_frame(stream, offset, bytes).map_err(|error| error.to_string())
            })
            .unwrap();
    }
    let item = CutItem {
        session_ref: session,
        stream: stream.into(),
        end_offset: 3,
        digest: hash(b"abc"),
    };
    let request = password_request();
    let one = std::slice::from_ref(&item);
    expect_refused(
        store
            .seal_archive_session_cut(ARCHIVE, one, DEVICE, &request)
            .unwrap()
            .outcome,
        "cut_container_incomplete",
    );
    assert_eq!(store.session_cut_kind(ARCHIVE).unwrap(), None);
    assert_eq!(store.archive_id_owner(ARCHIVE).unwrap(), None);

    let items = [
        item.clone(),
        CutItem {
            session_ref: session,
            stream: "reserved:b".into(),
            end_offset: 3,
            digest: hash(b"def"),
        },
    ];
    let sealed = store
        .seal_archive_session_cut(ARCHIVE, &items, DEVICE, &request)
        .unwrap();
    let CutOutcome::Row(row) = sealed.outcome else {
        panic!("archive seal refused: {:?}", sealed.outcome)
    };
    assert!(row.local && row.fenced);
    assert_eq!(
        store.session_cut_kind(ARCHIVE).unwrap(),
        Some(SessionCutKind::Archive)
    );
    store
        .inner
        .with_conn(|conn| {
            let cut = conn.query_row(
                "SELECT route,receiver,hub_work FROM session_cuts WHERE cut_id=?1",
                params![ARCHIVE],
                |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, Option<Vec<u8>>>(1)?,
                        r.get::<_, i64>(2)?,
                    ))
                },
            )?;
            assert_eq!(cut, ("hub".into(), None, 0));
            assert_eq!(
                conn.query_row("SELECT count(*) FROM session_hub_upload_jobs", [], |r| r
                    .get::<_, i64>(0))?,
                0
            );
            Ok(())
        })
        .unwrap();
    assert!(store.pending_hub_source_cuts().unwrap().is_empty());
    assert_eq!(
        store.archive_job(ARCHIVE).unwrap(),
        Some(ArchiveJob {
            protection: request.protection,
            label_json: LABEL.into(),
            created_at: request.created_at,
            state: ArchiveJobState::Writing,
            failure_code: None,
            failure_detail: None,
        })
    );
    drop(store);

    let store = fixture.open();
    let fingerprint = request.protection.ticket_fingerprint();
    assert!(
        matches!(store.replay_archive_seal(ARCHIVE, &items, LABEL, fingerprint).unwrap().unwrap().outcome, CutOutcome::Row(ref replay) if replay.cut_id == row.cut_id)
    );
    for (attempt, label, ticket) in [
        (one, LABEL, fingerprint),
        (&items[..], "{}", fingerprint),
        (&items[..], LABEL, None),
    ] {
        expect_refused(
            store
                .replay_archive_seal(ARCHIVE, attempt, label, ticket)
                .unwrap()
                .unwrap()
                .outcome,
            "id_reused",
        );
    }
    expect_refused(
        store
            .seal_hub_session_cut(ARCHIVE, &items, DEVICE, [9; 16])
            .unwrap()
            .outcome,
        "id_reused",
    );
}

#[test]
fn archive_id_ownership_tracks_only_active_claims() {
    let fixture = Fixture::new();
    let store = fixture.open();
    let request = password_request();
    let sealed = store
        .seal_archive_session_cut(ARCHIVE, &[], DEVICE, &request)
        .unwrap();
    assert!(matches!(sealed.outcome, CutOutcome::Row(_)));
    assert_eq!(
        store.archive_id_owner(ARCHIVE).unwrap(),
        Some(ArchiveIdOwner::WritingJob)
    );
    for state in ["written", "failed", "aborted"] {
        store
            .with_conn_fenced(|conn| {
                conn.execute(
                    "UPDATE session_archive_jobs SET state=?2 WHERE cut_id=?1",
                    params![ARCHIVE, state],
                )
            })
            .unwrap();
        assert_eq!(store.archive_id_owner(ARCHIVE).unwrap(), None, "{state}");
    }

    seed_record(&store, IMPORTED, None);
    assert_eq!(
        store.archive_id_owner(IMPORTED).unwrap(),
        Some(ArchiveIdOwner::Record)
    );
    expect_refused(
        store
            .seal_archive_session_cut(IMPORTED, &[], DEVICE, &request)
            .unwrap()
            .outcome,
        "id_reused",
    );
    assert!(store.session_cut(IMPORTED).unwrap().is_none());
    store
        .inner
        .with_conn(|conn| {
            let record = conn.query_row(
                "SELECT size,sha256,spent FROM session_archive_records WHERE archive_id=?1",
                params![IMPORTED],
                |row| {
                    Ok((
                        row.get::<_, i64>(0)?,
                        row.get::<_, Vec<u8>>(1)?,
                        row.get::<_, bool>(2)?,
                    ))
                },
            )?;
            assert_eq!(record, (10, hash(b"ciphertext").to_vec(), true));
            Ok(())
        })
        .unwrap();

    seed_open_upload(&store);
    let publishing_id = [8; 16];
    assert_eq!(store.archive_id_owner(publishing_id).unwrap(), None);
    store.with_conn_fenced(|conn| conn.execute(
        "UPDATE session_archive_import_uploads SET state='publishing',sha256=?2,archive_id=?3 WHERE upload_id=?1",
        params![UPLOAD, hash(b"upload"), publishing_id],
    )).unwrap();
    assert_eq!(
        store.archive_id_owner(publishing_id).unwrap(),
        Some(ArchiveIdOwner::PublishingUpload { upload_id: UPLOAD })
    );
    expect_refused(
        store
            .seal_archive_session_cut(publishing_id, &[], DEVICE, &request)
            .unwrap()
            .outcome,
        "id_reused",
    );
    store
        .with_conn_fenced(|conn| {
            conn.execute(
                "UPDATE session_archive_import_uploads SET state='committed' WHERE upload_id=?1",
                params![UPLOAD],
            )
        })
        .unwrap();
    assert_eq!(store.archive_id_owner(publishing_id).unwrap(), None);
}

#[test]
fn restore_admission_uses_sentinels_and_replays_without_the_record() {
    let fixture = Fixture::new();
    let store = fixture.open();
    let request = ArchiveSealRequest {
        protection: ArchiveSealProtection::AccountKeys {
            account_id: [7; 16],
        },
        ..password_request()
    };
    store
        .seal_archive_session_cut(ARCHIVE, &[], DEVICE, &request)
        .unwrap();
    assert_eq!(
        store.archive_job(ARCHIVE).unwrap().unwrap().protection,
        request.protection
    );
    let link = restore_link_for(ARCHIVE);
    let manifest_sha256 = hash(b"verified plaintext manifest");
    expect_conflict(
        store.start_archive_restore(RESTORE, DEVICE, &link, manifest_sha256),
        "archive_not_found",
    );
    store
        .with_conn_fenced(|conn| {
            conn.execute(
                "UPDATE session_archive_jobs SET state='written' WHERE cut_id=?1",
                params![ARCHIVE],
            )
        })
        .unwrap();
    seed_record(&store, ARCHIVE, Some(ARCHIVE));
    expect_conflict(
        store.start_archive_restore(RESTORE, DEVICE, &link, manifest_sha256),
        "archive_not_found",
    );
    store
        .with_conn_fenced(|conn| {
            let mut cut = cut_load(conn, ARCHIVE)?.unwrap();
            cut.state = CutState::Published;
            cut.handoff_started = true;
            cut.fenced = false;
            crate::cut_save(conn, &cut)
        })
        .unwrap();

    let bad_link = ArchiveRestoreLink {
        participants_json: "not-json".into(),
        ..link.clone()
    };
    assert!(store
        .start_archive_restore(RESTORE, DEVICE, &bad_link, manifest_sha256)
        .is_err());
    assert!(store.session_cut(RESTORE).unwrap().is_none());
    assert!(store.hub_takeover(RESTORE).unwrap().is_none());

    let (job, saved) = store
        .start_archive_restore(RESTORE, DEVICE, &link, manifest_sha256)
        .unwrap();
    assert_eq!(saved, link);
    assert_eq!(
        store.archive_restore_link(RESTORE).unwrap(),
        Some(link.clone())
    );
    assert_eq!(
        store.session_cut_kind(RESTORE).unwrap(),
        Some(SessionCutKind::Restore)
    );
    store.inner.with_conn(|conn| {
        let row = conn.query_row(
            "SELECT route,author,sealed_key,manifest_sha256 FROM session_cuts JOIN session_staged_takeover_jobs USING(cut_id) WHERE cut_id=?1",
            params![RESTORE],
            |r| Ok((r.get::<_, String>(0)?, r.get::<_, Vec<u8>>(1)?, r.get::<_, Vec<u8>>(2)?, r.get::<_, Vec<u8>>(3)?)),
        )?;
        assert_eq!(row, ("hub".into(), vec![0; 16], vec![0; 81], manifest_sha256.to_vec()));
        Ok(())
    }).unwrap();
    expect_conflict(
        store.start_hub_takeover(RESTORE, &job.request, DEVICE),
        "id_reused",
    );

    store
        .with_conn_fenced(|conn| {
            conn.execute(
                "DELETE FROM session_archive_records WHERE archive_id=?1",
                params![ARCHIVE],
            )
        })
        .unwrap();
    let failure = HubTakeoverFailure {
        index: None,
        code: "receiver_disk_full".into(),
        detail: None,
    };
    store.fail_hub_takeover(RESTORE, &failure).unwrap();
    assert!(!store.hub_takeover_running(RESTORE).unwrap());
    expect_conflict(
        store.replay_archive_restore(RESTORE, ARCHIVE, None),
        "id_reused",
    );
    expect_conflict(
        store.replay_archive_restore(RESTORE, IMPORTED, link.ticket_fingerprint),
        "id_reused",
    );
    let (replay, saved) = store
        .replay_archive_restore(RESTORE, ARCHIVE, link.ticket_fingerprint)
        .unwrap()
        .unwrap();
    assert!(store.hub_takeover_running(RESTORE).unwrap());
    assert_eq!(replay.failure, Some(failure));
    assert_eq!(replay.request.manifest_sha256, manifest_sha256);
    assert_eq!(saved, link);
}

#[test]
fn lifecycle_clears_keep_every_archive_table_and_cut() {
    const STAGED: [u8; 16] = [6; 16];
    for clear in ["unenroll", "purge", "backup wipe"] {
        let fixture = Fixture::new();
        let store = fixture.open();
        let request = password_request();
        let sealed = store
            .seal_archive_session_cut(ARCHIVE, &[], DEVICE, &request)
            .unwrap();
        assert!(matches!(sealed.outcome, CutOutcome::Row(_)));
        seed_record(&store, IMPORTED, None);
        seed_open_upload(&store);
        let link = restore_link_for(IMPORTED);
        store
            .start_archive_restore_in_mode(
                RESTORE,
                DEVICE,
                &link,
                [7; 32],
                crate::hub_cuts::receiver_mode::ReceiverMode::InPlace,
            )
            .unwrap();
        store
            .start_archive_restore(STAGED, DEVICE, &link, [7; 32])
            .unwrap();

        match clear {
            "unenroll" => store.clear_for_unenroll().unwrap(),
            "purge" => {
                store
                    .put_pending_purge(PendingPurge {
                        account_id: [9; 16],
                    })
                    .unwrap();
                store.complete_pending_purge([9; 16]).unwrap();
            }
            _ => store.wipe_backup_plane().unwrap(),
        }
        drop(store);

        let store = fixture.open();
        assert_eq!(
            store.session_cut_kind(ARCHIVE).unwrap(),
            Some(SessionCutKind::Archive),
            "{clear}"
        );
        assert_eq!(
            store.session_cut_kind(RESTORE).unwrap(),
            Some(SessionCutKind::Restore),
            "{clear}"
        );
        assert_eq!(
            store.session_cut_kind(STAGED).unwrap(),
            Some(SessionCutKind::Restore),
            "{clear}"
        );
        assert_eq!(
            store.archive_restore_link(STAGED).unwrap(),
            Some(link),
            "{clear}"
        );
        assert_eq!(
            store.archive_id_owner(IMPORTED).unwrap(),
            Some(ArchiveIdOwner::Record),
            "{clear}"
        );
        store
            .inner
            .with_conn(|conn| {
                for (table, _) in TABLES {
                    let count =
                        conn.query_row(&format!("SELECT count(*) FROM {table}"), [], |row| {
                            row.get::<_, i64>(0)
                        })?;
                    assert_eq!(count, 1, "{clear}: {table}");
                }
                assert_eq!(
                    conn.query_row(
                        "SELECT count(*) FROM session_staged_archive_restore_links",
                        [],
                        |row| row.get::<_, i64>(0)
                    )?,
                    1,
                    "{clear}"
                );
                Ok(())
            })
            .unwrap();
    }
}

/// Complete an ordinary fold through `last_seq`, whose retention floor lets
/// the completion prune every uploaded payload below it.
fn complete_fold(store: &EngramStore, session: [u8; 16], last_seq: u64, token_seq: u64) {
    let hash = [token_seq as u8; 32];
    let plan = crate::WriterFoldPlan {
        kind: crate::WriterFoldKind::Fold,
        plane_version: 2,
        confirmed_state: None,
        dropped_entries: Vec::new(),
        written_summaries: Vec::new(),
        bytes_verified: Default::default(),
        next_compaction_seq: None,
        covered_through: last_seq,
        last_seq,
        retention_floor: last_seq + 1,
        lease_term: 1,
        account_generation: 1,
        token_seq,
        token_header_hash: hash,
        signed_token_header: Vec::new(),
        objects: Vec::new(),
        memberships: Vec::new(),
    };
    store
        .put_writer_uploaded_through(session, last_seq)
        .unwrap();
    store.put_writer_fold_plan(session, &plan, &[]).unwrap();
    store.complete_writer_fold_plan(session, hash).unwrap();
}

#[test]
fn a_fold_completing_while_an_archive_is_written_keeps_its_payloads() {
    let fixture = Fixture::new();
    let store = fixture.open();
    let session = [6; 16];
    let stream = "reserved:a";
    for (offset, bytes) in [(0, b"abc"), (3, b"def")] {
        store
            .append_session_record(session, stream, Some(offset), 3, |offset| {
                encode_record_frame(stream, offset, bytes).map_err(|error| error.to_string())
            })
            .unwrap();
    }
    let item = CutItem {
        session_ref: session,
        stream: stream.into(),
        end_offset: 6,
        digest: hash(b"abcdef"),
    };
    let sealed = store
        .seal_archive_session_cut(
            ARCHIVE,
            std::slice::from_ref(&item),
            DEVICE,
            &password_request(),
        )
        .unwrap();
    assert!(
        matches!(sealed.outcome, CutOutcome::Row(_)),
        "{:?}",
        sealed.outcome
    );

    // The archive writer reads these payloads after the seal returns.
    complete_fold(&store, session, 2, 1);
    for seq in [1, 2] {
        assert!(
            store.read_held_session_wal(session, seq).unwrap().is_some(),
            "a fold pruned seq {seq} under a writing archive"
        );
    }

    // Once the file is written the archive no longer reads the WAL.
    store.finish_archive_write(ARCHIVE, 10, [7; 32]).unwrap();
    complete_fold(&store, session, 2, 2);
    for seq in [1, 2] {
        assert!(store.read_held_session_wal(session, seq).unwrap().is_none());
    }
}
