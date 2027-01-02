use super::*;
use crate::tests::{descriptor_at, store, store_dir};
use crate::{LeasePubOk, LeaseRow, LeaseState, SessionRecordAppend, MIGRATIONS};
use engram_core::{
    commit::SessionStream, session_index::RunningSha256, session_prefix_note::PrefixProof,
};

const SESSION: [u8; 16] = [0x61; 16];
const TOKEN: [u8; 16] = [0x62; 16];
const A: &str = "reserved:a";
const B: &str = "reserved:b";
const TERM: u64 = 3;
/// Every record in these tests has this length.
const LEN: u64 = 10;

fn lease(s: &EngramStore, state: LeaseState, term: u64) {
    s.put_lease_state(&LeaseRow {
        session_ref: SESSION,
        state,
        classification_term: Some(term),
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

/// The `n`th record of a stream.
fn payload(stream: &str, n: u64) -> Vec<u8> {
    let mut bytes = stream.as_bytes()[9..10].repeat(LEN as usize);
    bytes[0] = n as u8;
    bytes
}

fn append(s: &EngramStore, stream: &str, n: u64) -> u64 {
    let bytes = payload(stream, n);
    let appended = s
        .append_session_record(SESSION, stream, Some(n * LEN), LEN, |offset| {
            engram_core::session_index::encode_record_frame(stream, offset, &bytes)
                .map_err(|error| error.to_string())
        })
        .unwrap();
    let SessionRecordAppend::Appended { seq, .. } = appended else {
        panic!("append refused: {appended:?}")
    };
    seq
}

fn sha(stream: &str, records: u64) -> RunningSha256 {
    let mut running = RunningSha256::new();
    for n in 0..records {
        running.update(&payload(stream, n));
    }
    running
}

/// A cloud copy that has, by stream, the records from a floor up to an end.
struct Cloud {
    state: SessionConfirmedState,
    ends: BTreeMap<String, u64>,
    proofs: PrefixProofs,
}

fn cloud(streams: &[(&str, u64, u64)]) -> Cloud {
    Cloud {
        state: SessionConfirmedState {
            last_seq: 8,
            streams: streams
                .iter()
                .map(|(label, floor, end)| {
                    let state = sha(label, *floor);
                    SessionStream {
                        label: (*label).into(),
                        floor: floor * LEN,
                        end: end * LEN,
                        sha_chaining: state.chaining_value(),
                        sha_tail: state.tail().to_vec(),
                    }
                })
                .collect(),
            reservations: vec![],
        },
        ends: streams
            .iter()
            .map(|(label, _, end)| ((*label).to_owned(), end * LEN))
            .collect(),
        proofs: streams
            .iter()
            .filter(|(_, floor, _)| *floor > 0)
            .map(|(label, floor, _)| {
                (
                    (*label).into(),
                    PrefixProof {
                        deliberate: RunningSha256::new(),
                        readable_from: floor * LEN,
                    },
                )
            })
            .collect(),
    }
}

impl Cloud {
    fn start(&self, store: &EngramStore) -> bool {
        store
            .begin_container_replacement(SESSION, TERM, &self.compared(), &fence(), [0x88; 16])
            .unwrap()
    }

    fn compared(&self) -> ComparedCloudCopy<'_> {
        ComparedCloudCopy {
            token_object_id: TOKEN,
            last_seq: self.state.last_seq,
            state: &self.state,
            ends: &self.ends,
            proofs: &self.proofs,
        }
    }
}

fn fence() -> ReplacementFence {
    use engram_core::cloud::v3::session::{Head, Hex};
    ReplacementFence {
        journal_tail: None,
        head: Head {
            seq: 4,
            token_object_id: Some(Hex(TOKEN)),
            token_digest: Some(Hex([1; 32])),
            header_hash: Some(Hex([2; 32])),
        },
        bind_gen: 3,
    }
}

fn compared(s: &EngramStore, cloud: &Cloud, behind: bool) -> CopyComparison {
    s.compare_session_copies(SESSION, &cloud.compared(), behind)
        .unwrap()
}

/// Four records of each stream, taking turns, during a takeover.
fn verifying(s: &EngramStore) {
    lease(s, LeaseState::Active, TERM);
    for n in 0..4 {
        append(s, A, n);
        append(s, B, n);
    }
    lease(s, LeaseState::TakeoverVerify, TERM);
}

fn sql(s: &EngramStore, statement: &str) {
    s.with_conn_fenced(|conn| conn.execute_batch(statement))
        .unwrap();
}

fn floor(s: &EngramStore, stream: &str) -> u64 {
    s.session_stream_read_floor(SESSION, stream)
        .unwrap()
        .map_or(0, |(floor, _)| floor / LEN)
}

fn lost(s: &EngramStore, stream: &str) -> Option<u64> {
    s.inner
        .with_conn(|conn| hub_cuts::lost::lost_through(conn, SESSION, stream))
        .unwrap()
        .map(|through| through / LEN)
}

fn trim(s: &EngramStore, stream: &str, records: u64) {
    s.with_conn_fenced(|conn| {
        conn.execute(
            "INSERT INTO session_trim_requests(session_ref,stream,requested_floor) VALUES(?1,?2,?3)",
            params![SESSION, stream, sql_u64(records * LEN)?],
        )
    })
    .unwrap();
}

#[test]
fn a_more_complete_history_replaces_the_container_and_keeps_every_record() {
    let (_dir, s) = store();
    verifying(&s);
    let mut cloud = cloud(&[(A, 2, 4), (B, 0, 4)]);
    // The cloud once had records that are nowhere any more.
    cloud.state.last_seq = 11;
    assert_eq!(compared(&s, &cloud, false), CopyComparison::Here);
    for (state, term) in [
        (LeaseState::TakeoverVerify, TERM + 1),
        (LeaseState::Active, TERM),
        (LeaseState::Inactive, TERM),
    ] {
        lease(&s, state, term);
        assert!(!cloud.start(&s));
        assert!(s.get_lease_state(SESSION).unwrap().is_some());
    }
    lease(&s, LeaseState::TakeoverVerify, TERM);
    assert!(cloud.start(&s));

    assert_eq!((floor(&s, A), floor(&s, B)), (0, 0));
    assert_eq!(s.session_wal_held_range(SESSION).unwrap(), Some((1, 8)));
    let records = s.session_cloud_records().unwrap();
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].session, SESSION);
    assert_eq!(records[0].confirmed, None);
    assert_eq!(records[0].sending, None);
    assert_eq!(records[0].lease_term, None);
    assert!(records[0].replacement.is_some());
    assert_eq!(s.locally_held_containers().unwrap(), [SESSION]);
    assert!(s.container_replacement_pending(SESSION).unwrap());
    let intent = s.session_replacement_intent(SESSION).unwrap().unwrap();
    assert_eq!(intent.local_seq, 8);
    assert_eq!(intent.start.head.token_object_id.unwrap().0, TOKEN);
    assert_eq!(intent.start.bind_gen, 3);
    assert!(s.due_container_removals(0, 9).unwrap().is_empty());
    // Nothing of it is in the cloud until it is uploaded again.
    assert_eq!(
        s.session_stream_offset_snapshot(SESSION, A, |_| Ok(0))
            .unwrap(),
        (4 * LEN, 0)
    );
    assert!(!s.container_given_up(SESSION).unwrap());

    assert!(s
        .close_session_replacement(SESSION, &intent, ReplacementOutcome::Abandoned)
        .unwrap());
    assert!(!s.container_replacement_pending(SESSION).unwrap());
    lease(&s, LeaseState::Active, TERM + 1);
    // Another computer can still hold a record with any number of the old copy.
    assert_eq!(append(&s, A, 4), 12, "sequence numbers go on");
}

#[test]
fn provisional_fold_never_prunes_or_reports_coverage_until_the_intent_closes() {
    let (_dir, s) = store();
    verifying(&s);
    trim(&s, B, 1);
    let old = cloud(&[(A, 2, 4), (B, 0, 4)]);
    assert!(old.start(&s));
    let pending = s.session_replacement_intent(SESSION).unwrap().unwrap();
    let mut verified = pending.clone();
    verified.started = true;
    verified.finish = Some(verified.start.clone());
    assert!(s
        .update_session_replacement(SESSION, &pending, &verified, false)
        .unwrap());

    let provisional = cloud(&[(A, 0, 4), (B, 1, 4)]);
    s.with_session_change(Some(SESSION), |conn| {
        retention::write_confirmed_state(conn, SESSION, &provisional.state)?;
        conn.execute("INSERT INTO writer_fold_watermarks(session_ref,covered_through,retention_floor,completed_token_seq,completed_header_hash)
                      VALUES(?1,8,7,1,zeroblob(32))", [SESSION])?;
        hub_cuts::prune_uploaded_wal(conn, SESSION, 7, &[])
    }).unwrap();
    assert_eq!(s.session_wal_page(SESSION, 1, 100).unwrap().len(), 8);
    assert_eq!(s.prune_session_below_floors(SESSION, 1).unwrap(), 0);
    assert_eq!(
        s.session_stream_covered_offset(SESSION, B, 8).unwrap(),
        None
    );
    assert_eq!(
        s.session_stream_offset_snapshot(SESSION, B, |_| Ok(8))
            .unwrap(),
        (4 * LEN, 0)
    );
    assert_eq!(
        s.session_trim_status(SESSION, B).unwrap().committed_floor,
        0
    );

    assert!(s
        .close_session_replacement(SESSION, &verified, ReplacementOutcome::Confirmed)
        .unwrap());
    assert_eq!(s.session_wal_page(SESSION, 1, 100).unwrap().len(), 2);
    assert_eq!(
        s.session_stream_offset_snapshot(SESSION, B, |_| Ok(8))
            .unwrap(),
        (4 * LEN, 4 * LEN)
    );
    assert_eq!(
        s.session_trim_status(SESSION, B).unwrap().committed_floor,
        LEN
    );
}

#[test]
fn replacement_account_clears_grant_local_authority_without_applying_provisional_pruning() {
    for clear in ["unenroll", "replace", "remote wipe"] {
        for stage in [
            "unsent",
            "uploading",
            "confirming",
            "discarding",
            "retrying",
        ] {
            let (_dir, s) = store();
            verifying(&s);
            assert!(cloud(&[(A, 2, 4), (B, 0, 4)]).start(&s));
            let initial = s.session_replacement_intent(SESSION).unwrap().unwrap();
            let mut intent = initial.clone();
            intent.started = stage != "unsent";
            if stage == "confirming" {
                intent.finish = Some(intent.start.clone());
            } else if stage == "discarding" {
                intent.discard = Some(intent.start.clone());
            } else if stage == "retrying" {
                intent.failure = Some("different record".into());
                intent.retry_at_ms = 1_000;
            }
            assert!(s
                .update_session_replacement(SESSION, &initial, &intent, false)
                .unwrap());
            s.clear_session_local_authority(SESSION).unwrap();
            s.with_session_change(Some(SESSION), |conn| defer_fold_pruning(conn, SESSION, 7))
                .unwrap();
            match clear {
                "unenroll" => s.clear_for_unenroll().unwrap(),
                "replace" => s.clear_for_replacement(None, false).unwrap(),
                _ => {
                    let mut records = s.session_cloud_records().unwrap();
                    assert_eq!(records.len(), 1, "{stage}");
                    let record = records.pop().unwrap();
                    assert!(s
                        .adopt_backup_wipe(
                            [12; 16],
                            b"signed wipe",
                            "{}",
                            false,
                            &[crate::WipedSession {
                                record,
                                held_here: true
                            }]
                        )
                        .unwrap());
                }
            }
            assert_eq!(
                s.session_replacement_intent(SESSION).unwrap(),
                None,
                "{clear}, {stage}"
            );
            assert_eq!(
                s.locally_held_containers().unwrap(),
                [SESSION],
                "{clear}, {stage}"
            );
            assert_eq!(
                s.session_wal_page(SESSION, 1, 100).unwrap().len(),
                8,
                "{clear}, {stage}"
            );
        }
    }
}

#[test]
fn upgrading_legacy_queues_recompares_replacements_but_keeps_intentional_deletions() {
    let old_chain = &MIGRATIONS[..MIGRATIONS.partition_point(|m| m.version < MIGRATION.version)];
    let directory = store_dir();
    let descriptor = descriptor_at(&directory);
    let old = EngramStore::open_with_chain(&descriptor, old_chain).unwrap();
    let deleted = [0x72; 16];
    old.with_conn_fenced(|conn| {
        conn.execute("INSERT INTO session_local_authority(session_ref) VALUES(?1)", [SESSION])?;
        for (session, floors) in [(SESSION, "{}"), (deleted, "{\"reserved:a\":10}")] {
            conn.execute("INSERT INTO session_container_removals(session_ref,pending,token_object_id,floors) VALUES(?1,1,?2,?3)", params![session, TOKEN, floors])?;
        }
        Ok(())
    }).unwrap();
    drop(old);
    let current = EngramStore::open(&descriptor).unwrap();
    assert_eq!(current.locally_held_containers().unwrap(), [SESSION]);
    assert!(current
        .session_replacement_intent(SESSION)
        .unwrap()
        .is_none());
    assert!(current.claim_container_removal(SESSION).unwrap().is_none());
    assert_eq!(
        current.due_container_removals(0, 2).unwrap()[0].session,
        deleted
    );
    assert_eq!(
        current
            .claim_container_removal(deleted)
            .unwrap()
            .unwrap()
            .token_object_id,
        TOKEN
    );
    drop(current);
    std::fs::remove_dir_all(directory).unwrap();
}

#[test]
fn a_container_stays_unless_everything_in_it_is_here_too() {
    let cases: [(&str, Cloud, &str, CopyComparison); 9] = [
        (
            "the same floors",
            cloud(&[(A, 0, 4), (B, 0, 4)]),
            "",
            CopyComparison::Cloud,
        ),
        (
            "records only in the cloud",
            cloud(&[(A, 2, 5), (B, 0, 4)]),
            "",
            CopyComparison::Kept { held_bytes: 20 },
        ),
        (
            "a stream only in the cloud",
            cloud(&[(A, 2, 4), (B, 0, 4), ("reserved:c", 0, 1)]),
            "",
            CopyComparison::Kept { held_bytes: 20 },
        ),
        (
            "copies with a gap between them",
            cloud(&[(A, 6, 9), (B, 0, 4)]),
            "",
            CopyComparison::Kept { held_bytes: 40 },
        ),
        (
            "an older part of the other stream only in the cloud",
            cloud(&[(A, 2, 4), (B, 0, 4)]),
            &format!("INSERT INTO {floors} SELECT session_ref,stream,end_offset,sha_chaining,sha_tail
               FROM {index} WHERE seq=2;", floors = crate::test_history_tables().floors, index = crate::test_history_tables().index),
            CopyComparison::Kept { held_bytes: 20 },
        ),
        (
            "an index row without its payload",
            cloud(&[(A, 2, 4), (B, 0, 4)]),
            &format!("DELETE FROM {records} WHERE seq=6;", records = crate::test_history_tables().records),
            CopyComparison::Kept { held_bytes: 20 },
        ),
        (
            "only index rows below the floor",
            cloud(&[(A, 2, 4), (B, 0, 4)]),
            &format!("DELETE FROM {records} WHERE seq<=3;", records = crate::test_history_tables().records),
            CopyComparison::Cloud,
        ),
        (
            "a trim that this computer asked for",
            cloud(&[(A, 2, 4), (B, 0, 4)]),
            "INSERT INTO session_trim_requests SELECT session_ref,'reserved:a',20 FROM lease_state;",
            CopyComparison::Cloud,
        ),
        (
            "a move that needs the session as it is",
            cloud(&[(A, 2, 4), (B, 0, 4)]),
            "INSERT INTO session_cuts(cut_id,data) VALUES(zeroblob(16),x'');
             INSERT INTO session_handed_off SELECT session_ref,zeroblob(16) FROM lease_state;",
            CopyComparison::CutPending,
        ),
    ];
    for (why, cloud, change, expected) in cases {
        let (_dir, s) = store();
        verifying(&s);
        sql(&s, change);
        assert_eq!(compared(&s, &cloud, false), expected, "{why}");
        assert!(!cloud.start(&s), "{why}");
        assert!(s.get_lease_state(SESSION).unwrap().is_some(), "{why}");
        assert!(s.due_container_removals(0, 9).unwrap().is_empty(), "{why}");
    }

    // A cut in the cloud's head keeps that copy, too.
    let (_dir, s) = store();
    verifying(&s);
    let mut reserved = cloud(&[(A, 2, 4), (B, 0, 4)]);
    reserved.state.reservations = vec![[7; 16]];
    assert_eq!(
        compared(&s, &reserved, false),
        CopyComparison::Kept { held_bytes: 20 }
    );
}

#[test]
fn a_trimmed_stream_starts_at_its_trim_in_the_new_container() {
    // The trim reaches further than the cloud's floor, exactly to it, or less far.
    for (trimmed, cloud_floor) in [(3, 2), (2, 2), (1, 2)] {
        let (_dir, s) = store();
        verifying(&s);
        trim(&s, B, trimmed);
        let cloud = cloud(&[(A, 2, 4), (B, cloud_floor, 4)]);
        assert_eq!(compared(&s, &cloud, false), CopyComparison::Here);
        assert!(cloud.start(&s));
        assert_eq!((floor(&s, A), floor(&s, B)), (0, trimmed));
        assert_eq!((lost(&s, A), lost(&s, B)), (None, None));
        assert_eq!(
            s.session_stream_read_floor(SESSION, B)
                .unwrap()
                .unwrap()
                .1
                .sha_chaining,
            sha(B, trimmed).chaining_value()
        );
    }
}

/// The records that only the cloud has are added without its floors.
#[test]
fn an_import_before_a_replacement_keeps_the_floors_here() {
    let (_dir, s) = store();
    verifying(&s);
    let cloud = cloud(&[(A, 2, 5), (B, 1, 4), ("reserved:c", 3, 3)]);
    assert_eq!(compared(&s, &cloud, true), CopyComparison::Here);
    assert!(s
        .begin_import_below_cloud_floors(SESSION, &cloud.compared())
        .unwrap());
    assert_eq!((floor(&s, A), floor(&s, B)), (0, 0));
    assert_eq!(floor(&s, "reserved:c"), 3, "there is nothing older of it");
    assert_eq!(s.session_confirmed_state(SESSION).unwrap(), None);
    assert!(!cloud.start(&s));
    let raw = engram_core::session_index::encode_record_frame(A, 4 * LEN, &payload(A, 4)).unwrap();
    s.import_session_record(SESSION, 9, &raw).unwrap();
    assert!(cloud.start(&s));
    assert_eq!(
        s.session_stream_digest(SESSION, A, 5 * LEN)
            .unwrap()
            .unwrap()
            .digest,
        sha(A, 5).finish()
    );

    // A gap can't be closed by an import.
    let (_dir, s) = store();
    verifying(&s);
    let apart = self::cloud(&[(A, 6, 9), (B, 0, 4)]);
    assert_eq!(
        compared(&s, &apart, true),
        CopyComparison::Kept { held_bytes: 40 }
    );
    assert!(!s
        .begin_import_below_cloud_floors(SESSION, &apart.compared())
        .unwrap());
}

#[test]
fn a_floor_adopted_over_records_here_holds_them_unless_they_were_trimmed() {
    let now = || {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64
    };
    for behind in [false, true] {
        for trimmed in [false, true] {
            let (_dir, s) = store();
            verifying(&s);
            if trimmed {
                trim(&s, A, 2);
            }
            // The gap in the other stream keeps the cloud's copy.
            let cloud = cloud(&[(A, 2, 4), (B, 6, 9)]);
            let before = now();
            if behind {
                assert_eq!(
                    s.begin_takeover_import(SESSION, Some(&cloud.state), &cloud.ends)
                        .unwrap()
                        .held_bytes,
                    if trimmed { 40 } else { 60 }
                );
            } else {
                s.finish_verified_takeover(
                    SESSION,
                    TERM,
                    Some(&cloud.state),
                    Some(8),
                    LeasePubOk::Ok,
                )
                .unwrap();
            }
            let case = format!("behind={behind} trimmed={trimmed}");
            assert_eq!((floor(&s, A), floor(&s, B)), (2, 6), "{case}");
            assert_eq!(lost(&s, A), (!trimmed).then_some(2), "{case}");
            assert_eq!(lost(&s, B), Some(6), "{case}");
            let (holds, matching_reason, earliest, latest): (u64, u64, u64, u64) = s
                .inner
                .with_conn(|conn| {
                    conn.query_row(
                        "SELECT count(*),sum(reason='unexplained start in the cloud'),min(held_since_ms),max(held_since_ms)
                 FROM session_unexplained_prefix_records WHERE session_ref=?1",
                        [SESSION],
                        |r| Ok((get_unsigned(r, 0)?, get_unsigned(r, 1)?, get_unsigned(r, 2)?, get_unsigned(r, 3)?)),
                    )
                })
                .unwrap();
            let count = if trimmed { 4 } else { 6 };
            assert_eq!((holds, matching_reason), (count, count));
            assert_eq!(
                earliest, latest,
                "one timestamp for the adoption, across streams"
            );
            assert!(
                (before..=now()).contains(&earliest),
                "held time is a wall-clock timestamp"
            );
            assert!(s.read_held_session_wal(SESSION, 2).unwrap().is_none());
            // Only once: the next takeover finds nothing below the floors.
            assert_eq!(compared(&s, &cloud, false), CopyComparison::Cloud, "{case}");
        }
    }
}

#[test]
fn every_shortened_stream_needs_proof_with_a_matching_deliberate_boundary() {
    let (_dir, s) = store();
    verifying(&s);
    let mut copy = cloud(&[(A, 2, 4), (B, 2, 4)]);
    let proof_b = copy.proofs.remove(B).unwrap();
    assert_eq!(
        compared(&s, &copy, false),
        CopyComparison::Kept { held_bytes: 40 }
    );
    copy.proofs.insert(
        B.into(),
        PrefixProof {
            readable_from: LEN,
            ..proof_b.clone()
        },
    );
    assert_eq!(
        compared(&s, &copy, false),
        CopyComparison::Kept { held_bytes: 40 }
    );
    copy.proofs.insert(
        B.into(),
        PrefixProof {
            deliberate: sha(A, 1),
            ..proof_b.clone()
        },
    );
    assert_eq!(
        compared(&s, &copy, false),
        CopyComparison::Kept { held_bytes: 40 }
    );
    copy.proofs.insert(
        B.into(),
        PrefixProof {
            deliberate: sha(B, 1),
            ..proof_b
        },
    );
    assert_eq!(compared(&s, &copy, false), CopyComparison::Here);
    assert!(copy.start(&s));
    assert_eq!((floor(&s, A), floor(&s, B)), (0, 1));
}

#[test]
fn a_replacement_includes_proof_for_a_familiar_split_start() {
    let (_dir, s) = store();
    verifying(&s);
    let previous = cloud(&[(B, 2, 4)]);
    s.with_conn_fenced(|conn| {
        conn.execute(
            "INSERT INTO session_confirmed_state VALUES(?1,?2)",
            params![SESSION, serde_json::to_vec(&previous.state).unwrap()],
        )
    })
    .unwrap();
    let mut copy = cloud(&[(A, 2, 4), (B, 2, 4)]);
    copy.proofs.remove(B);
    assert_eq!(
        compared(&s, &copy, false),
        CopyComparison::Kept { held_bytes: 20 }
    );
    assert!(!copy.start(&s));
}

use crate::hub_cuts::receiver_mode::ReceiverMode;

fn accepted_archive(s: &EngramStore, floor: u64, end: u64) {
    accepted_archive_in_mode(s, floor, end, ReceiverMode::Staged);
}

fn accepted_archive_in_mode(s: &EngramStore, floor: u64, end: u64, mode: ReceiverMode) {
    use engram_core::cut::{encode_items, CutItem};

    let cut = [0x73; 16];
    s.with_conn_fenced(|conn| {
        hub_cuts::insert_takeover(
            conn,
            cut,
            &crate::HubTakeoverRequest {
                author: [0; 16],
                manifest_sha256: [3; 32],
                sealed_key: vec![0; 81],
            },
            [1; 16],
            mode,
        )?;
        let mut row = crate::cut_load(conn, cut)?.unwrap();
        row.items = encode_items(&[CutItem {
            session_ref: SESSION,
            stream: A.into(),
            end_offset: end * LEN,
            digest: sha(A, end).finish(),
        }])
        .unwrap();
        row.hub_floors
            .insert(format!("{}/{A}", crate::cut_hex(&SESSION)), floor * LEN);
        crate::cut_save(conn, &row)?;
        conn.execute(
            &format!(
                "UPDATE {} SET phase='accepted',manifest_verified=1 WHERE cut_id=?1",
                mode.jobs()
            ),
            [cut],
        )?;
        conn.execute(
            &format!(
                "INSERT INTO {} VALUES(?1,?2,'account_keys',NULL,'agent','[]')",
                mode.restore_links()
            ),
            params![cut, [0x74u8; 16]],
        )?;
        conn.execute(
            "INSERT INTO session_accepted_hub_imports VALUES(?1,?2)",
            params![SESSION, cut],
        )?;
        archive_restore::accept(conn, SESSION, cut, true)?;
        Ok(())
    })
    .unwrap();
}

#[test]
fn migration_95_arms_accepted_archives_that_still_wait_to_bind() {
    for (mode, bound, is_archive) in [
        (ReceiverMode::Staged, false, true),
        (ReceiverMode::InPlace, false, true),
        (ReceiverMode::Staged, true, true),
        (ReceiverMode::Staged, false, false),
    ] {
        let dir = store_dir();
        let descriptor = descriptor_at(&dir);
        let old = EngramStore::open_with_chain(
            &descriptor,
            &MIGRATIONS[..MIGRATIONS.partition_point(|m| m.version < 95)],
        )
        .unwrap();
        accepted_archive_in_mode(&old, 0, 3, mode);
        if bound {
            sql(&old, "DELETE FROM session_accepted_hub_imports");
        }
        if !is_archive {
            sql(&old, &format!("DELETE FROM {}", mode.restore_links()));
        }
        drop(old);
        let s = EngramStore::open(&descriptor).unwrap();
        assert_eq!(
            s.has_archive_restore_proof(SESSION).unwrap(),
            is_archive && !bound
        );
        drop(s);
        std::fs::remove_dir_all(dir).unwrap();
    }
}

#[test]
fn enrollment_and_backup_clears_keep_only_unobserved_archive_proof() {
    for backup_wipe in [false, true] {
        for observed in [false, true] {
            let (_dir, s) = store();
            accepted_archive(&s, 0, 3);
            if observed {
                s.observe_archive_restore_head(SESSION, &cloud(&[(A, 1, 3)]).state)
                    .unwrap();
            }
            if backup_wipe {
                s.wipe_backup_plane().unwrap();
            } else {
                s.clear_for_unenroll().unwrap();
            }
            assert_eq!(s.has_archive_restore_proof(SESSION).unwrap(), !observed);
            assert!(s.accepted_hub_import_cut(SESSION).unwrap().is_some());
        }
    }
}

#[test]
fn an_archive_proves_only_the_stream_and_range_in_its_manifest() {
    for (from, a_floor, b_floor, expected) in [
        (0, 2, 0, true),
        (0, 3, 0, false),
        (0, 2, 1, false),
        (1, 2, 0, false),
    ] {
        let (_dir, s) = store();
        verifying(&s);
        accepted_archive(&s, from, 2);
        let mut copy = cloud(&[(A, a_floor, 4), (B, b_floor, 4)]);
        copy.proofs.clear();
        assert_eq!(compared(&s, &copy, false) == CopyComparison::Here, expected);
    }
}

#[test]
fn a_deferred_archive_restore_survives_an_append_but_not_a_later_trim() {
    let (_dir, s) = store();
    verifying(&s);
    accepted_archive(&s, 0, 3);
    let observed = cloud(&[(A, 1, 3)]);
    s.observe_archive_restore_head(SESSION, &observed.state)
        .unwrap();
    lease(&s, LeaseState::Active, TERM);
    s.with_conn_fenced(|conn| {
        conn.execute(
            "INSERT INTO session_deferred_receiver_replacements VALUES(?1,?2)",
            params![SESSION, TOKEN],
        )
    })
    .unwrap();
    assert!(!s
        .finish_deferred_receiver_replacement(SESSION, TOKEN, TERM, false, None)
        .unwrap());

    let mut appended = cloud(&[(A, 1, 4)]);
    appended.proofs.clear();
    s.observe_archive_restore_head(SESSION, &appended.state)
        .unwrap();
    assert_eq!(compared(&s, &appended, false), CopyComparison::Here);

    let mut trimmed = cloud(&[(A, 2, 4)]);
    trimmed.proofs.clear();
    assert_eq!(
        compared(&s, &trimmed, false),
        CopyComparison::Kept { held_bytes: 20 }
    );
    s.observe_archive_restore_head(SESSION, &trimmed.state)
        .unwrap();
    assert!(!s.has_archive_restore_proof(SESSION).unwrap());
}

#[test]
fn a_restore_is_spent_once_its_copy_takes_the_clouds_place() {
    let (_dir, s) = store();
    verifying(&s);
    accepted_archive(&s, 0, 3);
    lease(&s, LeaseState::Active, TERM);
    let mut shorter = cloud(&[(A, 1, 4), (B, 0, 4)]);
    shorter.proofs.clear();
    s.observe_archive_restore_head(SESSION, &shorter.state)
        .unwrap();
    s.with_conn_fenced(|conn| {
        conn.execute(
            "INSERT INTO session_deferred_receiver_replacements VALUES(?1,?2)",
            params![SESSION, TOKEN],
        )
    })
    .unwrap();
    // The head has changed since the comparison, so only the replacement itself can
    // spend the restore here.
    let replaced = s
        .finish_deferred_receiver_replacement(
            SESSION,
            TOKEN,
            TERM,
            false,
            Some((&shorter.compared(), &fence(), [0x88; 16])),
        )
        .unwrap();
    assert!(replaced);
    assert!(!s.has_archive_restore_proof(SESSION).unwrap());
}

#[test]
fn proof_migration_does_not_guess_at_lost_rows_or_alter_a_move_hold() {
    let dir = store_dir();
    let descriptor = descriptor_at(&dir);
    let prev = &MIGRATIONS[..MIGRATIONS.partition_point(|m| m.version < PREFIX_MIGRATION.version)];
    let old = EngramStore::open_with_chain(&descriptor, prev).unwrap();
    verifying(&old);
    old.with_conn_fenced(|conn| {
        hub_cuts::lost::record_adopted_floor(conn, SESSION, A, LEN)?;
        // Old stores had identical rows for a promoted missing payload and an
        // adopted floor. Retain both, but treat neither as proof.
        conn.execute("INSERT INTO session_lost_prefixes VALUES(?1,?2,?3)", params![SESSION,B,sql_u64(LEN)?])?;
        conn.execute_batch("INSERT INTO session_cuts(cut_id,data) VALUES(zeroblob(16),x'');")?;
        conn.execute("INSERT INTO session_held_ranges(generation_id,session_ref,stream,live_floor,arrived_end,
              missing_end,cut_id,reason,payload_present_from,payload_present_count,payload_present_bytes)
              VALUES(0,?1,?2,0,10,20,zeroblob(16),'quarantined',0,1,10)", params![SESSION,B])?;
        Ok(())
    }).unwrap();
    drop(old);
    let s = EngramStore::open(&descriptor).unwrap();
    s.with_conn_fenced(|conn| {
        for label in [A, B] {
            assert_eq!(hub_cuts::lost::lost_through(conn, SESSION, label)?, Some(LEN));
            assert_eq!(hub_cuts::lost::proof_through(conn, SESSION, label)?, None);
        }
        assert_eq!(conn.query_row("SELECT reason,arrived_end,missing_end,held_since_ms FROM session_active_held_ranges WHERE session_ref=?1 AND stream=?2",
            params![SESSION,B], |r| Ok((r.get::<_, String>(0)?,get_unsigned::<u64>(r,1)?,get_unsigned::<u64>(r,2)?,r.get::<_,Option<i64>>(3)?)))?,
            ("quarantined".into(), 10, 20, None));
        Ok(())
    }).unwrap();
    drop(s);
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn a_later_prune_does_not_prove_an_adopted_prefix() {
    let (_dir, s) = store();
    verifying(&s);
    let mut copy = cloud(&[(A, 2, 4), (B, 0, 4)]);
    copy.proofs.clear();
    s.begin_takeover_import(SESSION, Some(&copy.state), &copy.ends)
        .unwrap();
    sql(
        &s,
        &format!(
            "DELETE FROM {} WHERE seq=5",
            crate::test_history_tables().records
        ),
    );
    s.clear_for_unenroll().unwrap();
    assert_eq!((floor(&s, A), lost(&s, A)), (3, Some(3)));
    assert!(s
        .session_prefix_proofs_for_commit(
            SESSION,
            PrefixProofs::new(),
            Some(&cloud(&[(A, 3, 4)]).state)
        )
        .unwrap()
        .is_empty());
}

#[test]
fn a_trim_can_use_a_hidden_checkpoint_without_making_it_readable() {
    let (_dir, s) = store();
    verifying(&s);
    let copy = cloud(&[(A, 2, 4), (B, 0, 4)]);
    s.begin_takeover_import(SESSION, Some(&copy.state), &copy.ends)
        .unwrap();
    lease(&s, LeaseState::Active, TERM);
    assert!(s
        .session_stream_midstate(SESSION, A, LEN)
        .unwrap()
        .is_none());
    s.declare_session_checkpoint(SESSION, A, LEN, 4 * LEN, 3)
        .unwrap();
    s.request_session_trim(SESSION, A, LEN, 3).unwrap();
    assert_eq!(floor(&s, A), 2);
    assert!(s
        .session_stream_midstate(SESSION, A, LEN)
        .unwrap()
        .is_none());
    s.inner.with_conn_snapshot(|conn| {
        assert_eq!(retention::module_trim_state(conn, SESSION, A)?, Some(sha(A, 1)));
        assert_eq!(conn.query_row(
            "SELECT count(*) FROM session_unexplained_prefix_records WHERE session_ref=?1 AND stream=?2",
            params![SESSION, A], |r| r.get::<_, i64>(0),
        )?, 1);
        Ok(())
    }).unwrap();
}

/// A part that was only in the cloud comes back with a more complete copy, but
/// not the part before it that this computer's own module trimmed or deleted.
#[test]
fn a_lost_part_comes_back_without_what_was_trimmed_here() {
    for (floors_signed, deleted) in [(true, false), (false, false), (true, true)] {
        let (_dir, s) = store();
        lease(&s, LeaseState::Active, TERM);
        for n in 0..4 {
            append(&s, A, n);
            append(&s, B, n);
            if deleted && n == 0 {
                assert_eq!(
                    s.discard_session_stream(SESSION, A, true, false).unwrap(),
                    LEN
                );
            }
        }
        if !deleted {
            trim(&s, A, 1);
        }
        let signed = cloud(&[(A, 1, 4), (B, 0, 4)]).state;
        s.with_conn_fenced(|conn| retention::write_confirmed_state(conn, SESSION, &signed))
            .unwrap();
        // A fold dropped the uploaded payload, and then the copy was given up.
        sql(
            &s,
            &format!(
                "DELETE FROM {records} WHERE seq<=5",
                records = crate::test_history_tables().records
            ),
        );
        s.clear_for_unenroll().unwrap();
        assert_eq!((floor(&s, A), lost(&s, A)), (3, Some(3)));
        assert_eq!((floor(&s, B), lost(&s, B)), (2, Some(2)));

        lease(&s, LeaseState::TakeoverVerify, TERM + 1);
        let whole = cloud(&[(A, 0, 4), (B, 0, 4)]).state;
        s.finish_verified_takeover(
            SESSION,
            TERM + 1,
            floors_signed.then_some(&whole),
            Some(8),
            LeasePubOk::Ok,
        )
        .unwrap();
        assert_eq!((floor(&s, A), lost(&s, A)), (1, None));
        assert_eq!((floor(&s, B), lost(&s, B)), (0, None));
        assert_eq!(
            s.session_stream_read_floor(SESSION, A)
                .unwrap()
                .unwrap()
                .1
                .sha_chaining,
            sha(A, 1).chaining_value()
        );
    }
}

#[test]
fn the_store_step_takes_floors_that_a_module_asked_for_and_no_lost_ones() {
    let directory = store_dir();
    let descriptor = descriptor_at(&directory);
    let previous = &MIGRATIONS[..MIGRATIONS.partition_point(|m| m.version < 90)];
    let old = EngramStore::open_with_chain(&descriptor, previous).unwrap();
    lease(&old, LeaseState::Active, TERM);
    for n in 0..4 {
        append(&old, A, n);
        append(&old, B, n);
    }
    trim(&old, A, 1);
    let signed = cloud(&[(A, 1, 4), (B, 2, 4)]).state;
    old.with_conn_fenced(|conn| retention::write_confirmed_state(conn, SESSION, &signed))
        .unwrap();
    sql(
        &old,
        "INSERT INTO session_lost_prefixes SELECT session_ref,'reserved:b',20 FROM lease_state",
    );
    drop(old);
    let s = EngramStore::open(&descriptor).unwrap();
    let trims: Vec<(String, u64)> = s
        .inner
        .with_conn(|conn| {
            conn.prepare("SELECT stream,floor FROM session_module_trims")?
                .query_map([], |row| Ok((row.get(0)?, get_unsigned(row, 1)?)))?
                .collect()
        })
        .unwrap();
    assert_eq!(trims, [(A.to_owned(), LEN)]);
    drop(s);
    std::fs::remove_dir_all(directory).unwrap();
}

/// A program that doesn't understand detached history uses the saved copy of
/// the database when an upgrade is undone.
#[test]
fn undo_uses_the_pre_upgrade_store_not_the_open_replacement() {
    let previous = &MIGRATIONS
        [..MIGRATIONS.partition_point(|migration| migration.version < crate::RELEASE_STORE_FORMAT)];
    let directory = store_dir();
    let descriptor = descriptor_at(&directory);
    let old = EngramStore::open_with_chain(&descriptor, previous).unwrap();
    verifying(&old);
    drop(old);
    let (_upgraded, s) = store();
    verifying(&s);
    let cloud = cloud(&[(A, 2, 4), (B, 0, 4)]);
    assert!(cloud.start(&s));

    let old = EngramStore::open_with_chain(&descriptor, previous).unwrap();
    assert_eq!(old.session_wal_held_range(SESSION).unwrap(), Some((1, 8)));
    assert_eq!(old.claim_container_removal(SESSION).unwrap(), None);
    drop(old);
    assert!(s.container_replacement_pending(SESSION).unwrap());
    std::fs::remove_dir_all(directory).unwrap();
}

/// Backup ends, or is wiped, while the old container still waits for its removal.
#[test]
fn a_clear_during_a_replacement_keeps_the_session_here() {
    let (_dir, s) = store();
    verifying(&s);
    let cloud = cloud(&[(A, 2, 4), (B, 0, 4)]);
    assert!(cloud.start(&s));
    s.clear_for_unenroll().unwrap();
    assert!(!s.container_replacement_pending(SESSION).unwrap());
    assert!(s
        .due_container_removals(u64::MAX >> 1, 9)
        .unwrap()
        .is_empty());
    assert_eq!(s.locally_held_containers().unwrap(), [SESSION]);
    assert_eq!((floor(&s, A), floor(&s, B)), (0, 0));
}

/// How a computer that only read a session notices that its container was replaced.
#[test]
fn a_head_with_less_than_the_known_one_belongs_to_another_container() {
    let (_dir, s) = store();
    let known = cloud(&[(A, 2, 4), (B, 1, 4)]);
    let continues = |other: Option<&Cloud>| {
        s.continues_confirmed_state(SESSION, other.map(|cloud| &cloud.state))
            .unwrap()
    };
    assert!(continues(Some(&known)) && continues(None), "nothing known");
    verifying(&s);
    s.begin_takeover_import(SESSION, Some(&known.state), &known.ends)
        .unwrap();
    for (streams, same) in [
        (&[(A, 2, 4), (B, 1, 4)][..], true),
        (&[(A, 3, 6), (B, 1, 5), ("reserved:c", 0, 1)], true),
        (&[(A, 0, 4), (B, 1, 4)], false),
        (&[(A, 2, 4), (B, 1, 3)], false),
        (&[(A, 2, 4)], false),
    ] {
        assert_eq!(continues(Some(&cloud(streams))), same, "{streams:?}");
    }
    assert!(!continues(None), "a head without floors came before it");
}

/// Before a container is given up, its successor must fit into the account.
#[test]
fn the_first_copy_counts_what_is_held_and_what_the_cloud_adds() {
    let (_dir, s) = store();
    verifying(&s);
    let held: u64 = s
        .inner
        .with_conn(|conn| {
            conn.query_row(
                &format!(
                    "SELECT SUM(length(bytes)) FROM {records}",
                    records = crate::test_history_tables().records
                ),
                [],
                |row| get_unsigned(row, 0),
            )
        })
        .unwrap();
    assert!(held > 8 * LEN);
    for (cloud, added) in [
        (cloud(&[(A, 2, 4), (B, 0, 4)]), 0),
        (cloud(&[(A, 2, 6), (B, 0, 3)]), 2 * LEN),
        (cloud(&[(A, 2, 4), ("reserved:c", 3, 5)]), 2 * LEN),
    ] {
        assert_eq!(
            s.first_copy_bytes(SESSION, &cloud.compared()).unwrap(),
            held + added
        );
    }
}

/// A stream was deleted here, and another computer went on with it before the
/// cloud heard of that. The deletion is void, so it doesn't stand in the way of
/// the older part of the other stream.
#[test]
fn a_deletion_that_lost_does_not_keep_a_replacement_from_joining_the_copies() {
    let deleted = || {
        let (dir, s) = store();
        verifying(&s);
        lease(&s, LeaseState::Inactive, TERM);
        s.discard_session_stream(SESSION, B, true, false).unwrap();
        lease(&s, LeaseState::TakeoverVerify, TERM);
        assert_eq!(floor(&s, B), 4);
        (dir, s)
    };
    let (_dir, s) = deleted();
    let same_end = cloud(&[(A, 2, 4), (B, 1, 4)]);
    assert_eq!(
        compared(&s, &same_end, true),
        CopyComparison::Kept { held_bytes: 20 },
        "the deletion still counts"
    );

    let (_dir, s) = deleted();
    let mut cloud = cloud(&[(A, 2, 4), (B, 1, 5)]);
    cloud.state.last_seq = 9;
    assert_eq!(compared(&s, &cloud, true), CopyComparison::Here);
    assert!(s
        .begin_import_below_cloud_floors(SESSION, &cloud.compared())
        .unwrap());
    assert_eq!((floor(&s, A), floor(&s, B)), (0, 1));
    assert_eq!(s.session_cloud_discard_target(SESSION, B).unwrap(), None);
    let raw = engram_core::session_index::encode_record_frame(B, 4 * LEN, &payload(B, 4)).unwrap();
    s.import_session_record(SESSION, 9, &raw).unwrap();
    assert!(cloud.start(&s));
    assert_eq!((floor(&s, A), floor(&s, B)), (0, 1));
    assert_eq!(s.session_wal_held_range(SESSION).unwrap(), Some((1, 9)));
    assert!(s.pending_session_discard_prunes().unwrap().is_empty());
}
