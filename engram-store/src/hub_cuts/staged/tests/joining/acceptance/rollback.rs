//! Store compatibility with v0.1.3 (28a77505), before history generations.
//! The old SQL must not use current helpers for job lookup or handoff.

use super::*;

const FIRST: [u8; 16] = [2; 16];
const SOURCE: [u8; 16] = [44; 16];
const NEW_SOURCE: [u8; 16] = [45; 16];

// Copy the old query so the compatibility test only searches the original
// job table. Retry, accept, abort and release cannot mutate a missing job.
fn old_job(
    conn: &rusqlite::Connection,
    cut: [u8; 16],
    identity: bool,
) -> rusqlite::Result<Option<String>> {
    conn.query_row(
        "SELECT CASE WHEN ?2 THEN j.author ELSE zeroblob(16) END,
                j.manifest_sha256,CASE WHEN ?2 THEN j.sealed_key ELSE zeroblob(81) END,
                c.receiver,j.phase,j.manifest_verified,
                j.failure_index,j.failure_code,j.failure_detail
         FROM session_hub_takeover_jobs j JOIN session_cuts c USING(cut_id) WHERE j.cut_id=?1",
        params![cut, identity],
        |r| r.get(4),
    )
    .optional()
}

fn old_job_calls(store: &EngramStore, id: [u8; 16]) {
    store.with_conn_fenced(|conn| {
        let mut running = conn.prepare("SELECT cut_id FROM session_hub_takeover_jobs
                                    WHERE phase='importing' AND job_state='running' ORDER BY cut_id")?;
        assert!(running.query([])?.next()?.is_none());
        let installing = conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM session_hub_takeover_jobs
             WHERE cut_id=?1 AND phase='importing' AND job_state='running')", [id], |r| r.get::<_, bool>(0),
        )?;
        assert!(!installing, "manifest install must stop at takeover_live");
        for call in ["retry", "accept", "abort", "release"] {
            assert_eq!(old_job(conn, id, call == "retry")?, None, "{call} must stop at receiver_cut");
        }
        assert!(cut_load(conn, id)?.is_some());
        let restore_link = conn.query_row(
            "SELECT archive_id,ticket_fingerprint,agent_id,participants_json FROM session_archive_restore_links WHERE cut_id=?1",
            [id], |r| r.get::<_, Vec<u8>>(0),
        ).optional()?;
        assert!(restore_link.is_none());
        Ok(())
    }).unwrap();
    // Hub takeover and archive restore both see a reserved id, not a job they can replay.
    assert_conflict(store.with_conn_fenced(|conn| {
        if cut_load(conn, id)?.is_some() {
            let kind: String = conn.query_row(
                "SELECT CASE
                    WHEN route='cloud' THEN 'cloud'
                    WHEN EXISTS(SELECT 1 FROM session_archive_jobs WHERE cut_id=?1) THEN 'archive'
                    WHEN EXISTS(SELECT 1 FROM session_archive_restore_links WHERE cut_id=?1) THEN 'restore'
                    ELSE 'hub' END
                 FROM session_cuts WHERE cut_id=?1", [id], |r| r.get(0),
            )?;
            if kind != "hub" {
                return Err(store_conflict("id_reused"));
            }
            old_job(conn, id, true)?.ok_or_else(|| store_conflict("id_reused"))?;
        }
        Ok(())
    }), "id_reused");
    assert_conflict(store.with_conn_fenced(|conn| {
        let link = conn.query_row(
            "SELECT archive_id,ticket_fingerprint,agent_id,participants_json FROM session_archive_restore_links WHERE cut_id=?1",
            [id], |r| r.get::<_, Vec<u8>>(0),
        ).optional()?;
        if link.is_none() && cut_load(conn, id)?.is_some() {
            return Err(store_conflict("id_reused"));
        }
        Ok(())
    }), "id_reused");
}

pub(super) fn old_lease(store: &EngramStore, session: [u8; 16]) {
    store.with_conn_fenced(|conn| {
        // The old upsert can still leave an active lease beside a
        // container record because this statement only touches lease_state.
        conn.execute(
            "INSERT INTO lease_state
               (session_ref, state, classification_term,
                classification_token_hash, classification_cloud_durable,
                last_token_hash, acquire_id, ack_through_seq, pub_ok,
                renewal_deadline_unix_ms, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, unixepoch())
             ON CONFLICT(session_ref) DO UPDATE SET
               state = excluded.state,
               classification_term = excluded.classification_term,
               classification_token_hash = excluded.classification_token_hash,
               classification_cloud_durable = excluded.classification_cloud_durable,
               last_token_hash = excluded.last_token_hash,
                acquire_id = excluded.acquire_id,
                ack_through_seq = excluded.ack_through_seq,
                pub_ok = excluded.pub_ok,
                renewal_deadline_unix_ms = excluded.renewal_deadline_unix_ms,
                forced = CASE WHEN excluded.state IN ('takeover_verify','acquire_ambiguous')
                    AND lease_state.state IN ('takeover_verify','acquire_ambiguous') THEN forced ELSE 0 END,
                updated_at = excluded.updated_at",
            params![session, "active", 1, [0u8; 32], 0, rusqlite::types::Null, rusqlite::types::Null,
                0, "ok", 1],
        )?;
        Ok(())
    }).unwrap();
}

#[test]
fn previous_release_cannot_find_staged_jobs_and_its_lease_does_not_authorize_writes() {
    let dir = TestStore::new("staged-rollback-jobs");
    let store = EngramStore::open(&dir.descriptor()).unwrap();
    let (aborted, importing, taken_id, empty_hub, empty_restore, owed) =
        ([22; 16], [23; 16], [24; 16], [25; 16], [26; 16], [27; 16]);
    for id in [CUT, aborted, importing, taken_id, empty_hub, owed] {
        queue(&store, id);
    }
    queue_restore(&store, empty_restore);
    taken(&store, CUT, &[item(0, STREAM, &[(1, 1)], b"a")], &[b"a"]);
    store.accept_hub_takeover(CUT).unwrap();
    install(&store, aborted, &[]);
    store.abort_hub_takeover(aborted).unwrap();
    taken(&store, taken_id, &[], &[]);
    let other = HubImportItem {
        session_ref: OTHER,
        ..item(0, STREAM, &[], &[])
    };
    install(&store, importing, &[other]);
    old_lease(&store, FIRST);
    let first = HubImportItem {
        session_ref: FIRST,
        ..item(0, STREAM, &[], &[])
    };
    install(&store, owed, &[first]);
    store.clear_for_unenroll().unwrap();
    let snapshot = |store: &EngramStore| {
        store
            .read_staging(|conn| {
                KEPT_LOCAL_SESSION_TABLES
                    .iter()
                    .copied()
                    .chain([
                        "session_cuts",
                        "session_handed_off",
                        "session_cut_containers",
                    ])
                    .map(|table| crate::tests::table_rows(conn, table))
                    .collect::<rusqlite::Result<Vec<_>>>()
            })
            .unwrap()
    };
    let before = snapshot(&store);
    for id in [
        CUT,
        aborted,
        importing,
        taken_id,
        empty_hub,
        empty_restore,
        owed,
    ] {
        old_job_calls(&store, id);
    }
    assert_eq!(before, snapshot(&store));
    old_lease(&store, SESSION);
    drop(store);
    let store = EngramStore::open(&dir.descriptor()).unwrap();
    assert_eq!(before, snapshot(&store));
    assert_eq!(store.lease_states().unwrap()[0].state, LeaseState::Active);
    let appended = store
        .append_session_door_record(
            SESSION,
            STREAM,
            1,
            1,
            |_| panic!("the old lease must not decide admission"),
            |_| {
                engram_core::session_index::encode_record_frame(STREAM, 1, b"b")
                    .map_err(|e| e.to_string())
            },
        )
        .unwrap();
    assert!(matches!(
        appended,
        DoorAppend::Record(SessionRecordAppend::Appended { seq: 201, .. })
    ));
    store.abort_hub_takeover(owed).unwrap();
    assert!(store.locally_held_containers().unwrap().contains(&FIRST));
    assert_eq!(store.lease_states().unwrap().len(), 1);
}

fn publish_source(store: &EngramStore, id: [u8; 16], incoming: &[HubImportItem<'_>]) {
    let mut items = vec![CutItem {
        session_ref: FIRST,
        stream: STREAM.into(),
        end_offset: 0,
        digest: RunningSha256::new().finish(),
    }];
    items.extend(incoming.iter().map(|i| CutItem {
        session_ref: i.session_ref,
        stream: i.stream.into(),
        end_offset: i.end_offset,
        digest: i.digest,
    }));
    let sealed = store
        .seal_hub_session_cut(id, &items, [1; 16], [6; 16])
        .unwrap();
    assert!(matches!(sealed.outcome, CutOutcome::Row(_)), "{sealed:?}");
    store
        .with_conn_fenced(|conn| {
            // Simulate the published state without sending objects to a hub.
            let mut row = cut_load(conn, id)?.unwrap();
            row.state = CutState::Published;
            cut_save(conn, &row)
        })
        .unwrap();
}

fn old_handoff(store: &EngramStore, id: [u8; 16], expected: &str) {
    let snapshot = || {
        store
            .read_staging(|conn| {
                [
                    "session_cuts",
                    "session_handed_off",
                    "session_hub_latches",
                    "session_hub_handoff_progress",
                    "session_accepted_hub_imports",
                    "session_staged_live_revisions",
                ]
                .into_iter()
                .map(|table| crate::tests::table_rows(conn, table))
                .collect::<rusqlite::Result<Vec<_>>>()
            })
            .unwrap()
    };
    let before = snapshot();
    let error = store
        .with_conn_fenced(|conn| {
            // Copy the old latch writes, including the earlier session's progress,
            // to check that a refusal rolls back more than the offending insert.
            let mut row = cut_load(conn, id)?.filter(|row| row.local).unwrap();
            assert_eq!(row.state, CutState::Published);
            assert!(!row.handoff_started);
            let sessions = cut_items(&row)?
                .into_iter()
                .map(|item| item.session_ref)
                .collect::<BTreeSet<_>>();
            assert_eq!(sessions.first(), Some(&FIRST));
            for session in sessions {
                conn.execute(
                    "INSERT INTO session_handed_off(session_ref,cut_id) VALUES(?1,?2)
                 ON CONFLICT(session_ref) DO UPDATE SET cut_id=excluded.cut_id",
                    params![session, id],
                )?;
                conn.execute(
                    "INSERT INTO session_hub_latches(session_ref,cut_id) VALUES(?1,?2)
                 ON CONFLICT(session_ref) DO UPDATE SET cut_id=excluded.cut_id",
                    params![session, id],
                )?;
                conn.execute(
                    "DELETE FROM session_accepted_hub_imports WHERE session_ref=?1",
                    params![session],
                )?;
                conn.execute(
                    "INSERT INTO session_hub_handoff_progress(cut_id,session_ref,state,lease_term)
                 VALUES(?1,?2,?3,CASE WHEN ?4 THEN
                    (SELECT classification_term FROM lease_state WHERE session_ref=?2) END)",
                    params![id, session, "in_progress", true],
                )?;
            }
            row.handoff_started = true;
            row.fenced = false;
            cut_save(conn, &row)
        })
        .unwrap_err();
    assert!(error.to_string().contains(expected), "{error}");
    assert_eq!(before, snapshot());
}

#[test]
fn previous_release_handoff_rolls_back_whole_before_during_and_after_staged_accept() {
    for replacement in ["longer", "different", "added_stream"] {
        let dir = TestStore::new("staged-rollback-handoff");
        let store = EngramStore::open(&dir.descriptor()).unwrap();
        let old = item(0, STREAM, &[(1, 1)], b"a");
        store
            .append_session_local_record(SESSION, STREAM, 0, 1, |_| {
                engram_core::session_index::encode_record_frame(STREAM, 0, b"a")
                    .map_err(|e| e.to_string())
            })
            .unwrap();
        publish_source(&store, SOURCE, &[old]);
        queue(&store, CUT);
        let payload = vec![b'x'; 17 * MIB];
        let ends: Vec<_> = (1..=17).map(|i| (i + 1, 1 + i * MIB as u64)).collect();
        let items: Vec<_> = match replacement {
            "longer" => vec![shortened(STREAM, b"a", &payload, &ends)],
            "different" => vec![shortened(STREAM, b"xyz", b"b", &[(2, 4)])],
            _ => vec![
                item(0, STREAM, &[(1, 1)], b"a"),
                item(1, "reserved:sibling", &[(2, 1)], b"b"),
            ],
        };
        install(&store, CUT, &items);
        old_handoff(&store, SOURCE, "cut_pending_handoff");
        if replacement == "longer" {
            let mut passes = 0;
            let progress = Cell::new(0);
            let attempt = store.import_hub_takeover_stream_with_progress(
                CUT,
                &items[0],
                None,
                MIB + 128,
                || {
                    passes += 1;
                    Ok(Interrupted {
                        payload: &payload,
                        fail_after: (passes == 2).then_some(15 * MIB),
                        at: 0,
                    })
                },
                || progress.set(progress.get() + 1),
            );
            assert!(attempt
                .unwrap_err()
                .to_string()
                .contains("stop after a committed chunk"));
            assert!(progress.get() > 0);
            assert!(candidate_count(&store, 0) > 1);
            assert!(!store.hub_takeover(CUT).unwrap().unwrap().imported[0]);
            old_handoff(&store, SOURCE, "cut_pending_handoff");
        }
        drop(store);
        let store = EngramStore::open(&dir.descriptor()).unwrap();
        old_handoff(&store, SOURCE, "cut_pending_handoff");
        match replacement {
            "longer" => import(&store, &items[0], &payload),
            "different" => import(&store, &items[0], b"b"),
            _ => {
                import(&store, &items[0], b"a");
                import(&store, &items[1], b"b");
            }
        }
        store.finish_hub_takeover_parts(CUT).unwrap();
        assert_eq!(
            store.hub_takeover(CUT).unwrap().unwrap().phase,
            HubTakeoverPhase::Taken
        );
        old_handoff(&store, SOURCE, "cut_pending_handoff");
        store.accept_hub_takeover(CUT).unwrap();
        drop(store);
        let store = EngramStore::open(&dir.descriptor()).unwrap();
        old_handoff(&store, SOURCE, "cut_handoff_requires_live_check");
        publish_source(&store, NEW_SOURCE, &items);
        old_handoff(&store, NEW_SOURCE, "cut_handoff_requires_live_check");
    }
}
