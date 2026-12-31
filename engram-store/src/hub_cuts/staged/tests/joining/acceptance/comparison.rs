use super::*;

const ACCOUNT: [u8; 16] = [31; 16];
const OTHER_ACCOUNT: [u8; 16] = [32; 16];

fn accepted(store: &EngramStore) {
    queue(store, CUT);
    let incoming = item(0, STREAM, &[(1, 1)], b"a");
    taken(store, CUT, &[incoming], &[b"a"]);
    store.accept_hub_takeover(CUT).unwrap();
    store.release_hub_takeover(CUT).unwrap();
}

fn set_aside_two_accounts(store: &EngramStore) {
    queue(store, CUT);
    let first = item(0, STREAM, &[(1, 1)], b"a");
    let mut second = item(1, STREAM, &[(2, 1)], b"b");
    second.session_ref = OTHER;
    taken(store, CUT, &[first, second], &[b"a", b"b"]);
    store.accept_hub_takeover(CUT).unwrap();
    store.release_hub_takeover(CUT).unwrap();
    for (session, account, head) in [
        (SESSION, ACCOUNT, [34u8; 16]),
        (OTHER, OTHER_ACCOUNT, [35u8; 16]),
    ] {
        store.with_conn_fenced(|conn| {
            conn.execute("UPDATE session_container_records SET saved_head=?2,saved_head_account=?3 WHERE session_ref=?1", params![session, head, account])?;
            Ok(())
        }).unwrap();
        let attempt = store
            .container_comparison(session, account)
            .unwrap()
            .unwrap();
        assert!(store.set_old_container_aside(&attempt, 2).unwrap());
        assert_eq!(
            store.session_old_container_status(session).unwrap(),
            Some(true)
        );
    }
}

fn saved_head(store: &EngramStore, session: [u8; 16]) -> (Option<Vec<u8>>, Option<Vec<u8>>) {
    store
        .read_staging(|conn| {
            conn.query_row(
        "SELECT saved_head,saved_head_account FROM session_container_records WHERE session_ref=?1",
        [session], |row| Ok((row.get(0)?, row.get(1)?)),
    )
        })
        .unwrap()
}

fn assert_gone_reset(path: &str) {
    let dir = TestStore::new(&format!("old-container-gone-reset-{path}"));
    let store = EngramStore::open(&dir.descriptor()).unwrap();
    set_aside_two_accounts(&store);
    match path {
        "finished_wipe" => {
            store.prepare_backup_wipe(ACCOUNT, b"wipe", false).unwrap();
            let prepared = store.backup_wipe_journal().unwrap().unwrap();
            store.advance_backup_wipe(&prepared, None).unwrap();
            let finished = store.backup_wipe_journal().unwrap().unwrap();
            store.advance_backup_wipe(&finished, None).unwrap();
        }
        "adopted_wipe" => {
            let event = crate::backup_wipe::WipedSession {
                record: store.session_cloud_record(SESSION).unwrap(),
                held_here: true,
            };
            assert!(store
                .adopt_backup_wipe(ACCOUNT, b"wipe", "{}", false, &[event])
                .unwrap());
        }
        "credit" => assert!(store.adopt_credit_wipe(ACCOUNT, 7_000).unwrap()),
        "credit_during_wipe" => {
            store.prepare_backup_wipe(ACCOUNT, b"wipe", false).unwrap();
            let journal = store.backup_wipe_journal().unwrap().unwrap();
            store
                .close_backup_wipe_after_credit_deletion(&journal, "{}", 7_000, true)
                .unwrap();
        }
        "purge" => {
            store
                .put_pending_purge(crate::PendingPurge {
                    account_id: ACCOUNT,
                })
                .unwrap();
            store.complete_pending_purge(ACCOUNT).unwrap();
        }
        "forget" => {
            let attempt = store
                .container_comparison(SESSION, ACCOUNT)
                .unwrap()
                .unwrap();
            assert!(attempt.set_aside());
            assert!(store.forget_gone_old_container(&attempt).unwrap().is_some());
        }
        _ => panic!("unknown clear path"),
    }
    assert_eq!(
        store.session_old_container_status(SESSION).unwrap(),
        Some(false),
        "{path}"
    );
    assert_eq!(saved_head(&store, SESSION), (None, None), "{path}");
    let scoped = matches!(path, "forget" | "adopted_wipe");
    assert_eq!(
        store.session_old_container_status(OTHER).unwrap(),
        Some(scoped),
        "{path}"
    );
    assert_eq!(
        saved_head(&store, OTHER),
        (Some(vec![35; 16]), Some(OTHER_ACCOUNT.to_vec())),
        "{path}"
    );
}

#[test]
fn old_container_gone_after_finished_wipe() {
    assert_gone_reset("finished_wipe");
}
#[test]
fn old_container_gone_after_adopted_wipe() {
    assert_gone_reset("adopted_wipe");
}
#[test]
fn old_container_gone_after_credit_deletion() {
    assert_gone_reset("credit");
}
#[test]
fn old_container_gone_after_credit_deletion_during_wipe() {
    assert_gone_reset("credit_during_wipe");
}
#[test]
fn old_container_gone_after_purge() {
    assert_gone_reset("purge");
}
#[test]
fn old_container_gone_after_forget() {
    assert_gone_reset("forget");
}

#[test]
fn old_container_comparison_binds_unchanged_prefix_but_not_after_discard() {
    use crate::{LeasePubOk, LeaseRow, LeaseState};
    for discard in [false, true] {
        let dir = TestStore::new("compared-container-bind");
        let store = EngramStore::open(&dir.descriptor()).unwrap();
        accepted(&store);
        let scoped = store.enrollment_scope().unwrap();
        let attempt = scoped
            .container_comparison(SESSION, ACCOUNT)
            .unwrap()
            .unwrap();
        assert_eq!(
            scoped
                .next_container_comparison_record(&attempt, 0, 1)
                .unwrap()
                .unwrap()
                .seq,
            1
        );
        store
            .with_conn_fenced(|conn| {
                crate::container_replacement::archive_restore::accept(conn, SESSION, CUT, true)
            })
            .unwrap();
        let frame = engram_core::session_index::encode_record_frame(STREAM, 1, b"b").unwrap();
        let appended = store
            .append_isolated_session_record(SESSION, STREAM, Some(1), 1, |_| Ok(frame.clone()))
            .unwrap();
        let crate::DoorAppend::Record(crate::SessionRecordAppend::Appended { seq, .. }) = appended
        else {
            panic!("the isolated append did not commit");
        };
        assert!(!scoped
            .container_comparison_current(&attempt, Some(seq))
            .unwrap());
        assert!(scoped.prepare_compared_container_bind(&attempt, 1).unwrap());
        if discard {
            assert_eq!(
                store
                    .discard_session_stream(SESSION, STREAM, false, false)
                    .unwrap(),
                2
            );
        }
        let lease = LeaseRow {
            session_ref: SESSION,
            state: LeaseState::Active,
            classification_term: Some(31),
            classification_token_hash: Some([32; 32]),
            classification_cloud_durable: Some(true),
            pub_ok: LeasePubOk::Ok,
            last_token_hash: Some([32; 32]),
            acquire_id: None,
            ack_through_seq: 1,
            renewal_deadline_unix_ms: Some(10_000),
        };
        let binding = crate::hub_cuts::old_container::ComparedContainerBinding {
            token_id: [33; 16],
            token_seq: 4,
            last_seq: 1,
            roots: vec![[33; 16]],
        };
        assert_eq!(
            scoped
                .activate_compared_container(&attempt, &lease, Some(&binding), None)
                .unwrap(),
            !discard
        );
        assert_eq!(store.session_has_old_container(SESSION).unwrap(), discard);
        assert_eq!(store.get_lease_state(SESSION).unwrap().is_some(), !discard);
        if !discard {
            // The comparison is over. A later trim by another computer must not meet a
            // restore that still counts.
            assert!(!store.has_archive_restore_proof(SESSION).unwrap());
            // Until the first fold, an enrolled seal must use the live index
            // to verify payloads that have to be fetched from the bound head.
            assert!(store
                .read_staging(|conn| crate::hub_cuts::sealed_cloud::uses_index_at_seal(
                    conn, SESSION
                ))
                .unwrap());
        }
        assert_eq!(
            store.writer_uploaded_through(SESSION).unwrap(),
            (!discard).then_some(1)
        );
        assert_eq!(
            store
                .session_stream_read_floor(SESSION, STREAM)
                .unwrap()
                .map_or(0, |f| f.0),
            if discard { 2 } else { 0 }
        );
    }
}

#[test]
fn old_container_comparison_clear_keeps_another_accounts_saved_head_and_note() {
    let dir = TestStore::new("old-container-account-clear");
    let store = EngramStore::open(&dir.descriptor()).unwrap();
    accepted(&store);
    store.with_conn_fenced(|conn| {
        conn.execute("INSERT INTO session_container_deletion_numbers(number) VALUES(1)", [])?;
        conn.execute("UPDATE session_container_records SET state='set_aside', saved_head=?2, saved_head_account=?3,
            deletion_note_number=1,deletion_note_account=?3 WHERE session_ref=?1", params![SESSION, [34u8; 16], ACCOUNT])?;
        Ok(())
    }).unwrap();
    let read = || {
        store.with_conn_fenced(|conn| {
        conn.query_row("SELECT state,saved_head_account,deletion_note_account FROM session_container_records WHERE session_ref=?1", [SESSION],
            |r| Ok((r.get::<_, String>(0)?, r.get::<_, Option<Vec<u8>>>(1)?, r.get::<_, Option<Vec<u8>>>(2)?)))
    }).unwrap()
    };
    assert!(store
        .container_comparison(SESSION, ACCOUNT)
        .unwrap()
        .is_none());
    store.clear_for_unenroll().unwrap();
    assert_eq!(
        read(),
        (
            "not_compared".into(),
            Some(ACCOUNT.to_vec()),
            Some(ACCOUNT.to_vec())
        )
    );
    for account in [OTHER_ACCOUNT, ACCOUNT] {
        let event = crate::backup_wipe::WipedSession {
            record: store.session_cloud_record(SESSION).unwrap(),
            held_here: true,
        };
        assert!(store
            .adopt_backup_wipe(account, &account, "{}", false, &[event])
            .unwrap());
        let remaining = (account != ACCOUNT).then(|| ACCOUNT.to_vec());
        assert_eq!(
            read(),
            ("not_compared".into(), remaining.clone(), remaining)
        );
    }
    assert!(store
        .container_comparison(SESSION, ACCOUNT)
        .unwrap()
        .is_some());
}

#[test]
fn old_container_comparison_remembers_an_incoming_fence_after_abort() {
    let dir = TestStore::new("old-container-receiver-fence");
    let store = EngramStore::open(&dir.descriptor()).unwrap();
    accepted(&store);
    let attempt = store
        .container_comparison(SESSION, ACCOUNT)
        .unwrap()
        .unwrap();
    queue(&store, NEXT);
    let incoming = item(0, STREAM, &[(1, 1)], b"a");
    install(&store, NEXT, &[incoming]);
    assert!(!store
        .container_comparison_current(&attempt, Some(1))
        .unwrap());
    assert!(!store.prepare_compared_container_bind(&attempt, 1).unwrap());
    store.abort_hub_takeover(NEXT).unwrap();
    assert!(!store
        .container_comparison_current(&attempt, Some(1))
        .unwrap());
    let fresh = store
        .container_comparison(SESSION, ACCOUNT)
        .unwrap()
        .unwrap();
    assert!(store.prepare_compared_container_bind(&fresh, 1).unwrap());
}
