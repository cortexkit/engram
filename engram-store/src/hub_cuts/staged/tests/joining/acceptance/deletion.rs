use super::held::{append, SIBLING};
use super::*;

const ACCOUNT: [u8; 16] = [41; 16];
const OTHER_ACCOUNT: [u8; 16] = [42; 16];
const HEAD: [u8; 16] = [43; 16];

fn accept(store: &EngramStore, id: [u8; 16], items: &[HubImportItem<'_>], payloads: &[&[u8]]) {
    queue(store, id);
    taken(store, id, items, payloads);
    store.accept_hub_takeover(id).unwrap();
    store.release_hub_takeover(id).unwrap();
}

fn discard(store: &EngramStore, stream: &str, account: Option<[u8; 16]>) -> u64 {
    store
        .discard_session_stream_with_account(SESSION, stream, account.is_some(), false, account)
        .unwrap()
}

fn note(
    store: &EngramStore,
    account: [u8; 16],
) -> Option<crate::hub_cuts::old_container::OldContainerDeletion> {
    store
        .pending_old_container_deletions(account)
        .unwrap()
        .into_iter()
        .next()
}

fn held_ranges(store: &EngramStore) -> u64 {
    store
        .read_staging(|conn| count_rows(conn, "session_active_held_ranges"))
        .unwrap()
}

#[test]
fn old_container_deletion_waits_for_empty_chat_source_cut() {
    let dir = TestStore::new("deletion-before-source-cut");
    let store = EngramStore::open(&dir.descriptor()).unwrap();
    let incoming = item(0, STREAM, &[(1, 1)], b"a");
    let source = CutItem {
        session_ref: SESSION,
        stream: STREAM.into(),
        end_offset: 1,
        digest: incoming.digest,
    };
    accept(&store, CUT, &[incoming], &[b"a"]);
    assert_eq!(discard(&store, STREAM, Some(ACCOUNT)), 1);
    let pending = note(&store, ACCOUNT).unwrap();
    let cut = store
        .seal_hub_session_cut(NEXT, &[source], [1; 16], [6; 16])
        .unwrap();
    assert!(
        matches!(cut.outcome, CutOutcome::Row(_)),
        "{:?}",
        cut.outcome
    );
    store
        .read_staging(|conn| {
            assert_eq!(cut_fence(conn, SESSION)?, Some((NEXT, false)));
            assert!(retention::reserving_cuts(conn, SESSION)?.contains(&NEXT));
            Ok(())
        })
        .unwrap();
    assert!(!store.old_container_deletion_current(&pending).unwrap());
    assert!(!store.finish_old_container_deletion(&pending).unwrap());
    assert_eq!(note(&store, ACCOUNT), Some(pending.clone()));
    store.abort_hub_source(NEXT, false).unwrap();
    assert!(store.old_container_deletion_current(&pending).unwrap());
    assert!(store.finish_old_container_deletion(&pending).unwrap());
}

#[test]
fn old_container_deletion_needs_a_known_stream_and_retires_all_ranges_at_last_discard() {
    let dir = TestStore::new("deletion-all-held-ranges");
    let store = EngramStore::open(&dir.descriptor()).unwrap();
    append(&store, STREAM, 0, b"a");
    append(&store, SIBLING, 0, b"b");
    accept(
        &store,
        CUT,
        &[
            shortened(STREAM, b"gap", b"+", &[(3, 4)]),
            HubImportItem {
                index: 1,
                ..shortened(SIBLING, b"elsewhere", b"?", &[(4, 10)])
            },
        ],
        &[b"+", b"?"],
    );
    assert_eq!(held_ranges(&store), 2);
    assert_eq!(discard(&store, STREAM, Some(ACCOUNT)), 4);
    assert_eq!(held_ranges(&store), 1);
    assert!(note(&store, ACCOUNT).is_none());

    assert_eq!(
        store
            .discard_waiting_session_stream(SESSION, SIBLING, false, false)
            .unwrap(),
        10
    );
    assert_eq!(discard(&store, "reserved:unknown", Some(ACCOUNT)), 0);
    assert_eq!(held_ranges(&store), 1);
    assert!(note(&store, ACCOUNT).is_none());
    assert_eq!(discard(&store, STREAM, Some(ACCOUNT)), 4);
    assert_eq!(held_ranges(&store), 0);
    let first = note(&store, ACCOUNT).unwrap();
    assert_eq!(first.saved_head, None);
    assert_eq!(discard(&store, SIBLING, Some(ACCOUNT)), 10);
    assert_eq!(note(&store, ACCOUNT), Some(first));
    assert_eq!(
        store.session_old_container_status(SESSION).unwrap(),
        Some(true)
    );
    assert!(store
        .container_comparison(SESSION, ACCOUNT)
        .unwrap()
        .is_none());
    assert!(store
        .due_container_removals(u64::MAX >> 1, 1)
        .unwrap()
        .is_empty());
}

#[test]
fn old_container_deletion_late_gone_cannot_end_a_second_note() {
    let dir = TestStore::new("deletion-stale-gone");
    let store = EngramStore::open(&dir.descriptor()).unwrap();
    accept(&store, CUT, &[item(0, STREAM, &[(1, 1)], b"a")], &[b"a"]);
    assert_eq!(discard(&store, STREAM, None), 1);
    assert!(note(&store, ACCOUNT).is_none());
    store.with_conn_fenced(|conn| {
        conn.execute("UPDATE session_container_records SET state='set_aside',saved_head=?2,saved_head_account=?3 WHERE session_ref=?1",
            params![SESSION, HEAD, ACCOUNT])?;
        Ok(())
    }).unwrap();
    assert_eq!(discard(&store, STREAM, Some(OTHER_ACCOUNT)), 1);
    assert!(note(&store, OTHER_ACCOUNT).is_none());
    let first = note(&store, ACCOUNT).unwrap();
    assert_eq!(first.saved_head, Some(HEAD));
    assert!(store.old_container_deletion_current(&first).unwrap());
    append(&store, STREAM, 1, b"b");
    assert!(note(&store, ACCOUNT).is_none());
    assert!(!store
        .container_comparison(SESSION, ACCOUNT)
        .unwrap()
        .unwrap()
        .set_aside());
    assert_eq!(discard(&store, STREAM, Some(OTHER_ACCOUNT)), 2);
    drop(store);

    let store = EngramStore::open(&dir.descriptor()).unwrap();
    let second = note(&store, ACCOUNT).unwrap();
    assert!(second.number > first.number);
    assert!(!store.old_container_deletion_current(&first).unwrap());
    assert!(!store.finish_old_container_deletion(&first).unwrap());
    assert_eq!(note(&store, ACCOUNT), Some(second.clone()));

    store.clear_for_unenroll().unwrap();
    assert!(!store.old_container_deletion_current(&second).unwrap());
    let pending = note(&store, ACCOUNT).unwrap();
    assert_eq!(pending.number, second.number);
    assert_eq!(pending.saved_head, Some(HEAD));
    assert!(note(&store, OTHER_ACCOUNT).is_none());
    assert!(store.finish_old_container_deletion(&pending).unwrap());
    assert!(note(&store, ACCOUNT).is_none());
    assert_eq!(
        store.session_old_container_status(SESSION).unwrap(),
        Some(false)
    );
    assert!(store.get_lease_state(SESSION).unwrap().is_none());
}

#[test]
fn old_container_deletion_note_blocks_activation_even_at_the_same_floor() {
    use crate::{LeasePubOk, LeaseRow, LeaseState};
    let dir = TestStore::new("deletion-note-blocks-activation");
    let store = EngramStore::open(&dir.descriptor()).unwrap();
    accept(&store, CUT, &[item(0, STREAM, &[(1, 1)], b"a")], &[b"a"]);
    assert_eq!(
        store
            .discard_waiting_session_stream(SESSION, STREAM, false, false)
            .unwrap(),
        1
    );
    let attempt = store
        .container_comparison(SESSION, ACCOUNT)
        .unwrap()
        .unwrap();
    assert!(store.prepare_compared_container_bind(&attempt, 1).unwrap());
    assert_eq!(discard(&store, STREAM, Some(ACCOUNT)), 1);
    let lease = LeaseRow {
        session_ref: SESSION,
        state: LeaseState::Active,
        classification_term: Some(1),
        classification_token_hash: None,
        classification_cloud_durable: Some(false),
        pub_ok: LeasePubOk::Ok,
        last_token_hash: None,
        acquire_id: None,
        ack_through_seq: 0,
        renewal_deadline_unix_ms: Some(10_000),
    };
    assert!(!store
        .activate_compared_container(&attempt, &lease, None, None)
        .unwrap());
    assert!(store.get_lease_state(SESSION).unwrap().is_none());
    assert!(note(&store, ACCOUNT).is_some());
}

#[test]
fn old_container_deletion_rechecks_incoming_fence_and_drops_reply_after_accept() {
    let dir = TestStore::new("deletion-receiver-fence");
    let store = EngramStore::open(&dir.descriptor()).unwrap();
    let a = item(0, STREAM, &[(1, 1)], b"a");
    accept(&store, CUT, std::slice::from_ref(&a), &[b"a"]);
    assert_eq!(discard(&store, STREAM, Some(ACCOUNT)), 1);
    let first = note(&store, ACCOUNT).unwrap();
    assert!(store.old_container_deletion_current(&first).unwrap());

    queue(&store, NEXT);
    taken(&store, NEXT, std::slice::from_ref(&a), &[b"a"]);
    assert!(!store.old_container_deletion_current(&first).unwrap());
    assert!(!store.finish_old_container_deletion(&first).unwrap());
    assert_eq!(note(&store, ACCOUNT), Some(first.clone()));
    store.accept_hub_takeover(NEXT).unwrap();
    assert!(note(&store, ACCOUNT).is_none());
    assert!(!store.finish_old_container_deletion(&first).unwrap());
    assert_eq!(
        store
            .read_hub_receiver_page(NEXT, SESSION, STREAM, 0, 1)
            .unwrap()
            .range
            .bytes,
        b"a"
    );
    store.release_hub_takeover(NEXT).unwrap();
}

#[test]
fn old_container_deletion_does_not_note_a_handed_off_copy() {
    let dir = TestStore::new("deletion-after-handoff");
    let store = EngramStore::open(&dir.descriptor()).unwrap();
    accept(&store, CUT, &[item(0, STREAM, &[(1, 1)], b"a")], &[b"a"]);
    store
        .with_conn_fenced(|conn| latch(conn, SESSION, CUT))
        .unwrap();
    assert_eq!(discard(&store, STREAM, Some(ACCOUNT)), 1);
    assert!(note(&store, ACCOUNT).is_none());
}
