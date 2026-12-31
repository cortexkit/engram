use super::*;
use crate::session_door::{self, tests::local_fixture, TRANSFER_START};
use engram_store::CutState;
use rusqlite::{params, Connection};
use sha2::{Digest, Sha256};

const SESSION: Id = [1; 16];
const CUT: Id = [2; 16];
const A: &str = "reserved:mc";
const B: &str = "reserved:broca";

fn fixture() -> (crate::session::TestDirectory, EngramState) {
    let (dir, mut state) = local_fixture();
    state.hub_cuts.transfer_starts.enabled_for_test = true;
    (dir, state)
}

fn store(state: &EngramState) -> &EngramStore {
    state.store.as_ref().unwrap()
}

fn db(dir: &crate::session::TestDirectory) -> Connection {
    Connection::open(dir.0.join("store.db")).unwrap()
}

fn append(state: &EngramState, session: Id, stream: &str, from: u64, bytes: &[u8]) {
    store(state)
        .append_session_record(session, stream, Some(from), bytes.len() as u64, |offset| {
            crate::session::records::encode(&crate::session::records::Record {
                stream: stream.into(),
                offset,
                bytes: bytes.to_vec(),
            })
        })
        .unwrap();
}

fn records(state: &EngramState, session: Id, stream: &str) -> CutItem {
    for (offset, record) in [(0, b"pre"), (3, b"one"), (6, b"two")] {
        append(state, session, stream, offset, record);
    }
    CutItem {
        session_ref: session,
        stream: stream.into(),
        end_offset: 9,
        digest: Sha256::digest(b"preonetwo").into(),
    }
}

fn hint(id: Id, item: &CutItem, start: u64) -> Value {
    json!({"cutId":crate::hex16(&id),"sessionRef":crate::hex16(&item.session_ref),"start":start,"end":item.end_offset,"digest":crate::hex_bytes(&item.digest)})
}

fn send(state: &EngramState, stream: &str, request: &Value) -> Result<Value> {
    session_door::execute(state, stream, TRANSFER_START, request)
}

fn registered(state: &EngramState, id: Id, item: &CutItem, start: u64) {
    assert_eq!(
        send(state, &item.stream, &hint(id, item, start)),
        Ok(json!({"registered":true}))
    );
}

fn seal_args(id: Id, items: &[CutItem]) -> Value {
    json!({"cutId":crate::hex16(&id),"receiver":crate::hex16(&[55;16]),"items":items.iter().map(|item| json!({
        "stream":item.stream,"sessionRef":crate::hex16(&item.session_ref),"endOffset":item.end_offset,"digest":crate::hex_bytes(&item.digest)
    })).collect::<Vec<_>>()})
}

fn seal_hub(state: &EngramState, id: Id, items: &[CutItem]) -> Result<Value> {
    crate::cut_ops::execute_with_identity(
        state,
        "reserved:entorhinal",
        "cut.seal",
        &seal_args(id, items),
        || Ok([54; 16]),
    )
}

fn floor(state: &EngramState, id: Id, item: &CutItem) -> u64 {
    store(state)
        .session_cut(id)
        .unwrap()
        .unwrap()
        .hub_manifest_floor(item)
        .unwrap()
}

fn install_floor(db: &Connection, offset: i64, prefix: &[u8]) {
    let mut sha = engram_core::session_index::RunningSha256::new();
    sha.update(prefix);
    db.execute(&format!("INSERT OR REPLACE INTO {floors}(session_ref,stream,floor,sha_chaining,sha_tail) VALUES(?1,?2,?3,?4,?5)", floors = engram_store::test_history_tables().floors), params![SESSION,A,offset,sha.chaining_value(),sha.tail()]).unwrap();
}

#[test]
fn released_method_is_not_advertised_and_refuses_like_an_unknown_method() {
    let (_dir, state) = local_fixture();
    assert!(!session_door::methods().any(|method| method == TRANSFER_START));
    assert_eq!(
        send(&state, A, &json!({})),
        Err(session_door::unknown_method(
            session_door::SERVICE_ID,
            TRANSFER_START
        ))
    );
}

#[test]
fn malformed_fields_and_stream_override_name_the_field() {
    let (_dir, state) = fixture();
    let item = records(&state, SESSION, A);
    for (field, invalid) in [
        ("stream", json!(null)),
        ("cutId", json!("AB".repeat(16))),
        ("sessionRef", json!(false)),
        ("start", json!(0)),
        ("start", json!(-1)),
        ("end", json!(3)),
        ("end", json!(u64::MAX)),
        ("digest", json!("FF".repeat(32))),
    ] {
        let mut request = hint(CUT, &item, 3);
        request[field] = invalid;
        let error = session_door::error_body(send(&state, A, &request).unwrap_err());
        assert_eq!(error["code"], "invalid_request");
        assert_eq!(error["detail"]["field"], field);
    }
    assert!(state.hub_cuts.transfer_starts.lock().is_empty());
}

#[test]
fn registration_never_uses_another_modules_stream() {
    let (_dir, state) = fixture();
    let a = records(&state, SESSION, A);
    let b = records(&state, SESSION, B);
    let principal = subc_protocol::Principal::Reserved {
        module_id: "broca".into(),
    };
    assert_eq!(
        session_door::stream(Some(&principal), true).unwrap_err()["error"],
        "caller_forbidden"
    );
    assert_eq!(
        session_door::stream(None, false).unwrap_err()["error"],
        "caller_forbidden"
    );
    let caller = session_door::stream(Some(&principal), false).unwrap();
    assert_eq!(caller, B);
    // Both streams have the same digest, but the hint still belongs only to B.
    assert_eq!(
        send(&state, &caller, &hint(CUT, &a, 3)),
        Ok(json!({"registered":true}))
    );
    seal_hub(&state, CUT, &[a.clone(), b.clone()]).unwrap();
    assert_eq!(floor(&state, CUT, &a), 0);
    assert_eq!(floor(&state, CUT, &b), 3);
}

#[test]
fn registration_does_not_wait_for_busy_upload_lane() {
    let (_dir, state) = fixture();
    let item = records(&state, SESSION, A);
    let lane = state.session_lane_for(SESSION);
    let guard = lane.lock().unwrap();
    std::thread::scope(|scope| {
        let (send_reply, reply) = std::sync::mpsc::channel();
        let state = &state;
        scope.spawn(move || {
            send_reply
                .send(send(state, A, &hint(CUT, &item, 3)))
                .unwrap()
        });
        let result = reply.recv_timeout(Duration::from_secs(2));
        drop(guard);
        assert_eq!(result.unwrap().unwrap_err()["error"], "unavailable");
    });
}

#[test]
fn registration_refuses_stale_end_wrong_digest_non_boundary_and_below_floor() {
    let (dir, state) = fixture();
    let item = records(&state, SESSION, A);
    let mut stale = hint(CUT, &item, 3);
    stale["end"] = json!(6);
    stale["digest"] = json!(crate::hex_bytes(&Sha256::digest(b"preone")));
    let mut wrong = hint(CUT, &item, 3);
    wrong["digest"] = json!(crate::hex_bytes(&Sha256::digest(b"onetwo")));
    for request in [stale, wrong, hint(CUT, &item, 4)] {
        assert_eq!(send(&state, A, &request).unwrap_err()["error"], REFUSED);
    }
    install_floor(&db(&dir), 6, b"preone");
    assert_eq!(
        send(&state, A, &hint(CUT, &item, 3)).unwrap_err()["error"],
        REFUSED
    );
    registered(&state, CUT, &item, 6);
    seal_hub(&state, CUT, std::slice::from_ref(&item)).unwrap();
    assert_eq!(floor(&state, CUT, &item), 6);
}

#[test]
fn ineligible_lease_states_and_foreign_loss_refuse_but_idle_release_remains_eligible() {
    let (dir, state) = fixture();
    let item = records(&state, SESSION, A);
    let db = db(&dir);
    db.execute("INSERT INTO lease_state(session_ref,state,classification_term,updated_at) VALUES(?1,'active',1,0)", [SESSION]).unwrap();
    for (index, (lease, cause, eligible)) in [
        ("active", None, true),
        ("uncertain", None, true),
        ("inactive", None, true),
        ("acquire_ambiguous", None, true),
        ("local_only", Some("expired"), true),
        ("local_only", None, true),
        ("takeover_verify", None, false),
        ("parked", None, false),
        ("handoff", None, false),
        ("forked", None, false),
        ("ambiguous", None, false),
        ("inactive", Some("foreign_holder"), false),
    ]
    .into_iter()
    .enumerate()
    {
        db.execute(
            "UPDATE lease_state SET state=?2,loss_cause=?3 WHERE session_ref=?1",
            params![SESSION, lease, cause],
        )
        .unwrap();
        let reply = send(&state, A, &hint([index as u8; 16], &item, 3));
        if eligible {
            assert_eq!(reply, Ok(json!({"registered":true})), "{lease}");
        } else {
            assert_eq!(reply.unwrap_err()["error"], REFUSED, "{lease}");
        }
    }
}

#[test]
fn duplicate_at_capacity_is_idempotent_and_does_not_renew_expiry() {
    let (_dir, state) = fixture();
    let item = records(&state, SESSION, A);
    let id_of = |n: usize| (n as u128).to_be_bytes();
    let now = Instant::now();
    for n in 0..CAPACITY {
        assert_eq!(
            register_at(&state, A, &hint(id_of(n), &item, 3), now),
            Ok(json!({"registered":true}))
        );
    }
    let request = hint(id_of(0), &item, 3);
    let near = now + LIFETIME - Duration::from_secs(1);
    assert_eq!(
        register_at(&state, A, &request, near),
        Ok(json!({"registered":true}))
    );
    assert_eq!(
        state.hub_cuts.transfer_starts.lock()[&key(id_of(0), &item)]
            .start
            .expires_at,
        now + LIFETIME
    );
    assert_eq!(
        register_at(&state, A, &hint(id_of(CAPACITY), &item, 3), near).unwrap_err()["error"],
        "unavailable"
    );
    assert_eq!(
        register_at(&state, A, &hint(id_of(CAPACITY), &item, 3), now + LIFETIME),
        Ok(json!({"registered":true}))
    );
    assert_eq!(state.hub_cuts.transfer_starts.lock().len(), 1);
}

#[test]
fn a_different_valid_hint_is_refused_and_the_first_range_is_frozen() {
    let (_dir, state) = fixture();
    let item = records(&state, SESSION, A);
    registered(&state, CUT, &item, 3);
    assert_eq!(
        send(&state, A, &hint(CUT, &item, 6)).unwrap_err()["error"],
        REFUSED
    );
    seal_hub(&state, CUT, std::slice::from_ref(&item)).unwrap();
    assert_eq!(floor(&state, CUT, &item), 3);
    let next = [3; 16];
    registered(&state, next, &item, 6);
    seal_hub(&state, next, std::slice::from_ref(&item)).unwrap();
    assert_eq!(floor(&state, CUT, &item), 3);
    assert_eq!(floor(&state, next, &item), 6);
    store(&state).abort_hub_source(CUT, false).unwrap();
    assert_eq!(floor(&state, CUT, &item), 3);
    assert_eq!(floor(&state, next, &item), 6);
    assert_eq!(
        send(&state, A, &hint(CUT, &item, 6)).unwrap_err()["error"],
        REFUSED
    );
}

#[test]
fn append_invalidates_old_repeat_and_corrected_registration_can_replace_an_obsolete_hint() {
    let (_dir, state) = fixture();
    let original = records(&state, SESSION, A);
    let identical = hint(CUT, &original, 3);
    let second_cut = [3; 16];
    registered(&state, CUT, &original, 3);
    registered(&state, second_cut, &original, 3);
    append(&state, SESSION, A, 9, b"new");
    assert_eq!(send(&state, A, &identical).unwrap_err()["error"], REFUSED);
    assert!(!state
        .hub_cuts
        .transfer_starts
        .lock()
        .contains_key(&key(CUT, &original)));
    let newer = CutItem {
        end_offset: 12,
        digest: Sha256::digest(b"preonetwonew").into(),
        ..original
    };
    registered(&state, second_cut, &newer, 6);
    seal_hub(&state, second_cut, std::slice::from_ref(&newer)).unwrap();
    assert_eq!(floor(&state, second_cut, &newer), 6);
}

#[test]
fn newer_append_expiry_and_advanced_live_floor_each_force_the_whole_range() {
    for (number, reason) in ["append", "expired", "live floor"].into_iter().enumerate() {
        let (dir, state) = fixture();
        let mut item = records(&state, SESSION, A);
        registered(&state, CUT, &item, 3);
        let expected = match number {
            0 => {
                append(&state, SESSION, A, 9, b"new");
                item.end_offset = 12;
                item.digest = Sha256::digest(b"preonetwonew").into();
                0
            }
            1 => {
                state
                    .hub_cuts
                    .transfer_starts
                    .lock()
                    .get_mut(&key(CUT, &item))
                    .unwrap()
                    .start
                    .expires_at = Instant::now();
                0
            }
            _ => {
                install_floor(&db(&dir), 6, b"preone");
                6
            }
        };
        seal_hub(&state, CUT, std::slice::from_ref(&item)).unwrap();
        assert_eq!(floor(&state, CUT, &item), expected, "{reason}");
    }
}

#[test]
fn restart_loses_unsealed_hints_but_not_the_first_sealed_floor() {
    use cortexkit_store_types::{Isolation, StorageBackend, StorageDescriptor};
    let (dir, state) = fixture();
    let item = records(&state, SESSION, A);
    let unsealed = [7; 16];
    registered(&state, CUT, &item, 3);
    registered(&state, unsealed, &item, 6);
    let reply = seal_hub(&state, CUT, std::slice::from_ref(&item)).unwrap();
    drop(state);
    let mut restarted = EngramState {
        store: Some(
            EngramStore::open(&StorageDescriptor {
                module_id: dir
                    .0
                    .file_name()
                    .unwrap()
                    .to_str()
                    .unwrap()
                    .strip_prefix("door-")
                    .unwrap()
                    .into(),
                storage_namespace: "engram".into(),
                isolation: Isolation::Module,
                backend: StorageBackend::Sqlite {
                    path: dir.0.join("store.db").to_string_lossy().into(),
                },
            })
            .unwrap(),
        ),
        ..Default::default()
    };
    restarted.hub_cuts.transfer_starts.enabled_for_test = true;
    assert_eq!(
        seal_hub(&restarted, CUT, std::slice::from_ref(&item)),
        Ok(reply)
    );
    seal_hub(&restarted, unsealed, std::slice::from_ref(&item)).unwrap();
    assert_eq!(floor(&restarted, CUT, &item), 3);
    assert_eq!(floor(&restarted, unsealed, &item), 0);
}

#[test]
fn registration_for_used_cut_ids_refuses_and_replay_does_not_consult_hints() {
    let (dir, state) = fixture();
    let item = records(&state, SESSION, A);
    registered(&state, CUT, &item, 3);
    let first = seal_hub(&state, CUT, std::slice::from_ref(&item)).unwrap();
    assert_eq!(
        store(&state).session_cut(CUT).unwrap().unwrap().state,
        CutState::Pending
    );
    assert!(state.hub_cuts.transfer_starts.lock().is_empty());
    assert_eq!(
        send(&state, A, &hint(CUT, &item, 6)).unwrap_err()["error"],
        REFUSED
    );
    // Inject a late entry that the real registration path cannot create.
    // Replay must not validate it or change the floor even if it is present.
    state.hub_cuts.transfer_starts.lock().insert(
        key(CUT, &item),
        Hint {
            start: TransferStart {
                floor: 6,
                expires_at: Instant::now() + LIFETIME,
            },
            end: item.end_offset,
            digest: item.digest,
        },
    );
    assert_eq!(
        seal_hub(&state, CUT, std::slice::from_ref(&item)),
        Ok(first)
    );
    assert_eq!(floor(&state, CUT, &item), 3);
    assert!(state
        .hub_cuts
        .transfer_starts
        .lock()
        .contains_key(&key(CUT, &item)));
    let other_session = records(&state, [9; 16], A);
    let sql = db(&dir);
    let mut saved = serde_json::to_value(store(&state).session_cut(CUT).unwrap().unwrap()).unwrap();
    for (status, local) in [
        ("pending", true),
        ("published", true),
        ("aborted", true),
        ("published", false),
    ] {
        saved["state"] = json!(status);
        saved["local"] = json!(local);
        sql.execute(
            "UPDATE session_cuts SET data=?2 WHERE cut_id=?1",
            params![CUT, serde_json::to_vec(&saved).unwrap()],
        )
        .unwrap();
        assert_eq!(
            send(&state, A, &hint(CUT, &other_session, 3)).unwrap_err()["error"],
            REFUSED,
            "{status}, local={local}"
        );
        assert_eq!(floor(&state, CUT, &item), 3);
    }
}

#[test]
fn other_session_or_empty_seal_retires_hints_on_either_order_of_the_race() {
    for other_session in [true, false] {
        for insert_first in [true, false] {
            let (_dir, state) = fixture();
            let item = records(&state, SESSION, A);
            let seal_items = if other_session {
                vec![records(&state, [9; 16], A)]
            } else {
                Vec::new()
            };
            let state = std::sync::Arc::new(state);
            if insert_first {
                registered(&state, CUT, &item, 3);
                seal_hub(&state, CUT, &seal_items).unwrap();
            } else {
                let sealing_state = state.clone();
                BEFORE_INSERT.with_borrow_mut(|hook| {
                    *hook = Some(Box::new(move || {
                        seal_hub(&sealing_state, CUT, &seal_items).unwrap();
                    }))
                });
                assert_eq!(
                    send(&state, A, &hint(CUT, &item, 3)).unwrap_err()["error"],
                    REFUSED
                );
            }
            assert!(state.hub_cuts.transfer_starts.lock().is_empty());
        }
    }
}

fn large_prefix(state: &EngramState) -> CutItem {
    let prefix = vec![b'x'; 18_001];
    append(state, SESSION, A, 0, &prefix);
    append(state, SESSION, A, prefix.len() as u64, b"snapshot");
    CutItem {
        session_ref: SESSION,
        stream: A.into(),
        end_offset: prefix.len() as u64 + 8,
        digest: Sha256::digest([prefix.as_slice(), b"snapshot"].concat()).into(),
    }
}

#[test]
fn two_identical_seals_replay_before_sizing_after_waiting_for_the_lane() {
    let (_dir, mut state) = fixture();
    state.hub_cuts.seal_size_limit = Some(8_000);
    let item = large_prefix(&state);
    registered(&state, CUT, &item, 18_001);
    let request = seal_args(CUT, std::slice::from_ref(&item));
    let barrier = std::sync::Barrier::new(2);
    std::thread::scope(|scope| {
        let seal = || {
            crate::cut_ops::execute_with_identity(
                &state,
                "reserved:entorhinal",
                "cut.seal",
                &request,
                || {
                    barrier.wait();
                    Ok([54; 16])
                },
            )
        };
        let one = scope.spawn(seal);
        let two = scope.spawn(seal);
        assert_eq!(one.join().unwrap().unwrap(), two.join().unwrap().unwrap());
    });
    assert_eq!(floor(&state, CUT, &item), 18_001);
    assert_eq!(
        store(&state).session_reserving_cuts(SESSION).unwrap().len(),
        1
    );
}

fn put_lease(db: &Connection, session: Id, state: &str) {
    db.execute("INSERT INTO lease_state(session_ref,state,classification_term,updated_at) VALUES(?1,?2,1,0) ON CONFLICT(session_ref) DO UPDATE SET state=?2", params![session,state]).unwrap();
}

#[test]
fn failed_hint_between_size_and_commit_cannot_bypass_full_range_limit_or_cancel_trim() {
    let (dir, mut state) = fixture();
    state.hub_cuts.seal_size_limit = Some(8_000);
    let item = large_prefix(&state);
    let items = std::slice::from_ref(&item);
    let whole_refusal = seal_hub(&state, CUT, items).unwrap_err();
    assert_eq!(whole_refusal["error"], "hub_move_too_large");
    registered(&state, CUT, &item, 18_001);
    db(&dir)
        .execute(
            "INSERT INTO session_trim_requests VALUES(?1,?2,?3)",
            params![SESSION, A, 18_001],
        )
        .unwrap();
    let change = db(&dir);
    BEFORE_COMMIT.with_borrow_mut(|hook| {
        *hook = Some(Box::new(move |starts| {
            assert_eq!(starts[&0].floor, 18_001);
            put_lease(&change, SESSION, "parked");
        }))
    });
    assert_eq!(seal_hub(&state, CUT, items), Err(whole_refusal));
    BEFORE_COMMIT.with_borrow_mut(|hook| *hook = None);
    assert!(store(&state).session_cut(CUT).unwrap().is_none());
    assert!(store(&state).hub_source_cut(CUT).unwrap().is_none());
    assert!(store(&state)
        .session_reserving_cuts(SESSION)
        .unwrap()
        .is_empty());
    assert!(state.session_lane_for(SESSION).try_lock().is_ok());
    assert!(state.hub_cuts.transfer_starts.lock().is_empty());
    let trim: i64 = db(&dir)
        .query_row(
            "SELECT requested_floor FROM session_trim_requests WHERE session_ref=?1 AND stream=?2",
            params![SESSION, A],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(trim, 18_001);
}

#[test]
fn repeated_recheck_failure_is_bounded_and_the_last_attempt_has_no_hints() {
    let (dir, state) = fixture();
    let items = [[1; 16], [2; 16], [3; 16]].map(|session| records(&state, session, A));
    for item in &items {
        registered(&state, CUT, item, 3);
    }
    let seen = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
    let observe = seen.clone();
    let change = db(&dir);
    BEFORE_COMMIT.with_borrow_mut(|hook| {
        *hook = Some(Box::new(move |starts| {
            observe.borrow_mut().push(starts.len());
            let first = *starts.keys().next().unwrap() as u8 + 1;
            put_lease(&change, [first; 16], "parked");
        }))
    });
    seal_hub(&state, CUT, &items).unwrap();
    BEFORE_COMMIT.with_borrow_mut(|hook| *hook = None);
    assert_eq!(*seen.borrow(), [3, 2]);
    assert!(items.iter().all(|item| floor(&state, CUT, item) == 0));
}

#[test]
fn incomplete_container_and_stale_end_refuse_with_or_without_hints_and_release_lanes() {
    let (_dir, state) = fixture();
    let a = records(&state, SESSION, A);
    let b = records(&state, SESSION, B);
    let stale = CutItem {
        end_offset: 6,
        digest: Sha256::digest(b"preone").into(),
        ..b
    };
    for hinted in [false, true] {
        if hinted {
            registered(&state, CUT, &a, 3);
        }
        assert_eq!(
            seal_hub(&state, CUT, std::slice::from_ref(&a)).unwrap_err()["error"],
            "cut_container_incomplete"
        );
        assert_eq!(
            seal_hub(&state, CUT, &[a.clone(), stale.clone()]).unwrap_err()["error"],
            "cut_end_mismatch"
        );
        assert!(store(&state).session_cut(CUT).unwrap().is_none());
        assert!(store(&state)
            .session_reserving_cuts(SESSION)
            .unwrap()
            .is_empty());
        assert!(state.session_lane_for(SESSION).try_lock().is_ok());
    }
    assert!(state
        .hub_cuts
        .transfer_starts
        .lock()
        .contains_key(&key(CUT, &a)));
}

#[test]
fn idle_released_source_uses_local_cloud_offset_and_rechecks_it_at_seal() {
    let (dir, state) = fixture();
    let kf = state.keystore.as_ref().unwrap();
    kf.enroll_for_test();
    kf.mark_cloud_account([0xaa; 16]).unwrap();
    let item = records(&state, SESSION, A);
    let sql = db(&dir);
    put_lease(&sql, SESSION, "inactive");
    let record_coverage = |seq| {
        let journal = crate::FoldRecoveryJournal {
            confirmed_last_seq: seq,
            idle_release_term: Some(1),
            ..Default::default()
        };
        store(&state)
            .put_writer_fold_recovery_journal(SESSION, &serde_json::to_vec(&journal).unwrap())
            .unwrap();
    };
    record_coverage(1);
    assert_eq!(
        send(&state, A, &hint(CUT, &item, 6)).unwrap_err()["error"],
        REFUSED
    );
    registered(&state, CUT, &item, 3);
    record_coverage(2);
    let next = [3; 16];
    registered(&state, next, &item, 6);
    record_coverage(1);
    seal_hub(&state, next, std::slice::from_ref(&item)).unwrap();
    seal_hub(&state, CUT, std::slice::from_ref(&item)).unwrap();
    assert_eq!(floor(&state, next, &item), 0);
    assert_eq!(floor(&state, CUT, &item), 3);
}

fn accepted_import_row(state: &EngramState, db: &Connection, phase: &str) -> Id {
    let id = [17; 16];
    store(state)
        .start_hub_takeover(
            id,
            &engram_store::HubTakeoverRequest {
                author: [54; 16],
                manifest_sha256: [99; 32],
                sealed_key: vec![3; 81],
            },
            [55; 16],
        )
        .unwrap();
    db.execute(
        "UPDATE session_staged_takeover_jobs SET phase=?2 WHERE cut_id=?1",
        params![id, phase],
    )
    .unwrap();
    db.execute(
        "INSERT INTO session_hub_receiver_fences VALUES(?1,?2)",
        params![id, SESSION],
    )
    .unwrap();
    db.execute(
        "INSERT INTO session_hub_receiver_reservations VALUES(?1,?2)",
        params![id, SESSION],
    )
    .unwrap();
    id
}

#[test]
fn receiver_fences_latches_compaction_and_full_reservations_are_ineligible() {
    let (dir, state) = fixture();
    let item = records(&state, SESSION, A);
    let sql = db(&dir);
    let receiver = accepted_import_row(&state, &sql, "importing");
    assert_eq!(
        send(&state, A, &hint(CUT, &item, 3)).unwrap_err()["error"],
        REFUSED
    );
    sql.execute(
        "UPDATE session_staged_takeover_jobs SET phase='taken' WHERE cut_id=?1",
        [receiver],
    )
    .unwrap();
    assert_eq!(
        send(&state, A, &hint(CUT, &item, 3)).unwrap_err()["error"],
        REFUSED
    );
    sql.execute(
        "UPDATE session_staged_takeover_jobs SET phase='accepted' WHERE cut_id=?1",
        [receiver],
    )
    .unwrap();
    sql.execute(
        "INSERT INTO session_accepted_hub_imports VALUES(?1,?2)",
        params![SESSION, receiver],
    )
    .unwrap();
    registered(&state, CUT, &item, 3);
    assert_eq!(
        send(&state, A, &hint(receiver, &item, 3)).unwrap_err()["error"],
        REFUSED
    );

    let plan = json!({"Plan":{"kind":"compaction", "covered_through":0, "last_seq":3, "retention_floor":1,
        "lease_term":1, "account_generation":1, "token_seq":1, "token_header_hash":vec![0u8;32],
        "signed_token_header":[], "objects":[], "memberships":[]}});
    sql.execute(
        "INSERT INTO writer_fold_state(session_ref,pending_fold) VALUES(?1,?2)",
        params![SESSION, serde_json::to_vec(&plan).unwrap()],
    )
    .unwrap();
    assert_eq!(
        send(&state, A, &hint(CUT, &item, 3)).unwrap_err()["error"],
        REFUSED
    );
    sql.execute(
        "DELETE FROM writer_fold_state WHERE session_ref=?1",
        [SESSION],
    )
    .unwrap();
    sql.execute(
        "INSERT INTO session_handed_off(session_ref,cut_id) VALUES(?1,?2)",
        params![SESSION, receiver],
    )
    .unwrap();
    assert_eq!(
        send(&state, A, &hint(CUT, &item, 3)).unwrap_err()["error"],
        REFUSED
    );
    sql.execute(
        "DELETE FROM session_handed_off WHERE session_ref=?1",
        [SESSION],
    )
    .unwrap();
    sql.execute(
        "DELETE FROM session_hub_receiver_reservations WHERE session_ref=?1",
        [SESSION],
    )
    .unwrap();
    for n in 32..48 {
        seal_hub(&state, [n; 16], std::slice::from_ref(&item)).unwrap();
    }
    assert_eq!(
        store(&state).session_reserving_cuts(SESSION).unwrap().len(),
        16
    );
    assert_eq!(
        send(&state, A, &hint(CUT, &item, 3)).unwrap_err()["error"],
        REFUSED
    );
}

#[test]
fn loss_below_start_refuses_but_a_missing_prefix_payload_without_loss_is_skipped() {
    let (dir, state) = fixture();
    let item = records(&state, SESSION, A);
    registered(&state, CUT, &item, 3);
    let sql = db(&dir);
    sql.execute(
        "INSERT INTO session_lost_prefixes(session_ref,stream,lost_through) VALUES(?1,?2,1)",
        params![SESSION, A],
    )
    .unwrap();
    assert_eq!(
        send(&state, A, &hint([3; 16], &item, 3)).unwrap_err()["error"],
        REFUSED
    );
    assert_eq!(
        seal_hub(&state, CUT, std::slice::from_ref(&item)).unwrap_err()["error"],
        "cut_history_lost"
    );
    sql.execute("DELETE FROM session_lost_prefixes", [])
        .unwrap();
    sql.execute(
        &format!(
            "DELETE FROM {records} WHERE session_ref=?1 AND seq=1",
            records = engram_store::test_history_tables().records
        ),
        [SESSION],
    )
    .unwrap();
    assert_eq!(
        seal_hub(&state, CUT, std::slice::from_ref(&item)).unwrap_err()["error"],
        "cut_range_not_local"
    );
    registered(&state, CUT, &item, 3);
    seal_hub(&state, CUT, std::slice::from_ref(&item)).unwrap();
    assert_eq!(floor(&state, CUT, &item), 3);
}

#[test]
fn missing_selected_payload_needs_owned_fold_coverage_strictly_below_watermark() {
    use engram_store::HubFrameRange;
    for (enrolled, retention_floor, accepted, eligible) in [
        (false, 3, false, false),
        (true, 2, false, false),
        (true, 3, true, false),
        (true, 3, false, true),
    ] {
        let (dir, state) = fixture();
        let sql = db(&dir);
        let item = records(&state, SESSION, A);
        if enrolled {
            let kf = state.keystore.as_ref().unwrap();
            kf.enroll_for_test();
            kf.mark_cloud_account([0xaa; 16]).unwrap();
        }
        put_lease(&sql, SESSION, "inactive");
        if accepted {
            let import = accepted_import_row(&state, &sql, "accepted");
            sql.execute(
                "INSERT INTO session_accepted_hub_imports VALUES(?1,?2)",
                params![SESSION, import],
            )
            .unwrap();
        }
        let journal = crate::FoldRecoveryJournal {
            confirmed_last_seq: 2,
            ..Default::default()
        };
        store(&state)
            .put_writer_fold_recovery_journal(SESSION, &serde_json::to_vec(&journal).unwrap())
            .unwrap();
        sql.execute(
            "INSERT INTO writer_fold_watermarks VALUES(?1,2,?2,1,zeroblob(32))",
            params![SESSION, retention_floor],
        )
        .unwrap();
        sql.execute(
            &format!(
                "DELETE FROM {records} WHERE session_ref=?1 AND seq=2",
                records = engram_store::test_history_tables().records
            ),
            [SESSION],
        )
        .unwrap();
        registered(&state, CUT, &item, 3);
        let reply = seal_hub(&state, CUT, std::slice::from_ref(&item));
        if eligible {
            reply.unwrap();
            let saved = store(&state).session_cut(CUT).unwrap().unwrap();
            let range = store(&state)
                .verify_hub_source_range(&saved, &item)
                .unwrap()
                .unwrap();
            assert_eq!(range.floor, 3);
            let payload = store(&state)
                .read_hub_source_frame(
                    SESSION,
                    A,
                    HubFrameRange {
                        cut_id: saved.cut_id,
                        floor: range.floor,
                        chaining: range.chaining,
                        tail: &range.tail,
                        records: &range.records,
                    },
                    3..9,
                    |missing| {
                        assert_eq!(missing, [2]);
                        let frame =
                            engram_core::session_index::encode_record_frame(A, 3, b"one").unwrap();
                        Ok([(2, frame)].into())
                    },
                )
                .unwrap();
            assert_eq!(payload, b"onetwo");
        } else {
            assert_eq!(
                reply.unwrap_err()["error"],
                "cut_range_not_local",
                "enrolled={enrolled}, watermark={retention_floor}, accepted={accepted}"
            );
            assert!(store(&state).session_cut(CUT).unwrap().is_none());
        }
    }
}
