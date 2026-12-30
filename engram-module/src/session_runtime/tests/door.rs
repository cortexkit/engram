use crate::test_support::*;
use crate::*;

#[test]
fn session_status_keeps_local_rows_during_vault_outage_but_cloud_archives_need_keys() {
    let _kdf_slot = kdf();
    let (path, state, _) = enrolled_local_state();
    let session = [0xAB; 16];
    activate_session_lease(&state, session);
    state.keystore.as_ref().unwrap().simulate_vault_outage();

    let local = state.session_status(&json!({})).unwrap();
    assert_eq!(local["sessions"][0]["sessionRef"], hex16(&session));
    let cloud = state
        .session_status(&json!({"includeCloudArchives": true}))
        .unwrap_err();
    assert_eq!(cloud.0, "keys_unavailable", "{cloud:?}");
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn receipt_ancestry_stops_only_at_authenticated_predecessor() {
    use engram_core::cloud::token::{AncestryHeader, TokenBody, TokenHints, TOKEN_FMT};

    let ks = session::state::tests::keystore();
    let key = ed25519_dalek::SigningKey::from_bytes(&ks.device_seed);
    let id = [1; 16];
    let anchor = [2; 32];
    let target = cloud::CloudTarget::new("http://127.0.0.1:1".into(), String::new(), None);
    let sign = |token_seq, session_ref, predecessor, token_digest| {
        AncestryHeader::sign(
            TokenBody {
                fmt: TOKEN_FMT,
                account_id: ks.account_id,
                session_ref,
                term: 1,
                account_generation: 1,
                holder: ks.device_pseudonym,
                token_seq,
                predecessor_token_hash: [0; 32],
                control_head: ks.control_head,
                lineage_id: session_ref,
                last_seq: 0,
                fence_epoch: 1,
                folded_commit: None,
                tails: Vec::new(),
                hints: TokenHints {
                    segment_id: id,
                    end_offset: 0,
                    end_hash: [0; 32],
                },
            }
            .header_body_with_predecessor_hash(predecessor)
            .unwrap(),
            token_digest,
            None,
            &key,
        )
        .unwrap()
    };
    for (case, expected) in [
        ("valid", None),
        (
            "tampered",
            Some("invalid ancestry signature or session binding"),
        ),
        (
            "foreign",
            Some("invalid ancestry signature or session binding"),
        ),
        ("sequence", Some("signed header sequence is discontinuous")),
        ("token", Some("signed header disagrees with current token")),
        (
            "unrelated anchor",
            Some("session status has no cumulative archive index"),
        ),
    ] {
        let mut middle = sign(
            if case == "sequence" { 1 } else { 2 },
            if case == "foreign" { [3; 16] } else { id },
            anchor,
            [4; 32],
        );
        if case == "tampered" {
            middle.sig[0] ^= 1;
        }
        let head = sign(3, id, middle.hash().unwrap(), [5; 32]);
        let status = json!({
            "tokenSeq": 3,
            "currentHeaderHash": hex32(&head.hash().unwrap()),
            "currentBlobB3": hex32(&if case == "token" { [6; 32] } else { head.token_blob_b3 }),
            "headerInterval": [
                hex_bytes(&middle.canonical_bytes().unwrap()),
                hex_bytes(&head.canonical_bytes().unwrap()),
            ],
        });
        let result = verified_session_head_header(
            &target,
            &ks,
            id,
            &status,
            Some((
                1,
                if case == "unrelated anchor" {
                    [7; 32]
                } else {
                    anchor
                },
            )),
            None,
            ObjectReadCaller::WriterAncestry,
        );
        match expected {
            None => assert_eq!(result.unwrap(), Some(head), "{case}"),
            Some(error) => assert_eq!(result.unwrap_err().into_message(), error, "{case}"),
        }
    }
}

#[test]
fn fold_staging_archives_prior_interval() {
    let _kdf_slot = crate::test_support::kdf();
    use engram_core::cloud::token::{AncestryHeader, FoldMarker, TokenBody, TokenHints, TOKEN_FMT};
    use engram_core::envelope::{Encoding, ObjectContext};
    let key = ed25519_dalek::SigningKey::from_bytes(&[9; 32]);
    let body = TokenBody {
        fmt: TOKEN_FMT,
        account_id: [1; 16],
        session_ref: [2; 16],
        term: 1,
        account_generation: 1,
        holder: [3; 16],
        token_seq: 1,
        predecessor_token_hash: [0; 32],
        control_head: [4; 32],
        lineage_id: [2; 16],
        last_seq: 1,
        fence_epoch: 1,
        folded_commit: None,
        tails: Vec::new(),
        hints: TokenHints {
            segment_id: [5; 16],
            end_offset: 1,
            end_hash: [6; 32],
        },
    };
    let previous_headers: Vec<Vec<u8>> = [0u64, 1]
        .into_iter()
        .map(|token_seq| {
            AncestryHeader::sign(
                TokenBody {
                    token_seq,
                    ..body.clone()
                }
                .header_body_with_predecessor_hash([0; 32])
                .unwrap(),
                [token_seq as u8; 32],
                None,
                &key,
            )
            .unwrap()
            .canonical_bytes()
            .unwrap()
        })
        .collect();
    let archive = engram_core::cloud::token::encode_header_archive(&previous_headers);
    let (upload, first_ref) =
        prepare_header_archive_upload([1; 16], [2; 16], 1, [3; 32], [2; 16], 2, &archive).unwrap();
    let opened = engram_core::envelope::open(
        &[3; 32],
        &ObjectContext {
            account_id: [1; 16],
            keyset_id: [2; 16],
            object_id: upload.object_id,
            object_type: session::state::SESSION_ARCHIVE_OBJECT_TYPE,
            key_epoch: 1,
            encoding: Encoding::Raw,
        },
        &upload.bytes,
    )
    .unwrap();
    assert_eq!(
        engram_core::cloud::token::decode_header_archive(&opened).unwrap(),
        previous_headers
    );

    let (_, second_ref) = prepare_header_archive_upload(
        [1; 16],
        [2; 16],
        1,
        [3; 32],
        [2; 16],
        3,
        &engram_core::cloud::token::encode_header_archive(&[previous_headers[0].clone()]),
    )
    .unwrap();
    let mut cumulative_index = vec![first_ref.clone(), second_ref];
    cumulative_index.sort_by_key(|reference| reference.object_id);
    let marker = FoldMarker::new(first_ref.clone(), cumulative_index.clone()).unwrap();
    assert_eq!(marker.cumulative_index.len(), 2);

    let token = session::writer::build_fold_token_v3(
        &session::writer::TokenBuildContext {
            account_id: [1; 16],
            keyset_id: [2; 16],
            key_epoch: 1,
            bmk: [3; 32],
            predecessor_header_hash: [0; 32],
        },
        body,
        &key,
        Some(&marker),
    )
    .unwrap();
    assert_ne!(token.ancestry_header.fold_b3, [0; 32]);
}

#[test]
fn long_takeover_verification_reacquires_without_reverifying_real_worker() {
    long_takeover(false);
}

#[test]
fn long_takeover_import_reacquires_before_writing_a_missing_record_real_worker() {
    long_takeover(true);
}

fn long_takeover(import: bool) {
    use session::lease_driver::{CloudLeaseTransport, LeaseDriver, LeaseTransport};
    struct ResetClock;
    impl Drop for ResetClock {
        fn drop(&mut self) {
            cloud::SESSION_TEST_NOW_MS.with(|clock| clock.set(None));
            TAKEOVER_VERIFY_BEFORE_IMPORT.with(|hook| hook.borrow_mut().take());
            TAKEOVER_VERIFY_BEFORE_RECORD.with(|hook| hook.borrow_mut().take());
            TAKEOVER_VERIFY_BEFORE_ACTIVATE.with(|hook| hook.borrow_mut().take());
            TAKEOVER_VERIFY_WRITE_AUTHORITY.with(|hook| hook.borrow_mut().take());
        }
    }
    let _reset = ResetClock;
    let _kdf_slot = crate::test_support::kdf();
    let _serial = SESSION_FIX_TESTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let id = *b"long-verify!!!!!";
    let Some((_worker, path, state, target, _params)) = session_fix_worker(id) else {
        return;
    };
    let proxy =
        engram_worker_harness::proxy::RecordingProxy::start(target.base_url.clone()).unwrap();
    let target = cloud::CloudTarget::new(proxy.url(), target.jwt.clone(), None);
    session_fix_acquire(&state, &target, id);
    session_fix_pub(&state, id, engram_store::LeasePubOk::Ok);
    let ks = state.enrollment().unwrap();
    let store = state.store.as_ref().unwrap();
    door_admit(&state, id, 0, b"aa").unwrap();
    door_admit(&state, id, 2, b"bb").unwrap();
    state.drive_session_writer(&target, &ks, id, true).unwrap();
    let confirmed = store.session_protected_union(id).unwrap().unwrap();
    if import {
        let db = rusqlite::Connection::open(path.join("store.db")).unwrap();
        // Leave the cloud with one more record than this computer so the
        // verifier must take its import path, including a real WAL append.
        db.execute(
            &format!(
                "DELETE FROM {records} WHERE session_ref=?1 AND seq=2",
                records = engram_store::test_history_tables().records
            ),
            [id],
        )
        .unwrap();
        db.execute(
            &format!(
                "DELETE FROM {index} WHERE session_ref=?1 AND seq=2",
                index = engram_store::test_history_tables().index
            ),
            [id],
        )
        .unwrap();
        db.execute(
            &format!(
                "UPDATE {offsets} SET end_offset=2 WHERE session_ref=?1",
                offsets = engram_store::test_history_tables().offsets
            ),
            [id],
        )
        .unwrap();
        db.execute(
            "UPDATE writer_upload_watermarks SET uploaded_through=1 WHERE session_ref=?1",
            [id],
        )
        .unwrap();
    }
    store
        .put_session_protected_union(id, [0xee; 16], confirmed.token_seq + 1, &[[0xee; 16]])
        .unwrap();
    let transport = || CloudLeaseTransport {
        target: target.clone(),
        account_id: ks.account_id,
        session_ref: id,
        holder: ks.device_pseudonym,
    };
    LeaseDriver::load(store, id, transport())
        .unwrap()
        .release()
        .unwrap();
    let now = session_wall_now_ms();
    cloud::SESSION_TEST_NOW_MS.with(|clock| clock.set(Some(now)));
    let old = LeaseDriver::load(store, id, transport())
        .unwrap()
        .acquire(false)
        .unwrap();
    let elapsed = 60_000 * 6;
    let runtime = target.session_runtime(ks.account_id).unwrap();
    proxy.take_requests();
    let calls = std::rc::Rc::new(std::cell::Cell::new(0));
    let observed = calls.clone();
    TAKEOVER_VERIFY_BEFORE_IMPORT.with(|hook| {
        *hook.borrow_mut() = Some(Box::new(move || {
            assert_eq!(observed.get(), 0, "verification must not restart");
            observed.set(observed.get() + 1);
            cloud::SESSION_TEST_NOW_MS.with(|clock| clock.set(Some(now + elapsed)));
            runtime.lock().unwrap().expire_for_test();
        }));
    });
    let records = std::rc::Rc::new(std::cell::Cell::new(0));
    let observed = records.clone();
    let refreshed_for_missing = std::rc::Rc::new(std::cell::Cell::new(false));
    let runtime = target.session_runtime(ks.account_id).unwrap();
    TAKEOVER_VERIFY_BEFORE_RECORD.with(|hook| {
        *hook.borrow_mut() = Some(Box::new(move || {
            observed.set(observed.get() + 1);
            if observed.get() == 2 {
                cloud::SESSION_TEST_NOW_MS.with(|clock| clock.set(Some(now + elapsed * 2)));
                runtime.lock().unwrap().expire_for_test();
            }
        }));
    });
    let runtime = target.session_runtime(ks.account_id).unwrap();
    TAKEOVER_VERIFY_BEFORE_ACTIVATE.with(|hook| {
        *hook.borrow_mut() = Some(Box::new(move || {
            cloud::SESSION_TEST_NOW_MS.with(|clock| clock.set(Some(now + elapsed * 3)));
            runtime.lock().unwrap().expire_for_test();
        }));
    });
    let audit_store = store.enrollment_scope().unwrap();
    let audit_target = target.clone();
    let account = ks.account_id;
    let holder = ks.device_pseudonym;
    let checks = std::rc::Rc::new(std::cell::Cell::new(0));
    let observed = checks.clone();
    let compare_records = records.clone();
    let refreshed = refreshed_for_missing.clone();
    TAKEOVER_VERIFY_WRITE_AUTHORITY.with(|hook| {
        *hook.borrow_mut() = Some(Box::new(move || {
            let status = audit_target.session_status(account, id).unwrap();
            assert!(
                status["expiryDoMs"].as_u64().unwrap() > status["nowDoMs"].as_u64().unwrap(),
                "import write under lapsed lease: {status}"
            );
            assert_eq!(status["holder"], hex16(&holder));
            assert_eq!(
                status["term"].as_u64(),
                audit_store
                    .get_lease_state(id)
                    .unwrap()
                    .unwrap()
                    .classification_term
            );
            if import
                && compare_records.get() == 2
                && audit_store.read_held_session_wal(id, 2).unwrap().is_none()
            {
                refreshed.set(true);
            }
            observed.set(observed.get() + 1);
        }));
    });
    let started = std::time::Instant::now();
    state.complete_takeover_verify(&target, &ks, id).unwrap();
    let requests = proxy.take_requests();
    let object_gets = requests
        .iter()
        .filter(|r| r.method == "GET" && r.path.starts_with("/o/"))
        .count();
    let token_path = format!("/o/{}", hex16(&confirmed.token_object_id));
    let token_gets = requests
        .iter()
        .filter(|r| r.method == "GET" && r.path == token_path)
        .count();
    // Takeover re-verifies the token on read even when the cache supplies
    // the wire bytes from this computer's confirmed compare-and-swap.
    assert!(token_gets <= 1, "reacquisition downloaded the token again");
    let acquisitions: Vec<_> = requests
        .iter()
        .filter_map(|r| r.json_body.as_ref())
        .filter(|b| b["operation"] == "v3.device_lease")
        .collect();
    // Only the import path also reacquires immediately before the second
    // record write. The full match has no per-record writes to fence.
    let expected_acquisitions = if import { 3 } else { 2 };
    assert_eq!(acquisitions.len(), expected_acquisitions);
    assert!(!requests
        .iter()
        .filter_map(|r| r.json_body.as_ref())
        .any(|b| b["operation"] == "v3.container_take"));
    eprintln!(
            "long takeover: clock_advance_ms={} wall_ms={} object_gets={object_gets} verification_walks={} records={} authority_checks={} acquisitions={}",
            elapsed * 3, started.elapsed().as_millis(), calls.get(), records.get(), checks.get(), acquisitions.len()
        );
    let row = store.get_lease_state(id).unwrap().unwrap();
    assert_eq!(row.state, engram_store::LeaseState::Active);
    assert_eq!(
        row.classification_term,
        Some(old.term + expected_acquisitions as u64)
    );
    assert_eq!(
        calls.get(),
        1,
        "verified history must not be replayed after reacquisition"
    );
    let read = transport().signed_read(id).unwrap();
    assert_eq!(read.term, old.term + expected_acquisitions as u64);
    assert!(read.unexpired);
    assert!(read.expiry_do_ms > now + elapsed * 3);
    if import {
        assert!(records.get() >= 2);
        assert!(
            refreshed_for_missing.get(),
            "missing record was written before refreshing its lease"
        );
        assert!(checks.get() >= records.get() + 3);
        assert_eq!(store.session_wal_watermark(id).unwrap(), 2);
        let imported =
            session::records::decode(&store.read_session_wal(id, 2, 2).unwrap()).unwrap();
        assert_eq!(imported[0].bytes, b"bb");
    } else {
        assert_eq!(records.get(), 0);
        assert_eq!(checks.get(), 1);
    }
    assert_eq!(store.session_protected_union(id).unwrap(), Some(confirmed));
    assert_eq!(
        door_admit(&state, id, 4, b"cc").unwrap()["durableOffset"],
        6
    );
    TAKEOVER_VERIFY_WRITE_AUTHORITY.with(|hook| hook.borrow_mut().take());
    close_state_and_remove_dir(state, &path);
}
