use super::*;
use engram_core::cut::CutItem;
use engram_store::{HubFrameRange, HubImportItem, HubManifestInstall, HubTakeoverRequest};
use sha2::{Digest, Sha256};

const BOXES: ([u8; 16], [u8; 16]) = ([1; 16], [4; 16]);

fn item(id: [u8; 16], stream: &str, data: &[u8]) -> CutItem {
    CutItem {
        session_ref: id,
        stream: stream.into(),
        end_offset: data.len() as u64,
        digest: Sha256::digest(data).into(),
    }
}

fn offset(state: &EngramState, id: [u8; 16], stream: &str) -> serde_json::Value {
    session_door::execute(
        state,
        stream,
        "session.offsets",
        &json!({"sessionRef":hex16(&id)}),
    )
    .unwrap()
}

/// Seal through the participant and cut doors, then feed the verified source
/// ranges to the unchanged import path. The local Worker is used for backup,
/// not as a substitute for the hub's authenticated object transport.
fn seal_and_accept(
    source: &EngramState,
    receiver: &EngramState,
    cut: [u8; 16],
    items: &[CutItem],
    start: u64,
    allowed: bool,
) {
    let chat = items.iter().find(|item| item.stream == A).unwrap();
    let registration = session_door::execute(
        source,
        A,
        "session.transfer_start",
        &json!({
            "cutId":hex16(&cut),"sessionRef":hex16(&chat.session_ref),"start":start,"end":chat.end_offset,"digest":hex_bytes(&chat.digest),
        }),
    );
    if allowed {
        assert_eq!(registration, Ok(json!({"registered":true})));
    } else {
        assert_eq!(registration.unwrap_err()["error"], "transfer_start_refused");
    }
    let mut request = cut_ops::view(BOXES.0, items);
    request["cutId"] = json!(hex16(&cut));
    request["receiver"] = json!(hex16(&BOXES.1));
    cut_ops::execute_with_identity(source, "reserved:entorhinal", "cut.seal", &request, || {
        Ok(BOXES.0)
    })
    .unwrap();
    let source_store = source.store.as_ref().unwrap();
    let row = source_store.session_cut(cut).unwrap().unwrap();
    let ranges: Vec<_> = items
        .iter()
        .map(|item| {
            source_store
                .verify_hub_source_range(&row, item)
                .unwrap()
                .unwrap()
        })
        .collect();
    let manifest: Vec<_> = items
        .iter()
        .zip(&ranges)
        .enumerate()
        .map(|(index, (item, range))| HubImportItem {
            index,
            session_ref: item.session_ref,
            stream: &item.stream,
            end_offset: item.end_offset,
            digest: item.digest,
            floor: range.floor,
            chaining: range.chaining,
            tail: &range.tail,
            records: &range.records,
            seq_head: range.seq_head,
        })
        .collect();
    assert_eq!(manifest[0].floor, if allowed { start } else { 0 });
    let receiver_store = receiver.store.as_ref().unwrap();
    receiver_store
        .start_hub_takeover(
            cut,
            &HubTakeoverRequest {
                author: BOXES.0,
                manifest_sha256: [2; 32],
                sealed_key: vec![3; 81],
            },
            BOXES.1,
        )
        .unwrap();
    assert_eq!(
        receiver_store
            .install_hub_manifest(cut, &manifest, HUB_MANIFEST_FILE)
            .unwrap(),
        HubManifestInstall::Ready
    );
    for (index, item) in manifest.iter().enumerate() {
        let payload = source_store
            .read_hub_source_frame(
                item.session_ref,
                item.stream,
                HubFrameRange {
                    cut_id: cut,
                    floor: item.floor,
                    chaining: item.chaining,
                    tail: item.tail,
                    records: item.records,
                },
                item.floor..item.end_offset,
                |_| panic!("fixture payloads must be local"),
            )
            .unwrap();
        let object = if index == 0 {
            HUB_STREAM_FILE
        } else {
            "01010101010101010101010101010101.02020202020202020202020202020202.stream-1-of-this-cut__"
        };
        assert!(receiver_store
            .import_hub_takeover_stream(cut, item, object, 1024, || Ok(std::io::Cursor::new(
                payload.as_slice()
            )))
            .unwrap());
    }
    cut_ops::execute(
        receiver,
        "reserved:entorhinal",
        "cut.accept",
        &json!({"cutId":hex16(&cut)}),
    )
    .unwrap();
}

#[test]
fn transfer_start_backup_with_cloud_coverage() {
    // This exercises an explicit writer pass, not successful scheduling. For
    // the covered cut, three scheduler passes left the lease Active but
    // reported an upload error with cloudOffset 0 and durableOffset 14.
    backup_with_cloud_copy(true);
}

#[test]
fn transfer_start_backup_whole_range_when_cloud_coverage_is_insufficient() {
    backup_with_cloud_copy(false);
}

fn backup_with_cloud_copy(enough: bool) {
    let _kdf = kdf();
    let _serial = SESSION_FIX_TESTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let id = [if enough { 0x9e } else { 0x9f }; 16];
    let (worker, source_path, mut source, target, params) =
        held_fixture(3, id).expect("isolated Worker required");
    source.hub_cuts.transfer_starts.enabled_for_test = true;
    let receiver_keys = fold_scale_worker::second_device(&worker, &source);
    let source_keys = source.enrollment().unwrap();
    let (path, receiver) = ceremony_test_state();
    install_enrollment(&receiver, &receiver_keys);
    // Targets cache device credentials. Keep the receiver's credentials
    // separate, as they would be in a separate daemon process.
    let receiver_target = cloud::CloudTarget::new(
        worker.base_url(),
        params["accountJwt"].as_str().unwrap().into(),
        None,
    );
    session_fix_acquire(&source, &target, id);
    session_fix_pub(&source, id, engram_store::LeasePubOk::Ok);
    admit(&source, id, A, 0, b"prefix").unwrap();
    source
        .drive_session_writer(&target, &source_keys, id, false)
        .unwrap();
    let (start, bytes) = if enough {
        (6, b"prefixsnapshot".as_slice())
    } else {
        admit(&source, id, A, 6, b"extra").unwrap();
        (11, b"prefixextrasnapshot".as_slice())
    };
    admit(&source, id, A, start, b"snapshot").unwrap();
    assert_eq!(offset(&source, id, A)["cloudOffset"], 6);
    release(&source, &target, id);
    let status = target.session_status(source_keys.account_id, id).unwrap();
    assert_eq!(
        status["unexpired"], false,
        "source lease still held: {status}"
    );
    let item = item(id, A, bytes);
    seal_and_accept(
        &source,
        &receiver,
        [0xa1; 16],
        std::slice::from_ref(&item),
        start,
        enough,
    );
    let store = receiver.store.as_ref().unwrap();
    receiver_target.ensure_worker_token(&receiver_keys).unwrap();
    let mut scheduler = SessionWriterScheduler::default();
    for pass in 1..=3 {
        receiver.session_writer_scheduler_tick(&receiver_target, &mut scheduler);
        let offsets = offset(&receiver, id, A);
        let state = store.get_lease_state(id).unwrap().map(|row| row.state);
        let health = receiver.session_progress_health.lock().unwrap();
        eprintln!("pass {pass}: lease={state:?}, offsets={offsets}, previous_lease_wait={}, held_elsewhere={}, upload_error={}",
            health.previous_lease_waits.contains(&id), health.held_elsewhere.contains(&id), health.upload_errors.contains_key(&id));
        drop(health);
        if offsets["cloudOffset"] == item.end_offset {
            break;
        }
    }
    if offset(&receiver, id, A)["cloudOffset"] != item.end_offset {
        let admission =
            session_door::require_writable_lease(&receiver, id, Some(receiver_target.clone()));
        let state = store.get_lease_state(id).unwrap().map(|row| row.state);
        if state == Some(LeaseState::TakeoverVerify) {
            receiver
                .complete_takeover_verify(&receiver_target, &receiver_keys, id)
                .expect("receiver must verify the cloud head before uploading");
        } else {
            assert_eq!(
                state,
                Some(LeaseState::Active),
                "receiver did not bind and verify after accept: {admission:?}"
            );
        }
        receiver
            .drive_session_writer(&receiver_target, &receiver_keys, id, false)
            .expect("verified receiver must upload its retained history");
    }
    assert_eq!(offset(&receiver, id, A)["cloudOffset"], item.end_offset);
    admit(&receiver, id, A, item.end_offset, b"!").unwrap();
    receiver
        .drive_session_writer(&receiver_target, &receiver_keys, id, false)
        .unwrap();
    assert_eq!(offset(&receiver, id, A)["cloudOffset"], item.end_offset + 1);
    if enough {
        release(&receiver, &receiver_target, id);
        let (onward_path, onward) = ceremony_test_state();
        install_enrollment(&onward, &source_keys);
        goes_on_for(&onward, receiver_keys.device_pseudonym);
        let _ = session_door::require_writable_lease(&onward, id, Some(target.clone()));
        admit(&onward, id, A, item.end_offset + 1, b"?").unwrap();
        close_state_and_remove_dir(onward, &onward_path);
    }
    close_state_and_remove_dir(receiver, &path);
    close_state_and_remove_dir(source, &source_path);
}

fn backup_after_shortened_first_copy(plane: u64) {
    let _kdf = kdf();
    let _serial = SESSION_FIX_TESTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let id = [0xa6; 16];
    let (worker, account_path, account, target, _) =
        held_fixture(plane, id).expect("isolated Worker required");
    let keys = fold_scale_worker::second_device(&worker, &account);
    let (source_path, mut source) = ceremony_test_state();
    source.hub_cuts.transfer_starts.enabled_for_test = true;
    admit(&source, id, A, 0, b"prefix").unwrap();
    admit(&source, id, B, 0, b"notes").unwrap();
    admit(&source, id, A, 6, b"snap").unwrap();
    admit(&source, id, B, 5, b"other").unwrap();
    admit(&source, id, A, 10, b"shot").unwrap();
    let (path, receiver) = ceremony_test_state();
    install_enrollment(&receiver, &keys);
    let items = [item(id, A, b"prefixsnapshot"), item(id, B, b"notesother")];
    seal_and_accept(&source, &receiver, [0xa7; 16], &items, 6, true);
    target.ensure_worker_token(&keys).unwrap();
    let head =
        || read_current_session_token(&target, &keys, id, crate::ObjectReadCaller::Other).unwrap();
    assert!(head().is_none());
    receiver.session_writer_scheduler_tick(&target, &mut SessionWriterScheduler::default());
    let store = receiver.store.as_ref().unwrap();
    if plane < 3 {
        assert!(head().is_none());
        assert_eq!(offset(&receiver, id, A)["durableOffset"], 14);
        assert_eq!(store.session_wal_held_range(id).unwrap(), Some((2, 5)));
    } else {
        let token = head().unwrap().1;
        let commit = session::state::read_authenticated_commit(
            &target,
            &keys,
            token.body.folded_commit.as_ref().unwrap(),
            None,
            crate::ObjectReadCaller::Other,
        )
        .unwrap();
        let engram_core::commit::DecodedSessionCommit::V2(commit) = commit else {
            panic!("unsigned floor");
        };
        assert_eq!(
            (commit.body.streams[0].floor, commit.body.streams[0].end),
            (6, 14)
        );
        assert_eq!(commit.body.streams[1].floor, 0);
        let mut seqs = Vec::new();
        session::state::visit_records(
            &target,
            &keys,
            &token.body,
            None,
            crate::ObjectReadCaller::Other,
            |seq, _| {
                seqs.push(seq);
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(seqs, [2, 3, 4, 5]);
        assert_eq!(offset(&receiver, id, A)["cloudOffset"], 14);
        admit(&receiver, id, A, 14, b"!").unwrap();
        receiver
            .drive_session_writer(&target, &keys, id, false)
            .unwrap();
        assert_eq!(offset(&receiver, id, A)["cloudOffset"], 15);
        release(&receiver, &target, id);
        target
            .ensure_worker_token(&account.enrollment().unwrap())
            .unwrap();
        goes_on_for(&account, keys.device_pseudonym);
        let _ = session_door::require_writable_lease(&account, id, Some(target.clone()));
        admit(&account, id, A, 15, b"?").unwrap();
    }
    close_state_and_remove_dir(receiver, &path);
    close_state_and_remove_dir(source, &source_path);
    close_state_and_remove_dir(account, &account_path);
}

#[test]
fn transfer_start_backup_first_copy_signs_floor_and_keeps_interleaved_sequences() {
    backup_after_shortened_first_copy(3);
}

#[test]
fn transfer_start_backup_first_copy_waits_for_format_three() {
    backup_after_shortened_first_copy(2);
}

#[test]
fn transfer_start_backup_refuses_writes_if_cloud_head_is_below_an_offline_sources_start() {
    let _kdf = kdf();
    let _serial = SESSION_FIX_TESTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let id = [0xa8; 16];
    let (worker, account_path, account, target, _) =
        held_fixture(3, id).expect("isolated Worker required");
    let account_keys = account.enrollment().unwrap();
    target.ensure_worker_token(&account_keys).unwrap();
    session_fix_acquire(&account, &target, id);
    session_fix_pub(&account, id, engram_store::LeasePubOk::Ok);
    admit(&account, id, A, 0, b"prefix").unwrap();
    account
        .drive_session_writer(&target, &account_keys, id, false)
        .unwrap();
    release(&account, &target, id);

    let (source_path, mut source) = ceremony_test_state();
    source.hub_cuts.transfer_starts.enabled_for_test = true;
    admit(&source, id, A, 0, b"prefix").unwrap();
    admit(&source, id, A, 6, b"extra").unwrap();
    admit(&source, id, A, 11, b"snapshot").unwrap();
    let (path, receiver) = ceremony_test_state();
    let keys = fold_scale_worker::second_device(&worker, &account);
    install_enrollment(&receiver, &keys);
    seal_and_accept(
        &source,
        &receiver,
        [0xa9; 16],
        &[item(id, A, b"prefixextrasnapshot")],
        11,
        true,
    );
    let store = receiver.store.as_ref().unwrap();
    let snapshot = || {
        (
            store.session_stream_read_floor(id, A).unwrap(),
            store.session_stream_offsets(id).unwrap(),
            store.session_stream_digest(id, A, 19).unwrap(),
            store.session_wal_held_range(id).unwrap(),
        )
    };
    let before = snapshot();
    receiver.session_writer_scheduler_tick(&target, &mut SessionWriterScheduler::default());
    let failure = receiver
        .complete_takeover_verify(&target, &keys, id)
        .unwrap_err();
    assert_eq!(failure.0, "takeover_verification_failed");
    assert!(failure.1.contains("above the cloud head"), "{failure:?}");
    assert!(admit(&receiver, id, A, 19, b"!").is_err());
    assert_eq!(snapshot(), before);
    assert!(store.writer_uploaded_through(id).unwrap().is_none());
    close_state_and_remove_dir(receiver, &path);
    close_state_and_remove_dir(source, &source_path);
    close_state_and_remove_dir(account, &account_path);
}
