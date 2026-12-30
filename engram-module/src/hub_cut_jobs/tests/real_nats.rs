use async_nats::{jetstream::stream::Stream, Event, ServerError};
use base64::{engine::general_purpose::STANDARD, Engine};
use hpke::{aead::ChaCha20Poly1305, kdf::HkdfSha256, kem::X25519HkdfSha256, Deserializable, Kem};
use zeroize::Zeroizing;

use super::*;
use crate::hub_objects::tests::{
    nats::{create_ready_stream, cuts_config, message_count, object_messages, Federation},
    object, write, SENDER,
};

mod frozen_upload;

const B: &str = "reserved:b";

fn box_key(id: [u8; 16]) -> [u8; 32] {
    match id {
        RECEIVER => [8; 32],
        AUTHOR => [9; 32],
        _ => panic!("no key for this fixture box"),
    }
}

struct NatsAccess(NatsHubObjects);

#[async_trait::async_trait]
impl HubAccess for NatsAccess {
    async fn objects(&self) -> Result<&dyn HubObjects, HubError> {
        Ok(&self.0)
    }

    async fn receiver_key(&self, receiver: [u8; 16]) -> Result<[u8; 32], hub_keys::PeerKeyError> {
        Ok(x25519_dalek::x25519(
            box_key(receiver),
            x25519_dalek::X25519_BASEPOINT_BYTES,
        ))
    }
}

#[async_trait::async_trait]
impl TakeoverAccess for NatsAccess {
    async fn objects(&self) -> Result<&dyn HubObjects, HubError> {
        Ok(&self.0)
    }

    async fn open_key(
        &self,
        sealed: &hub_cut::SealedKey,
        identity: &CutIdentity,
    ) -> Result<Zeroizing<[u8; 32]>, hub_keys::KeyFailure> {
        // Stand in for the vault, but open the actual HPKE envelope in its
        // credential.open request rather than passing a shared content key.
        type KemSuite = X25519HkdfSha256;
        let request = sealed.credential_open_request(identity);
        let decode = |value| STANDARD.decode(value).unwrap();
        assert_eq!(request.credential_id, "kem:bus-seal:1");
        let secret =
            <KemSuite as Kem>::PrivateKey::from_bytes(&box_key(identity.receiver_box)).unwrap();
        let enc = <KemSuite as Kem>::EncappedKey::from_bytes(&decode(request.enc_b64)).unwrap();
        let mut opened = hpke::setup_receiver::<ChaCha20Poly1305, HkdfSha256, KemSuite>(
            &hpke::OpModeR::Base,
            &secret,
            &enc,
            &decode(request.info_b64),
        )
        .unwrap();
        let bytes = Zeroizing::new(
            opened
                .open(&decode(request.ciphertext_b64), &decode(request.aad_b64))
                .unwrap(),
        );
        Ok(Zeroizing::new(bytes.as_slice().try_into().unwrap()))
    }
}

async fn ready() -> (Federation, Stream) {
    let federation = Federation::launch().await;
    let stream = create_ready_stream(&federation, cuts_config()).await;
    (federation, stream)
}

async fn access(federation: &Federation, box_id: [u8; 16]) -> NatsAccess {
    NatsAccess(federation.hub(box_id).await)
}

fn command(state: &EngramState, box_id: [u8; 16], method: &str, params: &Value) -> Value {
    cut_ops::execute_with_identity(state, "reserved:entorhinal", method, params, || Ok(box_id))
        .unwrap()
}

fn admit_stream(state: &EngramState, stream: &str, bytes: &[u8]) -> CutItem {
    let mut offset = 0;
    for chunk in bytes.chunks(FRAME_PLAIN_LEN) {
        let admit = session_door::execute(state, stream, "session.admit", &json!({
            "sessionRef":crate::hex16(&SESSION), "fromOffset":offset, "bytes":crate::hex_bytes(chunk)
        })).unwrap();
        offset += chunk.len();
        assert_eq!(admit["durableOffset"], offset);
    }
    CutItem {
        session_ref: SESSION,
        stream: stream.into(),
        end_offset: offset as u64,
        digest: Sha256::digest(bytes).into(),
    }
}

fn three_frames(salt: usize) -> Vec<u8> {
    (0..2 * FRAME_PLAIN_LEN + 19)
        .map(|i| ((i + salt) % 251) as u8)
        .collect()
}

async fn release_and_assert_gone(
    store: &EngramStore,
    access: &NatsAccess,
    stream: &Stream,
    expected: &[ObjectRef],
) {
    let sorted = |mut names: Vec<String>| {
        names.sort();
        names
    };
    let names = |objects: &[ObjectRef]| sorted(objects.iter().map(ToString::to_string).collect());
    assert_eq!(names(&owed_objects(store)), names(expected));
    release_objects(store, access).await.unwrap();
    assert_eq!(store.hub_outstanding_delete_count().unwrap(), 0);
    for object in expected {
        assert_eq!(object_messages(stream, object).await, [0, 0]);
    }
}

fn offer(id: [u8; 16], status: &Value) -> Value {
    json!({
        "cutId":crate::hex16(&id), "author":crate::hex16(&AUTHOR),
        "manifestSha256":status["manifestSha256"], "sealedKey":status["sealedKey"],
    })
}

async fn take_over(state: &EngramState, dir: &std::path::Path, access: &NatsAccess, offer: &Value) {
    assert_eq!(
        command(state, RECEIVER, "cut.takeover", offer)["takeover"],
        "in_progress"
    );
    let store = state.store.as_ref().unwrap();
    takeover::tick(state, store, access, dir, |_| Ok(u64::MAX))
        .await
        .unwrap();
    let taken = command(state, RECEIVER, "cut.status", offer);
    assert_eq!(taken["takeover"]["state"], "taken", "{taken}");
}

#[tokio::test]
async fn three_frame_streams_round_trip_and_abort_and_release_empty_the_stream() {
    let (federation, stream) = ready().await;
    let source_access = access(&federation, AUTHOR).await;
    let receiver_access = access(&federation, RECEIVER).await;
    let (_source_dir, _, source) = setup();
    let (receiver_dir, _, receiver) = setup();
    let source_store = source.store.as_ref().unwrap();
    let receiver_store = receiver.store.as_ref().unwrap();
    let bytes = [three_frames(7), three_frames(91)];
    let items = [
        admit_stream(&source, A, &bytes[0]),
        admit_stream(&source, B, &bytes[1]),
    ];

    for (id, abort) in [([0xb0; 16], true), ([0xb1; 16], false)] {
        assert_eq!(seal(&source, id, &items).unwrap()["state"], "pending");
        Driver::default()
            .tick(source_store, &source_access)
            .await
            .unwrap();
        let status = source_status(source_store, id).unwrap();
        assert_eq!(status["state"], "sealed", "{status}");
        // What the receiver computes from the offer names what the sender wrote.
        let objects = sealed_objects(id, &status, 2);
        for object in &objects[..2] {
            assert_eq!(object_messages(&stream, object).await, [3, 1]);
            assert_eq!(
                receiver_access.0.info(object).await.unwrap().size as usize,
                2 * FRAME_WIRE_LEN + 19 + FRAME_WIRE_LEN - FRAME_PLAIN_LEN
            );
        }
        assert_eq!(object_messages(&stream, &objects[2]).await, [1, 1]);
        let lookup = json!({"cutId":crate::hex16(&id)});
        if abort {
            assert_eq!(
                command(&source, AUTHOR, "cut.abort", &lookup)["outcome"],
                "aborted"
            );
            release_and_assert_gone(source_store, &source_access, &stream, &objects).await;
            assert_eq!(message_count(&stream).await, 0);
            continue;
        }

        assert_eq!(
            command(&source, AUTHOR, "cut.handoff", &lookup)["state"],
            "released"
        );
        let offer = offer(id, &status);
        take_over(&receiver, &receiver_dir.0, &receiver_access, &offer).await;
        for (item, expected) in items.iter().zip(&bytes) {
            for (frame, expected) in expected.chunks(FRAME_PLAIN_LEN).enumerate() {
                let from = frame * FRAME_PLAIN_LEN;
                let read = read(&receiver, id, &item.stream, from, expected.len());
                assert_eq!(read["bytes"], crate::hex_bytes(expected));
                assert_eq!(read["digest"], crate::hex_bytes(&item.digest));
                assert_eq!(read["endOffset"], from + expected.len());
            }
        }
        command(&receiver, RECEIVER, "cut.accept", &lookup);
        assert_eq!(
            command(&receiver, RECEIVER, "cut.release", &lookup)["outcome"],
            "published"
        );
        release_and_assert_gone(receiver_store, &receiver_access, &stream, &objects).await;
        assert_eq!(message_count(&stream).await, 0);
        assert_eq!(
            command(&source, AUTHOR, "cut.release", &lookup)["outcome"],
            "published"
        );
        // The receiver was first. The source's releases succeed as well.
        release_and_assert_gone(source_store, &source_access, &stream, &objects).await;
    }
}

#[tokio::test]
async fn a_move_finishes_while_nothing_on_the_hub_answers_its_releases() {
    let mut federation = Federation::launch_without_responder(1024 * 1024).await;
    let stream = create_ready_stream(&federation, cuts_config()).await;
    let source_access = access(&federation, AUTHOR).await;
    let receiver_access = access(&federation, RECEIVER).await;
    let (_source_dir, source_descriptor, source) = setup();
    let (receiver_dir, _, receiver) = setup();
    let source_store = source.store.as_ref().unwrap();
    let receiver_store = receiver.store.as_ref().unwrap();
    let bytes = three_frames(7);
    let items = [admit_stream(&source, A, &bytes)];

    // An aborted move first: its files stay, and the next one still goes.
    let aborted = [0xb0; 16];
    let moved = [0xb1; 16];
    let mut objects = Vec::new();
    for id in [aborted, moved] {
        seal(&source, id, &items).unwrap();
        Driver::default()
            .uploads(source_store, &source_access, &source.hub_cuts)
            .await
            .unwrap();
        let status = source_status(source_store, id).unwrap();
        assert_eq!(status["state"], "sealed", "{status}");
        objects.push(sealed_objects(id, &status, 1));
        let lookup = json!({"cutId":crate::hex16(&id)});
        if id == aborted {
            assert_eq!(
                command(&source, AUTHOR, "cut.abort", &lookup)["outcome"],
                "aborted"
            );
            continue;
        }
        let offer = offer(id, &status);
        take_over(&receiver, &receiver_dir.0, &receiver_access, &offer).await;
        assert_eq!(
            read(&receiver, id, A, 0, FRAME_PLAIN_LEN)["bytes"],
            crate::hex_bytes(&bytes[..FRAME_PLAIN_LEN])
        );
        command(&source, AUTHOR, "cut.handoff", &lookup);
        command(&receiver, RECEIVER, "cut.accept", &lookup);
        for (state, box_id) in [(&receiver, RECEIVER), (&source, AUTHOR)] {
            assert_eq!(
                command(state, box_id, "cut.release", &lookup)["outcome"],
                "published"
            );
        }
    }

    let (by_source, by_receiver) = tokio::join!(
        release_objects(source_store, &source_access),
        release_objects(receiver_store, &receiver_access),
    );
    assert!(by_source.is_err() && by_receiver.is_err());
    assert_eq!(source_store.hub_outstanding_delete_count().unwrap(), 4);
    assert_eq!(receiver_store.hub_outstanding_delete_count().unwrap(), 2);
    // Two files per move, each with its chunks and its description.
    assert_eq!(message_count(&stream).await, 2 * (3 + 1 + 1 + 1));

    drop(source);
    let source_store = EngramStore::open(&source_descriptor).unwrap();
    source_store.recover_hub_source_uploads().unwrap();
    federation.start_responder().await;
    release_and_assert_gone(receiver_store, &receiver_access, &stream, &objects[1]).await;
    release_and_assert_gone(&source_store, &source_access, &stream, &objects.concat()).await;
    assert_eq!(message_count(&stream).await, 0);
}

#[tokio::test]
async fn a_restart_in_the_middle_of_an_upload_goes_on_and_leaves_nothing_on_the_hub() {
    let (federation, stream) = ready().await;
    let access = access(&federation, AUTHOR).await;
    let (_dir, descriptor, source) = setup();
    let store = source.store.as_ref().unwrap();
    let items = [admit_stream(&source, A, &three_frames(81))];
    seal(&source, ID, &items).unwrap();

    let paused = access.0.pause_after_chunk_ack();
    let mut driver = Driver::default();
    let mut pass = Box::pin(driver.tick(store, &access));
    let (interrupted, _resume) = tokio::select! {
        paused = paused => paused.unwrap(),
        result = &mut pass => panic!("the upload did not pause: {result:?}"),
    };
    assert_eq!(object_messages(&stream, &interrupted).await, [1, 0]);
    drop(pass);
    drop(source);

    let source = EngramState {
        store: Some(EngramStore::open(&descriptor).unwrap()),
        ..Default::default()
    };
    let store = source.store.as_ref().unwrap();
    store.recover_hub_source_uploads().unwrap();
    assert_eq!(source_status(store, ID).unwrap()["state"], "pending");
    // The next attempt doesn't wait until the first one's file is gone.
    Driver::default()
        .uploads(store, &access, &source.hub_cuts)
        .await
        .unwrap();
    let status = source_status(store, ID).unwrap();
    assert_eq!(status["state"], "sealed", "{status}");
    let objects = sealed_objects(ID, &status, 1);
    assert!(!objects.contains(&interrupted));

    release_and_assert_gone(store, &access, &stream, &[interrupted]).await;
    assert_eq!(object_messages(&stream, &objects[0]).await, [3, 1]);
    call_abort(&source, ID);
    release_and_assert_gone(store, &access, &stream, &objects).await;
    assert_eq!(message_count(&stream).await, 0);
}

fn call_abort(state: &EngramState, id: [u8; 16]) {
    assert_eq!(
        lifecycle::call(state, "cut.abort", id).unwrap()["outcome"],
        "aborted"
    );
}

#[test]
fn pruned_cloud_prefix_retries_then_moves_the_full_range_real_worker_and_nats() {
    use crate::test_support::*;
    use engram_worker_harness::proxy::RecordingProxy;

    let _kdf = kdf();
    let _serial = SESSION_FIX_TESTS
        .lock()
        .unwrap_or_else(|error| error.into_inner());
    let Some(FoldedSource {
        worker,
        path,
        source,
        target,
        item,
        bytes,
        closed_slab,
    }) = folded_source()
    else {
        return;
    };
    let store = source.store.as_ref().unwrap();
    let ks = source.enrollment().unwrap();
    store
        .declare_session_checkpoint(SESSION, A, 900_000, item.end_offset, 3)
        .unwrap();

    let proxy = RecordingProxy::start(worker.base_url()).unwrap();
    source.settings.test_cloud_url(&proxy.url());
    assert_eq!(
        seal(&source, ID, std::slice::from_ref(&item)).unwrap()["state"],
        "pending"
    );
    assert!(proxy.take_requests().is_empty(), "the seal must be local");
    assert!(
        matches!(store.request_session_trim(SESSION, A, 900_000, 3), Err(engram_store::EngramStoreError::Conflict(error)) if error.reason == "trim_cut_reserved")
    );
    let (account_db, _) =
        engram_worker_harness::open_account_do(worker.persist_dir(), ks.account_id).unwrap();
    assert!(crate::fold_scale_worker::stored_closure(&account_db, SESSION).contains(&closed_slab));
    assert!(target
        .get_object(&closed_slab, crate::ObjectReadCaller::Other)
        .unwrap()
        .is_some());

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let (federation, access, _stream) = runtime.block_on(async {
        let (federation, stream) = ready().await;
        let access = access(&federation, AUTHOR).await;
        (federation, access, stream)
    });
    let mut driver = Driver {
        source_state: Some(Arc::clone(&source)),
        ..Driver::default()
    };
    let marker = crate::hex16(&closed_slab);
    proxy.set_refusal(Some(Box::new(move |request| {
        request.method == "GET" && request.path.contains(&marker)
    })));
    runtime.block_on(driver.tick(store, &access)).unwrap();
    assert!(proxy.take_requests().iter().any(|request| request.refused));
    assert_eq!(source_status(store, ID).unwrap()["state"], "pending");
    assert!(
        store.hub_source_owes_releases(ID).unwrap(),
        "the interrupted attempt's files must be released"
    );
    let interrupted = owed_objects(store);
    proxy.set_refusal(None);
    runtime.block_on(driver.tick(store, &access)).unwrap();
    assert!(!store.hub_source_owes_releases(ID).unwrap());
    let status = source_status(store, ID).unwrap();
    assert_eq!(status["state"], "sealed", "{status}");
    for object in sealed_objects(ID, &status, 1) {
        assert!(!interrupted.contains(&object));
    }
    let page = read(&source, ID, A, 17, FRAME_PLAIN_LEN);
    assert_eq!(
        page["bytes"],
        crate::hex_bytes(&bytes[17..17 + FRAME_PLAIN_LEN])
    );
    assert_eq!(page["digest"], crate::hex_bytes(&item.digest));
    assert_eq!(store.session_wal_held_range(SESSION).unwrap(), Some((4, 4)));

    // The final index digest still matches, but the cloud record must also
    // reach the indexed midstate at each intermediate boundary.
    let index = db(&ceremony_test_storage_descriptor(&path));
    let chaining: Vec<u8> = index
        .query_row(
            &format!(
                "SELECT sha_chaining FROM {index} WHERE session_ref=?1 AND seq=1",
                index = engram_store::test_history_tables().index
            ),
            [SESSION],
            |row| row.get(0),
        )
        .unwrap();
    index
        .execute(
            &format!(
                "UPDATE {index} SET sha_chaining=zeroblob(32) WHERE session_ref=?1 AND seq=1",
                index = engram_store::test_history_tables().index
            ),
            [SESSION],
        )
        .unwrap();
    let mismatch_cut = [0x39; 16];
    seal(&source, mismatch_cut, std::slice::from_ref(&item)).unwrap();
    runtime.block_on(driver.tick(store, &access)).unwrap();
    assert_eq!(
        source_status(store, mismatch_cut).unwrap()["failure"]["code"],
        "cut_digest_mismatch"
    );
    assert_eq!(session_door::execute(&source, A, "session.read", &json!({"cutId":crate::hex16(&ID),"sessionRef":crate::hex16(&SESSION),"fromOffset":0,"limit":3})).unwrap_err()["error"], "cut_digest_mismatch");
    index
        .execute(
            &format!(
                "UPDATE {index} SET sha_chaining=?2 WHERE session_ref=?1 AND seq=1",
                index = engram_store::test_history_tables().index
            ),
            rusqlite::params![SESSION, chaining],
        )
        .unwrap();
    drop(index);

    let (receiver_dir, _, receiver) = setup();
    runtime.block_on(async {
        let receiver_access = NatsAccess(federation.hub(RECEIVER).await);
        let offer = offer(ID, &status);
        take_over(&receiver, &receiver_dir.0, &receiver_access, &offer).await;
    });
    for (page, expected) in bytes.chunks(FRAME_PLAIN_LEN).enumerate() {
        let reply = read(&receiver, ID, A, page * FRAME_PLAIN_LEN, expected.len());
        assert_eq!(reply["bytes"], crate::hex_bytes(expected));
        assert_eq!(reply["digest"], crate::hex_bytes(&item.digest));
        assert_eq!(reply["floor"], 0);
    }
    drop(account_db);
    drop(driver);
    drop(source);
    std::fs::remove_dir_all(path).unwrap();
}

#[test]
fn received_session_folds_and_moves_back_with_its_pruned_prefix_real_worker_and_nats() {
    use crate::{session::TestDirectory, test_support::*, SessionWriterScheduler};
    use engram_store::LeaseState;

    let _kdf = kdf();
    let _serial = SESSION_FIX_TESTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let Some((worker, source_dir, source, source_target, _)) = session_fix_worker(SESSION) else {
        return;
    };
    let source_dir = TestDirectory(source_dir);
    let (receiver_dir, receiver) = ceremony_test_state();
    let receiver_dir = TestDirectory(receiver_dir);
    let receiver_keys = crate::fold_scale_worker::second_device(&worker, &source);
    receiver
        .keystore
        .as_ref()
        .unwrap()
        .write_legacy_for_test(&receiver_keys);
    let receiver_target =
        crate::cloud::CloudTarget::new(worker.base_url(), source_target.jwt.clone(), None);
    source.settings.test_cloud_url(&worker.base_url());
    receiver.settings.test_cloud_url(&worker.base_url());
    let (source, receiver) = (Arc::new(source), Arc::new(receiver));
    let receiver_store = receiver.store.as_ref().unwrap();

    session_fix_acquire(&source, &source_target, SESSION);
    session_fix_pub(&source, SESSION, engram_store::LeasePubOk::Ok);
    let mut bytes = b"written on the first computer".to_vec();
    let first_item = admit_stream(&source, A, &bytes);
    source
        .drive_session_writer(
            &source_target,
            &source.enrollment().unwrap(),
            SESSION,
            false,
        )
        .unwrap();

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let (_federation, author_access, receiver_access) = runtime.block_on(async {
        let (federation, _) = ready().await;
        let author_access = access(&federation, AUTHOR).await;
        let receiver_access = access(&federation, RECEIVER).await;
        (federation, author_access, receiver_access)
    });
    let access_of = |box_id| match box_id {
        AUTHOR => &author_access,
        _ => &receiver_access,
    };
    let transfer = |from: (&Arc<EngramState>, [u8; 16]),
                    to: (&Arc<EngramState>, [u8; 16], &std::path::Path),
                    id,
                    item: &CutItem,
                    expected: &[u8]| {
        let (source, author) = from;
        let (receiver, recipient, path) = to;
        let store = source.store.as_ref().unwrap();
        let dest = receiver.store.as_ref().unwrap();
        let mut seal = cut_ops::view(author, std::slice::from_ref(item));
        seal["cutId"] = json!(crate::hex16(&id));
        seal["receiver"] = json!(crate::hex16(&recipient));
        assert_eq!(
            command(source, author, "cut.seal", &seal)["state"],
            "pending"
        );
        let mut driver = Driver {
            source_state: Some(Arc::clone(source)),
            ..Driver::default()
        };
        runtime
            .block_on(driver.tick(store, access_of(author)))
            .unwrap();
        let status = source_status(store, id).unwrap();
        assert_eq!(status["state"], "sealed", "{status}");
        let offer = json!({"cutId":crate::hex16(&id),"author":crate::hex16(&author),"manifestSha256":status["manifestSha256"],"sealedKey":status["sealedKey"]});
        assert_eq!(
            command(receiver, recipient, "cut.takeover", &offer)["takeover"],
            "in_progress"
        );
        runtime
            .block_on(takeover::tick(
                receiver,
                dest,
                access_of(recipient),
                path,
                |_| Ok(u64::MAX),
            ))
            .unwrap();
        let lookup = json!({"cutId":crate::hex16(&id)});
        let status = command(receiver, recipient, "cut.status", &lookup);
        assert_eq!(status["takeover"]["state"], "taken", "{status}");
        for (page, expected) in expected.chunks(FRAME_PLAIN_LEN).enumerate() {
            let reply = read(receiver, id, A, page * FRAME_PLAIN_LEN, expected.len());
            assert_eq!(reply["bytes"], crate::hex_bytes(expected));
            assert_eq!(reply["floor"], 0);
            assert_eq!(reply["streamEnd"], item.end_offset);
            assert_eq!(reply["digest"], crate::hex_bytes(&item.digest));
        }
        let accepted = command(receiver, recipient, "cut.accept", &lookup);
        command(source, author, "cut.handoff", &lookup);
        crate::hub_cut_jobs::test_handoff_pass(source, store).unwrap();
        assert_eq!(
            source_status(store, id).unwrap()["handoff"]["state"],
            "released"
        );
        assert_eq!(
            command(source, author, "cut.release", &lookup)["outcome"],
            "published"
        );
        assert_eq!(
            command(receiver, recipient, "cut.release", &lookup)["outcome"],
            "published"
        );
        accepted
    };

    transfer(
        (&source, AUTHOR),
        (&receiver, RECEIVER, &receiver_dir.0),
        ID,
        &first_item,
        &bytes,
    );
    assert_eq!(
        receiver_store.accepted_hub_import_cut(SESSION).unwrap(),
        Some(ID)
    );
    receiver_target.ensure_worker_token(&receiver_keys).unwrap();
    receiver
        .session_writer_scheduler_tick(&receiver_target, &mut SessionWriterScheduler::default());
    assert_eq!(
        receiver_store
            .get_lease_state(SESSION)
            .unwrap()
            .unwrap()
            .state,
        LeaseState::Active
    );
    assert_eq!(
        receiver_store.accepted_hub_import_cut(SESSION).unwrap(),
        None
    );

    for seed in 1..=4 {
        let payload = vec![seed; 900_000];
        let reply = session_door::execute(&receiver, A, "session.admit", &json!({"sessionRef":crate::hex16(&SESSION),"fromOffset":bytes.len(),"bytes":crate::hex_bytes(&payload)})).unwrap();
        bytes.extend(payload);
        assert_eq!(reply["durableOffset"], bytes.len());
    }
    receiver
        .drive_session_writer(&receiver_target, &receiver_keys, SESSION, true)
        .unwrap();
    let marks = receiver_store
        .writer_fold_watermarks(SESSION)
        .unwrap()
        .unwrap();
    assert!(marks.retention_floor > 1);
    assert!(receiver_store
        .read_held_session_wal(SESSION, 1)
        .unwrap()
        .is_none());
    assert_eq!(
        receiver_store.accepted_hub_import_cut(SESSION).unwrap(),
        None
    );
    let (_, signed) = crate::read_current_session_token(
        &receiver_target,
        &receiver_keys,
        SESSION,
        crate::ObjectReadCaller::Other,
    )
    .unwrap()
    .unwrap();
    assert_eq!(signed.body.holder, receiver_keys.device_pseudonym);
    let returned = CutItem {
        session_ref: SESSION,
        stream: A.into(),
        end_offset: bytes.len() as u64,
        digest: Sha256::digest(&bytes).into(),
    };
    let back = [0x79; 16];
    assert_eq!(
        transfer(
            (&receiver, RECEIVER),
            (&source, AUTHOR, &source_dir.0),
            back,
            &returned,
            &bytes
        )["lifted"],
        json!([crate::hex16(&SESSION)])
    );
}

#[tokio::test]
async fn a_four_mbit_uplink_seals_a_cut_larger_than_the_ack_window() {
    let (federation, _) = ready().await;
    // Up to MAX_PENDING_CHUNKS frames wait for acks at once, about 4 MiB.
    // At 4 Mbit/s the last of them lands roughly 8 s after the window
    // fills, which a 5 s ack deadline would report as a hub outage.
    let access = NatsAccess(NatsHubObjects::direct(
        federation.engram_over_uplink(AUTHOR, 4_000_000).await,
        AUTHOR,
    ));
    let (_dir, _, state) = setup();
    let store = state.store.as_ref().unwrap();
    let bytes: Vec<u8> = (0..9 * FRAME_PLAIN_LEN).map(|i| (i % 251) as u8).collect();
    assert!(bytes.len() > crate::hub_objects::MAX_PENDING_CHUNKS * FRAME_WIRE_LEN);
    let items = [admit_stream(&state, A, &bytes)];
    assert_eq!(seal(&state, ID, &items).unwrap()["state"], "pending");
    Driver::default().tick(store, &access).await.unwrap();
    let status = source_status(store, ID).unwrap();
    assert_eq!(status["state"], "sealed", "{status}");
}

fn read(state: &EngramState, id: [u8; 16], stream: &str, from: usize, limit: usize) -> Value {
    session_door::execute(state, stream, "session.read", &json!({
        "sessionRef":crate::hex16(&SESSION), "cutId":crate::hex16(&id), "fromOffset":from, "limit":limit
    })).unwrap()
}

#[tokio::test]
async fn many_one_byte_streams_fit_in_a_partly_filled_hub() {
    let (federation, mut stream) = ready().await;
    let access = access(&federation, AUTHOR).await;
    let (other, other_hub) = (object(1), federation.hub(SENDER).await);
    write(&other_hub, &other, &[vec![2; FRAME_WIRE_LEN]]).await;
    let mut config = cuts_config();
    config.max_bytes = stream.info().await.unwrap().state.bytes as i64 + 1024 * 1024;
    federation.admin.update_stream(config).await.unwrap();

    let (_dir, _, state) = setup();
    let store = state.store.as_ref().unwrap();
    let items = (0..512u128)
        .map(|session| append_to(store, session.to_le_bytes(), A, b"a"))
        .collect::<Vec<_>>();
    assert_eq!(seal(&state, ID, &items).unwrap()["state"], "pending");
    Driver::default().tick(store, &access).await.unwrap();
    let status = source_status(store, ID).unwrap();
    assert_eq!(status["state"], "sealed", "{status}");
    assert_eq!(status["objectCount"], 513);
    let objects = sealed_objects(ID, &status, 512);
    assert_eq!(access.0.info(&objects[511]).await.unwrap().size, 41);
    assert!(other_hub.info(&other).await.is_ok());
}

#[tokio::test]
async fn a_move_that_fits_gets_store_full_until_other_objects_are_removed() {
    let (federation, mut stream) = ready().await;
    let access = access(&federation, AUTHOR).await;
    let (other, other_hub) = (object(1), federation.hub(SENDER).await);
    write(&other_hub, &other, &[vec![0; 8 * 1024]]).await;
    let mut config = cuts_config();
    config.max_bytes = stream.info().await.unwrap().state.bytes as i64 + 1024;
    federation.admin.update_stream(config).await.unwrap();

    let (_dir, _, state) = setup();
    let store = state.store.as_ref().unwrap();
    let items = [append(store, A, b"payload")];
    assert_eq!(seal(&state, ID, &items).unwrap()["state"], "pending");
    let mut driver = Driver::default();
    driver.tick(store, &access).await.unwrap();
    let status = source_status(store, ID).unwrap();
    assert_eq!(status["upload"]["state"], "failed", "{status}");
    assert_eq!(status["upload"]["bytes"], 0, "{status}");
    assert_eq!(status["failure"]["code"], "cut_store_full", "{status}");

    abort_source(&state, store, ID).unwrap();
    assert_eq!(other_hub.release(&other).await, Ok(ReleaseAnswer::Released));
    let retry = [5; 16];
    assert_eq!(seal(&state, retry, &items).unwrap()["state"], "pending");
    driver.tick(store, &access).await.unwrap();
    assert_eq!(source_status(store, retry).unwrap()["state"], "sealed");
}

#[derive(Clone, Copy)]
enum Interrupt {
    DiscardNew,
    LostConnection,
}

async fn interrupted_upload(interrupt: Interrupt) {
    let (mut federation, mut stream) = ready().await;
    // A killed leaf leaves the queued acks unanswered until their deadline;
    // the production 60 s would only slow this test down.
    let hub = federation.hub(AUTHOR).await;
    let access = NatsAccess(hub.with_chunk_ack_timeout(Duration::from_secs(5)));
    let live = object(1);
    let live_chunk = vec![33; 1000];
    let live_hub = federation.hub(SENDER).await;
    let live_meta = write(&live_hub, &live, std::slice::from_ref(&live_chunk)).await;
    let (_dir, _, source) = setup();
    let store = source.store.as_ref().unwrap();
    let item = admit_stream(&source, A, &three_frames(81));
    assert_eq!(seal(&source, ID, &[item]).unwrap()["state"], "pending");

    let paused = access.0.pause_after_chunk_ack();
    let mut driver = Driver::default();
    let pass = driver.tick(store, &access);
    let interrupt_after_ack = async {
        let (interrupted, resume) = paused.await.unwrap();
        let raw = stream
            .get_last_raw_message_by_subject(&format!("$O.cuts.C.{interrupted}"))
            .await
            .unwrap();
        assert_eq!(raw.payload.len(), FRAME_WIRE_LEN);
        match interrupt {
            Interrupt::DiscardNew => {
                // Shrink the stream only after the job has checked its
                // original limit and received its first publish ack.
                let mut config = cuts_config();
                config.max_bytes =
                    i64::try_from(stream.info().await.unwrap().state.bytes).unwrap() + 1024;
                federation.admin.update_stream(config).await.unwrap();
            }
            Interrupt::LostConnection => federation.kill_leaf(),
        }
        resume.send(()).unwrap();
        interrupted
    };
    let (result, interrupted) = tokio::time::timeout(Duration::from_secs(20), async {
        tokio::join!(pass, interrupt_after_ack)
    })
    .await
    .expect("interrupted upload did not finish");
    result.unwrap();
    let status = source_status(store, ID).unwrap();
    let mut upload = status["upload"].clone();
    match interrupt {
        Interrupt::DiscardNew => {
            assert_eq!(status["state"], "failed", "{status}");
            assert_eq!(status["failure"]["code"], "cut_store_full", "{status}");
            // The small last frame fits after the second full frame is refused.
            // Both belong to the same incomplete object.
            let accepted = FRAME_WIRE_LEN + 19 + FRAME_WIRE_LEN - FRAME_PLAIN_LEN;
            assert_eq!(upload["bytes"], accepted, "{status}");
        }
        Interrupt::LostConnection => {
            assert_eq!(status["state"], "pending", "{status}");
            assert_eq!(upload["code"].take(), "hub_unavailable", "{status}");
            assert_eq!(upload["detail"].take(), "object write", "{status}");
            assert_eq!(
                upload,
                json!({"state":"queued","objects":0,"objectCount":2,"bytes":0,"code":null,"detail":null})
            );
        }
    }
    let deletes = store.hub_outstanding_deletes().unwrap();
    assert_eq!(deletes.len(), 1);
    assert_eq!(deletes[0].name, interrupted.to_string());
    assert!(!deletes[0].complete);

    let cleanup = match interrupt {
        Interrupt::DiscardNew => access,
        Interrupt::LostConnection => {
            // The hub stayed up; only replace the dead client connection so
            // the queued releases run against the same JetStream data.
            federation.start_leaf().await;
            NatsAccess(federation.hub(AUTHOR).await)
        }
    };
    release_and_assert_gone(store, &cleanup, &stream, &[interrupted]).await;
    assert_eq!(message_count(&stream).await, 2);
    if let Interrupt::LostConnection = interrupt {
        // The same cut goes on over the new connection.
        driver.tick(store, &cleanup).await.unwrap();
        let status = source_status(store, ID).unwrap();
        assert_eq!(status["state"], "sealed", "{status}");
        let objects = sealed_objects(ID, &status, 1);
        assert_eq!(object_messages(&stream, &objects[0]).await, [3, 1]);
    }
    let mut after = cleanup.0.get(&live).await.unwrap();
    assert_eq!(after.meta, live_meta);
    assert_eq!(after.chunks.next().await.unwrap().unwrap(), live_chunk);
}

#[tokio::test]
async fn discard_new_after_the_first_chunk_fails_the_cut_and_releases_the_file() {
    interrupted_upload(Interrupt::DiscardNew).await;
}

async fn assert_message_size_failure(
    federation: &Federation,
    config: async_nats::jetstream::stream::Config,
) {
    create_ready_stream(federation, config).await;
    let access = access(federation, AUTHOR).await;
    let (_dir, _, source) = setup();
    let store = source.store.as_ref().unwrap();
    let item = admit_stream(&source, A, &vec![0x41; FRAME_PLAIN_LEN]);
    seal(&source, ID, &[item]).unwrap();
    Driver::default().tick(store, &access).await.unwrap();
    let status = source_status(store, ID).unwrap();
    assert_eq!(status["state"], "failed", "{status}");
    assert_eq!(
        status["failure"]["code"], "hub_message_too_large",
        "{status}"
    );
}

#[tokio::test]
async fn hub_upload_reports_stream_message_size_limit_distinctly_from_store_full() {
    let federation = Federation::launch().await;
    let mut config = cuts_config();
    config.max_message_size = 32 * 1024;
    assert_message_size_failure(&federation, config).await;
}

#[tokio::test]
async fn hub_upload_reports_client_payload_limit_distinctly_from_store_full() {
    let federation = Federation::launch_with_leaf_max_payload(32 * 1024).await;
    assert_message_size_failure(&federation, cuts_config()).await;
}

#[tokio::test]
async fn an_upload_goes_on_after_losing_the_leaf_and_releases_the_first_file() {
    interrupted_upload(Interrupt::LostConnection).await;
}

#[tokio::test]
async fn a_release_without_its_answer_succeeds_on_a_new_empty_hub() {
    // A hub move points engram at a fresh, empty OBJ_cuts. A release that the
    // old hub never confirmed must still clear on the new hub without touching
    // neighbouring objects.
    let (federation_a, stream_a) = ready().await;
    let access_a = access(&federation_a, AUTHOR).await;
    let (_dir, _, source) = setup();
    let store = source.store.as_ref().unwrap();
    assert_eq!(seal(&source, ID, &[]).unwrap()["state"], "pending");
    Driver::default().tick(store, &access_a).await.unwrap();
    let status = source_status(store, ID).unwrap();
    assert_eq!(status["state"], "sealed");
    call_abort(&source, ID);
    // Hub A removes the file, but its answer is lost. The row stays.
    federation_a.drop_next_release_answer();
    assert!(release_objects(store, &access_a).await.is_err());
    assert_eq!(owed_objects(store), sealed_objects(ID, &status, 0));
    assert_eq!(message_count(&stream_a).await, 0);

    // A canary object proves that the repeated release leaves neighbours alone.
    let (federation_b, stream_b) = ready().await;
    let access_b = access(&federation_b, AUTHOR).await;
    let live = object(1);
    let live_hub = federation_b.hub(SENDER).await;
    let live_meta = write(&live_hub, &live, &[vec![42; 64]]).await;
    release_objects(store, &access_b).await.unwrap();
    assert_eq!(store.hub_outstanding_delete_count().unwrap(), 0);
    source.refresh_hub_cut_delete_count();
    assert!(source
        .health_report()
        .2
        .get("hubCutDeletesOutstanding")
        .is_none());
    assert_eq!(message_count(&stream_b).await, 2);
    let mut after = live_hub.get(&live).await.unwrap();
    assert_eq!(after.meta, live_meta);
    assert_eq!(after.chunks.next().await.unwrap().unwrap(), vec![42; 64]);
}

#[tokio::test]
async fn engram_may_write_only_its_own_files_and_ask_only_in_its_own_name() {
    let (federation, stream) = ready().await;
    let (client, mut events) = federation.engram(AUTHOR).await;
    let (own, other) = (crate::hex16(&AUTHOR), crate::hex16(&RECEIVER));
    let id = "x".repeat(22);
    for subject in [
        "$O.not_cuts.C.outside".to_owned(),
        format!("$O.cuts.C.{other}.{own}.{id}"),
        format!("$O.cuts.M.{other}.{own}.{id}"),
        format!("hubcuts.release.{other}.{other}.{own}.{id}"),
        "$JS.hub.API.STREAM.PURGE.OBJ_cuts".to_owned(),
        "$JS.hub.API.STREAM.DELETE.OBJ_cuts".to_owned(),
    ] {
        client.publish(subject.clone(), "".into()).await.unwrap();
        tokio::time::timeout(Duration::from_secs(5), async {
            while let Some(event) = events.recv().await {
                if let Event::ServerError(ServerError::Other(error)) = event {
                    assert_eq!(
                        error,
                        format!("Permissions Violation for Publish to \"{subject}\"")
                    );
                    return;
                }
            }
            panic!("client event channel closed before the server denied {subject}");
        })
        .await
        .unwrap_or_else(|_| panic!("server did not deny a publish to {subject}"));
    }
    assert_eq!(message_count(&stream).await, 0);

    // Only one of a file's two computers can release it.
    let hub = federation.hub(AUTHOR).await;
    let foreign = ObjectRef::parse(&format!("{other}.{}.{id}", crate::hex16(&SENDER))).unwrap();
    assert!(matches!(
        hub.release(&foreign).await,
        Ok(ReleaseAnswer::Invalid(_))
    ));
}
