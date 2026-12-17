use async_nats::{
    jetstream::{
        object_store::GetErrorKind,
        stream::{DirectGetErrorKind, Stream},
    },
    Event, ServerError,
};
use base64::{engine::general_purpose::STANDARD, Engine};
use hpke::{aead::ChaCha20Poly1305, kdf::HkdfSha256, kem::X25519HkdfSha256, Deserializable, Kem};
use tokio::io::AsyncReadExt;
use zeroize::Zeroizing;

use super::*;
use crate::hub_objects::tests::nats::{create_ready_stream, cuts_config, Federation};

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

async fn ready() -> (Federation, async_nats::Client, Stream) {
    let federation = Federation::launch().await;
    let (client, _) = federation.engram().await;
    let stream = create_ready_stream(&federation.admin, &client, cuts_config()).await;
    (federation, client, stream)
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

async fn assert_chunks_gone(stream: &Stream, token: &str) {
    assert_eq!(
        stream
            .direct_get_last_for_subject(format!("$O.cuts.C.{token}"))
            .await
            .unwrap_err()
            .kind(),
        DirectGetErrorKind::NotFound,
        "chunk subject for {token} was not reclaimed",
    );
}

async fn drain_and_assert_deleted(
    store: &EngramStore,
    access: &NatsAccess,
    federation: &Federation,
    stream: &Stream,
    expected: &[String],
) {
    let deletes = store.hub_outstanding_deletes().unwrap();
    assert_eq!(
        deletes.iter().map(|d| &d.name).collect::<Vec<_>>(),
        expected.iter().collect::<Vec<_>>(),
    );
    delete_objects(store, access).await.unwrap();
    assert!(store.hub_outstanding_deletes().unwrap().is_empty());
    let stock = federation.admin.get_object_store("cuts").await.unwrap();
    for delete in deletes {
        assert_chunks_gone(stream, &delete.chunk_token).await;
        assert_eq!(
            stock.get(&delete.name).await.unwrap_err().kind(),
            GetErrorKind::NotFound
        );
    }
}

#[tokio::test]
async fn three_frame_streams_round_trip_and_abort_and_release_reclaim_objects() {
    let (federation, source_client, stream) = ready().await;
    let source_access = NatsAccess(NatsHubObjects::direct(source_client));
    let (receiver_client, _) = federation.engram().await;
    let receiver_access = NatsAccess(NatsHubObjects::direct(receiver_client));
    let (_source_dir, _, source) = setup();
    let (receiver_dir, _, receiver) = setup();
    let source_store = source.store.as_ref().unwrap();
    let receiver_store = receiver.store.as_ref().unwrap();
    let bytes = [three_frames(7), three_frames(91)];
    let items = [
        admit_stream(&source, A, &bytes[0]),
        admit_stream(&source, B, &bytes[1]),
    ];
    let stock = federation.admin.get_object_store("cuts").await.unwrap();

    for (id, abort) in [([0xb0; 16], true), ([0xb1; 16], false)] {
        assert_eq!(seal(&source, id, &items).unwrap()["state"], "pending");
        Driver::default()
            .tick(source_store, &source_access)
            .await
            .unwrap();
        let status = source_status(source_store, id).unwrap();
        assert_eq!(status["state"], "sealed", "{status}");
        let prefix = crate::hex16(&id);
        let names = ["0", "1", "manifest"].map(|suffix| format!("{prefix}/{suffix}"));
        for name in &names[..2] {
            let info = stock.info(name).await.unwrap();
            assert_eq!(info.chunks, 3);
            assert_eq!(
                info.size,
                2 * FRAME_WIRE_LEN + 19 + FRAME_WIRE_LEN - FRAME_PLAIN_LEN
            );
        }
        let lookup = json!({"cutId":prefix});
        if abort {
            assert_eq!(
                command(&source, AUTHOR, "cut.abort", &lookup)["outcome"],
                "aborted"
            );
            drain_and_assert_deleted(source_store, &source_access, &federation, &stream, &names)
                .await;
            continue;
        }

        assert_eq!(
            command(&source, AUTHOR, "cut.handoff", &lookup)["state"],
            "released"
        );
        let offer = json!({
            "cutId":prefix, "author":crate::hex16(&AUTHOR),
            "manifestSha256":status["manifestSha256"], "sealedKey":status["sealedKey"],
        });
        assert_eq!(
            command(&receiver, RECEIVER, "cut.takeover", &offer)["takeover"],
            "in_progress"
        );
        takeover::tick(
            &receiver,
            receiver_store,
            &receiver_access,
            &receiver_dir.0,
            |_| Ok(u64::MAX),
        )
        .await
        .unwrap();
        let taken = command(&receiver, RECEIVER, "cut.status", &lookup);
        assert_eq!(taken["takeover"]["state"], "taken", "{taken}");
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
        drain_and_assert_deleted(
            receiver_store,
            &receiver_access,
            &federation,
            &stream,
            &names,
        )
        .await;
        assert_eq!(
            command(&source, AUTHOR, "cut.release", &lookup)["outcome"],
            "published"
        );
        drain_and_assert_deleted(source_store, &source_access, &federation, &stream, &names).await;
    }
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
    source.settings.test_worker_url(&proxy.url());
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
    let (federation, access) = runtime.block_on(async {
        let (federation, client, _) = ready().await;
        (federation, NatsAccess(NatsHubObjects::direct(client)))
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
        !store.hub_source_upload_ready(ID).unwrap(),
        "old tokens must be cleaned before retrying"
    );
    proxy.set_refusal(None);
    runtime.block_on(driver.tick(store, &access)).unwrap();
    let status = source_status(store, ID).unwrap();
    assert_eq!(status["state"], "sealed", "{status}");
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
            "SELECT sha_chaining FROM session_record_index WHERE session_ref=?1 AND seq=1",
            [SESSION],
            |row| row.get(0),
        )
        .unwrap();
    index.execute("UPDATE session_record_index SET sha_chaining=zeroblob(32) WHERE session_ref=?1 AND seq=1", [SESSION]).unwrap();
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
            "UPDATE session_record_index SET sha_chaining=?2 WHERE session_ref=?1 AND seq=1",
            rusqlite::params![SESSION, chaining],
        )
        .unwrap();
    drop(index);

    let offer = json!({"cutId":crate::hex16(&ID),"author":crate::hex16(&AUTHOR),"manifestSha256":status["manifestSha256"],"sealedKey":status["sealedKey"]});
    let (receiver_dir, _, receiver) = setup();
    let receiver_store = receiver.store.as_ref().unwrap();
    assert_eq!(
        command(&receiver, RECEIVER, "cut.takeover", &offer)["takeover"],
        "in_progress"
    );
    runtime.block_on(async {
        let (client, _) = federation.engram().await;
        let receiver_access = NatsAccess(NatsHubObjects::direct(client));
        takeover::tick(
            &receiver,
            receiver_store,
            &receiver_access,
            &receiver_dir.0,
            |_| Ok(u64::MAX),
        )
        .await
        .unwrap();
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
    source.settings.test_worker_url(&worker.base_url());
    receiver.settings.test_worker_url(&worker.base_url());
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
    let (_federation, access) = runtime.block_on(async {
        let (federation, client, _) = ready().await;
        (federation, NatsAccess(NatsHubObjects::direct(client)))
    });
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
        runtime.block_on(driver.tick(store, &access)).unwrap();
        let status = source_status(store, id).unwrap();
        assert_eq!(status["state"], "sealed", "{status}");
        let offer = json!({"cutId":crate::hex16(&id),"author":crate::hex16(&author),"manifestSha256":status["manifestSha256"],"sealedKey":status["sealedKey"]});
        assert_eq!(
            command(receiver, recipient, "cut.takeover", &offer)["takeover"],
            "in_progress"
        );
        runtime
            .block_on(takeover::tick(receiver, dest, &access, path, |_| {
                Ok(u64::MAX)
            }))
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
    let (federation, _, _) = ready().await;
    // Up to MAX_PENDING_CHUNKS frames wait for acks at once, about 4 MiB.
    // At 4 Mbit/s the last of them lands roughly 8 s after the window
    // fills, which a 5 s ack deadline would report as a hub outage.
    let access = NatsAccess(NatsHubObjects::direct(
        federation.engram_over_uplink(4_000_000).await,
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
    let (federation, client, mut stream) = ready().await;
    let access = NatsAccess(NatsHubObjects::direct(client));
    let stock = federation.admin.get_object_store("cuts").await.unwrap();
    let old_name = "e0131122223333444455556666777700/0";
    stock
        .put(old_name, &mut three_frames(2).as_slice())
        .await
        .unwrap();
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
    assert_eq!(
        stock
            .info(&format!("{}/511", crate::hex16(&ID)))
            .await
            .unwrap()
            .size,
        41
    );
    assert!(stock.info(old_name).await.is_ok());
}

#[tokio::test]
async fn a_move_that_fits_gets_store_full_until_other_objects_are_removed() {
    let (federation, client, mut stream) = ready().await;
    let access = NatsAccess(NatsHubObjects::direct(client));
    let stock = federation.admin.get_object_store("cuts").await.unwrap();
    let other_name = "e0131122223333444455556666777700/0";
    stock
        .put(other_name, &mut [0_u8; 8 * 1024].as_slice())
        .await
        .unwrap();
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
    stock.delete(other_name).await.unwrap();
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

async fn interrupted_upload(interrupt: Interrupt, code: &str) {
    let (mut federation, client, mut stream) = ready().await;
    // A killed leaf leaves the queued acks unanswered until their deadline;
    // the production 60 s would only slow this test down.
    let access =
        NatsAccess(NatsHubObjects::direct(client).with_chunk_ack_timeout(Duration::from_secs(5)));
    let stock = federation.admin.get_object_store("cuts").await.unwrap();
    let live_name = "e0131122223333444455556666777700/0";
    let live_bytes = three_frames(33);
    let live = stock
        .put(live_name, &mut live_bytes.as_slice())
        .await
        .unwrap();
    let (_dir, _, source) = setup();
    let store = source.store.as_ref().unwrap();
    let item = admit_stream(&source, A, &three_frames(81));
    assert_eq!(seal(&source, ID, &[item]).unwrap()["state"], "pending");

    let paused = access.0.pause_after_chunk_ack();
    let mut driver = Driver::default();
    let pass = driver.tick(store, &access);
    let interrupt_after_ack = async {
        let (token, resume) = paused.await.unwrap();
        assert_ne!(token.as_str(), live.nuid);
        let raw = stream
            .get_last_raw_message_by_subject(&format!("$O.cuts.C.{}", token.as_str()))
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
        token
    };
    let (result, token) = tokio::time::timeout(Duration::from_secs(20), async {
        tokio::join!(pass, interrupt_after_ack)
    })
    .await
    .expect("interrupted upload did not finish");
    result.unwrap();
    let status = source_status(store, ID).unwrap();
    assert_eq!(status["state"], "failed", "{status}");
    assert_eq!(status["failure"]["code"], code, "{status}");
    let accepted = match interrupt {
        // The small last frame fits after the second full frame is refused.
        // Both belong to the same incomplete object and its recorded token.
        Interrupt::DiscardNew => FRAME_WIRE_LEN + 19 + FRAME_WIRE_LEN - FRAME_PLAIN_LEN,
        Interrupt::LostConnection => FRAME_WIRE_LEN,
    };
    assert_eq!(status["upload"]["bytes"], accepted, "{status}");
    let deletes = store.hub_outstanding_deletes().unwrap();
    assert_eq!(deletes.len(), 1);
    assert_eq!(deletes[0].chunk_token, token.as_str());
    assert!(!deletes[0].complete);

    let cleanup = match interrupt {
        Interrupt::DiscardNew => access,
        Interrupt::LostConnection => {
            // The hub stayed up; only replace the dead client connection so
            // the queued deletes run against the same JetStream data.
            federation.start_leaf().await;
            let (client, _) = federation.engram().await;
            NatsAccess(NatsHubObjects::direct(client))
        }
    };
    let expected = [format!("{}/0", crate::hex16(&ID))];
    drain_and_assert_deleted(store, &cleanup, &federation, &stream, &expected).await;
    let after = stock.info(live_name).await.unwrap();
    assert_eq!(after.nuid, live.nuid);
    let mut actual = Vec::new();
    stock
        .get(live_name)
        .await
        .unwrap()
        .read_to_end(&mut actual)
        .await
        .unwrap();
    assert_eq!(actual, live_bytes);
}

#[tokio::test]
async fn discard_new_after_the_first_chunk_fails_the_cut_and_reclaims_the_token() {
    interrupted_upload(Interrupt::DiscardNew, "cut_store_full").await;
}

async fn assert_message_size_failure(
    federation: &Federation,
    config: async_nats::jetstream::stream::Config,
) {
    let (client, _) = federation.engram().await;
    create_ready_stream(&federation.admin, &client, config).await;
    let access = NatsAccess(NatsHubObjects::direct(client));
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
async fn losing_the_leaf_after_the_first_chunk_fails_the_cut_and_reclaims_the_token() {
    interrupted_upload(Interrupt::LostConnection, "hub_unavailable").await;
}

#[tokio::test]
async fn retried_hub_delete_succeeds_on_a_new_empty_hub() {
    // A hub move points engram at a fresh, empty OBJ_cuts built by the same
    // fixture, so the engram publish/subscribe allows and denies match hub A.
    // A delete the old hub never confirmed must still clear on the new hub
    // without touching neighbouring objects.
    let (federation_a, client_a, stream_a) = ready().await;
    let access_a = NatsAccess(NatsHubObjects::direct(client_a));
    let (_dir, _, source) = setup();
    let store = source.store.as_ref().unwrap();
    assert_eq!(seal(&source, ID, &[]).unwrap()["state"], "pending");
    Driver::default().tick(store, &access_a).await.unwrap();
    assert_eq!(source_status(store, ID).unwrap()["state"], "sealed");
    assert_eq!(
        command(
            &source,
            AUTHOR,
            "cut.abort",
            &json!({"cutId": crate::hex16(&ID)})
        )["outcome"],
        "aborted"
    );
    let deletes = store.hub_outstanding_deletes().unwrap();
    assert_eq!(deletes.len(), 1);
    let name = deletes[0].name.clone();
    let token = deletes[0].chunk_token.clone();
    // Start the production delete on hub A and stop before confirmation.
    // The tombstone lands, but the retry journal keeps the entry.
    access_a.0.fail_next_delete_after_tombstone();
    assert!(delete_objects(store, &access_a).await.is_err());
    assert_eq!(store.hub_outstanding_deletes().unwrap().len(), 1);
    let stock_a = federation_a.admin.get_object_store("cuts").await.unwrap();
    assert!(stock_a.info(&name).await.unwrap().deleted);
    assert_eq!(
        stream_a
            .direct_get_last_for_subject(format!("$O.cuts.C.{token}"))
            .await
            .unwrap_err()
            .kind(),
        DirectGetErrorKind::NotFound,
    );

    // Fresh hub B: the same fixture rebuilds the engram allows and denies on
    // an empty stream. A canary object proves the retry leaves neighbours alone.
    let (federation_b, client_b, mut stream_b) = ready().await;
    let access_b = NatsAccess(NatsHubObjects::direct(client_b));
    let stock_b = federation_b.admin.get_object_store("cuts").await.unwrap();
    let live_name = "e0131122223333444455556666777700/0";
    let live_bytes = vec![42; 64];
    let live = stock_b
        .put(live_name, &mut live_bytes.as_slice())
        .await
        .unwrap();
    let before_bytes = stream_b.info().await.unwrap().state.bytes;
    // The normal retry path, not a direct HubObjects delete call.
    delete_objects(store, &access_b).await.unwrap();
    assert!(store.hub_outstanding_deletes().unwrap().is_empty());
    assert_eq!(store.hub_outstanding_delete_count().unwrap(), 0);
    source.refresh_hub_cut_delete_count();
    assert!(source
        .health_report()
        .2
        .get("hubCutDeletesOutstanding")
        .is_none());
    // The missing object counts as confirmed, and only its own subjects
    // could have been addressed. The stream byte count and the canary prove
    // nothing else was written or reclaimed.
    assert_eq!(
        stock_b.get(&name).await.unwrap_err().kind(),
        GetErrorKind::NotFound
    );
    assert_eq!(
        stream_b
            .direct_get_last_for_subject(format!("$O.cuts.C.{token}"))
            .await
            .unwrap_err()
            .kind(),
        DirectGetErrorKind::NotFound,
    );
    assert_eq!(stream_b.info().await.unwrap().state.bytes, before_bytes);
    let mut actual = Vec::new();
    stock_b
        .get(live_name)
        .await
        .unwrap()
        .read_to_end(&mut actual)
        .await
        .unwrap();
    assert_eq!(actual, live_bytes);
    assert_eq!(stock_b.info(live_name).await.unwrap().nuid, live.nuid);
}

#[tokio::test]
async fn engram_hub_grant_denies_unrelated_object_publish_and_cuts_stream_delete() {
    let (federation, _, _) = ready().await;
    let (client, mut events) = federation.engram().await;
    for subject in [
        "$O.not_cuts.C.outside",
        "$JS.hub.API.STREAM.DELETE.OBJ_cuts",
    ] {
        client.publish(subject, "".into()).await.unwrap();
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
    federation.admin.get_stream("OBJ_cuts").await.unwrap();
}
