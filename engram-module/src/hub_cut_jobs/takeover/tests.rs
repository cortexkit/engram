use std::sync::atomic::{AtomicUsize, Ordering};

use cortexkit_store_types::{StorageBackend, StorageDescriptor};
use engram_core::session_index::RunningSha256;

use super::*;
use crate::hub_cut_jobs::{
    receiver_test_fixtures::seed_in_place_job,
    tests::{setup, A, ID, SESSION},
};
use crate::{
    cut_ops,
    hub_objects::memory::{Fault, Gate, MemoryHubObjects, Operation},
};

const AUTHOR: [u8; 16] = [1; 16];
const RECEIVER: [u8; 16] = [2; 16];
const KEY: [u8; 32] = [3; 32];
const B: &str = "reserved:b";

#[derive(Default)]
struct Hub {
    objects: MemoryHubObjects,
    vault: Mutex<Option<hub_keys::KeyFailure>>,
    opens: AtomicUsize,
}

#[async_trait::async_trait]
impl TakeoverAccess for Hub {
    async fn objects(&self) -> std::result::Result<&dyn HubObjects, HubError> {
        Ok(&self.objects)
    }

    async fn open_key(
        &self,
        _: &SealedKey,
        identity: &CutIdentity,
    ) -> std::result::Result<zeroize::Zeroizing<[u8; 32]>, hub_keys::KeyFailure> {
        self.opens.fetch_add(1, Ordering::Relaxed);
        assert_eq!(identity.author_box, AUTHOR);
        assert_eq!(identity.receiver_box, RECEIVER);
        match self.vault.lock().unwrap().clone() {
            Some(error) => Err(error),
            None => Ok(zeroize::Zeroizing::new(KEY)),
        }
    }
}

#[async_trait::async_trait]
impl HubAccess for Hub {
    async fn objects(&self) -> std::result::Result<&dyn HubObjects, HubError> {
        Ok(&self.objects)
    }

    async fn receiver_key(
        &self,
        _: [u8; 16],
    ) -> std::result::Result<[u8; 32], hub_keys::PeerKeyError> {
        Ok(x25519_dalek::x25519(
            [8; 32],
            x25519_dalek::X25519_BASEPOINT_BYTES,
        ))
    }
}

fn db(descriptor: &StorageDescriptor) -> rusqlite::Connection {
    let StorageBackend::Sqlite { path } = &descriptor.backend else {
        unreachable!()
    };
    rusqlite::Connection::open(path).unwrap()
}

fn command(state: &EngramState, method: &str, params: &Value) -> DoorResult<Value> {
    cut_ops::execute_with_identity(state, "reserved:entorhinal", method, params, || {
        Ok(RECEIVER)
    })
}

fn cut_status(state: &EngramState, params: &Value) -> Value {
    command(state, "cut.status", params).unwrap()
}

fn read_session(state: &EngramState, id: [u8; 16], stream: &str, from: u64) -> DoorResult<Value> {
    crate::session_door::execute(
        state,
        stream,
        "session.read",
        &json!({
            "cutId":crate::hex16(&id), "sessionRef":crate::hex16(&SESSION),
            "fromOffset":from,"limit":64,
        }),
    )
}

fn start_abort(state: &Arc<EngramState>, params: &Value) -> tokio::task::JoinHandle<Value> {
    let state = Arc::clone(state);
    let params = params.clone();
    tokio::task::spawn_blocking(move || command(&state, "cut.abort", &params).unwrap())
}

fn aborted() -> Value {
    json!({"outcome":"aborted","reservationDropped":true})
}

fn released() -> Value {
    json!({"outcome":"published","reservationDropped":true})
}

/// One fixed envelope per cut. The fake vault doesn't look inside, but the
/// names of the cut's files on the hub depend on it.
fn sealed_key(id: [u8; 16]) -> SealedKey {
    SealedKey::from_bytes(&[&[1][..], &id.repeat(5)].concat()).unwrap()
}

fn object(id: [u8; 16], index: ObjectIndex) -> ObjectRef {
    let identity = CutIdentity {
        author_box: AUTHOR,
        cut_id: id,
        receiver_box: RECEIVER,
    };
    ObjectRef::new(&identity, &sealed_key(id), index)
}

fn request(id: [u8; 16], manifest_hash: [u8; 32]) -> Value {
    json!({"cutId":crate::hex16(&id),"author":crate::hex16(&AUTHOR),
        "manifestSha256":crate::hex_bytes(&manifest_hash),"sealedKey":sealed_key(id).to_hex()})
}

fn started() -> Value {
    json!({"takeover":"in_progress","index":null,"code":null,"detail":null})
}

fn initial_status() -> Value {
    json!({"state":"pending","takeover":{"state":"in_progress","manifestVerified":false,"streams":[]}})
}

fn failure(verified: bool, index: Option<usize>, code: &str) -> Value {
    json!({"state":if verified {"sealed"} else {"pending"},"takeover":
        {"state":"failed","manifestVerified":verified,"index":index,"code":code,"detail":null}})
}

fn ample(_: &Path) -> std::io::Result<u64> {
    Ok(u64::MAX)
}

async fn drive(state: &EngramState, hub: &impl TakeoverAccess, root: &Path) {
    tick(state, state.store.as_ref().unwrap(), hub, root, ample)
        .await
        .unwrap();
}

#[test]
fn takeover_refuses_unsupported_and_legacy_sealed_keys_before_starting_a_job() {
    let (_dir, descriptor, state) = setup();
    let mut params = request(ID, [0; 32]);
    let valid = params["sealedKey"].as_str().unwrap().to_owned();
    let mut unknown = valid.clone();
    unknown.replace_range(..2, "02");
    for unsupported in [&unknown, &valid[2..]] {
        params["sealedKey"] = json!(unsupported);
        let refusal = command(&state, "cut.takeover", &params).unwrap_err();
        let body = crate::session_door::error_body(refusal);
        assert_eq!(body["code"], "invalid_request");
        assert_eq!(body["detail"]["field"], "sealedKey");
        assert_eq!(body["message"], "This move's key uses an encryption scheme this computer doesn't support. Update this computer to open the move.");
    }
    params["sealedKey"] = json!("odd");
    assert_eq!(
        command(&state, "cut.takeover", &params),
        Err(invalid_field("sealedKey"))
    );
    assert_eq!(count(&db(&descriptor), "session_staged_takeover_jobs"), 0);
}

#[tokio::test]
async fn live_legacy_takeover_fails_terminally_before_vault_or_hub_access() {
    let (dir, descriptor, state) = setup();
    let hub = Hub::default();
    let mut params = request(ID, [0; 32]);
    assert_eq!(command(&state, "cut.takeover", &params).unwrap(), started());
    let changed = db(&descriptor)
        .execute(
            "UPDATE session_staged_takeover_jobs SET sealed_key=zeroblob(80)",
            [],
        )
        .unwrap();
    assert_eq!(changed, 1);
    params["sealedKey"] = json!("00".repeat(80));
    drive(&state, &hub, &dir.0).await;
    let mut expected = failure(false, None, "invalid_request");
    expected["takeover"]["detail"] = json!({"field":"sealedKey",
        "message":"This move's key uses an encryption scheme this computer doesn't support. Update this computer to open the move."});
    assert_eq!(cut_status(&state, &params), expected);
    assert!(state
        .store
        .as_ref()
        .unwrap()
        .running_hub_takeovers()
        .unwrap()
        .is_empty());
    assert_eq!(hub.opens.load(Ordering::Relaxed), 0);
    assert!(hub.objects.calls().is_empty());
}

pub(super) mod continuation;
mod disk_full;
mod import_chunks;
mod old_container;
mod retry;
mod staged_read;

#[tokio::test]
async fn hub_seal_refuses_a_container_while_the_receiver_import_is_in_progress() {
    let (dir, _, state) = setup();
    let hub = Hub::default();
    let items = vec![
        item(0, A, b"", &[(1, b"one")], 2),
        item(1, B, b"", &[(2, b"two")], 2),
    ];
    let first = CutItem {
        session_ref: SESSION,
        stream: A.into(),
        end_offset: 3,
        digest: Sha256::digest(b"one").into(),
    };
    let offer = publish_manifest(&hub, ID, items).await;
    publish(&hub, ID, ObjectIndex::Stream(0), b"one").await;
    publish(&hub, ID, ObjectIndex::Stream(1), b"two").await;
    command(&state, "cut.takeover", &offer).unwrap();
    // Let the first stream install, then pause the second download with the
    // container fenced and only the first stream present in the local WAL.
    let gate = Arc::new(Gate::default());
    hub.objects
        .pause_read(object(ID, ObjectIndex::Stream(1)), 0, Arc::clone(&gate));
    let id = [0x56; 16];
    let (_, reply) = tokio::join!(drive(&state, &hub, &dir.0), async {
        tokio::time::timeout(Duration::from_secs(5), gate.entered())
            .await
            .unwrap();
        let reply = crate::hub_cut_jobs::tests::seal(&state, id, &[first]);
        gate.release();
        reply
    });
    assert_eq!(reply.unwrap_err()["error"], "cut_pending_handoff");
    assert!(state
        .store
        .as_ref()
        .unwrap()
        .session_cut(id)
        .unwrap()
        .is_none());
}

fn item(
    index: usize,
    label: &str,
    prefix: &[u8],
    parts: &[(u64, &[u8])],
    seq_head: u64,
) -> ManifestItem {
    let mut running = RunningSha256::new();
    running.update(prefix);
    let midstate = Midstate {
        chaining: running.chaining_value(),
        tail: running.tail().to_vec(),
    };
    let records = parts
        .iter()
        .map(|(seq, data)| {
            running.update(data);
            (*seq, running.len())
        })
        .collect();
    ManifestItem {
        digest: running.clone().finish(),
        end_offset: running.len(),
        floor: prefix.len() as u64,
        index,
        midstate,
        plain_length: running.len() - prefix.len() as u64,
        records,
        seq_head,
        session_ref: SESSION,
        stream: label.into(),
    }
}

async fn publish(hub: &Hub, id: [u8; 16], idx: ObjectIndex, plain: &[u8]) {
    let mut writer =
        ObjectWriter::begin(&hub.objects, object(id, idx), |_| Ok::<(), ()>(())).unwrap();
    for chunk in hub_cut::seal_frames(&KEY, &id, idx, plain) {
        writer.write_chunk(chunk.unwrap()).await.unwrap();
    }
    writer.finish().await.unwrap();
}

async fn publish_manifest(hub: &Hub, id: [u8; 16], items: Vec<ManifestItem>) -> Value {
    let manifest = Manifest::new(
        CutIdentity {
            cut_id: id,
            author_box: AUTHOR,
            receiver_box: RECEIVER,
        },
        items,
    );
    let encoded = manifest.encode().unwrap();
    publish(hub, id, ObjectIndex::Manifest, &encoded).await;
    request(id, Sha256::digest(&encoded).into())
}

fn append_at(store: &EngramStore, label: &str, seq: u64, offset: u64, bytes: &[u8]) {
    let raw = crate::session::records::encode(&crate::session::records::Record {
        stream: label.into(),
        offset,
        bytes: bytes.to_vec(),
    })
    .unwrap();
    store.import_session_record(SESSION, seq, &raw).unwrap();
}

fn count(db: &rusqlite::Connection, table: &str) -> u64 {
    let count: i64 = db
        .query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |r| r.get(0))
        .unwrap();
    u64::try_from(count).unwrap()
}

#[tokio::test]
async fn imports_interleaved_streams_restores_pruned_bytes_and_raises_sequence_floor() {
    let (dir, descriptor, state) = setup();
    let store = state.store.as_ref().unwrap();
    let db = db(&descriptor);
    let hub = Hub::default();
    append_at(store, A, 1, 0, b"one");
    append_at(store, B, 2, 0, b"two");
    db.execute(
        &format!(
            "DELETE FROM {records} WHERE seq=1",
            records = engram_store::test_history_tables().records
        ),
        [],
    )
    .unwrap();
    let params = publish_manifest(
        &hub,
        ID,
        vec![
            item(0, A, b"", &[(1, b"one"), (3, b"three")], 8),
            item(1, B, b"", &[(2, b"two"), (4, b"four")], 8),
        ],
    )
    .await;
    publish(&hub, ID, ObjectIndex::Stream(0), b"onethree").await;
    publish(&hub, ID, ObjectIndex::Stream(1), b"twofour").await;
    assert_eq!(command(&state, "cut.takeover", &params).unwrap(), started());
    seed_in_place_job(&db, ID);
    assert_eq!(cut_status(&state, &params), initial_status());
    assert_eq!(store.session_cut_fence(SESSION).unwrap(), None);
    for field in ["author", "manifestSha256", "sealedKey"] {
        let mut other = params.clone();
        let mut encoded = other[field].as_str().unwrap().to_owned();
        let end = encoded.len();
        let last = if encoded.ends_with('0') { "1" } else { "0" };
        encoded.replace_range(end - 1..end, last);
        other[field] = json!(encoded);
        assert_eq!(
            command(&state, "cut.takeover", &other).unwrap_err()["error"],
            "id_reused"
        );
    }
    drive(&state, &hub, &dir.0).await;
    assert_eq!(
        cut_status(&state, &params),
        json!({"state":"sealed","takeover":{"state":"taken","manifestVerified":true,"streams":[{"index":0,"state":"imported"},{"index":1,"state":"imported"}]}})
    );
    assert_eq!(
        command(&state, "cut.takeover", &params).unwrap(),
        json!({"takeover":"taken","index":null,"code":null,"detail":null})
    );
    assert_eq!(store.session_cut_fence(SESSION).unwrap(), Some((ID, false)));
    assert!(store.session_reserving_cuts(SESSION).unwrap().contains(&ID));
    assert_eq!(count(&db, "session_hub_payload_pins"), 1);
    assert_eq!(store.session_sequence_floor(SESSION).unwrap(), 8);
    let raw = store.session_wal_page(SESSION, 1, 8).unwrap();
    let imported: Vec<_> = raw
        .iter()
        .map(|(seq, bytes)| {
            (
                *seq,
                crate::session::records::decode(bytes)
                    .unwrap()
                    .remove(0)
                    .bytes,
            )
        })
        .collect();
    assert_eq!(
        imported,
        [
            (1, b"one".to_vec()),
            (2, b"two".to_vec()),
            (3, b"three".to_vec()),
            (4, b"four".to_vec())
        ]
    );
    assert_eq!(count(&db, "session_hub_object_receipts"), 3);
    let names: Vec<String> = db
        .prepare("SELECT name FROM session_hub_object_receipts ORDER BY name")
        .unwrap()
        .query_map([], |r| r.get(0))
        .unwrap()
        .map(|r| r.unwrap())
        .collect();
    let mut expected = [
        ObjectIndex::Stream(0),
        ObjectIndex::Stream(1),
        ObjectIndex::Manifest,
    ]
    .map(|index| object(ID, index).to_string());
    expected.sort();
    assert_eq!(names, expected);
    assert!(store.put_writer_uploaded_through(SESSION, 8).is_err());
    assert_eq!(store.writer_uploaded_through(SESSION).unwrap(), None);
    assert!(store
        .complete_session_cas_v3(SESSION, b"pending", [1; 16], 8, &[], b"journal")
        .is_err());
    assert_eq!(count(&db, "session_protected_unions"), 0);
    assert!(!dir.0.join(crate::hex16(&ID)).exists());
    let calls = hub.objects.calls();
    drive(&state, &hub, &dir.0).await;
    assert_eq!(hub.objects.calls(), calls);
    assert_eq!(hub.opens.load(Ordering::Relaxed), 1);
}

#[tokio::test]
async fn vault_failures_persist_and_only_retry_failures_reopen() {
    let (dir, descriptor, mut state) = setup();
    let hub = Hub::default();
    for (n, (code, vault_code)) in [
        ("unavailable", "fleet_key_reserved"),
        ("receiver_key_unavailable", "not_found"),
        ("verify_failed", "recipient_mismatch"),
    ]
    .into_iter()
    .enumerate()
    {
        let id = [n as u8 + 10; 16];
        let params = request(id, [0; 32]);
        *hub.vault.lock().unwrap() = Some(hub_keys::KeyFailure {
            code,
            detail: Some(json!({"vaultCode":vault_code})),
        });
        assert_eq!(command(&state, "cut.takeover", &params).unwrap(), started());
        drive(&state, &hub, &dir.0).await;
        let opens = hub.opens.load(Ordering::Relaxed);
        drop(state.store.take());
        state.store = Some(EngramStore::open(&descriptor).unwrap());
        let mut expected = failure(false, None, code);
        expected["takeover"]["detail"] = json!({"vaultCode":vault_code});
        assert_eq!(cut_status(&state, &params), expected);
        drive(&state, &hub, &dir.0).await;
        assert_eq!(hub.opens.load(Ordering::Relaxed), opens);
        let replay = command(&state, "cut.takeover", &params).unwrap();
        if code == "unavailable" {
            assert_eq!(replay, started());
            drive(&state, &hub, &dir.0).await;
            assert_eq!(hub.opens.load(Ordering::Relaxed), opens + 1);
        } else {
            assert_eq!(
                replay,
                json!({"takeover":"failed","index":null,"code":code,"detail":{"vaultCode":vault_code}})
            );
        }
    }
    assert!(hub.objects.calls().is_empty());
    assert_eq!(count(&db(&descriptor), "session_hub_receiver_fences"), 0);
}

#[tokio::test]
async fn missing_manifest_and_malformed_info_never_install_protections_or_receipts() {
    let (dir, descriptor, state) = setup();
    let hub = Hub::default();
    let params = request(ID, [0; 32]);
    assert_eq!(command(&state, "cut.takeover", &params).unwrap(), started());
    drive(&state, &hub, &dir.0).await;
    assert_eq!(
        cut_status(&state, &params),
        failure(false, None, "cut_object_missing")
    );
    let id = [5; 16];
    hub.objects
        .set_malformed_meta(object(id, ObjectIndex::Manifest));
    let params = request(id, [0; 32]);
    command(&state, "cut.takeover", &params).unwrap();
    drive(&state, &hub, &dir.0).await;
    assert_eq!(
        cut_status(&state, &params),
        failure(false, None, "verify_failed")
    );
    assert_eq!(count(&db(&descriptor), "session_hub_object_receipts"), 0);
    assert_eq!(count(&db(&descriptor), "session_hub_receiver_fences"), 0);
}

#[tokio::test]
async fn receiver_retries_compaction_and_waits_for_writer_lane_before_fencing() {
    let (dir, descriptor, state) = setup();
    let store = state.store.as_ref().unwrap();
    let db = db(&descriptor);
    let hub = Hub::default();
    let params = publish_manifest(&hub, ID, vec![item(0, A, b"", &[(1, b"a")], 1)]).await;
    publish(&hub, ID, ObjectIndex::Stream(0), b"a").await;
    command(&state, "cut.takeover", &params).unwrap();
    let plan = json!({"Plan":{"kind":"compaction","covered_through":0,"last_seq":0,"retention_floor":1,"lease_term":1,"account_generation":1,"token_seq":1,"token_header_hash":vec![0;32],"signed_token_header":[],"objects":[],"memberships":[]}});
    db.execute(
        "INSERT INTO writer_fold_state(session_ref,pending_fold) VALUES(?1,?2)",
        rusqlite::params![SESSION, serde_json::to_vec(&plan).unwrap()],
    )
    .unwrap();
    drive(&state, &hub, &dir.0).await;
    assert_eq!(cut_status(&state, &params), initial_status());
    assert_eq!(count(&db, "session_hub_object_receipts"), 0);
    assert_eq!(count(&db, "session_hub_receiver_fences"), 0);
    db.execute("DELETE FROM writer_fold_state", []).unwrap();
    let lane = state.session_lane_for(SESSION);
    let (entered_tx, entered_rx) = tokio::sync::oneshot::channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel();
    let writer = std::thread::spawn(move || {
        let _guard = lane.lock().unwrap();
        entered_tx.send(()).unwrap();
        release_rx.recv().unwrap();
    });
    entered_rx.await.unwrap();
    drive(&state, &hub, &dir.0).await;
    assert_eq!(cut_status(&state, &params), initial_status());
    assert_eq!(store.session_cut_fence(SESSION).unwrap(), None);
    release_tx.send(()).unwrap();
    writer.join().unwrap();
    drive(&state, &hub, &dir.0).await;
    assert_eq!(cut_status(&state, &params)["takeover"]["state"], "taken");
    assert_eq!(
        store.session_hub_writer_refusal(SESSION).unwrap(),
        Some("cut_pending_handoff")
    );
}

#[tokio::test]
async fn unlisted_stream_or_another_receivers_fence_installs_nothing() {
    for unlisted in [true, false] {
        let (dir, descriptor, state) = setup();
        let store = state.store.as_ref().unwrap();
        let db = db(&descriptor);
        let hub = Hub::default();
        let original_fences = u64::from(!unlisted);
        if unlisted {
            append_at(store, B, 3, 0, b"other");
        } else {
            let first = publish_manifest(&hub, [3; 16], vec![item(0, A, b"", &[], 0)]).await;
            publish(&hub, [3; 16], ObjectIndex::Stream(0), b"").await;
            command(&state, "cut.takeover", &first).unwrap();
            drive(&state, &hub, &dir.0).await;
            assert_eq!(cut_status(&state, &first)["takeover"]["state"], "taken");
        }
        let params = publish_manifest(&hub, ID, vec![item(0, A, b"", &[], 0)]).await;
        command(&state, "cut.takeover", &params).unwrap();
        drive(&state, &hub, &dir.0).await;
        assert_eq!(
            cut_status(&state, &params),
            failure(false, None, "cut_import_conflict")
        );
        for table in [
            "session_hub_receiver_fences",
            "session_hub_receiver_reservations",
            "session_hub_payload_pins",
        ] {
            assert_eq!(count(&db, table), original_fences);
        }
        assert_eq!(
            count(&db, "session_hub_object_receipts"),
            original_fences * 2
        );
    }
}

#[tokio::test]
async fn blocked_download_does_not_hold_the_store_and_aborted_job_commits_nothing() {
    let (dir, descriptor, state) = setup();
    let state = Arc::new(state);
    let db = db(&descriptor);
    let hub = Hub::default();
    let params = publish_manifest(&hub, ID, vec![]).await;
    command(&state, "cut.takeover", &params).unwrap();
    let gate = Arc::new(Gate::default());
    hub.objects
        .inject(Operation::Get, Fault::Block(Arc::clone(&gate)));
    let run = drive(&state, &hub, &dir.0);
    let abort = async {
        gate.entered().await;
        assert_eq!(cut_status(&state, &params), initial_status());
        assert_eq!(count(&db, "session_hub_receiver_fences"), 0);
        assert_eq!(
            command(&state, "cut.read", &params).unwrap_err(),
            json!({"error":"cut_not_published"})
        );
        assert_eq!(
            read_session(&state, ID, A, 0).unwrap_err()["error"],
            "cut_import_pending"
        );
        assert_eq!(
            command(&state, "cut.accept", &params).unwrap_err()["error"],
            "cut_takeover_incomplete"
        );
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(5), start_abort(&state, &params))
                .await
                .unwrap()
                .unwrap(),
            aborted()
        );
        // Aborting does not need the hub to answer. Releasing the gate late
        // cannot verify the manifest or take the cut.
        gate.release();
    };
    tokio::join!(run, abort);
    assert_eq!(
        cut_status(&state, &params),
        json!({"state":"pending","takeover":{"state":"aborted","manifestVerified":false}})
    );
    assert_eq!(
        command(&state, "cut.takeover", &params).unwrap(),
        json!({"takeover":"aborted","index":null,"code":null,"detail":null})
    );
    assert_eq!(count(&db, "session_hub_object_receipts"), 0);
    assert_eq!(count(&db, "session_hub_latches"), 0);
    assert_eq!(
        command(&state, "cut.read", &params).unwrap_err(),
        json!({"error":"cut_not_published"})
    );
    assert_eq!(command(&state, "cut.release", &params).unwrap(), aborted());
    assert_eq!(command(&state, "cut.abort", &params).unwrap(), aborted());
    drive(&state, &hub, &dir.0).await;
    assert_eq!(hub.opens.load(Ordering::Relaxed), 1);
    drop(state);
    let restarted = EngramState {
        store: Some(EngramStore::open(&descriptor).unwrap()),
        ..Default::default()
    };
    assert_eq!(
        command(&restarted, "cut.accept", &params).unwrap_err()["error"],
        "cut_takeover_closed"
    );
    assert_eq!(
        read_session(&restarted, ID, A, 0).unwrap_err()["error"],
        "cut_takeover_closed"
    );
}

#[tokio::test]
async fn manifest_fetch_finishing_after_abort_transaction_cannot_install_protections() {
    let (dir, descriptor, state) = setup();
    let store = state.store.as_ref().unwrap();
    let hub = Hub::default();
    let params = publish_manifest(&hub, ID, vec![item(0, A, b"", &[], 0)]).await;
    command(&state, "cut.takeover", &params).unwrap();
    let gate = Arc::new(Gate::default());
    hub.objects
        .inject(Operation::Get, Fault::Block(Arc::clone(&gate)));
    tokio::join!(drive(&state, &hub, &dir.0), async {
        gate.entered().await;
        // Let the network reply win the race with the cancellation signal.
        // The committed abort still has to fence off the manifest transaction.
        store.abort_hub_takeover(ID).unwrap();
        gate.release();
    });
    let db = db(&descriptor);
    assert_eq!(
        cut_status(&state, &params),
        json!({"state":"pending","takeover":{"state":"aborted","manifestVerified":false}})
    );
    for table in [
        "session_hub_receiver_fences",
        "session_hub_receiver_reservations",
        "session_hub_payload_pins",
        "session_hub_object_receipts",
    ] {
        assert_eq!(count(&db, table), 0, "{table}");
    }
}

#[tokio::test]
async fn disk_full_missing_and_bad_streams_never_change_the_stream() {
    for code in ["receiver_disk_full", "cut_object_missing", "verify_failed"] {
        let (dir, descriptor, state) = setup();
        let store = state.store.as_ref().unwrap();
        let db = db(&descriptor);
        let hub = Hub::default();
        let params =
            publish_manifest(&hub, ID, vec![item(0, A, b"", &[(1, b"authentic")], 10)]).await;
        if code != "cut_object_missing" {
            publish(&hub, ID, ObjectIndex::Stream(0), b"different").await;
        }
        command(&state, "cut.takeover", &params).unwrap();
        seed_in_place_job(&db, ID);
        tick(&state, store, &hub, &dir.0, |_: &Path| {
            Ok(if code == "receiver_disk_full" {
                0
            } else {
                u64::MAX
            })
        })
        .await
        .unwrap();
        assert_eq!(cut_status(&state, &params), failure(true, Some(0), code));
        assert_eq!(count(&db, "session_hub_object_receipts"), 1);
        assert_eq!(count(&db, engram_store::test_history_tables().index), 0);
        assert_eq!(count(&db, engram_store::test_history_tables().records), 0);
        assert!(store.session_stream_offsets(SESSION).unwrap().is_empty());
        assert_eq!(store.session_sequence_floor(SESSION).unwrap(), 0);
        assert!(!dir.0.join(crate::hex16(&ID)).exists());
    }
}

#[tokio::test]
async fn restart_discards_partial_ciphertext_and_resumes_at_first_pending_stream() {
    restart_during_download(false).await;
}

#[tokio::test]
async fn staged_restart_resumes_at_first_pending_stream_without_exposing_rows() {
    restart_during_download(true).await;
}

async fn restart_during_download(staged: bool) {
    let (dir, descriptor, state) = setup();
    let store = state.store.as_ref().unwrap();
    let root = dir.0.join("hub-import");
    let spool = root.join(crate::hex16(&ID));
    let hub = Hub::default();
    let payload = vec![b'v'; FRAME_PLAIN_LEN * 8 + 7];
    let parts: Vec<_> = payload
        .chunks(FRAME_PLAIN_LEN)
        .enumerate()
        .map(|(n, data)| (n as u64 + 2, data))
        .collect();
    let params = publish_manifest(
        &hub,
        ID,
        vec![
            item(0, A, b"", &[(1, b"first")], 20),
            item(1, B, b"", &parts, 20),
        ],
    )
    .await;
    publish(&hub, ID, ObjectIndex::Stream(0), b"first").await;
    publish(&hub, ID, ObjectIndex::Stream(1), &payload).await;
    command(&state, "cut.takeover", &params).unwrap();
    if !staged {
        seed_in_place_job(&db(&descriptor), ID);
    }
    let gate = Arc::new(Gate::default());
    hub.objects
        .pause_read(object(ID, ObjectIndex::Stream(1)), 1, Arc::clone(&gate));
    let mut download = Box::pin(drive(&state, &hub, &root));
    tokio::select! {
        () = &mut download => panic!("second stream should still be downloading"),
        () = gate.entered() => {},
    }
    assert_eq!(
        cut_status(&state, &params),
        json!({"state":"sealed","takeover":{"state":"in_progress","manifestVerified":true,"streams":[{"index":0,"state":"imported"},{"index":1,"state":"pending"}]}})
    );
    let path = spool.join("stream.frames");
    let ciphertext = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let wire = std::fs::read(&path).unwrap();
            if wire.len() == FRAME_WIRE_LEN {
                break wire;
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .unwrap();
    assert!(!ciphertext.windows(32).any(|part| part == [b'v'; 32]));
    assert_eq!(
        FrameOpener::new(&KEY, &ID, ObjectIndex::Stream(1))
            .open_frame(&ciphertext, false)
            .unwrap(),
        payload[..FRAME_PLAIN_LEN]
    );
    assert_eq!(
        store.session_wal_page(SESSION, 1, 20).unwrap().len(),
        usize::from(!staged)
    );
    drop(download);
    assert!(!spool.exists());
    // A process crash bypasses Drop. Recreate exactly what was on disk when
    // the second frame was blocked, then reopen the database as at startup.
    std::fs::create_dir_all(&spool).unwrap();
    std::fs::write(&path, ciphertext).unwrap();
    spool::sweep(&root);
    assert!(!spool.exists());
    drop(state);
    let reopened = EngramState {
        store: Some(EngramStore::open(&descriptor).unwrap()),
        ..Default::default()
    };
    let gets = hub
        .objects
        .calls()
        .iter()
        .filter(|&&op| op == Operation::Get)
        .count();
    drive(&reopened, &hub, &root).await;
    assert_eq!(
        hub.objects
            .calls()
            .iter()
            .filter(|&&op| op == Operation::Get)
            .count()
            - gets,
        2,
        "fetch the pinned manifest and pending stream only"
    );
    assert_eq!(hub.opens.load(Ordering::Relaxed), 2);
    assert_eq!(cut_status(&reopened, &params)["takeover"]["state"], "taken");
    if staged {
        assert!(reopened
            .store
            .as_ref()
            .unwrap()
            .session_wal_page(SESSION, 1, 20)
            .unwrap()
            .is_empty());
        command(&reopened, "cut.accept", &params).unwrap();
    }
    let wal = reopened
        .store
        .as_ref()
        .unwrap()
        .session_wal_page(SESSION, 1, 20)
        .unwrap();
    assert_eq!(wal.len(), 10);
    for ((seq, raw), (expected_seq, part)) in wal.iter().skip(1).zip(parts) {
        assert_eq!(*seq, expected_seq);
        assert_eq!(crate::session::records::decode(raw).unwrap()[0].bytes, part);
    }
    assert!(!spool.exists());
}

#[tokio::test]
async fn move_back_conflicting_history_never_changes_wal_index_floor_end_or_progress() {
    for conflict in [
        "straddle",
        "bad_bytes",
        "bad_index",
        "other_range",
        "other_stream",
        "beyond_end",
        "unexpected_boundary",
        "wrong_floor_state",
        "floor_not_boundary",
    ] {
        let (dir, descriptor, state) = setup();
        let store = state.store.as_ref().unwrap();
        let db = db(&descriptor);
        let hub = Hub::default();
        let mut items = vec![item(0, A, b"abc", &[(3, b"def"), (4, b"ghi")], 12)];
        match conflict {
            "straddle" => append_at(store, A, 1, 0, b"abcde"),
            "bad_bytes" => {
                append_at(store, A, 1, 0, b"abc");
                append_at(store, A, 3, 3, b"def");
                db.execute(
                    &format!(
                        "UPDATE {records} SET bytes=zeroblob(length(bytes)) WHERE seq=3",
                        records = engram_store::test_history_tables().records
                    ),
                    [],
                )
                .unwrap();
            }
            "bad_index" => {
                append_at(store, A, 1, 0, b"abc");
                append_at(store, A, 3, 3, b"xyz");
                db.execute(
                    &format!(
                        "DELETE FROM {records} WHERE seq=3",
                        records = engram_store::test_history_tables().records
                    ),
                    [],
                )
                .unwrap();
            }
            "other_range" => {
                append_at(store, A, 3, 0, b"abc");
                // With history beyond the floor, seq 3 cannot be reassigned
                // from the retained local checkpoint to the incoming suffix.
                append_at(store, A, 5, 3, b"def");
            }
            "other_stream" => {
                append_at(store, B, 3, 0, b"side");
                items.push(item(1, B, b"", &[(2, b"side")], 12));
            }
            "beyond_end" => append_at(store, A, 1, 0, b"abcdefghijkl"),
            "unexpected_boundary" => {
                append_at(store, A, 1, 0, b"abc");
                append_at(store, A, 2, 3, b"def");
            }
            "wrong_floor_state" | "floor_not_boundary" => {
                let offset = if conflict == "wrong_floor_state" {
                    6
                } else {
                    7
                };
                db.execute(
                    &format!(
                        "INSERT INTO {floors} VALUES(?1,?2,?3,?4,?5)",
                        floors = engram_store::test_history_tables().floors
                    ),
                    rusqlite::params![SESSION, A, offset, [0u8; 32], vec![0u8; offset as usize]],
                )
                .unwrap();
            }
            _ => unreachable!(),
        }
        let read_state = || {
            [
            &format!("SELECT json_group_array(json_array(hex(session_ref),seq,hex(bytes))) FROM {records}", records = engram_store::test_history_tables().records),
            &format!("SELECT json_group_array(json_array(seq,stream,start_offset,end_offset,hex(sha_chaining),hex(sha_tail))) FROM {index}", index = engram_store::test_history_tables().index),
            &format!("SELECT json_group_array(json_array(stream,end_offset)) FROM {offsets}", offsets = engram_store::test_history_tables().offsets),
            &format!("SELECT json_group_array(json_array(stream,floor,hex(sha_chaining),hex(sha_tail))) FROM {floors}", floors = engram_store::test_history_tables().floors),
        ].map(|sql| db.query_row(sql,[],|r|r.get::<_,String>(0)).unwrap())
        };
        let before = read_state();
        let params = publish_manifest(&hub, ID, items).await;
        publish(&hub, ID, ObjectIndex::Stream(0), b"defghi").await;
        command(&state, "cut.takeover", &params).unwrap();
        seed_in_place_job(&db, ID);
        drive(&state, &hub, &dir.0).await;
        assert_eq!(
            cut_status(&state, &params),
            failure(true, Some(0), "cut_import_conflict"),
            "{conflict}"
        );
        assert_eq!(read_state(), before, "{conflict}");
        assert_eq!(count(&db, "session_hub_object_receipts"), 1);
        assert_eq!(store.session_sequence_floor(SESSION).unwrap(), 0);
        assert!(store
            .hub_takeover(ID)
            .unwrap()
            .unwrap()
            .imported
            .iter()
            .all(|imported| !imported));
        assert!(!dir.0.join(crate::hex16(&ID)).exists());
    }
}

/// This computer had trimmed more than the sender kept. The module goes on with
/// what was sealed, so it has to be able to read all of that.
#[tokio::test]
async fn move_back_starts_at_the_sealed_floor_below_a_higher_one_here() {
    let (dir, descriptor, state) = setup();
    let store = state.store.as_ref().unwrap();
    let db = db(&descriptor);
    let hub = Hub::default();
    append_at(store, A, 1, 0, b"abc");
    append_at(store, A, 3, 3, b"def");
    db.execute(&format!("INSERT INTO {floors} SELECT session_ref,stream,end_offset,sha_chaining,sha_tail FROM {index} WHERE seq=3", floors = engram_store::test_history_tables().floors, index = engram_store::test_history_tables().index),[]).unwrap();
    db.execute(
        &format!(
            "DELETE FROM {records};",
            records = engram_store::test_history_tables().records
        ),
        [],
    )
    .unwrap();
    db.execute(
        &format!(
            "DELETE FROM {index};",
            index = engram_store::test_history_tables().index
        ),
        [],
    )
    .unwrap();
    store.raise_session_sequence_floor(SESSION, 20).unwrap();
    let params = publish_manifest(
        &hub,
        ID,
        vec![item(0, A, b"abc", &[(3, b"def"), (4, b"ghi")], 12)],
    )
    .await;
    publish(&hub, ID, ObjectIndex::Stream(0), b"defghi").await;
    command(&state, "cut.takeover", &params).unwrap();
    seed_in_place_job(&db, ID);
    drive(&state, &hub, &dir.0).await;
    assert_eq!(cut_status(&state, &params)["takeover"]["state"], "taken");
    let wal = store.session_wal_page(SESSION, 1, 10).unwrap();
    let records: Vec<_> = wal
        .iter()
        .map(|(seq, raw)| {
            let mut records = crate::session::records::decode(raw).unwrap();
            (*seq, records.remove(0).bytes)
        })
        .collect();
    assert_eq!(records, [(3, b"def".to_vec()), (4, b"ghi".to_vec())]);
    assert_eq!(store.session_sequence_floor(SESSION).unwrap(), 20);
    let floor: i64 = db
        .query_row(
            &format!(
                "SELECT floor FROM {floors}",
                floors = engram_store::test_history_tables().floors
            ),
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(floor, 3);
    let read = read_session(&state, ID, A, 3).unwrap();
    assert_eq!(read["floor"], 3);
    assert_eq!(read["bytes"], crate::hex_bytes(b"defghi"));
    let cut = command(&state, "cut.read", &params).unwrap();
    assert_eq!(cut["items"][0]["floor"], read["floor"]);
}

#[tokio::test]
async fn what_comes_back_whole_is_readable_whatever_floor_was_signed() {
    for signed in [None, Some(3)] {
        let (dir, descriptor, state) = setup();
        let store = state.store.as_ref().unwrap();
        let db = db(&descriptor);
        let hub = Hub::default();
        append_at(store, A, 1, 0, b"abc");
        append_at(store, A, 3, 3, b"def");
        append_at(store, A, 4, 6, b"ghi");
        if let Some(floor) = signed {
            let mut running = RunningSha256::new();
            running.update(b"abc");
            let state = engram_store::SessionConfirmedState {
                last_seq: 4,
                streams: vec![engram_core::commit::SessionStream {
                    label: A.into(),
                    floor,
                    end: 9,
                    sha_chaining: running.chaining_value(),
                    sha_tail: running.tail().to_vec(),
                }],
                reservations: Default::default(),
            };
            db.execute(
                "INSERT INTO session_confirmed_state(session_ref,data) VALUES(?1,?2)",
                rusqlite::params![SESSION, serde_json::to_vec(&state).unwrap()],
            )
            .unwrap();
        }
        // The stream had moved away and was then deleted here.
        assert_eq!(
            store
                .discard_session_stream(SESSION, A, false, false)
                .unwrap(),
            9
        );
        assert_eq!(count(&db, "session_local_only_floors"), 1);
        let params = publish_manifest(
            &hub,
            ID,
            vec![item(
                0,
                A,
                b"",
                &[(1, b"abc"), (3, b"def"), (4, b"ghi")],
                12,
            )],
        )
        .await;
        publish(&hub, ID, ObjectIndex::Stream(0), b"abcdefghi").await;
        command(&state, "cut.takeover", &params).unwrap();
        seed_in_place_job(&db, ID);
        drive(&state, &hub, &dir.0).await;
        assert_eq!(cut_status(&state, &params)["takeover"]["state"], "taken");
        let read = read_session(&state, ID, A, 0).unwrap();
        assert_eq!(read["floor"], 0, "{signed:?}");
        assert_eq!(read["bytes"], crate::hex_bytes(b"abcdefghi"), "{signed:?}");
        let cut = command(&state, "cut.read", &params).unwrap();
        assert_eq!(cut["items"][0]["floor"], 0);
        for table in ["session_local_only_floors", "session_discard_requests"] {
            assert_eq!(count(&db, table), 0, "{table}");
        }
    }
}

#[tokio::test]
async fn an_empty_cut_is_taken_as_soon_as_the_manifest_verifies() {
    let (dir, descriptor, state) = setup();
    let hub = Hub::default();
    let params = publish_manifest(&hub, ID, vec![]).await;
    assert_eq!(command(&state, "cut.takeover", &params).unwrap(), started());
    drive(&state, &hub, &dir.0).await;
    assert_eq!(
        cut_status(&state, &params),
        json!({"state":"sealed","takeover":{"state":"taken","manifestVerified":true,"streams":[]}})
    );
    assert_eq!(count(&db(&descriptor), "session_hub_object_receipts"), 1);
    assert_eq!(
        command(&state, "cut.takeover", &params).unwrap(),
        json!({"takeover":"taken","index":null,"code":null,"detail":null})
    );
    assert_eq!(
        command(&state, "cut.read", &params).unwrap(),
        json!({"author":crate::hex16(&AUTHOR),"items":[]})
    );
    assert_eq!(
        read_session(&state, ID, A, 0).unwrap_err(),
        json!({"error":"cut_item_missing"})
    );
    assert_eq!(
        command(&state, "cut.release", &params).unwrap_err(),
        json!({"error":"cut_takeover_incomplete"})
    );
    assert_eq!(
        command(&state, "cut.accept", &params).unwrap(),
        json!({"lifted":[]})
    );
    assert_eq!(command(&state, "cut.release", &params).unwrap(), released());
    assert_eq!(
        command(&state, "cut.read", &params).unwrap_err(),
        json!({"error":"cut_not_published"})
    );
    assert_eq!(
        command(&state, "cut.accept", &params).unwrap(),
        json!({"lifted":[]})
    );
    let unknown = json!({"cutId":crate::hex16(&[99; 16])});
    for method in ["cut.read", "cut.status", "cut.abort"] {
        assert_eq!(
            command(&state, method, &unknown).unwrap_err()["error"],
            "not_found"
        );
    }
    assert_eq!(
        read_session(&state, [99; 16], A, 0).unwrap_err(),
        json!({"error":"cut_not_published"})
    );
}

#[tokio::test]
async fn abort_during_a_stream_discards_its_spool_and_never_records_the_receipt() {
    let (dir, descriptor, state) = setup();
    let state = Arc::new(state);
    let root = dir.0.join("hub-import");
    let spool = root.join(crate::hex16(&ID));
    let hub = Hub::default();
    let payload = vec![b'x'; FRAME_PLAIN_LEN + 1];
    let params = publish_manifest(&hub, ID, vec![item(0, A, b"", &[(1, &payload)], 1)]).await;
    publish(&hub, ID, ObjectIndex::Stream(0), &payload).await;
    command(&state, "cut.takeover", &params).unwrap();
    let gate = Arc::new(Gate::default());
    hub.objects
        .pause_read(object(ID, ObjectIndex::Stream(0)), 1, Arc::clone(&gate));
    let db = db(&descriptor);
    tokio::join!(drive(&state, &hub, &root), async {
        gate.entered().await;
        assert!(spool.join("stream.frames").is_file());
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(5), start_abort(&state, &params))
                .await
                .unwrap()
                .unwrap(),
            aborted()
        );
        gate.release();
    });
    assert_eq!(
        cut_status(&state, &params),
        json!({"state":"sealed","takeover":{"state":"aborted","manifestVerified":true}})
    );
    assert_eq!(count(&db, "session_hub_object_receipts"), 1);
    assert_eq!(count(&db, engram_store::test_history_tables().records), 0);
    assert!(!spool.exists());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn abort_waits_for_a_slow_local_import_step_then_cleans_up() {
    let (dir, descriptor, state) = setup();
    let state = Arc::new(state);
    let root = dir.0.join("hub-import");
    let hub = Hub::default();
    let params = publish_manifest(&hub, ID, vec![item(0, A, b"", &[(1, b"data")], 1)]).await;
    publish(&hub, ID, ObjectIndex::Stream(0), b"data").await;
    command(&state, "cut.takeover", &params).unwrap();
    let entered = Arc::new(Notify::new());
    let (resume, slow) = std::sync::mpsc::channel();
    let worker = tokio::spawn({
        let state = Arc::clone(&state);
        let entered = Arc::clone(&entered);
        let root = root.clone();
        async move {
            let slow = Mutex::new(slow);
            tick(&state, state.store.as_ref().unwrap(), &hub, &root, |_| {
                entered.notify_one();
                slow.lock()
                    .unwrap()
                    .recv_timeout(Duration::from_secs(10))
                    .unwrap();
                Ok(u64::MAX)
            })
            .await
            .unwrap();
        }
    });
    tokio::time::timeout(Duration::from_secs(5), entered.notified())
        .await
        .unwrap();
    let mut abort = start_abort(&state, &params);
    tokio::time::timeout(Duration::from_secs(5), async {
        while cut_status(&state, &params)["takeover"]["state"] != "aborted" {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert!(tokio::time::timeout(Duration::from_millis(50), &mut abort)
        .await
        .is_err());
    resume.send(()).unwrap();
    assert_eq!(abort.await.unwrap(), aborted());
    worker.await.unwrap();
    assert_eq!(
        count(
            &db(&descriptor),
            engram_store::test_history_tables().records
        ),
        0
    );
    assert!(!root.join(crate::hex16(&ID)).exists());
}

#[tokio::test(start_paused = true)]
async fn accept_and_cut_reads_follow_import_progress_and_abort_keeps_imported_rows() {
    let (dir, descriptor, state) = setup();
    let store = state.store.as_ref().unwrap();
    let db = db(&descriptor);
    let hub = Hub::default();
    // The manifest's object order does not have to match the cut item's sort order.
    let params = publish_manifest(
        &hub,
        ID,
        vec![
            item(0, B, b"", &[], 2),
            item(1, A, b"old", &[(2, b"missing")], 2),
        ],
    )
    .await;
    publish(&hub, ID, ObjectIndex::Stream(0), b"").await;
    command(&state, "cut.takeover", &params).unwrap();
    seed_in_place_job(&db, ID);
    let gate = Arc::new(Gate::default());
    hub.objects
        .inject(Operation::Get, Fault::Block(Arc::clone(&gate)));
    tokio::join!(drive(&state, &hub, &dir.0), async {
        gate.entered().await;
        assert_eq!(
            command(&state, "cut.accept", &params).unwrap_err()["error"],
            "cut_takeover_incomplete"
        );
        assert_eq!(
            read_session(&state, ID, A, 0).unwrap_err()["error"],
            "cut_import_pending"
        );
        gate.release();
    });
    assert_eq!(
        cut_status(&state, &params),
        failure(true, Some(1), "cut_object_missing")
    );
    assert_eq!(
        command(&state, "cut.accept", &params).unwrap_err()["error"],
        "cut_takeover_closed"
    );
    assert_eq!(
        command(&state, "cut.release", &params).unwrap_err()["error"],
        "cut_takeover_closed"
    );
    assert_eq!(
        read_session(&state, ID, A, 0).unwrap_err()["error"],
        "cut_takeover_closed"
    );
    let cut = command(&state, "cut.read", &params).unwrap();
    let items = cut["items"].as_array().unwrap();
    assert_eq!(items.len(), 2);
    assert_eq!(items[0]["stream"], B);
    assert_eq!(items[0]["floor"], 0);
    assert_eq!(items[1]["stream"], A);
    assert_eq!(items[1]["floor"], 3);
    assert_eq!(
        read_session(&state, ID, B, 0).unwrap(),
        json!({"bytes":"","fromOffset":0,"endOffset":0,"streamEnd":0,
        "digest":crate::hex_bytes(&Sha256::digest([])),"floor":0,
        "midstate":{"chaining":crate::hex_bytes(&RunningSha256::new().chaining_value()),"tail":""}})
    );
    assert_eq!(command(&state, "cut.abort", &params).unwrap(), aborted());
    for table in [
        "session_hub_receiver_fences",
        "session_hub_receiver_reservations",
        "session_hub_payload_pins",
        "session_hub_outstanding_deletes",
    ] {
        assert_eq!(count(&db, table), 0, "{table}");
    }
    assert_eq!(count(&db, engram_store::test_history_tables().offsets), 1);
    assert_eq!(count(&db, "session_hub_latches"), 1);
    assert_eq!(
        store.session_hub_writer_refusal(SESSION).unwrap(),
        Some("container_handed_off")
    );
    assert_eq!(
        read_session(&state, ID, B, 0).unwrap_err()["error"],
        "cut_takeover_closed"
    );
    assert!(!hub.objects.calls().contains(&Operation::Release));
}

#[tokio::test]
async fn receiver_release_after_restart_queues_exact_receipts_once_and_drops_reservation_and_pin() {
    let (dir, descriptor, state) = setup();
    let hub = Hub::default();
    let params = publish_manifest(&hub, ID, vec![item(0, A, b"old", &[(4, b"new")], 4)]).await;
    publish(&hub, ID, ObjectIndex::Stream(0), b"new").await;
    command(&state, "cut.takeover", &params).unwrap();
    drive(&state, &hub, &dir.0).await;
    let store = state.store.as_ref().unwrap();
    let db = db(&descriptor);
    assert_eq!(
        command(&state, "cut.release", &params).unwrap_err()["error"],
        "cut_takeover_incomplete"
    );
    assert_eq!(store.hub_outstanding_delete_count().unwrap(), 0);
    assert_eq!(
        read_session(&state, ID, A, 3).unwrap(),
        json!({"bytes":"6e6577","fromOffset":3,"endOffset":6,"streamEnd":6,
        "digest":crate::hex_bytes(&Sha256::digest(b"oldnew")), "floor":3,
        "midstate":{"chaining":crate::hex_bytes(&RunningSha256::new().chaining_value()),"tail":"6f6c64"}})
    );
    assert_eq!(
        command(&state, "cut.accept", &params).unwrap(),
        json!({"lifted":[]})
    );
    assert_eq!(
        command(&state, "cut.abort", &params).unwrap_err()["error"],
        "cut_takeover_closed"
    );
    assert_eq!(count(&db, "session_hub_receiver_fences"), 0);
    assert_eq!(count(&db, "session_hub_receiver_reservations"), 1);
    assert_eq!(count(&db, "session_hub_payload_pins"), 1);
    assert_eq!(count(&db, "session_accepted_hub_imports"), 1);
    drop(state);
    let state = EngramState {
        store: Some(EngramStore::open(&descriptor).unwrap()),
        ..Default::default()
    };
    let store = state.store.as_ref().unwrap();
    let before = hub.objects.calls();
    assert_eq!(command(&state, "cut.release", &params).unwrap(), released());
    assert_eq!(hub.objects.calls(), before);
    assert_eq!(count(&db, "session_hub_receiver_reservations"), 0);
    assert_eq!(count(&db, "session_hub_payload_pins"), 0);
    assert_eq!(count(&db, "session_accepted_hub_imports"), 1);
    assert_eq!(
        read_session(&state, ID, A, 3).unwrap_err()["error"],
        "cut_takeover_closed"
    );
    let deletes = store.hub_outstanding_deletes().unwrap();
    let mut receipts = db
        .prepare("SELECT name,chunk_token FROM session_hub_object_receipts ORDER BY name")
        .unwrap();
    let receipts = receipts
        .query_map([], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
        })
        .unwrap()
        .collect::<rusqlite::Result<Vec<_>>>()
        .unwrap();
    assert_eq!(deletes.len(), 2);
    for (delete, (name, token)) in deletes.iter().zip(receipts) {
        assert_eq!((&delete.name, &delete.chunk_token), (&name, &token));
        assert!(delete.complete);
    }
    release_objects(store, &hub).await.unwrap();
    assert!(hub.objects.is_empty());
    drop(state);
    let restarted = EngramState {
        store: Some(EngramStore::open(&descriptor).unwrap()),
        ..Default::default()
    };
    assert_eq!(
        command(&restarted, "cut.release", &params).unwrap(),
        released()
    );
    assert_eq!(
        restarted
            .store
            .as_ref()
            .unwrap()
            .hub_outstanding_delete_count()
            .unwrap(),
        0
    );
}

#[tokio::test(start_paused = true)]
async fn transient_store_failure_rolls_back_the_stream_and_retries_on_the_next_tick() {
    let (dir, descriptor, state) = setup();
    let store = state.store.as_ref().unwrap();
    let db = db(&descriptor);
    let hub = Hub::default();
    let params = publish_manifest(
        &hub,
        ID,
        vec![item(0, A, b"floor", &[(3, b"first"), (4, b"second")], 9)],
    )
    .await;
    publish(&hub, ID, ObjectIndex::Stream(0), b"firstsecond").await;
    command(&state, "cut.takeover", &params).unwrap();
    seed_in_place_job(&db, ID);
    db.execute_batch(&format!(
        "CREATE TRIGGER reject_second_record BEFORE INSERT ON {index}
        WHEN NEW.seq=4 BEGIN SELECT RAISE(ABORT, 'write failure'); END;",
        index = engram_store::test_history_tables().index
    ))
    .unwrap();
    drive(&state, &hub, &dir.0).await;
    assert_eq!(
        cut_status(&state, &params),
        json!({"state":"sealed","takeover":{"state":"in_progress","manifestVerified":true,
            "streams":[{"index":0,"state":"pending"}]}})
    );
    for table in [
        engram_store::test_history_tables().floors,
        "session_local_only_floors",
        engram_store::test_history_tables().records,
        engram_store::test_history_tables().offsets,
        engram_store::test_history_tables().index,
        "session_sequence_floors",
    ] {
        assert_eq!(count(&db, table), 0, "{table}");
    }
    assert_eq!(count(&db, "session_hub_object_receipts"), 1);
    assert_eq!(store.hub_takeover(ID).unwrap().unwrap().imported, [false]);
    assert!(!dir.0.join(crate::hex16(&ID)).exists());
    db.execute("DROP TRIGGER reject_second_record", []).unwrap();
    tokio::time::advance(Duration::from_secs(1)).await;
    drive(&state, &hub, &dir.0).await;
    assert_eq!(cut_status(&state, &params)["takeover"]["state"], "taken");
    assert_eq!(count(&db, "session_hub_object_receipts"), 2);
    assert_eq!(store.session_sequence_floor(SESSION).unwrap(), 9);
}

#[tokio::test]
async fn a_never_enrolled_receiver_imports_with_only_the_bus_seal_key() {
    let (dir, _, mut state) = setup();
    // Startup creates the handle for every SQLite store, even without keys.
    state.keystore = Some(crate::keystore::KeystoreFile::for_module(
        &dir.0,
        &state.connection_file_path,
    ));
    assert!(state.enrollment_checked().unwrap().is_none());
    let hub = Hub::default();
    let params = publish_manifest(&hub, ID, vec![item(0, A, b"", &[(1, b"local")], 1)]).await;
    publish(&hub, ID, ObjectIndex::Stream(0), b"local").await;
    command(&state, "cut.takeover", &params).unwrap();
    drive(&state, &hub, &dir.0.join("hub-import")).await;
    assert_eq!(cut_status(&state, &params)["takeover"]["state"], "taken");
    assert_eq!(hub.opens.load(Ordering::Relaxed), 1);
    assert!(state.enrollment_checked().unwrap().is_none());
}

#[tokio::test(start_paused = true)]
async fn hub_stream_restarts_after_blips_and_only_fails_once_retries_are_exhausted() {
    for (errors, waits) in [(2, 5), (4, 20)] {
        let (dir, descriptor, state) = setup();
        let store = state.store.as_ref().unwrap();
        let hub = Hub::default();
        let payload = vec![b'x'; FRAME_PLAIN_LEN + 4];
        let params = publish_manifest(&hub, ID, vec![item(0, A, b"", &[(1, &payload)], 1)]).await;
        publish(&hub, ID, ObjectIndex::Stream(0), &payload).await;
        for _ in 0..errors {
            hub.objects
                .fail_read(object(ID, ObjectIndex::Stream(0)), 1, HubError::Unavailable);
        }
        command(&state, "cut.takeover", &params).unwrap();
        seed_in_place_job(&db(&descriptor), ID);
        let started = tokio::time::Instant::now();
        drive(&state, &hub, &dir.0).await;
        assert!(started.elapsed() >= Duration::from_secs(waits));
        // The manifest and key are reused, but each failed stream starts
        // a fresh get, including after one frame was already spooled.
        let gets = hub
            .objects
            .calls()
            .iter()
            .filter(|&&op| op == Operation::Get)
            .count();
        assert_eq!(gets, if errors == 2 { 4 } else { 5 });
        assert_eq!(hub.opens.load(Ordering::Relaxed), 1);
        assert!(!dir.0.join(crate::hex16(&ID)).exists());
        let wal = store.session_wal_page(SESSION, 1, 1).unwrap();
        if errors == 2 {
            assert_eq!(cut_status(&state, &params)["takeover"]["state"], "taken");
            assert_eq!(
                crate::session::records::decode(&wal[0].1).unwrap()[0].bytes,
                payload
            );
            assert_eq!(count(&db(&descriptor), "session_hub_object_receipts"), 2);
        } else {
            assert_eq!(
                cut_status(&state, &params),
                failure(true, Some(0), "hub_unavailable")
            );
            assert!(wal.is_empty());
            assert_eq!(count(&db(&descriptor), "session_hub_object_receipts"), 1);
        }
    }
}

#[tokio::test(start_paused = true)]
async fn abort_during_hub_backoff_prevents_the_next_attempt() {
    let (dir, descriptor, state) = setup();
    let hub = Hub::default();
    let params = publish_manifest(&hub, ID, vec![]).await;
    command(&state, "cut.takeover", &params).unwrap();
    let gate = Arc::new(Gate::default());
    hub.objects.inject(
        Operation::Get,
        Fault::BlockFail(Arc::clone(&gate), HubError::Unavailable),
    );
    let mut driver = Box::pin(drive(&state, &hub, &dir.0));
    tokio::select! {
        () = gate.entered() => {},
        () = &mut driver => panic!("manifest get did not wait for the test gate"),
    }
    gate.release();
    assert!(futures_util::poll!(&mut driver).is_pending());
    db(&descriptor)
        .execute(
            "UPDATE session_staged_takeover_jobs SET phase='aborted'",
            [],
        )
        .unwrap();
    driver.await;
    assert_eq!(
        hub.objects
            .calls()
            .iter()
            .filter(|&&op| op == Operation::Get)
            .count(),
        1
    );
    assert_eq!(cut_status(&state, &params)["takeover"]["state"], "aborted");
}
