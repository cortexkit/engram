use super::*;
use crate::hub_cut_jobs::Driver;
use std::result::Result;

mod returning_prefix;

#[derive(Default)]
struct MoveHub(MemoryHubObjects);

#[async_trait::async_trait]
impl HubAccess for MoveHub {
    async fn objects(&self) -> Result<&dyn HubObjects, HubError> {
        Ok(&self.0)
    }

    async fn receiver_key(&self, receiver: [u8; 16]) -> Result<[u8; 32], hub_keys::PeerKeyError> {
        assert!(matches!(receiver, AUTHOR | RECEIVER));
        Ok(x25519_dalek::x25519(
            [receiver[0] + 8; 32],
            x25519_dalek::X25519_BASEPOINT_BYTES,
        ))
    }

    fn fixture_content_key(&self) -> Option<zeroize::Zeroizing<[u8; 32]>> {
        // The in-memory vault returns the uploader's fixture key. The live
        // vault instead opens the envelope with the recipient's key.
        Some(zeroize::Zeroizing::new(KEY))
    }
}

#[async_trait::async_trait]
impl TakeoverAccess for MoveHub {
    async fn objects(&self) -> Result<&dyn HubObjects, HubError> {
        Ok(&self.0)
    }

    async fn open_key(
        &self,
        _: &SealedKey,
        identity: &CutIdentity,
    ) -> Result<zeroize::Zeroizing<[u8; 32]>, hub_keys::KeyFailure> {
        assert!(matches!(
            (identity.author_box, identity.receiver_box),
            (AUTHOR, RECEIVER) | (RECEIVER, AUTHOR)
        ));
        Ok(self.fixture_content_key().unwrap())
    }
}

fn as_box(state: &EngramState, own_box: [u8; 16], method: &str, params: &Value) -> Value {
    cut_ops::execute_with_identity(state, "reserved:entorhinal", method, params, || Ok(own_box))
        .unwrap()
}

fn seal_two_streams(
    state: &EngramState,
    cut: [u8; 16],
    (author, receiver): ([u8; 16], [u8; 16]),
    first: &[u8],
    second: &[u8],
) -> Value {
    let items = [(A, first), (B, second)].map(|(stream, bytes)| {
        json!({
            "sessionRef":crate::hex16(&SESSION),"stream":stream,"endOffset":bytes.len(),
            "digest":crate::hex_bytes(&Sha256::digest(bytes))
        })
    });
    let params = json!({"cutId":crate::hex16(&cut),"receiver":crate::hex16(&receiver),
        "items":items
    });
    assert_eq!(
        as_box(state, author, "cut.seal", &params)["state"],
        "pending"
    );
    params
}

fn offer(source: &EngramState, id: [u8; 16], author: [u8; 16]) -> Value {
    let sealed = super::super::super::source_status(source.store.as_ref().unwrap(), id).unwrap();
    assert_eq!(sealed["state"], "sealed");
    json!({"cutId":crate::hex16(&id),"author":crate::hex16(&author),
        "manifestSha256":sealed["manifestSha256"],"sealedKey":sealed["sealedKey"]})
}

/// Move an enrolled source to a receiver that has never seen its disk. The
/// test hub keeps the published streams; it does not supply any cloud backup.
pub(crate) async fn accept_open_replacement_move_for_test(
    source: &EngramState,
    receiver: (&EngramState, &Path),
    session: [u8; 16],
    stream: &str,
    bytes: &[u8],
) {
    let hub = MoveHub::default();
    let (receiver, root) = receiver;
    let params = json!({
        "cutId":crate::hex16(&ID), "receiver":crate::hex16(&RECEIVER),
        "items":[{"sessionRef":crate::hex16(&session), "stream":stream,
                  "endOffset":bytes.len(), "digest":crate::hex_bytes(&Sha256::digest(bytes))}],
    });
    assert_eq!(
        as_box(source, AUTHOR, "cut.seal", &params)["state"],
        "pending"
    );
    Driver::default()
        .tick(source.store.as_ref().unwrap(), &hub)
        .await
        .unwrap();
    let outbound = offer(source, ID, AUTHOR);
    as_box(source, AUTHOR, "cut.handoff", &outbound);
    as_box(receiver, RECEIVER, "cut.takeover", &outbound);
    drive(receiver, &hub, root).await;
    assert_eq!(
        cut_status(receiver, &outbound)["takeover"]["state"],
        "taken"
    );
    as_box(receiver, RECEIVER, "cut.accept", &outbound);
    let read = crate::session_door::execute(
        receiver,
        stream,
        "session.read",
        &json!({
            "sessionRef":crate::hex16(&session), "fromOffset":0, "limit":bytes.len(),
        }),
    )
    .unwrap();
    assert_eq!(read["bytes"], crate::hex_bytes(bytes));
    as_box(receiver, RECEIVER, "cut.release", &outbound);
}

fn admit(state: &EngramState, stream: &str, from: usize, bytes: &[u8]) {
    assert_eq!(crate::session_door::execute(state, stream, "session.admit", &json!({
        "sessionRef":crate::hex16(&SESSION),"fromOffset":from,"bytes":crate::hex_bytes(bytes)
    })).unwrap()["durableOffset"], from + bytes.len());
}

#[tokio::test]
async fn s14_return_move_installs_a_floor_beyond_the_receivers_old_end() {
    let (a_dir, a_descriptor, a) = setup();
    let (b_dir, b_descriptor, b) = setup();
    let a_store = a.store.as_ref().unwrap();
    let b_store = b.store.as_ref().unwrap();
    let hub = MoveHub::default();
    admit(&a, A, 0, b"one");
    admit(&a, B, 0, b"side");
    seal_two_streams(&a, ID, (AUTHOR, RECEIVER), b"one", b"side");
    Driver::default().tick(a_store, &hub).await.unwrap();
    let outbound = offer(&a, ID, AUTHOR);
    as_box(&b, RECEIVER, "cut.takeover", &outbound);
    seed_in_place_job(&db(&b_descriptor), ID);
    drive(&b, &hub, &b_dir.0).await;
    as_box(&b, RECEIVER, "cut.accept", &outbound);
    as_box(&a, AUTHOR, "cut.handoff", &outbound);
    as_box(&a, AUTHOR, "cut.release", &outbound);
    as_box(&b, RECEIVER, "cut.release", &outbound);

    admit(&b, A, 3, b"more");
    admit(&b, A, 7, b"tail");
    // Model the store state after a settled trim on B, without a cloud worker.
    let sql = db(&b_descriptor);
    sql.execute(
        &format!(
            "INSERT INTO {floors} SELECT session_ref,stream,end_offset,sha_chaining,sha_tail
         FROM {index} WHERE session_ref=?1 AND stream=?2 AND end_offset=7",
            floors = engram_store::test_history_tables().floors,
            index = engram_store::test_history_tables().index
        ),
        rusqlite::params![SESSION, A],
    )
    .unwrap();
    sql.execute(
        &format!(
            "DELETE FROM {records} WHERE session_ref=?1 AND seq IN
         (SELECT seq FROM {index} WHERE session_ref=?1 AND stream=?2 AND end_offset<=7)",
            records = engram_store::test_history_tables().records,
            index = engram_store::test_history_tables().index
        ),
        rusqlite::params![SESSION, A],
    )
    .unwrap();
    sql.execute(
        &format!(
            "DELETE FROM {index} WHERE session_ref=?1 AND stream=?2 AND end_offset<=7",
            index = engram_store::test_history_tables().index
        ),
        rusqlite::params![SESSION, A],
    )
    .unwrap();

    let id = [0x58; 16];
    seal_two_streams(&b, id, (RECEIVER, AUTHOR), b"onemoretail", b"side");
    Driver::default().tick(b_store, &hub).await.unwrap();
    let inbound = offer(&b, id, RECEIVER);
    as_box(&a, AUTHOR, "cut.takeover", &inbound);
    seed_in_place_job(&db(&a_descriptor), id);
    drive(&a, &hub, &a_dir.0).await;
    assert_eq!(cut_status(&a, &inbound)["takeover"]["state"], "taken");
    assert_eq!(
        read_session(&a, id, A, 0).unwrap_err()["error"],
        "below_floor"
    );
    let read = read_session(&a, id, A, 7).unwrap();
    assert_eq!(read["floor"], 7);
    assert_eq!(read["bytes"], crate::hex_bytes(b"tail"));
    assert_eq!(
        read_session(&a, id, B, 0).unwrap()["bytes"],
        crate::hex_bytes(b"side")
    );
    assert_eq!(
        count(
            &db(&a_descriptor),
            engram_store::test_history_tables().index
        ),
        2
    );
    assert_eq!(a_store.session_wal_page(SESSION, 1, 10).unwrap().len(), 2);
}

#[tokio::test]
async fn accepting_the_return_cut_settles_the_superseded_source_handoff() {
    let (a_dir, descriptor, a) = setup();
    let (b_dir, _, b) = setup();
    let a_store = a.store.as_ref().unwrap();
    let b_store = b.store.as_ref().unwrap();
    let hub = MoveHub::default();
    admit(&a, A, 0, b"one");
    admit(&a, B, 0, b"two");
    seal_two_streams(&a, ID, (AUTHOR, RECEIVER), b"one", b"two");
    Driver::default().tick(a_store, &hub).await.unwrap();
    let outbound = offer(&a, ID, AUTHOR);
    as_box(&b, RECEIVER, "cut.takeover", &outbound);
    drive(&b, &hub, &b_dir.0).await;
    assert_eq!(
        as_box(&b, RECEIVER, "cut.accept", &outbound),
        json!({"lifted":[]})
    );

    // Keep the first handoff pending, as it would be while the source
    // cannot confirm release of its old cloud lease.
    a_store.start_hub_source_handoff(ID, true).unwrap();
    assert_eq!(
        as_box(&a, AUTHOR, "cut.handoff", &outbound),
        json!({"state":"in_progress"})
    );
    let mut pending = a_store.pending_hub_handoffs().unwrap();
    assert_eq!(pending.len(), 1);
    let pending = pending.pop().unwrap();

    let id = [0x57; 16];
    seal_two_streams(&b, id, (RECEIVER, AUTHOR), b"one", b"two");
    Driver::default().tick(b_store, &hub).await.unwrap();
    let inbound = offer(&b, id, RECEIVER);
    as_box(&a, AUTHOR, "cut.takeover", &inbound);
    drive(&a, &hub, &a_dir.0).await;
    assert_eq!(
        as_box(&a, AUTHOR, "cut.accept", &inbound),
        json!({"lifted":[crate::hex16(&SESSION)]})
    );

    let handoff = json!({"state":"released"});
    assert_eq!(as_box(&a, AUTHOR, "cut.handoff", &outbound), handoff);
    assert_eq!(cut_status(&a, &outbound)["handoff"], handoff);
    drop(a);
    let reopened = EngramStore::open(&descriptor).unwrap();
    assert!(reopened.pending_hub_handoffs().unwrap().is_empty());
    assert!(!reopened.hub_handoff_pending(&pending).unwrap());
    assert_eq!(
        reopened.hub_source_cut(ID).unwrap().unwrap().handoff[&crate::hex16(&SESSION)],
        "released"
    );
}

#[test]
fn unenrolled_hub_round_trip_keeps_two_streams_bytes_digests_floor_and_sequence_head() {
    let proxy =
        engram_worker_harness::proxy::RecordingProxy::start("http://127.0.0.1:1".into()).unwrap();
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(round_trip(&proxy));
    assert!(
        proxy.take_requests().is_empty(),
        "hub moves must never reach the cloud"
    );
}

async fn round_trip(proxy: &engram_worker_harness::proxy::RecordingProxy) {
    for floor in [0, 3] {
        let (a_dir, descriptor, mut a) = setup();
        let (b_dir, b_descriptor, mut b) = setup();
        for state in [&mut a, &mut b] {
            state.settings.test_cloud_url(&proxy.url());
            assert!(state.enrollment_checked().unwrap().is_none());
        }
        admit(&a, A, 0, b"one");
        admit(&a, B, 0, b"two");
        admit(&a, A, 3, b"three");
        admit(&a, B, 3, b"four");
        if floor > 0 {
            let mut prefix = RunningSha256::new();
            prefix.update(b"one");
            let sql = db(&descriptor);
            sql.execute(
                &format!(
                    "INSERT INTO {floors} VALUES(?1,?2,?3,?4,?5)",
                    floors = engram_store::test_history_tables().floors
                ),
                rusqlite::params![
                    SESSION,
                    A,
                    i64::try_from(floor).unwrap(),
                    prefix.chaining_value(),
                    prefix.tail()
                ],
            )
            .unwrap();
            sql.execute(
                "INSERT INTO session_local_only_floors VALUES (?1,?2)",
                rusqlite::params![SESSION, A],
            )
            .unwrap();
        }
        a.store
            .as_ref()
            .unwrap()
            .raise_session_sequence_floor(SESSION, 70)
            .unwrap();
        let hub = MoveHub::default();
        let mut first = b"onethree".to_vec();
        let mut second = b"twofour".to_vec();
        for (i, ((source, source_box), (receiver, receiver_box, root, descriptor))) in [
            ((&a, AUTHOR), (&b, RECEIVER, &b_dir.0, &b_descriptor)),
            ((&b, RECEIVER), (&a, AUTHOR, &a_dir.0, &descriptor)),
        ]
        .into_iter()
        .enumerate()
        {
            let id = [0x8a + i as u8; 16];
            let source_store = source.store.as_ref().unwrap();
            let receiver_store = receiver.store.as_ref().unwrap();
            let first_seq = 70 + i as u64;
            seal_two_streams(source, id, (source_box, receiver_box), &first, &second);
            Driver::default().tick(source_store, &hub).await.unwrap();
            let request = offer(source, id, source_box);
            assert_eq!(
                as_box(source, source_box, "cut.handoff", &request)["state"],
                "released"
            );
            assert_eq!(
                as_box(receiver, receiver_box, "cut.takeover", &request),
                started()
            );
            seed_in_place_job(&db(descriptor), id);
            drive(receiver, &hub, root).await;
            assert_eq!(cut_status(receiver, &request)["takeover"]["state"], "taken");
            let cut = as_box(receiver, receiver_box, "cut.read", &request);
            for (stream, bytes, floor) in [(A, &first, floor), (B, &second, 0)] {
                let read = read_session(receiver, id, stream, floor as u64).unwrap();
                let item = cut["items"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .find(|item| item["stream"] == stream)
                    .unwrap();
                assert_eq!(read["floor"], floor);
                assert_eq!(item["floor"], read["floor"]);
                assert_eq!(read["bytes"], crate::hex_bytes(&bytes[floor..]));
                assert_eq!(read["digest"], crate::hex_bytes(&Sha256::digest(bytes)));
                if floor > 0 {
                    assert_eq!(
                        read_session(receiver, id, stream, 0).unwrap_err()["error"],
                        "below_floor"
                    );
                    assert!(receiver_store
                        .session_floor_is_local_only(SESSION, stream)
                        .unwrap());
                }
            }
            let expected_lifted = if i == 0 {
                json!([])
            } else {
                json!([crate::hex16(&SESSION)])
            };
            assert_eq!(
                as_box(receiver, receiver_box, "cut.accept", &request)["lifted"],
                expected_lifted
            );
            assert_eq!(
                as_box(receiver, receiver_box, "cut.release", &request),
                released()
            );
            assert_eq!(
                as_box(source, source_box, "cut.release", &request),
                released()
            );
            assert_eq!(
                receiver_store.session_sequence_floor(SESSION).unwrap(),
                first_seq
            );
            assert_eq!(
                receiver_store.writer_uploaded_through(SESSION).unwrap(),
                None
            );
            let (stream, bytes) = if i == 0 {
                (B, &mut second)
            } else {
                (A, &mut first)
            };
            admit(receiver, stream, bytes.len(), b"!");
            bytes.extend_from_slice(b"!");
            assert_eq!(
                receiver_store
                    .session_wal_page(SESSION, first_seq + 1, 1)
                    .unwrap()[0]
                    .0,
                first_seq + 1
            );
        }
    }
}

#[derive(Clone, Copy, Debug)]
enum Clear {
    Unenroll,
    Wipe,
    Purge,
}

impl Clear {
    fn apply(self, state: &EngramState, store: &EngramStore) {
        state
            .with_session_clear(store, || match self {
                Self::Unenroll => store.clear_for_unenroll(),
                Self::Wipe => store.wipe_backup_plane(),
                Self::Purge => {
                    let account_id = [0x55; 16];
                    store.put_pending_purge(engram_store::PendingPurge { account_id })?;
                    store.complete_pending_purge(account_id)
                }
            })
            .unwrap();
    }
}

#[tokio::test]
async fn lifecycle_clears_leave_live_hub_uploads_and_takeovers_alone() {
    for clear in [Clear::Unenroll, Clear::Wipe, Clear::Purge] {
        let (_source_dir, source_descriptor, source) = setup();
        let (receiver_dir, _, receiver) = setup();
        let source_store = source.store.as_ref().unwrap();
        let receiver_store = receiver.store.as_ref().unwrap();
        let hub = MoveHub::default();
        admit(&source, A, 0, b"first");
        admit(&source, B, 0, b"second");
        let params = seal_two_streams(&source, ID, (AUTHOR, RECEIVER), b"first", b"second");

        let chunk = Arc::new(Gate::default());
        hub.0.inject(Operation::Chunk, Fault::Block(chunk.clone()));
        let mut driver = Driver::default();
        let (upload, ()) = tokio::join!(driver.tick(source_store, &hub), async {
            chunk.entered().await;
            let before = as_box(&source, AUTHOR, "cut.status", &params);
            assert_eq!(before["state"], "pending");
            let sql = db(&source_descriptor);
            assert_eq!(count(&sql, "session_hub_object_tokens"), 1);
            clear.apply(&source, source_store);
            assert_eq!(
                as_box(&source, AUTHOR, "cut.status", &params),
                before,
                "{clear:?}"
            );
            assert_eq!(count(&sql, "session_hub_object_tokens"), 1);
            assert!(source_store.hub_outstanding_deletes().unwrap().is_empty());
            chunk.release();
        });
        upload.unwrap();

        let params = offer(&source, ID, AUTHOR);
        assert_eq!(
            as_box(&receiver, RECEIVER, "cut.takeover", &params),
            started()
        );
        let manifest = Arc::new(Gate::default());
        let stream = Arc::new(Gate::default());
        hub.0.inject(Operation::Get, Fault::Block(manifest.clone()));
        hub.0.inject(Operation::Get, Fault::Block(stream.clone()));
        tokio::join!(drive(&receiver, &hub, &receiver_dir.0), async {
            manifest.entered().await;
            manifest.release();
            stream.entered().await;
            let before = cut_status(&receiver, &params);
            assert_eq!(before["takeover"]["state"], "in_progress");
            assert_eq!(before["takeover"]["manifestVerified"], true);
            assert_eq!(
                receiver_store.session_cut_fence(SESSION).unwrap(),
                Some((ID, false))
            );
            clear.apply(&receiver, receiver_store);
            assert_eq!(cut_status(&receiver, &params), before, "{clear:?}");
            assert_eq!(
                receiver_store.session_cut_fence(SESSION).unwrap(),
                Some((ID, false))
            );
            assert!(receiver_store.hub_outstanding_deletes().unwrap().is_empty());
            stream.release();
        });
        assert_eq!(cut_status(&receiver, &params)["takeover"]["state"], "taken");
        assert!(receiver_store
            .session_wal_page(SESSION, 1, 10)
            .unwrap()
            .is_empty());
        let bound = || {
            let cut = as_box(&receiver, RECEIVER, "cut.read", &params);
            for (i, (stream, bytes)) in [(A, b"first".as_slice()), (B, b"second".as_slice())]
                .into_iter()
                .enumerate()
            {
                let page = read_session(&receiver, ID, stream, 0).unwrap();
                assert_eq!(page["bytes"], crate::hex_bytes(bytes));
                assert_eq!(page["streamEnd"], bytes.len());
                assert_eq!(page["digest"], crate::hex_bytes(&Sha256::digest(bytes)));
                assert_eq!(page["floor"], 0);
                assert_eq!(cut["items"][i]["floor"], 0);
            }
        };
        clear.apply(&receiver, receiver_store); // Still taken.
        bound();
        as_box(&receiver, RECEIVER, "cut.accept", &params);
        clear.apply(&receiver, receiver_store); // Already live, but still bound.
        bound();
        assert_eq!(receiver_store.session_cut_fence(SESSION).unwrap(), None);
        assert_eq!(
            receiver_store
                .session_wal_page(SESSION, 1, 10)
                .unwrap()
                .len(),
            2
        );
        admit(&receiver, A, 5, b"!");
        for store in [source_store, receiver_store] {
            assert!(store.hub_outstanding_deletes().unwrap().is_empty());
        }
    }
}
