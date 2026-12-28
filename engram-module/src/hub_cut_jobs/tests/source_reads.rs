use super::*;
use engram_core::session_index::{encode_record_frame, RunningSha256};
use rusqlite::{params, Connection};

const B: &str = "reserved:b";
const SIZE: usize = 67;
const FLOOR: usize = 2 * SIZE;
const MAIN: [u8; 5] = [1, 4, 6, 8, 9];
const SIBLING: [u8; 4] = [2, 3, 5, 7];

fn payloads(seqs: &[u8]) -> Vec<u8> {
    seqs.iter().flat_map(|&seq| [seq; SIZE]).collect()
}

fn populate(store: &EngramStore) -> [CutItem; 2] {
    let (mut main, mut sibling) = (0, 0);
    for seq in 1..=9 {
        let (stream, offset) = if MAIN.contains(&seq) {
            (A, &mut main)
        } else {
            (B, &mut sibling)
        };
        store
            .append_session_record(SESSION, stream, Some(*offset), SIZE as u64, |at| {
                encode_record_frame(stream, at, &[seq; SIZE]).map_err(|error| error.to_string())
            })
            .unwrap();
        *offset += SIZE as u64;
    }
    [(A, MAIN.as_slice()), (B, SIBLING.as_slice())].map(|(stream, seqs)| {
        let bytes = payloads(seqs);
        CutItem {
            session_ref: SESSION,
            stream: stream.into(),
            end_offset: bytes.len() as u64,
            digest: Sha256::digest(&bytes).into(),
        }
    })
}

async fn publish_unshortened(state: &EngramState, items: &[CutItem]) {
    let store = state.store.as_ref().unwrap();
    assert_eq!(seal(state, ID, items).unwrap()["state"], "pending");
    Driver::default()
        .tick(store, &FixtureHub::default())
        .await
        .unwrap();
    assert_eq!(source_status(store, ID).unwrap()["state"], "sealed");
}

fn save_row(db: &Connection, row: &Value) {
    assert_eq!(
        db.execute(
            "UPDATE session_cuts SET data=?2 WHERE cut_id=?1",
            params![ID, serde_json::to_vec(row).unwrap()],
        )
        .unwrap(),
        1
    );
}

fn floor_key() -> String {
    format!("{}/{A}", crate::hex16(&SESSION))
}

fn seed_frozen_floor(db: &Connection, state: &EngramState) -> Value {
    let store = state.store.as_ref().unwrap();
    let mut row = serde_json::to_value(store.session_cut(ID).unwrap().unwrap()).unwrap();
    let floor = &mut row["hub_floors"][floor_key()];
    assert_eq!(*floor, 0);
    // Replace only the stored floor of an already sealed synthetic cut.
    *floor = json!(FLOOR);
    save_row(db, &row);
    row
}

fn cut_read(state: &EngramState) -> Value {
    cut_ops::execute(
        state,
        "reserved:entorhinal",
        "cut.read",
        &json!({"cutId":crate::hex16(&ID)}),
    )
    .unwrap()
}

fn page(state: &EngramState, stream: &str, from: usize, limit: usize) -> DoorResult<Value> {
    session_door::execute(
        state,
        stream,
        "session.read",
        &json!({"cutId":crate::hex16(&ID),"sessionRef":crate::hex16(&SESSION),"fromOffset":from,"limit":limit}),
    )
}

fn observe_fetches<T>(read: impl FnOnce() -> T) -> (T, Vec<Vec<u64>>) {
    use super::super::source::FRAME_FETCHES;

    assert!(FRAME_FETCHES.replace(Some(Vec::new())).is_none());
    let result = read();
    (result, FRAME_FETCHES.take().unwrap())
}

fn assert_pages(state: &EngramState, main_fetch: &[Vec<u64>], sibling_fetch: &[Vec<u64>]) {
    for (stream, seqs, floor, expected_fetch) in [
        (A, MAIN.as_slice(), FLOOR, main_fetch),
        (B, SIBLING.as_slice(), 0, sibling_fetch),
    ] {
        let full = payloads(seqs);
        let (read, fetched) = observe_fetches(|| page(state, stream, floor, full.len()));
        let reply = read.unwrap();
        assert_eq!(fetched, expected_fetch, "{stream}");
        assert_eq!(reply["floor"], floor);
        assert_eq!(reply["fromOffset"], floor);
        assert_eq!(reply["endOffset"], full.len());
        assert_eq!(reply["streamEnd"], full.len());
        assert_eq!(reply["bytes"], crate::hex_bytes(&full[floor..]));
        assert_eq!(reply["digest"], crate::hex_bytes(&Sha256::digest(&full)));
        let mut prefix = RunningSha256::new();
        prefix.update(&full[..floor]);
        assert_eq!(
            reply["midstate"],
            json!({"chaining":crate::hex_bytes(&prefix.chaining_value()),"tail":crate::hex_bytes(&full[floor - (floor % 64)..floor])}),
        );
    }
}

#[tokio::test]
async fn cut_bound_source_reads_keep_the_seeded_floor_across_restart() {
    let (_dir, descriptor, state) = setup();
    let items = populate(state.store.as_ref().unwrap());
    publish_unshortened(&state, &items).await;
    seed_frozen_floor(&db(&descriptor), &state);
    let manifest = cut_ops::read_view(AUTHOR, items.iter().zip([FLOOR as u64, 0]));
    assert_eq!(cut_read(&state), manifest);
    assert_pages(&state, &[], &[]);
    assert_eq!(
        page(&state, A, FLOOR - 1, SIZE).unwrap_err(),
        json!({"error":"below_floor","floor":FLOOR})
    );
    let params =
        json!({"sessionRef":crate::hex16(&SESSION),"fromOffset":0,"limit":MAIN.len()*SIZE});
    assert_eq!(
        session_door::execute(&state, A, "session.read", &params).unwrap(),
        json!({"bytes":crate::hex_bytes(&payloads(&MAIN)),"fromOffset":0,"endOffset":MAIN.len()*SIZE,"streamEnd":MAIN.len()*SIZE}),
    );

    drop(state);
    let state = EngramState {
        store: Some(EngramStore::open(&descriptor).unwrap()),
        ..Default::default()
    };
    assert_eq!(cut_read(&state), manifest);
    assert_pages(&state, &[], &[]);
}

fn assert_refusal(state: &EngramState, from: usize, code: &str, case: &str) {
    let (read, fetched) = observe_fetches(|| page(state, A, from, MAIN.len() * SIZE));
    assert_eq!(read.unwrap_err()["error"], code, "{case}");
    assert!(fetched.is_empty(), "{case} must refuse before fetching");
}

fn assert_invalid_floors(db: &Connection, state: &EngramState, frozen: &Value) {
    let manifest = cut_read(state);
    let key = floor_key();
    for (case, floor, code) in [
        ("missing floor", None, "unavailable"),
        ("malformed floor", Some(json!("bad")), "unavailable"),
        (
            "past the cut end",
            Some(json!(MAIN.len() * SIZE + 1)),
            "cut_range_not_local",
        ),
        (
            "inside a record",
            Some(json!(FLOOR + 1)),
            "cut_range_not_local",
        ),
    ] {
        let mut row = frozen.clone();
        if let Some(floor) = floor {
            row["hub_floors"][&key] = floor;
        } else {
            row["hub_floors"].as_object_mut().unwrap().remove(&key);
        }
        save_row(db, &row);
        assert_refusal(state, FLOOR, code, case);
    }
    let mut before_boundary = frozen.clone();
    before_boundary["hub_seq_heads"][crate::hex16(&SESSION)] = json!(3);
    save_row(db, &before_boundary);
    assert_refusal(
        state,
        FLOOR,
        "cut_range_not_local",
        "past the captured head",
    );
    assert_eq!(cut_read(state), manifest);
    save_row(db, frozen);

    // Keep an exact copy so each refusal changes only one piece of evidence.
    db.execute(
        "CREATE TEMP TABLE saved_boundary AS SELECT * FROM session_record_index WHERE session_ref=?1 AND seq=4",
        [SESSION],
    )
    .unwrap();
    db.pragma_update(None, "ignore_check_constraints", true)
        .unwrap();
    for (case, change) in [
        (
            "missing boundary checkpoint",
            "DELETE FROM session_record_index WHERE session_ref=?1 AND seq=4",
        ),
        (
            "malformed boundary checkpoint",
            "UPDATE session_record_index SET sha_tail=x'01' WHERE session_ref=?1 AND seq=4",
        ),
    ] {
        db.execute(change, [SESSION]).unwrap();
        assert_refusal(state, FLOOR, "cut_range_not_local", case);
        assert_eq!(cut_read(state), manifest);
        db.execute(
            "DELETE FROM session_record_index WHERE session_ref=?1 AND seq=4",
            [SESSION],
        )
        .unwrap();
        db.execute(
            "INSERT INTO session_record_index SELECT * FROM saved_boundary",
            [],
        )
        .unwrap();
    }
    db.pragma_update(None, "ignore_check_constraints", false)
        .unwrap();

    db.execute(
        "INSERT INTO session_stream_floors SELECT session_ref,stream,end_offset,sha_chaining,sha_tail FROM session_record_index WHERE session_ref=?1 AND seq=6",
        [SESSION],
    )
    .unwrap();
    // Starting at the new live floor would succeed if the reader rebased the cut.
    assert_refusal(
        state,
        3 * SIZE,
        "cut_range_not_local",
        "below the live floor",
    );
    assert_eq!(cut_read(state), manifest);
}

#[tokio::test]
async fn cut_bound_source_reads_refuse_unusable_floors_without_changing_cut_read() {
    let (_dir, descriptor, state) = setup();
    let items = populate(state.store.as_ref().unwrap());
    publish_unshortened(&state, &items).await;
    let db = db(&descriptor);
    let frozen = seed_frozen_floor(&db, &state);
    assert_pages(&state, &[], &[]);
    assert_invalid_floors(&db, &state, &frozen);
}

#[tokio::test]
async fn cut_bound_source_reads_refuse_damaged_or_missing_payloads_after_seal() {
    let (_dir, descriptor, state) = setup();
    let items = populate(state.store.as_ref().unwrap());
    publish_unshortened(&state, &items).await;
    let db = db(&descriptor);
    seed_frozen_floor(&db, &state);
    assert_pages(&state, &[], &[]);
    let wrong = encode_record_frame(A, FLOOR as u64, &[0; SIZE]).unwrap();
    db.execute(
        "UPDATE session_wal_records SET bytes=?2 WHERE session_ref=?1 AND seq=6",
        params![SESSION, wrong],
    )
    .unwrap();
    assert_refusal(&state, FLOOR, "cut_digest_mismatch", "damaged payload");
    db.execute(
        "DELETE FROM session_wal_records WHERE session_ref=?1 AND seq=6",
        [SESSION],
    )
    .unwrap();
    assert_refusal(&state, FLOOR, "cut_range_not_local", "lost payload");
    assert_eq!(
        cut_read(&state),
        cut_ops::read_view(AUTHOR, items.iter().zip([FLOOR as u64, 0]))
    );
}

#[test]
fn cut_bound_source_reads_fetch_only_retained_sequences_real_worker() {
    use crate::{session, session_runtime::fold::WRITER_FOLD_LIMITS, test_support::*};
    use engram_core::{commit::SessionIndexLevel, envelope::ObjectType};
    use engram_worker_harness::proxy::{ProxyFault, RecordingProxy};

    let _kdf = kdf();
    let _serial = SESSION_FIX_TESTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let Some((worker, path, state, target, _)) = session_fix_worker(SESSION) else {
        return;
    };
    let dir = crate::session::TestDirectory(path);
    state.settings.test_cloud_url(&worker.base_url());
    session_fix_acquire(&state, &target, SESSION);
    session_fix_pub(&state, SESSION, engram_store::LeasePubOk::Ok);
    let store = state.store.as_ref().unwrap();
    let items = populate(store);
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(publish_unshortened(&state, &items));
    let db = db(&ceremony_test_storage_descriptor(&dir.0));
    let frozen = seed_frozen_floor(&db, &state);
    let ks = state.enrollment().unwrap();

    // Put both pre-floor records in the same closed slab as two retained ones.
    let frame_len = encode_record_frame(A, 0, &[0; SIZE]).unwrap().len();
    let previous = WRITER_FOLD_LIMITS.replace(Some(session::state::FoldLimits {
        tail_byte_budget: 8 * frame_len,
        ..session::state::FoldLimits::production()
    }));
    let folded = state.drive_session_writer(&target, &ks, SESSION, true);
    WRITER_FOLD_LIMITS.set(previous);
    folded.unwrap();
    assert_eq!(store.session_wal_held_range(SESSION).unwrap(), Some((9, 9)));

    let caller = crate::ObjectReadCaller::Other;
    let (_, token) = crate::read_current_session_token(&target, &ks, SESSION, caller)
        .unwrap()
        .unwrap();
    let commit = session::state::read_commit(
        &target,
        &ks,
        token.body.folded_commit.as_ref().unwrap(),
        caller,
    )
    .unwrap();
    let index = session::state::read_index(
        &target,
        &ks,
        &commit.open_leaf.unwrap(),
        SessionIndexLevel::Leaf,
        caller,
    )
    .unwrap();
    assert_eq!(index.entries.len(), 1);
    let slab = &index.entries[0].obj;
    let raw = session::state::read_reference(&target, &ks, slab, ObjectType::Slab, caller).unwrap();
    let frames = session::records::decode(&raw).unwrap();
    assert_eq!(frames.len(), 8);
    assert_eq!(frames[0].bytes, [1; SIZE]);
    assert_eq!(frames[3].bytes, [4; SIZE]);
    assert_eq!(frames[5].bytes, [6; SIZE]);
    assert_eq!(frames[7].bytes, [8; SIZE]);

    let slab_id = crate::hex16(&slab.object_id);
    drop(state);
    let cache_dir = session_door::read_cache_dir(&dir.0);
    if cache_dir.exists() {
        std::fs::remove_dir_all(&cache_dir).unwrap();
    }
    let (_, state) = ceremony_test_state_at(dir.0.clone());
    let proxy = RecordingProxy::start(worker.base_url()).unwrap();
    state.settings.test_cloud_url(&proxy.url());
    let missing = slab_id.clone();
    proxy.set_fault(Some(Box::new(move |request| {
        (request.method == "GET" && request.path.contains(&missing))
            .then_some(ProxyFault::Status(404))
    })));
    let (read, fetched) = observe_fetches(|| page(&state, A, FLOOR, MAIN.len() * SIZE));
    assert_eq!(read.unwrap_err()["error"], "cut_range_not_local");
    assert_eq!(fetched, [vec![6, 8]]);
    assert!(proxy.take_requests().iter().any(|request| {
        request.fault == Some(ProxyFault::Status(404)) && request.path.contains(&slab_id)
    }));
    proxy.set_fault(None);
    assert_pages(&state, &[vec![6, 8]], &[SIBLING.map(u64::from).to_vec()]);
    assert!(proxy.take_requests().iter().any(|request| {
        request.method == "GET" && request.path.contains(&slab_id) && !request.refused
    }));
    assert_invalid_floors(&db, &state, &frozen);
    assert!(
        proxy.take_requests().is_empty(),
        "bad floors must refuse without a cloud request"
    );
}
