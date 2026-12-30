use super::*;
use engram_core::session_index::RunningSha256;
use engram_store::{HubImportItem, HubManifestInstall, HubTakeoverRequest};

pub(super) const ENTORHINAL: &str = "reserved:entorhinal";
pub(super) const CEREBELLUM: &str = "reserved:cerebellum";
const METHOD: &str = "cut.discard_waiting";

pub(super) fn request(id: [u8; 16]) -> Value {
    json!({"sessionRef":crate::hex16(&id),"module":"cerebellum"})
}

pub(super) fn import_cut(state: &EngramState, id: [u8; 16], cut: [u8; 16], returned: bool) {
    import_cut_in_mode(state, id, cut, returned, None);
}

fn import_cut_in_mode(
    state: &EngramState,
    id: [u8; 16],
    cut: [u8; 16],
    returned: bool,
    in_place_db: Option<&std::path::Path>,
) {
    let store = state.store.as_ref().unwrap();
    store
        .start_hub_takeover(
            cut,
            &HubTakeoverRequest {
                author: [3; 16],
                manifest_sha256: [4; 32],
                sealed_key: vec![5; 81],
            },
            [6; 16],
        )
        .unwrap();
    if let Some(path) = in_place_db {
        let db = rusqlite::Connection::open(path).unwrap();
        crate::hub_cut_jobs::receiver_test_fixtures::seed_in_place_job(&db, cut);
    }
    let (data, records): (&[u8], &[(u64, u64)]) = if returned {
        (b"prefixnew", &[(1, 6), (3, 9)])
    } else {
        (b"prefix", &[(1, 6)])
    };
    let streams = [(CEREBELLUM, data, records), (T, b"other", &[(2, 5)])];
    let mut items = Vec::new();
    for (index, (stream, data, records)) in streams.iter().copied().enumerate() {
        items.push(HubImportItem {
            index,
            session_ref: id,
            stream,
            end_offset: data.len() as u64,
            digest: sha256(data),
            floor: 0,
            chaining: RunningSha256::new().chaining_value(),
            tail: &[],
            records,
            seq_head: if returned { 3 } else { 2 },
        });
    }
    // `<sender>.<receiver>.<id>`, the names of the files on the hub.
    let file = |id: &str| {
        assert_eq!(id.len(), 22);
        format!("{}.{}.{id}", crate::hex16(&[3; 16]), crate::hex16(&[6; 16]))
    };
    assert_eq!(
        store
            .install_hub_manifest(cut, &items, file("manifest-of-this-cut__").as_str())
            .unwrap(),
        HubManifestInstall::Ready
    );
    for (item, (_, bytes, _)) in items.iter().zip(streams) {
        let name = file(&format!("stream-{}-of-this-cut__", item.index));
        assert!(store
            .import_hub_takeover_stream(cut, item, &name, 1024, || Ok(std::io::Cursor::new(bytes)))
            .unwrap());
    }
    store.finish_hub_takeover_parts(cut).unwrap();
}

pub(super) fn accepted_and_released(state: &EngramState, cut: [u8; 16]) {
    let store = state.store.as_ref().unwrap();
    store.accept_hub_takeover(cut).unwrap();
    store.release_hub_takeover(cut).unwrap();
}

fn discard_waiting(state: &EngramState, id: [u8; 16]) -> Result<Value> {
    execute(state, ENTORHINAL, METHOD, &request(id))
}

#[test]
fn cut_discard_waiting_empties_only_the_imported_stream_and_repeats() {
    let (_dir, state) = local_fixture();
    let (id, cut) = ([1; 16], [2; 16]);
    import_cut(&state, id, cut, false);
    accepted_and_released(&state, cut);
    assert_eq!(discard_waiting(&state, id).unwrap(), json!({"floor":6}));
    assert_eq!(discard_waiting(&state, id).unwrap(), json!({"floor":6}));
    assert_eq!(
        read_range(&state, id, CEREBELLUM, 0, 64).unwrap_err()["error"],
        "below_floor"
    );
    assert_eq!(
        read_range(&state, id, CEREBELLUM, 6, 64).unwrap()["bytes"],
        ""
    );
    assert_eq!(
        read_range(&state, id, T, 0, 64).unwrap()["bytes"],
        crate::hex_bytes(b"other")
    );
}

#[test]
fn cut_discard_waiting_refuses_local_writes_even_when_the_stream_was_imported() {
    let (_dir, state) = local_fixture();
    let (moved, local, cut) = ([1; 16], [2; 16], [3; 16]);
    import_cut(&state, moved, cut, false);
    accepted_and_released(&state, cut);
    admit(&state, moved, CEREBELLUM, 6, b"tail");
    admit(&state, local, CEREBELLUM, 0, b"local");
    for (id, data) in [(moved, b"prefixtail".as_slice()), (local, b"local")] {
        assert_eq!(
            discard_waiting(&state, id).unwrap_err()["error"],
            "not_waiting"
        );
        assert_eq!(
            read_range(&state, id, CEREBELLUM, 0, 64).unwrap()["bytes"],
            crate::hex_bytes(data)
        );
        // The stream's own module is not subject to the waiting guard.
        assert_eq!(
            execute(&state, CEREBELLUM, DISCARD, &request(id)).unwrap(),
            json!({"floor":data.len()})
        );
    }
}

#[test]
fn cut_discard_waiting_requires_accept_and_preserves_the_cut_reservation() {
    discard_waiting_preserves_the_cut_reservation(true);
}

#[test]
fn staged_cut_discard_waiting_requires_accept_and_preserves_the_cut_reservation() {
    discard_waiting_preserves_the_cut_reservation(false);
}

fn discard_waiting_preserves_the_cut_reservation(in_place: bool) {
    let (dir, state) = local_fixture();
    let (id, cut) = ([1; 16], [2; 16]);
    let db = dir.0.join("store.db");
    import_cut_in_mode(&state, id, cut, false, in_place.then_some(db.as_path()));
    assert_eq!(
        discard_waiting(&state, id).unwrap_err()["error"],
        "not_waiting"
    );
    state
        .store
        .as_ref()
        .unwrap()
        .accept_hub_takeover(cut)
        .unwrap();
    let floor = || state.store.as_ref().unwrap().session_stream_read_floor(id, CEREBELLUM).unwrap();
    let before = floor();
    assert_eq!(before.as_ref().map(|(floor, _)| *floor), (!in_place).then_some(0));
    let ordinary_refusal = execute(&state, CEREBELLUM, DISCARD, &request(id)).unwrap_err();
    assert_eq!(ordinary_refusal["error"], "trim_cut_reserved");
    assert_eq!(discard_waiting(&state, id).unwrap_err(), ordinary_refusal);
    assert_eq!(floor(), before);
}

#[test]
fn cut_discard_waiting_uses_the_most_recent_arrival() {
    let (_dir, state) = local_fixture();
    let id = [1; 16];
    let first = [8; 16];
    let second = [2; 16];
    import_cut(&state, id, first, false);
    accepted_and_released(&state, first);
    import_cut(&state, id, second, true);
    accepted_and_released(&state, second);
    assert_eq!(discard_waiting(&state, id).unwrap(), json!({"floor":9}));
}

#[test]
fn cut_discard_waiting_checks_the_caller_and_module_parameter() {
    let (_dir, state) = local_fixture();
    let id = [1; 16];
    assert_eq!(
        execute(&state, CEREBELLUM, METHOD, &Value::Null).unwrap_err()["error"],
        "caller_forbidden"
    );
    for module in [
        Value::Null,
        json!(5),
        json!(""),
        json!("."),
        json!("cerebellum/path"),
        json!("cerebellum\n"),
        json!("entorhinal"),
    ] {
        let error = execute(
            &state,
            ENTORHINAL,
            METHOD,
            &json!({"sessionRef":crate::hex16(&id),"module":module}),
        )
        .unwrap_err();
        assert_eq!(error, invalid_field("module"));
    }
    let error = execute(
        &state,
        ENTORHINAL,
        METHOD,
        &json!({"sessionRef":crate::hex16(&id),"module":"é".repeat(28)}),
    )
    .unwrap_err();
    assert_eq!(error, json!({"error":"stream_label_too_long","cap":64}));
    let error = execute(
        &state,
        ENTORHINAL,
        METHOD,
        &json!({"sessionRef":"invalid","module":"cerebellum"}),
    )
    .unwrap_err();
    assert_eq!(error, invalid_field("sessionRef"));
}
