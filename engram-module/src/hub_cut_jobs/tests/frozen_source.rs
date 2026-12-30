use super::*;
use engram_core::session_index::encode_record_frame;
use rusqlite::{params, Connection};

pub(in crate::hub_cut_jobs) const B: &str = "reserved:b";
pub(in crate::hub_cut_jobs) const SIZE: usize = 67;
pub(in crate::hub_cut_jobs) const FLOOR: usize = 2 * SIZE;
pub(in crate::hub_cut_jobs) const MAIN: [u8; 5] = [1, 4, 6, 8, 9];
pub(in crate::hub_cut_jobs) const SIBLING: [u8; 4] = [2, 3, 5, 7];

pub(in crate::hub_cut_jobs) fn payloads(seqs: &[u8]) -> Vec<u8> {
    seqs.iter().flat_map(|&seq| [seq; SIZE]).collect()
}

pub(in crate::hub_cut_jobs) fn populate(store: &EngramStore) -> [CutItem; 2] {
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

pub(in crate::hub_cut_jobs) fn save_row(db: &Connection, row: &Value) {
    assert_eq!(
        db.execute(
            "UPDATE session_cuts SET data=?2 WHERE cut_id=?1",
            params![ID, serde_json::to_vec(row).unwrap()],
        )
        .unwrap(),
        1
    );
}

pub(in crate::hub_cut_jobs) fn floor_key() -> String {
    format!("{}/{A}", crate::hex16(&SESSION))
}

pub(in crate::hub_cut_jobs) fn seed_frozen_floor(db: &Connection, state: &EngramState) -> Value {
    let store = state.store.as_ref().unwrap();
    let mut row = serde_json::to_value(store.session_cut(ID).unwrap().unwrap()).unwrap();
    let floor = &mut row["hub_floors"][floor_key()];
    assert_eq!(*floor, 0);
    *floor = json!(FLOOR);
    save_row(db, &row);
    row
}

pub(in crate::hub_cut_jobs) fn set_pending_frozen_floor(
    db: &Connection,
    state: &EngramState,
    cut: [u8; 16],
    stream: &str,
    from: usize,
) -> Value {
    let store = state.store.as_ref().unwrap();
    let mut row = serde_json::to_value(store.session_cut(cut).unwrap().unwrap()).unwrap();
    assert_eq!(row["state"], "pending");
    let floor = &mut row["hub_floors"][format!("{}/{stream}", crate::hex16(&SESSION))];
    assert_eq!(*floor, 0);
    // Replace only the floor captured by the seal, never the live stream floor.
    *floor = json!(from);
    assert_eq!(
        db.execute(
            "UPDATE session_cuts SET data=?2 WHERE cut_id=?1",
            params![cut, serde_json::to_vec(&row).unwrap()],
        )
        .unwrap(),
        1
    );
    row
}
