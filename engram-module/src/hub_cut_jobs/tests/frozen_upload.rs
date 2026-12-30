use super::frozen_source::{floor_key, populate, save_row, seed_frozen_floor, FLOOR, MAIN, SIZE};
use super::*;
use engram_core::session_index::encode_record_frame;
use rusqlite::{params, Connection};

fn queue_cut(state: &EngramState, db: &Connection) -> Value {
    let items = populate(state.store.as_ref().unwrap());
    assert_eq!(seal(state, ID, &items).unwrap()["state"], "pending");
    seed_frozen_floor(db, state)
}

fn saved_row(db: &Connection) -> Value {
    let row: Vec<u8> = db
        .query_row(
            "SELECT data FROM session_cuts WHERE cut_id=?1",
            [ID],
            |row| row.get(0),
        )
        .unwrap();
    serde_json::from_slice(&row).unwrap()
}

async fn assert_failed_upload(
    state: &EngramState,
    db: &Connection,
    row: &Value,
    code: &str,
    step: &str,
    case: &str,
) {
    let store = state.store.as_ref().unwrap();
    let access = FixtureHub::default();
    Driver::default().tick(store, &access).await.unwrap();
    let status = source_status(store, ID).unwrap();
    assert_eq!(status["state"], "failed", "{case}: {status}");
    assert_eq!(status["failure"]["code"], code, "{case}: {status}");
    assert_eq!(status["failure"]["detail"], step, "{case}: {status}");
    assert_eq!(status["upload"]["bytes"], 0, "{case}: {status}");
    assert!(access.objects.is_empty(), "{case}");
    let saved = saved_row(db);
    assert_eq!(saved["hub_floors"], row["hub_floors"], "{case}");
    assert_eq!(saved["hub_seq_heads"], row["hub_seq_heads"], "{case}");
}

#[tokio::test]
async fn upload_refuses_unusable_frozen_floors_without_recalculating_them() {
    for (case, code) in [
        ("missing floor", "unavailable"),
        ("past the captured sequence head", "cut_range_not_local"),
        ("past the cut end", "cut_range_not_local"),
        ("below the live floor", "cut_range_not_local"),
        ("inside a record", "cut_range_not_local"),
        ("missing boundary checkpoint", "cut_range_not_local"),
        ("malformed boundary checkpoint", "cut_range_not_local"),
    ] {
        let (_dir, descriptor, state) = setup();
        let db = db(&descriptor);
        let mut row = queue_cut(&state, &db);
        let key = floor_key();
        match case {
            "missing floor" => {
                row["hub_floors"].as_object_mut().unwrap().remove(&key);
            }
            "past the captured sequence head" => {
                row["hub_seq_heads"][crate::hex16(&SESSION)] = json!(3);
            }
            "past the cut end" => row["hub_floors"][&key] = json!(MAIN.len() * SIZE + 1),
            "below the live floor" => {
                db.execute(
                    &format!("INSERT INTO {floors} SELECT session_ref,stream,end_offset,sha_chaining,sha_tail FROM {index} WHERE session_ref=?1 AND seq=6", floors = engram_store::test_history_tables().floors, index = engram_store::test_history_tables().index),
                    [SESSION],
                )
                .unwrap();
            }
            "inside a record" => row["hub_floors"][&key] = json!(FLOOR + 1),
            "missing boundary checkpoint" => {
                db.execute(
                    &format!(
                        "DELETE FROM {index} WHERE session_ref=?1 AND seq=4",
                        index = engram_store::test_history_tables().index
                    ),
                    [SESSION],
                )
                .unwrap();
            }
            "malformed boundary checkpoint" => {
                db.pragma_update(None, "ignore_check_constraints", true)
                    .unwrap();
                db.execute(
                    &format!(
                        "UPDATE {index} SET sha_tail=x'01' WHERE session_ref=?1 AND seq=4",
                        index = engram_store::test_history_tables().index
                    ),
                    [SESSION],
                )
                .unwrap();
            }
            _ => unreachable!(),
        }
        save_row(&db, &row);
        assert_failed_upload(&state, &db, &row, code, "manifest read", case).await;
    }
}

#[tokio::test]
async fn upload_refuses_a_malformed_floor_value_before_attempting_to_write() {
    let (_dir, descriptor, state) = setup();
    let db = db(&descriptor);
    let mut row = queue_cut(&state, &db);
    row["hub_floors"][floor_key()] = json!("not an offset");
    save_row(&db, &row);

    // A row that cannot be decoded never reaches the upload job.
    let store = state.store.as_ref().unwrap();
    let access = FixtureHub::default();
    let error = Driver::default().tick(store, &access).await.unwrap_err();
    assert_eq!(door_store(error)["error"], "unavailable");
    assert_eq!(
        source_status(store, ID).unwrap_err()["error"],
        "unavailable"
    );
    assert!(access.objects.calls().is_empty());
    assert_eq!(saved_row(&db), row);
}

#[tokio::test]
async fn upload_refuses_damaged_or_missing_retained_payloads() {
    for (case, code) in [
        ("damaged payload", "cut_digest_mismatch"),
        ("missing payload", "cut_range_not_local"),
        ("wrong boundary state", "cut_digest_mismatch"),
    ] {
        let (_dir, descriptor, state) = setup();
        let db = db(&descriptor);
        let row = queue_cut(&state, &db);
        match case {
            "damaged payload" => {
                let wrong = encode_record_frame(A, FLOOR as u64, &[0; SIZE]).unwrap();
                db.execute(
                    &format!(
                        "UPDATE {records} SET bytes=?2 WHERE session_ref=?1 AND seq=6",
                        records = engram_store::test_history_tables().records
                    ),
                    params![SESSION, wrong],
                )
                .unwrap();
            }
            "missing payload" => {
                db.execute(
                    &format!(
                        "DELETE FROM {records} WHERE session_ref=?1 AND seq=6",
                        records = engram_store::test_history_tables().records
                    ),
                    [SESSION],
                )
                .unwrap();
            }
            "wrong boundary state" => {
                db.execute(
                    &format!("UPDATE {index} SET sha_chaining=zeroblob(32) WHERE session_ref=?1 AND seq=4", index = engram_store::test_history_tables().index),
                    [SESSION],
                )
                .unwrap();
            }
            _ => unreachable!(),
        }
        assert_failed_upload(&state, &db, &row, code, "source read", case).await;
    }
}
