use crate::test_support::{fleet_backup_test_fixture, kdf, page_db_fixture};
use engram_core::capture_db::while_reading;
use rusqlite::Connection;
use serde_json::json;
use std::{
    fs,
    path::Path,
    sync::{Arc, Mutex},
};

fn rows(db: &Connection) -> Vec<(i64, Vec<u8>)> {
    db.prepare("SELECT id, v FROM t ORDER BY id")
        .unwrap()
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap()
}

fn commit_rows(db: &Path, byte: u8) {
    let mut writer = Connection::open(db).unwrap();
    let tx = writer.transaction().unwrap();
    tx.execute("UPDATE t SET v = ?1", [vec![byte; 512]])
        .unwrap();
    tx.execute("INSERT INTO t (v) VALUES (?1)", [vec![byte; 512]])
        .unwrap();
    tx.commit().unwrap();
}

#[test]
fn mechanism_switch_keeps_the_wal_read_and_catalog_order() {
    let _kdf_slot = kdf();
    let (home, state) = fleet_backup_test_fixture();
    let (first, params) = page_db_fixture(&home);
    let descriptor = Path::new(params["descriptorPath"].as_str().unwrap());
    let source = Path::new(params["sourceRoot"].as_str().unwrap());
    let first_path = source.join("state.db");
    let second_path = source.join("second.db");
    let marker = source.join("order");
    fs::copy(&first_path, &second_path).unwrap();
    let second = Connection::open(&second_path).unwrap();
    second
        .execute_batch("PRAGMA journal_mode=WAL; PRAGMA wal_checkpoint(TRUNCATE);")
        .unwrap();
    fs::write(&marker, "not read").unwrap();

    fs::write(descriptor, r#"{"schema_version":1,"module_id":"page-test","entries":[
        {"entry_id":"page-test/z-db","class":"portable","mechanism":"whole-db","path":"state.db","writer_interaction":"backup-api-live"}
    ]}"#).unwrap();
    let before_whole = rows(&first);
    let path = first_path.clone();
    while_reading::once(&first_path, move || commit_rows(&path, 0x37));
    let whole = state.backup_run_management(&params).unwrap();
    let expected_first = rows(&first);
    assert!(
        expected_first != before_whole,
        "the writer committed during the WholeDb backup"
    );
    let restore = |run: &serde_json::Value, label| {
        let target = home.join(label);
        state
            .restore_run(&json!({"generation": run["generation"], "targetRoot": target}))
            .unwrap();
        target
    };
    let whole_dir = restore(&whole, "restore-whole");
    assert!(
        rows(&Connection::open(whole_dir.join("page-test_z-db/db")).unwrap()) == expected_first,
        "WholeDb must include the complete transaction committed before its backup API copy"
    );

    // The marker is declared between the two databases, but it describes
    // both reads. The database IDs sort in the reverse of declaration order.
    fs::write(descriptor, r#"{"schema_version":1,"module_id":"page-test","entries":[
        {"entry_id":"page-test/z-db","class":"portable","mechanism":"page-db","path":"state.db","writer_interaction":"read-transaction-live"},
        {"entry_id":"page-test/order","class":"portable","mechanism":"filetree","path":"order","capture":"after_databases"},
        {"entry_id":"page-test/a-db","class":"portable","mechanism":"page-db","path":"second.db","writer_interaction":"read-transaction-live"}
    ]}"#).unwrap();
    let expected_second = rows(&second);
    let order = Arc::new(Mutex::new(Vec::new()));
    for (name, database, byte) in [("z-db", &first_path, 0xA1), ("a-db", &second_path, 0xB2)] {
        let order = Arc::clone(&order);
        let marker = marker.clone();
        let path = database.clone();
        while_reading::once(database, move || {
            commit_rows(&path, byte);
            let mut order = order.lock().unwrap();
            order.push(name);
            fs::write(marker, order.join(",")).unwrap();
        });
    }
    let pages = state.backup_run_management(&params).unwrap();
    assert!(
        rows(&first) != expected_first && rows(&second) != expected_second,
        "both writers must commit while their PageDb readers are active"
    );
    assert_eq!(
        *order.lock().unwrap(),
        ["z-db", "a-db"],
        "PageDb reads must follow catalog order, not ID order"
    );
    let page_dir = restore(&pages, "restore-pages");
    for (name, expected) in [("z-db", expected_first), ("a-db", expected_second)] {
        let db =
            Connection::open(page_dir.join(format!("page-test_{name}/page-test/{name}"))).unwrap();
        assert!(
            rows(&db) == expected,
            "{name} must reflect the read transaction established before its writer committed"
        );
    }
    assert_eq!(
        fs::read(page_dir.join("page-test_order/order")).unwrap(),
        b"z-db,a-db",
        "the late entry must see both database reads even though it is declared between them"
    );

    drop((first, second, state));
    fs::remove_dir_all(home).unwrap();
}
