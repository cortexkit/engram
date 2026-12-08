use super::{OwnerReply, OWNER_CALL_HOOK};
use crate::{test_support::*, EngramState};
use engram_core::restore::{restore_entry_key, PreparedEntry};
use serde_json::{json, Value};
use std::{
    fs,
    path::{Path, PathBuf},
};

const PAGE: &str = "magic-context/context-db";
const WHOLE: &str = "magic-context/whole-db";
const TREE: &str = "magic-context/tree";

struct Fixture {
    home: PathBuf,
    catalog: PathBuf,
    state: EngramState,
    generation: u64,
}

impl Fixture {
    fn capture() -> Self {
        let (home, state) = fleet_backup_test_fixture();
        let module = home.join("magic-context");
        fs::create_dir_all(module.join("files/sub")).unwrap();
        fs::write(module.join("files/sub/note.txt"), b"historical note").unwrap();
        let page = write_db(&module.join("context.db"), "paged backup");
        page.execute_batch("PRAGMA journal_mode=WAL; INSERT INTO saved SELECT value FROM saved;")
            .unwrap();
        let _whole = write_db(&module.join("whole.db"), "whole backup");
        let catalog = module.join("engram-catalog.json");
        write_catalog(&catalog, "context.db", "whole.db", "files");
        let (_, generation) = capture_and_mark_published(&state, &json!({"captureOnly": true}));
        Self {
            home,
            catalog,
            state,
            generation: generation.device_seq,
        }
    }

    fn request(&self, target_root: &Path) -> Value {
        json!({"generation": self.generation, "targetRoot": target_root})
    }
}

fn write_catalog(catalog: &Path, page: &str, whole: &str, files: &str) {
    fs::write(
        catalog,
        json!({
            "schema_version": 1,
            "module_id": "magic-context",
            "entries": [
                {"entry_id": PAGE, "class": "portable", "mechanism": "page-db",
                 "writer_interaction": "read-transaction-live", "path": page},
                {"entry_id": WHOLE, "class": "portable", "mechanism": "whole-db", "path": whole},
                {"entry_id": TREE, "class": "portable", "mechanism": "filetree", "path": files}
            ]
        })
        .to_string(),
    )
    .unwrap();
}

fn write_db(path: &Path, value: &str) -> rusqlite::Connection {
    let db = rusqlite::Connection::open(path).unwrap();
    db.execute_batch("CREATE TABLE saved (value TEXT NOT NULL);")
        .unwrap();
    db.execute("INSERT INTO saved VALUES (?1)", [value])
        .unwrap();
    db
}

fn saved_value(path: &Path) -> String {
    assert!(path.is_file(), "missing restored database: {path:?}");
    let db =
        rusqlite::Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
            .unwrap();
    db.query_row("SELECT value FROM saved LIMIT 1", [], |row| row.get(0))
        .unwrap()
}

fn entry_root(target: &Path, entry_id: &str) -> PathBuf {
    target.join(restore_entry_key(entry_id).unwrap())
}

#[test]
fn catalog_database_run_restores_page_db_under_current_name_and_parks_live_companions() {
    let _kdf = kdf();
    let fixture = Fixture::capture();
    write_catalog(&fixture.catalog, "state/mc.db", "whole.db", "files");
    let target = fixture.home.join("restore");
    let entry = entry_root(&target, PAGE);
    fs::create_dir_all(&entry).unwrap();
    for (name, bytes) in [
        ("mc.db", "live db"),
        ("mc.db-wal", "live wal"),
        ("mc.db-shm", "live shm"),
    ] {
        fs::write(entry.join(name), bytes).unwrap();
    }
    let mut request = fixture.request(&target);
    request["entry"] = json!(PAGE);
    request["dryRun"] = json!(true);
    let preview = fixture.state.restore_run(&request).unwrap();
    let plan = preview["plan"].as_array().unwrap();
    let changes = plan
        .iter()
        .map(|change| {
            (
                change["path"].as_str().unwrap(),
                change["action"].as_str().unwrap(),
            )
        })
        .collect::<Vec<_>>();
    assert_eq!(
        changes,
        [
            ("mc.db", "replace"),
            ("mc.db-shm", "delete"),
            ("mc.db-wal", "delete")
        ]
    );
    assert_eq!(fs::read(entry.join("mc.db")).unwrap(), b"live db");

    request["dryRun"] = json!(false);
    let (code, detail) = fixture.state.restore_run(&request).unwrap_err();
    assert_eq!(code, "would_overwrite");
    assert!(
        detail.contains("1 existing file(s) will be replaced: magic-context/context-db:mc.db"),
        "{detail}"
    );

    request["overwrite"] = json!(true);
    let result = fixture.state.restore_run(&request).unwrap();
    assert_eq!(
        result["restored"],
        json!(["magic-context/context-db/mc.db"])
    );
    assert_eq!(
        fs::read_dir(&entry)
            .unwrap()
            .map(|item| item.unwrap().file_name())
            .collect::<Vec<_>>(),
        ["mc.db"]
    );
    let backup = entry_root(
        Path::new(result["preRestoreBackups"][PAGE].as_str().unwrap()),
        PAGE,
    );
    assert_eq!(fs::read(backup.join("mc.db-wal")).unwrap(), b"live wal");
    assert_eq!(fs::read(backup.join("mc.db-shm")).unwrap(), b"live shm");
    assert_eq!(saved_value(&entry.join("mc.db")), "paged backup");

    let store = fixture.state.store.as_ref().unwrap();
    let committed = store
        .restore_run_summaries()
        .unwrap()
        .into_iter()
        .find(|run| run.states.contains("committed"))
        .unwrap();
    let (rows, _) = store.restore_rows_shared(committed.restore_id).unwrap();
    let [row] = rows.as_slice() else {
        panic!("expected one journal entry")
    };
    let preparation: PreparedEntry =
        serde_json::from_slice(row.detail_blob.as_deref().unwrap()).unwrap();
    assert_eq!(
        preparation
            .nodes
            .keys()
            .map(String::as_str)
            .collect::<Vec<_>>(),
        ["mc.db"]
    );

    drop(fixture.state);
    fs::remove_dir_all(fixture.home).unwrap();
}

#[test]
fn catalog_database_run_accepts_both_child_spellings() {
    let _kdf = kdf();
    let fixture = Fixture::capture();
    write_catalog(&fixture.catalog, "state/mc.db", "whole.db", "files");
    for (index, child) in [PAGE, "mc.db"].into_iter().enumerate() {
        let target = fixture.home.join(format!("child-restore-{index}"));
        let mut request = fixture.request(&target);
        request["paths"] = json!([format!("{PAGE}/{child}")]);
        let result = fixture.state.restore_run(&request).unwrap();
        assert_eq!(result["paths"], request["paths"]);
        assert_eq!(
            result["restored"],
            json!(["magic-context/context-db/mc.db"])
        );
        let entry = entry_root(&target, PAGE);
        assert!(!entry.join(PAGE).exists());
        assert_eq!(saved_value(&entry.join("mc.db")), "paged backup");
    }
    drop(fixture.state);
    fs::remove_dir_all(fixture.home).unwrap();
}

#[test]
fn catalog_database_run_falls_back_when_the_entry_is_missing_or_its_catalog_is_unsafe() {
    let _kdf = kdf();
    let fixture = Fixture::capture();
    let restore = |name| {
        let target = fixture.home.join(name);
        let mut request = fixture.request(&target);
        request["entry"] = json!(PAGE);
        let result = fixture.state.restore_run(&request).unwrap();
        (entry_root(&target, PAGE), result["restored"].clone())
    };

    write_catalog(&fixture.catalog, "state/mc.db", "whole.db", "files");
    let (entry, restored) = restore("valid-name");
    assert_eq!(restored, json!(["magic-context/context-db/mc.db"]));
    assert_eq!(saved_value(&entry.join("mc.db")), "paged backup");

    let mut catalog: Value = serde_json::from_slice(&fs::read(&fixture.catalog).unwrap()).unwrap();
    catalog["entries"].as_array_mut().unwrap().remove(0);
    fs::write(&fixture.catalog, catalog.to_string()).unwrap();
    let (entry, restored) = restore("missing-entry");
    assert_eq!(restored, json!([PAGE]));
    assert_eq!(saved_value(&entry.join(PAGE)), "paged backup");
    assert!(!entry.join("mc.db").exists());

    let outside = fixture.home.join("escaped.db");
    for (label, unsafe_path) in [
        ("parent-path", "../../escaped.db"),
        ("absolute-path", outside.to_str().unwrap()),
    ] {
        write_catalog(&fixture.catalog, unsafe_path, "whole.db", "files");
        let (entry, restored) = restore(label);
        assert_eq!(restored, json!([PAGE]));
        assert_eq!(saved_value(&entry.join(PAGE)), "paged backup");
        assert!(!entry.join("escaped.db").exists());
        assert!(!outside.exists());
    }
    drop(fixture.state);
    fs::remove_dir_all(fixture.home).unwrap();
}

#[test]
fn catalog_database_run_renames_whole_db_but_leaves_filetree_paths_alone() {
    let _kdf = kdf();
    let fixture = Fixture::capture();
    write_catalog(
        &fixture.catalog,
        "context.db",
        "new/current.db",
        "relocated/tree",
    );
    let target = fixture.home.join("restore");
    let mut request = fixture.request(&target);
    request["paths"] = json!([WHOLE, TREE]);
    let result = fixture.state.restore_run(&request).unwrap();
    let restored = result["restored"].as_array().unwrap();
    assert!(
        restored.contains(&json!("magic-context/whole-db/current.db")),
        "{result}"
    );
    assert!(restored.contains(&json!(TREE)), "{result}");
    let database = entry_root(&target, WHOLE);
    assert!(!database.join("new").exists());
    assert!(!database.join("whole.db").exists());
    assert_eq!(saved_value(&database.join("current.db")), "whole backup");
    let tree = entry_root(&target, TREE);
    assert_eq!(
        fs::read(tree.join("sub/note.txt")).unwrap(),
        b"historical note"
    );
    assert!(!tree.join("relocated").exists());
    drop(fixture.state);
    fs::remove_dir_all(fixture.home).unwrap();
}

#[test]
fn catalog_database_unit_hands_current_name_to_the_owner() {
    let _kdf = kdf();
    let mut fixture = Fixture::capture();
    write_catalog(&fixture.catalog, "state/mc.db", "whole.db", "files");
    let config = fixture.home.join("unit-config.json");
    fs::write(
        &config,
        json!({"restoreKinds": [{"kind": "fixture", "participants": [
        {"module": "magic-context", "paths": [PAGE, "mc.db"], "source": PAGE}
        ]}]})
        .to_string(),
    )
    .unwrap();
    fixture.state.settings =
        crate::settings::Current::for_test(crate::config::load(&config).unwrap().unwrap());

    OWNER_CALL_HOOK.with(|hook| {
        hook.replace(Some(Box::new(|module, params| {
            assert_eq!(module, "magic-context");
            let source = Path::new(params["source"].as_str().unwrap());
            assert_eq!(source.file_name().unwrap(), "mc.db");
            assert_eq!(
                fs::read_dir(source.parent().unwrap())
                    .unwrap()
                    .map(|item| item.unwrap().file_name())
                    .collect::<Vec<_>>(),
                ["mc.db"]
            );
            assert_eq!(saved_value(source), "paged backup");
            Ok(OwnerReply::Imported)
        })))
    });
    let result = fixture
        .state
        .restore_unit(&json!({"generation": fixture.generation, "kind": "fixture", "id": "test"}));
    OWNER_CALL_HOOK.with(|hook| hook.take());
    let result = result.unwrap();
    assert_eq!(result["owners"][0]["status"], "imported");
    drop(fixture.state);
    fs::remove_dir_all(fixture.home).unwrap();
}
