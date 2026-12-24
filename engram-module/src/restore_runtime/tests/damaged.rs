//! A module's database can be damaged long before anybody restores it.

use crate::test_support::*;
use crate::*;

/// Kept open like a running module's, so that the backup reads it at once.
pub(crate) struct Damaged {
    pub(crate) home: PathBuf,
    pub(crate) state: EngramState,
    pub(crate) generation: u64,
    database: Vec<u8>,
    _module: rusqlite::Connection,
}

/// Approvals and one healthy module in one backup. The definition of an index
/// in the database of Approvals is `index`, although it was built for column
/// `a`: SQLite's check reports every row, and the file is otherwise sound.
pub(crate) fn backed_up(index: &str) -> Damaged {
    let (home, state) = fleet_backup_test_fixture();
    write_fleet_module_entries(&home, "healthy", &[("healthy/files", "files", 0x33)]);
    let module = home.join("cingulate");
    std::fs::create_dir_all(&module).unwrap();
    std::fs::write(
        module.join("engram-catalog.json"),
        r#"{"schema_version":1,"module_id":"cingulate","entries":[{"entry_id":"cingulate/approvals","class":"portable","mechanism":"page-db","path":"approvals.db","writer_interaction":"read-transaction-live"}]}"#,
    )
    .unwrap();
    let path = module.join("approvals.db");
    let connection = rusqlite::Connection::open(&path).unwrap();
    connection
        .execute_batch(&format!(
            "PRAGMA journal_mode=WAL;
             CREATE TABLE t (id INTEGER PRIMARY KEY, a TEXT, b TEXT);
             WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<200)
             INSERT INTO t SELECT i, 'private-' || i, 'other-' || i FROM n;
             CREATE INDEX by_a ON t(a);
             PRAGMA writable_schema=ON;
             UPDATE sqlite_schema SET sql='CREATE INDEX by_a ON t({index})' WHERE name='by_a';
             PRAGMA writable_schema=OFF;
             PRAGMA wal_checkpoint(TRUNCATE);"
        ))
        .unwrap();
    let reply = state
        .backup_run_management(&json!({"captureOnly": true}))
        .unwrap();
    assert_eq!(reply["skipped"], json!([]), "{reply}");
    Damaged {
        generation: reply["generation"].as_u64().unwrap(),
        database: std::fs::read(&path).unwrap(),
        home,
        state,
        _module: connection,
    }
}

impl Damaged {
    pub(crate) fn request(&self, target: &Path) -> serde_json::Value {
        json!({"generation": self.generation, "targetRoot": target})
    }

    fn restored(&self, target: &Path) -> Vec<u8> {
        std::fs::read(target.join("cingulate_approvals/approvals.db")).unwrap()
    }
}

const SENTENCE: &str = "The database of Approvals was already damaged when it was backed up. \
                        It was restored as it is.";

#[test]
fn a_damaged_database_is_given_back_with_everything_else_and_named() {
    let _kdf_slot = kdf();
    let f = backed_up("b");
    let target = f.home.join("restored");
    let reply = f.state.restore_run(&f.request(&target)).unwrap();
    let damaged = reply["damaged"].as_array().unwrap();
    assert_eq!(damaged.len(), 1, "{reply}");
    assert_eq!(damaged[0]["entryId"], "cingulate/approvals");
    assert_eq!(damaged[0]["path"], "approvals.db");
    assert_eq!(damaged[0]["sentence"], SENTENCE);
    assert!(damaged[0].get("checked").is_none());
    let detail = damaged[0]["detail"].as_str().unwrap();
    assert!(detail.contains("index by_a"), "{detail}");
    assert!(!detail.contains("private-"), "a row's contents: {detail}");
    assert_eq!(reply["restored"].as_array().unwrap().len(), 2, "{reply}");
    assert_eq!(f.restored(&target), f.database);
    assert_eq!(
        std::fs::read(target.join("healthy_files/data.bin")).unwrap(),
        vec![0x33; 96_000]
    );

    let mut healthy = f.request(&f.home.join("healthy-only"));
    healthy["paths"] = json!(["healthy/files"]);
    let reply = f.state.restore_run(&healthy).unwrap();
    assert!(reply.get("damaged").is_none(), "{reply}");
    let _ = std::fs::remove_dir_all(&f.home);
}

#[test]
fn a_database_that_cant_be_checked_isnt_called_damaged() {
    let _kdf_slot = kdf();
    let f = backed_up("a COLLATE only_there");
    let target = f.home.join("restored");
    let reply = f.state.restore_run(&f.request(&target)).unwrap();
    let named = &reply["damaged"][0];
    assert_eq!(named["checked"], false, "{reply}");
    assert_eq!(
        named["sentence"],
        "The database of Approvals was restored as it was backed up, but it couldn't be checked \
         for damage."
    );
    assert_eq!(f.restored(&target), f.database);
    let _ = std::fs::remove_dir_all(&f.home);
}

#[cfg(unix)]
#[test]
fn a_private_restore_refuses_a_damaged_database_until_the_caller_takes_it() {
    use std::os::unix::fs::DirBuilderExt;
    let _kdf_slot = kdf();
    for (index, sentence) in [
        (
            "b",
            "The database of Approvals was already damaged when it was backed up. It was not \
             restored.",
        ),
        (
            "a COLLATE only_there",
            "The database of Approvals couldn't be checked for damage. It was not restored.",
        ),
    ] {
        let f = backed_up(index);
        let target = f.home.join("private");
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&target)
            .unwrap();
        let mut request = f.request(&target);
        request["privateTarget"] = json!(true);
        for allow in [json!(null), json!(false)] {
            if !allow.is_null() {
                request["allowDamaged"] = allow;
            }
            let (code, message) = f.state.restore_run(&request).unwrap_err();
            assert_eq!(code, "restored_database_damaged", "{message}");
            let refusal: serde_json::Value = serde_json::from_str(&message).unwrap();
            assert_eq!(refusal["message"], sentence);
            assert_eq!(refusal["damaged"][0]["entryId"], "cingulate/approvals");
            assert!(std::fs::read_dir(&target).unwrap().next().is_none());
        }
        request["allowDamaged"] = json!(true);
        let reply = f.state.restore_run(&request).unwrap();
        // A private restore keeps the name that the backup recorded.
        assert_eq!(
            reply["damaged"][0]["path"], "cingulate/approvals",
            "{reply}"
        );
        assert_eq!(
            std::fs::read(target.join("cingulate_approvals/cingulate/approvals")).unwrap(),
            f.database
        );

        request["allowDamaged"] = json!("yes");
        let mut elsewhere = f.request(&f.home.join("elsewhere"));
        elsewhere["allowDamaged"] = json!(true);
        for refused in [&request, &elsewhere] {
            assert_eq!(
                f.state.restore_run(refused).unwrap_err().0,
                "invalid_request"
            );
        }
        let own = f.state.enrollment().unwrap().device_pseudonym;
        assert_eq!(
            restore_runtime::validate_job_params(&elsewhere, own)
                .unwrap_err()
                .0,
            "invalid_request"
        );
        let _ = std::fs::remove_dir_all(&f.home);
    }
}
