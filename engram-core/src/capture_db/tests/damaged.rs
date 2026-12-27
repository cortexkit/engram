//! A database can be damaged before it is backed up. Its backup is then a
//! faithful copy, and a restore gives it back and says so.

use super::*;
use crate::commit::{DataRef, Entry, Item, ItemKind};
use crate::restore::{ChunkSource, RestoreCheckProgress, RestoreError, RestoreRun, RestoreState};
use std::collections::HashMap;

fn database(path: &Path, index: &str) -> Vec<u8> {
    let connection = make_page_db(path, 50);
    define_index(&connection, index);
    fs::read(path).unwrap()
}

/// Rewrites the definition of an index without rebuilding it, as a crashed or
/// faulty writer could leave it. The file itself stays well-formed.
fn define_index(connection: &Connection, index: &str) {
    connection
        .execute_batch(&format!(
            "ALTER TABLE t ADD COLUMN a INTEGER;
             ALTER TABLE t ADD COLUMN b INTEGER;
             UPDATE t SET a = 700000 + id, b = 900000 - id;
             CREATE INDEX by_a ON t(a);
             PRAGMA writable_schema=ON;
             UPDATE sqlite_schema SET sql='CREATE INDEX by_a ON t({index})' WHERE name='by_a';
             PRAGMA writable_schema=OFF;
             PRAGMA wal_checkpoint(TRUNCATE);"
        ))
        .unwrap();
}

struct Objects(HashMap<[u8; 16], Vec<u8>>);

impl ChunkSource for Objects {
    fn fetch(&self, object: &ObjRef, _: ObjectType) -> Result<Vec<u8>, RestoreError> {
        Ok(self.0[&object.object_id].clone())
    }
}

fn whole_db(bytes: &[u8]) -> (Vec<Entry>, Objects) {
    let digest = *blake3::hash(bytes).as_bytes();
    let object = ObjRef {
        object_id: [0x31; 16],
        digest,
        encoding_id: 1,
        key_epoch: 0,
        raw_len: bytes.len() as u64,
        wire_len: bytes.len() as u64,
        wire_b3: digest,
    };
    let item = Item {
        path: "db".into(),
        kind: ItemKind::Db,
        mode: 0o600,
        raw_len: bytes.len() as u64,
        digest,
        // A slice, because an item with one whole object is read as a database
        // that was backed up page by page.
        data: vec![DataRef::Slice {
            slab: object,
            offset: 0,
            len: bytes.len() as u64,
        }],
        symlink_target: String::new(),
    };
    let entry = Entry {
        entry_id: "db".into(),
        adapter_version: 1,
        class: 2,
        capture_stamp: 1,
        cursor_authority: 0,
        items: vec![item],
    };
    let objects = Objects(HashMap::from([([0x31; 16], bytes.to_vec())]));
    (vec![entry], objects)
}

fn run<'a>(dir: &Path, source: &'a dyn ChunkSource) -> RestoreRun<'a> {
    RestoreRun {
        scratch_dirs: Default::default(),
        targets: BTreeMap::from([("db".to_string(), dir.join("target/db"))]),
        work_dir: dir.join("run"),
        source,
        retain_backup_dir: None,
        unconsented_backup_dir: None,
    }
}

/// Restores the backup and checks that it installs, byte for byte, with the
/// finding beside it, and that a caller which needs a sound database gets none.
fn comes_back_as_it_was(
    dir: &Path,
    entries: &[Entry],
    source: &dyn ChunkSource,
    original: &[u8],
    checked: bool,
    says: &str,
) {
    let run = run(dir, source);
    let mut journal = RecordingJournal(BTreeMap::new(), BTreeMap::new());
    run.prepare(entries, &mut journal).unwrap();
    let findings = &journal.1["db"].database_findings;
    assert_eq!(findings.len(), 1, "{findings:?}");
    let finding = &findings["db"];
    assert_eq!(finding.checked, checked, "{finding:?}");
    assert!(finding.detail.contains(says), "{finding:?}");
    assert!(finding.detail.chars().count() <= 200, "{finding:?}");
    for value in ["7000", "8999"] {
        assert!(
            !finding.detail.contains(value),
            "a row's value: {finding:?}"
        );
    }

    let plan = run.plan_entry("db").unwrap();
    run.install_entry("db", &plan, &mut journal, &|_| Ok(()))
        .unwrap();
    assert_eq!(journal.0["db"], RestoreState::Committed);
    assert_eq!(fs::read(dir.join("target/db/db")).unwrap(), original);

    let selected = dir.join("selected");
    let strict = crate::restore::materialize_selected(entries, None, source, &selected);
    assert!(
        matches!(strict, Err(RestoreError::ValidationFailed(_))),
        "{strict:?}"
    );
    assert!(!selected.join("db").exists());
}

#[test]
fn a_database_that_was_damaged_or_cant_be_checked_comes_back_as_it_was() {
    for (index, checked, says) in [
        ("b", true, "missing from index by_a"),
        ("a COLLATE only_there", false, "only_there"),
    ] {
        let dir = tempdir("damaged-whole");
        let original = database(&dir.join("live.db"), index);
        let (entries, objects) = whole_db(&original);
        comes_back_as_it_was(&dir, &entries, &objects, &original, checked, says);
        fs::remove_dir_all(dir).unwrap();

        let dir = tempdir("damaged-pages");
        let live = dir.join("live.db");
        let original = database(&live, index);
        // A database that nobody has open is read only once it has settled.
        let open = Connection::open(&live).unwrap();
        open.query_row("SELECT 1 FROM sqlite_schema", [], |_| Ok(()))
            .unwrap();
        let staging = staging(&[0x64; 32], &dir.join("stage"));
        let capture = staging
            .capture_page_db("db", &live, &mut seq_ids(), None)
            .unwrap();
        let entries = publication_split(&capture).entries;
        let source = StagedPageSource(&staging);
        comes_back_as_it_was(&dir, &entries, &source, &original, checked, says);
        // Windows doesn't delete a file that is open.
        drop(open);
        fs::remove_dir_all(dir).unwrap();
    }
}

#[test]
fn a_file_that_is_no_database_any_more_counts_as_damaged() {
    let dir = tempdir("no-database");
    let mut bytes = database(&dir.join("live.db"), "a");
    bytes[..100].fill(0x55);
    let (entries, objects) = whole_db(&bytes);
    comes_back_as_it_was(&dir, &entries, &objects, &bytes, true, "not a database");
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn restore_check_progress_counts_sqlite_work_without_changing_findings() {
    let unrelated = RestoreCheckProgress::default();
    for (index, damaged) in [("a", false), ("b", true)] {
        let dir = tempdir("restore-check-progress");
        let live = dir.join("live.db");
        // A healthy index check must visit enough rows to call the progress
        // handler repeatedly; a damaged index can fail on the first row.
        let connection = make_page_db(&live, 2_048);
        define_index(&connection, index);
        let (whole, objects) = whole_db(&fs::read(&live).unwrap());
        let staging = staging(&[0x64; 32], &dir.join("stage"));
        let capture = staging
            .capture_page_db("db", &live, &mut seq_ids(), None)
            .unwrap();
        let pages = publication_split(&capture).entries;
        let page_source = StagedPageSource(&staging);

        for (format, entries, source) in [
            ("whole", &whole, &objects as &dyn ChunkSource),
            ("paged", &pages, &page_source as &dyn ChunkSource),
        ] {
            let mut plain = RecordingJournal(BTreeMap::new(), BTreeMap::new());
            run(&dir.join(format).join("plain"), source)
                .prepare(entries, &mut plain)
                .unwrap();
            let mut observed = RecordingJournal(BTreeMap::new(), BTreeMap::new());
            let progress = RestoreCheckProgress::default();
            let observer = progress.clone();
            assert_eq!(observer.ticks(), 0);
            run(&dir.join(format).join("observed"), source)
                .prepare_with_progress(entries, &mut observed, &progress)
                .unwrap();

            assert_eq!(observed.1, plain.1, "{format}");
            let findings = &observed.1["db"].database_findings;
            if damaged {
                assert!(findings["db"].checked, "{format}: {findings:?}");
                assert!(findings["db"].detail.contains("missing from index by_a"));
            } else {
                assert!(findings.is_empty(), "{format}: {findings:?}");
                assert!(
                    observer.ticks() > 1,
                    "{format}: SQLite did not report progress"
                );
            }
            assert_eq!(unrelated.ticks(), 0);
        }
        drop(connection);
        fs::remove_dir_all(dir).unwrap();
    }
}

#[test]
fn wrong_bytes_of_a_database_still_refuse_the_restore() {
    let dir = tempdir("wrong-bytes");
    let (entries, mut objects) = whole_db(&database(&dir.join("live.db"), "b"));
    let bytes = objects.0.get_mut(&[0x31; 16]).unwrap();
    let last = bytes.len() - 1;
    bytes[last] ^= 1;
    let mut journal = RecordingJournal(BTreeMap::new(), BTreeMap::new());
    assert!(run(&dir, &objects).prepare(&entries, &mut journal).is_err());
    assert!(journal.1.is_empty() && !dir.join("target").exists());
    fs::remove_dir_all(dir).unwrap();
}
