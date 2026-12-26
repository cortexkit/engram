//! A module that is switched off has closed its database: the file is complete,
//! and nothing lies beside it.

use super::super::closed::ClosedDatabase;
use super::*;

fn closed_database(path: &Path) {
    let connection = Connection::open(path).unwrap();
    connection
        .execute_batch("PRAGMA journal_mode=WAL; CREATE TABLE t(id INTEGER PRIMARY KEY, v BLOB);")
        .unwrap();
    for id in 0..400i64 {
        connection
            .execute("INSERT INTO t VALUES (?1, ?2)", (id, vec![id as u8; 900]))
            .unwrap();
    }
    connection
        .execute("INSERT INTO t VALUES (1000, 'the last write')", [])
        .unwrap();
    drop(connection);
    assert_eq!(beside(path), Vec::<String>::new());
}

/// The files in the database's folder other than the database.
fn beside(path: &Path) -> Vec<String> {
    let mut names: Vec<_> = fs::read_dir(path.parent().unwrap())
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .filter(|name| *name != path.file_name().unwrap().to_str().unwrap())
        .collect();
    names.sort();
    names
}

/// A module that starts, commits, writes the commit into the file and stops.
fn run_module(path: &Path) {
    let connection = Connection::open(path).unwrap();
    connection
        .execute("UPDATE t SET v = randomblob(900) WHERE id = 200", [])
        .unwrap();
    drop(connection);
    assert_eq!(beside(path), Vec::<String>::new());
}

fn capture_whole(tmp: &Path, database: &Path) -> Result<Vec<StagedItem>, DbCaptureError> {
    staging(&[0x71; 32], &tmp.join("whole")).capture_whole_db(
        "mod/whole",
        database,
        &mut seq_ids(),
        None,
    )
}

fn capture_pages(tmp: &Path, database: &Path) -> Result<PageDbCapture, DbCaptureError> {
    staging(&[0x72; 32], &tmp.join("pages")).capture_page_db(
        "mod/pages",
        database,
        &mut seq_ids(),
        None,
    )
}

#[test]
fn a_closed_database_is_backed_up_whole_and_nothing_appears_beside_it() {
    let tmp = tempdir("closed");
    fs::create_dir(tmp.join("module")).unwrap();
    let database = tmp.join("module/store.db");
    closed_database(&database);
    let before = fs::read(&database).unwrap();

    let (pages, page_size) = page_db_geometry(&database).unwrap();
    let captured = capture_pages(&tmp, &database).unwrap();
    assert_eq!(pages as usize, captured.page_digests.len());
    // It has no free pages, so what is backed up are the file's own bytes.
    assert_eq!(
        captured.page_digests,
        before
            .chunks(page_size as usize)
            .map(|page| *blake3::hash(page).as_bytes())
            .collect::<Vec<_>>()
    );

    let items = capture_whole(&tmp, &database).unwrap();
    let restored = tmp.join("restored.db");
    reassemble_whole_db(&staging(&[0x71; 32], &tmp.join("whole")), &items, &restored);
    let last: String = Connection::open(&restored)
        .unwrap()
        .query_row("SELECT v FROM t WHERE id = 1000", [], |row| row.get(0))
        .unwrap();
    assert_eq!(last, "the last write");

    assert_eq!(beside(&database), Vec::<String>::new());
    assert_eq!(fs::read(&database).unwrap(), before);
    fs::remove_dir_all(tmp).unwrap();
}

/// Half of the pages may be from before the module's commit, half from after.
#[test]
fn a_module_that_starts_during_the_reading_makes_the_database_unreadable() {
    let tmp = tempdir("closed-race");
    fs::create_dir(tmp.join("module")).unwrap();
    let database = tmp.join("module/store.db");
    closed_database(&database);
    let refused = |error: DbCaptureError| {
        assert!(error.is_source_fault(), "{error:?}");
        assert!(
            format!("{error:?}").contains("its module opened it in the meantime"),
            "{error:?}"
        );
    };

    // It keeps running.
    let module = Arc::new(Mutex::new(None));
    let start = |module: &Arc<Mutex<Option<Connection>>>| {
        let (module, path) = (Arc::clone(module), database.clone());
        while_reading::once(&database, move || {
            let connection = Connection::open(path).unwrap();
            connection
                .execute("INSERT INTO t VALUES (2000, 'new')", [])
                .unwrap();
            *module.lock().unwrap() = Some(connection);
        });
    };
    start(&module);
    refused(capture_pages(&tmp, &database).unwrap_err());
    module
        .lock()
        .unwrap()
        .take()
        .unwrap()
        .execute("DELETE FROM t WHERE id = 2000", [])
        .unwrap();
    start(&module);
    refused(capture_whole(&tmp, &database).unwrap_err());
    module.lock().unwrap().take();

    // It is gone again by the time the reading ends.
    let path = database.clone();
    while_reading::once(&database, move || run_module(&path));
    refused(capture_pages(&tmp, &database).unwrap_err());
    let path = database.clone();
    while_reading::once(&database, move || run_module(&path));
    refused(capture_whole(&tmp, &database).unwrap_err());

    for staged in ["pages", "whole"] {
        let left: Vec<_> = fs::read_dir(tmp.join(staged)).unwrap().collect();
        assert!(left.is_empty(), "{staged}: {left:?}");
    }
    capture_pages(&tmp, &database).expect("the next backup has it");
    capture_whole(&tmp, &database).expect("the next backup has it");
    fs::remove_dir_all(tmp).unwrap();
}

/// A commit right after the first look could carry the same time stamp as the
/// one right before it, and nothing else in or about the file has to differ.
#[test]
fn a_file_that_was_just_written_is_not_trusted_before_its_time_stamp_settles() {
    let tmp = tempdir("closed-settles");
    let database = tmp.join("store.db");
    closed_database(&database);
    let header = |path: &Path| fs::read(path).unwrap()[..100].to_vec();
    let (first, first_bytes) = (header(&database), fs::metadata(&database).unwrap().len());
    run_module(&database);
    assert_eq!(
        (header(&database), fs::metadata(&database).unwrap().len()),
        (first, first_bytes),
        "a commit that doesn't touch the first page leaves the change counter alone"
    );

    let written = fs::metadata(&database).unwrap().modified().unwrap();
    let found = ClosedDatabase::find(&database).unwrap().unwrap();
    let age = SystemTime::now().duration_since(written).unwrap();
    assert!(age >= Duration::from_millis(50), "{age:?}");
    found.still_closed().unwrap();
    run_module(&database);
    found.still_closed().unwrap_err();
    fs::remove_dir_all(tmp).unwrap();
}

/// Something removed the `-wal` of a database that its module still has open.
/// SQLite reads such a file without an error, but only up to the last time the
/// log was written back. The earlier backup is the better copy then.
#[test]
fn a_database_that_lost_its_log_is_refused_and_not_backed_up_in_an_old_state() {
    let tmp = tempdir("lost-log");
    let live = tmp.join("live.db");
    let connection = Connection::open(&live).unwrap();
    connection
        .execute_batch(
            "PRAGMA journal_mode=WAL; CREATE TABLE t(id INTEGER PRIMARY KEY);
             PRAGMA wal_checkpoint(TRUNCATE); INSERT INTO t VALUES (1);",
        )
        .unwrap();
    let lost = tmp.join("lost.db");
    fs::copy(&live, &lost).unwrap();
    fs::write(tmp.join("lost.db-shm"), []).unwrap();
    for refusal in [
        capture_whole(&tmp, &lost).map(drop).unwrap_err(),
        capture_pages(&tmp, &lost).map(drop).unwrap_err(),
    ] {
        assert!(refusal.is_source_fault(), "{refusal:?}");
        assert!(
            format!("{refusal:?}").contains("-wal companion is absent"),
            "{refusal:?}"
        );
    }
    capture_whole(&tmp, &live).expect("nothing is missing here");
    drop(connection);
    fs::remove_dir_all(tmp).unwrap();
}
