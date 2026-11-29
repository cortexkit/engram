use rusqlite::Connection;

#[test]
fn bundled_sqlite_includes_wal_reset_fix() {
    let db = Connection::open_in_memory().unwrap();
    let version: String = db
        .query_row("SELECT sqlite_version()", [], |row| row.get(0))
        .unwrap();
    let [major, minor, patch]: [u32; 3] = version
        .split('.')
        .map(str::parse)
        .collect::<Result<Vec<_>, _>>()
        .unwrap()
        .try_into()
        .expect("expected a three-component SQLite version");
    assert!(
        (major, minor, patch) >= (3, 51, 3),
        "SQLite {version} is missing the WAL-reset fix (3.51.3 or newer required)"
    );
}

#[test]
fn bundled_sqlite_exposes_dbpage() {
    let db = Connection::open_in_memory().unwrap();
    db.execute_batch("CREATE TABLE sample (value INTEGER)")
        .unwrap();
    let page: Vec<u8> = db
        .query_row("SELECT data FROM sqlite_dbpage WHERE pgno = 1", [], |row| {
            row.get(0)
        })
        .unwrap();
    assert!(page.starts_with(b"SQLite format 3\0"));
}
