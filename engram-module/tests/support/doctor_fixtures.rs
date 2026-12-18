use std::{
    fs,
    io::{self, Write},
    path::Path,
};

/// A sparse SQLite header for quick checks that never hand the file to SQLite.
pub fn sparse_freelist(path: &Path) -> io::Result<()> {
    let mut file = fs::File::create(path)?;
    let mut header = [0; 100];
    header[..16].copy_from_slice(b"SQLite format 3\0");
    header[16..18].copy_from_slice(&1_u16.to_be_bytes()); // 65,536-byte pages
    header[28..32].copy_from_slice(&4097_u32.to_be_bytes());
    header[36..40].copy_from_slice(&4096_u32.to_be_bytes());
    file.write_all(&header)?;
    file.set_len(4097 * 65_536)
}

/// SQLite generates the actual freelist, including its trunk pages. Keep a
/// live row so the compaction test can distinguish reclaiming from data loss.
pub fn real_freelist(path: &Path) {
    let conn = rusqlite::Connection::open(path).unwrap();
    conn.execute_batch(
        "PRAGMA journal_mode=DELETE; PRAGMA synchronous=OFF;
        CREATE TABLE doctor_fixture(data BLOB);
        INSERT INTO doctor_fixture VALUES (x'2A'), (zeroblob(270532608));
        DELETE FROM doctor_fixture WHERE length(data) > 1;",
    )
    .unwrap();
}
