use super::*;
use crate::filetree_pack::PACK_MEMBER_MAX;
use crate::staging::{CaptureRoots, Journal, Staging};
use std::fs::{self, OpenOptions};
use std::io::Read as _;

struct TestDir(PathBuf);

impl TestDir {
    fn new(label: &str) -> Self {
        let path =
            std::env::temp_dir().join(format!("engram-file-limit-{label}-{}", std::process::id()));
        fs::create_dir_all(path.join("tree")).unwrap();
        Self(path)
    }

    fn sparse(&self, path: &str, len: u64) {
        File::create(self.0.join(path))
            .unwrap()
            .set_len(len)
            .unwrap();
    }

    fn capture(&self, descriptor_entries: &str) -> Journal {
        let key = [42; 32];
        let staging = Staging {
            bmk: &key,
            chunker_bmk_epoch0: &key,
            account_id: [1; 16],
            keyset_id: [2; 16],
            key_epoch: 0,
            dir: self.0.join("stage"),
        };
        let plan = crate::catalog::plan(&format!(
            r#"{{"schema_version":1,"module_id":"m","entries":[
                {{"entry_id":"m/tree","class":"portable","mechanism":"filetree","path":"tree"}}
                {descriptor_entries}
            ]}}"#
        ))
        .unwrap();
        let mut next = 0u128;
        staging
            .capture_filetrees_uncommitted(
                &plan,
                CaptureRoots::data(&self.0),
                &mut || {
                    next += 1;
                    next.to_le_bytes()
                },
                None,
            )
            .unwrap()
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn sparse_file_at_plain_file_limit_is_captured_in_full() {
    assert_eq!(PLAIN_FILE_MAX, 2_147_483_648);
    let limit = PACK_MEMBER_MAX + 32;
    TEST_PLAIN_FILE_MAX.set(limit);
    let root = TestDir::new("boundary");
    root.sparse("tree/at-limit", limit);
    root.sparse("tree/over-limit", limit + 1);

    let journal = root.capture("");
    let items = &journal.entries["m/tree"];
    assert_eq!(items.len(), 1, "only the file at the limit is captured");
    assert_eq!(items[0].path, "at-limit");
    assert_eq!(items[0].raw_len, limit);
    assert_eq!(
        items[0].digest,
        *blake3::hash(&vec![0; limit as usize]).as_bytes()
    );
    assert!(items[0].chunks.iter().all(|chunk| chunk.slice.is_none()));
}

#[test]
#[cfg(feature = "capture-db")]
fn page_db_is_not_subject_to_plain_file_limit() {
    TEST_PLAIN_FILE_MAX.set(64);
    let root = TestDir::new("page-db");
    root.sparse("tree/over-limit", 65);
    let db = root.0.join("state.db");
    let writer = rusqlite::Connection::open(&db).unwrap();
    writer.execute_batch("PRAGMA journal_mode=WAL; CREATE TABLE example (value TEXT); INSERT INTO example VALUES ('data');").unwrap();
    assert!(fs::metadata(db).unwrap().len() > 64);

    let journal = root.capture(r#",{"entry_id":"m/db","class":"portable","mechanism":"page-db","path":"state.db","writer_interaction":"read-transaction-live"}"#);
    assert!(journal.entries["m/db"][0].is_db);
    assert!(journal.page_db.contains_key("m/db"));
    assert!(!journal.skip_reports.contains_key("m/db"));
    assert!(
        journal.entries["m/tree"].is_empty(),
        "the limit must apply to the neighboring filetree"
    );
}

#[test]
fn sealing_reads_stop_at_the_size_checked_on_the_open_handle() {
    let limit = PACK_MEMBER_MAX + 32;
    TEST_PLAIN_FILE_MAX.set(limit);
    let root = TestDir::new("growth");
    let name = "tree/growing";
    let path = root.0.join(name);
    let mut source = FiletreeSource::open(&root.0).unwrap();
    for (checked_size, is_large) in [(16, false), (limit, true)] {
        root.sparse(name, checked_size);
        let (reader, metadata) = source.open_regular(&path, "growing").unwrap().unwrap();
        assert_eq!(metadata.len(), checked_size);
        OpenOptions::new()
            .write(true)
            .open(&path)
            .unwrap()
            .set_len(limit + 1)
            .unwrap();
        let bytes = match read_open_file(reader, &path).unwrap() {
            SealRead::Small(bytes) if !is_large => bytes,
            SealRead::Large(mut prefix, mut remaining) if is_large => {
                remaining.read_to_end(&mut prefix).unwrap();
                prefix
            }
            _ => panic!("packing must use the size checked before the append"),
        };
        assert_eq!(bytes, vec![0; checked_size as usize]);
    }
}
