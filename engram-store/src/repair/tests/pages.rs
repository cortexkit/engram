//! Every page of a store is destroyed, one at a time.

use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicUsize, Ordering},
        Mutex,
    },
};

use cortexkit_store::repair::kit::{Contents, Damager, Row};
use rusqlite::types::Value;

use super::{
    super::tables::{Group, TABLES},
    sample::{copy_of, digest, ends, floor, is_free_to_write, read, Sample},
    *,
};
use crate::{tests::descriptor_at, EngramStore};

fn tables_of(group: Group) -> impl Iterator<Item = &'static str> {
    TABLES
        .iter()
        .filter(move |(_, other)| *other == group)
        .map(|(name, _)| *name)
}

/// What the store was before the damage.
struct Original {
    contents: Contents,
    free: BTreeSet<Session>,
}

/// What every end of a repair has to keep. Returns which end it was.
fn check(sample: &Sample, original: &Original, damaged: &Path, what: &str) -> String {
    let files = |dir: &Path| {
        ["store.db", "store.db-wal"].map(|name| std::fs::read(dir.join(name)).unwrap_or_default())
    };
    let before = files(damaged);
    let descriptor = descriptor_at(damaged);
    let end = repair_store(&descriptor, sample.circumstances(), &mut |_| {})
        .unwrap_or_else(|error| panic!("{what}: {error}"));
    let counts = match end {
        StoreRepair::NotDamaged => return "not damaged".into(),
        StoreRepair::Ended(why) => {
            assert!(
                files(damaged) == before,
                "{what}: {why:?} and a file has changed"
            );
            assert_ne!(why.code, SETTLING_FAILED, "{what}: {why:?}");
            return format!("ended: {}", why.code);
        }
        StoreRepair::Repaired { counts, .. } => counts,
        end => panic!("{what}: {end:?}"),
    };
    let store = EngramStore::open(&descriptor)
        .unwrap_or_else(|error| panic!("{what}: {error}, {counts:?}"));
    let new = Contents::read(&damaged.join("store.db")).unwrap();
    for table in tables_of(Group::Promise) {
        let rows = |contents: &Contents| contents.rows(table).cloned().collect::<Vec<_>>();
        assert!(
            rows(&new) == rows(&original.contents),
            "{what}: the promise table {table} has changed"
        );
    }
    for table in ["generation_retirement_tombstones"] {
        for row in original.contents.rows(table) {
            assert!(new.rows(table).any(|new| new == row), "{what}: {table}");
        }
    }
    for (chat, said) in &sample.chats {
        let what = format!("{what}: chat {}, {counts:?}", chat[15]);
        for (stream, end) in ends(&store, *chat) {
            let whole = said
                .streams
                .get(&stream)
                .unwrap_or_else(|| panic!("{what}: {stream}"));
            assert!(end <= whole.len() as u64, "{what}: {stream} ends too late");
            let mut at = floor(&store, *chat, &stream);
            for (offset, bytes) in read(&store, *chat, &stream) {
                let range = offset as usize..offset as usize + bytes.len();
                assert!(
                    whole[range.clone()] == bytes,
                    "{what}: {stream} at {offset}"
                );
                assert!(
                    offset == at || said.is_in_cloud,
                    "{what}: {stream} has a gap from {at} to {offset}"
                );
                at = range.end as u64;
            }
            assert!(
                at == end || said.is_in_cloud,
                "{what}: {stream} stops at {at} of {end}"
            );
            let end_digest = store.session_stream_digest(*chat, &stream, end).unwrap();
            if let Some(found) = end_digest {
                assert_eq!(
                    found.digest,
                    digest(&whole[..end as usize]).finish(),
                    "{what}"
                );
            }
        }
        assert!(
            original.free.contains(chat) || !is_free_to_write(&store, *chat),
            "{what}: anybody may write to it now"
        );
    }
    // The sums say what the list says.
    let is_waiting = |row: &&Row| row.column("published") == Some(&Value::Integer(0));
    let stats = store.generation_stats().unwrap();
    let backups = new.rows("generations").count() as u64;
    let waiting = new.rows("generations").filter(is_waiting).count() as u64;
    assert_eq!(
        (stats.staged, stats.staged_unpublished),
        (backups, waiting),
        "{what}"
    );
    drop(store);
    format!("repaired: {counts:?}")
}

/// `size` is how often each chat says what it says in the small store. With
/// `filled_only`, the pages of empty tables and indexes stay as they are.
fn destroy_every_page(size: usize, leaves_log: bool, filled_only: bool) {
    let mut sample = Sample::of_everything(size);
    let free = sample
        .chats
        .keys()
        .copied()
        .filter(|chat| is_free_to_write(sample.store(), *chat))
        .collect();
    sample.close(leaves_log);
    // The damager looks at a healthy copy, because opening the store would end its log.
    let healthy = copy_of(&sample.dir);
    let contents = Contents::read(&healthy.join("store.db")).unwrap();
    let pages = Damager::new(&healthy.join("store.db"), 1).unwrap().pages;
    let original = Original { contents, free };
    let empty = empty_trees(&healthy);
    std::fs::remove_dir_all(&healthy).unwrap();
    let in_file = std::fs::metadata(sample.path()).unwrap().len() / 4096;
    let next = AtomicUsize::new(0);
    let tally: Mutex<BTreeMap<String, usize>> = Mutex::default();
    std::thread::scope(|scope| {
        for _ in 0..std::thread::available_parallelism().map_or(2, usize::from) {
            scope.spawn(|| {
                while let Some(facts) = pages.get(next.fetch_add(1, Ordering::Relaxed)) {
                    if u64::from(facts.page) > in_file
                        || (filled_only && empty.contains(&facts.owner))
                    {
                        continue;
                    }
                    let damaged = copy_of(&sample.dir);
                    let noise = digest(&facts.page.to_be_bytes()).finish().repeat(128);
                    write_page(&damaged, facts.page, &noise);
                    let what = format!("page {} ({} {:?})", facts.page, facts.owner, facts.usage);
                    let end = check(&sample, &original, &damaged, &what);
                    *tally.lock().unwrap().entry(end).or_default() += 1;
                    std::fs::remove_dir_all(damaged).unwrap();
                }
            });
        }
    });
    for (end, pages) in tally.into_inner().unwrap() {
        println!("{pages} {end}");
    }
}

/// The tables without a row, and their indexes.
fn empty_trees(dir: &Path) -> BTreeSet<String> {
    let conn = rusqlite::Connection::open(dir.join("store.db")).unwrap();
    let trees: Vec<(String, String)> = conn
        .prepare("SELECT name,tbl_name FROM sqlite_schema WHERE rootpage>0")
        .unwrap()
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
        .unwrap()
        .collect::<rusqlite::Result<_>>()
        .unwrap();
    let is_empty = |table: &str| -> bool {
        let sql = format!("SELECT NOT EXISTS(SELECT 1 FROM \"{table}\")");
        conn.query_row(&sql, [], |row| row.get(0)).unwrap()
    };
    let empty = trees.into_iter().filter(|(_, table)| is_empty(table));
    empty.map(|(name, _)| name).collect()
}

fn write_page(dir: &Path, page: u32, bytes: &[u8]) {
    use std::io::{Seek, SeekFrom, Write};
    let path: PathBuf = dir.join("store.db");
    let mut file = std::fs::OpenOptions::new().write(true).open(path).unwrap();
    file.seek(SeekFrom::Start(u64::from(page - 1) * 4096))
        .unwrap();
    file.write_all(bytes).unwrap();
}

#[test]
fn a_store_with_any_page_destroyed_is_repaired_rightly_or_not_at_all() {
    destroy_every_page(1, false, false);
}

/// As after a kill: the newest commits are only in the log beside the database.
#[test]
fn the_same_with_a_log_beside_it() {
    destroy_every_page(1, true, true);
}

/// Long chats, so that pages lead to other pages in the larger tables. Run it after a
/// change of the rules or of `cortexkit-store`. It takes about two minutes with 8 CPUs:
///
/// `cargo test --locked --release -p engram-store --lib -- --ignored --nocapture every_page_of_a_large_store`
#[test]
#[ignore = "takes some minutes; the command is above"]
fn every_page_of_a_large_store() {
    destroy_every_page(40, false, false);
    destroy_every_page(40, true, true);
}
