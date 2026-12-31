use super::*;
use crate::chunker::FIXED_CHUNK;
use crate::dedup::{DedupMap, MapRow};
#[cfg(unix)]
use crate::staging::StageError;
use crate::staging::{CaptureRoots, Staging};
use std::sync::{
    atomic::{AtomicBool, Ordering},
    mpsc, Arc, Mutex,
};
use std::thread;

fn tempdir(label: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!(
        "engram-dbcap-{label}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir_all(&d).unwrap();
    d
}

/// The spool is written while the owner's database is held open. Leaving a
/// hole for every gap between scattered pages costs one flush and one seek per
/// gap, which on macOS is most of the copy. The file therefore holds the
/// copied pages and nothing else, in the ascending order sealing reads them.
#[test]
fn scattered_pages_are_spooled_without_holes_in_page_order() {
    let dir = tempdir("dense-spool");
    let db = dir.join("live.db");
    let connection = make_page_db(&db, 4_000);
    let pages = dbpage_pages(&connection);
    // Short gaps, gaps longer than the write buffer, neighbours and the last
    // page. Page 31 is backed up as zeros, so its bytes are not copied.
    let last = pages.len() as u32 - 1;
    let selected = BTreeSet::from([0u32, 1, 3, 7, 8, 31, 127, 511, 800, last]);
    let overrides = PageOverrides::free_leaves(&BTreeSet::from([31]), 4096);
    let copied: Vec<u8> = selected
        .iter()
        .filter(|&&index| index != 31)
        .flat_map(|&index| pages[index as usize].iter().copied())
        .collect();

    let mut source = open_page_source(&db).unwrap();
    let transaction = source.transaction().unwrap();
    let path = dir.join("pages");
    let mut spool = spool_page_ranges(&transaction, &path, &selected, 4096, &overrides).unwrap();
    assert_eq!(
        fs::metadata(&path).unwrap().len(),
        copied.len() as u64,
        "the spool holds only the copied pages"
    );
    let mut read = Vec::new();
    spool.read_to_end(&mut read).unwrap();
    assert!(
        read == copied,
        "the spool reads back in ascending page order"
    );

    drop(spool);
    drop(transaction);
    drop(source);
    drop(connection);
    fs::remove_dir_all(dir).unwrap();
}

fn make_db(path: &Path, rows: u32) {
    let conn = Connection::open(path).unwrap();
    conn.execute_batch(
        "PRAGMA journal_mode=WAL;
         CREATE TABLE t (id INTEGER PRIMARY KEY, v TEXT NOT NULL);",
    )
    .unwrap();
    for i in 0..rows {
        conn.execute("INSERT INTO t (v) VALUES (?1)", [format!("row-{i}")])
            .unwrap();
    }
}

#[test]
fn first_page_db_staging_computes_the_content_minimum_once() {
    let dir = tempdir("first-minimum");
    make_db(&dir.join("state.db"), 20);
    let plan = crate::catalog::plan(
        r#"{"schema_version":1,"module_id":"example","entries":[
            {"entry_id":"example/db","class":"portable","mechanism":"page-db","writer_interaction":"read-transaction-live","path":"state.db"}
        ]}"#,
    )
    .unwrap();
    let bmk = [0x42; 32];
    let staging = Staging {
        bmk: &bmk,
        chunker_bmk_epoch0: &bmk,
        account_id: [0xa1; 16],
        keyset_id: [0xb2; 16],
        key_epoch: 0,
        dir: dir.join("staging"),
    };
    let mut next = 0u128;
    let before = CONTENT_MINIMUM_CALLS.with(std::cell::Cell::get);
    let journal = staging
        .capture_filetrees(
            &plan,
            CaptureRoots::data(&dir),
            &mut || {
                next += 1;
                next.to_le_bytes()
            },
            None,
        )
        .unwrap();
    let calls = CONTENT_MINIMUM_CALLS.with(std::cell::Cell::get) - before;
    assert!(journal.page_db["example/db"].closure_objects >= 2);
    fs::remove_dir_all(dir).unwrap();
    assert_eq!(calls, 1, "consolidated layout computations per capture");
}

/// A database large enough that content-defined chunking produces several
/// chunks (CDC targets ~1 MiB), for tests that must observe per-chunk
/// behaviour rather than a single whole-file chunk.
fn make_large_db(path: &Path) {
    let conn = Connection::open(path).unwrap();
    conn.execute_batch(
        "PRAGMA journal_mode=WAL;
         CREATE TABLE t (id INTEGER PRIMARY KEY, v BLOB NOT NULL);",
    )
    .unwrap();
    let mut value = vec![0u8; 4096];
    let mut x = 0x9E3779B9u32;
    for byte in value.iter_mut() {
        x = x.wrapping_mul(1664525).wrapping_add(1013904223);
        *byte = (x >> 24) as u8;
    }
    let tx = conn.unchecked_transaction().unwrap();
    for _ in 0..2048 {
        tx.execute("INSERT INTO t (v) VALUES (?1)", [&value])
            .unwrap();
    }
    tx.commit().unwrap();
}

fn make_hot_backup_db(path: &Path, rows: u32) -> (i64, u32) {
    let connection = Connection::open(path).unwrap();
    connection
        .execute_batch(
            "PRAGMA page_size=4096;
             PRAGMA journal_mode=WAL;
             PRAGMA wal_autocheckpoint=0;
             CREATE TABLE t (id INTEGER PRIMARY KEY, v BLOB NOT NULL);",
        )
        .unwrap();
    let value = vec![0xA5; 3072];
    let transaction = connection.unchecked_transaction().unwrap();
    for _ in 0..rows {
        transaction
            .execute("INSERT INTO t (v) VALUES (?1)", [&value])
            .unwrap();
    }
    transaction.commit().unwrap();
    connection
        .execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")
        .unwrap();
    let page_count = connection
        .query_row("PRAGMA page_count", [], |row| row.get(0))
        .unwrap();
    (i64::from(rows), page_count)
}

struct HotWriter {
    stop: Arc<AtomicBool>,
    committed_counts: Arc<Mutex<Vec<i64>>>,
    join: Option<thread::JoinHandle<()>>,
}

impl Drop for HotWriter {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(join) = self.join.take() {
            crate::join_test_thread(join).expect("hot writer thread panicked");
        }
    }
}

fn start_hot_writer(path: PathBuf, initial_count: i64) -> HotWriter {
    let stop = Arc::new(AtomicBool::new(false));
    let committed_counts = Arc::new(Mutex::new(vec![initial_count]));
    let (ready_tx, ready_rx) = mpsc::sync_channel(1);
    let thread_stop = Arc::clone(&stop);
    let thread_counts = Arc::clone(&committed_counts);
    let join = thread::spawn(move || {
        let connection = Connection::open(path).unwrap();
        connection
            .execute_batch(
                "PRAGMA journal_mode=WAL;
                 PRAGMA synchronous=OFF;
                 PRAGMA wal_autocheckpoint=0;",
            )
            .unwrap();
        let mut next_id = initial_count + 1;
        while !thread_stop.load(Ordering::Acquire) {
            connection
                .execute(
                    "INSERT INTO t (id, v) VALUES (?1, ?2)",
                    (next_id, b"writer".as_slice()),
                )
                .unwrap();
            thread_counts.lock().unwrap().push(next_id);
            let _ = ready_tx.try_send(());
            next_id += 1;
            thread::sleep(Duration::from_millis(1));
        }
    });
    ready_rx
        .recv_timeout(Duration::from_secs(2))
        .expect("hot writer did not commit its first row");
    HotWriter {
        stop,
        committed_counts,
        join: Some(join),
    }
}

fn staging<'a>(bmk: &'a [u8; 32], dir: &Path) -> Staging<'a> {
    Staging {
        bmk,
        chunker_bmk_epoch0: bmk,
        account_id: [0xA1; 16],
        keyset_id: [0xB2; 16],
        key_epoch: 0,
        dir: dir.to_path_buf(),
    }
}

fn seq_ids() -> impl FnMut() -> [u8; 16] {
    let mut n: u128 = 0;
    move || {
        n += 1;
        n.to_le_bytes()
    }
}

fn make_page_db(path: &Path, row_count: u32) -> Connection {
    let connection = Connection::open(path).unwrap();
    connection
        .execute_batch(
            "PRAGMA page_size=4096;
             PRAGMA journal_mode=WAL;
             PRAGMA wal_autocheckpoint=0;
             CREATE TABLE t (id INTEGER PRIMARY KEY, v BLOB NOT NULL);",
        )
        .unwrap();
    let transaction = connection.unchecked_transaction().unwrap();
    for id in 0..row_count {
        let mut value = vec![0u8; 960];
        value[..4].copy_from_slice(&id.to_le_bytes());
        for (index, byte) in value[4..].iter_mut().enumerate() {
            *byte = id.wrapping_mul(31).wrapping_add(index as u32) as u8;
        }
        transaction
            .execute("INSERT INTO t (id, v) VALUES (?1, ?2)", (id, value))
            .unwrap();
    }
    transaction.commit().unwrap();
    connection
        .execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")
        .unwrap();
    connection
}

fn make_chunking_db(path: &Path, rows: u32) -> Connection {
    let connection = Connection::open(path).unwrap();
    connection
        .execute_batch(
            "PRAGMA page_size=512; PRAGMA journal_mode=WAL;
        PRAGMA wal_autocheckpoint=0; CREATE TABLE t(id INTEGER PRIMARY KEY, v BLOB);",
        )
        .unwrap();
    let tx = connection.unchecked_transaction().unwrap();
    {
        let mut insert = tx
            .prepare("INSERT INTO t VALUES (?1, zeroblob(400))")
            .unwrap();
        for id in 0..rows {
            insert.execute([id]).unwrap();
        }
    }
    tx.commit().unwrap();
    connection
        .execute_batch("PRAGMA wal_checkpoint(TRUNCATE)")
        .unwrap();
    connection
}

fn fetch_staged_map(st: &Staging<'_>, obj: &ObjRef) -> Result<Vec<u8>, PageMapError> {
    let ctx = crate::envelope::ObjectContext {
        account_id: st.account_id,
        keyset_id: st.keyset_id,
        object_id: obj.object_id,
        object_type: ObjectType::PageMap,
        key_epoch: st.key_epoch,
        encoding: Encoding::from_u8(obj.encoding_id).unwrap(),
    };
    let wire = fs::read(st.dir.join(hex(&obj.object_id))).unwrap();
    assert!(wire.len() as u64 <= crate::envelope::wire_cap(ObjectType::PageMap));
    crate::envelope::open(st.bmk, &ctx, &wire)
        .map_err(|e| PageMapError::ChainBroken(format!("{e:?}")))
}

struct StagedPageSource<'a>(&'a Staging<'a>);

impl crate::restore::ChunkSource for StagedPageSource<'_> {
    fn fetch(
        &self,
        obj: &ObjRef,
        object_type: ObjectType,
    ) -> Result<Vec<u8>, crate::restore::RestoreError> {
        let ctx = crate::envelope::ObjectContext {
            account_id: self.0.account_id,
            keyset_id: self.0.keyset_id,
            object_id: obj.object_id,
            object_type,
            key_epoch: self.0.key_epoch,
            encoding: Encoding::from_u8(obj.encoding_id)
                .ok_or(crate::restore::RestoreError::ObjectCorrupt(obj.object_id))?,
        };
        let wire = fs::read(self.0.dir.join(hex(&obj.object_id)))?;
        crate::envelope::open(self.0.bmk, &ctx, &wire)
            .map_err(|_| crate::restore::RestoreError::ObjectCorrupt(obj.object_id))
    }
}

fn assert_restored_image(st: &Staging<'_>, tip: &ObjRef, expected: &[u8], dest: &Path) {
    crate::restore::restore_page_db(&StagedPageSource(st), tip, dest).unwrap();
    let restored = fs::read(dest).unwrap();
    assert_eq!(restored.len(), expected.len());
    assert!(
        restored == expected,
        "restored database differs from checkpointed source"
    );
}

fn publication_split(capture: &PageDbCapture) -> crate::publish::DedupSplit {
    let journal = crate::staging::Journal {
        entries: BTreeMap::from([("db".into(), capture.items.clone())]),
        ..Default::default()
    };
    crate::publish::journal_to_entries(&journal, &crate::dedup::DedupMap::default(), 0, 0).unwrap()
}

fn scattered_page_db_capture(rows: u32, stride: u32, verify_restore: bool) -> (i32, usize) {
    let tmp = tempdir("scattered-copy");
    let db = tmp.join("live.db");
    let connection = make_page_db(&db, rows);
    let st = staging(&[0x73; 32], &tmp.join("stage"));
    let mut ids = seq_ids();
    let first = st.capture_page_db("db", &db, &mut ids, None).unwrap();
    let head = materialize_page_map(&first.map_tip, &|obj| fetch_staged_map(&st, obj)).unwrap();
    connection
        .execute("UPDATE t SET v = zeroblob(960) WHERE id % ?1 = 0", [stride])
        .unwrap();
    // Leave the updates in the WAL: the capture must copy the reader's
    // committed view, not just bytes in the last checkpointed database file.
    SPOOL_WORK.set((0, 0, 0, 0));
    let started = Instant::now();
    let patch = st
        .capture_page_db("db", &db, &mut ids, Some(&head))
        .unwrap();
    let elapsed = started.elapsed();
    let (steps, selected, ranges, _) = SPOOL_WORK.get();
    eprintln!(
        "SQLite {}: {} pages, {} bytes, {selected} selected in {ranges} ranges, \
         {steps} copy VM steps, capture {elapsed:?}, read transaction {:?}",
        rusqlite::version(),
        patch.page_digests.len(),
        patch.page_digests.len() * 4096,
        patch.read_transaction_hold,
    );
    assert!(
        ranges >= 400,
        "fixture must exercise hundreds of disjoint copy ranges: {ranges}"
    );
    if verify_restore {
        connection
            .execute_batch("PRAGMA wal_checkpoint(TRUNCATE)")
            .unwrap();
        assert_restored_image(
            &st,
            &patch.map_tip,
            &fs::read(&db).unwrap(),
            &tmp.join("restored.db"),
        );
    }
    drop(connection);
    fs::remove_dir_all(tmp).unwrap();
    (steps, selected)
}

#[test]
fn page_db_scattered_copy_has_linear_vm_work_and_restores_exact_bytes() {
    let (steps, selected) = scattered_page_db_capture(16_384, 28, true);
    assert!(
        i64::from(steps) <= 32 * selected as i64 + 100,
        "dbpage copy must use linear VM work: {steps} steps for {selected} selected pages"
    );
}

#[test]
#[ignore = "1 GiB capture timing fixture; run explicitly with --ignored --nocapture"]
fn page_db_scattered_copy_one_gib_timing() {
    scattered_page_db_capture(1_048_576, 2_048, false);
}

#[test]
fn page_db_barrier_requires_indirect_slab() {
    let tmp = tempdir("indirect-barrier");
    let db = tmp.join("live.db");
    let _conn = make_chunking_db(&db, 100);
    let st = staging(&[0x60; 32], &tmp.join("stage"));
    let mut ids = seq_ids();
    let capture = st.capture_page_db("db", &db, &mut ids, None).unwrap();
    let journal = crate::staging::Journal {
        entries: BTreeMap::from([("db".into(), capture.items)]),
        complete: true,
        ..Default::default()
    };
    fs::remove_file(st.dir.join(hex(&capture.slabs_sealed[0].object_id))).unwrap();
    assert!(
        matches!(st.write_journal(&journal, &mut ids, &[]), Err(crate::staging::StageError::Io(error)) if error.kind() == std::io::ErrorKind::NotFound),
        "missing indirect slab must prevent STAGED"
    );
    drop(_conn);
    fs::remove_dir_all(tmp).unwrap();
}

#[test]
fn page_db_restore_entry_points_agree() {
    struct Journal;
    impl crate::restore::RestoreJournal for Journal {
        fn preparation(&self, _: &str) -> Option<crate::restore::PreparedEntry> {
            None
        }
        fn record_preparation(
            &mut self,
            entry_id: &str,
            state: crate::restore::RestoreState,
            _: crate::restore::PreparedEntry,
        ) -> Result<(), crate::restore::RestoreError> {
            self.record(entry_id, state)
        }

        fn record(
            &mut self,
            _: &str,
            _: crate::restore::RestoreState,
        ) -> Result<(), crate::restore::RestoreError> {
            Ok(())
        }
        fn states(&self) -> BTreeMap<String, crate::restore::RestoreState> {
            BTreeMap::new()
        }
    }
    let tmp = tempdir("restore-entry-points");
    let db = tmp.join("live.db");
    let _conn = make_chunking_db(&db, 100);
    let st = staging(&[0x60; 32], &tmp.join("stage"));
    let capture = st.capture_page_db("db", &db, &mut seq_ids(), None).unwrap();
    let split = publication_split(&capture);
    let source = StagedPageSource(&st);
    crate::restore::materialize_selected(&split.entries, None, &source, &tmp.join("selected"))
        .expect("materialize_selected must restore the PageDb manifest");
    let run = crate::restore::RestoreRun {
        scratch_dirs: Default::default(),
        targets: BTreeMap::new(),
        work_dir: tmp.join("run"),
        source: &source,
        retain_backup_dir: None,
        unconsented_backup_dir: None,
    };
    run.prepare(&split.entries, &mut Journal)
        .expect("RestoreRun::prepare must restore the same PageDb manifest");
    let selected = fs::read(tmp.join("selected/db")).unwrap();
    let prepared = fs::read(tmp.join("run/tmp/db/db")).unwrap();
    assert_eq!(
        selected, prepared,
        "materialize_selected and RestoreRun::prepare disagree"
    );
    assert_eq!(prepared, fs::read(db).unwrap());
    drop(_conn);
    fs::remove_dir_all(tmp).unwrap();
}

#[test]
fn page_db_publication_type_truth() {
    let tmp = tempdir("publication-types");
    let db = tmp.join("live.db");
    // Keep the fixture above 5 MiB after fixed-width rows replaced JSON.
    let _conn = make_chunking_db(&db, 100_000);
    let st = staging(&[0x61; 32], &tmp.join("stage"));
    let mut ids = seq_ids();
    let capture = st.capture_page_db("db", &db, &mut ids, None).unwrap();
    let mut split = publication_split(&capture);
    let file = st
        .stage_stream(
            &mut &b"filetree bytes"[..],
            &mut ids,
            &crate::chunker::Gear::derive(&[0; 32]),
            None,
        )
        .unwrap();
    let journal = crate::staging::Journal {
        entries: BTreeMap::from([("file".into(), vec![file])]),
        ..Default::default()
    };
    let files =
        crate::publish::journal_to_entries(&journal, &crate::dedup::DedupMap::default(), 0, 0)
            .unwrap();
    split.entries.extend(files.entries);
    split.closure.extend(files.closure);
    let declaration = crate::publish::publication_declaration(&split, &[0; 32]).unwrap();
    let head = materialize_page_map(&capture.map_tip, &|obj| fetch_staged_map(&st, obj))
        .unwrap_or_else(|error| panic!("materialize the staged head map: {error}"));
    assert!(head.map_objects.len() > 2);
    assert!(head
        .map_objects
        .iter()
        .all(|obj| obj.wire_len <= PAGE_MAP_MAX_EMITTED_WIRE_BYTES));
    for claim in &declaration.closure {
        let wire = fs::read(st.dir.join(hex(&claim.object_id))).unwrap();
        assert_eq!(
            claim.object_type,
            crate::envelope::parse_header(&wire).unwrap().object_type as u8,
            "sealed type for {:?}",
            claim.object_id
        );
    }
    assert_eq!(split.entries[0].items[0].data.len(), 1);
    assert_eq!(
        capture.capture_cost.local_bytes_written,
        head.map_objects.iter().map(|r| r.wire_len).sum::<u64>()
            + capture.slabs_sealed.iter().map(|r| r.wire_len).sum::<u64>()
            + u64::from(capture.status.page_count) * u64::from(head.header.page_bytes),
        "capture cost includes the plaintext page spool, sealed slabs and map chunks"
    );
    assert_eq!(
        declaration
            .entries
            .iter()
            .map(|e| e.object_count)
            .sum::<u64>(),
        (head.map_objects.len() + capture.slabs_sealed.len() + 1) as u64
    );
    eprintln!(
        "PageDb fixture: manifest=1, maps={}, slabs={}, support={}",
        head.map_objects.len(),
        capture.slabs_sealed.len(),
        head.map_objects.len() + capture.slabs_sealed.len()
    );
    if let Ok(oracle) = std::env::var("ENGRAM_JOURNAL_COUNT") {
        let mut journal = journal;
        journal.entries.insert("db".into(), capture.items.clone());
        journal.complete = true;
        st.write_journal(&journal, &mut ids, &[]).unwrap();
        let keystore = tmp.join("fixture-keystore.json");
        fs::write(
            &keystore,
            serde_json::to_vec(&serde_json::json!({
                "account_id": st.account_id, "keyset_id": st.keyset_id, "bmks": [[0, st.bmk]]
            }))
            .unwrap(),
        )
        .unwrap();
        let output = std::process::Command::new(oracle)
            .arg(&st.dir)
            .arg(keystore)
            .output()
            .unwrap();
        assert!(output.status.success());
        let stdout = String::from_utf8(output.stdout).unwrap();
        eprintln!("{stdout}");
        assert!(stdout.contains("staged but claimed by nothing:          0"));
    }
    drop(_conn);
    fs::remove_dir_all(tmp).unwrap();
}

#[test]
fn page_db_publication_slab_membership_and_reuse() {
    let tmp = tempdir("publication-slabs");
    let db = tmp.join("live.db");
    let conn = make_chunking_db(&db, 100);
    let st = staging(&[0x62; 32], &tmp.join("stage"));
    let mut ids = seq_ids();
    let first = st.capture_page_db("db", &db, &mut ids, None).unwrap();
    let head = materialize_page_map(&first.map_tip, &|obj| fetch_staged_map(&st, obj)).unwrap();
    conn.execute_batch(
        "UPDATE t SET v = zeroblob(399) WHERE id = 5; PRAGMA wal_checkpoint(TRUNCATE)",
    )
    .unwrap();
    let patch = st
        .capture_page_db("db", &db, &mut ids, Some(&head))
        .unwrap();
    let split = publication_split(&patch);
    let declaration = crate::publish::publication_declaration(&split, &[0; 32]).unwrap();
    let live = materialize_page_map(&patch.map_tip, &|obj| fetch_staged_map(&st, obj)).unwrap();
    for slab in live.rows.values().filter_map(|row| row.slab.as_ref()) {
        assert!(
            declaration
                .closure
                .iter()
                .any(|c| c.object_id == slab.object_id),
            "missing slab {}",
            hex(&slab.object_id)
        );
    }
    let reused: Vec<_> = patch.items[0]
        .closure_only
        .iter()
        .filter(|r| r.object_type == ObjectType::Slab && !r.staged_locally)
        .collect();
    assert!(!reused.is_empty());
    for reference in reused {
        assert!(split.pin_ids.contains(&reference.object_id));
        assert!(!split.upload_ids.contains(&reference.object_id));
    }
    for reference in &head.map_objects {
        assert!(split.pin_ids.contains(&reference.object_id));
    }
    let count = crate::staging::entry_closure(&patch.items)
        .map(|r| r.object_id)
        .collect::<BTreeSet<_>>()
        .len();
    assert_eq!(count, declaration.support.len(), "generationClosure parity");
    drop(conn);
    fs::remove_dir_all(tmp).unwrap();
}

/// The page indices whose bytes differ between two images of the same
/// database, computed from the files themselves rather than the capture.
fn changed_pages(before: &[u8], after: &[u8], page_size: usize) -> BTreeSet<u32> {
    assert_eq!(
        before.len(),
        after.len(),
        "fixture must not grow the database"
    );
    before
        .chunks(page_size)
        .zip(after.chunks(page_size))
        .enumerate()
        .filter(|(_, (a, b))| a != b)
        .map(|(index, _)| index as u32)
        .collect()
}

#[test]
fn page_db_status_reports_selected_pages_ranges_and_read_hold() {
    let tmp = tempdir("capture-stats");
    let db = tmp.join("live.db");
    let connection = make_page_db(&db, 64);
    let st = staging(&[0x64; 32], &tmp.join("stage"));
    let mut ids = seq_ids();

    let base_image = fs::read(&db).unwrap();
    let total_pages = (base_image.len() / 4096) as u32;
    assert!(total_pages >= 8, "fixture too small: {total_pages} pages");
    let base_capture_started = SystemTime::now();
    let base = st.capture_page_db("db", &db, &mut ids, None).unwrap();
    let base_capture_finished = SystemTime::now();
    assert_page_db_read_times(base.status, base_capture_started, base_capture_finished);
    assert_eq!(base.status.page_count, total_pages);
    // A Base copies every page, which is one run.
    assert_eq!(base.status.selected_pages, total_pages);
    assert_eq!(base.status.selected_ranges, 1);
    assert!(base.status.read_transaction_hold > Duration::ZERO);
    assert_eq!(
        base.status.read_transaction_hold,
        base.read_transaction_hold
    );

    // Statuses saved before the timestamp fields existed leave them absent.
    let mut old_status = serde_json::to_value(base.status).unwrap();
    let old_fields = old_status.as_object_mut().unwrap();
    assert!(old_fields.remove("read_began").is_some());
    assert!(old_fields.remove("read_ended").is_some());
    let old_status: PageDbStatus = serde_json::from_value(old_status).unwrap();
    assert_eq!(old_status.read_began, None);
    assert_eq!(old_status.read_ended, None);

    // Rewrite two rows far apart so the changed pages are not adjacent.
    let head = materialize_page_map(&base.map_tip, &|obj| fetch_staged_map(&st, obj)).unwrap();
    connection
        .execute_batch(
            "UPDATE t SET v = zeroblob(960) WHERE id IN (1, 60);
             PRAGMA wal_checkpoint(TRUNCATE);",
        )
        .unwrap();
    let expected = changed_pages(&base_image, &fs::read(&db).unwrap(), 4096);
    let expected_ranges = contiguous_ranges(&expected) as u32;
    assert!(
        expected_ranges >= 2,
        "updates must touch separate pages: {expected:?}"
    );

    let patch_capture_started = SystemTime::now();
    let patch = st
        .capture_page_db("db", &db, &mut ids, Some(&head))
        .unwrap();
    let patch_capture_finished = SystemTime::now();
    assert_page_db_read_times(patch.status, patch_capture_started, patch_capture_finished);
    assert!(!patch.status.is_base);
    assert_eq!(
        patch.status.repacked_slabs, 0,
        "no repack, so only changed pages are copied"
    );
    assert_eq!(patch.status.page_count, total_pages);
    assert_eq!(patch.status.selected_pages, expected.len() as u32);
    assert_eq!(patch.status.selected_ranges, expected_ranges);
    assert!(patch.status.read_transaction_hold > Duration::ZERO);
    assert_eq!(
        patch.status.read_transaction_hold,
        patch.read_transaction_hold
    );
    drop(connection);
    fs::remove_dir_all(tmp).unwrap();
}

fn assert_page_db_read_times(
    status: PageDbStatus,
    capture_started: SystemTime,
    capture_finished: SystemTime,
) {
    let read_began = status.read_began.expect("capture records read BEGIN time");
    let read_ended = status.read_ended.expect("capture records read COMMIT time");
    assert!(capture_started <= read_began);
    assert!(read_began <= read_ended);
    assert!(read_ended <= capture_finished);

    let wall_hold = read_ended.duration_since(read_began).unwrap();
    let recorded_hold = status.read_transaction_hold;
    let difference = wall_hold.abs_diff(recorded_hold);
    assert!(
        difference <= Duration::from_millis(2),
        "read timestamps must match read transaction hold: wall={wall_hold:?}, hold={recorded_hold:?}"
    );
}

/// A full 4 MiB slab sealed Raw pads to the same wire ceiling as a CDC chunk.
const RAW_FULL_SLAB_WIRE_BYTES: u64 = crate::envelope::EDGE_OBJECT_WIRE_LIMIT;

#[test]
fn page_db_slabs_are_sealed_zstd_well_below_the_raw_size_and_restore_byte_exactly() {
    let full_slab_raw = slab_pages_for(4096) as u64 * 4096;
    assert_eq!(
        crate::envelope::bucket_ct_len(full_slab_raw + 32).unwrap()
            + crate::fmt::OBJECT_HEADER_LEN as u64,
        RAW_FULL_SLAB_WIRE_BYTES
    );
    let tmp = tempdir("zstd-slabs");
    let db = tmp.join("live.db");
    let _conn = make_page_db(&db, 5_000);
    let st = staging(&[0x63; 32], &tmp.join("stage"));
    let capture = st.capture_page_db("db", &db, &mut seq_ids(), None).unwrap();
    let full_slabs = capture
        .slabs_sealed
        .iter()
        .filter(|slab| slab.raw_len == full_slab_raw)
        .count();
    assert!(full_slabs > 0, "the fixture fills at least one slab");
    for slab in &capture.slabs_sealed {
        // Size first: sealing Raw again must fail on the size a full slab
        // costs, not only on the recorded encoding.
        if slab.raw_len == full_slab_raw {
            assert!(
                slab.wire_len * 4 <= RAW_FULL_SLAB_WIRE_BYTES,
                "a full compressible slab seals to {} bytes, not well below the Raw {}",
                slab.wire_len,
                RAW_FULL_SLAB_WIRE_BYTES
            );
        }
        let wire = fs::read(st.dir.join(hex(&slab.object_id))).unwrap();
        assert_eq!(wire.len() as u64, slab.wire_len);
        assert_eq!(
            crate::envelope::parse_header(&wire).unwrap().encoding,
            Encoding::Zstd
        );
        assert_eq!(slab.encoding_id, Encoding::Zstd as u8);
    }
    let expected = fs::read(&db).unwrap();
    assert_restored_image(&st, &capture.map_tip, &expected, &tmp.join("restored.db"));
    drop(_conn);
    fs::remove_dir_all(tmp).unwrap();
}

#[test]
fn a_patch_over_a_head_of_raw_slabs_adds_zstd_slabs_and_restores_byte_exactly() {
    let tmp = tempdir("mixed-slab-encodings");
    let db = tmp.join("live.db");
    let conn = make_page_db(&db, 2_000);
    let st = staging(&[0x64; 32], &tmp.join("stage"));
    let mut ids = seq_ids();
    // Every slab in production heads was sealed Raw before slabs were
    // compressed; the head here is written the same way.
    let base = with_slab_encoding(Encoding::Raw, || {
        st.capture_page_db("db", &db, &mut ids, None)
    })
    .unwrap();
    assert!(base
        .slabs_sealed
        .iter()
        .all(|slab| slab.encoding_id == Encoding::Raw as u8));
    let head = st.materialize_head_map(&base.map_tip).unwrap();

    conn.execute_batch(
        "UPDATE t SET v = zeroblob(960) WHERE id IN (5, 1500);
         INSERT INTO t (id, v) VALUES (5000, zeroblob(960));
         PRAGMA wal_checkpoint(TRUNCATE);",
    )
    .unwrap();
    let patch = st
        .capture_page_db("db", &db, &mut ids, Some(&head))
        .unwrap();
    assert!(!patch.status.is_base);
    assert!(!patch.slabs_sealed.is_empty());
    assert!(patch
        .slabs_sealed
        .iter()
        .all(|slab| slab.encoding_id == Encoding::Zstd as u8));

    // The patched map names reused Raw slabs and new Zstd slabs together.
    let live = st.materialize_head_map(&patch.map_tip).unwrap();
    let encodings: BTreeSet<u8> = live
        .rows
        .values()
        .filter_map(|row| row.slab.as_ref())
        .map(|slab| slab.encoding_id)
        .collect();
    assert_eq!(
        encodings,
        BTreeSet::from([Encoding::Raw as u8, Encoding::Zstd as u8])
    );

    let expected = fs::read(&db).unwrap();
    assert_restored_image(&st, &patch.map_tip, &expected, &tmp.join("restored.db"));
    drop(conn);
    fs::remove_dir_all(tmp).unwrap();
}

#[cfg(unix)]
#[test]
fn capture_scratch_and_page_map_cache_are_private() {
    use std::os::unix::fs::PermissionsExt;
    fn mode(path: &Path) -> u32 {
        fs::metadata(path).unwrap().permissions().mode() & 0o777
    }
    let tmp = tempdir("private-db");
    let db = tmp.join("live.db");
    let _conn = make_page_db(&db, 50);
    let bmk = [0x64; 32];
    let st = staging(&bmk, &tmp.join("staging/generation"));
    let mut ids = seq_ids();
    let mut page_mints = 0;
    let capture = st
        .capture_page_db(
            "db",
            &db,
            &mut || {
                page_mints += 1;
                assert_eq!(mode(&st.dir.join("snapshot")), 0o700);
                assert_eq!(mode(&st.dir.join("snapshot/pages")), 0o600);
                ids()
            },
            None,
        )
        .unwrap();
    assert!(page_mints > 0);
    let mut whole_mints = 0;
    st.capture_whole_db(
        "db",
        &db,
        &mut || {
            whole_mints += 1;
            assert_eq!(mode(&st.dir.join("snapshot")), 0o700);
            assert_eq!(mode(&st.dir.join("snapshot/db-snapshot")), 0o600);
            ids()
        },
        None,
    )
    .unwrap();
    assert!(whole_mints > 0);
    assert_eq!(mode(&tmp.join("staging")), 0o700);
    assert_eq!(mode(&st.dir), 0o700);
    let map = st.materialize_head_map(&capture.map_tip).unwrap();
    let cache = PageMapCache {
        dir: tmp.join("cache/page-map-cache"),
        bmk: &bmk,
        account_id: st.account_id,
        keyset_id: st.keyset_id,
    };
    let key = PageMapCacheKey {
        entry_id: "db".into(),
        head_manifest_id: [7; 16],
        tip_digest: capture.map_tip.digest,
    };
    cache.store(&key, &map).unwrap();
    assert_eq!(mode(&tmp.join("cache")), 0o700);
    assert_eq!(mode(&cache.dir), 0o700);
    assert_eq!(mode(&cache.path("db")), 0o600);
    assert_eq!(mode(&PageMapCache::outcome_path(&cache.dir, "db")), 0o600);
    assert!(cache.load(&key).is_some());
    assert!(
        PageMapCache::last_write_outcome(&cache.dir, "db")
            .unwrap()
            .written
    );
    let destination = tmp.join("restore/deep/restored.db");
    crate::restore::restore_page_db(&StagedPageSource(&st), &capture.map_tip, &destination)
        .unwrap();
    assert_eq!(mode(&tmp.join("restore")), 0o700);
    assert_eq!(mode(&tmp.join("restore/deep")), 0o700);
    assert_eq!(mode(&destination), 0o600);
    drop(_conn);
    fs::remove_dir_all(tmp).unwrap();
}

#[test]
fn cache_rejects_duplicate_indices_and_tombstones() {
    let tmp = tempdir("bad-cache-rows");
    let bmk = [42; 32];
    let cache = PageMapCache {
        dir: tmp.join("cache"),
        bmk: &bmk,
        account_id: [1; 16],
        keyset_id: [2; 16],
    };
    let map = shape_map(2);
    let tip = map.header.slabs[0].to_obj_ref();
    let key = PageMapCacheKey {
        entry_id: map.header.entry_id.clone(),
        head_manifest_id: [3; 16],
        tip_digest: tip.digest,
    };
    for tombstone in [false, true] {
        let mut rows: BTreeMap<_, _> = map
            .rows
            .iter()
            .cloned()
            .map(|r| (r.page_index, r))
            .collect();
        if tombstone {
            rows.get_mut(&1).unwrap().slab = None;
        } else {
            rows.get_mut(&1).unwrap().page_index = 0;
        }
        let materialized = MaterializedPageMap {
            tip_ref: tip.clone(),
            header: map.header.clone(),
            rows,
            map_object_count: 1,
            map_objects: vec![tip.clone()],
        };
        cache.store(&key, &materialized).unwrap();
        assert!(
            cache.load_any(&key.entry_id).is_none(),
            "tombstone={tombstone}"
        );
    }
    fs::remove_dir_all(tmp).unwrap();
}

#[test]
fn decoded_sequence_overflow_is_rejected_without_panicking() {
    let base = shape_map(1);
    let tip = base.header.slabs[0].to_obj_ref();
    let mut known = MaterializedPageMap {
        tip_ref: tip.clone(),
        header: base.header.clone(),
        rows: base
            .rows
            .iter()
            .cloned()
            .map(|r| (r.page_index, r))
            .collect(),
        map_object_count: 1,
        map_objects: vec![tip.clone()],
    };
    known.header.seq = u32::MAX;
    let mut patch = base;
    patch.header.kind = PageMapKind::Patch;
    patch.header.seq = 0;
    patch.header.prev = Some(tip.clone());
    let bytes = patch.encode().unwrap();
    let mut patch_tip = tip;
    patch_tip.object_id = [19; 16];
    assert!(materialize_page_map_onto(&patch_tip, &|_| Ok(bytes.clone()), Some(known)).is_err());
}

#[test]
fn page_restore_removes_partial_file_after_slab_failure() {
    struct FailSlabs<'a>(&'a Staging<'a>);
    impl crate::restore::ChunkSource for FailSlabs<'_> {
        fn fetch(
            &self,
            obj: &ObjRef,
            kind: ObjectType,
        ) -> Result<Vec<u8>, crate::restore::RestoreError> {
            if kind == ObjectType::Slab {
                return Err(crate::restore::RestoreError::ObjectCorrupt(obj.object_id));
            }
            crate::restore::ChunkSource::fetch(&StagedPageSource(self.0), obj, kind)
        }
    }
    let tmp = tempdir("partial-page-restore");
    let db = tmp.join("live.db");
    let _conn = make_page_db(&db, 50);
    let st = staging(&[42; 32], &tmp.join("stage"));
    let capture = st.capture_page_db("db", &db, &mut seq_ids(), None).unwrap();
    let dest = tmp.join("partial.db");
    assert!(crate::restore::restore_page_db(&FailSlabs(&st), &capture.map_tip, &dest).is_err());
    assert!(!dest.exists());
    drop(_conn);
    fs::remove_dir_all(tmp).unwrap();
}

#[test]
fn page_db_cost_includes_spooled_page_bytes() {
    let tmp = tempdir("page-cost");
    let db = tmp.join("live.db");
    let _conn = make_page_db(&db, 50);
    let st = staging(&[42; 32], &tmp.join("stage"));
    let capture = st.capture_page_db("db", &db, &mut seq_ids(), None).unwrap();
    let sealed_bytes: u64 = fs::read_dir(&st.dir)
        .unwrap()
        .map(|e| e.unwrap().metadata().unwrap().len())
        .sum();
    assert_eq!(
        capture.capture_cost.local_bytes_written,
        capture.items[0].raw_len + sealed_bytes
    );
    drop(_conn);
    fs::remove_dir_all(tmp).unwrap();
}

#[test]
fn inconsistent_head_reuse_is_a_typed_invariant_error_not_a_panic() {
    let tmp = tempdir("reuse-invariant");
    let db = tmp.join("live.db");
    let _conn = make_page_db(&db, 50);
    let st = staging(&[42; 32], &tmp.join("stage"));
    let mut mint = seq_ids();
    let base = st.capture_page_db("db", &db, &mut mint, None).unwrap();
    let mut head = st.materialize_head_map(&base.map_tip).unwrap();
    let second_offset = head.rows[&1].offset;
    head.rows.get_mut(&0).unwrap().offset = second_offset;
    assert!(matches!(
        st.capture_page_db("db", &db, &mut mint, Some(&head)),
        Err(DbCaptureError::InvariantViolation(_))
    ));
    drop(_conn);
    fs::remove_dir_all(tmp).unwrap();
}

// Production heads still contain the historical 256-page slab layout.
fn shape_map(pages: u32) -> PageMap {
    shape_map_with_slab_pages(pages, 256)
}

fn shape_map_with_slab_pages(pages: u32, slab_pages: u32) -> PageMap {
    let rows = (0..pages)
        .map(|index| {
            let mut object_id = [255; 16];
            object_id[..4].copy_from_slice(&(index / slab_pages).to_le_bytes());
            PageMapRow {
                page_index: index,
                page_digest: *blake3::hash(&index.to_le_bytes()).as_bytes(),
                slab: Some(std::sync::Arc::new(SlabRef {
                    object_id,
                    digest: [255; 32],
                    encoding_id: u8::MAX,
                    key_epoch: u32::MAX,
                    raw_len: u64::MAX,
                    wire_len: u64::MAX,
                    wire_b3: [255; 32],
                })),
                offset: (index % slab_pages) as u16,
            }
        })
        .collect::<Vec<_>>();
    PageMap {
        header: PageMapHeader {
            format_version: PAGE_MAP_FORMAT_VERSION,
            kind: PageMapKind::Base,
            entry_id: "magic-context/context-db".into(),
            page_bytes: 4096,
            page_count: pages,
            seq: 0,
            prev: None,
            chunks: Vec::new(),
            slabs: collect_page_map_slab_refs(&rows).unwrap(),
        },
        rows,
    }
}

#[test]
fn legacy_production_projection_size_breakdown() {
    let mut map = shape_map(1);
    let mut slab = SlabRef::clone(map.rows[0].slab.as_ref().unwrap());
    slab.object_id = [255; 16];
    map.rows.clear();
    map.header.kind = PageMapKind::Patch;
    map.header.seq = 30;
    map.header.page_count = u32::MAX;
    map.header.prev = Some(slab.to_obj_ref());
    map.header.slabs = vec![slab.clone(); 1_481_794_usize.div_ceil(256)];
    map.header.chunks = vec![slab.to_obj_ref(); 64];
    let total = map.encode().unwrap().len();
    map.header.slabs.clear();
    let without_slabs = map.encode().unwrap().len();
    map.header.chunks.clear();
    let fixed = map.encode().unwrap().len();
    assert_eq!(
        (total, total - without_slabs, without_slabs - fixed, fixed),
        (2_710_558, 2_680_306, 29_631, 621)
    );
}

#[test]
fn production_shape_plans_emits_and_materializes() {
    project_page_map_closure("magic-context/context-db", 1_481_794, 4096).unwrap();
    let tmp = tempdir("production-shape");
    let st = staging(&[0x65; 32], &tmp.join("stage"));
    fs::create_dir_all(&st.dir).unwrap();
    let mut ids = seq_ids();
    let mut emitted = Vec::new();
    let root = split_page_map(shape_map(1_481_794), |bytes| {
        assert!(bytes.len() <= PAGE_MAP_CHUNK_PLAINTEXT_BUDGET);
        let obj = st.seal_pagemap(bytes, &mut ids)?;
        assert!(obj.wire_len <= PAGE_MAP_MAX_EMITTED_WIRE_BYTES);
        emitted.push(obj.clone());
        Ok(obj)
    })
    .unwrap();
    assert!(root.header.slabs.is_empty());
    assert!(root.encode().unwrap().len() <= 30_252);
    let tip = st.seal_pagemap(&root.encode().unwrap(), &mut ids).unwrap();
    assert!(tip.wire_len <= PAGE_MAP_MAX_EMITTED_WIRE_BYTES);
    let materialized = materialize_page_map(&tip, &|obj| fetch_staged_map(&st, obj)).unwrap();
    assert_eq!(materialized.map_object_count, emitted.len() as u64 + 1);
    assert_eq!(materialized.rows.len(), 1_481_794);
    for (index, row) in materialized.rows {
        assert_eq!(row.page_index, index);
        assert_eq!(
            row.page_digest,
            *blake3::hash(&index.to_le_bytes()).as_bytes()
        );
        assert_eq!(row.offset, (index % 256) as u16);
        let mut expected_id = [255; 16];
        expected_id[..4].copy_from_slice(&(index / 256).to_le_bytes());
        assert_eq!(
            *row.slab.unwrap(),
            SlabRef {
                object_id: expected_id,
                digest: [255; 32],
                encoding_id: u8::MAX,
                key_epoch: u32::MAX,
                raw_len: u64::MAX,
                wire_len: u64::MAX,
                wire_b3: [255; 32],
            }
        );
    }
    fs::remove_dir_all(tmp).unwrap();
}

#[test]
fn root_size_is_bounded_across_scale() {
    let mut sizes = Vec::new();
    for pages in [131_072, 1_481_794] {
        let root = split_page_map(shape_map(pages), |bytes| {
            let mut obj = shape_map(1).rows[0].slab.as_ref().unwrap().to_obj_ref();
            obj.raw_len = bytes.len() as u64;
            Ok(obj)
        })
        .unwrap();
        sizes.push(root.encode().unwrap().len());
    }
    eprintln!("root scale: {} -> {} bytes", sizes[0], sizes[1]);
    assert!(sizes[0] <= 30_252 && sizes[1] <= 30_252);
    assert!(sizes[1] <= sizes[0] * 2);
}

#[test]
fn dead_slots_count_distinct_offsets_and_short_slab_length() {
    let mut map = shape_map(3);
    for row in &mut map.rows {
        Arc::make_mut(row.slab.as_mut().unwrap()).raw_len = 3 * 4096;
    }
    let id = map.rows[0].slab.as_ref().unwrap().object_id;
    let mut head = MaterializedPageMap {
        header: map.header,
        rows: map.rows.into_iter().map(|r| (r.page_index, r)).collect(),
        tip_ref: shape_map(1).rows[0].slab.as_ref().unwrap().to_obj_ref(),
        map_objects: Vec::new(),
        map_object_count: 1,
    };
    assert!(
        dead_page_slabs(&head).is_empty(),
        "short tail is fully live"
    );
    head.rows.get_mut(&2).unwrap().offset = 1;
    assert_eq!(dead_page_slabs(&head), BTreeSet::from([id]));
}

#[test]
fn page_version_age_repack_boundary_and_live_slots() {
    let slab_pages = slab_pages_for(4096) as u32;
    let mut map = shape_map_with_slab_pages(3 * slab_pages, slab_pages);
    for row in &mut map.rows {
        Arc::make_mut(row.slab.as_mut().unwrap()).raw_len = u64::from(slab_pages) * 4096;
    }
    let ids: Vec<_> = [0, slab_pages as usize, 2 * slab_pages as usize]
        .map(|i| map.rows[i].slab.as_ref().unwrap().object_id)
        .into();
    // The first two slabs each have one dead slot; the third is full.
    map.rows
        .retain(|row| row.page_index != 0 && row.page_index != slab_pages);
    let head = MaterializedPageMap {
        header: map.header,
        rows: map.rows.into_iter().map(|r| (r.page_index, r)).collect(),
        tip_ref: shape_map(1).rows[0].slab.as_ref().unwrap().to_obj_ref(),
        map_objects: Vec::new(),
        map_object_count: 1,
    };
    let fourteen_days_ms = 1_209_600_000;
    assert_eq!(PAGE_VERSION_MAX_AGE_MS, fourteen_days_ms);
    let now = 2 * fourteen_days_ms;
    let deaths = BTreeMap::from([
        (ids[0], now - fourteen_days_ms - 1),
        (ids[1], now - fourteen_days_ms + 1),
        (ids[2], 0),
    ]);
    let selection = plan_repack_selection_with_age(
        &head,
        &BTreeSet::new(),
        None,
        3 * slab_pages,
        4096,
        slab_pages as usize,
        None,
        PageVersionAge {
            death_times: &deaths,
            capture_time_ms: now,
        },
    );
    assert_eq!(selection.selected_slabs, BTreeSet::from([ids[0]]));
    assert_eq!(selection.age_rule_slabs, 1);
    assert_eq!(selection.moved_pages, slab_pages as usize - 1);
}

#[test]
fn page_version_age_excludes_cap_escalation_reuse_fallbacks() {
    let mut map = shape_map(6);
    let live = map.rows[0].slab.as_ref().unwrap().object_id;
    let expired = [42; 16];
    let digests = [map.rows[0].page_digest, map.rows[1].page_digest];
    for row in &mut map.rows {
        let slab = Arc::make_mut(row.slab.as_mut().unwrap());
        slab.raw_len = 4 * 4096;
        if row.page_index >= 4 {
            slab.object_id = expired;
            row.offset = (row.page_index - 4) as u16;
            row.page_digest = digests[row.offset as usize];
        }
    }
    let mut swept: Vec<_> = map.rows.iter().map(|row| row.page_digest).collect();
    swept.swap(4, 5);
    let head = MaterializedPageMap {
        header: map.header,
        rows: map.rows.into_iter().map(|r| (r.page_index, r)).collect(),
        tip_ref: shape_map(1).rows[0].slab.as_ref().unwrap().to_obj_ref(),
        map_objects: Vec::new(),
        map_object_count: 10,
    };
    // Both changed pages initially reuse the full slab. The target is below
    // what a Base alone reaches, so escalation repacks that slab too, and
    // its pages must not fall back into the expired slab.
    let selection = plan_repack_selection_with_age(
        &head,
        &BTreeSet::from([4, 5]),
        Some(&swept),
        6,
        4096,
        4,
        Some(1),
        PageVersionAge {
            death_times: &BTreeMap::from([(expired, 0)]),
            capture_time_ms: PAGE_VERSION_MAX_AGE_MS,
        },
    );
    assert_eq!(selection.selected_slabs, BTreeSet::from([live, expired]));
    assert_eq!(selection.age_rule_slabs, 1);
    assert_eq!(selection.escalation_slabs, 1);
    assert!(selection.escalated);
    // Six pages but four distinct digests (the changed pages repeat pages
    // 0 and 1), so the closure is one new slab of four slots plus the one
    // object of the new page map: escalation rewrites the map as a Base,
    // and a map this small is a single unsplit object.
    assert_eq!(selection.projected_closure, 2);
}

#[test]
fn fragmented_head_projection_admits_repacking() {
    let mut map = shape_map(126_000);
    for (index, row) in map.rows.iter_mut().enumerate() {
        let slab = std::sync::Arc::make_mut(row.slab.as_mut().unwrap());
        slab.object_id[..4].copy_from_slice(&((index % 65_000) as u32).to_le_bytes());
    }
    let head = MaterializedPageMap {
        header: map.header,
        rows: map.rows.into_iter().map(|r| (r.page_index, r)).collect(),
        tip_ref: shape_map(1).rows[0].slab.as_ref().unwrap().to_obj_ref(),
        map_objects: Vec::new(),
        map_object_count: 1,
    };
    assert_eq!(
        head.rows
            .values()
            .map(|r| r.slab.as_ref().unwrap().object_id)
            .collect::<BTreeSet<_>>()
            .len(),
        65_000
    );
    // 124 slabs, a root and an estimated six leaves. Without the swept digests
    // the planner estimates the map objects the same way.
    assert_eq!(page_db_geometric_closure(126_000, 4096), 131);
    project_page_map_closure("db", 126_000, 4096).unwrap();
    let selection = plan_repack_selection(
        &head,
        &BTreeSet::new(),
        None,
        126_000,
        4096,
        slab_pages_for(4096),
        Some(131),
    );
    assert_eq!(selection.projected_closure, 131);
    assert_eq!(selection.selected_slabs.len(), 65_000);
}

#[test]
fn impossible_map_refused_in_projection() {
    assert!(matches!(
        project_page_map_closure("db", u32::MAX as u64, 4096),
        Err(DbCaptureError::GenerationClosureOverCap(_))
    ));
    assert!(matches!(
        project_page_map_closure(&"x".repeat(PAGE_MAP_CHUNK_PLAINTEXT_BUDGET), 1, 4096),
        Err(DbCaptureError::PageMap(PageMapError::InternalSizeBound(_)))
    ));
}

#[test]
fn chunked_map_real_threshold_round_trip_and_patch() {
    let tmp = tempdir("chunked-map");
    let db = tmp.join("live.db");
    let conn = make_chunking_db(&db, 300_000);
    let st = staging(&[0x63; 32], &tmp.join("stage"));
    let mut ids = seq_ids();
    let capture = st.capture_page_db("db", &db, &mut ids, None).unwrap();
    let fetch = |obj: &ObjRef| fetch_staged_map(&st, obj);
    let root = PageMap::decode(&fetch(&capture.map_tip).unwrap()).unwrap();
    assert!(root.rows.is_empty());
    assert!(
        root.header.chunks.len() >= 2,
        "production-size map must exercise the measured emission boundary"
    );
    let closure: HashSet<_> = capture
        .items
        .iter()
        .flat_map(|i| i.chunks.iter().chain(&i.closure_only))
        .map(|c| c.object_id)
        .chain(capture.slabs_sealed.iter().map(|s| s.object_id))
        .collect();
    for chunk in &root.header.chunks {
        assert!(closure.contains(&chunk.object_id));
        assert!(
            chunk.wire_len <= PAGE_MAP_MAX_EMITTED_WIRE_BYTES,
            "PageMap chunk {} bytes exceeded the measured-safe emission size {}",
            chunk.wire_len,
            PAGE_MAP_MAX_EMITTED_WIRE_BYTES
        );
        let _ = fetch(chunk).unwrap();
    }
    audit_map_closure(&capture.map_tip, &closure, &fetch).unwrap();
    let head = materialize_page_map(&capture.map_tip, &fetch).unwrap();
    // Fewer than 64 leaves, so the root names them directly.
    assert_eq!(head.map_object_count, 1 + root.header.chunks.len() as u64);
    let direct = fs::read(&db).unwrap();
    assert_eq!(head.rows.len(), direct.len() / 512);
    assert_restored_image(&st, &capture.map_tip, &direct, &tmp.join("restore/base.db"));
    for (idx, page) in direct.as_chunks::<512>().0.iter().enumerate() {
        assert_eq!(
            head.rows[&(idx as u32)].page_digest,
            *blake3::hash(page).as_bytes()
        );
    }
    let encoded_bytes: usize = head.map_objects.iter().map(|c| c.raw_len as usize).sum();
    assert!(encoded_bytes > head.rows.len() * PAGE_MAP_ROW_BYTES);
    assert!(encoded_bytes > 16 * 1024 * 1024);
    eprintln!(
        "chunked fixture: {} pages, {} binary row bytes, {} chunks",
        head.rows.len(),
        encoded_bytes,
        root.header.chunks.len()
    );
    drop(capture);
    conn.execute(
        "UPDATE t SET v = zeroblob(399) WHERE id IN (100, 200, 300)",
        [],
    )
    .unwrap();
    conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE)")
        .unwrap();
    let patch = st
        .capture_page_db("db", &db, &mut ids, Some(&head))
        .unwrap();
    let tip = PageMap::decode(&fetch(&patch.map_tip).unwrap()).unwrap();
    assert_eq!(tip.header.kind, PageMapKind::Patch);
    assert!(tip.header.chunks.is_empty());
    assert_eq!(tip.header.prev.as_ref(), Some(&head.tip_ref));
    let materialized = materialize_page_map(&patch.map_tip, &fetch).unwrap();
    assert_eq!(materialized.map_object_count, head.map_object_count + 1);
    let direct = fs::read(&db).unwrap();
    assert_eq!(materialized.rows.len(), direct.len() / 512);
    assert_restored_image(&st, &patch.map_tip, &direct, &tmp.join("restore/patch.db"));
    for (idx, page) in direct.as_chunks::<512>().0.iter().enumerate() {
        assert_eq!(
            materialized.rows[&(idx as u32)].page_digest,
            *blake3::hash(page).as_bytes()
        );
    }
    drop(conn);
    fs::remove_dir_all(tmp).unwrap();
}

#[test]
fn sealing_a_page_map_object_above_the_emission_budget_is_refused() {
    let tmp = tempdir("seal-budget");
    fs::create_dir_all(tmp.join("stage")).unwrap();
    let st = staging(&[0x65; 32], &tmp.join("stage"));
    let mut ids = seq_ids();
    let at_budget = vec![0u8; PAGE_MAP_CHUNK_PLAINTEXT_BUDGET];
    st.seal_pagemap(&at_budget, &mut ids)
        .expect("an object exactly at the emission budget seals");
    let over = vec![0u8; PAGE_MAP_CHUNK_PLAINTEXT_BUDGET + 1];
    assert!(
        matches!(
            st.seal_pagemap(&over, &mut ids),
            Err(crate::staging::StageError::PageMap(
                PageMapError::InternalSizeBound(_)
            ))
        ),
        "one byte over the emission budget must be refused by name"
    );
}

#[test]
fn chunked_map_closure_refuses_before_staging() {
    let tmp = tempdir("chunked-planning");
    let db = tmp.join("live.db");
    let conn = make_chunking_db(&db, 300_000);
    let pages = u64::try_from(
        conn.query_row("PRAGMA page_count", [], |r| r.get::<_, i64>(0))
            .unwrap(),
    )
    .unwrap();
    // The fixed-width rows alone exceed this fixture's single-map capacity,
    // so this assertion does not depend on the projected map count.
    assert!(pages * PAGE_MAP_ROW_BYTES as u64 > PAGE_MAP_CHUNK_PLAINTEXT_BUDGET as u64);
    let st = staging(&[0x64; 32], &tmp.join("stage"));
    let limit = pages.div_ceil(slab_pages_for(512) as u64) + 1;
    PAGE_MAP_TEST_CLOSURE_LIMIT.with(|l| l.set(limit));
    let result = st.capture_page_db("db", &db, &mut seq_ids(), None);
    PAGE_MAP_TEST_CLOSURE_LIMIT.with(|l| l.set(crate::staging::GENERATION_CLOSURE_LIMIT));
    assert!(
        matches!(result, Err(DbCaptureError::GenerationClosureOverCap(_))),
        "{result:?}"
    );
    assert!(!st.dir.exists() || fs::read_dir(&st.dir).unwrap().next().is_none());
    drop(conn);
    fs::remove_dir_all(tmp).unwrap();
}

#[test]
fn chunked_map_audit_requires_ancestor_chunk() {
    let tmp = tempdir("chunked-audit");
    let st = staging(&[0x65; 32], &tmp.join("stage"));
    fs::create_dir_all(&st.dir).unwrap();
    let mut ids = seq_ids();
    let slab = SlabRef::from(st.seal_slab(&[0; 512], &mut ids).unwrap());
    let row = PageMapRow {
        page_index: 0,
        page_digest: *blake3::hash(&[0; 512]).as_bytes(),
        slab: Some(Arc::new(slab.clone())),
        offset: 0,
    };
    let chunk_bytes =
        encode_page_map_rows(std::slice::from_ref(&row), std::slice::from_ref(&slab)).unwrap();
    let chunk = st.seal_pagemap(&chunk_bytes, &mut ids).unwrap();
    let mut root = PageMap {
        header: PageMapHeader {
            format_version: PAGE_MAP_FORMAT_VERSION,
            kind: PageMapKind::Base,
            entry_id: "db".into(),
            page_bytes: 512,
            page_count: 1,
            seq: 0,
            prev: None,
            chunks: vec![chunk.clone()],
            slabs: vec![slab.clone()],
        },
        rows: vec![],
    };
    // Raw row chunks belong to version 2; keep exercising old-map reads.
    root.header.format_version = 2;
    let base = st.seal_pagemap(&root.encode().unwrap(), &mut ids).unwrap();
    root.header.kind = PageMapKind::Patch;
    root.header.seq = 1;
    root.header.prev = Some(base.clone());
    root.header.chunks.clear();
    let tip = st.seal_pagemap(&root.encode().unwrap(), &mut ids).unwrap();
    let fetch = |obj: &ObjRef| fetch_staged_map(&st, obj);
    let mut closure = HashSet::from([
        tip.object_id,
        base.object_id,
        chunk.object_id,
        slab.object_id,
    ]);
    audit_map_closure(&tip, &closure, &fetch).unwrap();
    closure.remove(&chunk.object_id);
    assert!(
        matches!(audit_map_closure(&tip, &closure, &fetch), Err(PageMapError::Incomplete(message)) if message.contains(&hex(&chunk.object_id)))
    );
    fs::remove_dir_all(tmp).unwrap();
}

#[cfg(unix)]
fn verify_snapshot_then_deny_cleanup(staging: &Staging<'_>) {
    use std::os::unix::fs::PermissionsExt;

    let snapshot_dir = staging.dir.join("snapshot");
    let snapshot = snapshot_dir.join("db-snapshot");
    let connection = Connection::open_with_flags(&snapshot, OpenFlags::SQLITE_OPEN_READ_ONLY)
        .expect("the completed snapshot must be readable before cleanup is denied");
    let integrity: String = connection
        .query_row("PRAGMA integrity_check", [], |row| row.get(0))
        .expect("the completed snapshot must pass its integrity check");
    assert_eq!(integrity, "ok");
    drop(connection);

    fs::write(snapshot_dir.join("marker"), b"plaintext remains").unwrap();
    fs::set_permissions(&snapshot_dir, fs::Permissions::from_mode(0o500)).unwrap();
}

#[test]
fn absent_snapshot_directory_already_satisfies_cleanup() {
    let tmp = tempdir("cleanup-not-found");
    let absent = tmp.join("snapshot");

    remove_plaintext_snapshot_dir(&absent)
        .expect("an already-absent snapshot must not fail capture cleanup");
}

#[cfg(unix)]
#[test]
fn cleanup_failure_refuses_success_and_names_plaintext_snapshot_cleanup() {
    // Root bypasses discretionary permission checks, so chmod cannot provoke denial.
    if unsafe { libc::geteuid() } == 0 {
        eprintln!("skipped: root bypasses filesystem permission denial");
        return;
    }
    use std::os::unix::fs::PermissionsExt;

    let tmp = tempdir("cleanup-denied");
    let db = tmp.join("live.db");
    make_db(&db, 500);
    let st = staging(&[0x61; 32], &tmp.join("stage"));
    let mut ids = seq_ids();
    let mut denied = false;
    let error = st
        .capture_whole_db(
            "mod/db",
            &db,
            &mut || {
                if !denied {
                    // capture_whole_db requests this object ID after its integrity
                    // check. Verify again before denying deletion so cleanup acts
                    // on a complete snapshot rather than partial output.
                    verify_snapshot_then_deny_cleanup(&st);
                    denied = true;
                }
                ids()
            },
            None,
        )
        .expect_err("cleanup failure must prevent a successful capture result");

    assert!(
        matches!(
            &error,
            DbCaptureError::PlaintextSnapshotCleanupFailed { source, .. }
                if source.kind() == std::io::ErrorKind::PermissionDenied
        ),
        "cleanup refusal must preserve its permission error, got {error:?}"
    );
    let report = format!("{error:?}");
    assert!(
        report.contains("PlaintextSnapshotCleanupFailed"),
        "the operator-visible error must name plaintext snapshot cleanup: {report}"
    );
    assert!(st.dir.join("snapshot/db-snapshot").exists());
    assert!(st.dir.join("snapshot/marker").exists());

    fs::set_permissions(st.dir.join("snapshot"), fs::Permissions::from_mode(0o700)).unwrap();
    fs::remove_dir_all(tmp).unwrap();
}

#[cfg(unix)]
#[test]
fn staging_and_cleanup_failures_are_both_returned() {
    // Root bypasses discretionary permission checks, so chmod cannot provoke denial.
    if unsafe { libc::geteuid() } == 0 {
        eprintln!("skipped: root bypasses filesystem permission denial");
        return;
    }
    use std::os::unix::fs::PermissionsExt;

    let tmp = tempdir("capture-and-cleanup-fail");
    let db = tmp.join("live.db");
    make_db(&db, 500);
    let st = staging(&[0x62; 32], &tmp.join("stage"));
    let object_id = [0xEE; 16];
    let object_path = st.dir.join("ee".repeat(16));
    let mut armed = false;
    let error = st
        .capture_whole_db(
            "mod/db",
            &db,
            &mut || {
                if !armed {
                    verify_snapshot_then_deny_cleanup(&st);
                    fs::create_dir(&object_path).unwrap();
                    armed = true;
                }
                object_id
            },
            None,
        )
        .expect_err("staging and cleanup must both fail");

    match &error {
        DbCaptureError::CaptureAndCleanupFailed { capture, cleanup } => {
            assert!(
                matches!(capture.as_ref(), DbCaptureError::Stage(StageError::Io(_))),
                "the staging failure must be retained: {capture:?}"
            );
            assert!(
                matches!(
                    cleanup.as_ref(),
                    DbCaptureError::PlaintextSnapshotCleanupFailed { source, .. }
                        if source.kind() == std::io::ErrorKind::PermissionDenied
                ),
                "the cleanup failure must be retained: {cleanup:?}"
            );
        }
        other => panic!("both failures must be represented together, got {other:?}"),
    }
    let report = format!("{error:?}");
    assert!(report.contains("Stage"));
    assert!(report.contains("PlaintextSnapshotCleanupFailed"));

    fs::set_permissions(st.dir.join("snapshot"), fs::Permissions::from_mode(0o700)).unwrap();
    fs::remove_dir_all(tmp).unwrap();
}

/// Snapshot a live WAL-mode DB, verify the staged chunks reassemble
/// into a valid SQLite file with the same rows, and prove no
/// plaintext snapshot (and no row text) survives in staging.
#[test]
fn whole_db_capture_roundtrip_and_cleanup() {
    let tmp = tempdir("roundtrip");
    let db = tmp.join("live.db");
    make_db(&db, 500);

    let bmk = [5u8; 32];
    let st = staging(&bmk, &tmp.join("stage"));
    let mut ids = seq_ids();
    let items = st.capture_whole_db("mod/db", &db, &mut ids, None).unwrap();
    assert_eq!(items.len(), 1);

    // The plaintext snapshot dir is gone.
    assert!(!st.dir.join("snapshot").exists());

    // No plaintext row content anywhere in staging.
    for f in fs::read_dir(&st.dir).unwrap() {
        let bytes = fs::read(f.unwrap().path()).unwrap();
        assert!(
            !bytes.windows(6).any(|w| w == b"row-42"),
            "plaintext DB content leaked into staging"
        );
    }

    // Reassemble → valid DB with the same content.
    let mut reassembled = Vec::new();
    for c in &items[0].chunks {
        reassembled.extend_from_slice(&st.read_chunk(c).unwrap());
    }
    let restored = tmp.join("restored.db");
    fs::write(&restored, &reassembled).unwrap();
    let conn = Connection::open(&restored).unwrap();
    let n: u32 = conn
        .query_row("SELECT COUNT(*) FROM t", [], |r| r.get(0))
        .unwrap();
    assert_eq!(n, 500);
    let ok: String = conn
        .query_row("PRAGMA integrity_check", [], |r| r.get(0))
        .unwrap();
    assert_eq!(ok, "ok");
}

#[cfg(unix)]
#[test]
fn whole_db_intermediate_symlink_is_refused_before_staging_external_bytes() {
    use std::os::unix::fs::symlink;

    let tmp = tempdir("intermediate-link");
    let src = tmp.join("src");
    fs::create_dir_all(src.join("a")).unwrap();
    let target = tempdir("intermediate-link-target");
    make_db(&target.join("external.db"), 25);
    symlink(&target, src.join("a/link")).unwrap();
    let plan = crate::catalog::plan(
        r#"{"schema_version":1,"module_id":"dbmod","entries":[
            {"entry_id":"dbmod/db","class":"portable","mechanism":"whole-db","path":"a/link/external.db"}
        ]}"#,
    )
    .unwrap();
    let stage_dir = tmp.join("stage");
    let bmk = [0x51; 32];
    let st = staging(&bmk, &stage_dir);
    let minted = std::cell::Cell::new(0u128);
    let mut ids = || {
        let next = minted.get() + 1;
        minted.set(next);
        next.to_le_bytes()
    };

    let error = st
        .capture_filetrees(&plan, CaptureRoots::data(&src), &mut ids, None)
        .expect_err("an intermediate database symlink must stop the generation");
    assert!(
        matches!(error, StageError::SymlinkRoot(ref path) if path == &src.join("a/link")),
        "the refusal must identify the offending component, got {error:?}"
    );
    assert_eq!(minted.get(), 0, "the external database must not be sealed");
    assert_eq!(
        fs::read_dir(stage_dir).unwrap().count(),
        0,
        "the external database must not produce staged ciphertext"
    );
}

#[cfg(unix)]
#[test]
fn whole_db_terminal_symlink_is_refused_before_staging_external_bytes() {
    use std::os::unix::fs::symlink;

    let tmp = tempdir("terminal-link");
    let src = tmp.join("src");
    fs::create_dir_all(&src).unwrap();
    let target = tempdir("terminal-link-target").join("external.db");
    make_db(&target, 25);
    symlink(&target, src.join("state.db")).unwrap();
    let plan = crate::catalog::plan(
        r#"{"schema_version":1,"module_id":"dbmod","entries":[
            {"entry_id":"dbmod/db","class":"portable","mechanism":"whole-db","path":"state.db"}
        ]}"#,
    )
    .unwrap();
    let stage_dir = tmp.join("stage");
    let bmk = [0x52; 32];
    let st = staging(&bmk, &stage_dir);
    let minted = std::cell::Cell::new(0u128);
    let mut ids = || {
        let next = minted.get() + 1;
        minted.set(next);
        next.to_le_bytes()
    };

    let error = st
        .capture_filetrees(&plan, CaptureRoots::data(&src), &mut ids, None)
        .expect_err("a terminal database symlink must stop the generation");
    assert!(
        matches!(error, StageError::SymlinkRoot(ref path) if path == &src.join("state.db")),
        "the refusal must identify the symlink root, got {error:?}"
    );
    assert_eq!(minted.get(), 0, "the external database must not be sealed");
    assert_eq!(
        fs::read_dir(stage_dir).unwrap().count(),
        0,
        "the external database must not produce staged ciphertext"
    );
}

#[test]
fn whole_db_real_components_capture_and_pass_integrity_check() {
    let tmp = tempdir("real-components");
    let src = tmp.join("src");
    fs::create_dir_all(src.join("real/nested")).unwrap();
    make_db(&src.join("real/nested/state.db"), 75);
    let plan = crate::catalog::plan(
        r#"{"schema_version":1,"module_id":"dbmod","entries":[
            {"entry_id":"dbmod/db","class":"portable","mechanism":"whole-db","path":"real/nested/state.db"}
        ]}"#,
    )
    .unwrap();
    let bmk = [0x53; 32];
    let st = staging(&bmk, &tmp.join("stage"));

    let journal = st
        .capture_filetrees(&plan, CaptureRoots::data(&src), &mut seq_ids(), None)
        .unwrap();
    let mut database = Vec::new();
    for chunk in &journal.entries["dbmod/db"][0].chunks {
        database.extend_from_slice(&st.read_chunk(chunk).unwrap());
    }
    let restored = tmp.join("restored.db");
    fs::write(&restored, database).unwrap();
    let connection = Connection::open(restored).unwrap();
    let rows: u32 = connection
        .query_row("SELECT COUNT(*) FROM t", [], |row| row.get(0))
        .unwrap();
    let integrity: String = connection
        .query_row("PRAGMA integrity_check", [], |row| row.get(0))
        .unwrap();
    assert_eq!(rows, 75);
    assert_eq!(integrity, "ok");
}

#[test]
fn whole_db_snapshot_accepts_a_long_staging_destination() {
    let temp = tempdir("long-snapshot");
    let source = temp.join("source.db");
    make_db(&source, 1);
    // Both directory names fit, but the destination exceeds the legacy
    // Windows path-length limit even under a short temporary root.
    let staging = temp
        .join("staging")
        .join("a".repeat(130))
        .join("b".repeat(130));
    crate::private_fs::create_dir_all(&staging).unwrap();
    let snapshot = staging.join("db-snapshot");
    snapshot_db(&source, &snapshot, Duration::from_secs(10))
        .unwrap_or_else(|error| panic!("snapshot to {}: {error:?}", snapshot.display()));

    integrity_check(&snapshot).unwrap();
    // Verify the output independently of SQLite reopening the long path.
    let readback = temp.join("readback.db");
    fs::copy(snapshot, &readback).unwrap();
    let conn = Connection::open_with_flags(readback, OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
    let value: String = conn
        .query_row("SELECT v FROM t WHERE id = 1", [], |row| row.get(0))
        .unwrap();
    assert_eq!(value, "row-0");
    drop(conn);
    fs::remove_dir_all(temp).unwrap();
}

#[test]
fn one_step_snapshot_is_point_in_time_under_continuous_commits() {
    let tmp = tempdir("point-in-time");
    let source = tmp.join("source.db");
    let snapshot = tmp.join("snapshot.db");
    let (initial_count, _) = make_hot_backup_db(&source, 3_000);
    let writer = start_hot_writer(source.clone(), initial_count);
    let committed_counts = Arc::clone(&writer.committed_counts);

    snapshot_db(&source, &snapshot, Duration::from_secs(10)).unwrap();
    drop(writer);

    integrity_check(&snapshot).unwrap();
    let connection =
        Connection::open_with_flags(&snapshot, OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
    let (row_count, max_rowid): (i64, Option<i64>) = connection
        .query_row("SELECT COUNT(*), MAX(id) FROM t", [], |row| {
            Ok((row.get(0)?, row.get(1)?))
        })
        .unwrap();
    assert_eq!(
        max_rowid,
        Some(row_count),
        "the snapshot must contain a contiguous committed prefix"
    );
    assert!(
        committed_counts.lock().unwrap().contains(&row_count),
        "snapshot row count {row_count} was never observed after a writer commit"
    );
}

#[test]
fn one_step_snapshot_finishes_under_continuous_commits() {
    let tmp = tempdir("continuous-liveness");
    let source = tmp.join("source.db");
    let snapshot = tmp.join("snapshot.db");
    let (initial_count, page_count) = make_hot_backup_db(&source, 8_192);
    assert!(
        page_count >= 2_000,
        "liveness fixture has only {page_count} pages"
    );
    let writer = start_hot_writer(source.clone(), initial_count);
    let (result_tx, result_rx) = mpsc::sync_channel(1);
    let snapshot_thread = thread::spawn(move || {
        let result = snapshot_db(&source, &snapshot, Duration::from_secs(10));
        let _ = result_tx.send(result);
    });

    let outcome = result_rx.recv_timeout(Duration::from_secs(10));
    drop(writer);
    match outcome {
        Ok(result) => {
            crate::join_test_thread(snapshot_thread).unwrap();
            result.expect("snapshot returned an error before the liveness deadline");
        }
        Err(mpsc::RecvTimeoutError::Timeout) => {
            drop(snapshot_thread);
            panic!("snapshot did not return within 10 s under continuous commits");
        }
        Err(mpsc::RecvTimeoutError::Disconnected) => {
            crate::join_test_thread(snapshot_thread).unwrap();
            panic!("snapshot thread disconnected without returning a result");
        }
    }
}

/// A full disk ends the whole backup, while an unreadable database is only left
/// out of it. One call copies both ways, so the two must stay apart.
#[test]
fn no_room_for_the_copy_is_not_the_sources_fault() {
    let source = Connection::open_in_memory().unwrap();
    source
        .execute_batch("CREATE TABLE t (v BLOB); INSERT INTO t VALUES (zeroblob(400000));")
        .unwrap();
    let tmp = tempdir("copy-without-room");
    let mut full = Connection::open(tmp.join("copy.db")).unwrap();
    full.execute_batch("PRAGMA max_page_count=10;").unwrap();
    let error = copy_whole(&source, &mut full, Duration::from_secs(10)).unwrap_err();
    assert!(matches!(error, DbCaptureError::Snapshot(_)), "{error:?}");

    let damaged = tmp.join("damaged.db");
    fs::write(&damaged, [7u8; 8192]).unwrap();
    let error = snapshot_db(&damaged, &tmp.join("other.db"), Duration::from_secs(10)).unwrap_err();
    assert!(matches!(error, DbCaptureError::Backup(_)), "{error:?}");
    drop(full);
    fs::remove_dir_all(tmp).unwrap();
}

#[test]
fn snapshot_busy_retry_stops_at_capture_deadline() {
    let tmp = tempdir("busy-deadline");
    let source = tmp.join("source.db");
    let snapshot = tmp.join("snapshot.db");
    let setup = Connection::open(&source).unwrap();
    setup
        .execute_batch(
            "PRAGMA journal_mode=DELETE;
             CREATE TABLE t (id INTEGER PRIMARY KEY, v TEXT NOT NULL);
             INSERT INTO t (v) VALUES ('held');",
        )
        .unwrap();
    drop(setup);

    let blocker = Connection::open(&source).unwrap();
    blocker
        .execute_batch("PRAGMA busy_timeout=0; BEGIN EXCLUSIVE;")
        .unwrap();
    let max_wall = Duration::from_millis(250);
    let (result_tx, result_rx) = mpsc::sync_channel(1);
    let snapshot_thread = thread::spawn(move || {
        let result = snapshot_db(&source, &snapshot, max_wall);
        let _ = result_tx.send(result);
    });

    let outcome = result_rx.recv_timeout(max_wall + Duration::from_secs(2));
    // Keep the exclusive transaction held until the snapshot reports its
    // refusal. The deadline only bounds a hang; the error and this ordering
    // prove that capture did not succeed by waiting for the lock's release.
    blocker.execute_batch("ROLLBACK;").unwrap();
    match outcome {
        Ok(Err(DbCaptureError::Backup(message))) => {
            crate::join_test_thread(snapshot_thread).unwrap();
            assert_eq!(message, "source stayed busy past the capture deadline");
        }
        Ok(other) => {
            crate::join_test_thread(snapshot_thread).unwrap();
            panic!("busy snapshot returned an unexpected result: {other:?}");
        }
        Err(mpsc::RecvTimeoutError::Timeout) => {
            drop(snapshot_thread);
            panic!("busy snapshot did not return within 2 s of its capture deadline");
        }
        Err(mpsc::RecvTimeoutError::Disconnected) => {
            crate::join_test_thread(snapshot_thread).unwrap();
            panic!("busy snapshot thread disconnected without returning a result");
        }
    }
}

/// Capture works while a writer holds the live DB (WAL mode
/// readers don't block) and never touches the live -wal/-shm.
#[test]
fn captures_while_live_writer_holds_db() {
    let tmp = tempdir("live");
    let db = tmp.join("live.db");
    make_db(&db, 100);

    // Keep a writer connection open with an ongoing (committed)
    // write load — the WAL stays hot.
    let writer = Connection::open(&db).unwrap();
    writer
        .execute("INSERT INTO t (v) VALUES ('held-open')", [])
        .unwrap();

    let wal_mtime_before = fs::metadata(tmp.join("live.db-wal")).ok().map(|m| m.len());

    let bmk = [6u8; 32];
    let st = staging(&bmk, &tmp.join("stage"));
    let items = st
        .capture_whole_db("mod/db", &db, &mut seq_ids(), None)
        .unwrap();
    assert!(!items.is_empty());

    // The live WAL file was not truncated/deleted by the capture.
    let wal_mtime_after = fs::metadata(tmp.join("live.db-wal")).ok().map(|m| m.len());
    assert_eq!(wal_mtime_before.is_some(), wal_mtime_after.is_some());
    drop(writer);
}

/// The STAGED barrier covers WholeDb chunks too. A whole-db capture
/// routed through `capture_filetrees` (the production path) leaves
/// every sealed chunk present and decryptable on disk, with the on
/// disk chunk set exactly matching the journal's references and the
/// journal committed last. WholeDb seals via `stage_file`, and its
/// chunks land in the journal identically to filetree chunks, so the
/// single barrier in `capture_filetrees` fsyncs them. Fsync ordering
/// is reasoning-level (see the filetree barrier test in
/// tests/staging_pipeline.rs); this asserts the observable
/// consequences.
#[test]
fn whole_db_chunks_are_covered_by_the_staged_barrier() {
    let tmp = tempdir("barrier");
    let src = tmp.join("src");
    fs::create_dir_all(&src).unwrap();
    make_db(&src.join("state.db"), 200);

    let bmk = [8u8; 32];
    let st = staging(&bmk, &tmp.join("stage"));
    let descriptor = r#"{"schema_version":1,"module_id":"dbmod","entries":[
        {"entry_id":"dbmod/db","class":"portable","mechanism":"whole-db","path":"state.db"}
    ]}"#;
    let p = crate::catalog::plan(descriptor).unwrap();
    let journal = st
        .capture_filetrees(
            &p,
            crate::staging::CaptureRoots::data(&src),
            &mut seq_ids(),
            None,
        )
        .unwrap();
    assert!(journal.complete);

    let items = &journal.entries["dbmod/db"];
    assert_eq!(items.len(), 1);
    assert!(!items[0].chunks.is_empty());

    // Every sealed chunk is present on disk and decrypts byte-exact.
    let mut referenced = std::collections::BTreeSet::new();
    for c in &items[0].chunks {
        let bytes = st.read_chunk(c).unwrap();
        assert_eq!(bytes.len() as u64, c.raw_len);
        referenced.insert(
            c.object_id
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>(),
        );
    }
    // On-disk chunk files are exactly the referenced set (the
    // journal files are the commit marker, not chunks; the plaintext
    // snapshot subdir was deleted by capture_whole_db).
    let mut on_disk = std::collections::BTreeSet::new();
    for e in fs::read_dir(&st.dir).unwrap() {
        let name = e.unwrap().file_name().to_string_lossy().into_owned();
        if name == "journal.bin" || name == "journal.id" {
            continue;
        }
        on_disk.insert(name);
    }
    assert_eq!(on_disk, referenced, "barrier fsync set == staged chunk set");

    // Journal committed last; resume accepts.
    assert_eq!(st.resume().unwrap(), journal);
}

/// WholeDb and Filetree retain content-defined chunking. PageDb is a
/// separate mechanism whose fixed SQLite pages are packed into slabs.
#[test]
fn wholedb_and_filetree_routing_remain_content_defined() {
    let tmp = tempdir("routing");
    let src = tmp.join("src");
    fs::create_dir_all(src.join("tree")).unwrap();
    let mut x = 31u64;
    let filetree_bytes: Vec<u8> = (0..(8 * FIXED_CHUNK + 17))
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x as u8
        })
        .collect();
    fs::write(src.join("tree/data.bin"), filetree_bytes).unwrap();
    make_db(&src.join("state.db"), 50_000);

    let descriptor = r#"{"schema_version":1,"module_id":"mixed","entries":[
        {"entry_id":"mixed/tree","class":"portable","mechanism":"filetree","path":"tree"},
        {"entry_id":"mixed/db","class":"portable","mechanism":"whole-db","path":"state.db"}
    ]}"#;
    let st = staging(&[0x44; 32], &tmp.join("stage"));
    let journal = st
        .capture_filetrees(
            &crate::catalog::plan(descriptor).unwrap(),
            crate::staging::CaptureRoots::data(&src),
            &mut seq_ids(),
            None,
        )
        .unwrap();
    let filetree = &journal.entries["mixed/tree"][0];
    assert!(
        filetree.chunks.len() > 1,
        "CDC routing test needs more than one filetree chunk"
    );
    assert!(
        filetree
            .chunks
            .iter()
            .any(|chunk| chunk.raw_len != FIXED_CHUNK as u64),
        "filetree chunks must retain content-defined sizes"
    );

    let database = &journal.entries["mixed/db"][0];
    assert!(
        database.chunks.len() > 1,
        "routing test needs more than one database chunk"
    );
    // The decisive assertion: a fixed policy would make every chunk but
    // the tail exactly FIXED_CHUNK, so a single differing interior length
    // proves the database took the content-defined path.
    assert!(
        database
            .chunks
            .iter()
            .take(database.chunks.len() - 1)
            .any(|chunk| chunk.raw_len != FIXED_CHUNK as u64),
        "database chunks must be content-defined, not fixed-size"
    );
}

/// A warm map hit skips sealing every whole-database chunk; this captures
/// the unchanged database a second time.
#[test]
fn whole_db_capture_reuses_warm_dedup_map() {
    let tmp = tempdir("fixed-dedup");
    let db = tmp.join("live.db");
    make_large_db(&db);
    let bmk = [0x45; 32];
    let first_staging = staging(&bmk, &tmp.join("first"));
    let first = first_staging
        .capture_whole_db("mod/db", &db, &mut seq_ids(), None)
        .unwrap();
    assert!(first[0].chunks.len() > 1);

    let mut map = DedupMap::default();
    for chunk in &first[0].chunks {
        map.insert(
            chunk.digest,
            MapRow {
                object_id: chunk.object_id,
                encoding_id: 1,
                key_epoch: 0,
                raw_len: chunk.raw_len,
                slice: None,
                wire_len: chunk.wire_len,
                wire_b3: chunk.wire_b3,
            },
        );
    }
    let second_staging = staging(&bmk, &tmp.join("second"));
    let mut minted = 0;
    let second = second_staging
        .capture_whole_db(
            "mod/db",
            &db,
            &mut || {
                minted += 1;
                [minted; 16]
            },
            Some(&map),
        )
        .unwrap();
    assert_eq!(minted, 0, "warm map hits must seal no chunks");
    assert!(second[0].chunks.iter().all(|chunk| !chunk.staged_locally));
}

#[test]
fn page_db_source_mode_ro_enforces_read_only_dbpage() {
    let tmp = tempdir("mode-ro");
    let database = tmp.join("live.db");
    let _writer = make_page_db(&database, 100);
    let connection = open_page_source(&database).unwrap();
    let error = connection
        .execute(
            "UPDATE sqlite_dbpage SET data = zeroblob(4096) WHERE pgno = 2",
            [],
        )
        .expect_err("mode=ro must make the otherwise-writable dbpage vtab read-only");
    assert!(
        matches!(
            error,
            rusqlite::Error::SqliteFailure(ref failure, _)
                if failure.code == rusqlite::ErrorCode::ReadOnly
        ),
        "dbpage write must be refused by SQLite's read-only engine state: {error:?}"
    );
}

/// A WAL database missing its `-wal` does not fail to open on the bundled
/// SQLite -- it opens, passes `integrity_check`, and returns only what had
/// been checkpointed. Capture must refuse it on the filesystem, because the
/// connection will never object.
///
/// SQLite removes the `-wal` and the `-shm` together when a module closes its
/// database, and the file alone is then complete. A `-shm` that is still there
/// shows that it wasn't closed.
///
/// Two arms over one database so the only variable is whether the companion
/// is present. The intact arm is the control: a guard that refused
/// unconditionally would satisfy the refusal arm alone.
#[test]
fn page_db_refuses_a_database_that_lost_its_wal_without_being_closed() {
    let tmp = tempdir("wal-companion-refusal");
    let database = tmp.join("live.db");
    let connection = Connection::open(&database).unwrap();
    connection
        .execute_batch("PRAGMA journal_mode=WAL; CREATE TABLE t (id INTEGER PRIMARY KEY);")
        .unwrap();
    for id in 1..=50 {
        connection
            .execute("INSERT INTO t VALUES (?1)", [id])
            .unwrap();
    }

    // Everything but the log, taken while the writer holds it.
    let orphan = tmp.join("orphan.db");
    std::fs::copy(&database, &orphan).unwrap();
    std::fs::copy(tmp.join("live.db-shm"), tmp.join("orphan.db-shm")).unwrap();

    // Precondition in its own copy: opening a companion-less database creates a
    // -wal, so proving staleness on the file under test would create exactly the
    // companion the guard looks for. The probe copy is discarded.
    let probe = tmp.join("probe.db");
    std::fs::copy(&database, &probe).unwrap();
    {
        let stale = Connection::open_with_flags(
            sqlite_read_only_uri(&probe).unwrap(),
            OpenFlags::SQLITE_OPEN_READ_WRITE
                | OpenFlags::SQLITE_OPEN_URI
                | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .expect("the bundled SQLite opens a companion-less WAL database rather than refusing");
        let seen: i64 = stale
            .query_row("SELECT COUNT(*) FROM t", [], |row| row.get(0))
            .unwrap_or(0);
        assert!(
            seen < 50,
            "the fixture must produce a SHORT read, or the refusal guards nothing; saw {seen}"
        );
    }

    let staging = staging(&[0x73; 32], &tmp.join("stage"));
    let outcome = staging.capture_page_db("mod/db", &orphan, &mut seq_ids(), None);
    let error = match outcome {
        Err(error) => error,
        Ok(capture) => panic!(
            "a database without its -wal companion must be refused; capture returned {:?}",
            capture.status
        ),
    };
    let text = format!("{error:?}");
    assert!(
        text.contains("-wal companion is absent"),
        "the refusal must name the companion, got: {text}"
    );

    // Control: the same database WITH its companion must not be refused for
    // this reason.
    let ok = staging.capture_page_db("mod/db", &database, &mut seq_ids(), None);
    assert!(
        !format!("{ok:?}").contains("-wal companion is absent"),
        "a database holding its companion must not trip the guard: {ok:?}"
    );
    drop(connection);
}

#[test]
fn page_db_refuses_rollback_journal_before_sweeping() {
    let tmp = tempdir("rollback-refusal");
    let database = tmp.join("live.db");
    let connection = Connection::open(&database).unwrap();
    connection
        .execute_batch("CREATE TABLE t (id INTEGER PRIMARY KEY);")
        .unwrap();
    drop(connection);
    let staging = staging(&[0x71; 32], &tmp.join("stage"));
    let error = staging
        .capture_page_db("mod/db", &database, &mut seq_ids(), None)
        .expect_err("rollback-journal databases must never hold a PageDb read transaction");
    assert!(matches!(
        error,
        DbCaptureError::UnsupportedJournalMode(ref mode) if mode.eq_ignore_ascii_case("delete")
    ));
    assert!(!staging.dir.join("snapshot").exists());
}

/// A corrupted source fails the integrity gate and leaves no
/// snapshot residue.
#[test]
fn corrupt_source_fails_integrity_and_cleans_up() {
    let tmp = tempdir("corrupt");
    let db = tmp.join("live.db");
    make_db(&db, 50);
    // Truncate the DB mid-file: valid header, torn pages.
    let bytes = fs::read(&db).unwrap();
    fs::write(&db, &bytes[..bytes.len() / 2]).unwrap();
    let _ = fs::remove_file(tmp.join("live.db-wal"));
    let _ = fs::remove_file(tmp.join("live.db-shm"));

    let bmk = [7u8; 32];
    let st = staging(&bmk, &tmp.join("stage"));
    let result = st.capture_whole_db("mod/db", &db, &mut seq_ids(), None);
    assert!(
        matches!(
            result,
            Err(DbCaptureError::IntegrityFailed(_))
                | Err(DbCaptureError::Backup(_))
                | Err(DbCaptureError::Open(_))
        ),
        "torn DB must fail capture"
    );
    assert!(
        !st.dir.join("snapshot").exists(),
        "no plaintext residue on failure"
    );
}

/// Bytes of a deleted row that must never reach a backup.
const DELETED_MARKER: &[u8] = b"engram-deleted-row-marker-5f1c";

fn holds(haystack: &[u8], needle: &[u8]) -> bool {
    haystack
        .windows(needle.len())
        .any(|window| window == needle)
}

/// A WAL database whose free pages still hold rows deleted from `gone`,
/// each carrying [`DELETED_MARKER`].
///
/// The marker sits deep in each 12 KB value, past the part SQLite keeps
/// in the table's own pages, so it only ever lives in overflow pages, and
/// every one of those becomes a free leaf when its row is deleted. Two
/// `keep` rows are deleted first so the freelist already has a trunk page
/// without the marker when `gone` is emptied: SQLite starts a new trunk
/// only when the freelist is empty or its trunk is full, so every page
/// `gone` frees becomes a leaf. `secure_delete` is off, as it is by
/// default, so the freed pages keep their bytes. With
/// `checkpoint_after_delete` false the deletes are still in the WAL.
fn make_deleted_marker_db(path: &Path, checkpoint_after_delete: bool) -> Connection {
    let connection = Connection::open(path).unwrap();
    connection
        .execute_batch(
            "PRAGMA page_size=4096;
             PRAGMA journal_mode=WAL;
             PRAGMA wal_autocheckpoint=0;
             PRAGMA secure_delete=OFF;
             CREATE TABLE keep (id INTEGER PRIMARY KEY, v BLOB NOT NULL);
             CREATE TABLE gone (id INTEGER PRIMARY KEY, v BLOB NOT NULL);",
        )
        .unwrap();
    let transaction = connection.unchecked_transaction().unwrap();
    for _ in 0..40 {
        transaction
            .execute("INSERT INTO keep (v) VALUES (?1)", [vec![b'K'; 6000]])
            .unwrap();
    }
    let mut value = vec![b'x'; 12_000];
    for offset in [5000, 9000] {
        value[offset..offset + DELETED_MARKER.len()].copy_from_slice(DELETED_MARKER);
    }
    for _ in 0..120 {
        transaction
            .execute("INSERT INTO gone (v) VALUES (?1)", [&value])
            .unwrap();
    }
    transaction.commit().unwrap();
    connection
        .execute_batch(
            "PRAGMA wal_checkpoint(TRUNCATE);
             DELETE FROM keep WHERE id <= 2;
             DELETE FROM gone WHERE id > 0;",
        )
        .unwrap();
    if checkpoint_after_delete {
        connection
            .execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")
            .unwrap();
    }
    connection
}

/// Every page of the database as its connection sees it, WAL included.
fn dbpage_pages(connection: &Connection) -> Vec<Vec<u8>> {
    let mut statement = connection
        .prepare("SELECT data FROM sqlite_dbpage ORDER BY pgno")
        .unwrap();
    let pages = statement
        .query_map([], |row| row.get::<_, Vec<u8>>(0))
        .unwrap()
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    pages
}

/// Page numbers SQLite's `dbstat` view places in some table or index.
/// Every other page of these fixtures is on the freelist. This oracle is
/// independent of the freelist walk under test.
fn btree_pages(connection: &Connection) -> BTreeSet<u32> {
    let mut statement = connection
        .prepare("SELECT DISTINCT pageno FROM dbstat")
        .unwrap();
    let pages = statement
        .query_map([], |row| row.get::<_, u32>(0))
        .unwrap()
        .collect::<Result<BTreeSet<_>, _>>()
        .unwrap();
    pages
}

fn freelist_count(connection: &Connection) -> u32 {
    connection
        .query_row("PRAGMA freelist_count", [], |row| row.get(0))
        .unwrap()
}

/// The freelist walk over a live connection's pager view.
fn walk_free_leaves(connection: &Connection) -> Result<BTreeSet<u32>, String> {
    let (page_count, page_size) = read_page_geometry(connection).unwrap();
    free_leaf_pages(page_count, page_size as usize, &mut |page_number| {
        Ok(connection
            .query_row(
                "SELECT data FROM sqlite_dbpage WHERE pgno = ?1",
                [page_number],
                |row| row.get(0),
            )
            .unwrap())
    })
    .unwrap()
}

/// Clears the freelist tamper hook when dropped, even if the test panics.
struct FreelistTamper;

impl Drop for FreelistTamper {
    fn drop(&mut self) {
        FREELIST_TAMPER.with(|tamper| tamper.borrow_mut().take());
    }
}

fn tamper_freelist(tamper: impl Fn(u32, &mut Vec<u8>) + 'static) -> FreelistTamper {
    FREELIST_TAMPER.with(|slot| *slot.borrow_mut() = Some(Box::new(tamper)));
    FreelistTamper
}

fn add_to_be_u32(bytes: &mut [u8], offset: usize, delta: i64) {
    let value = i64::from(be_u32(bytes, offset)) + delta;
    bytes[offset..offset + 4].copy_from_slice(&(value as u32).to_be_bytes());
}

/// A restored database holds none of the deleted rows, is valid, keeps the
/// source's freelist, and differs from the source only in free pages, which
/// it holds as zeros.
///
/// The online-backup API behind WholeDb rewrites header fields of page 1
/// (such as the change counter), so with `header_rewritten` page 1 is
/// compared only on the freelist fields this change depends on.
fn assert_restored_without_deleted_rows(
    restored: &Path,
    source: &Connection,
    header_rewritten: bool,
) {
    let bytes = fs::read(restored).unwrap();
    assert!(
        !holds(&bytes, DELETED_MARKER),
        "a deleted row's bytes survive in the restored database"
    );
    let in_btrees = btree_pages(source);
    let source_pages = dbpage_pages(source);
    assert_eq!(bytes.len(), source_pages.len() * 4096);
    for (index, (restored_page, source_page)) in bytes.chunks(4096).zip(&source_pages).enumerate() {
        if index == 0 && header_rewritten {
            let freelist_fields = FREELIST_TRUNK_OFFSET..FREELIST_COUNT_OFFSET + 4;
            assert_eq!(
                restored_page[freelist_fields.clone()],
                source_page[freelist_fields]
            );
            continue;
        }
        if restored_page != source_page.as_slice() {
            let page_number = index as u32 + 1;
            assert!(
                !in_btrees.contains(&page_number),
                "page {page_number} belongs to a table but was not restored exactly"
            );
            assert!(
                restored_page.iter().all(|byte| *byte == 0),
                "free page {page_number} was restored as neither its own bytes nor zeros"
            );
        }
    }
    let connection = Connection::open(restored).unwrap();
    let check: String = connection
        .query_row("PRAGMA integrity_check", [], |row| row.get(0))
        .unwrap();
    assert_eq!(check, "ok");
    assert_eq!(freelist_count(&connection), freelist_count(source));
    let kept: u32 = connection
        .query_row("SELECT COUNT(*) FROM keep", [], |row| row.get(0))
        .unwrap();
    assert_eq!(kept, 38);
}

fn page_db_restore_holds_no_deleted_rows(checkpoint_after_delete: bool) {
    let tmp = tempdir("deleted-rows");
    let db = tmp.join("live.db");
    let source = make_deleted_marker_db(&db, checkpoint_after_delete);
    // The deleted rows' bytes are still in the source, both in its file
    // and in the pager view a capture reads.
    assert!(holds(&fs::read(&db).unwrap(), DELETED_MARKER));
    assert!(holds(&dbpage_pages(&source).concat(), DELETED_MARKER));
    let st = staging(&[0x74; 32], &tmp.join("stage"));
    let capture = st.capture_page_db("db", &db, &mut seq_ids(), None).unwrap();
    let restored = tmp.join("restored.db");
    crate::restore::restore_page_db(&StagedPageSource(&st), &capture.map_tip, &restored).unwrap();
    assert_restored_without_deleted_rows(&restored, &source, false);
    // The fixture's freelist has a single trunk, so every other free
    // page is a leaf.
    assert_eq!(capture.status.zeroed_pages, freelist_count(&source) - 1);
    drop(source);
    fs::remove_dir_all(tmp).unwrap();
}

#[test]
fn page_db_restore_holds_no_deleted_rows_while_the_deletes_are_in_the_wal() {
    page_db_restore_holds_no_deleted_rows(false);
}

#[test]
fn page_db_restore_holds_no_deleted_rows_after_a_checkpoint() {
    page_db_restore_holds_no_deleted_rows(true);
}

fn reassemble_whole_db(st: &Staging<'_>, items: &[StagedItem], dest: &Path) {
    assert_eq!(items.len(), 1);
    let mut bytes = Vec::new();
    for chunk in &items[0].chunks {
        bytes.extend_from_slice(&st.read_chunk(chunk).unwrap());
    }
    fs::write(dest, bytes).unwrap();
}

#[test]
fn whole_db_restore_holds_no_deleted_rows() {
    let tmp = tempdir("whole-deleted-rows");
    let db = tmp.join("live.db");
    let source = make_deleted_marker_db(&db, false);
    assert!(holds(&dbpage_pages(&source).concat(), DELETED_MARKER));
    let st = staging(&[0x75; 32], &tmp.join("stage"));
    let items = st
        .capture_whole_db("mod/db", &db, &mut seq_ids(), None)
        .unwrap();
    let restored = tmp.join("restored.db");
    reassemble_whole_db(&st, &items, &restored);
    assert_restored_without_deleted_rows(&restored, &source, true);
    drop(source);
    fs::remove_dir_all(tmp).unwrap();
}

#[test]
fn free_page_churn_uploads_no_new_slabs_for_pages_that_stay_free() {
    let tmp = tempdir("free-churn");
    let db = tmp.join("live.db");
    let source = make_deleted_marker_db(&db, true);
    let st = staging(&[0x76; 32], &tmp.join("stage"));
    let mut ids = seq_ids();
    let leaves_before = walk_free_leaves(&source).unwrap();
    let pages_before = dbpage_pages(&source);
    let first = st.capture_page_db("db", &db, &mut ids, None).unwrap();
    let head = materialize_page_map(&first.map_tip, &|obj| fetch_staged_map(&st, obj)).unwrap();

    // New rows take their pages from the freelist and deleting them frees
    // those pages again, now holding these rows' bytes.
    let transaction = source.unchecked_transaction().unwrap();
    for _ in 0..60 {
        transaction
            .execute("INSERT INTO gone (v) VALUES (?1)", [vec![b'y'; 12_000]])
            .unwrap();
    }
    transaction.commit().unwrap();
    source.execute("DELETE FROM gone WHERE id > 0", []).unwrap();

    let leaves_after = walk_free_leaves(&source).unwrap();
    let pages_after = dbpage_pages(&source);
    let stayed_free: BTreeSet<u32> = leaves_before.intersection(&leaves_after).copied().collect();
    assert!(
        stayed_free
            .iter()
            .any(|&index| pages_before[index as usize] != pages_after[index as usize]),
        "the fixture must change the bytes of pages that stay free"
    );

    let second = st
        .capture_page_db("db", &db, &mut ids, Some(&head))
        .unwrap();
    assert!(!second.status.is_base);
    assert_eq!(second.status.repacked_slabs, 0);
    let map = materialize_page_map(&second.map_tip, &|obj| fetch_staged_map(&st, obj)).unwrap();
    let new_slabs: HashSet<_> = second.slabs_sealed.iter().map(|s| s.object_id).collect();
    for index in &stayed_free {
        let row = &map.rows[index];
        assert!(
            !new_slabs.contains(&row.slab.as_ref().unwrap().object_id),
            "page {} stayed free but was uploaded again",
            index + 1
        );
    }
    drop(source);
    fs::remove_dir_all(tmp).unwrap();
}

#[test]
fn an_inconsistent_freelist_zeroes_nothing_and_restores_the_source_exactly() {
    let tmp = tempdir("freelist-fail-safe");
    let db = tmp.join("live.db");
    let source = make_deleted_marker_db(&db, true);
    // Page 1 claims one more free page than the chain holds.
    let _tamper = tamper_freelist(|page_number, bytes| {
        if page_number == 1 {
            add_to_be_u32(bytes, FREELIST_COUNT_OFFSET, 1);
        }
    });
    let st = staging(&[0x77; 32], &tmp.join("stage"));
    let capture = st.capture_page_db("db", &db, &mut seq_ids(), None).unwrap();
    assert_eq!(
        capture.status.zeroed_pages, 0,
        "an inconsistent freelist must zero nothing"
    );
    let restored = tmp.join("restored.db");
    crate::restore::restore_page_db(&StagedPageSource(&st), &capture.map_tip, &restored).unwrap();
    assert!(
        fs::read(&restored).unwrap() == fs::read(&db).unwrap(),
        "a capture that zeroed nothing must restore the source byte for byte"
    );

    // WholeDb falls back the same way: the deleted rows' bytes are kept.
    let items = st
        .capture_whole_db("mod/db", &db, &mut seq_ids(), None)
        .unwrap();
    let whole = tmp.join("whole.db");
    reassemble_whole_db(&st, &items, &whole);
    assert!(holds(&fs::read(&whole).unwrap(), DELETED_MARKER));
    drop(source);
    fs::remove_dir_all(tmp).unwrap();
}

#[test]
fn the_freelist_walk_refuses_every_inconsistency() {
    let tmp = tempdir("freelist-walk");
    let db = tmp.join("live.db");
    let source = make_deleted_marker_db(&db, true);
    let leaves = walk_free_leaves(&source).unwrap();
    assert_eq!(leaves.len() as u32, freelist_count(&source) - 1);
    let (page_count, _) = read_page_geometry(&source).unwrap();
    let page_count = page_count as i64;
    let first_page = dbpage_pages(&source).swap_remove(0);
    let trunk = be_u32(&first_page, FREELIST_TRUNK_OFFSET);

    type Tamper = PageTamper;
    let on_trunk = |edit: fn(&mut Vec<u8>)| -> Tamper {
        Box::new(move |page_number, bytes| {
            if page_number == trunk {
                edit(bytes)
            }
        })
    };
    let cases: Vec<(&str, Tamper, &str)> = vec![
        (
            "header counts one page too many",
            Box::new(|page_number, bytes: &mut Vec<u8>| {
                if page_number == 1 {
                    add_to_be_u32(bytes, FREELIST_COUNT_OFFSET, 1);
                }
            }),
            "counts",
        ),
        (
            "header counts one page too few",
            Box::new(|page_number, bytes: &mut Vec<u8>| {
                if page_number == 1 {
                    add_to_be_u32(bytes, FREELIST_COUNT_OFFSET, -1);
                }
            }),
            "counts",
        ),
        (
            "trunk chain loops",
            Box::new(move |page_number, bytes: &mut Vec<u8>| {
                if page_number == trunk {
                    bytes[0..4].copy_from_slice(&trunk.to_be_bytes());
                }
            }),
            "loops",
        ),
        (
            "leaf past the end of the database",
            Box::new(move |page_number, bytes: &mut Vec<u8>| {
                if page_number == trunk {
                    bytes[8..12].copy_from_slice(&((page_count + 1) as u32).to_be_bytes());
                }
            }),
            "outside",
        ),
        (
            "leaf names page 1",
            on_trunk(|bytes| bytes[8..12].copy_from_slice(&1u32.to_be_bytes())),
            "outside",
        ),
        (
            "leaf repeats",
            on_trunk(|bytes| {
                let first = bytes[8..12].to_vec();
                bytes[12..16].copy_from_slice(&first);
            }),
            "twice",
        ),
        (
            "trunk claims more leaves than fit",
            on_trunk(|bytes| bytes[4..8].copy_from_slice(&2000u32.to_be_bytes())),
            "can hold",
        ),
    ];
    for (name, tamper, expected) in cases {
        let _tamper = tamper_freelist(tamper);
        let reason = walk_free_leaves(&source).expect_err(name);
        assert!(
            reason.contains(expected),
            "{name}: refusal {reason:?} does not say {expected:?}"
        );
    }
    drop(source);
    fs::remove_dir_all(tmp).unwrap();
}

/// Bytes a capture's items would upload: every distinct object staged by
/// this capture, at its sealed size.
fn staged_upload_bytes(items: &[StagedItem]) -> u64 {
    let mut objects = HashMap::new();
    for chunk in items
        .iter()
        .flat_map(|item| item.chunks.iter().chain(&item.closure_only))
        .filter(|chunk| chunk.staged_locally)
    {
        objects.insert(chunk.object_id, chunk.wire_len.unwrap_or(chunk.raw_len));
    }
    objects.values().sum()
}

/// Text shaped like a module's stored messages: words from a small
/// vocabulary, so it compresses about as well as real rows do.
fn message_text(seed: &mut u64, bytes: usize) -> String {
    const WORDS: &[&str] = &[
        "the",
        "session",
        "context",
        "tool",
        "result",
        "agent",
        "file",
        "error",
        "memory",
        "connection",
        "revoked",
        "request",
        "response",
        "token",
        "page",
        "database",
        "capture",
        "restore",
        "engram",
        "plexus",
        "module",
        "value",
    ];
    let mut text = String::with_capacity(bytes + 16);
    while text.len() < bytes {
        *seed = seed
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        text.push_str(WORDS[(*seed >> 33) as usize % WORDS.len()]);
        text.push_str(if (*seed >> 20).is_multiple_of(11) {
            "; "
        } else {
            " "
        });
        // Now and then a unique hex token, standing in for the ids and hashes
        // real rows carry, which do not compress.
        if (*seed >> 13).is_multiple_of(7) {
            text.push_str(&format!("{:x} ", *seed >> 16));
        }
    }
    text
}

/// One capture with or without free-page zeroing. Zeroing is turned off
/// through the test hook by raising page 1's free-page count by one, so
/// the freelist walk finds fewer pages than the header claims and the
/// capture falls back to copying every page exactly as captures did
/// before zeroing existed. Prints the zeroed
/// pages, the capture times and the upload sizes of a Base capture, of a
/// Patch after free-page churn, and of a WholeDb capture.
fn measure_free_page_zeroing(db: &Path, stage: &Path, zero: bool) {
    let _tamper = (!zero).then(|| {
        tamper_freelist(|page_number, bytes| {
            if page_number == 1 {
                add_to_be_u32(bytes, FREELIST_COUNT_OFFSET, 1);
            }
        })
    });
    let label = if zero { "new (zeroed)" } else { "old (copied)" };
    let st = staging(&[0x78; 32], stage);
    let mut ids = seq_ids();
    let started = Instant::now();
    let base = st.capture_page_db("db", db, &mut ids, None).unwrap();
    let base_time = started.elapsed();
    let head = materialize_page_map(&base.map_tip, &|obj| fetch_staged_map(&st, obj)).unwrap();

    // Churn: rows written then deleted, as a session store does daily.
    let connection = Connection::open(db).unwrap();
    let mut seed = 0xC0FFEE;
    let transaction = connection.unchecked_transaction().unwrap();
    for session in 0..20_000 {
        transaction
            .execute(
                "INSERT INTO messages (session, body) VALUES (?1, ?2)",
                (1_000_000 + session, message_text(&mut seed, 3000)),
            )
            .unwrap();
    }
    transaction.commit().unwrap();
    connection
        .execute("DELETE FROM messages WHERE session >= 1000000", [])
        .unwrap();
    drop(connection);

    let started = Instant::now();
    let patch = st.capture_page_db("db", db, &mut ids, Some(&head)).unwrap();
    let patch_time = started.elapsed();
    let started = Instant::now();
    let whole = st.capture_whole_db("whole", db, &mut ids, None).unwrap();
    let whole_time = started.elapsed();
    eprintln!(
        "{label}: pages={} zeroed={} | base {base_time:?} upload={} bytes | \
         churn patch {patch_time:?} slabs_written={} upload={} bytes | \
         whole-db {whole_time:?} upload={} bytes",
        base.status.page_count,
        base.status.zeroed_pages,
        staged_upload_bytes(&base.items),
        patch.status.slabs_written,
        staged_upload_bytes(&patch.items),
        staged_upload_bytes(&whole),
    );
}

#[test]
#[ignore = "about 1 GiB delete-churn measurement; run explicitly with --ignored --nocapture"]
fn free_page_zeroing_one_gib_measurement() {
    let tmp = tempdir("free-page-measurement");
    let built = tmp.join("built.db");
    let connection = Connection::open(&built).unwrap();
    connection
        .execute_batch(
            "PRAGMA page_size=4096;
             PRAGMA journal_mode=WAL;
             PRAGMA wal_autocheckpoint=0;
             CREATE TABLE messages (id INTEGER PRIMARY KEY, session INTEGER NOT NULL,
                 body TEXT NOT NULL);
             CREATE INDEX messages_session ON messages (session);",
        )
        .unwrap();
    let mut seed = 0x5EED;
    let started = Instant::now();
    // About 1.1 GiB of rows, then 40% of them deleted across the whole
    // file, modelling the file a store is left with after it purges old
    // sessions without compacting.
    let transaction = connection.unchecked_transaction().unwrap();
    for row in 0..380_000u32 {
        let bytes = 1500 + (row as usize * 7919) % 4500;
        transaction
            .execute(
                "INSERT INTO messages (session, body) VALUES (?1, ?2)",
                (row / 40, message_text(&mut seed, bytes)),
            )
            .unwrap();
    }
    transaction.commit().unwrap();
    connection
        .execute_batch(
            "DELETE FROM messages WHERE session % 5 IN (1, 3);
             PRAGMA wal_checkpoint(TRUNCATE);",
        )
        .unwrap();
    let file_bytes = fs::metadata(&built).unwrap().len();
    eprintln!(
        "built {file_bytes} bytes, {} free pages, in {:?}",
        freelist_count(&connection),
        started.elapsed()
    );
    drop(connection);
    for zero in [false, true] {
        let db = tmp.join("measured.db");
        fs::copy(&built, &db).unwrap();
        let stage = tmp.join("stage");
        measure_free_page_zeroing(&db, &stage, zero);
        fs::remove_dir_all(&stage).unwrap();
        for suffix in ["", "-wal", "-shm"] {
            let _ = fs::remove_file(tmp.join(format!("measured.db{suffix}")));
        }
    }
    fs::remove_dir_all(tmp).unwrap();
}

// ---- Restoring a database over a directory that holds SQLite companions ----
//
// SQLite replays a `-wal` onto whichever database file it next opens beside
// it; nothing in the WAL ties it to that file's contents. A database entry
// restores into its own entry directory, and install swaps that whole
// directory, so the old database's `-wal`, `-shm` and `-journal` are parked
// in undo together with the old database file and come back with it on
// rollback. These tests pin that, plus that restore itself leaves no
// companions beside the database it writes.

struct RecordingJournal(
    BTreeMap<String, crate::restore::RestoreState>,
    BTreeMap<String, crate::restore::PreparedEntry>,
);

impl crate::restore::RestoreJournal for RecordingJournal {
    fn preparation(&self, entry_id: &str) -> Option<crate::restore::PreparedEntry> {
        self.1.get(entry_id).cloned()
    }
    fn record_preparation(
        &mut self,
        entry_id: &str,
        state: crate::restore::RestoreState,
        preparation: crate::restore::PreparedEntry,
    ) -> Result<(), crate::restore::RestoreError> {
        self.1.insert(entry_id.into(), preparation);
        self.record(entry_id, state)
    }

    fn record(
        &mut self,
        entry_id: &str,
        state: crate::restore::RestoreState,
    ) -> Result<(), crate::restore::RestoreError> {
        self.0.insert(entry_id.into(), state);
        Ok(())
    }
    fn states(&self) -> BTreeMap<String, crate::restore::RestoreState> {
        self.0.clone()
    }
}

fn dump_rows(connection: &Connection) -> Vec<(i64, Vec<u8>)> {
    let mut statement = connection
        .prepare("SELECT id, v FROM t ORDER BY id")
        .unwrap();
    let rows = statement
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
        .unwrap();
    rows.collect::<Result<_, _>>().unwrap()
}

fn directory_bytes(dir: &Path) -> BTreeMap<String, Vec<u8>> {
    fs::read_dir(dir)
        .unwrap()
        .map(|entry| {
            let entry = entry.unwrap();
            (
                entry.file_name().into_string().unwrap(),
                fs::read(entry.path()).unwrap(),
            )
        })
        .collect()
}

/// A backed-up database whose live directory still holds a `-wal` with
/// frames committed after the backup, as a clean module stop often leaves
/// it.
struct LeftoverWal {
    tmp: PathBuf,
    /// The entry directory: the restore target of entry `db`.
    live: PathBuf,
    staging: Staging<'static>,
    entries: Vec<crate::commit::Entry>,
    /// Every row as the backup captured it.
    backed_up: Vec<(i64, Vec<u8>)>,
}

impl LeftoverWal {
    fn new(label: &str) -> Self {
        let tmp = tempdir(label);
        let live = tmp.join("target").join("db");
        fs::create_dir_all(&live).unwrap();
        // Entry `db` has one PageDb item whose path is the entry id, so the
        // database installs at `<entry directory>/db`.
        let db = live.join("db");
        let writer = make_page_db(&db, 50);
        let staging = staging(&[0x62; 32], &tmp.join("stage"));
        let capture = staging
            .capture_page_db("db", &db, &mut seq_ids(), None)
            .unwrap();
        let entries = publication_split(&capture).entries;
        let backed_up = dump_rows(&writer);

        // While another connection is open, closing the writer neither
        // checkpoints nor deletes the WAL, and a read-only connection can
        // do neither when it closes last. The WAL keeps the new frames.
        let reader = Connection::open_with_flags(&db, OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
        reader
            .query_row("SELECT COUNT(*) FROM t", [], |row| row.get::<_, i64>(0))
            .unwrap();
        for id in 1_000..1_010u32 {
            writer
                .execute("INSERT INTO t (id, v) VALUES (?1, zeroblob(16))", [id])
                .unwrap();
        }
        drop(writer);
        drop(reader);
        assert!(
            fs::metadata(live.join("db-wal")).unwrap().len() > 0,
            "fixture: the live directory must keep a non-empty -wal"
        );
        // The leftover WAL is load-bearing: opening a copy of the live
        // directory shows the rows written after the backup.
        let probe = tmp.join("probe");
        fs::create_dir_all(&probe).unwrap();
        for (name, bytes) in directory_bytes(&live) {
            fs::write(probe.join(name), bytes).unwrap();
        }
        let probed = Connection::open(probe.join("db")).unwrap();
        assert_eq!(dump_rows(&probed).len(), backed_up.len() + 10);
        drop(probed);

        Self {
            tmp,
            live,
            staging,
            entries,
            backed_up,
        }
    }

    fn run<'a>(&self, source: &'a StagedPageSource<'a>) -> crate::restore::RestoreRun<'a> {
        crate::restore::RestoreRun {
            scratch_dirs: Default::default(),
            targets: BTreeMap::from([("db".to_string(), self.live.clone())]),
            work_dir: self.tmp.join("run"),
            source,
            retain_backup_dir: None,
            unconsented_backup_dir: None,
        }
    }
}

#[test]
fn pagedb_prepared_assembled_bytes_changed_refuses_install() {
    let fixture = LeftoverWal::new("prepared-pagedb-drift");
    let before = directory_bytes(&fixture.live);
    let source = StagedPageSource(&fixture.staging);
    let run = fixture.run(&source);
    let mut journal = RecordingJournal(BTreeMap::new(), BTreeMap::new());
    run.prepare(&fixture.entries, &mut journal).unwrap();
    let prepared = fixture.tmp.join("run/tmp/db/db");
    let mut bytes = fs::read(&prepared).unwrap();
    // The SQLite user-version field changes bytes without invalidating the
    // database, so structural validation alone would accept this mutation.
    bytes[63] ^= 1;
    fs::write(&prepared, &bytes).unwrap();
    assert_eq!(restored_database_finding(&prepared, None), None);
    let plan = run.plan_entry("db").unwrap();
    let result = run.install_entry("db", &plan, &mut journal, &|_| Ok(()));
    assert!(
        matches!(
            result,
            Err(crate::restore::RestoreError::PreparedContentChanged { .. })
        ),
        "{result:?}"
    );
    assert_eq!(directory_bytes(&fixture.live), before);
    assert_eq!(journal.0["db"], crate::restore::RestoreState::Prepared);
    fs::remove_dir_all(&fixture.tmp).unwrap();
}

#[test]
fn in_place_database_restore_parks_the_old_wal_with_the_old_database() {
    let fixture = LeftoverWal::new("leftover-wal");
    let source = StagedPageSource(&fixture.staging);
    let run = fixture.run(&source);
    let mut journal = RecordingJournal(BTreeMap::new(), BTreeMap::new());
    run.prepare(&fixture.entries, &mut journal).unwrap();
    let plan = run.plan_entry("db").unwrap();
    run.install_entry("db", &plan, &mut journal, &|_| Ok(()))
        .unwrap();
    assert_eq!(journal.0["db"], crate::restore::RestoreState::Committed);
    // Listed before opening: opening the database creates its own -wal.
    let installed = directory_bytes(&fixture.live)
        .into_keys()
        .collect::<Vec<_>>();

    let restored = Connection::open(fixture.live.join("db")).unwrap();
    assert!(
        dump_rows(&restored) == fixture.backed_up,
        "the restored database shows rows written after the backup: an old -wal was replayed onto it"
    );
    let check: String = restored
        .query_row("PRAGMA integrity_check", [], |row| row.get(0))
        .unwrap();
    assert_eq!(check, "ok");
    assert_eq!(
        installed,
        ["db"],
        "only the restored database may be installed, with no -wal, -shm or -journal beside it"
    );
    drop(restored);
    fs::remove_dir_all(&fixture.tmp).unwrap();
}

#[test]
fn failed_database_restore_puts_the_database_and_its_companions_back_byte_identical() {
    let fixture = LeftoverWal::new("leftover-wal-rollback");
    // A rollback journal beside the database is parked too, and must
    // come back byte-identical with the database, -wal and -shm.
    fs::write(fixture.live.join("db-journal"), b"rollback journal bytes").unwrap();
    let before = directory_bytes(&fixture.live);
    assert_eq!(
        before.keys().collect::<Vec<_>>(),
        ["db", "db-journal", "db-shm", "db-wal"]
    );
    let source = StagedPageSource(&fixture.staging);
    let run = fixture.run(&source);
    let mut journal = RecordingJournal(BTreeMap::new(), BTreeMap::new());
    run.prepare(&fixture.entries, &mut journal).unwrap();
    let plan = run.plan_entry("db").unwrap();

    let error = run
        .install_entry("db", &plan, &mut journal, &|installed| {
            // The swap ran: the old companions are parked, not beside the
            // restored database.
            assert!(!installed.join("db-wal").exists());
            Err("offline validation rejected the restored database".into())
        })
        .unwrap_err();

    assert!(matches!(
        error,
        crate::restore::RestoreError::ValidationFailed(_)
    ));
    assert_eq!(journal.0["db"], crate::restore::RestoreState::RolledBack);
    assert!(
        directory_bytes(&fixture.live) == before,
        "rollback must return the database and every companion byte-identical"
    );
    fs::remove_dir_all(&fixture.tmp).unwrap();
}

#[test]
fn recovery_after_a_crash_between_parking_and_swap_returns_the_companions() {
    let fixture = LeftoverWal::new("leftover-wal-recovery");
    fs::write(fixture.live.join("db-journal"), b"rollback journal bytes").unwrap();
    let before = directory_bytes(&fixture.live);
    let source = StagedPageSource(&fixture.staging);
    let run = fixture.run(&source);
    let mut journal = RecordingJournal(BTreeMap::new(), BTreeMap::new());
    run.prepare(&fixture.entries, &mut journal).unwrap();
    let plan = run.plan_entry("db").unwrap();
    // Simulate a crash inside install: the Installing intent is durable
    // and the old entry directory, companions included, has been parked,
    // but the restored directory has not been swapped in.
    journal
        .0
        .insert("db".into(), crate::restore::RestoreState::Installing);
    let undo = run.undo_root("db").unwrap();
    fs::create_dir_all(undo.parent().unwrap()).unwrap();
    fs::rename(&fixture.live, &undo).unwrap();
    assert!(!fixture.live.exists());

    let recovery = run.recover(&plan, &mut journal).unwrap();

    assert_eq!(recovery.rolled_back, ["db"]);
    assert_eq!(journal.0["db"], crate::restore::RestoreState::RolledBack);
    assert!(
        directory_bytes(&fixture.live) == before,
        "recovery must return the database and every companion byte-identical"
    );
    fs::remove_dir_all(&fixture.tmp).unwrap();
}

/// Restore writes only the database file. Its header still declares WAL
/// (bytes 18 and 19 are 2), because capture reads WAL sources and copies page
/// 1 as it is. The file is a complete database on its own and opens without
/// any `-wal`.
#[test]
fn restoring_a_database_leaves_no_sqlite_companions_beside_it() {
    let tmp = tempdir("restore-no-companions");
    let db = tmp.join("source.db");
    let source_connection = make_page_db(&db, 100);
    let st = staging(&[0x63; 32], &tmp.join("stage"));
    let capture = st.capture_page_db("db", &db, &mut seq_ids(), None).unwrap();
    let entries = publication_split(&capture).entries;
    let source = StagedPageSource(&st);

    let selected = tmp.join("selected");
    crate::restore::materialize_selected(&entries, None, &source, &selected).unwrap();
    assert_eq!(
        directory_bytes(&selected).into_keys().collect::<Vec<_>>(),
        ["db"],
        "materialization must leave only the restored database"
    );
    let run = crate::restore::RestoreRun {
        scratch_dirs: Default::default(),
        targets: BTreeMap::from([("db".to_string(), tmp.join("target").join("db"))]),
        work_dir: tmp.join("run"),
        source: &source,
        retain_backup_dir: None,
        unconsented_backup_dir: None,
    };
    run.prepare(
        &entries,
        &mut RecordingJournal(BTreeMap::new(), BTreeMap::new()),
    )
    .unwrap();
    // The prepared tree of entry `db`, which install swaps in whole.
    let prepared = tmp.join("run").join("tmp").join("db");
    assert_eq!(
        directory_bytes(&prepared).into_keys().collect::<Vec<_>>(),
        ["db"],
        "the prepared entry must hold only the restored database"
    );

    let image = fs::read(selected.join("db")).unwrap();
    assert_eq!(
        image[18..20],
        [2, 2],
        "a restored page-db image declares WAL"
    );
    let opened = Connection::open(selected.join("db")).unwrap();
    assert_eq!(dump_rows(&opened), dump_rows(&source_connection));
    drop(opened);

    // WholeDb copies through the online backup API, which also keeps the
    // source's WAL header.
    let whole_staging = staging(&[0x63; 32], &tmp.join("whole-stage"));
    let whole = whole_staging
        .capture_whole_db("whole", &db, &mut seq_ids(), None)
        .unwrap();
    let whole_image = tmp.join("whole.db");
    reassemble_whole_db(&whole_staging, &whole, &whole_image);
    assert_eq!(
        fs::read(&whole_image).unwrap()[18..20],
        [2, 2],
        "a WholeDb snapshot declares WAL"
    );
    let opened = Connection::open(&whole_image).unwrap();
    assert_eq!(dump_rows(&opened), dump_rows(&source_connection));
    drop(opened);
    drop(source_connection);
    fs::remove_dir_all(tmp).unwrap();
}

/// A WAL database with automatic checkpoints off, so the captures below
/// read most rows through the pager from the log. `state` is kept;
/// `log` (a rowid table with a foreign key into `state`, two explicit
/// indexes and overflow rows in both the table and an index) and `seen`
/// (a WITHOUT ROWID table with a secondary index and overflow keys) are
/// the tables the entry excludes.
fn make_exclusion_db(path: &Path) -> Connection {
    let connection = Connection::open(path).unwrap();
    connection
        .execute_batch(
            "PRAGMA page_size=4096;
             PRAGMA journal_mode=WAL;
             PRAGMA wal_autocheckpoint=0;
             CREATE TABLE state(id INTEGER PRIMARY KEY, name TEXT NOT NULL UNIQUE, body BLOB);
             CREATE TABLE log(id INTEGER PRIMARY KEY, state_id INTEGER REFERENCES state(id),
                              at INTEGER, msg TEXT);
             CREATE INDEX log_at ON log(at);
             CREATE INDEX log_msg ON log(msg);
             CREATE TABLE seen(key TEXT PRIMARY KEY, n INTEGER) WITHOUT ROWID;
             CREATE INDEX seen_n ON seen(n);",
        )
        .unwrap();
    let transaction = connection.unchecked_transaction().unwrap();
    for id in 0..300i64 {
        // Every fifteenth kept row spills into overflow pages.
        let body = if id % 15 == 0 {
            vec![id as u8; 9_000]
        } else {
            vec![id as u8; 40]
        };
        transaction
            .execute(
                "INSERT INTO state(id, name, body) VALUES (?1, ?2, ?3)",
                (id, format!("state-{id}"), body),
            )
            .unwrap();
    }
    for id in 0..20_000i64 {
        let msg = if id % 700 == 0 {
            format!("{id}-{}", "m".repeat(6_000))
        } else {
            format!("log line {id} of a module that writes a lot of them")
        };
        transaction
            .execute(
                "INSERT INTO log(id, state_id, at, msg) VALUES (?1, ?2, ?3, ?4)",
                (id, id % 300, id * 7, msg),
            )
            .unwrap();
    }
    for n in 0..3_000i64 {
        let key = if n % 300 == 0 {
            format!("{n}-{}", "k".repeat(5_000))
        } else {
            format!("seen-key-{n:08}")
        };
        transaction
            .execute("INSERT INTO seen(key, n) VALUES (?1, ?2)", (key, n))
            .unwrap();
    }
    transaction.commit().unwrap();
    connection
}

const EXCLUDED: [&str; 2] = ["log", "seen"];

fn excluded_tables() -> Vec<String> {
    EXCLUDED.iter().map(|table| table.to_string()).collect()
}

type StateRow = (i64, String, Option<Vec<u8>>);

fn state_rows(connection: &Connection) -> Vec<StateRow> {
    let mut statement = connection
        .prepare("SELECT id, name, body FROM state NOT INDEXED ORDER BY id")
        .unwrap();
    let rows = statement
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))
        .unwrap()
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    rows
}

/// Open a restored masked image with stock SQLite and check that it is
/// a sound database: integrity_check ok, no foreign key violations, the
/// excluded tables empty and still writable, and the kept table equal to
/// `expected_state` row for row.
fn assert_masked_restore(restored: &Path, expected_state: &[StateRow]) {
    let connection = Connection::open(restored).unwrap();
    let integrity = |connection: &Connection| -> Vec<String> {
        let mut statement = connection.prepare("PRAGMA integrity_check").unwrap();
        let rows = statement
            .query_map([], |row| row.get(0))
            .unwrap()
            .collect::<Result<Vec<String>, _>>()
            .unwrap();
        rows
    };
    let report = integrity(&connection);
    assert_eq!(
        report,
        ["ok"],
        "the restored masked database fails integrity_check: {report:?}"
    );
    let violations: i64 = connection
        .query_row("SELECT COUNT(*) FROM pragma_foreign_key_check", [], |row| {
            row.get(0)
        })
        .unwrap();
    assert_eq!(violations, 0, "foreign_key_check reports violations");
    for table in EXCLUDED {
        let rows: i64 = connection
            .query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(rows, 0, "excluded table {table} restored with rows");
    }
    assert_eq!(state_rows(&connection), expected_state);
    connection
        .execute_batch(
            "INSERT INTO log(state_id, at, msg) VALUES (1, 1, 'after restore');
             INSERT INTO seen(key, n) VALUES ('after restore', 1);",
        )
        .unwrap();
    assert_eq!(integrity(&connection), ["ok"], "writes after the restore");
}

/// Page numbers `dbstat` places in a b-tree of a kept table or index (or
/// the schema), read from the live source.
fn kept_btree_pages(connection: &Connection, excluded_trees: &[String]) -> BTreeSet<u32> {
    let mut statement = connection
        .prepare("SELECT DISTINCT pageno, name FROM dbstat")
        .unwrap();
    let pages = statement
        .query_map([], |row| {
            Ok((row.get::<_, u32>(0)?, row.get::<_, String>(1)?))
        })
        .unwrap()
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    pages
        .into_iter()
        .filter(|(_, name)| !excluded_trees.contains(name))
        .map(|(page, _)| page)
        .collect()
}

/// The whole table-exclusion path through PageDb capture: the restored
/// image is a sound database with the excluded tables empty and the kept
/// table intact; a second capture after heavy churn in the excluded
/// tables and light churn in the kept one seals only the kept churn plus
/// a few rewritten freelist pages; and an index added to an excluded
/// table between the captures is found and emptied from the schema.
#[test]
fn page_db_exclusion_backs_up_a_sound_database_and_uploads_only_kept_churn() {
    let tmp = tempdir("exclude-tables");
    let db = tmp.join("live.db");
    let source = make_exclusion_db(&db);
    let st = staging(&[0x78; 32], &tmp.join("stage"));
    let mut ids = seq_ids();

    let first = st
        .capture_page_db_excluding("db", &db, &mut ids, None, None, &excluded_tables())
        .unwrap();
    // The restored image is checked first: integrity_check is the oracle
    // that does not depend on what the capture says it did.
    let restored = tmp.join("first.db");
    crate::restore::restore_page_db(&StagedPageSource(&st), &first.map_tip, &restored).unwrap();
    assert_masked_restore(&restored, &state_rows(&source));
    let exclusion = first.exclusion.clone().expect("exclusion status");
    assert_eq!(exclusion.tables, EXCLUDED);
    let mut trees = exclusion.trees.clone();
    trees.sort();
    assert_eq!(trees, ["log", "log_at", "log_msg", "seen", "seen_n"]);
    assert!(exclusion.warnings.is_empty(), "{:?}", exclusion.warnings);
    assert!(exclusion.tree_pages > 300, "{exclusion:?}");
    // Every freed tree page is a zero leaf except the few that became
    // freelist trunks; the five roots stay as empty leaves.
    assert!(
        first.status.zeroed_pages as u64 + 5 + exclusion.trunks >= exclusion.tree_pages,
        "zeroed {} {exclusion:?}",
        first.status.zeroed_pages
    );

    let head = materialize_page_map(&first.map_tip, &|obj| fetch_staged_map(&st, obj)).unwrap();
    let pages_before = dbpage_pages(&source);

    // Heavy churn inside the excluded tables, a new index on one of
    // them, and two small updates to the kept table.
    source
        .execute_batch(
            "UPDATE log SET msg = msg || ' (rewritten)' WHERE id % 2 = 0;
             INSERT INTO log(state_id, at, msg)
               SELECT id % 300, id, 'more log ' || id FROM log WHERE id < 3000;
             DELETE FROM seen WHERE n % 3 = 0;
             CREATE INDEX log_state ON log(state_id);
             UPDATE state SET body = x'0102' WHERE id IN (7, 151);",
        )
        .unwrap();
    let pages_after = dbpage_pages(&source);
    let changed = |pages: &BTreeSet<u32>| {
        pages
            .iter()
            .filter(|&&page| {
                pages_before.get(page as usize - 1) != pages_after.get(page as usize - 1)
            })
            .count()
    };
    let all_pages: BTreeSet<u32> = (1..=pages_after.len() as u32).collect();
    let raw_changed = changed(&all_pages);
    // Kept pages are read after the churn: a page that left a kept tree
    // is free now and backed up as zeros, which the head already holds.
    let excluded_after: Vec<String> = exclusion
        .trees
        .iter()
        .cloned()
        .chain(["log_state".to_string()])
        .collect();
    let kept_changed = changed(&kept_btree_pages(&source, &excluded_after));
    assert!(
        raw_changed > 200,
        "the churn must rewrite many pages for the comparison to mean anything: {raw_changed}"
    );

    let second = st
        .capture_page_db_excluding("db", &db, &mut ids, Some(&head), None, &excluded_tables())
        .unwrap();
    let mut trees = second.exclusion.clone().unwrap().trees;
    trees.sort();
    assert_eq!(
        trees,
        ["log", "log_at", "log_msg", "log_state", "seen", "seen_n"],
        "an index added to an excluded table is emptied without any declaration"
    );
    assert!(!second.status.is_base);
    assert_eq!(second.status.repacked_slabs, 0);
    let map = materialize_page_map(&second.map_tip, &|obj| fetch_staged_map(&st, obj)).unwrap();
    let new_slabs: HashSet<_> = second.slabs_sealed.iter().map(|s| s.object_id).collect();
    let sealed_pages = map
        .rows
        .values()
        .filter(|row| {
            row.slab
                .as_ref()
                .is_some_and(|slab| new_slabs.contains(&slab.object_id))
        })
        .count();
    // The kept churn, plus page 1 and the freelist trunks whose buckets
    // gained or lost free pages.
    eprintln!(
        "exclusion churn: sealed {sealed_pages} pages, kept changed {kept_changed}, raw \
         changed {raw_changed}"
    );
    assert!(
        sealed_pages <= kept_changed + 6,
        "the second capture sealed {sealed_pages} pages for {kept_changed} changed kept pages \
         ({raw_changed} pages changed in the raw file)"
    );
    let restored = tmp.join("second.db");
    crate::restore::restore_page_db(&StagedPageSource(&st), &second.map_tip, &restored).unwrap();
    assert_masked_restore(&restored, &state_rows(&source));
    drop(source);
    fs::remove_dir_all(tmp).unwrap();
}

/// A snapshot whose exclude_tables cannot be masked stages nothing and
/// names the refusal, rather than backing the excluded rows up.
#[test]
fn a_refused_exclusion_stages_nothing_and_names_the_refusal() {
    let tmp = tempdir("exclude-refused");
    let db = tmp.join("live.db");
    let source = make_exclusion_db(&db);
    // A kept table pointing into an excluded one would restore holding
    // references to rows that are gone.
    source
        .execute_batch(
            "CREATE TABLE pinned(id INTEGER PRIMARY KEY, log_id INTEGER REFERENCES log(id));",
        )
        .unwrap();
    let st = staging(&[0x79; 32], &tmp.join("stage"));
    let refused = st
        .capture_page_db_excluding("db", &db, &mut seq_ids(), None, None, &excluded_tables())
        .expect_err("a foreign key into an excluded table is refused");
    match refused {
        DbCaptureError::ExclusionRefused { tables, refusal } => {
            assert_eq!(tables, EXCLUDED);
            assert_eq!(
                refusal,
                crate::page_exclude::ExcludeRefusal::ForeignKeyIntoExcluded {
                    child: "pinned".into(),
                    parent: "log".into(),
                }
            );
        }
        other => panic!("expected an exclusion refusal, got {other:?}"),
    }
    let staged = fs::read_dir(tmp.join("stage"))
        .map(|entries| entries.count())
        .unwrap_or(0);
    assert_eq!(staged, 0, "a refused capture stages nothing");
    drop(source);
    fs::remove_dir_all(tmp).unwrap();
}

include!("dedup.rs");
include!("slab_target.rs");

mod closed;
mod damaged;
mod escalation;
mod leaf_packing;
mod map_shape;

/// The copy of a database is read from the module and written by engram in one
/// SQLite call. A full disk must not look like a damaged database.
#[test]
fn a_failed_write_of_the_private_copy_is_told_apart_from_a_bad_source() {
    use rusqlite::ffi;
    let failed = |code| copy_failed(&rusqlite::Error::SqliteFailure(ffi::Error::new(code), None));
    for ours in [
        ffi::SQLITE_FULL,
        ffi::SQLITE_IOERR_WRITE,
        ffi::SQLITE_IOERR_FSYNC,
        ffi::SQLITE_IOERR_TRUNCATE,
        ffi::SQLITE_NOMEM,
    ] {
        assert!(failed(ours), "{ours}");
    }
    for source in [
        ffi::SQLITE_CORRUPT,
        ffi::SQLITE_NOTADB,
        ffi::SQLITE_IOERR_READ,
        ffi::SQLITE_BUSY,
    ] {
        assert!(!failed(source), "{source}");
    }
}
