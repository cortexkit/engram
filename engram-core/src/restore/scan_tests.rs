use super::{tests::*, *};
use crate::{
    capture_db::{
        PageMap, PageMapHeader, PageMapKind, PageMapRow, SlabRef, PAGE_MAP_FORMAT_VERSION,
    },
    commit::{DataRef, Item, ItemKind, ObjRef},
};
use std::{cell::RefCell, sync::Arc};

thread_local! {
    static READS: RefCell<Option<BTreeMap<PathBuf, usize>>> = const { RefCell::new(None) };
}

pub(super) fn record(path: &Path, bytes: usize) {
    READS.with_borrow_mut(|reads| {
        if let Some(reads) = reads {
            *reads.entry(path.to_owned()).or_default() += bytes;
        }
    });
}

fn reference(bytes: &[u8], id: u8) -> ObjRef {
    ObjRef {
        object_id: [id; 16],
        digest: *blake3::hash(bytes).as_bytes(),
        raw_len: bytes.len() as u64,
        encoding_id: 0,
        key_epoch: 0,
        wire_len: 0,
        wire_b3: [0; 32],
    }
}

#[test]
fn eleven_page_db_entries_only_reread_prepared_bytes_twice() {
    let work = tempdir("page-db-read-count");
    let original = work.join("fixture.db");
    let db = rusqlite::Connection::open(&original).unwrap();
    db.execute_batch(
        "PRAGMA page_size=4096; CREATE TABLE t(value TEXT); INSERT INTO t VALUES ('ordinary row');",
    )
    .unwrap();
    drop(db);
    let bytes = fs::read(original).unwrap();
    let (pages, tail) = bytes.as_chunks::<4096>();
    assert!(
        tail.is_empty(),
        "the fixture contains complete SQLite pages"
    );
    let slab = Arc::new(SlabRef::from(reference(&bytes, 1)));
    let mut objects = std::collections::HashMap::from([(slab.object_id, bytes.clone())]);
    let entries: Vec<_> = (0..11)
        .map(|i| {
            let id = format!("fixture/db{i}");
            let map = PageMap {
                header: PageMapHeader {
                    format_version: PAGE_MAP_FORMAT_VERSION,
                    kind: PageMapKind::Base,
                    entry_id: id.clone(),
                    page_bytes: 4096,
                    page_count: (bytes.len() / 4096) as u32,
                    seq: 0,
                    prev: None,
                    chunks: Vec::new(),
                    slabs: vec![slab.as_ref().clone()],
                },
                rows: pages
                    .iter()
                    .enumerate()
                    .map(|(i, page)| PageMapRow {
                        page_index: i as u32,
                        page_digest: *blake3::hash(page).as_bytes(),
                        slab: Some(slab.clone()),
                        offset: i as u16,
                    })
                    .collect(),
            }
            .encode()
            .unwrap();
            let tip = reference(&map, i + 2);
            objects.insert(tip.object_id, map);
            entry(
                &id,
                vec![Item {
                    path: "data.db".into(),
                    kind: ItemKind::Db,
                    mode: 0o600,
                    raw_len: bytes.len() as u64,
                    digest: tip.digest,
                    data: vec![DataRef::Whole { obj: tip }],
                    symlink_target: String::new(),
                }],
            )
        })
        .collect();
    let run = RestoreRun {
        work_dir: work.join("scratch"),
        targets: entries
            .iter()
            .map(|entry| {
                (
                    entry.entry_id.clone(),
                    work.join("live").join(&entry.entry_id),
                )
            })
            .collect(),
        scratch_dirs: BTreeMap::new(),
        source: &MemSource(objects),
        retain_backup_dir: None,
        unconsented_backup_dir: None,
    };
    let mut journal = MemJournal::default();
    READS.with_borrow_mut(|reads| *reads = Some(BTreeMap::new()));
    run.prepare(&entries, &mut journal).unwrap();
    let mut plan = Vec::new();
    for entry in &entries {
        plan.extend(
            run.plan_prepared_entry(
                &entry.entry_id,
                &journal.preparation(&entry.entry_id).unwrap(),
            )
            .unwrap(),
        );
    }
    for entry in &entries {
        run.install_entry_with_cleanup_handoff(
            &entry.entry_id,
            &plan,
            &mut journal,
            || {},
            &|_| Ok(()),
        )
        .unwrap();
    }
    let reads = READS.with_borrow_mut(|reads| reads.take().unwrap());
    assert_eq!(reads.len(), 11, "one counted prepared path per database");
    for (path, read_bytes) in reads {
        assert_eq!(
            read_bytes,
            bytes.len() * 2,
            "assembled-file reread plus one check for {path:?}"
        );
    }
    crate::restore_fs::remove(&work).unwrap();
}
