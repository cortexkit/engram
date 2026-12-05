//! Filetree packing (`FILETREE_PACKING.md`): small files of a filetree entry
//! are packed into Slab objects and published as one slice each. These tests
//! capture real trees, publish them through `build_publication`, and restore
//! the manifest through the same restore code a device runs.

#![cfg(feature = "capture-db")]

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime};

use ed25519_dalek::SigningKey;
use engram_core::catalog::{plan, CapturePlan};
use engram_core::commit::{CommitHeader, CommitRef, DataRef, Entry, ItemKind, ObjRef};
use engram_core::dedup::DedupMap;
use engram_core::envelope::{open, Encoding, ObjectContext, ObjectType};
use engram_core::filetree_pack::{pack_bound, PACK_MEMBER_MAX, PACK_TARGET};
use engram_core::publish::build_publication;
use engram_core::restore::{
    materialize_selected, plan_entry_verification, verify_object, ChunkSource, RestoreError,
};
use engram_core::staging::{
    BudgetedHeadMaps, CaptureHoldContext, CapturePass, CaptureRoots, CaptureSkipCause, Journal,
    NoCaptureHold, NoPublishedHead, PageDbClosureBudget, StageError, StagedItem, Staging,
};

const BMK: [u8; 32] = [0x5A; 32];
const KIB: usize = 1024;
const DAY: Duration = Duration::from_secs(86_400);

fn tempdir(label: &str) -> PathBuf {
    static COUNTER: AtomicU64 = AtomicU64::new(1);
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir =
        std::env::temp_dir().join(format!("filetree-pack-{label}-{n}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Object ids unique across every capture of the test process.
fn mint() -> [u8; 16] {
    static NEXT: AtomicU64 = AtomicU64::new(1);
    let mut id = [0xF7; 16];
    id[..8].copy_from_slice(&NEXT.fetch_add(1, Ordering::Relaxed).to_le_bytes());
    id
}

fn staging(dir: &Path) -> Staging<'static> {
    Staging {
        bmk: &BMK,
        chunker_bmk_epoch0: &BMK,
        account_id: [3; 16],
        keyset_id: [4; 16],
        key_epoch: 1,
        dir: dir.to_path_buf(),
    }
}

fn bytes(len: usize, seed: u64) -> Vec<u8> {
    let mut state = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1;
    (0..len)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state as u8
        })
        .collect()
}

fn write(path: &Path, content: &[u8], age: Duration) {
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, content).unwrap();
    let file = fs::File::options().write(true).open(path).unwrap();
    file.set_modified(SystemTime::now() - age).unwrap();
}

fn filetree_plan(entries: &[(&str, &str)]) -> CapturePlan {
    let entries = entries
        .iter()
        .map(|(id, path)| {
            format!(
                r#"{{"entry_id":"{id}","class":"portable","mechanism":"filetree","path":"{path}"}}"#
            )
        })
        .collect::<Vec<_>>()
        .join(",");
    plan(&format!(
        r#"{{"schema_version":1,"module_id":"m","entries":[{entries}]}}"#
    ))
    .unwrap()
}

#[test]
fn portable_filetree_prunes_and_reports_all_declared_nonportable_children() {
    let device = Device::new("pruned-children");
    let omitted = [
        ("private/secret", b"unique excluded bytes".as_slice()),
        (
            "machine-state/token",
            b"unique device-local bytes".as_slice(),
        ),
        ("generated-index", b"unique rebuild bytes".as_slice()),
    ];
    for (path, bytes) in omitted {
        write(&device.tree().join(path), bytes, Duration::ZERO);
    }
    write(&device.tree().join("keep"), b"kept bytes", Duration::ZERO);
    let plan = plan(
        r#"{"schema_version":1,"module_id":"m","entries":[
          {"entry_id":"m/tree","class":"portable","mechanism":"filetree","path":"src"},
          {"entry_id":"m/private","class":"excluded","path":"src/private","reason":"not for backups"},
          {"entry_id":"m/local","class":"device-local","path":"src/machine-state"},
          {"entry_id":"m/index","class":"rebuild","path":"src/generated-index"}
        ]}"#,
    )
    .unwrap();
    let journal = device.capture(&plan, None);
    let items = &journal.entries["m/tree"];
    let stage = staging(&device.source.dirs.borrow()[0]);
    let mut sealed = Vec::new();
    for reference in engram_core::staging::entry_closure(items) {
        sealed.extend(stage.read_chunk(reference).unwrap());
    }
    for (path, bytes) in omitted {
        let digest = blake3::hash(bytes);
        assert!(
            items.iter().all(|item| item.digest != *digest.as_bytes()),
            "captured a digest for {path}"
        );
        assert!(
            !sealed.windows(bytes.len()).any(|window| window == bytes),
            "sealed non-portable bytes from {path}"
        );
    }
    assert_eq!(items.len(), 1);
    assert_eq!(items[0].path, "keep");
    assert_eq!(sealed, b"kept bytes");
    let skips = &journal.skip_reports["m/tree"];
    for path in ["private", "machine-state", "generated-index"] {
        assert!(skips.iter().any(|(cause, reason)| {
            *cause == CaptureSkipCause::NonPortablePathPruned && reason.contains(path)
        }));
    }
}

#[test]
fn portable_filetree_prunes_a_folded_nonportable_path() {
    let device = Device::new("pruned-folded-child");
    write(
        &device.tree().join("Private/marker"),
        b"not portable",
        Duration::ZERO,
    );
    write(&device.tree().join("keep"), b"keep", Duration::ZERO);
    let plan = plan(
        r#"{"schema_version":1,"module_id":"m","entries":[
          {"entry_id":"m/tree","class":"portable","mechanism":"filetree","path":"src"},
          {"entry_id":"m/private","class":"excluded","path":"src/private","reason":"not for backups"}
        ]}"#,
    )
    .unwrap();
    let journal = device.capture(&plan, None);
    let paths = journal.entries["m/tree"]
        .iter()
        .map(|item| item.path.as_str())
        .collect::<Vec<_>>();
    assert_eq!(paths, ["keep"]);
    assert!(journal.skip_reports["m/tree"]
        .iter()
        .any(|(cause, reason)| {
            *cause == CaptureSkipCause::NonPortablePathPruned && reason.contains("Private")
        }));
}

/// Reads sealed objects from every staging directory a test wrote, counting
/// fetches per object.
#[derive(Default)]
struct Source {
    dirs: RefCell<Vec<PathBuf>>,
    fetches: RefCell<BTreeMap<[u8; 16], usize>>,
}

impl ChunkSource for Source {
    fn fetch(&self, object: &ObjRef, object_type: ObjectType) -> Result<Vec<u8>, RestoreError> {
        *self
            .fetches
            .borrow_mut()
            .entry(object.object_id)
            .or_default() += 1;
        let wire = self
            .dirs
            .borrow()
            .iter()
            .find_map(|dir| fs::read(dir.join(hex(&object.object_id))).ok())
            .ok_or(RestoreError::ObjectCorrupt(object.object_id))?;
        let context = ObjectContext {
            account_id: [3; 16],
            keyset_id: [4; 16],
            object_id: object.object_id,
            object_type,
            key_epoch: object.key_epoch,
            encoding: Encoding::from_u8(object.encoding_id)
                .ok_or(RestoreError::ObjectCorrupt(object.object_id))?,
        };
        open(&BMK, &context, &wire).map_err(|_| RestoreError::ObjectCorrupt(object.object_id))
    }
}

/// One device: a source tree, the staging directory of every generation, and
/// the object store restore reads from.
struct Device {
    root: PathBuf,
    source: Source,
}

impl Device {
    fn new(label: &str) -> Self {
        Self {
            root: tempdir(label),
            source: Source::default(),
        }
    }

    fn tree(&self) -> PathBuf {
        self.root.join("src")
    }

    fn next_stage(&self) -> PathBuf {
        let dir = self
            .root
            .join(format!("stage-{}", self.source.dirs.borrow().len()));
        fs::create_dir_all(&dir).unwrap();
        self.source.dirs.borrow_mut().push(dir.clone());
        dir
    }

    fn capture(&self, plan: &CapturePlan, head: Option<&DedupMap>) -> Journal {
        self.try_capture(plan, head, None).unwrap()
    }

    /// Capture with an optional generation limit, run the way the module runs
    /// a fleet: filetree pack reserves checked up front, then each filetree
    /// entry under its share.
    fn try_capture(
        &self,
        plan: &CapturePlan,
        head: Option<&DedupMap>,
        limit: Option<u64>,
    ) -> Result<Journal, StageError> {
        let stage = self.next_stage();
        let roots = CaptureRoots::data(&self.root);
        let Some(limit) = limit else {
            return staging(&stage).capture_filetrees_uncommitted(plan, roots, &mut mint, head);
        };
        let reserves = roots.filetree_pack_reserves(plan)?;
        let budget = PageDbClosureBudget::new(limit, &BTreeMap::new(), reserves)?;
        let mut no_head = NoPublishedHead;
        let mut budgeted = BudgetedHeadMaps::new(&mut no_head, budget);
        staging(&stage).capture_pass_uncommitted(
            plan,
            roots,
            &mut mint,
            head,
            CaptureHoldContext {
                hold: &mut NoCaptureHold,
                capture_id: "",
            },
            &mut budgeted,
            CapturePass::FiletreeOnly,
        )
    }
}

/// Publish a journal as the module does and return the manifest entries.
fn publish(journal: &Journal, head: &DedupMap) -> Vec<Entry> {
    // Indirect page-map/slab support uploads too; the length inventory must
    // describe the full closure, not just the manifest's direct references.
    let wire: Vec<([u8; 16], u64)> = journal
        .entries
        .values()
        .flatten()
        .flat_map(|item| item.chunks.iter().chain(&item.closure_only))
        .map(|reference| (reference.object_id, reference.wire_len.unwrap()))
        .collect::<BTreeMap<_, _>>()
        .into_iter()
        .collect();
    let header = CommitHeader {
        fmt_features: 0,
        writer_device_id: [0xD1; 16],
        writer_device_seq: 1,
        control_head: [0xC0; 32],
        parents: vec![],
        key_epoch: 1,
        entries_hash: [0; 32],
        state_root: [0; 32],
        checkpoint: true,
        checkpoint_anchors: vec![],
        header_archives: vec![],
    };
    let (_commit, split, _intent) = build_publication(
        journal,
        head,
        &wire,
        mint(),
        header,
        &SigningKey::from_bytes(&[7; 32]),
        1,
        1,
        CommitRef {
            object_id: [0; 16],
            commit_hash: [0; 32],
            key_epoch: 0,
            encoding_id: 1,
        },
    )
    .unwrap();
    split.entries
}

/// The dedup map a capture after `entries` was published starts from.
fn head_map(entries: &[Entry]) -> DedupMap {
    let mut map = DedupMap::default();
    map.warm_from_entries(entries);
    map.warm_filetree_members(entries);
    map
}

/// Restore one entry and compare every file with `expected`.
fn assert_restores(
    device: &Device,
    entries: &[Entry],
    entry_id: &str,
    expected: &BTreeMap<String, Vec<u8>>,
) {
    let entry = entries
        .iter()
        .find(|entry| entry.entry_id == entry_id)
        .unwrap_or_else(|| panic!("{entry_id} is not in the manifest"));
    assert!(entry.items.iter().all(|item| !item.path.contains('\\')));
    assert!(expected.keys().all(|path| !path.contains('\\')));
    let dest = tempdir("restored");
    let restored = materialize_selected(std::slice::from_ref(entry), None, &device.source, &dest)
        .unwrap_or_else(|error| panic!("restore of {entry_id} failed: {error:?}"));
    assert_eq!(
        restored,
        expected.keys().cloned().collect::<Vec<_>>(),
        "{entry_id}: restored paths"
    );
    for (path, content) in expected {
        let restored_path = path
            .split('/')
            .fold(dest.clone(), |parent, component| parent.join(component));
        assert!(
            fs::read(restored_path).unwrap() == *content,
            "{entry_id}: {path} is not byte-exact"
        );
    }
}

/// Every file of a tree, by its path relative to the tree root.
fn tree_contents(root: &Path) -> BTreeMap<String, Vec<u8>> {
    let mut out = BTreeMap::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        for entry in fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                stack.push(path);
            } else {
                // The expected keys are protocol spellings, independent of the
                // production encoder and the host's native path separators.
                let rel = path
                    .strip_prefix(root)
                    .unwrap()
                    .components()
                    .map(|component| component.as_os_str().to_str().unwrap())
                    .collect::<Vec<_>>()
                    .join("/");
                out.insert(rel, fs::read(&path).unwrap());
            }
        }
    }
    out
}

fn pack_of(item: &StagedItem) -> Option<[u8; 16]> {
    match item.chunks.as_slice() {
        [reference] if reference.slice.is_some() => {
            assert_eq!(reference.object_type, ObjectType::Slab);
            Some(reference.object_id)
        }
        _ => None,
    }
}

fn packs(items: &[StagedItem]) -> BTreeSet<[u8; 16]> {
    items.iter().filter_map(pack_of).collect()
}

fn distinct_objects(items: &[StagedItem]) -> u64 {
    items
        .iter()
        .flat_map(|item| &item.chunks)
        .map(|reference| reference.object_id)
        .collect::<BTreeSet<_>>()
        .len() as u64
}

/// A tree with empty, small, medium and large files, half of them modified
/// within the last day.
fn mixed_tree(device: &Device) -> BTreeMap<String, Vec<u8>> {
    let tree = device.tree();
    let sizes = [
        0usize,
        1,
        700,
        40 * KIB,
        200 * KIB,
        300 * KIB,
        700 * KIB,
        PACK_MEMBER_MAX as usize,
        PACK_MEMBER_MAX as usize + 1,
        2 * 1024 * KIB + 123,
    ];
    for (index, size) in sizes.iter().enumerate() {
        for (class, age) in [("cold", 3 * DAY), ("hot", Duration::from_secs(60))] {
            let seed = index as u64 * 2 + u64::from(class == "hot");
            write(
                &tree.join(format!("{class}/f{index:02}.bin")),
                &bytes(*size, seed),
                age,
            );
        }
    }
    tree_contents(&tree)
}

#[test]
fn a_mixed_tree_packs_by_class_publishes_and_restores_byte_exact() {
    let device = Device::new("mixed");
    let expected = mixed_tree(&device);
    let plan = filetree_plan(&[("m/tree", "src")]);
    let journal = device.capture(&plan, None);
    let items = &journal.entries["m/tree"];
    let status = journal.filetree["m/tree"];

    // Every file of 1 byte to PACK_MEMBER_MAX is one slice of a pack, the
    // two larger ones are chunked, and empty files name no data.
    for item in items {
        let size = expected[&item.path].len() as u64;
        match size {
            0 => assert!(item.chunks.is_empty(), "{}", item.path),
            1..=PACK_MEMBER_MAX => {
                let reference = &item.chunks[0];
                assert!(pack_of(item).is_some(), "{} must be packed", item.path);
                assert_eq!(reference.slice.unwrap().len, size, "{}", item.path);
            }
            _ => assert!(
                item.chunks.iter().all(|reference| reference.slice.is_none()
                    && reference.object_type == ObjectType::Chunk),
                "{} must be chunked",
                item.path
            ),
        }
    }
    // Hot and cold files never share a pack.
    for pack in packs(items) {
        let classes: BTreeSet<&str> = items
            .iter()
            .filter(|item| pack_of(item) == Some(pack))
            .map(|item| item.path.split('/').next().unwrap())
            .collect();
        assert_eq!(classes.len(), 1, "a pack mixes classes: {classes:?}");
    }
    // The pack count is within C, summed per class, and the closure is the
    // packs plus the large files' chunks.
    let small = |class: &str| -> u64 {
        expected
            .iter()
            .filter(|(path, content)| {
                path.starts_with(class) && (1..=PACK_MEMBER_MAX).contains(&(content.len() as u64))
            })
            .map(|(_, content)| content.len() as u64)
            .sum()
    };
    let bound = pack_bound([small("cold"), small("hot")]);
    assert_eq!(status.pack_bound, bound);
    assert!(packs(items).len() as u64 <= bound);
    assert_eq!(status.packs_written, packs(items).len());
    assert_eq!(status.closure_objects, distinct_objects(items));
    assert_eq!(status.large_files, 4);

    let entries = publish(&journal, &DedupMap::default());
    let manifest_items = &entries[0].items;
    assert!(
        manifest_items.iter().any(|item| item.kind == ItemKind::File
            && matches!(item.data.as_slice(), [DataRef::Slice { .. }])),
        "a pack member publishes as a slice"
    );
    assert_restores(&device, &entries, "m/tree", &expected);
}

/// A filetree the size distribution of broca's session-WAL tree (measured
/// 2026-09-30: 15,655 files, 634 empty, 8,000 up to 64 KiB, 4,460 of 64 to
/// 256 KiB, 2,509 of 256 KiB to 1 MiB, 52 larger), scaled down by 50.
#[test]
fn a_broca_shaped_tree_costs_a_fraction_of_its_old_closure() {
    let device = Device::new("broca");
    let tree = device.tree();
    let bands: [(usize, usize, usize); 5] = [
        (13, 0, 0),
        (160, 1, 64 * KIB),
        (89, 64 * KIB, 256 * KIB),
        (50, 256 * KIB, 1024 * KIB),
        (1, 1024 * KIB + 1, 3 * 1024 * KIB),
    ];
    let mut n = 0u64;
    for (count, low, high) in bands {
        for index in 0..count {
            n += 1;
            let size = if high == low {
                low
            } else {
                low + (n as usize * 7919) % (high - low)
            };
            // About a quarter of the tree was modified in the last day.
            let age = if index % 4 == 0 {
                Duration::from_secs(3_600)
            } else {
                3 * DAY
            };
            write(&tree.join(format!("s{n:05}.wal")), &bytes(size, n), age);
        }
    }
    let expected = tree_contents(&tree);

    // Before packing, every non-empty file was chunked on its own.
    let gear = engram_core::chunker::Gear::derive(&BMK);
    let before: usize = expected
        .values()
        .map(|content| {
            let mut stream = gear.stream();
            let mut pieces = stream.feed(content).len();
            pieces += stream.finish().len();
            pieces
        })
        .sum();

    let plan = filetree_plan(&[("m/wal", "src")]);
    let journal = device.capture(&plan, None);
    let status = journal.filetree["m/wal"];
    let after = status.closure_objects;
    eprintln!(
        "broca-shaped tree ({} files): closure objects before packing {before}, after {after} \
         ({} packs, bound C = {}, {} large-file chunks)",
        expected.len(),
        status.packs_written,
        status.pack_bound,
        after - status.packs_written as u64
    );
    assert!(status.packs_written as u64 <= status.pack_bound);
    assert!(after * 5 < before as u64, "{after} of {before}");
    let entries = publish(&journal, &DedupMap::default());
    assert_restores(&device, &entries, "m/wal", &expected);
}

#[test]
fn a_page_db_and_a_packed_filetree_publish_together_and_both_restore() {
    let device = Device::new("with-page-db");
    let expected = mixed_tree(&device);
    let db = device.root.join("state.db");
    // Held open for the whole test: closing the last connection checkpoints
    // and removes the WAL, which page-db capture refuses to read without.
    let conn = rusqlite::Connection::open(&db).unwrap();
    conn.execute_batch(
        "PRAGMA journal_mode=WAL; CREATE TABLE t(id INTEGER PRIMARY KEY, body BLOB);",
    )
    .unwrap();
    for id in 0..400i64 {
        conn.execute(
            "INSERT INTO t VALUES (?1, ?2)",
            rusqlite::params![id, bytes(700, id as u64)],
        )
        .unwrap();
    }
    let plan = plan(
        r#"{"schema_version":1,"module_id":"m","entries":[
            {"entry_id":"m/tree","class":"portable","mechanism":"filetree","path":"src"},
            {"entry_id":"m/db","class":"portable","mechanism":"page-db","path":"state.db","writer_interaction":"read-transaction-live"}
        ]}"#,
    )
    .unwrap();
    // The head's own page-db and filetree objects are in the dedup map, as
    // they are after a publish: the new page-map tip and the packs must not be
    // substituted by digest, and the manifest must match the closure.
    let first = device.capture(&plan, None);
    let first_entries = publish(&first, &DedupMap::default());
    let head = head_map(&first_entries);
    let journal = device.capture(&plan, Some(&head));
    let entries = publish(&journal, &head);
    assert_restores(&device, &entries, "m/tree", &expected);
    let db_entry = entries
        .iter()
        .find(|entry| entry.entry_id == "m/db")
        .unwrap();
    let dest = tempdir("restored-db");
    materialize_selected(std::slice::from_ref(db_entry), None, &device.source, &dest)
        .expect("the page-db entry restores beside the packed filetree");
    drop(conn);
}

#[test]
fn one_full_small_file_fits_one_pack_slot() {
    let device = Device::new("exact-pack-target");
    fs::create_dir_all(device.tree()).unwrap();
    fs::write(device.tree().join("only"), vec![3; PACK_TARGET as usize]).unwrap();
    let plan = filetree_plan(&[("m/tree", "src")]);
    let capture = device.try_capture(&plan, None, Some(1)).unwrap();
    assert_eq!(capture.filetree["m/tree"].packs_written, 1);
}

#[test]
fn path_ordered_threshold_crossings_fit_two_pack_slots() {
    let device = Device::new("exact-pack-crossings");
    fs::create_dir_all(device.tree()).unwrap();
    for (name, byte) in [("a", 1), ("b", 2), ("c", 3), ("d", 4)] {
        fs::write(device.tree().join(name), vec![byte; 600 * 1024]).unwrap();
    }
    let plan = filetree_plan(&[("m/tree", "src")]);
    let capture = device.try_capture(&plan, None, Some(2)).unwrap();
    assert_eq!(capture.filetree["m/tree"].packs_written, 2);
}

#[test]
fn a_full_new_pack_fits_beside_one_reused_pack_without_repacking() {
    let device = Device::new("exact-pack-with-reuse");
    fs::create_dir_all(device.tree()).unwrap();
    fs::write(device.tree().join("z-kept"), vec![7; 10 * 1024]).unwrap();
    let plan = filetree_plan(&[("m/tree", "src")]);
    let mut head = DedupMap::default();
    let first = device.capture(&plan, None);
    head.warm_filetree_members(&publish(&first, &head));
    fs::write(device.tree().join("a-new"), vec![9; PACK_TARGET as usize]).unwrap();
    let capture = device.try_capture(&plan, Some(&head), Some(2)).unwrap();
    let status = &capture.filetree["m/tree"];
    assert_eq!(status.packs_reused, 1);
    assert_eq!(status.packs_written, 1);
    assert_eq!(status.repacked_packs, 0);
}

#[test]
fn a_second_capture_reuses_unchanged_members_and_packs_changed_files_hot() {
    let device = Device::new("second");
    let tree = device.tree();
    for index in 0..40u64 {
        write(
            &tree.join(format!("f{index:02}")),
            &bytes(60 * KIB, index),
            3 * DAY,
        );
    }
    let plan = filetree_plan(&[("m/tree", "src")]);
    let first = device.capture(&plan, None);
    let first_entries = publish(&first, &DedupMap::default());
    let before: BTreeMap<String, (Option<[u8; 16]>, u64)> = first.entries["m/tree"]
        .iter()
        .map(|item| {
            (
                item.path.clone(),
                (pack_of(item), item.chunks[0].slice.unwrap().offset),
            )
        })
        .collect();

    // Change three files and add one; the rest are untouched.
    let changed = ["f03", "f17", "f31", "new"];
    for (seed, name) in changed.iter().enumerate() {
        write(
            &tree.join(name),
            &bytes(50 * KIB, 1_000 + seed as u64),
            Duration::from_secs(60),
        );
    }
    let head = head_map(&first_entries);
    let second = device.capture(&plan, Some(&head));
    let items = &second.entries["m/tree"];
    let status = second.filetree["m/tree"];
    assert_eq!(status.members_reused, 37);
    assert_eq!(status.members_packed, 4);
    assert_eq!(status.repacked_packs, 0);
    let mut new_packs = BTreeSet::new();
    for item in items {
        let reference = &item.chunks[0];
        if changed.contains(&item.path.as_str()) {
            assert!(reference.staged_locally, "{} must be sealed", item.path);
            new_packs.insert(reference.object_id);
        } else {
            assert!(!reference.staged_locally, "{} must be reused", item.path);
            assert_eq!(
                (pack_of(item), reference.slice.unwrap().offset),
                before[&item.path],
                "{} keeps its head range",
                item.path
            );
        }
    }
    // The changed files are hot and share one new pack, with nothing else.
    assert_eq!(new_packs.len(), 1);
    for item in items {
        if new_packs.contains(&pack_of(item).unwrap()) {
            assert!(changed.contains(&item.path.as_str()), "{}", item.path);
        }
    }
    let entries = publish(&second, &head);
    assert_restores(&device, &entries, "m/tree", &tree_contents(&tree));
}

/// A generation captured before packing names each small file as a whole
/// Chunk, and the dedup map holds those whole rows. Small files ignore them,
/// so the first capture after the change packs every one of them.
#[test]
fn small_files_ignore_whole_rows_so_the_first_capture_packs_everything() {
    let device = Device::new("whole-rows");
    let tree = device.tree();
    let mut head = DedupMap::default();
    for index in 0..5u64 {
        let content = bytes(20 * KIB, index);
        write(&tree.join(format!("f{index}")), &content, 3 * DAY);
        head.insert(
            *blake3::hash(&content).as_bytes(),
            engram_core::dedup::MapRow {
                object_id: [0xA0 + index as u8; 16],
                encoding_id: Encoding::Zstd as u8,
                key_epoch: 1,
                raw_len: content.len() as u64,
                slice: None,
                wire_len: Some(1_000),
                wire_b3: Some([1; 32]),
            },
        );
    }
    let plan = filetree_plan(&[("m/tree", "src")]);
    let journal = device.capture(&plan, Some(&head));
    let items = &journal.entries["m/tree"];
    assert_eq!(packs(items).len(), 1);
    assert!(items
        .iter()
        .all(|item| pack_of(item).is_some() && item.chunks[0].staged_locally));
    assert_restores(
        &device,
        &publish(&journal, &head),
        "m/tree",
        &tree_contents(&tree),
    );
}

#[test]
fn a_byte_identical_file_in_another_entry_is_not_bound_to_this_entrys_pack() {
    let device = Device::new("scope");
    let tree = device.tree();
    let shared = bytes(10 * KIB, 77);
    write(&tree.join("a/shared"), &shared, 3 * DAY);
    write(&tree.join("a/other"), &bytes(10 * KIB, 78), 3 * DAY);
    write(&tree.join("b/own"), &bytes(10 * KIB, 79), 3 * DAY);
    let plan = filetree_plan(&[("m/a", "src/a"), ("m/b", "src/b")]);
    let first = device.capture(&plan, None);
    let head = head_map(&publish(&first, &DedupMap::default()));
    let a_pack = pack_of(&first.entries["m/a"][1]).unwrap();

    // Entry b gains a file byte-identical to one of a's members.
    write(&tree.join("b/copy"), &shared, 3 * DAY);
    let second = device.capture(&plan, Some(&head));
    let copy = second.entries["m/b"]
        .iter()
        .find(|item| item.path == "copy")
        .unwrap();
    assert_ne!(pack_of(copy), Some(a_pack), "b must not name a's pack");
    assert!(copy.chunks[0].staged_locally, "b packs its own copy");
    assert_eq!(second.filetree["m/b"].members_reused, 1);
    assert_eq!(second.filetree["m/a"].members_reused, 2);
}

/// Twelve 300 KiB files fill three packs of four. Deleting three of each
/// pack's four leaves three packs with 300 KiB live each: under half a pack,
/// and more than 2C (C = 1).
fn sparse_head(device: &Device, plan: &CapturePlan) -> (Journal, DedupMap) {
    let tree = device.tree();
    for index in 0..12u64 {
        write(
            &tree.join(format!("f{index:02}")),
            &bytes(300 * KIB, index),
            3 * DAY,
        );
    }
    let first = device.capture(plan, None);
    assert_eq!(packs(&first.entries["m/tree"]).len(), 3);
    let head = head_map(&publish(&first, &DedupMap::default()));
    for index in 0..12u64 {
        if index % 4 != 0 {
            fs::remove_file(tree.join(format!("f{index:02}"))).unwrap();
        }
    }
    (first, head)
}

#[test]
fn a_pack_selected_for_repack_is_not_reused() {
    let device = Device::new("repack-scope");
    let plan = filetree_plan(&[("m/tree", "src")]);
    let (first, head) = sparse_head(&device, &plan);
    let head_packs = packs(&first.entries["m/tree"]);

    let second = device.capture(&plan, Some(&head));
    let items = &second.entries["m/tree"];
    let status = second.filetree["m/tree"];
    assert_eq!(status.repacked_packs, 2, "{status:?}");
    assert_eq!(status.members_moved, 2);
    // The two emptiest packs were selected; no item names them any more, and
    // the one kept pack still serves its member unread.
    let kept: BTreeSet<_> = packs(items).intersection(&head_packs).copied().collect();
    assert_eq!(kept.len(), 1, "exactly one head pack is still named");
    for item in items {
        let reference = &item.chunks[0];
        assert_eq!(
            kept.contains(&reference.object_id),
            !reference.staged_locally,
            "{}: a member of a repacked pack must be sealed again",
            item.path
        );
    }
    assert_eq!(packs(items).len(), 2);
    let entries = publish(&second, &head);
    assert_restores(&device, &entries, "m/tree", &tree_contents(&device.tree()));
}

#[test]
fn churn_past_2c_repacks_under_half_packs_restores_and_converges() {
    let device = Device::new("churn");
    let tree = device.tree();
    let plan = filetree_plan(&[("m/tree", "src")]);
    let mut head = DedupMap::default();
    let mut entries = Vec::new();
    let mut counts = Vec::new();
    let mut bounds = Vec::new();
    for round in 0..16u64 {
        // Each capture adds four 300 KiB files and deletes three of the
        // previous four, leaving one live member in every earlier pack.
        if round > 0 {
            for index in 1..4 {
                fs::remove_file(tree.join(format!("r{:02}-{index}", round - 1))).unwrap();
            }
        }
        for index in 0..4 {
            write(
                &tree.join(format!("r{round:02}-{index}")),
                &bytes(300 * KIB, round * 10 + index),
                3 * DAY,
            );
        }
        let journal = device.capture(&plan, Some(&head));
        let status = journal.filetree["m/tree"];
        counts.push(packs(&journal.entries["m/tree"]).len() as u64);
        bounds.push(status.pack_bound);
        entries = publish(&journal, &head);
        head = head_map(&entries);
    }
    eprintln!("pack counts {counts:?}, bounds {bounds:?}");
    let (last, bound) = (*counts.last().unwrap(), *bounds.last().unwrap());
    // Without repacking the count would be one pack per capture (16). The
    // rule keeps it within one capture's new packs of 2C.
    assert!(
        last <= 2 * bound + 1,
        "{last} packs, C = {bound}: {counts:?}"
    );
    assert!(last < 16, "{counts:?}");
    assert_restores(&device, &entries, "m/tree", &tree_contents(&tree));
}

#[test]
fn a_filetree_pressed_by_a_lowered_limit_consolidates_within_its_share_and_restores() {
    let device = Device::new("escalate");
    let tree = device.tree();
    // Three packs of 600 KiB live each after deletions: C = 2 and 3 <= 2C, so
    // the ordinary rule does nothing.
    for index in 0..6u64 {
        write(
            &tree.join(format!("f{index}")),
            &bytes(600 * KIB, index),
            3 * DAY,
        );
    }
    let plan = filetree_plan(&[("m/tree", "src")]);
    let first = device.capture(&plan, None);
    assert_eq!(packs(&first.entries["m/tree"]).len(), 3);
    let head = head_map(&publish(&first, &DedupMap::default()));
    for index in [1u64, 3, 5] {
        fs::remove_file(tree.join(format!("f{index}"))).unwrap();
    }
    let plain = device.capture(&plan, Some(&head));
    assert_eq!(plain.filetree["m/tree"].repacked_packs, 0);
    assert_eq!(packs(&plain.entries["m/tree"]).len(), 3);

    // A generation limit of two objects: the entry must consolidate.
    let pressed = device.try_capture(&plan, Some(&head), Some(2)).unwrap();
    let status = pressed.filetree["m/tree"];
    assert!(status.escalated, "{status:?}");
    assert!(status.closure_objects <= 2, "{status:?}");
    let entries = publish(&pressed, &head);
    assert_restores(&device, &entries, "m/tree", &tree_contents(&tree));

    // One object cannot hold 1.8 MiB of members: refused before staging.
    let reserves = CaptureRoots::data(&device.root)
        .filetree_pack_reserves(&plan)
        .unwrap();
    assert_eq!(reserves["m/tree"].estimate, 2);
    let refusal = device.try_capture(&plan, Some(&head), Some(1)).unwrap_err();
    assert!(
        matches!(refusal, StageError::GenerationClosureOverCap(ref over) if over.used == 2),
        "{refusal:?}"
    );
}

#[test]
fn full_consolidation_stays_within_c_with_both_classes_non_empty() {
    let device = Device::new("both-classes");
    let tree = device.tree();
    for index in 0..9u64 {
        let age = if index % 3 == 0 {
            Duration::from_secs(60)
        } else {
            3 * DAY
        };
        write(
            &tree.join(format!("f{index}")),
            &bytes(450 * KIB + index as usize * 1_000, index),
            age,
        );
    }
    let plan = filetree_plan(&[("m/tree", "src")]);
    let journal = device.capture(&plan, None);
    let status = journal.filetree["m/tree"];
    // Cold: 6 x ~450 KiB = 2.6 MiB -> at most 3; hot: 3 x ~450 KiB -> at most 2.
    assert_eq!(status.pack_bound, 5);
    assert!(
        status.packs_written as u64 <= status.pack_bound,
        "{status:?}"
    );
    let head = head_map(&publish(&journal, &DedupMap::default()));
    // Captured again under a cap of exactly C objects, the count is within C.
    let pressed = device
        .try_capture(&plan, Some(&head), Some(status.pack_bound))
        .unwrap();
    assert!(packs(&pressed.entries["m/tree"]).len() as u64 <= status.pack_bound);
}

#[test]
fn verify_detects_an_in_bounds_wrong_member_range_in_a_valid_pack() {
    let device = Device::new("verify");
    let tree = device.tree();
    write(&tree.join("a"), &bytes(4 * KIB, 1), 3 * DAY);
    write(&tree.join("b"), &bytes(4 * KIB, 2), 3 * DAY);
    let plan = filetree_plan(&[("m/tree", "src")]);
    let journal = device.capture(&plan, None);
    let mut entries = publish(&journal, &DedupMap::default());

    let clean = plan_entry_verification(&entries[0], &device.source);
    assert_eq!(clean.objects.len(), 1, "both members share one pack");
    verify_object(&device.source, &clean.objects[0]).expect("an honest manifest verifies");

    // Point `b` at `a`'s range: same pack, in bounds, same length. The pack
    // itself still authenticates, so only the member digest can catch it.
    let a_offset = match &entries[0].items[0].data[0] {
        DataRef::Slice { offset, .. } => *offset,
        DataRef::Whole { .. } => unreachable!(),
    };
    if let DataRef::Slice { offset, .. } = &mut entries[0].items[1].data[0] {
        *offset = a_offset;
    }
    let plan = plan_entry_verification(&entries[0], &device.source);
    let failure = verify_object(&device.source, &plan.objects[0])
        .expect_err("a wrong member range must fail verification");
    assert_eq!(failure.item_path, "b", "the failure names the member");
    assert!(
        materialize_selected(&entries, None, &device.source, &tempdir("bad-restore")).is_err(),
        "restore refuses the wrong range too"
    );
}

#[test]
fn a_restore_fetches_each_pack_once_even_when_its_members_interleave() {
    let device = Device::new("fetch-once");
    let tree = device.tree();
    // Eight packs of four 300 KiB members.
    for index in 0..32u64 {
        write(
            &tree.join(format!("f{index:02}")),
            &bytes(300 * KIB, index),
            3 * DAY,
        );
    }
    let plan = filetree_plan(&[("m/tree", "src")]);
    let journal = device.capture(&plan, None);
    assert_eq!(packs(&journal.entries["m/tree"]).len(), 8);
    let mut entries = publish(&journal, &DedupMap::default());

    // Rename the items so that manifest order visits the packs round-robin,
    // which is the order a tree reaches after many captures of reuse and
    // repacking: member k of pack p sorts at position k * 8 + p.
    let contents = tree_contents(&tree);
    let mut expected = BTreeMap::new();
    let mut by_pack: BTreeMap<[u8; 16], Vec<usize>> = BTreeMap::new();
    for (index, item) in entries[0].items.iter().enumerate() {
        if let [DataRef::Slice { slab, .. }] = item.data.as_slice() {
            by_pack.entry(slab.object_id).or_default().push(index);
        }
    }
    for (pack_rank, members) in by_pack.values().enumerate() {
        for (member_rank, &index) in members.iter().enumerate() {
            let item = &mut entries[0].items[index];
            let renamed = format!("x{:03}", member_rank * 8 + pack_rank);
            expected.insert(renamed.clone(), contents[&item.path].clone());
            item.path = renamed;
        }
    }
    entries[0].items.sort_by(|a, b| a.path.cmp(&b.path));

    device.source.fetches.borrow_mut().clear();
    assert_restores(&device, &entries, "m/tree", &expected);
    let fetches = device.source.fetches.borrow();
    assert_eq!(fetches.len(), 8);
    assert!(
        fetches.values().all(|count| *count == 1),
        "each pack is fetched once: {fetches:?}"
    );
}

#[test]
fn a_refused_pack_evicted_from_the_member_rows_is_packed_afresh() {
    let device = Device::new("evict");
    let tree = device.tree();
    for index in 0..6u64 {
        write(
            &tree.join(format!("f{index}")),
            &bytes(100 * KIB, index),
            3 * DAY,
        );
    }
    let plan = filetree_plan(&[("m/tree", "src")]);
    let first = device.capture(&plan, None);
    let refused = packs(&first.entries["m/tree"]);
    assert_eq!(refused.len(), 1);
    let mut head = head_map(&publish(&first, &DedupMap::default()));
    assert_eq!(head.members.len(), 6);

    // The cloud refused reuse of the pack: the self-heal evicts its id.
    let removed = head.evict_object_ids(&refused);
    assert_eq!(removed, 6);
    let replan = device.capture(&plan, Some(&head));
    let items = &replan.entries["m/tree"];
    assert!(
        packs(items).is_disjoint(&refused),
        "the re-plan must not pin the refused pack again"
    );
    assert!(items.iter().all(|item| item.chunks[0].staged_locally));
    assert_restores(
        &device,
        &publish(&replan, &head),
        "m/tree",
        &tree_contents(&tree),
    );
}
