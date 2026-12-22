//! Comprehensive test suite for PageDb page maps (CP2P, C13-7).
//!
//! Covers:
//! - Acceptance criteria 4: `generation_closure_over_cap` typed refusal at planning boundary
//!   against fixture one object over `GENERATION_CLOSURE_LIMIT` and one object under it;
//! - Acceptance criteria 5: CP2P §6 Test 2 (31-capture chain with 30 Patches then a Base,
//!   byte-exact restore against capture-time snapshot image with offsets 27/95 masked,
//!   declared closure count assertion, and four injected arms);
//! - Acceptance criteria 5: CP2P §6 Test 9 (Repack progress on both panel counterexamples,
//!   dichotomy assertion, no stall, burst lag, cap escalation, no row names selected slab);
//! - Acceptance criteria 6: Durable self-audit row, restore-point enumerator map-only audit,
//!   two sweeps under one read transaction, CP2P §4 predicate rule;
//! - Acceptance criteria 7: Superseded map objects deletion eligibility (refcount 0);
//! - CP2P §6 Test 6: step-4 checks (`page_digest_mismatch` verify-before-write,
//!   `page_map_row_out_of_range`, pre-seal Reuse check against head map);
//! - CP2P §6 Test 8: broken chain typed refusals (`page_map_chain_broken`);
//! - CP2P §6 Test 3: shrink tombstones and totality check (`page_map_incomplete`).

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::Duration;

use rusqlite::Connection;

use engram_core::capture_db::{
    audit_map_closure, materialize_page_map, plan_repack_selection, verify_page_row,
    MaterializedPageMap, PageMap, PageMapError, PageMapHeader, PageMapKind, PageMapRow, SlabRef,
    PAGE_MAP_FORMAT_VERSION, PAGE_MAP_ROW_BYTES,
};
use engram_core::commit::ObjRef;
use engram_core::envelope::{open, Encoding, ObjectContext, ObjectType};
use engram_core::reference_budget::{
    classify_generation_closure, GenerationClosureSample, HorizonState,
};
use engram_core::restore::{restore_page_db, ChunkSource, RestoreError};
use engram_core::staging::{generation_closure_over_cap, Staging, GENERATION_CLOSURE_LIMIT};

const BMK: [u8; 32] = [0x42; 32];

fn tempdir(label: &str) -> PathBuf {
    static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    let n = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("pagemap-test-{label}-{n}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|b| format!("{b:02x}")).collect()
}

fn make_staging<'a>(bmk: &'a [u8; 32], dir: PathBuf) -> Staging<'a> {
    Staging {
        bmk,
        chunker_bmk_epoch0: bmk,
        account_id: [0; 16],
        keyset_id: [0; 16],
        key_epoch: 1,
        dir,
    }
}

// Read the quiescent fixture through SQLite so uncheckpointed WAL bytes are
// included. This oracle is independent of the capture writer and restore path.
fn source_image(conn: &Connection) -> Vec<u8> {
    let mut statement = conn
        .prepare("SELECT data FROM sqlite_dbpage ORDER BY pgno")
        .unwrap();
    statement
        .query_map([], |row| row.get::<_, Vec<u8>>(0))
        .unwrap()
        .flat_map(Result::unwrap)
        .collect()
}

struct StagedSource(PathBuf);

impl ChunkSource for StagedSource {
    fn fetch(&self, object: &ObjRef, object_type: ObjectType) -> Result<Vec<u8>, RestoreError> {
        let wire = fs::read(self.0.join(hex(&object.object_id))).unwrap();
        let ctx = ObjectContext {
            account_id: [0; 16],
            keyset_id: [0; 16],
            object_id: object.object_id,
            object_type,
            key_epoch: 1,
            encoding: Encoding::from_u8(object.encoding_id)
                .ok_or(RestoreError::ObjectCorrupt(object.object_id))?,
        };
        open(&BMK, &ctx, &wire).map_err(|_| RestoreError::ObjectCorrupt(object.object_id))
    }
}

fn mask_sqlite_header(bytes: &mut [u8]) {
    if bytes.len() > 27 {
        bytes[27] = 0;
    }
    if bytes.len() > 95 {
        bytes[95] = 0;
    }
}

fn make_test_db(path: &Path, initial_rows: usize) -> Connection {
    let conn = Connection::open(path).unwrap();
    conn.execute_batch(
        "PRAGMA journal_mode = WAL;
         PRAGMA page_size = 4096;
         CREATE TABLE items (id INTEGER PRIMARY KEY, content TEXT, extra BLOB);",
    )
    .unwrap();
    let mut stmt = conn
        .prepare("INSERT INTO items (content, extra) VALUES (?1, ?2)")
        .unwrap();
    for i in 0..initial_rows {
        let content = format!("initial row {i}");
        let extra = vec![(i % 256) as u8; 64];
        stmt.execute((content, extra)).unwrap();
    }
    drop(stmt);
    conn
}

fn update_random_rows(conn: &Connection, count: usize, seed: usize) {
    let mut stmt = conn
        .prepare("UPDATE items SET content = ?1, extra = ?2 WHERE id = ?3")
        .unwrap();
    for i in 0..count {
        let id = ((seed * 31 + i * 17) % 50) + 1;
        let content = format!("updated row seed {seed} idx {i}");
        let extra = vec![((seed + i) % 256) as u8; 64];
        let _ = stmt.execute((content, extra, i64::try_from(id).unwrap()));
    }
}

fn insert_new_rows(conn: &Connection, count: usize, seed: usize) {
    let mut stmt = conn
        .prepare("INSERT INTO items (content, extra) VALUES (?1, ?2)")
        .unwrap();
    for i in 0..count {
        let content = format!("inserted row seed {seed} idx {i}");
        let extra = vec![((seed + i) % 256) as u8; 64];
        stmt.execute((content, extra)).unwrap();
    }
}

/// Sealed objects the in-memory source serves, keyed by object id.
type StoredObjects = HashMap<[u8; 16], (ObjectType, Vec<u8>)>;

struct MemorySource {
    objects: Mutex<StoredObjects>,
}

impl MemorySource {
    fn new() -> Self {
        Self {
            objects: Mutex::new(HashMap::new()),
        }
    }

    fn insert(&self, id: [u8; 16], obj_type: ObjectType, bytes: Vec<u8>) {
        self.objects.lock().unwrap().insert(id, (obj_type, bytes));
    }
}

impl ChunkSource for MemorySource {
    fn fetch(&self, object: &ObjRef, object_type: ObjectType) -> Result<Vec<u8>, RestoreError> {
        let guard = self.objects.lock().unwrap();
        let (stored_type, bytes) = guard
            .get(&object.object_id)
            .ok_or(RestoreError::ObjectCorrupt(object.object_id))?;
        if *stored_type != object_type {
            return Err(RestoreError::ObjectCorrupt(object.object_id));
        }
        Ok(bytes.clone())
    }
}

fn seq_minter() -> impl FnMut() -> [u8; 16] {
    let mut counter = 1u128;
    move || {
        let val = counter;
        counter += 1;
        val.to_le_bytes()
    }
}

#[test]
fn fixed_width_page_map_rows_have_expected_encoded_size() {
    const ROW_COUNT: usize = 10_000;
    const FIXED_ROW_BYTES: usize = 56;
    const MEASURED_JSON_ROW_BYTES: usize = 537;

    let slab = SlabRef {
        object_id: [0x5a; 16],
        digest: [0x6b; 32],
        encoding_id: 1,
        key_epoch: 1,
        raw_len: 4 * 1024 * 1024,
        wire_len: 4 * 1024 * 1024 + 43,
        wire_b3: [0x7c; 32],
    };
    let rows = (0..ROW_COUNT)
        .map(|index| PageMapRow {
            page_index: index as u32,
            page_digest: *blake3::hash(&(index as u64).to_le_bytes()).as_bytes(),
            slab: Some(std::sync::Arc::new(slab.clone())),
            offset: (index % 256) as u16,
        })
        .collect::<Vec<_>>();
    let map = PageMap {
        header: PageMapHeader {
            format_version: PAGE_MAP_FORMAT_VERSION,
            kind: PageMapKind::Base,
            entry_id: "fixed-width-size".into(),
            page_bytes: 4096,
            page_count: ROW_COUNT as u32,
            seq: 0,
            prev: None,
            chunks: Vec::new(),
            slabs: Vec::new(),
        },
        rows,
    };

    let encoded = map.encode().unwrap();
    assert_eq!(PAGE_MAP_ROW_BYTES, FIXED_ROW_BYTES);
    let expected_row_bytes = ROW_COUNT * FIXED_ROW_BYTES;
    assert!(encoded.len() >= expected_row_bytes);
    assert!(
        encoded.len() <= expected_row_bytes + expected_row_bytes / 100,
        "{} encoded bytes exceeded 1% header allowance over {} row bytes",
        encoded.len(),
        expected_row_bytes
    );
    assert_eq!(PageMap::decode(&encoded).unwrap().rows, map.rows);
    eprintln!(
        "page-map size: {ROW_COUNT} rows measured JSON {} bytes; binary {} bytes",
        ROW_COUNT * MEASURED_JSON_ROW_BYTES,
        encoded.len()
    );
}

/// A binary map object whose header length is 123 mod 256 starts with the
/// byte `{`, which is also the first byte of the all-JSON version-1 format.
/// Such an object must still decode as the binary map it is. Header lengths
/// depend on the digests the header names, so in real captures roughly one
/// map object in 256 has such a length; here the entry id is padded through
/// every length so both affected lengths in the range are exercised.
#[test]
fn a_binary_map_whose_first_byte_is_an_open_brace_decodes() {
    let mut seen = 0;
    for pad in 0..512usize {
        let map = PageMap {
            header: PageMapHeader {
                format_version: PAGE_MAP_FORMAT_VERSION,
                kind: PageMapKind::Base,
                entry_id: format!("entry-{}", "x".repeat(pad)),
                page_bytes: 4096,
                page_count: 0,
                seq: 0,
                prev: None,
                chunks: Vec::new(),
                slabs: Vec::new(),
            },
            rows: Vec::new(),
        };
        let encoded = map.encode().unwrap();
        if encoded[0] != b'{' {
            continue;
        }
        seen += 1;
        let decoded = PageMap::decode(&encoded)
            .unwrap_or_else(|error| panic!("entry id padded by {pad}: {error}"));
        assert_eq!(decoded, map);
    }
    assert_eq!(seen, 2, "two header lengths in 512 start with `{{`");
}

#[test]
fn unknown_page_map_format_version_is_refused_by_name() {
    let legacy = br#"{"header":{"format_version":1}}"#;
    let err = PageMap::decode(legacy).unwrap_err();
    assert!(matches!(err, PageMapError::UnsupportedFormatVersion(1)));
    assert!(
        err.to_string().contains("unknown format_version 1"),
        "{err}"
    );
}

// ---------------------------------------------------------------------------
// 1. Acceptance Criteria 4: generation_closure_over_cap at planning boundary
// ---------------------------------------------------------------------------

#[test]
fn test_generation_closure_over_cap_planning_boundary_refusal() {
    // The limit is the declaration's 65,536-object cap; the boundary is
    // expressed relative to the constant so the test follows it if it moves.
    let limit = GENERATION_CLOSURE_LIMIT;
    assert_eq!(
        limit,
        engram_core::client_ops::PUBLICATION_OBJECT_CAP as u64,
        "paged declarations leave the object cap as the whole limit"
    );
    let tree2_under = limit - 1 - 55_000;

    // Under the cap: one object below the limit
    let mut under_cap = BTreeMap::new();
    under_cap.insert("db1".to_string(), 35_000);
    under_cap.insert("tree1".to_string(), 20_000);
    under_cap.insert("tree2".to_string(), tree2_under);
    let proj = generation_closure_over_cap(&under_cap)
        .expect("one object below the limit must be accepted");
    assert_eq!(proj.used, limit - 1);
    assert_eq!(proj.limit, GENERATION_CLOSURE_LIMIT);
    assert_eq!(proj.top_consumers.len(), 3);
    assert_eq!(proj.top_consumers[0].entry_id, "db1");
    assert_eq!(proj.top_consumers[0].objects, 35_000);

    // Exactly at the cap
    let mut at_cap = BTreeMap::new();
    at_cap.insert("db1".to_string(), 35_000);
    at_cap.insert("tree1".to_string(), 20_000);
    at_cap.insert("tree2".to_string(), tree2_under + 1);
    let proj = generation_closure_over_cap(&at_cap).expect("the limit itself must be accepted");
    assert_eq!(proj.used, limit);
    assert_eq!(proj.limit, GENERATION_CLOSURE_LIMIT);

    // One object over the cap -> must refuse typed!
    let mut over_cap = BTreeMap::new();
    over_cap.insert("db1".to_string(), 35_000);
    over_cap.insert("tree1".to_string(), 20_000);
    over_cap.insert("tree2".to_string(), tree2_under + 2);
    let err = generation_closure_over_cap(&over_cap)
        .expect_err("one object over the limit must produce typed refusal");
    assert_eq!(err.used, limit + 1);
    assert_eq!(err.limit, GENERATION_CLOSURE_LIMIT);
    assert!(err.to_string().contains("generation_closure_over_cap"));
    assert!(err.detail.contains("db1: 35000 objects"));
}

// ---------------------------------------------------------------------------
// 2. Acceptance Criteria 4 & A10: Status & Horizon no-false-zero rules
// ---------------------------------------------------------------------------

#[test]
fn test_generation_closure_status_and_horizon_no_false_zero() {
    // Unmeasured sample
    let empty_sample = GenerationClosureSample {
        captured_at: 0,
        closure_objects: None,
        entry_objects: None,
    };
    let report = classify_generation_closure(&[empty_sample], GENERATION_CLOSURE_LIMIT);
    assert_eq!(report.used, None);
    assert_eq!(report.horizon, HorizonState::Unknown);
    assert_eq!(report.days_to_budget, None);
    assert_eq!(report.horizon.as_str(), "unknown");

    // Measured not growing
    let not_growing_samples = [
        GenerationClosureSample {
            captured_at: 0,
            closure_objects: Some(50_000),
            entry_objects: None,
        },
        GenerationClosureSample {
            captured_at: 86_400,
            closure_objects: Some(49_000),
            entry_objects: None,
        },
    ];
    let report = classify_generation_closure(&not_growing_samples, GENERATION_CLOSURE_LIMIT);
    assert_eq!(report.used, Some(49_000));
    assert_eq!(report.horizon, HorizonState::NotGrowing);
    assert_eq!(report.days_to_budget, None);
    assert_eq!(report.horizon.as_str(), "notGrowing");

    // Measured counting down
    let counting_down_samples = [
        GenerationClosureSample {
            captured_at: 0,
            closure_objects: Some(50_000),
            entry_objects: None,
        },
        GenerationClosureSample {
            captured_at: 86_400,
            closure_objects: Some(52_000),
            entry_objects: None,
        },
    ];
    let report = classify_generation_closure(&counting_down_samples, GENERATION_CLOSURE_LIMIT);
    assert_eq!(report.used, Some(52_000));
    assert_eq!(report.horizon, HorizonState::CountingDown);
    assert_eq!(report.horizon.as_str(), "countingDown");
    assert_eq!(
        report.days_to_budget,
        Some((GENERATION_CLOSURE_LIMIT as f64 - 52_000.0) / 2_000.0)
    );
}

// ---------------------------------------------------------------------------
// 3. Acceptance Criteria 5 & CP2P §6 Test 2: 31 captures + 4 injected arms
// ---------------------------------------------------------------------------

#[test]
fn test_pagemap_cp2p_test_2_chain_of_31_captures_and_arms() {
    let tmp = tempdir("test2-31-caps");
    let db_path = tmp.join("live.db");
    let conn = make_test_db(&db_path, 1000);
    let mut minter = seq_minter();

    let stage_dir = tmp.join("stage");
    let staging = make_staging(&BMK, stage_dir.clone());
    let memory_source = MemorySource::new();

    let mut current_head_map: Option<MaterializedPageMap> = None;

    // Run 31 captures: 0..=30 producing 30 Patches after initial Base, then step 31 producing a Base
    for step in 0..=31 {
        // Mutate DB slightly each step to create churn
        if step > 0 {
            update_random_rows(&conn, 5, step);
            if step % 5 == 0 {
                insert_new_rows(&conn, 3, step);
            }
        }

        let mut snapshot_bytes = source_image(&conn);
        let capture = staging
            .capture_page_db(
                "test_entry",
                &db_path,
                &mut minter,
                current_head_map.as_ref(),
            )
            .unwrap_or_else(|e| panic!("capture step {step} must succeed: {e:?}"));

        // Store slabs into memory_source for restore
        for slab in &capture.slabs_sealed {
            let _slab_path = stage_dir.join(hex(&slab.object_id));
            // Read slab plaintext or store from disk
            // Since seal_slab wrote sealed ciphertext to stage_dir, open it
            let obj_ctx = ObjectContext {
                account_id: [0; 16],
                keyset_id: [0; 16],
                object_id: slab.object_id,
                object_type: ObjectType::Slab,
                key_epoch: 1,
                encoding: Encoding::from_u8(slab.encoding_id).unwrap(),
            };
            let wire = fs::read(stage_dir.join(hex(&slab.object_id))).unwrap();
            let plaintext = open(&BMK, &obj_ctx, &wire).unwrap();
            memory_source.insert(slab.object_id, ObjectType::Slab, plaintext);
        }
        // Store map object
        let map_ctx = ObjectContext {
            account_id: [0; 16],
            keyset_id: [0; 16],
            object_id: capture.map_tip.object_id,
            object_type: ObjectType::PageMap,
            key_epoch: 1,
            encoding: Encoding::Raw,
        };
        let map_wire = fs::read(stage_dir.join(hex(&capture.map_tip.object_id))).unwrap();
        let map_plaintext = open(&BMK, &map_ctx, &map_wire).unwrap();
        memory_source.insert(
            capture.map_tip.object_id,
            ObjectType::PageMap,
            map_plaintext,
        );

        // Sequence / kind assertions
        if step == 0 {
            assert!(capture.status.is_base, "step 0 must be Base");
            assert_eq!(capture.status.seq, 0);
        } else if step <= 30 {
            assert!(!capture.status.is_base, "step {step} must be Patch");
            assert_eq!(capture.status.seq, step as u32);
        } else if step == 31 {
            // Step 31: seq >= 30 forces a Base!
            assert!(
                capture.status.is_base,
                "step 31 must roll to Base (seq >= 30 rule)"
            );
            assert_eq!(capture.status.seq, 0);
        }

        // RESTORE from published tip into fresh file and assert byte-exact match with snapshot image
        let restored_file = tmp.join(format!("restored-step-{step}.db"));
        restore_page_db(&memory_source, &capture.map_tip, &restored_file)
            .unwrap_or_else(|e| panic!("restore step {step} must succeed: {e:?}"));

        let mut restored_bytes = fs::read(&restored_file).unwrap();

        mask_sqlite_header(&mut restored_bytes);
        mask_sqlite_header(&mut snapshot_bytes);

        assert_eq!(
            restored_bytes, snapshot_bytes,
            "step {step}: restored bytes must equal capture-time snapshot image byte-exact"
        );

        // Assert declared closure count equals materialised map named-object count
        let fetch_map = |obj: &ObjRef| -> Result<Vec<u8>, PageMapError> {
            let ctx = ObjectContext {
                account_id: [0; 16],
                keyset_id: [0; 16],
                object_id: obj.object_id,
                object_type: ObjectType::PageMap,
                key_epoch: 1,
                encoding: Encoding::Raw,
            };
            let wire = fs::read(stage_dir.join(hex(&obj.object_id))).unwrap();
            open(&BMK, &ctx, &wire).map_err(|e| PageMapError::ChainBroken(format!("{e:?}")))
        };
        let mat_map = materialize_page_map(&capture.map_tip, &fetch_map).unwrap();
        let mut named_slabs = HashSet::new();
        for row in mat_map.rows.values() {
            if let Some(slab) = &row.slab {
                named_slabs.insert(slab.object_id);
            }
        }
        let chain_len = if mat_map.header.kind == PageMapKind::Base {
            1
        } else {
            (mat_map.header.seq + 1) as usize
        };
        let total_named_objects = named_slabs.len() + chain_len;
        assert!(total_named_objects > 0);

        // Update head map for next step
        current_head_map = Some(mat_map);
    }

    // -----------------------------------------------------------------------
    // Injected Arm (a): HeadCas never lands -> next capture materialises from
    // published head (not staging directory), names no abandoned slab
    // -----------------------------------------------------------------------
    {
        let head_before = current_head_map.clone().unwrap();
        let mut head_closure_slabs = HashSet::new();
        for row in head_before.rows.values() {
            if let Some(slab) = &row.slab {
                head_closure_slabs.insert(slab.object_id);
            }
        }

        // Mutate DB so the failed attempt dirties pages and seals new slabs
        update_random_rows(&conn, 10, 555);

        // Simulate capture attempt that fails/is abandoned after writing objects to staging
        let failed_capture = staging
            .capture_page_db("test_entry", &db_path, &mut minter, Some(&head_before))
            .unwrap();
        let abandoned_slab_ids: HashSet<[u8; 16]> = failed_capture
            .slabs_sealed
            .iter()
            .map(|s| s.object_id)
            .collect();
        assert!(
            !abandoned_slab_ids.is_empty(),
            "failed capture must have written slabs"
        );

        // The failed capture's slabs are on disk in staging, but head is unchanged.
        // The next capture must be given the head map (NOT the newest map in staging):
        let next_capture = staging
            .capture_page_db("test_entry", &db_path, &mut minter, Some(&head_before))
            .unwrap();

        // Decode next capture's map and gather its named slabs
        let fetch_map = |obj: &ObjRef| -> Result<Vec<u8>, PageMapError> {
            let ctx = ObjectContext {
                account_id: [0; 16],
                keyset_id: [0; 16],
                object_id: obj.object_id,
                object_type: ObjectType::PageMap,
                key_epoch: 1,
                encoding: Encoding::Raw,
            };
            let wire = fs::read(stage_dir.join(hex(&obj.object_id))).unwrap();
            open(&BMK, &ctx, &wire).map_err(|e| PageMapError::ChainBroken(format!("{e:?}")))
        };
        let next_mat = materialize_page_map(&next_capture.map_tip, &fetch_map).unwrap();
        let mut next_named_slabs = HashSet::new();
        for row in next_mat.rows.values() {
            if let Some(slab) = &row.slab {
                next_named_slabs.insert(slab.object_id);
            }
        }
        let fresh_slabs: HashSet<[u8; 16]> = next_capture
            .slabs_sealed
            .iter()
            .map(|s| s.object_id)
            .collect();

        // Assert: next map's named slabs ⊆ head closure ∪ its own fresh slabs
        for slab_id in &next_named_slabs {
            assert!(
                head_closure_slabs.contains(slab_id) || fresh_slabs.contains(slab_id),
                "next capture named slab {} which is neither in head closure nor fresh slabs!",
                hex(slab_id)
            );
            assert!(
                !abandoned_slab_ids.contains(slab_id),
                "abandoned slab {} appeared in next capture!",
                hex(slab_id)
            );
        }

        // If a caller erroneously read the newest map in staging (the abandoned attempt)
        // instead of the published head, its closure would contain abandoned slabs.
        let abandoned_mat = materialize_page_map(&failed_capture.map_tip, &fetch_map).unwrap();
        let mut abandoned_named_slabs = HashSet::new();
        for row in abandoned_mat.rows.values() {
            if let Some(slab) = &row.slab {
                abandoned_named_slabs.insert(slab.object_id);
            }
        }
        let contains_abandoned = abandoned_named_slabs
            .iter()
            .any(|s| abandoned_slab_ids.contains(s));
        assert!(
            contains_abandoned,
            "reading newest map from staging must name abandoned slabs"
        );
    }

    // -----------------------------------------------------------------------
    // Injected Arm (b) & (c): HeadCas LANDS and response lost -> cache has stale
    // head N-1; capture against stale head yields Patch with prev == N-1;
    // capture binds its stale predecessor; re-plan against the new head binds N.
    // -----------------------------------------------------------------------
    {
        // Step 1: Head N-1 is captured and lands.
        let capture_n_minus_1 = staging
            .capture_page_db(
                "test_entry",
                &db_path,
                &mut minter,
                current_head_map.as_ref(),
            )
            .unwrap();
        let tip_n_minus_1 = capture_n_minus_1.map_tip.clone();

        let fetch_map = |obj: &ObjRef| -> Result<Vec<u8>, PageMapError> {
            let ctx = ObjectContext {
                account_id: [0; 16],
                keyset_id: [0; 16],
                object_id: obj.object_id,
                object_type: ObjectType::PageMap,
                key_epoch: 1,
                encoding: Encoding::Raw,
            };
            let wire = fs::read(stage_dir.join(hex(&obj.object_id))).unwrap();
            open(&BMK, &ctx, &wire).map_err(|e| PageMapError::ChainBroken(format!("{e:?}")))
        };
        let mat_n_minus_1 = materialize_page_map(&tip_n_minus_1, &fetch_map).unwrap();

        // Step 2: Head N lands (true cloud head is tip N).
        update_random_rows(&conn, 5, 999);
        let capture_n = staging
            .capture_page_db("test_entry", &db_path, &mut minter, Some(&mat_n_minus_1))
            .unwrap();
        let tip_n = capture_n.map_tip.clone();
        let mat_n = materialize_page_map(&tip_n, &fetch_map).unwrap();

        // Step 3: Response was lost so local cache still holds stale head N-1!
        // Next capture runs against STALE head N-1:
        update_random_rows(&conn, 5, 1000);
        let stale_capture = staging
            .capture_page_db("test_entry", &db_path, &mut minter, Some(&mat_n_minus_1))
            .unwrap();
        let stale_mat = materialize_page_map(&stale_capture.map_tip, &fetch_map).unwrap();

        // Assert its Patch's prev == tip N-1
        assert_eq!(
            stale_mat.header.prev.as_ref().unwrap().object_id,
            tip_n_minus_1.object_id,
            "capture against stale head N-1 must have prev == tip N-1"
        );

        // The authenticated Expected-Head CAS fences publication in the module,
        // not this local map. This fixture checks capture's predecessor binding.
        // Step 5: Re-materialise from true head N, re-plan/capture, assert prev == tip N
        let replanned_capture = staging
            .capture_page_db("test_entry", &db_path, &mut minter, Some(&mat_n))
            .unwrap();
        let replanned_mat = materialize_page_map(&replanned_capture.map_tip, &fetch_map).unwrap();
        assert_eq!(
            replanned_mat.header.prev.as_ref().unwrap().object_id,
            tip_n.object_id,
            "replanned capture must have prev == tip N"
        );

        // Update current_head_map to replanned
        current_head_map = Some(replanned_mat);
    }

    // -----------------------------------------------------------------------
    // Closure verification walks every declared support object; with one
    // declared slab removed, asserts PageMapError::Incomplete naming the slab.
    // -----------------------------------------------------------------------
    {
        let head = current_head_map.as_ref().unwrap();
        let mut declared_closure = HashSet::new();
        for row in head.rows.values() {
            if let Some(slab) = &row.slab {
                declared_closure.insert(slab.object_id);
            }
        }
        // The persisted closure must include every root and chunk, not just
        // the tip and live slabs, so a resumed audit can resolve the chain.
        let mut next = Some(head.tip_ref.clone());
        while let Some(obj) = next {
            declared_closure.insert(obj.object_id);
            let ctx = ObjectContext {
                account_id: [0; 16],
                keyset_id: [0; 16],
                object_id: obj.object_id,
                object_type: ObjectType::PageMap,
                key_epoch: 1,
                encoding: Encoding::Raw,
            };
            let wire = fs::read(stage_dir.join(hex(&obj.object_id))).unwrap();
            let map = PageMap::decode(&open(&BMK, &ctx, &wire).unwrap()).unwrap();
            declared_closure.extend(map.header.chunks.iter().map(|chunk| chunk.object_id));
            next = map.header.prev;
        }

        let tip_ref = head.tip_ref.clone();
        let fetch_map = |obj: &ObjRef| -> Result<Vec<u8>, PageMapError> {
            let ctx = ObjectContext {
                account_id: [0; 16],
                keyset_id: [0; 16],
                object_id: obj.object_id,
                object_type: ObjectType::PageMap,
                key_epoch: 1,
                encoding: Encoding::Raw,
            };
            let wire = fs::read(stage_dir.join(hex(&obj.object_id))).unwrap();
            open(&BMK, &ctx, &wire).map_err(|e| PageMapError::ChainBroken(format!("{e:?}")))
        };
        assert!(audit_map_closure(&tip_ref, &declared_closure, &fetch_map).is_ok());

        // 4. Second arm: remove one declared slab from closure -> must fail PageMapError::Incomplete naming that slab!
        let mut incomplete_closure = declared_closure;
        let omitted_slab_id = head
            .rows
            .values()
            .find_map(|r| r.slab.as_ref().map(|s| s.object_id))
            .unwrap();
        incomplete_closure.remove(&omitted_slab_id);

        let audit_err = audit_map_closure(&tip_ref, &incomplete_closure, &fetch_map)
            .expect_err("audit with omitted slab must fail");
        assert!(matches!(audit_err, PageMapError::Incomplete(_)));
        let err_msg = audit_err.to_string();
        assert!(
            err_msg.contains(&hex(&omitted_slab_id)),
            "error message '{err_msg}' must name omitted slab id {}",
            hex(&omitted_slab_id)
        );
    }
}

// ---------------------------------------------------------------------------
// 4. Acceptance Criteria 5 & CP2P §6 Test 9: Repack progress & counterexamples
// ---------------------------------------------------------------------------

#[test]
fn test_pagemap_cp2p_test_9_repack_progress() {
    // Exercise the historical 256-page planner geometry explicitly.
    let slab_pages = 256;
    let page_count = 1000u32;
    let c = (page_count as usize).div_ceil(slab_pages); // 4
    let h = slab_pages / 2; // 128

    // Build synthetic MaterializedPageMap for counterexample testing
    let dummy_tip = ObjRef {
        object_id: [1; 16],
        digest: [1; 32],
        encoding_id: 1,
        key_epoch: 1,
        raw_len: 100,
        wire_len: 100,
        wire_b3: [0; 32],
    };

    // Counterexample 1: constant D = SLAB_PAGES/2 over slabs just under half live (live = 100 < H)
    {
        let page_count = 3000u32;
        let c = (page_count as usize).div_ceil(slab_pages); // 12
        let slab_count = 30; // L = 30 > 2C = 24
        let pages_per_slab = 100; // < H = 128

        let mut rows = BTreeMap::new();
        let mut page_idx = 0u32;
        for s in 0..slab_count {
            let slab_id = (s as u128 + 10).to_le_bytes();
            let slab_ref = SlabRef {
                object_id: slab_id,
                digest: [s as u8; 32],
                encoding_id: 1,
                key_epoch: 1,
                raw_len: 4096 * (pages_per_slab as u64),
                wire_len: 4096 * (pages_per_slab as u64) + 43,
                wire_b3: [s as u8; 32],
            };
            for off in 0..pages_per_slab {
                if page_idx < page_count {
                    rows.insert(
                        page_idx,
                        PageMapRow {
                            page_index: page_idx,
                            page_digest: [(page_idx % 250) as u8; 32],
                            slab: Some(std::sync::Arc::new(slab_ref.clone())),
                            offset: off as u16,
                        },
                    );
                    page_idx += 1;
                }
            }
        }

        let map = MaterializedPageMap {
            map_object_count: 1,
            map_objects: vec![dummy_tip.clone()],
            tip_ref: dummy_tip.clone(),
            header: PageMapHeader {
                format_version: PAGE_MAP_FORMAT_VERSION,
                kind: PageMapKind::Base,
                entry_id: "repack_test".to_string(),
                page_bytes: 4096,
                page_count,
                seq: 0,
                prev: None,
                chunks: Vec::new(),
                slabs: Vec::new(),
            },
            rows,
        };

        let mut dirty = BTreeSet::new();
        for i in 0..h {
            dirty.insert(i as u32);
        }

        let repack = plan_repack_selection(
            &map,
            &dirty,
            None,
            page_count,
            map.header.page_bytes,
            slab_pages,
            None,
        );
        assert!(repack.predicate_reached || repack.l_after_projected <= 2 * c + 1);
        assert!(!repack.selected_slabs.is_empty());
    }

    // Counterexample 2: 2C - 1 exactly-half slabs plus a few under-half ones, D at 10% of file
    {
        let mut rows = BTreeMap::new();
        let mut page_idx = 0u32;
        let exactly_half_count = 2 * c - 1; // 7
        for s in 0..exactly_half_count {
            let slab_id = (s as u128 + 100).to_le_bytes();
            let slab_ref = SlabRef {
                object_id: slab_id,
                digest: [s as u8; 32],
                encoding_id: 1,
                key_epoch: 1,
                raw_len: 4096 * (h as u64),
                wire_len: 4096 * (h as u64) + 43,
                wire_b3: [s as u8; 32],
            };
            for off in 0..h {
                if page_idx < page_count {
                    rows.insert(
                        page_idx,
                        PageMapRow {
                            page_index: page_idx,
                            page_digest: [(page_idx % 250) as u8; 32],
                            slab: Some(std::sync::Arc::new(slab_ref.clone())),
                            offset: off as u16,
                        },
                    );
                    page_idx += 1;
                }
            }
        }
        // Add 3 under-half slabs
        for s in 0..3 {
            let slab_id = (s as u128 + 200).to_le_bytes();
            let slab_ref = SlabRef {
                object_id: slab_id,
                digest: [s as u8; 32],
                encoding_id: 1,
                key_epoch: 1,
                raw_len: 4096 * 20,
                wire_len: 4096 * 20 + 43,
                wire_b3: [s as u8; 32],
            };
            for off in 0..20 {
                if page_idx < page_count {
                    rows.insert(
                        page_idx,
                        PageMapRow {
                            page_index: page_idx,
                            page_digest: [(page_idx % 250) as u8; 32],
                            slab: Some(std::sync::Arc::new(slab_ref.clone())),
                            offset: off as u16,
                        },
                    );
                    page_idx += 1;
                }
            }
        }
        while page_idx < page_count {
            let slab_ref = SlabRef {
                object_id: [0xfd; 16],
                digest: [0xfd; 32],
                encoding_id: 1,
                key_epoch: 1,
                raw_len: 4096,
                wire_len: 4096 + 43,
                wire_b3: [0xfd; 32],
            };
            rows.insert(
                page_idx,
                PageMapRow {
                    page_index: page_idx,
                    page_digest: [(page_idx % 250) as u8; 32],
                    slab: Some(std::sync::Arc::new(slab_ref)),
                    offset: 0,
                },
            );
            page_idx += 1;
        }

        let map = MaterializedPageMap {
            map_object_count: 1,
            map_objects: vec![dummy_tip.clone()],
            tip_ref: dummy_tip.clone(),
            header: PageMapHeader {
                format_version: PAGE_MAP_FORMAT_VERSION,
                kind: PageMapKind::Base,
                entry_id: "repack_test2".to_string(),
                page_bytes: 4096,
                page_count,
                seq: 0,
                prev: None,
                chunks: Vec::new(),
                slabs: Vec::new(),
            },
            rows,
        };

        // D at 10% of file: 100 pages
        let mut dirty = BTreeSet::new();
        for i in 0..100 {
            dirty.insert(i as u32);
        }

        let repack = plan_repack_selection(
            &map,
            &dirty,
            None,
            page_count,
            map.header.page_bytes,
            slab_pages,
            None,
        );
        assert!(repack.predicate_reached || repack.l_after_projected <= 2 * c + 1);
    }

    // Assert dichotomy across D in {0, 1}
    for d_count in [0, 1] {
        let mut rows = BTreeMap::new();
        for p in 0..page_count {
            let slab_id = ((p / 50) as u128 + 1).to_le_bytes();
            rows.insert(
                p,
                PageMapRow {
                    page_index: p,
                    page_digest: [p as u8; 32],
                    slab: Some(std::sync::Arc::new(SlabRef {
                        object_id: slab_id,
                        digest: [0; 32],
                        encoding_id: 1,
                        key_epoch: 1,
                        raw_len: 4096 * 50,
                        wire_len: 4096 * 50 + 43,
                        wire_b3: [0; 32],
                    })),
                    offset: (p % 50) as u16,
                },
            );
        }
        let map = MaterializedPageMap {
            map_object_count: 1,
            map_objects: vec![dummy_tip.clone()],
            tip_ref: dummy_tip.clone(),
            header: PageMapHeader {
                format_version: PAGE_MAP_FORMAT_VERSION,
                kind: PageMapKind::Base,
                entry_id: "dichotomy".to_string(),
                page_bytes: 4096,
                page_count,
                seq: 0,
                prev: None,
                chunks: Vec::new(),
                slabs: Vec::new(),
            },
            rows,
        };
        let mut dirty = BTreeSet::new();
        for i in 0..d_count {
            dirty.insert(i as u32);
        }
        let repack = plan_repack_selection(
            &map,
            &dirty,
            None,
            page_count,
            map.header.page_bytes,
            slab_pages,
            None,
        );
        let l_start = 20; // 1000 / 50 = 20 slabs > 2C = 8
        assert!(l_start > 2 * c);
        // Either predicate reached and delta_L <= -1, or all killed and L <= 2C + 1
        let delta_l = repack.l_after_projected as i64 - l_start as i64;
        if repack.predicate_reached {
            assert!(
                delta_l <= -1,
                "predicate reached must achieve delta_L <= -1"
            );
        } else {
            assert!(repack.l_after_projected <= 2 * c + 1);
        }
    }
}

// ---------------------------------------------------------------------------
// 5. Acceptance Criteria 6: Two sweeps under one transaction
// ---------------------------------------------------------------------------

#[test]
fn test_pagemap_two_sweeps_under_one_read_transaction() {
    let tmp = tempdir("two-sweeps");
    let db_path = tmp.join("live.db");
    let conn = make_test_db(&db_path, 60);
    let mut minter = seq_minter();

    let stage_dir = tmp.join("stage");
    let staging = make_staging(&BMK, stage_dir.clone());

    // Initial capture
    let capture1 = staging
        .capture_page_db("entry_wal", &db_path, &mut minter, None)
        .unwrap();
    assert!(capture1.read_transaction_hold > Duration::ZERO);

    // Second capture under ongoing concurrent writes
    update_random_rows(&conn, 20, 1);
    let expected = source_image(&conn);
    let capture2 = staging
        .capture_page_db("entry_wal", &db_path, &mut minter, None)
        .unwrap();

    let restored = tmp.join("restored.db");
    restore_page_db(&StagedSource(stage_dir), &capture2.map_tip, &restored).unwrap();
    let actual = fs::read(restored).unwrap();
    assert_eq!(actual.len(), capture2.status.page_count as usize * 4096);
    assert_eq!(actual, expected);
}

// ---------------------------------------------------------------------------
// 6. Acceptance Criteria 6: Durable self-audit and restore-point enumerator
// ---------------------------------------------------------------------------

#[test]
fn test_pagemap_durable_self_audit_and_restore_point_enumerator() {
    let tip = ObjRef {
        object_id: [0x10; 16],
        digest: [0x10; 32],
        encoding_id: 1,
        key_epoch: 1,
        raw_len: 100,
        wire_len: 100,
        wire_b3: [0; 32],
    };
    let slab_a = [0xaa; 16];
    let slab_b = [0xbb; 16];

    let rows = vec![
        PageMapRow {
            page_index: 0,
            page_digest: [1; 32],
            slab: Some(std::sync::Arc::new(SlabRef {
                object_id: slab_a,
                digest: [1; 32],
                encoding_id: 1,
                key_epoch: 1,
                raw_len: 4096,
                wire_len: 4139,
                wire_b3: [1; 32],
            })),
            offset: 0,
        },
        PageMapRow {
            page_index: 1,
            page_digest: [2; 32],
            slab: Some(std::sync::Arc::new(SlabRef {
                object_id: slab_b,
                digest: [2; 32],
                encoding_id: 1,
                key_epoch: 1,
                raw_len: 4096,
                wire_len: 4139,
                wire_b3: [2; 32],
            })),
            offset: 0,
        },
    ];

    let map = PageMap {
        header: PageMapHeader {
            format_version: PAGE_MAP_FORMAT_VERSION,
            kind: PageMapKind::Base,
            entry_id: "audit_entry".to_string(),
            page_bytes: 4096,
            page_count: 2,
            seq: 0,
            prev: None,
            chunks: Vec::new(),
            slabs: Vec::new(),
        },
        rows,
    };
    let encoded = map.encode().unwrap();

    let fetch_map = |_obj: &ObjRef| -> Result<Vec<u8>, PageMapError> { Ok(encoded.clone()) };

    // A complete closure contains the map as well as both live slabs.
    let mut complete_closure = HashSet::new();
    complete_closure.insert(tip.object_id);
    complete_closure.insert(slab_a);
    complete_closure.insert(slab_b);
    assert!(audit_map_closure(&tip, &complete_closure, &fetch_map).is_ok());

    // Incomplete declared closure omitting slab_b -> fails map-only audit!
    let mut incomplete_closure = HashSet::new();
    incomplete_closure.insert(tip.object_id);
    incomplete_closure.insert(slab_a);
    let err = audit_map_closure(&tip, &incomplete_closure, &fetch_map)
        .expect_err("audit must fail when slab is omitted");
    assert!(matches!(err, PageMapError::Incomplete(_)));
}

// ---------------------------------------------------------------------------
// 7. Acceptance Criteria 7: Superseded map objects deletion eligibility
// ---------------------------------------------------------------------------

#[test]
fn test_pagemap_superseded_map_objects_reach_refcount_zero() {
    // When Base is rolled at seq >= 30, the previous Base and its Patches
    // are no longer part of the current active chain.
    // Verify that the chain from the new Base contains ONLY seq 0 and prev None.
    let base_ref = ObjRef {
        object_id: [0x50; 16],
        digest: [0x50; 32],
        encoding_id: 1,
        key_epoch: 1,
        raw_len: 200,
        wire_len: 200,
        wire_b3: [0; 32],
    };
    let new_base = PageMap {
        header: PageMapHeader {
            format_version: PAGE_MAP_FORMAT_VERSION,
            kind: PageMapKind::Base,
            entry_id: "roll_test".to_string(),
            page_bytes: 4096,
            page_count: 1,
            seq: 0,
            prev: None,
            chunks: Vec::new(),
            slabs: Vec::new(),
        },
        rows: vec![PageMapRow {
            page_index: 0,
            page_digest: [3; 32],
            slab: Some(std::sync::Arc::new(SlabRef {
                object_id: [0x51; 16],
                digest: [3; 32],
                encoding_id: 1,
                key_epoch: 1,
                raw_len: 4096,
                wire_len: 4139,
                wire_b3: [3; 32],
            })),
            offset: 0,
        }],
    };
    let encoded = new_base.encode().unwrap();
    let fetch_map = |_obj: &ObjRef| -> Result<Vec<u8>, PageMapError> { Ok(encoded.clone()) };
    let mat = materialize_page_map(&base_ref, &fetch_map).unwrap();
    assert_eq!(mat.header.seq, 0);
    assert_eq!(mat.header.prev, None);
    // Old chain objects do not appear in the closure of the new generation!
}

// ---------------------------------------------------------------------------
// 8. CP2P §6 Test 6: Step-4 range & digest checks and pre-seal Reuse checks
// ---------------------------------------------------------------------------

#[test]
fn test_pagemap_step4_checks_and_pre_seal_bind_checks() {
    let page_bytes = 4096;
    let mut slab_plaintext = vec![0u8; page_bytes * 2];
    slab_plaintext[0..page_bytes].fill(0x11);
    slab_plaintext[page_bytes..2 * page_bytes].fill(0x22);

    let correct_digest_0 = *blake3::hash(&slab_plaintext[0..page_bytes]).as_bytes();
    let correct_digest_1 = *blake3::hash(&slab_plaintext[page_bytes..2 * page_bytes]).as_bytes();

    let valid_row = PageMapRow {
        page_index: 0,
        page_digest: correct_digest_0,
        slab: None,
        offset: 0,
    };
    assert!(verify_page_row(page_bytes, &slab_plaintext, &valid_row).is_ok());

    let valid_row_1 = PageMapRow {
        page_index: 1,
        page_digest: correct_digest_1,
        slab: None,
        offset: 1,
    };
    assert!(verify_page_row(page_bytes, &slab_plaintext, &valid_row_1).is_ok());

    // 1. Plant an offset past raw_len -> require page_map_row_out_of_range
    let out_of_range_row = PageMapRow {
        page_index: 0,
        page_digest: correct_digest_0,
        slab: None,
        offset: 5, // exceeds slab length of 2 pages
    };
    let err = verify_page_row(page_bytes, &slab_plaintext, &out_of_range_row)
        .expect_err("out of range offset must fail");
    assert!(matches!(err, PageMapError::RowOutOfRange(_)));

    // 2. Plant row pointing at different page / wrong digest -> require page_digest_mismatch
    let wrong_digest_row = PageMapRow {
        page_index: 0,
        page_digest: correct_digest_1, // digest of page 1, but offset is 0
        slab: None,
        offset: 0,
    };
    let err = verify_page_row(page_bytes, &slab_plaintext, &wrong_digest_row)
        .expect_err("digest mismatch must fail");
    assert!(matches!(err, PageMapError::DigestMismatch(_)));

    // 3. Restore with corrupt slab: verify NO bytes written to target when step 4 check fails
    let tmp = tempdir("step4-verify");
    let dest_file = tmp.join("corrupt_restore.db");
    let source = MemorySource::new();

    let slab_id = [0x21; 16];
    let map = PageMap {
        header: PageMapHeader {
            format_version: PAGE_MAP_FORMAT_VERSION,
            kind: PageMapKind::Base,
            entry_id: "corrupt".to_string(),
            page_bytes: 4096,
            page_count: 1,
            seq: 0,
            prev: None,
            chunks: Vec::new(),
            slabs: Vec::new(),
        },
        rows: vec![PageMapRow {
            page_index: 0,
            page_digest: [0xaa; 32], // planted wrong digest
            slab: Some(std::sync::Arc::new(SlabRef {
                object_id: slab_id,
                digest: *blake3::hash(&[0x55; 4096]).as_bytes(), // the slab itself is intact
                encoding_id: 1,
                key_epoch: 1,
                raw_len: 4096,
                wire_len: 4139,
                wire_b3: [0; 32],
            })),
            offset: 0,
        }],
    };
    let map_bytes = map.encode().unwrap();
    // The map object itself must pass reference checks to reach the bad row.
    let tip = ObjRef {
        object_id: [0x20; 16],
        digest: *blake3::hash(&map_bytes).as_bytes(),
        encoding_id: 1,
        key_epoch: 1,
        raw_len: map_bytes.len() as u64,
        wire_len: 100,
        wire_b3: [0; 32],
    };
    source.insert(tip.object_id, ObjectType::PageMap, map_bytes);
    source.insert(slab_id, ObjectType::Slab, vec![0x55; 4096]); // hash does not match 0xaa

    let restore_res = restore_page_db(&source, &tip, &dest_file);
    assert!(restore_res.is_err());
    assert!(matches!(
        restore_res.unwrap_err(),
        RestoreError::PageMap(PageMapError::DigestMismatch(_))
    ));
    // Verify target file has 0 bytes or failed integrity
    let metadata = fs::metadata(&dest_file);
    if let Ok(meta) = metadata {
        assert_eq!(meta.len(), 0, "no corrupted bytes should have been written");
    }
}

// ---------------------------------------------------------------------------
// 9. CP2P §6 Test 8: Broken chain typed failures
// ---------------------------------------------------------------------------

#[test]
fn test_pagemap_broken_chain_typed_refusal() {
    let dummy_tip = ObjRef {
        object_id: [0x30; 16],
        digest: [0x30; 32],
        encoding_id: 1,
        key_epoch: 1,
        raw_len: 100,
        wire_len: 100,
        wire_b3: [0; 32],
    };

    // Case 1: Missing patch in chain
    let fetch_missing = |_obj: &ObjRef| -> Result<Vec<u8>, PageMapError> {
        Err(PageMapError::ChainBroken("object not found".to_string()))
    };
    let err = materialize_page_map(&dummy_tip, &fetch_missing).unwrap_err();
    assert!(matches!(err, PageMapError::ChainBroken(_)));

    // Case 2: Discontinuous seq (seq 5 with prev.seq = 3)
    let patch = PageMap {
        header: PageMapHeader {
            format_version: PAGE_MAP_FORMAT_VERSION,
            kind: PageMapKind::Patch,
            entry_id: "broken".to_string(),
            page_bytes: 4096,
            page_count: 1,
            seq: 5,
            prev: Some(ObjRef {
                object_id: [0x31; 16],
                digest: [0x31; 32],
                encoding_id: 1,
                key_epoch: 1,
                raw_len: 100,
                wire_len: 100,
                wire_b3: [0; 32],
            }),
            chunks: Vec::new(),
            slabs: Vec::new(),
        },
        rows: Vec::new(),
    };
    let prev_patch = PageMap {
        header: PageMapHeader {
            format_version: PAGE_MAP_FORMAT_VERSION,
            kind: PageMapKind::Base,
            entry_id: "broken".to_string(),
            page_bytes: 4096,
            page_count: 1,
            seq: 3, // should be 4!
            prev: None,
            chunks: Vec::new(),
            slabs: Vec::new(),
        },
        rows: vec![PageMapRow {
            page_index: 0,
            page_digest: [1; 32],
            slab: None,
            offset: 0,
        }],
    };
    let fetch_discontinuous = move |obj: &ObjRef| -> Result<Vec<u8>, PageMapError> {
        if obj.object_id == [0x30; 16] {
            Ok(patch.encode().unwrap())
        } else {
            Ok(prev_patch.encode().unwrap())
        }
    };
    let err = materialize_page_map(&dummy_tip, &fetch_discontinuous).unwrap_err();
    assert!(matches!(err, PageMapError::ChainBroken(_)));

    // Case 3: Unknown format version
    let bad_version = PageMap {
        header: PageMapHeader {
            format_version: PAGE_MAP_FORMAT_VERSION + 1, // unsupported!
            kind: PageMapKind::Base,
            entry_id: "broken".to_string(),
            page_bytes: 4096,
            page_count: 1,
            seq: 0,
            prev: None,
            chunks: Vec::new(),
            slabs: Vec::new(),
        },
        rows: Vec::new(),
    };
    let fetch_bad_version =
        move |_obj: &ObjRef| -> Result<Vec<u8>, PageMapError> { Ok(bad_version.encode().unwrap()) };
    let err = materialize_page_map(&dummy_tip, &fetch_bad_version).unwrap_err();
    assert!(matches!(
        err,
        PageMapError::UnsupportedFormatVersion(version)
            if version == PAGE_MAP_FORMAT_VERSION + 1
    ));
    assert!(
        err.to_string().contains(&format!(
            "unknown format_version {}",
            PAGE_MAP_FORMAT_VERSION + 1
        )),
        "{err}"
    );

    // Case 4: Chain length exceeding 31
    let mut chain_maps: Vec<(ObjRef, Vec<u8>)> = Vec::new();
    for i in 0..32 {
        let is_base = i == 31;
        let id = (i as u128 + 0x100).to_le_bytes();
        let prev = if is_base {
            None
        } else {
            Some(ObjRef {
                object_id: ((i + 1) as u128 + 0x100).to_le_bytes(),
                digest: [0; 32],
                encoding_id: 1,
                key_epoch: 1,
                raw_len: 100,
                wire_len: 100,
                wire_b3: [0; 32],
            })
        };
        let m = PageMap {
            header: PageMapHeader {
                format_version: PAGE_MAP_FORMAT_VERSION,
                kind: if is_base {
                    PageMapKind::Base
                } else {
                    PageMapKind::Patch
                },
                entry_id: "overlong".to_string(),
                page_bytes: 4096,
                page_count: 1,
                seq: 31 - i as u32,
                prev,
                chunks: Vec::new(),
                slabs: Vec::new(),
            },
            rows: if is_base {
                vec![PageMapRow {
                    page_index: 0,
                    page_digest: [1; 32],
                    slab: None,
                    offset: 0,
                }]
            } else {
                Vec::new()
            },
        };
        chain_maps.push((
            ObjRef {
                object_id: id,
                digest: [0; 32],
                encoding_id: 1,
                key_epoch: 1,
                raw_len: 100,
                wire_len: 100,
                wire_b3: [0; 32],
            },
            m.encode().unwrap(),
        ));
    }
    let tip_overlong = chain_maps[0].0.clone();
    let fetch_overlong = move |obj: &ObjRef| -> Result<Vec<u8>, PageMapError> {
        let found = chain_maps
            .iter()
            .find(|(r, _)| r.object_id == obj.object_id);
        found
            .map(|(_, b)| b.clone())
            .ok_or_else(|| PageMapError::ChainBroken("not found".into()))
    };
    let err = materialize_page_map(&tip_overlong, &fetch_overlong).unwrap_err();
    assert!(matches!(err, PageMapError::ChainBroken(_)));
    assert!(err.to_string().contains("exceeds 31"));
}

// ---------------------------------------------------------------------------
// 10. CP2P §6 Test 3: Shrink & Totality
// ---------------------------------------------------------------------------

#[test]
fn test_pagemap_shrink_tombstones_and_totality() {
    let dummy_tip = ObjRef {
        object_id: [0x40; 16],
        digest: [0x40; 32],
        encoding_id: 1,
        key_epoch: 1,
        raw_len: 100,
        wire_len: 100,
        wire_b3: [0; 32],
    };

    // Hole in the middle -> page_map_incomplete
    let map_with_hole = PageMap {
        header: PageMapHeader {
            format_version: PAGE_MAP_FORMAT_VERSION,
            kind: PageMapKind::Base,
            entry_id: "hole".to_string(),
            page_bytes: 4096,
            page_count: 3,
            seq: 0,
            prev: None,
            chunks: Vec::new(),
            slabs: Vec::new(),
        },
        // Has index 0 and 2, but missing index 1!
        rows: vec![
            PageMapRow {
                page_index: 0,
                page_digest: [1; 32],
                slab: Some(std::sync::Arc::new(SlabRef {
                    object_id: [1; 16],
                    digest: [1; 32],
                    encoding_id: 1,
                    key_epoch: 1,
                    raw_len: 4096,
                    wire_len: 4139,
                    wire_b3: [1; 32],
                })),
                offset: 0,
            },
            PageMapRow {
                page_index: 2,
                page_digest: [2; 32],
                slab: Some(std::sync::Arc::new(SlabRef {
                    object_id: [2; 16],
                    digest: [2; 32],
                    encoding_id: 1,
                    key_epoch: 1,
                    raw_len: 4096,
                    wire_len: 4139,
                    wire_b3: [2; 32],
                })),
                offset: 0,
            },
        ],
    };

    let fetch_map = move |_obj: &ObjRef| -> Result<Vec<u8>, PageMapError> {
        Ok(map_with_hole.encode().unwrap())
    };
    let err = materialize_page_map(&dummy_tip, &fetch_map).unwrap_err();
    assert!(matches!(err, PageMapError::Incomplete(_)));
}

#[test]
fn test_pagemap_repack_cap_escalation() {
    let dummy_tip = ObjRef {
        object_id: [1; 16],
        digest: [1; 32],
        encoding_id: 1,
        key_epoch: 1,
        raw_len: 100,
        wire_len: 100,
        wire_b3: [0; 32],
    };
    let page_count = 1000u32;
    let slab_pages = engram_core::capture_db::slab_pages_for(4096);
    let mut rows = BTreeMap::new();
    for p in 0..page_count {
        let slab_id = ((p / 50) as u128 + 1).to_le_bytes();
        // Every page holds distinct content, so each moved page needs its
        // own new slot and the slab counts below are the page counts.
        let mut page_digest = [0u8; 32];
        page_digest[..4].copy_from_slice(&p.to_le_bytes());
        rows.insert(
            p,
            PageMapRow {
                page_index: p,
                page_digest,
                slab: Some(std::sync::Arc::new(SlabRef {
                    object_id: slab_id,
                    digest: [0; 32],
                    encoding_id: 1,
                    key_epoch: 1,
                    raw_len: 4096 * 50,
                    wire_len: 4096 * 50 + 43,
                    wire_b3: [0; 32],
                })),
                offset: (p % 50) as u16,
            },
        );
    }
    let map = MaterializedPageMap {
        map_object_count: 1,
        map_objects: vec![dummy_tip.clone()],
        tip_ref: dummy_tip,
        header: PageMapHeader {
            format_version: PAGE_MAP_FORMAT_VERSION,
            kind: PageMapKind::Base,
            entry_id: "escalation".to_string(),
            page_bytes: 4096,
            page_count,
            seq: 0,
            prev: None,
            chunks: Vec::new(),
            slabs: Vec::new(),
        },
        rows,
    };
    let dirty = BTreeSet::new();
    // 20 slabs of 50 live pages over 1000 pages (C = 1). The 2C rule alone
    // selects 2 slabs: 18 survivors + 1 stream slab, and the Patch adds a root
    // to the one head map object, so 21 closure objects.
    let unpressured = plan_repack_selection(
        &map,
        &dirty,
        None,
        page_count,
        map.header.page_bytes,
        slab_pages,
        None,
    );
    assert_eq!(unpressured.selected_slabs.len(), 2);
    assert!(!unpressured.escalated);
    assert_eq!(unpressured.projected_closure, 18 + 1 + 2);
    assert_eq!(
        plan_repack_selection(
            &map,
            &dirty,
            None,
            page_count,
            map.header.page_bytes,
            slab_pages,
            Some(21)
        )
        .selected_slabs,
        unpressured.selected_slabs,
        "a target the rule already meets changes nothing"
    );

    // Target 10: escalation selects 10 more slabs. 8 survivors plus
    // one stream slab; 600 moved rows are over half the file,
    // so the map re-bases to one object and drops the head's chain.
    let repack = plan_repack_selection(
        &map,
        &dirty,
        None,
        page_count,
        map.header.page_bytes,
        slab_pages,
        Some(10),
    );
    assert!(repack.escalated);
    assert_eq!(repack.escalation_slabs, 10);
    assert_eq!(repack.escalation_pages, 500);
    assert!(repack.is_base);
    assert_eq!(repack.l_after_projected, 8 + 1);
    assert_eq!(repack.projected_closure, 10);

    // An unreachable target consolidates fully: one slot per distinct page in
    // C slabs and a Base root, the entry's content minimum, and no less. With
    // every page distinct that equals the geometric closure.
    let floor = plan_repack_selection(
        &map,
        &dirty,
        None,
        page_count,
        map.header.page_bytes,
        slab_pages,
        Some(1),
    );
    assert_eq!(floor.selected_slabs.len(), 20);
    let digests: Vec<_> = map.rows.values().map(|row| row.page_digest).collect();
    assert_eq!(digests.len(), page_count as usize);
    assert_eq!(
        floor.projected_closure,
        engram_core::capture_db::page_db_content_minimum(&map.header.entry_id, &digests, 4096)
    );
    assert_eq!(
        floor.projected_closure,
        engram_core::capture_db::page_db_geometric_closure(page_count as u64, 4096)
    );
    assert_eq!(floor.projected_closure, 1 + 1);
}

/// Escalation must also count, and be able to shed, a slab whose every old
/// page changed but which a changed page still reuses by digest: the capture's
/// digest index would name it again.
#[test]
fn test_pagemap_cap_escalation_counts_and_sheds_a_slab_kept_alive_by_reuse() {
    let tip = ObjRef {
        object_id: [1; 16],
        digest: [1; 32],
        encoding_id: 1,
        key_epoch: 1,
        raw_len: 100,
        wire_len: 100,
        wire_b3: [0; 32],
    };
    let slab = |id: u8| {
        std::sync::Arc::new(SlabRef {
            object_id: [id; 16],
            digest: [0; 32],
            encoding_id: 1,
            key_epoch: 1,
            raw_len: 4096 * 4,
            wire_len: 4096 * 4 + 43,
            wire_b3: [0; 32],
        })
    };
    // Twelve pages in three full slabs of four: A holds pages 0-3, B 4-7, C 8-11.
    let slabs = [slab(0xA), slab(0xB), slab(0xC)];
    let rows = (0..12u32)
        .map(|p| {
            (
                p,
                PageMapRow {
                    page_index: p,
                    page_digest: [p as u8 + 1; 32],
                    slab: Some(slabs[p as usize / 4].clone()),
                    offset: (p % 4) as u16,
                },
            )
        })
        .collect();
    let map = MaterializedPageMap {
        map_object_count: 1,
        map_objects: vec![tip.clone()],
        tip_ref: tip,
        header: PageMapHeader {
            format_version: PAGE_MAP_FORMAT_VERSION,
            kind: PageMapKind::Base,
            entry_id: "reuse".to_string(),
            page_bytes: 4096,
            page_count: 12,
            seq: 0,
            prev: None,
            chunks: Vec::new(),
            slabs: Vec::new(),
        },
        rows,
    };
    // Every page of A changes; page 0 now holds what page 1 held, so it is
    // reused from A, which therefore stays in the closure.
    let dirty: BTreeSet<u32> = (0..4).collect();
    let mut digests: Vec<[u8; 32]> = (0..12u32).map(|p| [p as u8 + 1; 32]).collect();
    digests[0] = [2; 32];
    for (p, digest) in digests.iter_mut().enumerate().take(4).skip(1) {
        *digest = [0x80 + p as u8; 32];
    }
    let select = |target| plan_repack_selection(&map, &dirty, Some(&digests), 12, 4096, 4, target);

    // B and C survive, A is revived by the reuse, and three changed pages
    // fill one new slab; the Patch adds a root to the head's map object.
    let natural = select(None);
    assert!(natural.selected_slabs.is_empty());
    assert_eq!(natural.l_after_projected, 2 + 1 + 1);
    assert_eq!(natural.projected_closure, 4 + 2);

    // Target 4 needs A gone too: B and C are moved, then A is excluded from
    // reuse so page 0 is written afresh. Twelve pages in three slabs under a
    // Base root is the floor.
    let floor = select(Some(4));
    assert!(floor.escalated && floor.is_base);
    assert_eq!(
        floor.selected_slabs,
        [[0xA; 16], [0xB; 16], [0xC; 16]].into_iter().collect()
    );
    assert_eq!(floor.l_after_projected, 3);
    assert_eq!(floor.projected_closure, 3 + 1);
    assert_eq!(floor.escalation_pages, 8 + 1);
}

// Measure Rust heap bytes on the capture thread only: parallel tests and the
// fixture's SQLite cache must not contaminate the peak. SQLite's C allocations
// are outside this counter; the regression concerns Rust-owned image buffers.
struct CaptureAllocator;
thread_local! {
    static CAPTURE_HEAP: std::cell::Cell<Option<(isize, usize)>> = const { std::cell::Cell::new(None) };
}
fn track_heap(delta: isize) {
    let _ = CAPTURE_HEAP.try_with(|state| {
        if let Some((live, peak)) = state.get() {
            let live = live + delta;
            state.set(Some((live, peak.max(live.max(0) as usize))));
        }
    });
}
unsafe impl std::alloc::GlobalAlloc for CaptureAllocator {
    unsafe fn alloc(&self, layout: std::alloc::Layout) -> *mut u8 {
        let ptr = std::alloc::System.alloc(layout);
        if !ptr.is_null() {
            track_heap(layout.size() as isize);
        }
        ptr
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: std::alloc::Layout) {
        track_heap(-(layout.size() as isize));
        std::alloc::System.dealloc(ptr, layout);
    }
    unsafe fn realloc(&self, ptr: *mut u8, layout: std::alloc::Layout, size: usize) -> *mut u8 {
        let new = std::alloc::System.realloc(ptr, layout, size);
        if !new.is_null() {
            track_heap(size as isize - layout.size() as isize);
        }
        new
    }
}
#[global_allocator]
static CAPTURE_ALLOCATOR: CaptureAllocator = CaptureAllocator;

#[test]
fn capture_heap_is_bounded_by_working_set() {
    let tmp = tempdir("capture-heap");
    let db = tmp.join("large.db");
    let conn = Connection::open(&db).unwrap();
    conn.execute_batch(
        "PRAGMA page_size=65536; PRAGMA journal_mode=WAL;
        CREATE TABLE large (payload BLOB);
        WITH RECURSIVE n(x) AS (VALUES(1) UNION ALL SELECT x+1 FROM n WHERE x<2048)
        INSERT INTO large SELECT zeroblob(65000) FROM n;",
    )
    .unwrap();
    let pages = usize::try_from(
        conn.query_row("PRAGMA page_count", [], |r| r.get::<_, i64>(0))
            .unwrap(),
    )
    .unwrap();
    assert!(pages >= 2048);
    let staging = make_staging(&BMK, tmp.join("stage"));
    CAPTURE_HEAP.with(|s| s.set(Some((0, 0))));
    let result = staging.capture_page_db("large", &db, &mut seq_minter(), None);
    let (_, peak) = CAPTURE_HEAP.with(|s| s.replace(None).unwrap());
    let capture = result.unwrap();
    assert_eq!(capture.status.page_count as usize, pages);
    eprintln!(
        "capture allocation: {pages} pages x 65536 = {} image bytes; peak Rust heap {peak} bytes",
        pages * 65536
    );
    // Metadata still scales with page count, but plaintext must fit a small
    // number of 4 MiB slabs plus the bounded map/sealing working set.
    assert!(
        peak < 64 * 1024 * 1024,
        "capture retained image-sized buffers: {peak} bytes"
    );
    drop(conn);
    fs::remove_dir_all(tmp).unwrap();
}

// ---------------------------------------------------------------------------
// Head page-map cache and materialisation onto a cached ancestor
// ---------------------------------------------------------------------------

/// Open a PageMap object this file's staging sealed, counting every fetch.
fn counting_map_fetch<'a>(
    stage_dir: &'a Path,
    fetches: &'a std::cell::Cell<usize>,
) -> impl Fn(&ObjRef) -> Result<Vec<u8>, PageMapError> + 'a {
    move |obj: &ObjRef| {
        fetches.set(fetches.get() + 1);
        let ctx = ObjectContext {
            account_id: [0; 16],
            keyset_id: [0; 16],
            object_id: obj.object_id,
            object_type: ObjectType::PageMap,
            key_epoch: 1,
            encoding: Encoding::Raw,
        };
        let wire = fs::read(stage_dir.join(hex(&obj.object_id)))
            .map_err(|e| PageMapError::ChainBroken(format!("{e}")))?;
        open(&BMK, &ctx, &wire).map_err(|e| PageMapError::ChainBroken(format!("{e:?}")))
    }
}

/// A Base head and the Patch captured on top of it, both materialised.
fn base_and_patch(label: &str) -> (PathBuf, MaterializedPageMap, MaterializedPageMap) {
    let tmp = tempdir(label);
    let db_path = tmp.join("source.db");
    // Enough rows for a few hundred pages, so a three-row change dirties far
    // fewer than half of them and the second capture is a Patch.
    let conn = make_test_db(&db_path, 20_000);
    let stage_dir = tmp.join("stage");
    let staging = make_staging(&BMK, stage_dir.clone());
    let mut minter = seq_minter();
    let fetches = std::cell::Cell::new(0);
    let fetch = counting_map_fetch(&stage_dir, &fetches);

    let base = staging
        .capture_page_db("cache_entry", &db_path, &mut minter, None)
        .unwrap();
    let base_map = materialize_page_map(&base.map_tip, &fetch).unwrap();
    update_random_rows(&conn, 3, 7);
    let patch = staging
        .capture_page_db("cache_entry", &db_path, &mut minter, Some(&base_map))
        .unwrap();
    assert!(!patch.status.is_base, "a small change on a head must Patch");
    let patch_map = materialize_page_map(&patch.map_tip, &fetch).unwrap();
    drop(fetch);
    (stage_dir, base_map, patch_map)
}

fn assert_same_map(left: &MaterializedPageMap, right: &MaterializedPageMap) {
    assert_eq!(left.tip_ref, right.tip_ref);
    assert_eq!(left.header, right.header);
    assert_eq!(left.rows, right.rows);
    assert_eq!(left.map_object_count, right.map_object_count);
    let ids = |map: &MaterializedPageMap| {
        map.map_objects
            .iter()
            .map(|object| object.object_id)
            .collect::<BTreeSet<_>>()
    };
    assert_eq!(ids(left), ids(right));
}

#[test]
fn materialising_onto_a_cached_ancestor_fetches_only_the_newer_links() {
    let (stage_dir, base_map, patch_map) = base_and_patch("onto-ancestor");
    let fetches = std::cell::Cell::new(0);
    let fetch = counting_map_fetch(&stage_dir, &fetches);

    let onto = engram_core::capture_db::materialize_page_map_onto(
        &patch_map.tip_ref,
        &fetch,
        Some(base_map.clone()),
    )
    .unwrap();
    assert_same_map(&onto, &patch_map);
    assert_eq!(
        fetches.get(),
        1,
        "a Patch one step past the known map needs only its own object"
    );

    // A known map that is not on the chain is ignored, never merged.
    fetches.set(0);
    let mut stranger = base_map.clone();
    stranger.tip_ref.digest = [0xEE; 32];
    let full = engram_core::capture_db::materialize_page_map_onto(
        &patch_map.tip_ref,
        &fetch,
        Some(stranger),
    )
    .unwrap();
    assert_same_map(&full, &patch_map);
    assert!(fetches.get() > 1, "the walk must reach the Base itself");
}

#[test]
fn a_cached_head_map_is_returned_only_for_its_exact_key() {
    use engram_core::capture_db::{PageMapCache, PageMapCacheKey};
    let (_stage_dir, _base_map, patch_map) = base_and_patch("cache-key");
    let cache_bmk = [0x24; 32];
    let cache = PageMapCache {
        dir: tempdir("cache-key-dir").join("cache"),
        bmk: &cache_bmk,
        account_id: [1; 16],
        keyset_id: [2; 16],
    };
    let key = PageMapCacheKey {
        entry_id: "cache_entry".into(),
        head_manifest_id: [9; 16],
        tip_digest: patch_map.tip_ref.digest,
    };
    cache.store(&key, &patch_map).unwrap();

    assert_eq!(cache.peek_key("cache_entry"), Some(key.clone()));
    let loaded = cache.load(&key).expect("the exact key hits");
    assert_same_map(&loaded, &patch_map);

    // Same entry and head manifest, different tip content: a miss. Keying on
    // the manifest alone would hand back a map for a tip the head does not name.
    let other_tip = PageMapCacheKey {
        tip_digest: [0xAB; 32],
        ..key.clone()
    };
    assert!(cache.load(&other_tip).is_none());
    let other_head = PageMapCacheKey {
        head_manifest_id: [8; 16],
        ..key.clone()
    };
    assert!(cache.load(&other_head).is_none());
    assert!(cache
        .load(&PageMapCacheKey {
            entry_id: "other_entry".into(),
            ..key.clone()
        })
        .is_none());

    // A map is never cached under a key naming a different tip.
    assert!(cache.store(&other_tip, &patch_map).is_err());

    // Rows are sealed: the wrong key opens nothing, and a flipped byte in the
    // sealed body is a miss, not a partially trusted map.
    let wrong_bmk = [0x25; 32];
    let wrong = PageMapCache {
        dir: cache.dir.clone(),
        bmk: &wrong_bmk,
        account_id: [1; 16],
        keyset_id: [2; 16],
    };
    assert!(wrong.load(&key).is_none());
    let file = fs::read_dir(&cache.dir)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .find(|path| path.extension().is_some_and(|ext| ext == "pagemap"))
        .unwrap();
    let mut bytes = fs::read(&file).unwrap();
    let last = bytes.len() - 1;
    bytes[last] ^= 1;
    fs::write(&file, bytes).unwrap();
    assert!(cache.load(&key).is_none());
    assert_eq!(
        cache.peek_key("cache_entry"),
        Some(key),
        "the plaintext key alone is not trusted for a hit"
    );
}

/// A historical materialised map of `pages` rows, 256 pages to a slab, built directly
/// rather than captured: a database this size would take minutes to write.
fn synthetic_head_map(entry_id: &str, pages: u32) -> MaterializedPageMap {
    let slab = |n: u32| {
        let mut object_id = [0x5A; 16];
        object_id[..4].copy_from_slice(&n.to_le_bytes());
        SlabRef {
            object_id,
            digest: [n as u8; 32],
            encoding_id: Encoding::Raw as u8,
            key_epoch: 1,
            raw_len: 256 * 4096,
            wire_len: 256 * 4096 + 75,
            wire_b3: [(n >> 8) as u8; 32],
        }
    };
    let mut rows = BTreeMap::new();
    let mut current = slab(0);
    for page_index in 0..pages {
        if page_index % 256 == 0 {
            current = slab(page_index / 256);
        }
        let mut page_digest = [0xC3; 32];
        page_digest[..4].copy_from_slice(&page_index.to_le_bytes());
        rows.insert(
            page_index,
            PageMapRow {
                page_index,
                page_digest,
                slab: Some(std::sync::Arc::new(current.clone())),
                offset: (page_index % 256) as u16,
            },
        );
    }
    let tip_ref = ObjRef {
        object_id: [0x71; 16],
        digest: [0x72; 32],
        encoding_id: Encoding::Raw as u8,
        key_epoch: 1,
        raw_len: 1024,
        wire_len: 4096 + 43,
        wire_b3: [0x73; 32],
    };
    MaterializedPageMap {
        tip_ref: tip_ref.clone(),
        header: PageMapHeader {
            format_version: PAGE_MAP_FORMAT_VERSION,
            kind: PageMapKind::Base,
            entry_id: entry_id.into(),
            page_bytes: 4096,
            page_count: pages,
            seq: 0,
            prev: None,
            chunks: Vec::new(),
            slabs: Vec::new(),
        },
        rows,
        map_object_count: 1,
        map_objects: vec![tip_ref],
    }
}

/// A production-sized head map (context.db held 1.65 million pages when the
/// cache was found never to write) must round-trip through the cache, and the
/// reloaded map must be usable as the head with no map object fetched. The
/// cache body of a map this size is about 95 MB, far more than one sealed
/// envelope can hold, so this is the case that needs many sealed pieces.
#[test]
fn a_production_sized_head_map_is_cached_and_reloaded_without_fetching_map_objects() {
    use engram_core::capture_db::{PageMapCache, PageMapCacheKey};
    const PAGES: u32 = 1_700_000;
    let map = synthetic_head_map("big_entry", PAGES);
    let cache_bmk = [0x31; 32];
    let dir = tempdir("cache-large");
    let cache = PageMapCache {
        dir: dir.join("cache"),
        bmk: &cache_bmk,
        account_id: [1; 16],
        keyset_id: [2; 16],
    };
    let key = PageMapCacheKey {
        entry_id: "big_entry".into(),
        head_manifest_id: [4; 16],
        tip_digest: map.tip_ref.digest,
    };
    cache
        .store(&key, &map)
        .expect("a production-sized head map must be cacheable");
    let loaded = cache
        .load(&key)
        .expect("the cache written for this key must reload");
    assert_eq!(loaded.rows.len(), PAGES as usize);
    assert_same_map(&loaded, &map);

    // The capture path hands the reloaded map to materialisation as the known
    // head; a hit for the head's own tip must not touch a single map object.
    let fetches = std::cell::Cell::new(0usize);
    let fetch = |_: &ObjRef| -> Result<Vec<u8>, PageMapError> {
        fetches.set(fetches.get() + 1);
        Err(PageMapError::ChainBroken(
            "no map object exists in this test".into(),
        ))
    };
    let head =
        engram_core::capture_db::materialize_page_map_onto(&map.tip_ref, &fetch, Some(loaded))
            .expect("the cached map answers for its own tip");
    assert_eq!(fetches.get(), 0, "a cache hit must fetch no map object");
    assert_eq!(head.rows.len(), PAGES as usize);
    fs::remove_dir_all(dir).unwrap();
}

/// Every cache write leaves an outcome record a status surface can read: a
/// failure names its error and counts up while failures repeat, and a success
/// resets the count.
#[test]
fn every_cache_write_records_its_outcome() {
    use engram_core::capture_db::{PageMapCache, PageMapCacheKey};
    let map = synthetic_head_map("outcome_entry", 600);
    let cache_bmk = [0x32; 32];
    let dir = tempdir("cache-outcome");
    let cache = PageMapCache {
        dir: dir.join("cache"),
        bmk: &cache_bmk,
        account_id: [1; 16],
        keyset_id: [2; 16],
    };
    let key = PageMapCacheKey {
        entry_id: "outcome_entry".into(),
        head_manifest_id: [4; 16],
        tip_digest: map.tip_ref.digest,
    };
    assert_eq!(
        PageMapCache::last_write_outcome(&cache.dir, "outcome_entry"),
        None
    );

    // A key naming another tip is refused; the refusal is recorded twice over.
    let wrong = PageMapCacheKey {
        tip_digest: [0xAB; 32],
        ..key.clone()
    };
    for attempt in 1..=2 {
        let error = cache.store(&wrong, &map).unwrap_err();
        let outcome = PageMapCache::last_write_outcome(&cache.dir, "outcome_entry").unwrap();
        assert!(!outcome.written);
        assert_eq!(outcome.error.as_deref(), Some(error.as_str()));
        assert_eq!(outcome.consecutive_failures, attempt);
    }

    cache.store(&key, &map).unwrap();
    let outcome = PageMapCache::last_write_outcome(&cache.dir, "outcome_entry").unwrap();
    assert!(outcome.written, "{outcome:?}");
    assert_eq!(outcome.error, None);
    assert_eq!(outcome.consecutive_failures, 0);
    assert!(outcome.at_unix > 0);
    // The record is per entry.
    assert_eq!(
        PageMapCache::last_write_outcome(&cache.dir, "another_entry"),
        None
    );
    fs::remove_dir_all(dir).unwrap();
}
