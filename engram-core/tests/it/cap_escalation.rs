//! Cap escalation for PageDb captures (`CLOUD_PLANE_V2_PAGEMAP.md` §4).
//!
//! When a generation's projected closure would exceed the limit, each PageDb
//! capture extends its repack selection past the ordinary `2C` rule until it
//! fits its share of the budget, and a capture is refused only when full
//! consolidation cannot fit. The limits here are small so that databases of
//! a few megabytes reproduce the pressure the live fleet puts on the real
//! limit.

#![cfg(feature = "capture-db")]

use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use rusqlite::Connection;

use engram_core::capture_db::{
    page_db_content_minimum, page_db_geometric_closure, MaterializedPageMap, PageMapError,
};
use engram_core::catalog::{
    CaptureMechanism, CapturePlan, CursorAuthority, EntryRoot, PlannedEntry, WriterInteraction,
};
use engram_core::commit::ObjRef;
use engram_core::dedup::DedupMap;
use engram_core::envelope::{open, Encoding, ObjectContext, ObjectType};
use engram_core::restore::{restore_page_db, ChunkSource, RestoreError};
use engram_core::staging::{
    generation_closure_within, BudgetedHeadMaps, CaptureHoldContext, CapturePass, CaptureRoots,
    HeadMapSource, Journal, NoCaptureHold, PageDbClosureBudget, PageDbClosureCap, PageDbHeadMaps,
    StageError, Staging,
};

const BMK: [u8; 32] = [0x42; 32];

fn tempdir(label: &str) -> PathBuf {
    static COUNTER: AtomicU64 = AtomicU64::new(1);
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir =
        std::env::temp_dir().join(format!("cap-escalation-{label}-{n}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Object ids unique across every capture of a test process.
fn mint() -> [u8; 16] {
    static NEXT: AtomicU64 = AtomicU64::new(1);
    let mut id = [0xCE; 16];
    id[..8].copy_from_slice(&NEXT.fetch_add(1, Ordering::Relaxed).to_le_bytes());
    id
}

fn staging(dir: &Path) -> Staging<'static> {
    Staging {
        bmk: &BMK,
        chunker_bmk_epoch0: &BMK,
        account_id: [0; 16],
        keyset_id: [0; 16],
        key_epoch: 1,
        dir: dir.to_path_buf(),
    }
}

struct StagedSource(PathBuf);

impl ChunkSource for StagedSource {
    fn fetch(&self, object: &ObjRef, object_type: ObjectType) -> Result<Vec<u8>, RestoreError> {
        let wire = fs::read(self.0.join(hex(&object.object_id)))
            .map_err(|_| RestoreError::ObjectCorrupt(object.object_id))?;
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

/// The database image as SQLite presents it (WAL frames included).
fn source_image(path: &Path) -> Vec<u8> {
    let conn = Connection::open(path).unwrap();
    let mut statement = conn
        .prepare("SELECT data FROM sqlite_dbpage ORDER BY pgno")
        .unwrap();
    statement
        .query_map([], |row| row.get::<_, Vec<u8>>(0))
        .unwrap()
        .flat_map(Result::unwrap)
        .collect()
}

fn mask_sqlite_header(bytes: &mut [u8]) {
    // Offsets 27 and 95 are the change counter and version-valid-for, which
    // restore does not reproduce.
    for offset in [27, 95] {
        if bytes.len() > offset {
            bytes[offset] = 0;
        }
    }
}

fn payload(db: &str, id: i64, round: u64) -> Vec<u8> {
    let mut out = Vec::with_capacity(900);
    let mut hasher = blake3::Hasher::new();
    hasher.update(db.as_bytes());
    hasher.update(&id.to_le_bytes());
    hasher.update(&round.to_le_bytes());
    let mut reader = hasher.finalize_xof();
    out.resize(900, 0);
    reader.fill(&mut out);
    out
}

/// A WAL database of `rows` rows of 900 bytes (about four per 4 KiB page),
/// with `secure_delete` on so freed pages are zero-filled: identical pages at
/// different indices, which a capture reuses by digest.
fn make_db(path: &Path, db: &str, rows: i64) -> Connection {
    let conn = Connection::open(path).unwrap();
    conn.execute_batch(
        "PRAGMA journal_mode = WAL;
         PRAGMA page_size = 4096;
         PRAGMA secure_delete = ON;
         CREATE TABLE t (id INTEGER PRIMARY KEY, payload BLOB NOT NULL);",
    )
    .unwrap();
    conn.execute_batch("BEGIN").unwrap();
    for id in 1..=rows {
        conn.execute(
            "INSERT INTO t (id, payload) VALUES (?1, ?2)",
            (id, payload(db, id, 0)),
        )
        .unwrap();
    }
    conn.execute_batch("COMMIT").unwrap();
    // Kept open by the caller: closing the last connection checkpoints and
    // removes the -wal file, and capture refuses a WAL database without it.
    conn
}

/// Rewrite every row whose id falls in one residue class: a scattered set of
/// pages, different each round, so earlier slabs lose some pages and keep the
/// rest (the fragmentation that makes a database's slab count exceed `C`).
fn churn(conn: &Connection, db: &str, round: u64, modulus: i64) {
    conn.execute_batch("BEGIN").unwrap();
    let residue = (round as i64 * 7) % modulus;
    let ids: Vec<i64> = conn
        .prepare("SELECT id FROM t WHERE id % ?1 = ?2")
        .unwrap()
        .query_map((modulus, residue), |row| row.get(0))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    for id in ids {
        conn.execute(
            "UPDATE t SET payload = ?1 WHERE id = ?2",
            (payload(db, id, round), id),
        )
        .unwrap();
    }
    conn.execute_batch("COMMIT").unwrap();
}

/// Delete a run of rows. With `secure_delete` the freed pages are zeroed, so
/// several indices share one digest and the next capture reuses one of them.
fn free_pages(conn: &Connection, from: i64, to: i64) {
    conn.execute("DELETE FROM t WHERE id BETWEEN ?1 AND ?2", (from, to))
        .unwrap();
}

/// The published head's maps, as the module's `PublishedHeadMaps` supplies
/// them, held in memory.
#[derive(Default)]
struct Heads(BTreeMap<String, MaterializedPageMap>);

impl PageDbHeadMaps for Heads {
    fn head_map(
        &mut self,
        entry_id: &str,
    ) -> Result<Option<(MaterializedPageMap, HeadMapSource)>, PageMapError> {
        Ok(self
            .0
            .get(entry_id)
            .cloned()
            .map(|map| (map, HeadMapSource::Staging)))
    }
}

struct Fleet {
    source: PathBuf,
    stage: PathBuf,
    plan: CapturePlan,
    heads: Heads,
    page_dbs: Vec<(String, PathBuf)>,
    _connections: Vec<Connection>,
}

fn planned(entry_id: &str, mechanism: CaptureMechanism, rel_path: &str) -> PlannedEntry {
    PlannedEntry {
        entry_id: entry_id.to_string(),
        mechanism,
        reason: None,
        rel_path: PathBuf::from(rel_path),
        root: EntryRoot::Data,
        cursor_authority: CursorAuthority::Offset,
        writer_interaction: match mechanism {
            CaptureMechanism::PageDb => WriterInteraction::ReadTransactionLive,
            _ => WriterInteraction::None,
        },
        export_contract: None,
        validate_hook: None,
        exclude_tables: Vec::new(),
        capture: None,
    }
}

/// Three PageDb databases of different sizes, fragmented by `rounds` of
/// scattered churn (each round captured and made the head), plus a filetree
/// of 24 small files that costs one object per file. The last churn is left
/// uncaptured: it is what the generation under test captures.
fn fleet(label: &str, rounds: u64) -> Fleet {
    let root = tempdir(label);
    let source = root.join("source");
    let stage = root.join("stage");
    fs::create_dir_all(source.join("files")).unwrap();
    for n in 0..24 {
        fs::write(
            source.join(format!("files/f{n:02}.txt")),
            format!("file {n}\n"),
        )
        .unwrap();
    }
    // One file too large to pack, so the filetree's closure has chunks that
    // its pack reserve does not cover and that are charged exactly.
    let mut state = 0x9e37_79b9_7f4a_7c15u64;
    let large: Vec<u8> = (0..3 * 1024 * 1024)
        .map(|_| {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            (state >> 56) as u8
        })
        .collect();
    fs::write(source.join("files/large.bin"), large).unwrap();
    // Rows are about four to a page: `big` spans more than one page-map leaf
    // (2,048 rows), so Base and Patch maps split into several objects.
    let specs = [
        ("big", 12_000i64, 53i64),
        ("mid", 4_800, 41),
        ("small", 2_400, 29),
    ];
    let st = staging(&stage);
    let mut heads = Heads::default();
    let mut page_dbs = Vec::new();
    let mut connections = Vec::new();
    for (name, rows, modulus) in specs {
        let path = source.join(format!("{name}.db"));
        let conn = make_db(&path, name, rows);
        let entry_id = format!("fleet/{name}");
        let mut head: Option<MaterializedPageMap> = None;
        for round in 1..=rounds {
            let capture = st
                .capture_page_db(&entry_id, &path, &mut mint, head.as_ref())
                .unwrap();
            head = Some(st.materialize_head_map(&capture.map_tip).unwrap());
            churn(&conn, name, round, modulus);
        }
        // Freed, zero-filled pages give the capture under test pages it can
        // reuse from the head by digest.
        free_pages(&conn, rows / 2, rows / 2 + 40);
        heads.0.insert(entry_id.clone(), head.unwrap());
        page_dbs.push((entry_id, path));
        connections.push(conn);
    }
    let plan = CapturePlan {
        module_id: "fleet".to_string(),
        include: std::iter::once(planned("fleet/files", CaptureMechanism::Filetree, "files"))
            .chain(page_dbs.iter().map(|(entry_id, path)| {
                planned(
                    entry_id,
                    CaptureMechanism::PageDb,
                    path.file_name().unwrap().to_str().unwrap(),
                )
            }))
            .collect(),
        excluded: Default::default(),
        excluded_filetrees: Vec::new(),
    };
    Fleet {
        source,
        stage,
        plan,
        heads,
        page_dbs,
        _connections: connections,
    }
}

/// Closure objects by entry, counted as the module's generation gate counts
/// them: distinct objects of each entry's publication closure.
fn closure_by_entry(journal: &Journal) -> BTreeMap<String, u64> {
    engram_core::publish::publication_closure(journal, &DedupMap::default())
        .into_iter()
        .map(|(entry_id, references)| {
            let distinct: HashSet<[u8; 16]> = references.iter().map(|r| r.object_id).collect();
            (entry_id, distinct.len() as u64)
        })
        .collect()
}

fn capture_pass(
    stage: &Path,
    source: &Path,
    plan: &CapturePlan,
    head_maps: &mut dyn PageDbHeadMaps,
    pass: CapturePass,
) -> Result<Journal, StageError> {
    staging(stage).capture_pass_uncommitted(
        plan,
        CaptureRoots::data(source),
        &mut mint,
        None,
        CaptureHoldContext {
            hold: &mut NoCaptureHold,
            capture_id: "",
        },
        head_maps,
        pass,
    )
}

/// A fleet capture as the module runs it: the minimum-closure preflight, the
/// unbudgeted entries, then every filetree and every PageDb entry under its
/// budget share. Returns the journal and the objects the budget charged.
fn capture_escalated(fleet: &mut Fleet, limit: u64) -> Result<(Journal, u64), StageError> {
    let roots = CaptureRoots::data(&fleet.source);
    let mut needs = roots.page_db_closure_needs(&fleet.plan, &BTreeMap::new())?;
    needs.extend(roots.filetree_pack_reserves(&fleet.plan)?);
    PageDbClosureBudget::new(limit, &BTreeMap::new(), needs.clone())?;
    let mut journal = capture_pass(
        &fleet.stage,
        &fleet.source,
        &fleet.plan,
        &mut fleet.heads,
        CapturePass::Unbudgeted,
    )?;
    let budget = PageDbClosureBudget::new(limit, &closure_by_entry(&journal), needs)?;
    let mut budgeted = BudgetedHeadMaps::new(&mut fleet.heads, budget);
    for pass in [CapturePass::FiletreeOnly, CapturePass::PageDbOnly] {
        let captured = capture_pass(
            &fleet.stage,
            &fleet.source,
            &fleet.plan,
            &mut budgeted,
            pass,
        )?;
        journal.entries.extend(captured.entries);
        journal.page_db.extend(captured.page_db);
        journal.filetree.extend(captured.filetree);
    }
    let charged = budgeted.budget.used();
    Ok((journal, charged))
}

fn tip(journal: &Journal, entry_id: &str) -> ObjRef {
    let reference = &journal.entries[entry_id][0].chunks[0];
    ObjRef {
        object_id: reference.object_id,
        digest: reference.digest,
        encoding_id: reference.encoding_id,
        key_epoch: reference.key_epoch,
        raw_len: reference.raw_len,
        wire_len: reference.wire_len.unwrap(),
        wire_b3: reference.wire_b3.unwrap(),
    }
}

fn assert_restores_byte_exact(fleet: &Fleet, journal: &Journal, label: &str) {
    for (entry_id, path) in &fleet.page_dbs {
        let dest = fleet.stage.parent().unwrap().join(format!(
            "restored-{label}-{}",
            path.file_name().unwrap().to_str().unwrap()
        ));
        restore_page_db(
            &StagedSource(fleet.stage.clone()),
            &tip(journal, entry_id),
            &dest,
        )
        .unwrap_or_else(|error| panic!("restore {entry_id}: {error:?}"));
        let mut restored = fs::read(&dest).unwrap();
        let mut expected = source_image(path);
        mask_sqlite_header(&mut restored);
        mask_sqlite_header(&mut expected);
        assert!(
            restored == expected,
            "{entry_id}: restore from the {label} generation is not byte-exact"
        );
    }
}

/// Bytes this entry's capture wrote to staging: the wire size of every object
/// in its closure that was sealed by this capture rather than reused.
fn staged_bytes(journal: &Journal, entry_id: &str) -> u64 {
    engram_core::staging::entry_closure(&journal.entries[entry_id])
        .filter(|reference| reference.staged_locally)
        .map(|reference| reference.wire_len.unwrap_or(0))
        .sum()
}

#[test]
fn fleet_over_the_limit_fits_by_escalation_and_restores_byte_exact() {
    let mut fleet = fleet("fleet", 7);
    let needs = CaptureRoots::data(&fleet.source)
        .page_db_closure_needs(&fleet.plan, &BTreeMap::new())
        .unwrap();
    // With no earlier capture to learn from, each estimate is the geometric
    // closure, one slot per page, which full consolidation never exceeds.
    let minimum: u64 = needs.values().map(|need| need.estimate).sum();

    // Without escalation: the ordinary repack rule only.
    let unescalated = capture_pass(
        &fleet.stage,
        &fleet.source,
        &fleet.plan,
        &mut fleet.heads,
        CapturePass::All,
    )
    .unwrap();
    let unescalated_counts = closure_by_entry(&unescalated);
    let unescalated_total: u64 = unescalated_counts.values().sum();
    let fixed = unescalated_counts["fleet/files"];
    let files = unescalated.filetree["fleet/files"];
    assert_eq!(
        (files.packs_written, files.members_packed, files.large_files),
        (1, 24, 1),
        "the 24 small files share one pack; the large file is chunked"
    );
    assert!(fixed > 2, "the large file must take several chunks");
    assert!(
        unescalated_total > fixed + minimum + 20,
        "the fixture must leave escalation room to work: {unescalated_total} unescalated, \
         {} fully consolidated",
        fixed + minimum
    );
    // A limit halfway between the fully consolidated fleet and the
    // unescalated one: the ordinary rule does not fit and the gate refuses.
    let limit = fixed + minimum + (unescalated_total - fixed - minimum) / 2;
    let refusal = generation_closure_within(&unescalated_counts, limit).unwrap_err();
    assert_eq!(refusal.used, unescalated_total);

    // With escalation the same generation fits.
    let (journal, charged) = capture_escalated(&mut fleet, limit).unwrap();
    let counts = closure_by_entry(&journal);
    let gate = generation_closure_within(&counts, limit)
        .unwrap_or_else(|refusal| panic!("escalated generation refused: {refusal}"));
    assert!(gate.used <= limit);

    // Gate and escalation agree exactly: the gate's total is what the budget
    // charged, and each PageDb entry's count is the closure its selection
    // projected before any page was sealed.
    assert_eq!(gate.used, charged);
    let mut fired = 0;
    for (entry_id, _) in &fleet.page_dbs {
        let status = journal.page_db[entry_id];
        let escalation = status
            .cap_escalation
            .expect("every PageDb capture has a share");
        assert_eq!(status.closure_objects, counts[entry_id], "{entry_id}");
        assert_eq!(escalation.projected_closure, counts[entry_id], "{entry_id}");
        assert_eq!(
            escalation.unescalated_closure, unescalated_counts[entry_id],
            "{entry_id}: the unescalated projection is what the ordinary rule produced"
        );
        assert!(
            escalation.projected_closure <= escalation.limit,
            "{entry_id}"
        );
        if escalation.fired {
            fired += 1;
            // A Base that drops the predecessor maps can fit on its own.
            assert!(escalation.slabs_repacked > 0 || status.is_base);
        }
        eprintln!(
            "{entry_id}: closure {} -> {} (target {}, limit {}), escalation repacked {} slabs \
             and moved {} pages; staged {} -> {} bytes",
            escalation.unescalated_closure,
            escalation.projected_closure,
            escalation.target,
            escalation.limit,
            escalation.slabs_repacked,
            escalation.pages_moved,
            staged_bytes(&unescalated, entry_id),
            staged_bytes(&journal, entry_id),
        );
    }
    assert!(fired > 0, "the limit must make escalation fire");

    assert_restores_byte_exact(&fleet, &unescalated, "unescalated");
    assert_restores_byte_exact(&fleet, &journal, "escalated");
}

#[test]
fn a_fleet_whose_consolidated_closure_cannot_fit_is_refused_before_any_page_is_staged() {
    let mut fleet = fleet("floor", 3);
    let roots = CaptureRoots::data(&fleet.source);
    let needs = roots
        .page_db_closure_needs(&fleet.plan, &BTreeMap::new())
        .unwrap();
    let reserves = roots.filetree_pack_reserves(&fleet.plan).unwrap();
    assert_eq!(
        reserves["fleet/files"].estimate, 1,
        "one pack holds the small files"
    );
    // What the budget can prove before reading anything: each PageDb entry
    // adds at least a map root and one slab, and a filetree may add nothing
    // (its files may be gone when it is walked). Estimates are not bounds, so
    // only these floors may refuse a fleet before it is captured.
    let floor: u64 = needs
        .values()
        .chain(reserves.values())
        .map(|need| need.floor)
        .sum();
    assert_eq!(floor, 2 * fleet.page_dbs.len() as u64);
    let objects_before = fs::read_dir(&fleet.stage).unwrap().count();

    // Below the budgeted entries' floors: refused by the preflight, before any
    // entry is captured.
    let refusal = capture_escalated(&mut fleet, floor - 1).unwrap_err();
    let StageError::GenerationClosureOverCap(refusal) = refusal else {
        panic!("expected a typed closure refusal, got {refusal:?}");
    };
    assert_eq!((refusal.used, refusal.limit), (floor, floor - 1));
    assert_eq!(fs::read_dir(&fleet.stage).unwrap().count(), objects_before);

    // Room for the PageDb floors and the large file's chunks but not for the
    // filetree's pack as well: refused once the filetree's chunks are
    // counted, before any PageDb page is read.
    let chunks = closure_by_entry(
        &capture_pass(
            &fleet.stage,
            &fleet.source,
            &fleet.plan,
            &mut fleet.heads,
            CapturePass::FiletreeOnly,
        )
        .unwrap(),
    )["fleet/files"]
        - 1;
    let page_db_objects_before = fs::read_dir(&fleet.stage).unwrap().count();
    let refusal = capture_escalated(&mut fleet, floor + chunks).unwrap_err();
    let StageError::GenerationClosureOverCap(refusal) = refusal else {
        panic!("expected a typed closure refusal, got {refusal:?}");
    };
    assert_eq!(
        refusal.top_consumers[0].entry_id, "fleet/files",
        "{refusal}"
    );
    // Its share: everything but the PageDb floors, which is the chunks alone.
    assert_eq!((refusal.used, refusal.limit), (chunks + 1, chunks));
    assert!(
        fs::read_dir(&fleet.stage)
            .unwrap()
            .count()
            .saturating_sub(page_db_objects_before)
            <= chunks as usize,
        "nothing but the large file's chunks may be staged before the refusal"
    );
}

#[test]
fn a_page_db_whose_own_consolidated_closure_cannot_fit_is_refused_typed_with_nothing_staged() {
    let fleet = fleet("single", 4);
    let (entry_id, path) = &fleet.page_dbs[0];
    let head = &fleet.heads.0[entry_id];
    // Free about 1,000 pages (four rows to a page), which `secure_delete`
    // zero-fills, so the content drops below a 1,024-page slab boundary.
    free_pages(&fleet._connections[0], 1, 4_000);
    let conn = Connection::open(path).unwrap();
    let pages = u64::try_from(
        conn.query_row("PRAGMA page_count", [], |row| row.get::<_, i64>(0))
            .unwrap(),
    )
    .unwrap();
    // Full consolidation writes one slot per distinct page. The fleet's freed
    // pages are zero-filled (`secure_delete`), so they share one slot and the
    // minimum is below the one-slot-per-page geometric closure.
    let image = source_image(path);
    let distinct = image
        .chunks(4096)
        .map(|page| *blake3::hash(page).as_bytes())
        .collect::<HashSet<_>>()
        .len() as u64;
    let minimum = page_db_content_minimum(distinct, pages, 4096);
    assert!(
        minimum < page_db_geometric_closure(pages, 4096),
        "the fixture must hold pages that share content: {distinct} distinct of {pages}"
    );
    let listing = || {
        let mut names: Vec<_> = fs::read_dir(&fleet.stage)
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        names.sort();
        names
    };
    let before = listing();

    let refused = staging(&fleet.stage).capture_page_db_within(
        entry_id,
        path,
        &mut mint,
        Some(head),
        Some(PageDbClosureCap {
            target: minimum - 1,
            limit: minimum - 1,
        }),
    );
    let Err(engram_core::capture_db::DbCaptureError::GenerationClosureOverCap(refusal)) = refused
    else {
        panic!("expected a typed closure refusal, got {refused:?}");
    };
    assert_eq!((refusal.used, refusal.limit), (minimum, minimum - 1));
    assert_eq!(
        listing(),
        before,
        "nothing may be staged by a refused capture"
    );

    // At exactly its minimum the same capture consolidates fully and fits.
    let capture = staging(&fleet.stage)
        .capture_page_db_within(
            entry_id,
            path,
            &mut mint,
            Some(head),
            Some(PageDbClosureCap {
                target: minimum,
                limit: minimum,
            }),
        )
        .unwrap();
    assert!(capture.status.is_base);
    assert_eq!(capture.status.closure_objects, minimum);
    assert_eq!(
        capture.status.cap_escalation.unwrap().projected_closure,
        minimum
    );
}

/// Pages moved and bytes staged with and without escalation on a database of
/// 16,000 pages fragmented to about 2C live slabs by 24 rounds of 5% churn
/// (one row in 80, one page in 20). Run with
/// `cargo test --release -p engram-core --test it cap_escalation:: -- --ignored --nocapture`.
#[test]
#[ignore = "measurement; prints numbers rather than asserting a bound"]
fn measure_escalation_cost_on_a_fragmented_database() {
    let root = tempdir("measure");
    let stage = root.join("stage");
    let path = root.join("measure.db");
    let rows = 64_000;
    let conn = make_db(&path, "measure", rows);
    let st = staging(&stage);
    let entry_id = "measure/db";
    let mut head: Option<MaterializedPageMap> = None;
    for round in 1..=24 {
        let capture = st
            .capture_page_db(entry_id, &path, &mut mint, head.as_ref())
            .unwrap();
        head = Some(st.materialize_head_map(&capture.map_tip).unwrap());
        churn(&conn, "measure", round, 80);
    }
    let head = head.unwrap();
    let pages = head.header.page_count as u64;
    let minimum = page_db_geometric_closure(pages, 4096);
    let unescalated = st
        .capture_page_db_within(entry_id, &path, &mut mint, Some(&head), None)
        .unwrap();
    let wire = |capture: &engram_core::capture_db::PageDbCapture| -> u64 {
        engram_core::staging::entry_closure(&capture.items)
            .filter(|reference| reference.staged_locally)
            .map(|reference| reference.wire_len.unwrap_or(0))
            .sum()
    };
    let natural = unescalated.status.closure_objects;
    eprintln!(
        "{pages} pages, C = {}, minimum closure {minimum}; unescalated: closure {natural}, \
         {} slabs written, {} repacked, {} bytes staged",
        pages.div_ceil(engram_core::capture_db::slab_pages_for(4096) as u64),
        unescalated.status.slabs_written,
        unescalated.status.repacked_slabs,
        wire(&unescalated),
    );
    for share in [3u64, 2, 1] {
        let target = minimum + (natural - minimum) * share / 4;
        let capture = st
            .capture_page_db_within(
                entry_id,
                &path,
                &mut mint,
                Some(&head),
                Some(PageDbClosureCap {
                    target,
                    limit: target,
                }),
            )
            .unwrap();
        let escalation = capture.status.cap_escalation.unwrap();
        eprintln!(
            "target {target}: closure {}, escalation repacked {} slabs, moved {} pages, \
             {} slabs written, {} bytes staged, base {}",
            capture.status.closure_objects,
            escalation.slabs_repacked,
            escalation.pages_moved,
            capture.status.slabs_written,
            wire(&capture),
            capture.status.is_base,
        );
    }
}
