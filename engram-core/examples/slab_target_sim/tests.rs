use super::*;

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use engram_core::capture_db::{slab_pages_for, PageVersionAge, PAGE_VERSION_MAX_AGE_MS};
use engram_core::envelope::{parse_header, ObjectType};
use engram_core::staging::{entry_closure, Staging};
use rusqlite::Connection;

const BMK: [u8; 32] = [0x5a; 32];

fn write_state(path: &Path, staging: &Staging<'_>) -> zeroize::Zeroizing<String> {
    let (state, code) = recovery::fixture_state(
        staging.account_id,
        staging.keyset_id,
        [0; 16],
        &[],
        &[(0, BMK)],
    );
    engram_core::private_fs::write(path, serde_json::to_vec(&state).unwrap()).unwrap();
    code
}
const START: u64 = 100 * model::DAY_MS;

struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "engram-slab-target-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&path).unwrap();
        Self(path)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

fn staging(dir: &Path) -> Staging<'static> {
    Staging {
        bmk: &BMK,
        chunker_bmk_epoch0: &BMK,
        account_id: [0x11; 16],
        keyset_id: [0x22; 16],
        key_epoch: 0,
        dir: dir.to_owned(),
    }
}

fn ids() -> impl FnMut() -> [u8; 16] {
    let mut next = 0u64;
    move || {
        next += 1;
        let mut id = [0xc3; 16];
        id[..8].copy_from_slice(&next.to_le_bytes());
        id
    }
}

fn payload(id: u32, version: u32) -> Vec<u8> {
    let mut bytes = vec![(id % 7) as u8; 3500];
    bytes[..4].copy_from_slice(&id.to_le_bytes());
    bytes[4..8].copy_from_slice(&version.to_le_bytes());
    bytes
}

fn database(path: &Path, count: u32) -> Connection {
    let mut db = Connection::open(path).unwrap();
    db.execute_batch("PRAGMA page_size = 4096; PRAGMA journal_mode = WAL; CREATE TABLE t(id INTEGER PRIMARY KEY, b BLOB NOT NULL);").unwrap();
    let tx = db.transaction().unwrap();
    for id in 1..=count {
        tx.execute("INSERT INTO t VALUES (?1, ?2)", (id, payload(id, 0)))
            .unwrap();
    }
    tx.commit().unwrap();
    db
}

fn rewrite(db: &mut Connection, start: u32, count: u32, version: u32) {
    let tx = db.transaction().unwrap();
    for id in start..start + count {
        tx.execute(
            "UPDATE t SET b = ?1 WHERE id = ?2",
            (payload(id, version), id),
        )
        .unwrap();
    }
    tx.commit().unwrap();
}

fn swept(db: &Connection) -> Vec<[u8; 32]> {
    assert_eq!(
        db.query_row("PRAGMA freelist_count", [], |r| r.get::<_, u32>(0))
            .unwrap(),
        0
    );
    let mut stmt = db
        .prepare("SELECT data FROM sqlite_dbpage ORDER BY pgno")
        .unwrap();
    stmt.query_map([], |r| r.get::<_, Vec<u8>>(0))
        .unwrap()
        .map(|r| *blake3::hash(&r.unwrap()).as_bytes())
        .collect()
}

fn fingerprint(root: &Path) -> BTreeMap<PathBuf, [u8; 32]> {
    let mut result = BTreeMap::new();
    for entry in fs::read_dir(root).unwrap() {
        let entry = entry.unwrap();
        if entry.file_type().unwrap().is_dir() {
            result.extend(fingerprint(&entry.path()));
        } else {
            result.insert(
                entry.path(),
                *blake3::hash(&fs::read(entry.path()).unwrap()).as_bytes(),
            );
        }
    }
    result
}

#[test]
fn locality_is_seeded_contiguous_and_has_an_exact_budget() {
    let ends: Vec<_> = (0..65_536u32).map(|i| (i / 256 + 1) * 256).collect();
    let clustered = model::churn(&ends, 2000, 16.0, &mut model::Rng(37));
    let independent = model::churn(&ends, 2000, 1.0, &mut model::Rng(37));
    assert_eq!(clustered.len(), 2000);
    assert_eq!(
        clustered,
        model::churn(&ends, 2000, 16.0, &mut model::Rng(37))
    );
    let runs = |pages: &BTreeSet<u32>| {
        pages
            .iter()
            .filter(|&&p| p == 0 || !pages.contains(&(p - 1)))
            .count()
    };
    assert!(runs(&clustered) < runs(&independent) / 3);
    assert_eq!(
        model::churn(&ends, ends.len(), 16.0, &mut model::Rng(2)).len(),
        ends.len()
    );
    assert!(model::churn(&ends, 0, 16.0, &mut model::Rng(2)).is_empty());
}

#[test]
fn death_time_tsv_and_argument_validation() {
    let scratch = Scratch::new();
    let file = scratch.0.join("deaths.tsv");
    fs::write(&file, "a/store\tC3000000000000000000000000000001\t1234\n").unwrap();
    let times = input::read_deaths(&file).unwrap();
    assert_eq!(
        times["a/store"].values().copied().collect::<Vec<_>>(),
        [1234]
    );
    fs::write(&file, "a/store\twrong\t1234\n").unwrap();
    assert!(input::read_deaths(&file).is_err());
    let missing_code =
        "--staging x --keystore k --nights 1 --mean-range 16 --wire-ratio 0.4 --copied a/store=2";
    assert!(input::Options::parse(missing_code.split_whitespace().map(str::to_owned)).is_err());
    let args = format!("{missing_code} --recovery-code fixture");
    assert!(input::Options::parse(args.split_whitespace().map(str::to_owned)).is_ok());
    for bad in [
        "--mean-range NaN",
        "--wire-ratio 0",
        "--nights 0",
        "--death-times f --initial-dead-age-days 1",
        "--copied a/store=3",
        "--entries a/store,,b/store",
        "--entries a/store,a/store",
    ] {
        assert!(input::Options::parse(
            format!("{args} {bad}")
                .split_whitespace()
                .map(str::to_owned)
        )
        .is_err());
    }
    let parsed = input::Options::parse(
        format!("{args} --entries a/store,b/store --page-map-cache cache")
            .split_whitespace()
            .map(str::to_owned),
    )
    .unwrap();
    assert_eq!(
        parsed.entries.unwrap(),
        BTreeSet::from(["a/store".into(), "b/store".into()])
    );
    assert_eq!(parsed.page_map_cache.unwrap(), PathBuf::from("cache"));
}

#[test]
fn cache_fallback_requires_exact_tip_and_respects_entry_selection() {
    use engram_core::capture_db::{PageMapCache, PageMapCacheKey};

    let scratch = Scratch::new();
    let old = staging(&scratch.0.join("staging/previous"));
    let current = staging(&scratch.0.join("staging/head"));
    fs::create_dir_all(&old.dir).unwrap();
    fs::create_dir_all(&current.dir).unwrap();
    let path = scratch.0.join("source.db");
    let mut db = database(&path, 2200);
    let mut mint = ids();
    let mut bases = BTreeMap::new();
    for entry in ["a/store", "b/store"] {
        let capture = old.capture_page_db(entry, &path, &mut mint, None).unwrap();
        bases.insert(entry, old.materialize_head_map(&capture.map_tip).unwrap());
    }
    rewrite(&mut db, 1, 35, 1);
    let mut journal = engram_core::staging::Journal {
        module_id: "fixture".into(),
        complete: true,
        ..Default::default()
    };
    for (entry, base) in &bases {
        let capture = current
            .capture_page_db(entry, &path, &mut mint, Some(base))
            .unwrap();
        assert!(!capture.status.is_base);
        journal.entries.insert((*entry).into(), capture.items);
    }
    current.write_journal(&journal, &mut mint, &[]).unwrap();
    let keys = recovery::Keys {
        account_id: current.account_id,
        keyset_id: current.keyset_id,
        device_pseudonym: [0; 16],
        roster_devices: vec![],
        bmks: vec![(0, BMK)],
    };
    let cache_dir = scratch.0.join("page-map-cache");
    let cache = PageMapCache {
        dir: cache_dir.clone(),
        bmk: &BMK,
        account_id: keys.account_id,
        keyset_id: keys.keyset_id,
    };
    let reader = input::Reader::new(&current.dir, &keys, Some(&cache_dir)).unwrap();
    let items = &journal.entries["a/store"];
    let expected = reader.head("a/store", items).unwrap().unwrap();
    assert_eq!(expected.source, "staging");
    let key = PageMapCacheKey {
        entry_id: "a/store".into(),
        head_manifest_id: [0x77; 16],
        tip_digest: expected.map.tip_ref.digest,
    };
    let old_key = PageMapCacheKey {
        tip_digest: bases["a/store"].tip_ref.digest,
        ..key.clone()
    };
    cache.store(&old_key, &bases["a/store"]).unwrap();
    // A readable staged chain wins even when the optional cache is stale.
    assert_eq!(
        reader.head("a/store", items).unwrap().unwrap().source,
        "staging"
    );
    cache.store(&key, &expected.map).unwrap();
    fs::remove_dir_all(&old.dir).unwrap();
    let uncached = input::Reader::new(&current.dir, &keys, None).unwrap();
    let error = uncached.head("a/store", items).err().unwrap().to_string();
    assert!(error.contains("unavailable in local staging"), "{error}");
    let before = fingerprint(&scratch.0);
    let loaded = reader.head("a/store", items).unwrap().unwrap();
    assert_eq!(loaded.source, "page-map-cache");
    assert_eq!(loaded.map.tip_ref, expected.map.tip_ref);
    assert_eq!(loaded.map.rows, expected.map.rows);
    assert_eq!(loaded.map.map_object_count, expected.map.map_object_count);
    assert_eq!(
        before,
        fingerprint(&scratch.0),
        "cache fallback must only read"
    );

    let keyfile = scratch.0.join("keystore.json");
    let recovery_code = write_state(&keyfile, &current);
    let mut options = input::Options {
        staging: current.dir.clone(),
        keystore: keyfile,
        recovery_code,
        page_map_cache: Some(cache_dir.clone()),
        entries: Some(BTreeSet::from(["a/store".into()])),
        nights: 2,
        copied: BTreeMap::from([("a/store".into(), 0), ("b/store".into(), 0)]),
        mean: 16.0,
        ratio: 0.35,
        death_times: None,
        initial_age_days: 0,
        start_ms: START,
        seed: 37,
    };
    let before = fingerprint(&scratch.0);
    run(&options).unwrap();
    assert_eq!(before, fingerprint(&scratch.0));
    // The other entry cannot load its chain and has no cache. Selecting just
    // the good entry must avoid opening the bad entry at all.
    options.entries = None;
    let error = run(&options).unwrap_err().to_string();
    assert!(error.contains("b/store"), "{error}");
    options.entries = Some(BTreeSet::from(["missing/store".into()]));
    assert!(run(&options).unwrap_err().to_string().contains("--entries"));

    cache.store(&old_key, &bases["a/store"]).unwrap();
    let error = reader.head("a/store", items).err().unwrap().to_string();
    assert!(
        error.contains("cached head does not match journal tip"),
        "{error}"
    );
    // Neither equal content under a different object id nor a different
    // content digest under the same id is the journal's exact tip.
    for change_id in [true, false] {
        let mut wrong = expected.map.clone();
        if change_id {
            wrong.tip_ref.object_id[0] ^= 1;
        } else {
            wrong.tip_ref.digest[0] ^= 1;
        }
        let wrong_key = PageMapCacheKey {
            tip_digest: wrong.tip_ref.digest,
            ..key.clone()
        };
        cache.store(&wrong_key, &wrong).unwrap();
        assert!(
            cache.load_any("a/store").is_some(),
            "mismatch fixture must pass cache validation"
        );
        let error = reader.head("a/store", items).err().unwrap().to_string();
        assert!(
            error.contains("cached head does not match journal tip"),
            "{error}"
        );
    }
    cache.store(&key, &expected.map).unwrap();
    let cached_file = fs::read_dir(&cache_dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .find(|p| p.extension().is_some_and(|ext| ext == "pagemap"))
        .unwrap();
    let mut wire = fs::read(&cached_file).unwrap();
    *wire.last_mut().unwrap() ^= 1;
    fs::write(cached_file, wire).unwrap();
    let error = reader.head("a/store", items).err().unwrap().to_string();
    assert!(
        error.contains("cache unavailable or failed validation"),
        "{error}"
    );
}

#[test]
fn two_entry_production_target_control_matches_real_capture() {
    let scratch = Scratch::new();
    let old = staging(&scratch.0.join("staging/previous"));
    let current = staging(&scratch.0.join("staging/head"));
    fs::create_dir_all(&old.dir).unwrap();
    fs::create_dir_all(&current.dir).unwrap();
    let mut mint = ids();
    let mut journal = engram_core::staging::Journal {
        module_id: "fixture".into(),
        complete: true,
        ..Default::default()
    };
    let mut sources = BTreeMap::new();
    let production_target = slab_pages_for(4096);
    for (entry, count) in [("a/store", 3200), ("b/store", 3600)] {
        let path = scratch.0.join(format!("{count}.db"));
        let mut db = database(&path, count);
        let base = old.capture_page_db(entry, &path, &mut mint, None).unwrap();
        let mut head = old.materialize_head_map(&base.map_tip).unwrap();
        assert!(head.header.page_count >= 3000);
        // A series of small patches leaves several lightly filled slabs, as
        // on a fragmented head written under the old 256-page target.
        let geometric_slabs = (head.header.page_count as usize).div_ceil(production_target);
        for step in 0..geometric_slabs {
            rewrite(&mut db, 1 + 80 * step as u32, 80, 1);
            let patch = old
                .capture_page_db(entry, &path, &mut mint, Some(&head))
                .unwrap();
            assert!(!patch.status.is_base);
            head = old.materialize_head_map(&patch.map_tip).unwrap();
        }
        rewrite(&mut db, 1 + 80 * geometric_slabs as u32, 80, 1);
        let patch = current
            .capture_page_db(entry, &path, &mut mint, Some(&head))
            .unwrap();
        assert!(!patch.status.is_base);
        journal.entries.insert(entry.into(), patch.items);
        sources.insert(entry.to_owned(), (path, db));
    }
    current.write_journal(&journal, &mut mint, &[]).unwrap();
    let keyfile = scratch.0.join("keystore.json");
    let recovery_code = write_state(&keyfile, &current);
    let options = input::Options {
        staging: current.dir.clone(),
        keystore: keyfile.clone(),
        recovery_code,
        page_map_cache: None,
        entries: None,
        nights: 20,
        copied: BTreeMap::from([("a/store".into(), 120), ("b/store".into(), 120)]),
        mean: 16.0,
        ratio: 0.35,
        death_times: None,
        initial_age_days: 0,
        start_ms: START,
        seed: 37,
    };
    let before = fingerprint(&scratch.0);
    run(&options).unwrap();
    assert_eq!(
        before,
        fingerprint(&scratch.0),
        "diagnostic must not write its inputs"
    );
    let keys = recovery::Keys::load_private(&keyfile, &options.recovery_code).unwrap();
    assert_eq!(
        recovery::journal(&current.dir, &keys)
            .unwrap()
            .entries
            .len(),
        2
    );
    let reader = input::Reader::new(&current.dir, &keys, None).unwrap();
    for (entry, items) in &journal.entries {
        let initial = reader.head(entry, items).unwrap().unwrap().map;
        let deaths: BTreeMap<_, _> = dead_page_slabs(&initial)
            .into_iter()
            .map(|id| (id, START))
            .collect();
        assert!(!deaths.is_empty());

        // Exercise both trajectories without real source bytes. The larger
        // target must actually enter the transition, not merely print a label.
        let mut small = model::Simulation::new(initial.clone(), deaths.clone());
        let mut large = model::Simulation::new(initial.clone(), deaths.clone());
        let ends = model::layout(&initial);
        let mut rng = model::Rng(18);
        let mut small_min = u64::MAX;
        let mut large_min = u64::MAX;
        for day in 1..=20 {
            let dirty = model::churn(&ends, 120, 16.0, &mut rng);
            let a = small
                .step(
                    &dirty,
                    &model::digests(&small.head, &dirty, day),
                    256,
                    0.35,
                    START + day * model::DAY_MS,
                )
                .unwrap();
            let b = large
                .step(
                    &dirty,
                    &model::digests(&large.head, &dirty, day),
                    production_target,
                    0.35,
                    START + day * model::DAY_MS,
                )
                .unwrap();
            if day == 1 {
                assert!(b.repacked > 0);
                // Repacking fewer than half the rows need not force a Base.
                assert!(!b.is_base);
                assert!(b.closure < a.closure);
                assert!(
                    b.slab_raw_bytes > a.slab_raw_bytes,
                    "transition must account for repack uploads"
                );
            }
            small_min = small_min.min(a.closure);
            large_min = large_min.min(b.closure);
        }
        assert!(large_min < small_min);

        let (path, db) = sources.get_mut(entry).unwrap();
        let mut head = initial;
        let mut deaths = deaths;
        let mut age_fired = false;
        let mut saw_noop = false;
        let mut saw_patch = false;
        let mut saw_chunked_base = false;
        for day in 1..=17 {
            if day == 16 {
                rewrite(db, 400, 2100, 99);
            }
            if [1, 6, 11].contains(&day) {
                rewrite(db, day as u32 * 7, 35, day as u32 + 1);
            }
            let page_digests = swept(db);
            let dirty = page_digests
                .iter()
                .enumerate()
                .filter_map(|(i, d)| (head.rows[&(i as u32)].page_digest != *d).then_some(i as u32))
                .collect();
            let time = START + day * model::DAY_MS;
            let files_before = fingerprint(&current.dir);
            let capture = current
                .capture_page_db_excluding_with_age(
                    entry,
                    path,
                    &mut mint,
                    Some(&head),
                    None,
                    &[],
                    PageVersionAge {
                        death_times: &deaths,
                        capture_time_ms: time,
                    },
                )
                .unwrap();
            assert_eq!(
                page_digests, capture.page_digests,
                "fixture has no masked/free leaves"
            );
            let raw: u64 = capture.slabs_sealed.iter().map(|s| s.raw_len).sum();
            let wire: u64 = capture.slabs_sealed.iter().map(|s| s.wire_len).sum();
            let ratio = if raw == 0 {
                0.35
            } else {
                wire as f64 / raw as f64
            };
            let mut control = model::Simulation::new(head.clone(), deaths.clone());
            let report = control
                .step(&dirty, &page_digests, production_target, ratio, time)
                .unwrap();
            let mut real_objects = 0;
            let mut real_map_wire = 0;
            for (file, digest) in fingerprint(&current.dir) {
                if files_before.get(&file) != Some(&digest) {
                    let bytes = fs::read(&file).unwrap();
                    let header = parse_header(&bytes).unwrap();
                    assert!(matches!(
                        header.object_type,
                        ObjectType::Slab | ObjectType::PageMap
                    ));
                    real_objects += 1;
                    if header.object_type == ObjectType::PageMap {
                        real_map_wire += bytes.len() as u64;
                    }
                }
            }
            assert_eq!(
                report.objects, real_objects,
                "{entry} day {day}: emitted objects"
            );
            assert_eq!(report.new_slabs, capture.status.slabs_written);
            assert_eq!(report.repacked, capture.status.repacked_slabs);
            assert_eq!(report.age_slabs, capture.status.age_repacked_slabs);
            assert_eq!(report.redundancy_slabs, capture.redundancy.slabs);
            assert_eq!(report.is_base, capture.status.is_base);
            assert_eq!(report.closure, capture.status.closure_objects);
            assert_eq!(report.slab_raw_bytes, raw);
            assert_eq!(
                report.map_wire_bytes, real_map_wire,
                "{entry} day {day}: map wire buckets"
            );
            // A measured aggregate ratio recovers real slab wire volume up to
            // the simulator's per-slab integer rounding, not a compression fit.
            assert!(report.slab_wire_bytes.abs_diff(wire) <= report.new_slabs as u64);
            assert!(report.objects as u64 <= entry_closure(&capture.items).count() as u64);
            age_fired |= report.age_slabs > 0;
            if day < PAGE_VERSION_MAX_AGE_MS / model::DAY_MS {
                assert_eq!(report.age_slabs, 0);
            }
            saw_noop |= report.objects == 0;
            saw_patch |= !report.is_base && report.objects > 0;
            saw_chunked_base |= report.is_base && report.objects > report.new_slabs + 1;

            head = reader.head(entry, &capture.items).unwrap().unwrap().map;
            for (&index, row) in &head.rows {
                let simulated = &control.head.rows[&index];
                assert_eq!(simulated.page_digest, row.page_digest);
                assert_eq!(simulated.offset, row.offset);
                assert_eq!(
                    simulated.slab.as_ref().unwrap().raw_len,
                    row.slab.as_ref().unwrap().raw_len
                );
            }
            let dead = dead_page_slabs(&head);
            deaths.retain(|id, _| dead.contains(id));
            for id in dead {
                deaths.entry(id).or_insert(time);
            }
        }
        assert!(age_fired && saw_noop && saw_patch && saw_chunked_base);
    }
}
