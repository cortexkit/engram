//! Peak memory of the PageDb head map at production size.
//!
//! The head page map of a PageDb entry is held in memory while a capture
//! patches it. With 1.65 million pages (the size of the largest production
//! store) the module's peak RSS rose to about 1.5 GB, so this probe measures
//! each step that touches the head map, each in its own process so every peak
//! stands alone:
//!
//!   setup        build a WAL database of about 1.65M 512-byte pages, stage a
//!                Base capture of it, then change a few thousand rows so the
//!                next capture is a Patch (not measured)
//!   materialize  read the head map back from the staged map objects
//!   cache-write  materialize, then write the head-map cache
//!   cache-load   reload the cached head map
//!   refresh      what the module does after a publish lands: load the cached
//!                map as a known ancestor, materialize the tip onto it, and
//!                write the cache again
//!   capture      reload the cached head map, then capture the database as a
//!                Patch on top of it
//!
//! Each phase prints the process's peak RSS at every step, so the step that
//! raised the peak is visible. Page size does not change the head map's size
//! (a row per page, 256 pages per slab either way); 512-byte pages keep the
//! scratch database under 1 GB.
//!
//! Usage (release build; run `setup` once, then any phase):
//!   cargo run --release --example head_map_memory -- setup <scratch-dir>
//!   cargo run --release --example head_map_memory -- <phase> <scratch-dir>

use std::path::{Path, PathBuf};

#[path = "support/cli.rs"]
mod cli;

use engram_core::capture_db::{PageMapCache, PageMapCacheKey};
use engram_core::commit::ObjRef;
use engram_core::staging::Staging;

const BMK: [u8; 32] = [0x5a; 32];
const TARGET_PAGES: i64 = 1_650_000;
const ENTRY: &str = "probe/context-db";

#[cfg(unix)]
fn peak_rss_mib() -> std::io::Result<f64> {
    let mut usage = std::mem::MaybeUninit::<libc::rusage>::zeroed();
    // SAFETY: getrusage fills the struct it is given and reads nothing else.
    let usage = unsafe {
        if libc::getrusage(libc::RUSAGE_SELF, usage.as_mut_ptr()) != 0 {
            return Err(std::io::Error::last_os_error());
        }
        usage.assume_init()
    };
    // macOS reports ru_maxrss in bytes, Linux in KiB.
    let bytes = if cfg!(target_os = "macos") {
        usage.ru_maxrss as f64
    } else {
        usage.ru_maxrss as f64 * 1024.0
    };
    Ok(bytes / (1024.0 * 1024.0))
}

#[cfg(windows)]
fn peak_rss_mib() -> std::io::Result<f64> {
    use windows_sys::Win32::System::{
        ProcessStatus::{GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS},
        Threading::GetCurrentProcess,
    };

    let mut counters = std::mem::MaybeUninit::<PROCESS_MEMORY_COUNTERS>::zeroed();
    // SAFETY: the pseudo-handle refers to this process and the writable buffer
    // has the size passed to the API. Only a successful call initializes it.
    let counters = unsafe {
        if GetProcessMemoryInfo(
            GetCurrentProcess(),
            counters.as_mut_ptr(),
            std::mem::size_of::<PROCESS_MEMORY_COUNTERS>() as u32,
        ) == 0
        {
            return Err(std::io::Error::last_os_error());
        }
        counters.assume_init()
    };
    Ok(counters.PeakWorkingSetSize as f64 / (1024.0 * 1024.0))
}

#[cfg(not(any(unix, windows)))]
fn peak_rss_mib() -> std::io::Result<f64> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "peak resident memory measurement is unavailable on this platform",
    ))
}

fn report(step: &str) {
    match peak_rss_mib() {
        Ok(peak) => println!("  peak RSS after {step:<34} {peak:>8.1} MiB"),
        Err(error) => println!("  peak RSS after {step:<34} unavailable: {error}"),
    }
}

fn staging(dir: &Path) -> Staging<'static> {
    Staging {
        bmk: &BMK,
        chunker_bmk_epoch0: &BMK,
        account_id: [0x11; 16],
        keyset_id: [0x22; 16],
        key_epoch: 0,
        dir: dir.join("stage"),
    }
}

fn cache(dir: &Path) -> PageMapCache<'static> {
    PageMapCache {
        dir: dir.join("cache"),
        bmk: &BMK,
        account_id: [0x11; 16],
        keyset_id: [0x22; 16],
    }
}

fn minter(start: u64) -> impl FnMut() -> [u8; 16] {
    let mut next = start;
    move || {
        let mut id = [0u8; 16];
        id[..8].copy_from_slice(&next.to_le_bytes());
        next += 1;
        id
    }
}

fn tip(dir: &Path) -> ObjRef {
    serde_json::from_slice(&std::fs::read(dir.join("tip.json")).expect("run setup first"))
        .expect("tip.json")
}

fn key(tip: &ObjRef) -> PageMapCacheKey {
    PageMapCacheKey {
        entry_id: ENTRY.into(),
        head_manifest_id: [0x33; 16],
        tip_digest: tip.digest,
    }
}

fn setup(dir: &Path) {
    let _ = std::fs::remove_dir_all(dir);
    std::fs::create_dir_all(dir.join("stage")).unwrap();
    let db = dir.join("source.db");
    let conn = rusqlite::Connection::open(&db).unwrap();
    conn.execute_batch(
        "PRAGMA page_size = 512; PRAGMA journal_mode = WAL;
         CREATE TABLE t(id INTEGER PRIMARY KEY, b BLOB);",
    )
    .unwrap();
    // One 440-byte row fills most of a 512-byte leaf page, so the row count
    // tracks the page count closely.
    let mut rows = 0i64;
    loop {
        let pages: i64 = conn
            .query_row("PRAGMA page_count", [], |r| r.get(0))
            .unwrap();
        if pages >= TARGET_PAGES {
            println!("source: {pages} pages of 512 bytes, {rows} rows");
            break;
        }
        let batch = ((TARGET_PAGES - pages) / 2).max(1_000);
        conn.execute(
            "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < ?1)
             INSERT INTO t(b) SELECT randomblob(440) FROM n",
            [batch],
        )
        .unwrap();
        rows += batch;
    }
    let stage = staging(dir);
    let base = stage
        .capture_page_db(ENTRY, &db, &mut minter(1), None)
        .expect("base capture");
    println!("base capture: {:?}", base.status);
    std::fs::write(
        dir.join("tip.json"),
        serde_json::to_vec(&base.map_tip).unwrap(),
    )
    .unwrap();
    // Dirty a scattered few thousand pages so the measured capture patches.
    conn.execute("UPDATE t SET b = randomblob(440) WHERE id % 500 = 0", [])
        .unwrap();
    // Keep the database open, as its module does while a backup reads it.
    std::mem::forget(conn);
}

fn main() {
    const USAGE: &str = "usage: head_map_memory [--help] <setup|materialize|cache-write|cache-load|refresh|capture> <scratch-dir>";
    let raw: Vec<String> = std::env::args().skip(1).collect();
    cli::check_help(&raw, USAGE);
    // An unknown option is refused by name before any phase runs, so
    // `--help` is never mistaken for a phase.
    for arg in &raw {
        if arg.starts_with('-') {
            cli::refuse_unknown(arg);
        }
    }
    let mut args = raw.into_iter();
    let (Some(phase), Some(dir)) = (args.next(), args.next()) else {
        eprintln!("{USAGE}");
        std::process::exit(2);
    };
    let dir = PathBuf::from(dir);
    println!("phase {phase}");
    report("start");
    match phase.as_str() {
        "setup" => setup(&dir),
        "materialize" => {
            let map = staging(&dir).materialize_head_map(&tip(&dir)).unwrap();
            report("materialize");
            println!("  rows {}", map.rows.len());
        }
        "cache-write" => {
            let tip = tip(&dir);
            let map = staging(&dir).materialize_head_map(&tip).unwrap();
            report("materialize");
            cache(&dir).store(&key(&tip), &map).unwrap();
            report("cache store");
        }
        "cache-load" => {
            let map = cache(&dir)
                .load(&key(&tip(&dir)))
                .expect("run cache-write first");
            report("cache load");
            println!("  rows {}", map.rows.len());
        }
        "refresh" => {
            let tip = tip(&dir);
            let stage = staging(&dir);
            let cache = cache(&dir);
            let (_, known) = cache.load_any(ENTRY).expect("run cache-write first");
            report("cache load_any (known ancestor)");
            // The tip is the known map itself here, so refreshing transfers
            // ownership without allocating a second database-sized row map.
            let map = engram_core::capture_db::materialize_page_map_onto(
                &tip,
                &|object| {
                    let wire = std::fs::read(
                        stage.dir.join(
                            object
                                .object_id
                                .iter()
                                .map(|b| format!("{b:02x}"))
                                .collect::<String>(),
                        ),
                    )
                    .unwrap();
                    let context = engram_core::envelope::ObjectContext {
                        account_id: [0x11; 16],
                        keyset_id: [0x22; 16],
                        object_id: object.object_id,
                        object_type: engram_core::envelope::ObjectType::PageMap,
                        key_epoch: 0,
                        encoding: engram_core::envelope::Encoding::Raw,
                    };
                    Ok(engram_core::envelope::open(&BMK, &context, &wire).unwrap())
                },
                Some(known),
            )
            .unwrap();
            report("materialize onto known");
            cache.store(&key(&tip), &map).unwrap();
            report("cache store");
        }
        "capture" => {
            let tip = tip(&dir);
            let head = cache(&dir).load(&key(&tip)).expect("run cache-write first");
            report("cache load");
            let capture = staging(&dir)
                .capture_page_db(
                    ENTRY,
                    &dir.join("source.db"),
                    &mut minter(1 << 40),
                    Some(&head),
                )
                .expect("patch capture");
            report("capture with head map");
            println!("  status {:?}", capture.status);
        }
        other => {
            eprintln!("unknown phase {other}");
            std::process::exit(2);
        }
    }
}
