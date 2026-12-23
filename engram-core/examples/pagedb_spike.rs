//! Drives PageDb capture against a real production database, read-only.
//!
//! PageDb has only ever run against test fixtures. This exercises it on a live
//! WAL-mode store with real page layout and real churn, and answers what a
//! fixture cannot:
//!
//!   1. does a first capture of a real database succeed, and what does it cost
//!   2. is the page sweep stable across two captures of a live database, or does
//!      concurrent writer activity move pages under it
//!   3. how long does the pager read transaction stay open -- the owner module's
//!      checkpointer waits on that interval, so it is the only cost this imposes
//!      on a running system
//!
//! It never touches the daemon, never uploads, and never mutates the source: the
//! source is opened `mode=ro`, which is what makes the `sqlite_dbpage` reads safe
//! (on a read-write handle a stray write to that vtab leaves the database
//! malformed with no error returned).
//!
//! The dedup arm is deliberately absent. Warming a PageDb map needs published
//! manifest entries plus a resolver for slab bytes -- publish-path scaffolding --
//! and the in-repo test
//! `page_db_second_capture_keeps_page_dedup_and_packs_churn_into_slabs` already
//! covers it. Page-sweep stability on a live database is
//! the thing no test can reach.
//!
//! Usage:
//!   cargo run --release --example pagedb_spike --features capture-db -- <db-path>

use engram_core::staging::Staging;

#[path = "support/cli.rs"]
mod cli;

fn mib(bytes: u64) -> f64 {
    bytes as f64 / (1024.0 * 1024.0)
}

/// Sealed bytes staged by a capture, summed over every chunk of every item.
fn sealed_bytes(items: &[engram_core::staging::StagedItem]) -> u64 {
    items
        .iter()
        .flat_map(|item| item.chunks.iter())
        .filter_map(|chunk| chunk.wire_len)
        .sum()
}

fn chunk_count(items: &[engram_core::staging::StagedItem]) -> usize {
    items.iter().map(|item| item.chunks.len()).sum()
}

fn main() {
    const USAGE: &str = "usage: pagedb_spike [--help] <db-path>";
    let args: Vec<String> = std::env::args().skip(1).collect();
    cli::check_help(&args, USAGE);
    for arg in &args {
        if arg.starts_with('-') {
            cli::refuse_unknown(arg);
        }
    }
    let source = match args.first() {
        Some(path) => std::path::PathBuf::from(path),
        None => {
            eprintln!("{USAGE}");
            std::process::exit(2);
        }
    };
    if !source.is_file() {
        eprintln!("not a file: {}", source.display());
        std::process::exit(2);
    }

    let source_len = std::fs::metadata(&source).map(|m| m.len()).unwrap_or(0);
    println!("source: {} ({:.1} MiB)", source.display(), mib(source_len));

    let scratch = std::env::temp_dir().join(format!("engram-pagedb-spike-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&scratch);
    std::fs::create_dir_all(&scratch).expect("scratch dir");

    // A fixed key: this probe never publishes, so the material only has to be
    // consistent across the two captures within one run.
    let bmk = [0x5au8; 32];
    let capture = Staging {
        bmk: &bmk,
        chunker_bmk_epoch0: &bmk,
        account_id: [0x11; 16],
        keyset_id: [0x22; 16],
        key_epoch: 0,
        dir: scratch.clone(),
    };

    let mut next_id: u64 = 1;
    let mut mint = move || {
        let mut id = [0u8; 16];
        id[..8].copy_from_slice(&next_id.to_le_bytes());
        next_id += 1;
        id
    };

    println!();
    println!("--- capture 1 ---");
    let started = std::time::Instant::now();
    let first = match capture.capture_page_db("spike/db", &source, &mut mint, None) {
        Ok(value) => value,
        Err(error) => {
            eprintln!("CAPTURE FAILED: {error:?}");
            std::process::exit(1);
        }
    };
    let cold_ms = started.elapsed().as_millis();
    let cold_bytes = sealed_bytes(&first.items);
    println!("  status         {:?}", first.status);
    println!("  elapsed        {cold_ms} ms");
    println!("  pages swept    {}", first.page_digests.len());
    println!("  items          {}", first.items.len());
    println!("  slab slices    {}", chunk_count(&first.items));
    println!(
        "  sealed bytes   {:.1} MiB  ({:.1}% of source)",
        mib(cold_bytes),
        100.0 * cold_bytes as f64 / source_len.max(1) as f64
    );
    println!(
        "  read txn held  {} ms   <- the owner's checkpointer waits this long",
        first.read_transaction_hold.as_millis()
    );

    println!();
    println!("--- capture 2 (same source: is the sweep stable under live churn?) ---");
    let started = std::time::Instant::now();
    let second = match capture.capture_page_db("spike/db", &source, &mut mint, None) {
        Ok(value) => value,
        Err(error) => {
            eprintln!("SECOND CAPTURE FAILED: {error:?}");
            std::process::exit(1);
        }
    };
    let second_ms = started.elapsed().as_millis();
    println!("  status         {:?}", second.status);
    println!("  elapsed        {second_ms} ms");
    println!("  pages swept    {}", second.page_digests.len());
    println!("  slab slices    {}", chunk_count(&second.items));
    println!(
        "  read txn held  {} ms",
        second.read_transaction_hold.as_millis()
    );

    let comparable = first.page_digests.len().min(second.page_digests.len());
    let shared = first
        .page_digests
        .iter()
        .zip(second.page_digests.iter())
        .filter(|(a, b)| a == b)
        .count();
    println!(
        "  identical page digests: {shared} of {comparable} ({:.2}%)",
        100.0 * shared as f64 / comparable.max(1) as f64
    );
    println!(
        "  pages that changed between the sweeps: {}",
        comparable.saturating_sub(shared)
    );
    println!(
        "  => a second capture would need to upload {} of {} pages",
        comparable.saturating_sub(shared) + second.page_digests.len().saturating_sub(comparable),
        second.page_digests.len()
    );

    let _ = std::fs::remove_dir_all(&scratch);
    println!();
    println!("scratch removed; source opened mode=ro only, nothing uploaded");
}
