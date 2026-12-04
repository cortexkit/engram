//! Paired PageDb-vs-WholeDb capture over one database, on live data.
//!
//! The account ledger cannot answer "what did PageDb buy" because the mechanism
//! changed in the same generation that added two modules, so every era differs
//! in both mechanism and dataset. A paired run removes the confound: one file,
//! both mechanisms, back to back, with a churn window between repeats so the
//! incremental cost is measured against real writes rather than a synthetic
//! edit.
//!
//! Read-only throughout. The source is opened mode=ro, nothing is uploaded, and
//! the scratch tree is removed on exit — so this is safe to point at a live
//! store that a running module is writing to.
//!
//! usage: pagedb_ab <db-path> [churn-seconds]

use engram_core::staging::Staging;

#[path = "support/cli.rs"]
mod cli;

fn mib(bytes: u64) -> f64 {
    bytes as f64 / (1024.0 * 1024.0)
}

fn main() {
    const USAGE: &str = "usage: pagedb_ab [--help] <db-path> [churn-seconds]";
    let raw: Vec<String> = std::env::args().skip(1).collect();
    cli::check_help(&raw, USAGE);
    for arg in &raw {
        if arg.starts_with('-') {
            cli::refuse_unknown(arg);
        }
    }
    let mut args = raw.into_iter();
    let Some(source) = args.next().map(std::path::PathBuf::from) else {
        eprintln!("{USAGE}");
        std::process::exit(2);
    };
    let churn_secs: u64 = args.next().and_then(|v| v.parse().ok()).unwrap_or(60);

    if !source.is_file() {
        eprintln!("not a file: {}", source.display());
        std::process::exit(2);
    }
    let source_len = std::fs::metadata(&source).map(|m| m.len()).unwrap_or(0);

    let scratch = std::env::temp_dir().join(format!("engram-pagedb-ab-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&scratch);
    std::fs::create_dir_all(&scratch).expect("scratch dir");

    let bmk = [0x5au8; 32];
    let staging = Staging {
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

    println!(
        "source     {} ({:.1} MiB)",
        source.display(),
        mib(source_len)
    );
    println!("churn gap  {churn_secs}s between the paired repeats");
    println!();

    // ---- PageDb, cold ----
    let t = std::time::Instant::now();
    let page_cold = match staging.capture_page_db("ab/db", &source, &mut mint, None) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("PAGEDB COLD FAILED: {e:?}");
            std::process::exit(1);
        }
    };
    let page_cold_ms = t.elapsed().as_millis();
    let page_cold_pages = page_cold.page_digests.len();
    println!(
        "PAGEDB   cold   {page_cold_ms} ms   pages={page_cold_pages}   txn_hold={} ms",
        page_cold.read_transaction_hold.as_millis()
    );

    // ---- WholeDb, cold: the same file through the CDC path ----
    let t = std::time::Instant::now();
    let whole_cold = match staging.capture_whole_db("ab/whole", &source, &mut mint, None) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("WHOLEDB COLD FAILED: {e:?}");
            std::process::exit(1);
        }
    };
    let whole_cold_ms = t.elapsed().as_millis();
    let whole_cold_chunks: usize = whole_cold.iter().map(|i| i.chunks.len()).sum();
    println!("WHOLEDB  cold   {whole_cold_ms} ms   chunks={whole_cold_chunks}");

    // ---- wait for writes: the module that owns this database keeps running,
    // so a gap here produces real churn rather than a synthetic edit ----
    println!();
    println!("waiting {churn_secs}s for live writes...");
    std::thread::sleep(std::time::Duration::from_secs(churn_secs));
    println!();

    // ---- PageDb, warm: how many pages actually moved ----
    let t = std::time::Instant::now();
    let page_warm = match staging.capture_page_db("ab/db", &source, &mut mint, None) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("PAGEDB WARM FAILED: {e:?}");
            std::process::exit(1);
        }
    };
    let page_warm_ms = t.elapsed().as_millis();
    let comparable = page_cold_pages.min(page_warm.page_digests.len());
    let same_pages = page_cold
        .page_digests
        .iter()
        .zip(page_warm.page_digests.iter())
        .filter(|(a, b)| a == b)
        .count();
    let moved_pages = comparable.saturating_sub(same_pages)
        + page_warm.page_digests.len().saturating_sub(comparable);

    // Region amplification for the SAME dirty page set: how many fixed-size
    // regions would have to be re-uploaded if a region is dirty whenever any
    // page inside it changed. Answers "does a finer region help" from the
    // measured scatter rather than from an assumed distribution.
    let dirty_page_indices: Vec<usize> = page_cold
        .page_digests
        .iter()
        .zip(page_warm.page_digests.iter())
        .enumerate()
        .filter(|(_, (a, b))| a != b)
        .map(|(i, _)| i)
        .chain(comparable..page_warm.page_digests.len())
        .collect();
    let page_bytes = 4096usize;
    println!(
        "--- REGION AMPLIFICATION FOR THE SAME {} DIRTY PAGES ---",
        dirty_page_indices.len()
    );
    for region_kib in [4usize, 16, 64, 128, 256, 512, 1024] {
        let pages_per_region = (region_kib * 1024) / page_bytes;
        let dirty_regions: std::collections::HashSet<usize> = dirty_page_indices
            .iter()
            .map(|i| i / pages_per_region)
            .collect();
        let total_regions = page_warm.page_digests.len().div_ceil(pages_per_region);
        let upload_mib = (dirty_regions.len() * region_kib) as f64 / 1024.0;
        println!(
            "  {region_kib:>5} KiB regions: {:>7} of {:>7} dirty -> {upload_mib:>9.1} MiB uploaded",
            dirty_regions.len(),
            total_regions
        );
    }

    // ---- WholeDb, warm: how many chunks actually moved ----
    let t = std::time::Instant::now();
    let whole_warm = match staging.capture_whole_db("ab/whole", &source, &mut mint, None) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("WHOLEDB WARM FAILED: {e:?}");
            std::process::exit(1);
        }
    };
    let whole_warm_ms = t.elapsed().as_millis();

    // Chunk identity is the plaintext digest (ChunkRef::digest), which is what
    // the dedup map keys on -- so a moved chunk is one whose digest is absent
    // from the cold set. wire_len is the sealed size when known; a dedup hit can
    // leave it absent, so unknown is reported as such rather than counted zero.
    let cold_digests: std::collections::HashSet<_> = whole_cold
        .iter()
        .flat_map(|i| i.chunks.iter().map(|c| c.digest))
        .collect();
    let warm_chunks: Vec<_> = whole_warm.iter().flat_map(|i| i.chunks.iter()).collect();
    let moved: Vec<_> = warm_chunks
        .iter()
        .filter(|c| !cold_digests.contains(&c.digest))
        .collect();
    let moved_chunks = moved.len();
    let moved_raw_bytes: u64 = moved.iter().map(|c| c.raw_len).sum();
    let moved_wire_bytes: u64 = moved.iter().filter_map(|c| c.wire_len).sum();
    let unknown_wire = moved.iter().filter(|c| c.wire_len.is_none()).count();

    println!(
        "PAGEDB   warm   {page_warm_ms} ms   pages_moved={moved_pages} of {}",
        page_warm.page_digests.len()
    );
    println!(
        "WHOLEDB  warm   {whole_warm_ms} ms   chunks_moved={moved_chunks} of {}",
        warm_chunks.len()
    );
    println!();
    println!("--- INCREMENTAL COST OF THE SAME {churn_secs}s OF LIVE WRITES ---");
    println!(
        "  PageDb    {moved_pages} pages   {:.2} MiB raw (before slab packing)",
        mib(moved_pages as u64 * 4096)
    );
    println!(
        "  WholeDb   {moved_chunks} chunks   {:.2} MiB raw   {:.2} MiB sealed{}",
        mib(moved_raw_bytes),
        mib(moved_wire_bytes),
        if unknown_wire > 0 {
            format!("  ({unknown_wire} chunks report no sealed length)")
        } else {
            String::new()
        }
    );
    // Compare raw against raw: sealed sizes are only known for some chunks, and
    // the PageDb figure is pre-packing, so raw-vs-raw is the one honest ratio.
    let page_raw = (moved_pages as u64 * 4096).max(1);
    if moved_pages > 0 && moved_raw_bytes > 0 {
        println!(
            "  ratio     {:.1}x less raw data under PageDb",
            moved_raw_bytes as f64 / page_raw as f64
        );
    } else if moved_pages == 0 && moved_chunks == 0 {
        println!("  no writes landed in the window: rerun with a longer churn gap");
    }

    let _ = std::fs::remove_dir_all(&scratch);
    println!();
    println!("scratch removed; source opened mode=ro only, nothing uploaded");
}
