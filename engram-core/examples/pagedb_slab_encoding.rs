//! What sealing page-db slabs with Zstd instead of Raw costs and saves, on
//! real data.
//!
//! Two copies of one database taken some minutes apart stand in for two
//! consecutive captures: the first is captured as a Base, the second as the
//! incremental against the first's map. Both are captured twice, once with
//! slabs sealed Raw (how every slab was sealed before) and once with the
//! current encoding, and the sealed slab and map bytes of each are reported.
//!
//! The inputs are opened `mode=ro` by capture and are never modified; take the
//! copies with SQLite's backup API (which keeps page numbers) from a read-only
//! connection to the live store. Nothing is uploaded, and the scratch staging
//! tree is removed on exit.
//!
//! usage: cargo run --release -p engram-core --features test-support \
//!        --example pagedb_slab_encoding -- <first-copy.db> <later-copy.db>

use engram_core::capture_db::{with_slab_encoding, PageDbCapture, SLAB_ENCODING};
use engram_core::envelope::Encoding;
use engram_core::staging::Staging;

#[path = "support/cli.rs"]
mod cli;

fn mib(bytes: u64) -> f64 {
    bytes as f64 / (1024.0 * 1024.0)
}

struct Measured {
    slabs: usize,
    slab_raw: u64,
    slab_wire: u64,
    full_slabs_at_raw_bucket: usize,
    map_wire: u64,
    millis: u128,
}

fn measure(capture: &PageDbCapture, millis: u128) -> Measured {
    // Page-map objects this capture wrote: the tip and every map chunk staged
    // locally (a Patch also names the head's map objects, which it reuses).
    let map_wire = capture.items[0]
        .chunks
        .iter()
        .chain(&capture.items[0].closure_only)
        .filter(|reference| {
            reference.object_type == engram_core::envelope::ObjectType::PageMap
                && reference.staged_locally
        })
        .map(|reference| reference.wire_len.unwrap_or(0))
        .sum();
    Measured {
        slabs: capture.slabs_sealed.len(),
        slab_raw: capture.slabs_sealed.iter().map(|slab| slab.raw_len).sum(),
        slab_wire: capture.slabs_sealed.iter().map(|slab| slab.wire_len).sum(),
        full_slabs_at_raw_bucket: capture
            .slabs_sealed
            .iter()
            .filter(|slab| slab.wire_len == 1_310_763)
            .count(),
        map_wire,
        millis,
    }
}

fn report(label: &str, measured: &Measured) {
    println!(
        "  {label:<11} slabs={:>7}  raw={:>10.1} MiB  slab wire={:>10.1} MiB ({:>5.3} of raw)  \
         slabs at 1,310,763 B={:>7}  map wire={:>7.1} MiB  {:>7} ms",
        measured.slabs,
        mib(measured.slab_raw),
        mib(measured.slab_wire),
        measured.slab_wire as f64 / measured.slab_raw.max(1) as f64,
        measured.full_slabs_at_raw_bucket,
        mib(measured.map_wire),
        measured.millis,
    );
}

/// How far the page-map objects a capture wrote (sealed Raw) would shrink if
/// the envelope compressed them at the level `seal` uses for Zstd.
fn report_map_compressibility(staging: &Staging<'_>, capture: &PageDbCapture) {
    let mut raw = 0u64;
    let mut compressed = 0u64;
    for reference in capture.items[0]
        .chunks
        .iter()
        .chain(&capture.items[0].closure_only)
        .filter(|reference| {
            reference.object_type == engram_core::envelope::ObjectType::PageMap
                && reference.staged_locally
        })
    {
        let name: String = reference
            .object_id
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        let wire = std::fs::read(staging.dir.join(name)).expect("staged map object");
        let context = engram_core::envelope::ObjectContext {
            account_id: staging.account_id,
            keyset_id: staging.keyset_id,
            object_id: reference.object_id,
            object_type: engram_core::envelope::ObjectType::PageMap,
            key_epoch: staging.key_epoch,
            encoding: Encoding::from_u8(reference.encoding_id).expect("known encoding"),
        };
        let plaintext =
            engram_core::envelope::open(staging.bmk, &context, &wire).expect("open map object");
        raw += plaintext.len() as u64;
        compressed += zstd::bulk::compress(&plaintext, 12)
            .expect("compress")
            .len() as u64;
    }
    println!(
        "  (base page-map plaintext {:.1} MiB, zstd level 12 {:.1} MiB, {:.3} of raw)",
        mib(raw),
        mib(compressed),
        compressed as f64 / raw.max(1) as f64
    );
}

/// Capture `first` as a Base and `later` as the incremental against it, with
/// slabs sealed under `encoding`, in a fresh staging directory.
fn run(
    scratch: &std::path::Path,
    encoding: Encoding,
    first: &std::path::Path,
    later: &std::path::Path,
) -> (Measured, Measured) {
    let dir = scratch.join(format!("{encoding:?}"));
    std::fs::create_dir_all(&dir).expect("scratch staging dir");
    let bmk = [0x5au8; 32];
    let staging = Staging {
        bmk: &bmk,
        chunker_bmk_epoch0: &bmk,
        account_id: [0x11; 16],
        keyset_id: [0x22; 16],
        key_epoch: 0,
        dir: dir.clone(),
    };
    let mut next_id: u64 = 1;
    let mut mint = move || {
        let mut id = [0u8; 16];
        id[..8].copy_from_slice(&next_id.to_le_bytes());
        next_id += 1;
        id
    };
    with_slab_encoding(encoding, || {
        let started = std::time::Instant::now();
        let base = staging
            .capture_page_db("measure/db", first, &mut mint, None)
            .expect("base capture");
        let base_measured = measure(&base, started.elapsed().as_millis());
        if encoding == SLAB_ENCODING {
            report_map_compressibility(&staging, &base);
        }
        let head = staging
            .materialize_head_map(&base.map_tip)
            .expect("materialise the base map");
        let started = std::time::Instant::now();
        let incremental = staging
            .capture_page_db("measure/db", later, &mut mint, Some(&head))
            .expect("incremental capture");
        let incremental_measured = measure(&incremental, started.elapsed().as_millis());
        println!(
            "  ({encoding:?}: incremental is a {}, {} pages, {} slabs reused)",
            if incremental.status.is_base {
                "Base"
            } else {
                "Patch"
            },
            incremental.status.page_count,
            incremental.status.slabs_reused
        );
        (base_measured, incremental_measured)
    })
}

fn main() {
    const USAGE: &str = "usage: pagedb_slab_encoding [--help] <first-copy.db> <later-copy.db>";
    let raw: Vec<String> = std::env::args().skip(1).collect();
    cli::check_help(&raw, USAGE);
    for arg in &raw {
        if arg.starts_with('-') {
            cli::refuse_unknown(arg);
        }
    }
    let mut args = raw.into_iter();
    let (Some(first), Some(later)) = (args.next(), args.next()) else {
        eprintln!("{USAGE}");
        std::process::exit(2);
    };
    let (first, later) = (
        std::path::PathBuf::from(first),
        std::path::PathBuf::from(later),
    );
    let scratch = std::env::temp_dir().join(format!("engram-slab-encoding-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&scratch);

    println!("first  {}", first.display());
    println!("later  {}", later.display());
    let (raw_base, raw_incremental) = run(&scratch, Encoding::Raw, &first, &later);
    let (new_base, new_incremental) = run(&scratch, SLAB_ENCODING, &first, &later);
    let _ = std::fs::remove_dir_all(&scratch);

    println!("BASE");
    report("Raw", &raw_base);
    report(&format!("{SLAB_ENCODING:?}"), &new_base);
    println!("INCREMENTAL");
    report("Raw", &raw_incremental);
    report(&format!("{SLAB_ENCODING:?}"), &new_incremental);
    println!(
        "slab wire, {SLAB_ENCODING:?} / Raw: base {:.3}, incremental {:.3}",
        new_base.slab_wire as f64 / raw_base.slab_wire.max(1) as f64,
        new_incremental.slab_wire as f64 / raw_incremental.slab_wire.max(1) as f64
    );
}
