#[path = "support/cli.rs"]
mod cli;

fn main() {
    const USAGE: &str = "usage: map_size [--help] [row-count]";
    let args: Vec<String> = std::env::args().skip(1).collect();
    cli::check_help(&args, USAGE);
    for arg in &args {
        if arg.starts_with('-') {
            cli::refuse_unknown(arg);
        }
    }
    // Mirror a PageDb dedup map at this account's scale: page rows keyed by
    // 32-byte digest hex, each carrying a slice reference.
    let mut map = engram_core::dedup::DedupMap::default();
    let n: usize = args.first().and_then(|a| a.parse().ok()).unwrap_or(424_367);
    for i in 0..n {
        let mut d = [0u8; 32];
        d[..8].copy_from_slice(&(i as u64).to_le_bytes());
        map.rows.insert(
            d.iter().map(|b| format!("{b:02x}")).collect::<String>(),
            engram_core::dedup::MapRow {
                object_id: [7u8; 16],
                encoding_id: 1,
                key_epoch: 0,
                raw_len: 4096,
                slice: Some(engram_core::dedup::MapSlice {
                    slab_digest: [9u8; 32],
                    offset: (i * 4096) as u64,
                    len: 4096,
                }),
                wire_len: Some(8192),
                wire_b3: Some([10; 32]),
            },
        );
    }
    let t = std::time::Instant::now();
    let body = serde_json::to_vec(&map).expect("serialize");
    println!(
        "  {n} rows -> {:.1} MiB JSON in {:?}",
        body.len() as f64 / 1048576.0,
        t.elapsed()
    );
}
