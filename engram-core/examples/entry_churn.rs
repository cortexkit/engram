//! Per-entry churn between two published generations.
//!
//! Answers the question a total upload figure cannot: WHICH catalog entries
//! re-upload, and how much of each is genuinely new. The ledger records one
//! `uploaded_bytes` per generation, so a 2.6 GB generation is indistinguishable
//! from twenty entries churning a little and one entry churning everything.
//!
//! Reads two manifests from local staging, decrypts both, and diffs their data
//! refs per entry. Read-only: opens nothing but staging files and the keystore.
//!
//! Both manifests and any reused index pieces must still be available locally.
//! A pieced root's index pieces are read from its own staging directory first,
//! then from the other local staging directories.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use engram_core::commit::Selection;

#[allow(dead_code)]
#[path = "support/recovery.rs"]
mod recovery;
#[path = "support/staged_manifest.rs"]
mod staged_manifest;

type EntryRefs = BTreeMap<String, BTreeSet<([u8; 16], u64)>>;

fn main() -> recovery::Result<()> {
    let ([dir, old_pub, old_mid, new_pub, new_mid], code) = recovery::positional(
        "usage: entry_churn <engram_dir> <old_pub_id> <old_mid> <new_pub_id> <new_mid> --recovery-code CODE",
    )?;
    let dir = Path::new(&dir);
    let keys = recovery::Keys::load(&dir.join("keystore.json"), &code)?;
    let load = |pub_id: &str, mid: &str| -> recovery::Result<EntryRefs> {
        let oid = recovery::decode_id(mid).ok_or("invalid manifest object id")?;
        let staging_root = dir.join("staging");
        let own_dir = staging_root.join(pub_id);
        let wire = std::fs::read(own_dir.join(mid))
            .map_err(|error| format!("cannot read local manifest {mid}: {error}"))?;
        let root = staged_manifest::open_root(&keys, oid, &wire)?;
        let entries = keys
            .with_piece_keys(|keys| {
                engram_core::commit::load_entries(
                    &root,
                    keys,
                    |id| staged_manifest::staged_piece(&staging_root, &own_dir, id),
                    Selection::All,
                )
            })?
            .entries;
        // Whole vs Slice per entry decides whether an entry is really running
        // PageDb or has fallen back to whole-file CDC. The declared mechanism
        // cannot answer that: a fallback keeps the declaration and changes the
        // refs. Only a Db item's slices are page runs: a File item's slice is
        // a filetree pack member, counted separately and kept out of the run
        // lengths.
        let mut kinds: BTreeMap<String, usize> = BTreeMap::new();
        let mut runlens: BTreeMap<u64, usize> = BTreeMap::new();
        let mut out: BTreeMap<String, BTreeSet<([u8; 16], u64)>> = BTreeMap::new();
        for e in entries {
            let set = out.entry(e.entry_id.clone()).or_default();
            for item in &e.items {
                let is_db = item.kind == engram_core::commit::ItemKind::Db;
                for r in &item.data {
                    match r {
                        engram_core::commit::DataRef::Slice { slab, .. } if !is_db => {
                            set.insert((slab.object_id, slab.raw_len));
                            *kinds.entry(format!("{}|pack", e.entry_id)).or_insert(0) += 1;
                        }
                        // `raw_len` is the PLAINTEXT length, so these figures are
                        // pre-compression: real upload bytes are smaller by
                        // roughly the zstd ratio. Proportions between entries are
                        // what this probe is for, and those hold.
                        engram_core::commit::DataRef::Whole { obj } => {
                            set.insert((obj.object_id, obj.raw_len));
                            *kinds.entry(format!("{}|whole", e.entry_id)).or_insert(0) += 1;
                        }
                        engram_core::commit::DataRef::Slice { slab, len, .. } => {
                            set.insert((slab.object_id, slab.raw_len));
                            let e = kinds.entry(format!("{}|slice", e.entry_id)).or_insert(0);
                            *e += 1;
                            // Run LENGTH is what distinguishes a healthy PageDb
                            // layout from a ratcheted one. A slice covering one
                            // page means that page sits alone between pages held
                            // in other slabs, so it can never coalesce with a
                            // neighbour again -- the run count then grows with
                            // every capture until it crosses the budget.
                            *runlens.entry(*len).or_insert(0usize) += 1;
                        }
                    }
                }
            }
        }
        for (k, n) in &kinds {
            eprintln!("  refkind {k} = {n}");
        }
        if !runlens.is_empty() {
            let total: usize = runlens.values().sum();
            let single = runlens.get(&4096).copied().unwrap_or(0);
            eprintln!(
                "  slice run lengths: {} refs, {} of them single-page ({:.1}%)",
                total,
                single,
                100.0 * single as f64 / total as f64
            );
            for (len, n) in runlens.iter().rev().take(4) {
                eprintln!("      len {:>9} bytes ({:>5} pages): {n}", len, len / 4096);
            }
        }
        Ok(out)
    };

    let old = load(&old_pub, &old_mid)?;
    let new = load(&new_pub, &new_mid)?;

    println!(
        "{:<34} {:>8} {:>8} {:>9} {:>7} {:>10}",
        "entry", "old", "new", "added", "churn%", "added_MB"
    );
    let mut total_add = 0usize;
    let mut total_new = 0usize;
    let mut total_mb = 0f64;
    for (eid, new_set) in &new {
        let empty = BTreeSet::new();
        let old_set = old.get(eid).unwrap_or(&empty);
        let added: Vec<_> = new_set.difference(old_set).collect();
        let add_mb = added.iter().map(|(_, l)| *l as f64).sum::<f64>() / 1e6;
        total_add += added.len();
        total_new += new_set.len();
        total_mb += add_mb;
        let pct = if new_set.is_empty() {
            0.0
        } else {
            100.0 * added.len() as f64 / new_set.len() as f64
        };
        println!(
            "{:<34} {:>8} {:>8} {:>9} {:>6.1}% {:>10.0}",
            eid,
            old_set.len(),
            new_set.len(),
            added.len(),
            pct,
            add_mb
        );
    }
    let pct = if total_new == 0 {
        0.0
    } else {
        100.0 * total_add as f64 / total_new as f64
    };
    println!(
        "{:<34} {:>8} {:>8} {:>9} {:>6.1}% {:>10.0}",
        "TOTAL",
        old.values().map(|s| s.len()).sum::<usize>(),
        total_new,
        total_add,
        pct,
        total_mb
    );
    Ok(())
}
