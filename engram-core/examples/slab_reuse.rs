//! READ-ONLY probe: would a slab-digest filter actually save the fetch?
//!
//! The dedup map is reset to the published head's manifest on every capture
//! (deliberate poison prevention), and for PageDb that means re-fetching every
//! referenced slab to re-hash its pages -- a measured 26-31 minutes per capture
//! on this account.
//!
//! A filter could keep the persisted map's rows whose slab digest still appears
//! in the head manifest, fetching only the rest. THE SAVING IS ENTIRELY AN
//! OVERLAP QUESTION, so this measures the overlap rather than predicting it.
//!
//! Reports slab COUNT, not bytes: the fetch is round-trip bound (~3s/object
//! regardless of size), so count predicts wall-clock saving and bytes does not.
//! An earlier version of this probe reported both and they agreed -- because
//! both were computed from the same wrong predicate, which is what agreement
//! between two units derived from one mistake looks like.
//!
//! Reads only: the local store (mode=ro) and a staged journal file.
//! Usage: slab_reuse <module-data-dir> <head-staging-dir> --recovery-code CODE

use std::collections::BTreeSet;
use std::path::Path;

#[allow(dead_code)]
#[path = "support/recovery.rs"]
mod recovery;

/// Collect the distinct slab digests a PageDb entry references.
///
/// A slice-bearing chunk IS a slab reference: `digest` is the slab's plaintext
/// digest and `slice` locates the page run inside it. Filetree and WholeDb
/// entries also carry `digest`, which is why membership is decided by the
/// journal's own `page_db` map rather than by this shape.
fn collect_slabs(value: &serde_json::Value, out: &mut BTreeSet<String>) {
    if value.get("slice").is_some() {
        if let Some(digest) = value.get("digest") {
            out.insert(digest.to_string());
        }
    }
    match value {
        serde_json::Value::Array(items) => items.iter().for_each(|v| collect_slabs(v, out)),
        serde_json::Value::Object(map) => map.values().for_each(|v| collect_slabs(v, out)),
        _ => {}
    }
}

fn main() -> recovery::Result<()> {
    let ([dir, staging], code) = recovery::positional(
        "usage: slab_reuse <module-data-dir> <head-staging-dir> --recovery-code CODE",
    )?;
    let keys = recovery::Keys::load(&Path::new(&dir).join("keystore.json"), &code)?;

    // --- the head's slab set, from its staged journal ---
    let journal = serde_json::to_value(recovery::journal(Path::new(&staging), &keys)?)?;

    let page_db_modules: BTreeSet<String> = journal
        .get("page_db")
        .and_then(|v| v.as_object())
        .map(|map| map.keys().cloned().collect())
        .unwrap_or_default();

    let mut head_slabs: BTreeSet<String> = Default::default();
    if let Some(entries) = journal.get("entries").and_then(|v| v.as_object()) {
        for (module, value) in entries {
            if !page_db_modules.contains(module) {
                continue;
            }
            let mut per: BTreeSet<String> = Default::default();
            collect_slabs(value, &mut per);
            println!("  {module}: {} distinct slabs", per.len());
            head_slabs.extend(per);
        }
    }
    println!("head PageDb slabs      : {}", head_slabs.len());

    // --- the persisted map's slab set ---
    let db = format!("{dir}/store.db");
    let conn = rusqlite::Connection::open_with_flags(
        format!("file:{db}?mode=ro"),
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_URI,
    )
    .expect("store opens read-only");
    let (map_object_id, chunk_count): (Vec<u8>, i64) = conn
        .query_row(
            "SELECT object_id, chunk_count FROM dedup_map_meta WHERE id = 1",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .expect("dedup_map_meta row");
    let mut statement = conn
        .prepare("SELECT chunk_blob FROM dedup_map_chunks ORDER BY seq")
        .expect("chunk query");
    let chunks: Vec<Vec<u8>> = statement
        .query_map([], |row| row.get::<_, Vec<u8>>(0))
        .expect("chunk rows")
        .map(|r| r.expect("chunk blob"))
        .collect();
    let sealed: usize = chunks.iter().map(|c| c.len()).sum();
    println!("persisted map          : {chunk_count} chunks, {sealed} sealed bytes");

    let map_context = engram_core::envelope::ObjectContext {
        account_id: keys.account_id,
        keyset_id: keys.keyset_id,
        object_id: map_object_id.try_into().expect("map object id 16"),
        object_type: engram_core::envelope::ObjectType::DedupMap,
        key_epoch: 0,
        encoding: engram_core::envelope::Encoding::Zstd,
    };
    // EACH CHUNK IS ITS OWN ENVELOPE and the loader concatenates the opened
    // PLAINTEXT -- read from load_dedup_map after opening a concatenation of
    // ciphertext returned Malformed.
    let mut map_plain: Vec<u8> = Vec::new();
    for chunk in &chunks {
        let key_epoch = engram_core::envelope::parse_header(chunk)?.key_epoch;
        map_plain.extend_from_slice(&engram_core::envelope::open(
            keys.bmk(key_epoch)?,
            &engram_core::envelope::ObjectContext {
                key_epoch,
                ..map_context
            },
            chunk,
        )?);
    }
    let map: serde_json::Value = serde_json::from_slice(&map_plain).expect("map parses");

    // Rows carry `slice.slab_digest`; the head manifest carries the slab's
    // `digest`. Same 32-byte plaintext digest, different field names -- which is
    // the join the filter would perform.
    let mut map_slabs: BTreeSet<String> = Default::default();
    fn collect_map_slabs(value: &serde_json::Value, out: &mut BTreeSet<String>) {
        if let Some(slice) = value.get("slice") {
            if let Some(digest) = slice.get("slab_digest") {
                out.insert(digest.to_string());
            }
        }
        match value {
            serde_json::Value::Array(items) => items.iter().for_each(|v| collect_map_slabs(v, out)),
            serde_json::Value::Object(m) => m.values().for_each(|v| collect_map_slabs(v, out)),
            _ => {}
        }
    }
    collect_map_slabs(&map, &mut map_slabs);
    println!("map distinct slabs     : {}", map_slabs.len());

    let covered = head_slabs.intersection(&map_slabs).count();
    let missing = head_slabs.len().saturating_sub(covered);
    println!();
    println!("=== THE NUMBER THAT RANKS THE WORK ===");
    println!("head slabs already in the persisted map : {covered}");
    println!("head slabs the filter would still fetch : {missing}");
    if !head_slabs.is_empty() {
        let pct = covered as f64 / head_slabs.len() as f64 * 100.0;
        println!("coverage                                : {pct:.1}%");
        // Priced in the unit the decision is about: wall time, at the measured
        // ~3s per object round trip.
        println!(
            "fetch now  ~{:.0} min   after filter ~{:.0} min",
            head_slabs.len() as f64 * 3.0 / 60.0,
            missing as f64 * 3.0 / 60.0
        );
    }
    Ok(())
}
