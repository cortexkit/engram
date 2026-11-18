//! Decode a staged generation's journal and report, per entry, how many object
//! references the publication declaration would claim.
//!
//! Written to settle a disagreement between two gauges rather than to browse:
//! `backup.status.generationClosure` counted 5,819 objects for a PageDb entry
//! while the declaration claimed 52, and only a decode of the real journal could
//! say which number described the publication. Compare the TOTAL it prints
//! against the object files on disk in the same directory — a gap is the set of
//! objects that are staged and claimed by nothing.
//!
//! Read-only. Opens the journal with the recovery wrapper's key for the
//! journal's epoch; it never writes and never contacts the cloud.
//!
//! Usage: journal_count <staging-dir> <keystore.json> --recovery-code CODE

use std::path::Path;

#[allow(dead_code)]
#[path = "support/recovery.rs"]
mod recovery;

fn main() -> recovery::Result<()> {
    let ([dir, keystore], code) = recovery::positional(
        "usage: journal_count <staging-dir> <keystore.json> --recovery-code CODE",
    )?;
    let dir = Path::new(&dir);
    let keys = recovery::Keys::load(Path::new(&keystore), &code)?;
    let journal = recovery::journal(dir, &keys)?;
    let mut total = 0usize;
    for (entry, items) in &journal.entries {
        let ids = engram_core::staging::entry_closure(items)
            .map(|reference| reference.object_id)
            .collect::<std::collections::BTreeSet<_>>();
        let refs = ids.len();
        // An object sealed by this capture is a file in this directory; one
        // reused from an earlier generation is referenced but absent here.
        let (mut new, mut new_bytes) = (0usize, 0u64);
        for id in &ids {
            let name: String = id.iter().map(|byte| format!("{byte:02x}")).collect();
            if let Ok(meta) = std::fs::metadata(dir.join(&name)) {
                new += 1;
                new_bytes += meta.len();
            }
        }
        let is_db = items.iter().any(|item| item.is_db);
        total += refs;
        println!(
            "  {entry}: {refs} refs in journal (is_db={is_db}); new {new} ({new_bytes} bytes), reused {}",
            refs - new
        );
    }
    for (entry, status) in &journal.page_db {
        println!("  page-db {entry}: {status:?}");
    }
    let on_disk = std::fs::read_dir(dir)
        .expect("staging dir")
        .filter_map(|entry| entry.ok())
        .filter(|entry| {
            let name = entry.file_name().to_string_lossy().to_string();
            name.len() == 32 && name.chars().all(|c| c.is_ascii_hexdigit())
        })
        .count();
    println!("  TOTAL refs the declaration would claim: {total}");
    println!("  object files staged on disk:            {on_disk}");
    println!(
        "  staged but claimed by nothing:          {}",
        on_disk.saturating_sub(total)
    );
    Ok(())
}
