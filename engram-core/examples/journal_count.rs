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
//! Read-only. Opens the journal under the INDEX role with the live keystore's
//! epoch-0 BMK; it never writes and never contacts the cloud.
//!
//! usage: journal_count <staging-dir> <keystore.json>

fn main() {
    let dir = std::path::PathBuf::from(std::env::args().nth(1).expect("staging dir"));
    let keystore = std::env::args().nth(2).expect("keystore path");
    let ks: serde_json::Value =
        serde_json::from_slice(&std::fs::read(keystore).expect("keystore")).expect("keystore json");
    let bytes = |key: &str| -> Vec<u8> {
        ks[key]
            .as_array()
            .unwrap_or_else(|| panic!("keystore field {key}"))
            .iter()
            .map(|value| value.as_u64().expect("byte") as u8)
            .collect()
    };
    let account: [u8; 16] = bytes("account_id").try_into().expect("account_id");
    let keyset: [u8; 16] = bytes("keyset_id").try_into().expect("keyset_id");
    let bmk: [u8; 32] = ks["bmks"]
        .as_array()
        .expect("bmks")
        .iter()
        .find(|entry| entry[0].as_u64() == Some(0))
        .expect("epoch 0 bmk")[1]
        .as_array()
        .expect("bmk bytes")
        .iter()
        .map(|value| value.as_u64().expect("byte") as u8)
        .collect::<Vec<_>>()
        .try_into()
        .expect("bmk32");

    // journal.id holds the raw 16-byte object id, not its hex spelling.
    let object_id: [u8; 16] = std::fs::read(dir.join("journal.id"))
        .expect("journal.id")
        .as_slice()
        .try_into()
        .expect("journal.id is 16 bytes");
    let wire = std::fs::read(dir.join("journal.bin")).expect("journal.bin");
    let context = engram_core::envelope::ObjectContext {
        account_id: account,
        keyset_id: keyset,
        object_id,
        object_type: engram_core::envelope::ObjectType::StagingJournal,
        key_epoch: 0,
        encoding: engram_core::envelope::Encoding::Zstd,
    };
    let plaintext = engram_core::envelope::open(&bmk, &context, &wire).expect("journal opens");
    let journal: engram_core::staging::Journal =
        serde_json::from_slice(&plaintext).expect("journal json");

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
    let on_disk = std::fs::read_dir(&dir)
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
}
