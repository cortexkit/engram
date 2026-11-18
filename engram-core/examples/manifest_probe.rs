//! Open one staged manifest step by step and report which step fails.
//!
//! Reads both body formats. An unpieced manifest carries its entries in the
//! root; a pieced root names index pieces, which are read from local staging
//! (the generation's own directory first, then every other staging directory,
//! because a reused piece stays where the generation that sealed it staged
//! it) and loaded through the core loader.
//!
//! Usage: manifest_probe <engram_dir> <manifest-object-id-hex> <pub-id-hex> --recovery-code CODE

use std::path::Path;

use engram_core::commit::{AuthenticatedManifest, Selection};

#[allow(dead_code)]
#[path = "support/recovery.rs"]
mod recovery;
#[path = "support/staged_manifest.rs"]
mod staged_manifest;

fn main() -> recovery::Result<()> {
    let ([dir, mid, pub_id], code) = recovery::positional(
        "usage: manifest_probe <engram_dir> <manifest-object-id-hex> <pub-id-hex> --recovery-code CODE",
    )?;
    let dir = Path::new(&dir);
    let keys = recovery::Keys::load(&dir.join("keystore.json"), &code)?;
    let oid = recovery::decode_id(&mid).ok_or("invalid manifest object id")?;
    let staging_root = dir.join("staging");
    let own_dir = staging_root.join(pub_id);
    let wire = std::fs::read(own_dir.join(mid)).expect("manifest wire");
    println!("  wire bytes: {}", wire.len());
    let root = staged_manifest::open_root(&keys, oid, &wire)?;
    match &root {
        AuthenticatedManifest::Unpieced(_) => println!("  root: OK (unpieced)"),
        AuthenticatedManifest::Pieced(pieced) => println!(
            "  root: OK (pieced, {} pieces, {} entries)",
            pieced.root.pieces.len(),
            pieced.root.entries.len()
        ),
    }
    let fetch = |object_id| staged_manifest::staged_piece(&staging_root, &own_dir, object_id);
    match keys.with_piece_keys(|keys| {
        engram_core::commit::load_entries(&root, keys, fetch, Selection::All)
    }) {
        Ok(loaded) => println!(
            "  load entries: OK ({} entries, {} pieces read)",
            loaded.entries.len(),
            loaded.piece_wires.len()
        ),
        Err(error) => println!("  load entries: FAILED {error} -- this is the refusal's cause"),
    }
    Ok(())
}
