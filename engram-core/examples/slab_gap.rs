//! Count the slabs and whole objects a staged manifest references, and how
//! many of each are absent from the generation's staging directory.
//!
//! Reads both body formats: a pieced root's index pieces are read from local
//! staging (the generation's own directory, then every other staging
//! directory) and loaded through the core loader.
//!
//! Usage: slab_gap <engram_dir> <manifest-object-id-hex> <pub-id-hex> --recovery-code CODE

use std::path::Path;

use engram_core::commit::Selection;

#[allow(dead_code)]
#[path = "support/recovery.rs"]
mod recovery;
#[path = "support/staged_manifest.rs"]
mod staged_manifest;

fn main() -> recovery::Result<()> {
    let ([dir, mid, pub_id], code) = recovery::positional(
        "usage: slab_gap <engram_dir> <manifest-object-id-hex> <pub-id-hex> --recovery-code CODE",
    )?;
    let dir = Path::new(&dir);
    let keys = recovery::Keys::load(&dir.join("keystore.json"), &code)?;
    let oid = recovery::decode_id(&mid).ok_or("invalid manifest object id")?;
    let staging_root = dir.join("staging");
    let staging = staging_root.join(pub_id);
    let wire = std::fs::read(staging.join(mid)).expect("manifest");
    let root = staged_manifest::open_root(&keys, oid, &wire)?;
    let entries = keys
        .with_piece_keys(|keys| {
            engram_core::commit::load_entries(
                &root,
                keys,
                |object_id| staged_manifest::staged_piece(&staging_root, &staging, object_id),
                Selection::All,
            )
        })?
        .entries;
    use std::collections::BTreeSet;
    let (mut slabs, mut whole) = (BTreeSet::new(), BTreeSet::new());
    for e in &entries {
        for item in &e.items {
            for d in &item.data {
                match d {
                    engram_core::commit::DataRef::Slice { slab, .. } => {
                        slabs.insert(slab.object_id);
                    }
                    engram_core::commit::DataRef::Whole { obj } => {
                        whole.insert(obj.object_id);
                    }
                }
            }
        }
    }
    let present = |id: &[u8; 16]| {
        staging
            .join(id.iter().map(|b| format!("{b:02x}")).collect::<String>())
            .exists()
    };
    let sp = slabs.iter().filter(|id| present(id)).count();
    let sa = slabs.len() - sp;
    let wp = whole.iter().filter(|id| present(id)).count();
    let wa = whole.len() - wp;
    println!("  entries: {}", entries.len());
    println!(
        "  distinct SLABS referenced: {} | present locally: {} | ABSENT: {}",
        slabs.len(),
        sp,
        sa
    );
    println!(
        "  distinct WHOLE objects    : {} | present locally: {} | ABSENT: {}",
        whole.len(),
        wp,
        wa
    );
    Ok(())
}
