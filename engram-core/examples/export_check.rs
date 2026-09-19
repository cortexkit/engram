//! RB-1 postcondition check for an `engram.export_generation` directory.
//!
//! Opens the manifest with the exported keystore, derives the closure from the
//! manifest (manifest object + every whole/slice object referenced), and
//! compares it against the object files present in the directory. Prints the
//! counts and the set differences so a mismatch names its members.
//!
//! Usage: export_check <export-dir> <manifest-object-id-hex>
fn main() {
    let args: Vec<String> = std::env::args().collect();
    let (dir, mid) = (&args[1], &args[2]);
    let dir = std::path::Path::new(dir);
    let raw = std::fs::read(dir.join("keystore.json")).expect("keystore.json");
    let v: serde_json::Value = serde_json::from_slice(&raw).expect("keystore json");
    let arr = |k: &str| -> Vec<u8> {
        v[k].as_array()
            .expect(k)
            .iter()
            .map(|x| x.as_u64().unwrap() as u8)
            .collect()
    };
    let account: [u8; 16] = arr("account_id").try_into().expect("account_id");
    let keyset: [u8; 16] = arr("keyset_id").try_into().expect("keyset_id");
    let bmks = v["bmks"].as_array().expect("bmks");
    let epoch0 = bmks
        .iter()
        .find(|e| e[0].as_u64() == Some(0))
        .expect("epoch 0 bmk");
    let bmk: [u8; 32] = epoch0[1]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| x.as_u64().unwrap() as u8)
        .collect::<Vec<_>>()
        .try_into()
        .expect("bmk32");
    let oid: [u8; 16] = (0..16)
        .map(|i| u8::from_str_radix(&mid[i * 2..i * 2 + 2], 16).unwrap())
        .collect::<Vec<_>>()
        .try_into()
        .unwrap();
    let wire = std::fs::read(dir.join(mid)).expect("manifest wire in export dir");
    let ctx = engram_core::envelope::ObjectContext {
        account_id: account,
        keyset_id: keyset,
        object_id: oid,
        object_type: engram_core::envelope::ObjectType::Manifest,
        key_epoch: 0,
        encoding: engram_core::envelope::Encoding::Zstd,
    };
    let pt = engram_core::envelope::open(&bmk, &ctx, &wire).expect("manifest envelope opens");
    let (_commit, entries) =
        engram_core::commit::decode_manifest_plaintext(&pt).expect("manifest decodes");
    let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
    let mut closure = std::collections::BTreeSet::from([mid.to_string()]);
    let mut refs = 0usize;
    for entry in &entries {
        for item in &entry.items {
            for data in &item.data {
                refs += 1;
                closure.insert(hex(&match data {
                    engram_core::commit::DataRef::Whole { obj } => obj.object_id,
                    engram_core::commit::DataRef::Slice { slab, .. } => slab.object_id,
                }));
            }
        }
    }
    let on_disk: std::collections::BTreeSet<String> = std::fs::read_dir(dir)
        .unwrap()
        .filter_map(|e| e.ok())
        .map(|e| e.file_name().to_string_lossy().to_string())
        .filter(|n| n.len() == 32 && n.chars().all(|c| c.is_ascii_hexdigit()))
        .collect();
    println!("  entries: {}  data refs: {}", entries.len(), refs);
    println!("  manifest-derived closure: {}", closure.len());
    println!("  object files on disk:     {}", on_disk.len());
    let missing: Vec<_> = closure.difference(&on_disk).collect();
    let extra: Vec<_> = on_disk.difference(&closure).collect();
    println!(
        "  in closure, not on disk: {} {:?}",
        missing.len(),
        missing.iter().take(5).collect::<Vec<_>>()
    );
    println!(
        "  on disk, not in closure: {} {:?}",
        extra.len(),
        extra.iter().take(5).collect::<Vec<_>>()
    );
    println!(
        "  verdict: {}",
        if missing.is_empty() && extra.is_empty() {
            "CLOSURE EXACT"
        } else {
            "MISMATCH"
        }
    );
}
