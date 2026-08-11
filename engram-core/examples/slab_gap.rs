fn main() {
    let args: Vec<String> = std::env::args().collect();
    let (dir, mid, pub_id) = (&args[1], &args[2], &args[3]);
    let raw = std::fs::read(std::path::Path::new(dir).join("keystore.json")).expect("keystore");
    let v: serde_json::Value = serde_json::from_slice(&raw).expect("json");
    let arr = |k: &str| -> Vec<u8> {
        v[k].as_array()
            .expect(k)
            .iter()
            .map(|x| x.as_u64().unwrap() as u8)
            .collect()
    };
    let account: [u8; 16] = arr("account_id").try_into().unwrap();
    let keyset: [u8; 16] = arr("keyset_id").try_into().unwrap();
    let bmks = v["bmks"].as_array().unwrap();
    let e0 = bmks.iter().find(|e| e[0].as_u64() == Some(0)).unwrap();
    let bmk: [u8; 32] = e0[1]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| x.as_u64().unwrap() as u8)
        .collect::<Vec<_>>()
        .try_into()
        .unwrap();
    let oid: [u8; 16] = (0..16)
        .map(|i| u8::from_str_radix(&mid[i * 2..i * 2 + 2], 16).unwrap())
        .collect::<Vec<_>>()
        .try_into()
        .unwrap();
    let staging = std::path::Path::new(dir).join("staging").join(pub_id);
    let wire = std::fs::read(staging.join(mid)).expect("manifest");
    let ctx = engram_core::envelope::ObjectContext {
        account_id: account,
        keyset_id: keyset,
        object_id: oid,
        object_type: engram_core::envelope::ObjectType::Manifest,
        key_epoch: 0,
        encoding: engram_core::envelope::Encoding::Zstd,
    };
    let pt = engram_core::envelope::open(&bmk, &ctx, &wire).expect("open");
    let (_c, entries) = engram_core::commit::decode_manifest_plaintext(&pt).expect("decode");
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
}
