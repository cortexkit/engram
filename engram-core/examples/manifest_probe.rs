fn main() {
    let args: Vec<String> = std::env::args().collect();
    let (dir, mid, pub_id) = (&args[1], &args[2], &args[3]);
    let raw = std::fs::read(std::path::Path::new(dir).join("keystore.json")).expect("keystore");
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
    // bmks is [[epoch, [32 bytes]], ...]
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
    let path = std::path::Path::new(dir)
        .join("staging")
        .join(pub_id)
        .join(mid);
    let wire = std::fs::read(&path).expect("manifest wire");
    println!("  wire bytes: {}", wire.len());
    let ctx = engram_core::envelope::ObjectContext {
        account_id: account,
        keyset_id: keyset,
        object_id: oid,
        object_type: engram_core::envelope::ObjectType::Manifest,
        key_epoch: 0,
        encoding: engram_core::envelope::Encoding::Zstd,
    };
    match engram_core::envelope::open(&bmk, &ctx, &wire) {
        Ok(pt) => {
            println!("  envelope open: OK ({} plaintext bytes)", pt.len());
            match engram_core::commit::decode_manifest_plaintext(&pt) {
                Some((_c, e)) => println!("  decode_manifest: OK ({} entries)", e.len()),
                None => println!("  decode_manifest: FAILED -- this is the refusal's cause"),
            }
        }
        Err(e) => println!("  envelope open: FAILED {e:?} -- this is the refusal's cause"),
    }
}
