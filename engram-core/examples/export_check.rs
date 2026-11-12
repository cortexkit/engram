//! RB-1 postcondition check for an `engram.export_generation` directory.
//!
//! Opens and authenticates the manifest root with the exported keystore,
//! loads every entry through the core loader with index pieces read from the
//! export directory alone, derives the closure (root object, every index
//! piece of a pieced root, every whole/slice object referenced, and each
//! PageDb map chain, split map chunk and materialized slab), and
//! compares it against the object files present in the directory. Prints the
//! counts and the set differences so a mismatch names its members. Both body
//! formats are read; an unpieced root has no pieces.
//!
//! Usage: export_check <export-dir> <manifest-object-id-hex>

use std::collections::BTreeMap;
use std::path::Path;

use engram_core::commit::{AuthenticatedManifest, CommitRef, PieceKeys, Selection};
use engram_core::envelope::{Encoding, ObjectContext, ObjectType};

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let (dir, mid) = (&args[1], &args[2]);
    let dir = Path::new(dir);
    let raw = std::fs::read(dir.join("keystore.json")).expect("keystore.json");
    let keystore: serde_json::Value = serde_json::from_slice(&raw).expect("keystore json");
    let oid: [u8; 16] = (0..16)
        .map(|i| u8::from_str_radix(&mid[i * 2..i * 2 + 2], 16).unwrap())
        .collect::<Vec<_>>()
        .try_into()
        .unwrap();
    let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
    let wire = std::fs::read(dir.join(mid)).expect("manifest wire in export dir");
    let (root, keys) = open_root(&keystore, oid, &wire).expect("manifest root authenticates");
    let loaded = engram_core::commit::load_entries(
        &root,
        &keys,
        |object_id| match std::fs::read(dir.join(hex(&object_id))) {
            Ok(wire) => Ok(Some(wire)),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error.to_string()),
        },
        Selection::All,
    )
    .expect("manifest entries load from the export directory");
    let mut closure = std::collections::BTreeSet::from([mid.to_string()]);
    for row in root.piece_rows() {
        closure.insert(hex(&row.object_id));
    }
    let mut refs = 0usize;
    let source = ExportSource { dir, keys: &keys };
    for entry in &loaded.entries {
        for item in &entry.items {
            if let Some(tip) = engram_core::restore::page_map_tip(item) {
                refs += item.data.len();
                let map = engram_core::restore::fetch_page_map(&source, tip)
                    .expect("complete page map loads from the export directory");
                closure.extend(map.map_objects.iter().map(|object| hex(&object.object_id)));
                closure.extend(
                    map.rows
                        .values()
                        .filter_map(|row| row.slab.as_ref().map(|slab| hex(&slab.object_id))),
                );
                continue;
            }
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
    println!(
        "  entries: {}  index pieces: {}  data refs: {}",
        loaded.entries.len(),
        root.piece_rows().len(),
        refs
    );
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

struct ExportSource<'a> {
    dir: &'a Path,
    keys: &'a PieceKeys,
}

impl engram_core::restore::ChunkSource for ExportSource<'_> {
    fn fetch(
        &self,
        object: &engram_core::commit::ObjRef,
        object_type: ObjectType,
    ) -> Result<Vec<u8>, engram_core::restore::RestoreError> {
        use engram_core::restore::RestoreError;
        let name: String = object
            .object_id
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let wire = std::fs::read(self.dir.join(name))?;
        let bmk = self
            .keys
            .bmks
            .get(&object.key_epoch)
            .ok_or(RestoreError::KeyUnavailable(object.key_epoch))?;
        let context = ObjectContext {
            account_id: self.keys.account_id,
            keyset_id: self.keys.keyset_id,
            object_id: object.object_id,
            object_type,
            key_epoch: object.key_epoch,
            encoding: Encoding::from_u8(object.encoding_id)
                .ok_or(RestoreError::ObjectCorrupt(object.object_id))?,
        };
        engram_core::envelope::open(bmk, &context, &wire)
            .map_err(|_| RestoreError::ObjectCorrupt(object.object_id))
    }
}

/// Open a manifest root and authenticate it, for either body format.
///
/// The base key is the keystore's key for the epoch the envelope header
/// names. The authorized signers are the keystore's own device key and its
/// roster, which covers every manifest this device or a current roster member
/// wrote. This tool has no ledger row to supply the expected commit hash, so
/// it expects the hash of the root's own header: the signature check is what
/// authenticates the root. Returns the root and the keys its pieces open with.
fn open_root(
    keystore: &serde_json::Value,
    manifest_id: [u8; 16],
    wire: &[u8],
) -> Result<(AuthenticatedManifest, PieceKeys), String> {
    let bytes = |value: &serde_json::Value| -> Option<Vec<u8>> {
        value
            .as_array()?
            .iter()
            .map(|byte| byte.as_u64().and_then(|byte| u8::try_from(byte).ok()))
            .collect()
    };
    let account_id: [u8; 16] = bytes(&keystore["account_id"])
        .and_then(|id| id.try_into().ok())
        .ok_or("keystore: account_id unreadable")?;
    let keyset_id: [u8; 16] = bytes(&keystore["keyset_id"])
        .and_then(|id| id.try_into().ok())
        .ok_or("keystore: keyset_id unreadable")?;
    let mut bmks = BTreeMap::new();
    for pair in keystore["bmks"]
        .as_array()
        .ok_or("keystore: bmks unreadable")?
    {
        let epoch = pair[0]
            .as_u64()
            .and_then(|epoch| u32::try_from(epoch).ok())
            .ok_or("keystore: bmk epoch unreadable")?;
        let key: [u8; 32] = bytes(&pair[1])
            .and_then(|key| key.try_into().ok())
            .ok_or("keystore: bmk unreadable")?;
        bmks.insert(epoch, key);
    }
    let key_epoch = engram_core::envelope::parse_header(wire)
        .map_err(|error| format!("envelope header: FAILED {error:?}"))?
        .key_epoch;
    let bmk = bmks
        .get(&key_epoch)
        .ok_or_else(|| format!("envelope open: FAILED no base key for epoch {key_epoch}"))?;
    let context = ObjectContext {
        account_id,
        keyset_id,
        object_id: manifest_id,
        object_type: ObjectType::Manifest,
        key_epoch,
        encoding: Encoding::Zstd,
    };
    let plaintext = engram_core::envelope::open(bmk, &context, wire)
        .map_err(|error| format!("envelope open: FAILED {error:?}"))?;
    let header_len = plaintext
        .get(..4)
        .map(|len| u32::from_le_bytes([len[0], len[1], len[2], len[3]]) as usize)
        .ok_or("root: FAILED truncated header length")?;
    let header = plaintext
        .get(4..4usize.saturating_add(header_len))
        .ok_or("root: FAILED truncated header")?;
    let mut commit_hash = blake3::Hasher::new();
    commit_hash.update(engram_core::commit::CTX_COMMIT.as_bytes());
    commit_hash.update(header);
    let expected = CommitRef {
        object_id: manifest_id,
        commit_hash: *commit_hash.finalize().as_bytes(),
        key_epoch,
        encoding_id: Encoding::Zstd as u8,
    };
    let mut signers = Vec::new();
    if let Some(seed) =
        bytes(&keystore["device_seed"]).and_then(|seed| <[u8; 32]>::try_from(seed).ok())
    {
        signers.push(ed25519_dalek::SigningKey::from_bytes(&seed).verifying_key());
    }
    for device in keystore["roster_devices"].as_array().into_iter().flatten() {
        if let Some(key) = bytes(&device[0])
            .and_then(|key| <[u8; 32]>::try_from(key).ok())
            .and_then(|key| ed25519_dalek::VerifyingKey::from_bytes(&key).ok())
        {
            signers.push(key);
        }
    }
    let root = engram_core::commit::verify_manifest_root_object(
        manifest_id,
        &plaintext,
        &expected,
        None,
        &signers,
    )
    .map_err(|error| format!("root authentication: FAILED {error}"))?;
    Ok((
        root,
        PieceKeys {
            bmks,
            account_id,
            keyset_id,
        },
    ))
}
