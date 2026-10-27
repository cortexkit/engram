//! Count the slabs and whole objects a staged manifest references, and how
//! many of each are absent from the generation's staging directory.
//!
//! Reads both body formats: a pieced root's index pieces are read from local
//! staging (the generation's own directory, then every other staging
//! directory) and loaded through the core loader.
//!
//! Usage: slab_gap <engram_dir> <manifest-object-id-hex> <pub-id-hex>

use std::collections::BTreeMap;
use std::path::Path;

use engram_core::commit::{AuthenticatedManifest, CommitRef, PieceKeys, Selection};
use engram_core::envelope::{Encoding, ObjectContext, ObjectType};

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let (dir, mid, pub_id) = (&args[1], &args[2], &args[3]);
    let raw = std::fs::read(Path::new(dir).join("keystore.json")).expect("keystore");
    let keystore: serde_json::Value = serde_json::from_slice(&raw).expect("json");
    let oid: [u8; 16] = (0..16)
        .map(|i| u8::from_str_radix(&mid[i * 2..i * 2 + 2], 16).unwrap())
        .collect::<Vec<_>>()
        .try_into()
        .unwrap();
    let staging_root = Path::new(dir).join("staging");
    let staging = staging_root.join(pub_id);
    let wire = std::fs::read(staging.join(mid)).expect("manifest");
    let (root, keys) = open_root(&keystore, oid, &wire).expect("open manifest root");
    let entries = engram_core::commit::load_entries(
        &root,
        &keys,
        |object_id| staged_piece(&staging_root, &staging, object_id),
        Selection::All,
    )
    .expect("load manifest entries")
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

/// Read an index piece from local staging: the generation's own directory
/// first, then every other staging directory. `Ok(None)` when no directory
/// holds it; any read error other than not-found is an error, never a miss.
fn staged_piece(
    staging_root: &Path,
    own_dir: &Path,
    object_id: [u8; 16],
) -> Result<Option<Vec<u8>>, String> {
    let name: String = object_id.iter().map(|b| format!("{b:02x}")).collect();
    let mut dirs = vec![own_dir.to_path_buf()];
    match std::fs::read_dir(staging_root) {
        Ok(listing) => {
            for entry in listing {
                let path = entry.map_err(|error| error.to_string())?.path();
                if path.is_dir() && path != own_dir {
                    dirs.push(path);
                }
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(format!("{}: {error}", staging_root.display())),
    }
    for dir in dirs {
        match std::fs::read(dir.join(&name)) {
            Ok(wire) => return Ok(Some(wire)),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(format!("{}: {error}", dir.join(&name).display())),
        }
    }
    Ok(None)
}
