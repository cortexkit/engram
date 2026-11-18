use std::{fs, path::Path};

use engram_core::commit::{AuthenticatedManifest, CommitRef};
use engram_core::envelope::{open, parse_header, Encoding, ObjectContext, ObjectType};

use super::recovery::Keys;

/// Unlike an export or ledger row, local staging supplies no expected commit
/// hash. Use the hash of the root's own header, and authenticate its signature
/// against the current roster.
pub fn open_root(
    keys: &Keys,
    manifest_id: [u8; 16],
    wire: &[u8],
) -> Result<AuthenticatedManifest, String> {
    let key_epoch = parse_header(wire)
        .map_err(|error| format!("envelope header: FAILED {error:?}"))?
        .key_epoch;
    let plaintext = open(
        keys.bmk(key_epoch)?,
        &ObjectContext {
            account_id: keys.account_id,
            keyset_id: keys.keyset_id,
            object_id: manifest_id,
            object_type: ObjectType::Manifest,
            key_epoch,
            encoding: Encoding::Zstd,
        },
        wire,
    )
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
    engram_core::commit::verify_manifest_root_object(
        manifest_id,
        &plaintext,
        &expected,
        None,
        &keys.signers(),
    )
    .map_err(|error| format!("root authentication: FAILED {error}"))
}

/// Reused pieces stay in the directory that staged them. Search the root's
/// own directory first and treat only not-found as a miss.
pub fn staged_piece(
    staging_root: &Path,
    own_dir: &Path,
    object_id: [u8; 16],
) -> Result<Option<Vec<u8>>, String> {
    let name: String = object_id.iter().map(|b| format!("{b:02x}")).collect();
    let mut dirs = vec![own_dir.to_path_buf()];
    match fs::read_dir(staging_root) {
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
        let path = dir.join(&name);
        match fs::read(&path) {
            Ok(wire) => return Ok(Some(wire)),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(format!("{}: {error}", path.display())),
        }
    }
    Ok(None)
}
