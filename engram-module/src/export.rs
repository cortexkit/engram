//! Generation export for the destructive Cloud Plane v2 cutover.
//!
//! The export is a self-contained ciphertext object directory plus the exact
//! keystore that can open it. Cloud reads use the already-minted worker token;
//! the account JWT is never the authority for object recovery.

use std::collections::BTreeSet;
use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};

use engram_core::commit::DataRef;

use crate::{cloud, hex16, keystore};

const KEYSTORE_EXPORT_NAME: &str = "keystore.json";
const MANIFEST_SHA256_RECORD: &str = "manifest.sha256";

#[derive(Debug, serde::Serialize, PartialEq, Eq)]
pub struct ExportResult {
    pub objects: u64,
    pub bytes: u64,
    pub missing: Vec<String>,
}

#[derive(Debug, thiserror::Error)]
pub enum ExportError {
    #[error("generation {0} is not present in the local ledger")]
    GenerationNotFound(u64),
    #[error("export directory must be outside module staging")]
    InsideStaging,
    #[error("export directory already exists: {0}")]
    DirectoryExists(PathBuf),
    #[error("export I/O at {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("manifest for generation {generation} is unavailable locally and from the worker")]
    ManifestMissing { generation: u64 },
    #[error("fetching manifest for generation {generation}: {error:?}")]
    ManifestFetch {
        generation: u64,
        error: cloud::CloudError,
    },
    #[error("manifest for generation {generation} is invalid: {detail}")]
    ManifestInvalid { generation: u64, detail: String },
}

fn io(path: impl Into<PathBuf>, source: std::io::Error) -> ExportError {
    ExportError::Io {
        path: path.into(),
        source,
    }
}

/// Export one generation's manifest-derived object closure.
///
/// The manifest is included in `objects`, so a complete export has one file per
/// object needed to locate and restore the generation. Payload fetch failures
/// are accumulated in `missing`; the manifest itself must be available because
/// no honest closure can be reported without decoding it.
pub fn export_generation(
    store: &engram_store::EngramStore,
    keystore_file: &keystore::KeystoreFile,
    keystore: &keystore::Keystore,
    target: &cloud::CloudTarget,
    generation_seq: u64,
    dir: &Path,
) -> Result<ExportResult, ExportError> {
    let generation = store
        .generation(Some(generation_seq))
        .map_err(|error| {
            io(
                "generation ledger",
                std::io::Error::other(error.to_string()),
            )
        })?
        .ok_or(ExportError::GenerationNotFound(generation_seq))?;
    let staging_root = keystore_file.data_dir().join("staging");
    if dir.starts_with(&staging_root) {
        return Err(ExportError::InsideStaging);
    }
    create_private_directory(dir)?;

    let staging_dir = staging_root.join(hex16(&generation.pub_id));
    let manifest_name = hex16(&generation.manifest_object_id);
    let manifest_path = staging_dir.join(&manifest_name);
    let manifest_wire = match fs::read(&manifest_path) {
        Ok(wire) => wire,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => target
            .get_object(&generation.manifest_object_id)
            .map_err(|error| ExportError::ManifestFetch {
                generation: generation_seq,
                error,
            })?
            .ok_or(ExportError::ManifestMissing {
                generation: generation_seq,
            })?,
        Err(error) => return Err(io(manifest_path, error)),
    };
    let entries = super::decode_generation_manifest(&generation, keystore, &manifest_wire)
        .map_err(|detail| ExportError::ManifestInvalid {
            generation: generation_seq,
            detail,
        })?;

    let mut closure = BTreeSet::from([generation.manifest_object_id]);
    for entry in entries {
        for item in entry.items {
            for data in item.data {
                closure.insert(match data {
                    DataRef::Whole { obj } => obj.object_id,
                    DataRef::Slice { slab, .. } => slab.object_id,
                });
            }
        }
    }

    let mut objects = 0u64;
    let mut bytes = 0u64;
    let mut missing = Vec::new();
    for object_id in closure {
        let name = hex16(&object_id);
        let wire = if object_id == generation.manifest_object_id {
            Some(manifest_wire.clone())
        } else {
            let local_path = staging_dir.join(&name);
            match fs::read(&local_path) {
                Ok(wire) => Some(wire),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    target.get_object(&object_id).ok().flatten()
                }
                Err(error) => return Err(io(local_path, error)),
            }
        };
        let Some(wire) = wire else {
            missing.push(name);
            continue;
        };
        let output = dir.join(&name);
        write_new_file(&output, &wire)?;
        objects += 1;
        bytes = bytes.saturating_add(wire.len() as u64);
    }

    let keystore_source = keystore_file.data_dir().join(KEYSTORE_EXPORT_NAME);
    let keystore_destination = dir.join(KEYSTORE_EXPORT_NAME);
    let keystore_bytes = fs::read(&keystore_source).map_err(|error| io(&keystore_source, error))?;
    write_new_file(&keystore_destination, &keystore_bytes)?;
    set_file_mode_0600(&keystore_destination)?;

    let digest = sha256(&manifest_wire);
    let record = format!("{}  {}\n", hex(&digest), manifest_name);
    write_new_file(&dir.join(MANIFEST_SHA256_RECORD), record.as_bytes())?;

    Ok(ExportResult {
        objects,
        bytes,
        missing,
    })
}

fn create_private_directory(dir: &Path) -> Result<(), ExportError> {
    if dir.exists() {
        return Err(ExportError::DirectoryExists(dir.to_path_buf()));
    }
    if let Some(parent) = dir.parent() {
        fs::create_dir_all(parent).map_err(|error| io(parent, error))?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt as _;
        let mut builder = fs::DirBuilder::new();
        builder.mode(0o700);
        builder.create(dir).map_err(|error| io(dir, error))?;
    }
    #[cfg(not(unix))]
    fs::create_dir(dir).map_err(|error| io(dir, error))?;
    Ok(())
}

fn write_new_file(path: &Path, bytes: &[u8]) -> Result<(), ExportError> {
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .map_err(|error| io(path, error))?;
    file.write_all(bytes).map_err(|error| io(path, error))?;
    file.sync_all().map_err(|error| io(path, error))
}

fn set_file_mode_0600(path: &Path) -> Result<(), ExportError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))
            .map_err(|error| io(path, error))?;
    }
    Ok(())
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

// A compact SHA-256 implementation keeps this one-file record self-contained
// without adding a runtime dependency solely for one digest.
fn sha256(input: &[u8]) -> [u8; 32] {
    const INITIAL: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];

    let bit_len = (input.len() as u64).wrapping_mul(8);
    let mut padded = input.to_vec();
    padded.push(0x80);
    while padded.len() % 64 != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    let mut state = INITIAL;
    for block in padded.chunks_exact(64) {
        let mut words = [0u32; 64];
        for (index, bytes) in block.chunks_exact(4).enumerate() {
            words[index] = u32::from_be_bytes(bytes.try_into().expect("four-byte word"));
        }
        for index in 16..64 {
            let s0 = words[index - 15].rotate_right(7)
                ^ words[index - 15].rotate_right(18)
                ^ (words[index - 15] >> 3);
            let s1 = words[index - 2].rotate_right(17)
                ^ words[index - 2].rotate_right(19)
                ^ (words[index - 2] >> 10);
            words[index] = words[index - 16]
                .wrapping_add(s0)
                .wrapping_add(words[index - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = state;
        for index in 0..64 {
            let sum1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let choose = (e & f) ^ ((!e) & g);
            let temp1 = h
                .wrapping_add(sum1)
                .wrapping_add(choose)
                .wrapping_add(K[index])
                .wrapping_add(words[index]);
            let sum0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let majority = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = sum0.wrapping_add(majority);
            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }
        for (slot, value) in state.iter_mut().zip([a, b, c, d, e, f, g, h]) {
            *slot = slot.wrapping_add(value);
        }
    }

    let mut output = [0u8; 32];
    for (chunk, value) in output.chunks_exact_mut(4).zip(state) {
        chunk.copy_from_slice(&value.to_be_bytes());
    }
    output
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn manifest_sha256_uses_the_standard_digest() {
        assert_eq!(
            hex(&sha256(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }
}
