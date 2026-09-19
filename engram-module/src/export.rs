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
    #[error("fetching object {object_id}: {error:?}")]
    ObjectFetch {
        object_id: String,
        error: cloud::CloudError,
    },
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
pub trait CloudObjectReader {
    fn get_object(&self, object_id: &[u8; 16]) -> Result<Option<Vec<u8>>, cloud::CloudError>;
}

impl CloudObjectReader for cloud::CloudTarget {
    fn get_object(&self, object_id: &[u8; 16]) -> Result<Option<Vec<u8>>, cloud::CloudError> {
        cloud::CloudTarget::get_object(self, object_id)
    }
}

pub fn export_generation(
    store: &engram_store::EngramStore,
    keystore_file: &keystore::KeystoreFile,
    keystore: &keystore::Keystore,
    target: &impl CloudObjectReader,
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
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => target
                    .get_object(&object_id)
                    .map_err(|error| ExportError::ObjectFetch {
                        object_id: name.clone(),
                        error,
                    })?,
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

fn sha256(input: &[u8]) -> [u8; 32] {
    use sha2::Digest;
    sha2::Sha256::digest(input).into()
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
