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
pub trait CloudObjectReader {
    fn get_object(&self, object_id: &[u8; 16]) -> Result<Option<Vec<u8>>, cloud::CloudError>;

    /// The account's control chain, read only when a manifest's signer is
    /// outside the current roster, to authorize it at the manifest's own
    /// control head. `Ok(None)`: this reader has no chain, so such a manifest
    /// is refused.
    fn control_chain(
        &self,
        _account_id: &[u8; 16],
    ) -> Result<Option<Vec<Vec<u8>>>, cloud::CloudError> {
        Ok(None)
    }
}

impl CloudObjectReader for cloud::CloudTarget {
    fn get_object(&self, object_id: &[u8; 16]) -> Result<Option<Vec<u8>>, cloud::CloudError> {
        cloud::CloudTarget::get_object(self, object_id)
    }

    fn control_chain(
        &self,
        account_id: &[u8; 16],
    ) -> Result<Option<Vec<Vec<u8>>>, cloud::CloudError> {
        self.get_chain(account_id, 0).map(Some)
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
    let mut unfinished = UnfinishedExport(Some(dir));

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
    // Export must reach any retained generation, including one signed by a
    // device since revoked or rotated away, so it authorizes the signer the
    // way restore does: current roster first, then the historical chain.
    let entries = super::decode_generation_manifest_with_chain(
        &generation,
        keystore,
        &manifest_wire,
        &|| {
            target
                .control_chain(&keystore.account_id)
                .map_err(|error| format!("reading the control chain: {error:?}"))
        },
    )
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
                    match target.get_object(&object_id) {
                        Ok(wire) => wire,
                        Err(error) => {
                            eprintln!("engram export: object {name} unavailable: {error:?}");
                            None
                        }
                    }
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

    let digest = sha256(&manifest_wire);
    let record = format!("{}  {}\n", hex(&digest), manifest_name);
    write_new_file(&dir.join(MANIFEST_SHA256_RECORD), record.as_bytes())?;

    unfinished.0 = None;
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
        engram_core::private_fs::create_dir_all(parent).map_err(|error| io(parent, error))?;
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
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path).map_err(|error| io(path, error))?;
    file.write_all(bytes).map_err(|error| io(path, error))?;
    file.sync_all().map_err(|error| io(path, error))
}

struct UnfinishedExport<'a>(Option<&'a Path>);

impl Drop for UnfinishedExport<'_> {
    fn drop(&mut self) {
        // Only the directory created by this export is removed on failure;
        // pre-existing destinations never acquire this guard.
        if let Some(dir) = self.0 {
            if let Err(error) = fs::remove_dir_all(dir) {
                eprintln!(
                    "engram export: failed to remove incomplete export {}: {error}",
                    dir.display()
                );
            }
        }
    }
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

#[cfg(all(test, unix))]
mod permission_tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    #[test]
    fn exported_secret_is_private_at_creation() {
        let base = std::env::temp_dir().join(format!("engram-export-mode-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let dir = base.join("parent/export");
        create_private_directory(&dir).unwrap();
        for path in [&base, &base.join("parent"), &dir] {
            assert_eq!(
                fs::metadata(path).unwrap().permissions().mode() & 0o777,
                0o700
            );
        }
        let path = dir.join("secret");
        write_new_file(&path, b"secret").unwrap();
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        fs::remove_dir_all(base).unwrap();
    }
}

#[cfg(test)]
mod transport_tests {
    use super::*;
    fn fixture() -> (PathBuf, crate::EngramState, engram_store::GenerationRow) {
        use cortexkit_store_types::{Isolation, StorageBackend, StorageDescriptor};
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "engram-export-transport-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        fs::create_dir_all(&path).unwrap();
        let store = engram_store::EngramStore::open(&StorageDescriptor {
            module_id: "engram-export-test".into(),
            storage_namespace: "engram".into(),
            isolation: Isolation::Module,
            backend: StorageBackend::Sqlite {
                path: path.join("store.db").to_string_lossy().into_owned(),
            },
        })
        .unwrap();
        let state = crate::EngramState {
            store: Some(store),
            keystore: Some(keystore::KeystoreFile::new(&path)),
            connection_file_path: path.join("connection.json"),
            run_slot: Default::default(),
            active_run: Default::default(),
            run_acquisitions: Default::default(),
            capture_environment_derivations: Default::default(),
            verify_cloud_override: Default::default(),
            health_cache: Default::default(),
            capture_failure_gate: Default::default(),
            in_flight_ops: Default::default(),
            consecutive_stale_dedup_self_heals: Default::default(),
            session_lane: Default::default(),
            agent_claims: Default::default(),
            agent_routes: Default::default(),
        };
        state
            .enroll(&serde_json::json!({"localOnly": true}))
            .unwrap();
        let source = path.join("source");
        fs::create_dir_all(source.join("tree")).unwrap();
        fs::write(source.join("tree/data"), b"payload").unwrap();
        let descriptor = path.join("catalog.json");
        fs::write(&descriptor, r#"{"schema_version":1,"module_id":"configs","entries":[{"entry_id":"configs/tree","class":"portable","mechanism":"filetree","path":"tree"}]}"#).unwrap();
        state.backup_run_management(&serde_json::json!({"descriptorPath": descriptor, "sourceRoot": source, "captureOnly": true})).unwrap();
        let generation = state
            .store
            .as_ref()
            .unwrap()
            .unpublished_generation(None)
            .unwrap()
            .unwrap();
        (path, state, generation)
    }
    struct Offline;
    impl CloudObjectReader for Offline {
        fn get_object(&self, _: &[u8; 16]) -> Result<Option<Vec<u8>>, cloud::CloudError> {
            Err(cloud::CloudError::Http("transport offline".into()))
        }
    }
    #[test]
    fn export_accumulates_payload_transport_failure_as_missing() {
        let (path, state, generation) = fixture();
        let staging = path.join("staging").join(hex16(&generation.pub_id));
        let wire = fs::read(staging.join(hex16(&generation.manifest_object_id))).unwrap();
        let ks = state.enrollment().unwrap();
        let entries = crate::decode_generation_manifest(&generation, &ks, &wire).unwrap();
        let data = &entries[0].items[0].data[0];
        let id = match data {
            DataRef::Whole { obj } => obj.object_id,
            DataRef::Slice { slab, .. } => slab.object_id,
        };
        fs::remove_file(staging.join(hex16(&id))).unwrap();
        let result = export_generation(
            state.store.as_ref().unwrap(),
            state.keystore.as_ref().unwrap(),
            &ks,
            &Offline,
            generation.device_seq,
            &path.join("export"),
        )
        .unwrap();
        assert_eq!(result.missing, vec![hex16(&id)]);
        drop(state);
        fs::remove_dir_all(path).unwrap();
    }
    #[test]
    fn failed_manifest_export_leaves_destination_rerunnable() {
        let (path, state, generation) = fixture();
        let output = path.join("export");
        fs::remove_file(
            path.join("staging")
                .join(hex16(&generation.pub_id))
                .join(hex16(&generation.manifest_object_id)),
        )
        .unwrap();
        assert!(export_generation(
            state.store.as_ref().unwrap(),
            state.keystore.as_ref().unwrap(),
            &state.enrollment().unwrap(),
            &Offline,
            generation.device_seq,
            &output
        )
        .is_err());
        assert!(!output.exists());
        drop(state);
        fs::remove_dir_all(path).unwrap();
    }
}
