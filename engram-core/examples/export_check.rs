//! Postcondition check for an `engram.export_generation` directory.
//!
//! Opens the exported recovery wrapper and authenticates the manifest root,
//! loads every entry through the core loader with index pieces read from the
//! export directory alone, derives the closure (root object, every index
//! piece of a pieced root, every whole/slice object referenced, and each
//! PageDb map chain, split map chunk and materialized slab), and
//! compares it against the object files present in the directory. Prints the
//! counts and the set differences so a mismatch names its members. Both body
//! formats are read; an unpieced root has no pieces.
//!
//! Usage: export_check <export-dir> --recovery-code CODE

use std::fs;
use std::path::Path;

use engram_core::commit::{AuthenticatedManifest, CommitRef, ManifestResolveError, Selection};
use engram_core::envelope::{Encoding, ObjectContext, ObjectType};
use sha2::{Digest, Sha256};

#[allow(dead_code)]
#[path = "support/recovery.rs"]
mod recovery;
use recovery::{Keys, Result};

fn main() -> Result<()> {
    let ([dir], code) =
        recovery::positional("usage: export_check <export-dir> --recovery-code CODE")?;
    run(Path::new(&dir), &code)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|x| format!("{x:02x}")).collect()
}

fn run(dir: &Path, code: &str) -> Result<()> {
    let keys = Keys::load(&dir.join("keystore.json"), code)?;
    let (mid, root) = open_root(dir, &keys)?;
    let loaded = keys.with_piece_keys(|keys| {
        engram_core::commit::load_entries(
            &root,
            keys,
            |object_id| match fs::read(dir.join(hex(&object_id))) {
                Ok(wire) => Ok(Some(wire)),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
                Err(error) => Err(error.to_string()),
            },
            Selection::All,
        )
    })?;
    let mut closure = std::collections::BTreeSet::from([mid]);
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
    Ok(())
}

struct ExportSource<'a> {
    dir: &'a Path,
    keys: &'a Keys,
}

impl engram_core::restore::ChunkSource for ExportSource<'_> {
    fn fetch(
        &self,
        object: &engram_core::commit::ObjRef,
        object_type: ObjectType,
    ) -> std::result::Result<Vec<u8>, engram_core::restore::RestoreError> {
        use engram_core::restore::RestoreError;
        let name: String = object
            .object_id
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let wire = std::fs::read(self.dir.join(name))?;
        let bmk = self
            .keys
            .bmk(object.key_epoch)
            .map_err(|_| RestoreError::KeyUnavailable(object.key_epoch))?;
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

#[derive(serde::Deserialize)]
struct GenerationRecord {
    #[serde(rename = "generation_seq")]
    _generation_seq: u64,
    manifest_object_id: String,
    commit_hash: String,
    key_epoch: u32,
}

/// Read the same export artifacts as the restore reader. The manifest identity
/// comes from the generation record, not from the bytes being authenticated.
fn open_root(dir: &Path, keys: &Keys) -> Result<(String, AuthenticatedManifest)> {
    let record: GenerationRecord = serde_json::from_slice(&fs::read(dir.join("generation.json"))?)?;
    let manifest_id = recovery::decode_id(&record.manifest_object_id)
        .ok_or("generation.json: invalid manifest_object_id")?;
    let commit_hash =
        recovery::decode_id(&record.commit_hash).ok_or("generation.json: invalid commit_hash")?;
    let manifest_name = hex(&manifest_id);
    let wire = fs::read(dir.join(&manifest_name))?;
    let digest_record = format!("{}  {manifest_name}\n", hex(&Sha256::digest(&wire)));
    if fs::read(dir.join("manifest.sha256"))? != digest_record.as_bytes() {
        return Err("manifest.sha256 does not match the manifest".into());
    }
    let plaintext = engram_core::envelope::open(
        keys.bmk(record.key_epoch)?,
        &ObjectContext {
            account_id: keys.account_id,
            keyset_id: keys.keyset_id,
            object_id: manifest_id,
            key_epoch: record.key_epoch,
            object_type: ObjectType::Manifest,
            encoding: Encoding::Zstd,
        },
        &wire,
    )?;
    let expected = CommitRef {
        object_id: manifest_id,
        commit_hash,
        key_epoch: record.key_epoch,
        encoding_id: Encoding::Zstd as u8,
    };
    let chain_path = dir.join("control-chain.json");
    let root = match engram_core::commit::verify_manifest_root_object(
        manifest_id,
        &plaintext,
        &expected,
        None,
        &keys.signers(),
    ) {
        Ok(root) => root,
        Err(
            ManifestResolveError::UnauthorizedSignature | ManifestResolveError::ControlHeadNotFound,
        ) if chain_path.exists() => {
            let hex_records: Vec<String> = serde_json::from_slice(&fs::read(chain_path)?)?;
            let chain = hex_records
                .iter()
                .map(|text| {
                    let wire = recovery::decode_hex(text)
                        .ok_or("control-chain.json: record is not hex")?;
                    engram_core::control::record_from_bytes(&wire)
                        .ok_or("control-chain.json: malformed record")
                })
                .collect::<std::result::Result<Vec<_>, _>>()?;
            let roster = engram_core::control::verify_chain(&chain)
                .map_err(|error| format!("control-chain.json: invalid chain: {error:?}"))?;
            if roster.account_id != keys.account_id || roster.keyset_id != keys.keyset_id {
                return Err("control-chain.json belongs to another account or keyset".into());
            }
            engram_core::commit::ManifestVerifier::new(&chain)
                .map_err(|error| format!("control-chain.json: invalid chain: {error:?}"))?
                .verify_root_object(manifest_id, &plaintext, &expected, None)?
        }
        Err(error) => return Err(error.into()),
    };
    Ok((manifest_name, root))
}

#[cfg(test)]
mod tests {
    use super::*;
    use engram_core::commit::{CommitHeader, SignedCommit};
    use engram_core::control::{record_hash, record_to_bytes, sign_record, RecordBody};

    struct Scratch(std::path::PathBuf);

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn export_check_reads_generation_record_and_historical_signer() {
        let mut random = [0; 16];
        getrandom::getrandom(&mut random).unwrap();
        let dir =
            Scratch(std::env::temp_dir().join(format!("engram-export-check-{}", hex(&random))));
        fs::create_dir(&dir.0).unwrap();
        let dir = &dir.0;
        let (account_id, keyset_id, pseudonym, oid) = ([1; 16], [2; 16], [3; 16], [4; 16]);
        let bmk = [5; 32];
        let device = ed25519_dalek::SigningKey::from_bytes(&[6; 32]);
        let genesis = sign_record(
            [0; 32],
            0,
            &device,
            RecordBody::Genesis {
                account_id,
                keyset_id,
                device_pseudonym: pseudonym,
                recovery_authority_pubkey: ed25519_dalek::SigningKey::from_bytes(&[7; 32])
                    .verifying_key()
                    .to_bytes(),
                bmk_commitment: engram_core::control::bmk_commitment(&keyset_id, 0, &bmk),
                wrapper_locator: [8; 32],
                ts: 1,
            },
        );
        let (mut state, code) =
            recovery::fixture_state(account_id, keyset_id, pseudonym, &[], &[(0, bmk)]);
        let state_path = dir.join("keystore.json");
        fs::write(&state_path, state.to_string()).unwrap();
        let keys = Keys::load(&state_path, &code).unwrap();
        let commit = SignedCommit::build(
            CommitHeader {
                fmt_features: 0,
                writer_device_id: pseudonym,
                writer_device_seq: 1,
                control_head: record_hash(&genesis),
                parents: vec![],
                key_epoch: 0,
                entries_hash: [0; 32],
                state_root: [0; 32],
                checkpoint: false,
                checkpoint_anchors: vec![],
                header_archives: vec![],
            },
            &[],
            &device,
        )
        .unwrap();
        let wire = engram_core::envelope::seal(
            &bmk,
            &ObjectContext {
                account_id,
                keyset_id,
                object_id: oid,
                object_type: ObjectType::Manifest,
                key_epoch: 0,
                encoding: Encoding::Zstd,
            },
            &[9; 24],
            &commit.to_manifest_plaintext(&[]).unwrap(),
        )
        .unwrap();
        let name = hex(&oid);
        fs::write(dir.join(&name), &wire).unwrap();
        fs::write(
            dir.join("manifest.sha256"),
            format!("{}  {name}\n", hex(&Sha256::digest(&wire))),
        )
        .unwrap();
        let mut record = serde_json::json!({
            "generation_seq": 1, "manifest_object_id": name, "commit_hash": hex(&commit.commit_hash()), "key_epoch": 0,
        });
        let record_path = dir.join("generation.json");
        fs::write(&record_path, record.to_string()).unwrap();
        assert!(
            open_root(dir, &keys).is_err(),
            "the current roster does not contain the signer"
        );

        let chain = serde_json::json!([hex(&record_to_bytes(&genesis))]);
        fs::write(dir.join("control-chain.json"), chain.to_string()).unwrap();
        assert_eq!(open_root(dir, &keys).unwrap().0, name);

        record["commit_hash"] = serde_json::json!(hex(&[0; 32]));
        fs::write(&record_path, record.to_string()).unwrap();
        assert!(
            open_root(dir, &keys).is_err(),
            "must not trust the root's self-reported commit hash"
        );

        record["commit_hash"] = serde_json::json!(hex(&commit.commit_hash()));
        record["key_epoch"] = serde_json::json!(1);
        fs::write(&record_path, record.to_string()).unwrap();
        let error = open_root(dir, &keys).err().unwrap().to_string();
        assert!(
            error.contains("recovery wrapper has no backup key for epoch 1"),
            "{error}"
        );

        state["wrapper_wire"] = serde_json::json!([]);
        fs::write(&state_path, state.to_string()).unwrap();
        let error = Keys::load(&state_path, &code).err().unwrap().to_string();
        assert!(error.contains("empty recovery wrapper"), "{error}");
    }
}
