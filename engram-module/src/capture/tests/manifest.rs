use crate::test_support::*;
use crate::*;

#[test]
fn export_refuses_a_manifest_with_a_forged_signer() {
    let _kdf_slot = crate::test_support::kdf();
    let (path, state, generation) = staged_local_publication();
    let ks = state.enrollment().unwrap();
    let manifest_path = path
        .join("staging")
        .join(hex16(&generation.pub_id))
        .join(hex16(&generation.manifest_object_id));
    let context = engram_core::envelope::ObjectContext {
        account_id: ks.account_id,
        keyset_id: ks.keyset_id,
        object_id: generation.manifest_object_id,
        object_type: engram_core::envelope::ObjectType::Manifest,
        key_epoch: generation.key_epoch,
        encoding: engram_core::envelope::Encoding::Zstd,
    };
    let bmk = ks.bmk_for_epoch(generation.key_epoch).unwrap();
    let plaintext =
        engram_core::envelope::open(&bmk, &context, &std::fs::read(&manifest_path).unwrap())
            .unwrap();
    // Same header and body, so the same commit hash the ledger holds;
    // only the signer is a key no roster ever authorized. Both body
    // formats forge the same way: re-sign the authenticated root.
    let own_key = ed25519_dalek::SigningKey::from_bytes(&ks.device_seed);
    let mut roster_keys = vec![own_key.verifying_key()];
    roster_keys.extend(
        ks.roster_devices
            .iter()
            .filter_map(|(key, _)| ed25519_dalek::VerifyingKey::from_bytes(key).ok()),
    );
    let expected = engram_core::commit::CommitRef {
        object_id: generation.manifest_object_id,
        commit_hash: generation.commit_hash,
        key_epoch: generation.key_epoch,
        encoding_id: engram_core::envelope::Encoding::Zstd as u8,
    };
    let authenticated = engram_core::commit::verify_manifest_root_object(
        generation.manifest_object_id,
        &plaintext,
        &expected,
        None,
        &roster_keys,
    )
    .unwrap();
    let forger = ed25519_dalek::SigningKey::from_bytes(&[0x6f; 32]);
    let forged_wire = match authenticated {
        engram_core::commit::AuthenticatedManifest::Unpieced(verified) => {
            let forged = engram_core::commit::SignedCommit::build(
                verified.commit.header.clone(),
                &verified.entries,
                &forger,
            )
            .unwrap();
            assert_eq!(forged.commit_hash(), generation.commit_hash);
            let forged_plaintext = forged.to_manifest_plaintext(&verified.entries).unwrap();
            engram_core::envelope::seal(&bmk, &context, &[0x6e; 24], &forged_plaintext).unwrap()
        }
        engram_core::commit::AuthenticatedManifest::Pieced(authenticated) => {
            let piece_keys = pieced_keys_from_keystore(&ks);
            let staging_root = state.keystore.as_ref().unwrap().data_dir().join("staging");
            let staging_dir = staging_root.join(hex16(&generation.pub_id));
            let mut fetch_piece = {
                let staging_dir = staging_dir.clone();
                let staging_root = staging_root.clone();
                move |object_id: [u8; 16]| -> Result<Option<Vec<u8>>, String> {
                    let name = hex16(&object_id);
                    match read_staged_file_optional(&staging_dir.join(&name)) {
                        Ok(Some(wire)) => return Ok(Some(wire)),
                        Ok(None) => {}
                        Err(problem) => return Err(problem),
                    }
                    if let Ok(dirs) = std::fs::read_dir(&staging_root) {
                        for dir in dirs.flatten() {
                            match read_staged_file_optional(&dir.path().join(&name)) {
                                Ok(Some(wire)) => return Ok(Some(wire)),
                                Ok(None) => {}
                                Err(problem) => return Err(problem),
                            }
                        }
                    }
                    Ok(None)
                }
            };
            let loaded = engram_core::commit::load_entries(
                &engram_core::commit::AuthenticatedManifest::Pieced(authenticated.clone()),
                &piece_keys,
                &mut fetch_piece,
                engram_core::commit::Selection::All,
            )
            .unwrap();
            let forged = engram_core::commit::SignedCommit::build_pieced(
                loaded.commit.header.clone(),
                &loaded.entries,
                &authenticated.root,
                &forger,
            )
            .unwrap();
            assert_eq!(forged.commit_hash(), generation.commit_hash);
            let forged_plaintext = forged
                .to_pieced_root_plaintext(&authenticated.root)
                .unwrap();
            engram_core::envelope::seal(&bmk, &context, &[0x6e; 24], &forged_plaintext).unwrap()
        }
    };
    std::fs::write(&manifest_path, forged_wire).unwrap();
    let (chain, _) = chain_with_signer_revoked(&state);

    let error = export::export_generation(
        state.store.as_ref().unwrap(),
        state.keystore.as_ref().unwrap(),
        &ks,
        &ChainExportReader {
            chain,
            wrapper: (ks.wrapper_locator, ks.wrapper_wire.clone()),
        },
        generation.device_seq,
        &path.join("forged-signer-export"),
    )
    .unwrap_err();
    assert!(
        matches!(error, export::ExportError::ManifestInvalid { .. }),
        "{error}"
    );
    drop(state);
    let _ = std::fs::remove_dir_all(path);
}
