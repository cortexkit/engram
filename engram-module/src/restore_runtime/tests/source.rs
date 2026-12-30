use crate::test_support::*;
use crate::*;

mod backup_source;

#[test]
fn staging_source_refuses_an_object_epoch_missing_from_the_keyring() {
    let _kdf_slot = crate::test_support::kdf();
    use engram_core::restore::ChunkSource;

    let path = ceremony_test_dir();
    let object_id = [0xA4; 16];
    let old_bmk = [0x44; 32];
    let object_context = engram_core::envelope::ObjectContext {
        account_id: [1; 16],
        keyset_id: [2; 16],
        object_id,
        object_type: engram_core::envelope::ObjectType::Chunk,
        key_epoch: 0,
        encoding: engram_core::envelope::Encoding::Zstd,
    };
    let wire =
        engram_core::envelope::seal(&old_bmk, &object_context, &[0x24; 24], b"old epoch").unwrap();
    std::fs::write(path.join(hex16(&object_id)), wire).unwrap();
    let keystore = keystore::Keystore {
        unknown: Default::default(),
        account_id: object_context.account_id,
        keyset_id: object_context.keyset_id,
        device_pseudonym: [3; 16],
        device_seed: [4; 32],
        pending_device_seed: None,
        bmks: vec![(1, [0x55; 32])],
        wrapper_locator: [5; 32],
        control_head: [6; 32],
        control_seq: 1,
        verified_key_epoch: None,
        genesis_wire: Vec::new(),
        wrapper_wire: Vec::new(),
        roster_devices: Vec::new(),
        cloud_purged: false,
        genesis_recovery_confirmed: true,
        account_generation: 0,
        cloud_quota_bytes: None,
        cloud_account: false,
    };
    let source = StagingSource {
        job_reads: None,
        repeated: None,
        staging_dir: path.clone(),
        staging_root: path.clone().into(),
        cloud: None,
        cloud_holds_objects: false,
        restore_pin: None,
        keystore: Arc::new(keystore),
        missing_cloud_objects: Arc::new(std::sync::Mutex::new(std::collections::BTreeSet::new())),
    };
    let object = engram_core::commit::ObjRef {
        object_id,
        digest: *blake3::hash(b"old epoch").as_bytes(),
        encoding_id: engram_core::envelope::Encoding::Zstd as u8,
        key_epoch: 0,
        raw_len: 9,
        wire_len: 9,
        wire_b3: *blake3::hash(b"old epoch").as_bytes(),
    };

    assert!(matches!(
        source.fetch(&object, engram_core::envelope::ObjectType::Chunk),
        Err(engram_core::restore::RestoreError::KeyUnavailable(0))
    ));
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn one_manifest_verifier_serves_a_whole_sweep() {
    let _kdf_slot = crate::test_support::kdf();
    let (path, state, source, descriptor) = backup_test_fixture();
    let capture = json!({
        "descriptorPath": descriptor,
        "sourceRoot": source,
        "captureOnly": true,
    });
    for _ in 0..3 {
        state.backup_run_management(&capture).unwrap();
    }
    let ks = state.enrollment().unwrap();
    let generations = state
        .store
        .as_ref()
        .unwrap()
        .list_unpublished_generations()
        .unwrap();
    assert_eq!(generations.len(), 3);
    let chain = vec![engram_core::control::record_from_bytes(&ks.genesis_wire).unwrap()];
    // A keystore whose own key and roster no longer include the signer,
    // as after this device's key rotated: every manifest then needs the
    // historical roster from the chain.
    let mut rotated = state.enrollment().unwrap();
    rotated.device_seed = [0x77; 32];
    rotated.roster_devices.clear();
    let fetches = std::cell::Cell::new(0u32);
    let verifier = VerifierCell::new();
    for generation in &generations {
        let wire = std::fs::read(
            path.join("staging")
                .join(hex16(&generation.pub_id))
                .join(hex16(&generation.manifest_object_id)),
        )
        .unwrap();
        let context = engram_core::envelope::ObjectContext {
            account_id: ks.account_id,
            keyset_id: ks.keyset_id,
            object_id: generation.manifest_object_id,
            object_type: engram_core::envelope::ObjectType::Manifest,
            key_epoch: generation.key_epoch,
            encoding: engram_core::envelope::Encoding::Zstd,
        };
        let plaintext = engram_core::envelope::open(
            &ks.bmk_for_epoch(generation.key_epoch).unwrap(),
            &context,
            &wire,
        )
        .unwrap();
        verify_root_with_available_chain(
            generation.manifest_object_id,
            &plaintext,
            &generation_commit_ref(generation),
            cached_verifier(&verifier, || {
                fetches.set(fetches.get() + 1);
                manifest_verifier(&chain).map(Some)
            })
            .expect("chain verifier must be available"),
            &rotated,
        )
        .expect("the historical roster authorizes the pre-rotation signer");
    }
    assert_eq!(
        fetches.get(),
        1,
        "the chain is fetched and indexed once per sweep"
    );
    let _ = std::fs::remove_dir_all(path);
}

/// The second read finds the staged file gone, so only kept contents can answer
/// it. An object that the run doesn't come back to isn't kept.
#[test]
fn staging_source_keeps_only_the_contents_it_needs_again() {
    let _kdf_slot = crate::test_support::kdf();
    use engram_core::{
        commit::ObjRef,
        envelope::{seal, Encoding, ObjectContext, ObjectType},
        restore::ChunkSource,
    };

    let (path, state, _, _) = backup_test_fixture();
    let keystore = state.enrollment().unwrap();
    let (key_epoch, key) = keystore.bmks[0];
    let staging_dir = path.join("staging").join("repeated");
    std::fs::create_dir_all(&staging_dir).unwrap();
    let objects = [0xA1, 0xA2].map(|id| {
        let context = ObjectContext {
            account_id: keystore.account_id,
            keyset_id: keystore.keyset_id,
            object_id: [id; 16],
            object_type: ObjectType::Chunk,
            key_epoch,
            encoding: Encoding::Zstd,
        };
        let wire = seal(&key, &context, &[id; 24], &[id; 9]).unwrap();
        std::fs::write(staging_dir.join(hex16(&[id; 16])), &wire).unwrap();
        ObjRef {
            object_id: [id; 16],
            digest: *blake3::hash(&[id; 9]).as_bytes(),
            encoding_id: Encoding::Zstd as u8,
            key_epoch,
            raw_len: 9,
            wire_len: wire.len() as u64,
            wire_b3: *blake3::hash(&wire).as_bytes(),
        }
    });
    let [twice, once] = &objects;
    let requests = [twice, once, twice].map(|object| (object, ObjectType::Chunk));
    let source = StagingSource {
        job_reads: None,
        repeated: restore_runtime::repeated_reads::RepeatedReads::of(requests.into_iter()),
        staging_dir: staging_dir.clone(),
        staging_root: path.join("staging").into(),
        cloud: None,
        cloud_holds_objects: false,
        restore_pin: None,
        keystore: Arc::new(keystore),
        missing_cloud_objects: Default::default(),
    };
    for object in &objects {
        source.fetch(object, ObjectType::Chunk).unwrap();
        std::fs::remove_file(staging_dir.join(hex16(&object.object_id))).unwrap();
    }
    assert_eq!(source.fetch(twice, ObjectType::Chunk).unwrap(), [0xA1; 9]);
    assert!(source.fetch(once, ObjectType::Chunk).is_err());
    let _ = std::fs::remove_dir_all(path);
}
