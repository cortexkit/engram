use super::*;
use crate::test_support::manifest_cloud;
use ed25519_dalek::{Signer, SigningKey};
use engram_core::{
    backup_source::{encode_transport, seal, BackupSource, SEALED_LEN},
    commit::{AuthenticatedManifest, CommitHeader, ManifestResolveError, PiecedRoot, SignedCommit},
    control::{bmk_commitment, record_hash, sign_record, verify_chain, RecordBody},
    envelope::{self, Encoding, ObjectContext, ObjectType},
};

mod worker;

const OLD_BMK: [u8; 32] = [0x6A; 32];
const NEW_BMK: [u8; 32] = [0x7B; 32];
const WRITER: [u8; 16] = [0x51; 16];
const READER: [u8; 16] = [0x62; 16];
const WRITER_SEED: [u8; 32] = [0x3B; 32];
const CTX: ObjectContext = ObjectContext {
    account_id: [0x2A; 16],
    keyset_id: [0x39; 16],
    object_id: [0x49; 16],
    object_type: ObjectType::Manifest,
    key_epoch: 0,
    encoding: Encoding::Zstd,
};
const FULL_SOURCE: BackupSource = BackupSource {
    machine_id: [0x8C; 16],
    account_fingerprint: Some([0x9D; 16]),
};

struct Fixture {
    dir: tempfile::TempDir,
    commit: SignedCommit,
    wire: Vec<u8>,
    verifier: ManifestVerifier,
    reader: Arc<keystore::Keystore>,
    writer_key: SigningKey,
    reader_key: SigningKey,
}

fn manifest_wire(commit: &SignedCommit, nonce_byte: u8) -> Vec<u8> {
    let root = PiecedRoot {
        pieces: Vec::new(),
        entries: Vec::new(),
    };
    let plaintext = commit.to_pieced_root_plaintext(&root).unwrap();
    envelope::seal(&OLD_BMK, &CTX, &[nonce_byte; 24], &plaintext).unwrap()
}

impl Fixture {
    fn new() -> Self {
        let writer_key = SigningKey::from_bytes(&WRITER_SEED);
        let reader_key = SigningKey::from_bytes(&[0x4C; 32]);
        let genesis = sign_record(
            [0; 32],
            0,
            &writer_key,
            RecordBody::Genesis {
                account_id: CTX.account_id,
                keyset_id: CTX.keyset_id,
                device_pseudonym: WRITER,
                recovery_authority_pubkey: reader_key.verifying_key().to_bytes(),
                bmk_commitment: bmk_commitment(&CTX.keyset_id, 0, &OLD_BMK),
                wrapper_locator: [0xBC; 32],
                ts: 0,
            },
        );
        let added = sign_record(
            record_hash(&genesis),
            1,
            &writer_key,
            RecordBody::RosterAdd {
                new_pubkey: reader_key.verifying_key().to_bytes(),
                device_pseudonym: READER,
                ts: 1,
            },
        );
        let manifest_head = record_hash(&added);
        let revoked = sign_record(
            manifest_head,
            2,
            &reader_key,
            RecordBody::RosterRevoke {
                revoked_pubkey: writer_key.verifying_key().to_bytes(),
                reason_class: 0,
                ts: 2,
            },
        );
        let rotated = sign_record(
            record_hash(&revoked),
            3,
            &reader_key,
            RecordBody::KeyRotate {
                new_key_epoch: 1,
                new_wrapper_locator: [0xCD; 32],
                new_wrapper_ct_hash: [0xDE; 32],
                new_recovery_authority_pubkey: writer_key.verifying_key().to_bytes(),
                bmk_commitment: bmk_commitment(&CTX.keyset_id, 1, &NEW_BMK),
                ts: 3,
            },
        );
        let chain = [genesis, added, revoked, rotated];
        let latest = verify_chain(&chain).unwrap();
        let reader = keystore::Keystore {
            account_id: CTX.account_id,
            keyset_id: CTX.keyset_id,
            device_pseudonym: READER,
            device_seed: reader_key.to_bytes(),
            pending_device_seed: None,
            bmks: vec![(0, OLD_BMK), (1, NEW_BMK)],
            wrapper_locator: latest.wrapper_locator,
            control_head: latest.head,
            control_seq: 3,
            verified_key_epoch: Some(latest.key_epoch),
            account_generation: 0,
            cloud_quota_bytes: None,
            cloud_account: true,
            genesis_wire: Vec::new(),
            wrapper_wire: Vec::new(),
            roster_devices: latest.devices.into_iter().collect(),
            cloud_purged: false,
            genesis_recovery_confirmed: true,
            unknown: Default::default(),
        };
        let commit = SignedCommit::build_pieced(
            CommitHeader {
                fmt_features: 0,
                writer_device_id: WRITER,
                writer_device_seq: 42,
                control_head: manifest_head,
                parents: Vec::new(),
                key_epoch: CTX.key_epoch,
                entries_hash: [0; 32],
                state_root: [0; 32],
                checkpoint: false,
                checkpoint_anchors: Vec::new(),
                header_archives: Vec::new(),
            },
            &[],
            &PiecedRoot {
                pieces: Vec::new(),
                entries: Vec::new(),
            },
            &writer_key,
        )
        .unwrap();
        Self {
            dir: tempfile::tempdir().unwrap(),
            wire: manifest_wire(&commit, 0x4F),
            commit,
            verifier: ManifestVerifier::new(&chain).unwrap(),
            reader: Arc::new(reader),
            writer_key,
            reader_key,
        }
    }

    fn stage(&self, cloud: cloud::CloudTarget) -> StagingSource {
        let staging_dir = self.dir.path().to_owned();
        StagingSource {
            staging_root: staging_dir.clone().into(),
            staging_dir,
            cloud: Some(cloud),
            cloud_holds_objects: true,
            restore_pin: None,
            keystore: Arc::clone(&self.reader),
            missing_cloud_objects: Default::default(),
            job_reads: None,
            repeated: None,
        }
    }

    fn sealed_source(&self, source: &BackupSource) -> [u8; SEALED_LEN] {
        seal(
            &OLD_BMK,
            CTX.account_id,
            CTX.keyset_id,
            CTX.object_id,
            &self.commit,
            &self.writer_key,
            source,
        )
        .unwrap()
    }

    fn read(
        &self,
        source: &StagingSource,
        verifier: Option<&ManifestVerifier>,
    ) -> Result<(AuthenticatedManifest, u64, Option<BackupSource>), (String, String)> {
        source.read_manifest_root(
            CTX.object_id,
            self.commit.commit_hash(),
            Some(CTX.key_epoch),
            verifier,
        )
    }

    fn assert_root(&self, root: &AuthenticatedManifest, len: u64) {
        assert_eq!(root.commit(), &self.commit);
        assert_eq!(len, self.wire.len() as u64);
    }
}

#[test]
fn cloud_manifest_accepts_only_the_historical_root_signer_at_its_epoch() {
    let fixture = Fixture::new();
    assert_eq!(fixture.reader.verified_key_epoch, Some(1));
    assert_eq!(
        fixture.reader.roster_devices,
        [(fixture.reader_key.verifying_key().to_bytes(), READER)]
    );
    // The commit hash covers the header, not the signature. Signing the same
    // header with the other authorized key lets it seal the exact same binding.
    let other_commit = SignedCommit {
        header: fixture.commit.header.clone(),
        sig: fixture
            .reader_key
            .sign(&fixture.commit.commit_hash())
            .to_bytes(),
    };
    let wrong_signer = seal(
        &OLD_BMK,
        CTX.account_id,
        CTX.keyset_id,
        CTX.object_id,
        &other_commit,
        &fixture.reader_key,
        &FULL_SOURCE,
    )
    .unwrap();
    let machine_only = BackupSource {
        account_fingerprint: None,
        ..FULL_SOURCE
    };
    let (mut cloud, server) = manifest_cloud::serve(
        [
            wrong_signer,
            fixture.sealed_source(&FULL_SOURCE),
            fixture.sealed_source(&machine_only),
        ]
        .into_iter()
        .map(|record| (200, fixture.wire.clone(), Some(encode_transport(&record))))
        .collect(),
    );
    cloud.isolate_object_read_metrics();
    let source = fixture.stage(cloud.clone());
    let mut previous_root = None;
    for (form, expected) in [
        ("other signer", None),
        ("full", Some(FULL_SOURCE)),
        ("machine only", Some(machine_only)),
    ] {
        let (root, len, identity) = fixture.read(&source, Some(&fixture.verifier)).unwrap();
        fixture.assert_root(&root, len);
        assert!(identity == expected, "wrong identity for {form}");
        if let Some(previous) = previous_root.as_ref() {
            assert_eq!(previous, &root);
        }
        previous_root = Some(root);
    }
    let seen = server.join().unwrap();
    assert_eq!(seen.len(), 3);
    for (method, path, _, _) in seen {
        assert_eq!(method, "GET");
        assert_eq!(path, format!("/o/{}", hex16(&CTX.object_id)));
    }
    assert_eq!(
        cloud.object_read_metrics().json()["restore"],
        json!({"getAttempts": 3, "cacheHits": 0, "bytes": fixture.wire.len() * 3}),
    );
}

#[test]
fn cloud_manifest_ignores_swapped_corrupt_and_missing_source() {
    let fixture = Fixture::new();
    let other_manifest = seal(
        &OLD_BMK,
        CTX.account_id,
        CTX.keyset_id,
        [0xAF; 16],
        &fixture.commit,
        &fixture.writer_key,
        &FULL_SOURCE,
    )
    .unwrap();
    let mut corrupted = fixture.sealed_source(&FULL_SOURCE);
    corrupted[SEALED_LEN - 1] ^= 1;
    let headers = [
        Some(encode_transport(&other_manifest)),
        Some(encode_transport(&corrupted)),
        Some("short".into()),
        None,
    ];
    let (cloud, server) = manifest_cloud::serve(
        headers
            .into_iter()
            .map(|header| (200, fixture.wire.clone(), header))
            .collect(),
    );
    let source = fixture.stage(cloud);
    for _ in 0..4 {
        let (root, len, identity) = fixture.read(&source, Some(&fixture.verifier)).unwrap();
        fixture.assert_root(&root, len);
        assert!(identity.is_none());
    }
    assert_eq!(server.join().unwrap().len(), 4);
}

#[test]
fn cloud_manifest_source_does_not_mask_invalid_signature_or_size() {
    let fixture = Fixture::new();
    let header = encode_transport(&fixture.sealed_source(&FULL_SOURCE));
    let mut invalid_commit = fixture.commit.clone();
    invalid_commit.sig[0] ^= 1;
    let invalid_signature = manifest_wire(&invalid_commit, 0x5F);
    let mut oversized = fixture.wire.clone();
    oversized[35..engram_core::fmt::OBJECT_HEADER_LEN]
        .copy_from_slice(&envelope::wire_cap(ObjectType::Manifest).to_le_bytes());
    let (cloud, server) = manifest_cloud::serve(vec![
        (200, invalid_signature.clone(), None),
        (200, invalid_signature, Some(header.clone())),
        (200, oversized, Some(header)),
    ]);
    let source = fixture.stage(cloud);
    let read = || {
        fixture
            .read(&source, Some(&fixture.verifier))
            .err()
            .expect("root must fail")
    };
    let signature_error = read();
    assert_eq!(
        signature_error,
        (
            "object_corrupt".into(),
            format!(
                "manifest resolver: {}",
                ManifestResolveError::UnauthorizedSignature
            ),
        )
    );
    assert_eq!(read(), signature_error);
    assert_eq!(
        read(),
        (
            "object_corrupt".into(),
            "manifest envelope header is invalid".into()
        )
    );
    assert_eq!(server.join().unwrap().len(), 3);
}

#[test]
fn cloud_manifest_authenticated_without_history_does_not_yield_source() {
    for own_key in [true, false] {
        let mut fixture = Fixture::new();
        let reader = Arc::get_mut(&mut fixture.reader).unwrap();
        if own_key {
            reader.device_seed = WRITER_SEED;
        } else {
            reader
                .roster_devices
                .push((fixture.writer_key.verifying_key().to_bytes(), WRITER));
        }
        let (cloud, server) = manifest_cloud::serve(vec![(
            200,
            fixture.wire.clone(),
            Some(encode_transport(&fixture.sealed_source(&FULL_SOURCE))),
        )]);
        let (root, len, identity) = fixture.read(&fixture.stage(cloud), None).unwrap();
        fixture.assert_root(&root, len);
        assert!(identity.is_none());
        assert_eq!(server.join().unwrap().len(), 1);
    }
}

#[test]
fn staged_manifest_ignores_its_sidecar_and_does_not_ask_the_cloud() {
    let fixture = Fixture::new();
    let record = fixture.sealed_source(&FULL_SOURCE);
    std::fs::write(
        fixture.dir.path().join(hex16(&CTX.object_id)),
        &fixture.wire,
    )
    .unwrap();
    std::fs::write(
        fixture
            .dir
            .path()
            .join(engram_core::staging::BACKUP_SOURCE_FILE),
        record,
    )
    .unwrap();
    let (cloud, server) = manifest_cloud::serve(vec![(
        200,
        fixture.wire.clone(),
        Some(encode_transport(&record)),
    )]);
    let (root, len, identity) = fixture
        .read(&fixture.stage(cloud), Some(&fixture.verifier))
        .unwrap();
    fixture.assert_root(&root, len);
    assert!(identity.is_none());
    assert!(server.join().unwrap().is_empty());
}
