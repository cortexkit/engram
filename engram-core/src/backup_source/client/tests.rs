use super::*;
use crate::backup_source::is_valid_transport;
use crate::commit::{
    verify_manifest_root_object, CommitHeader, CommitRef, ManifestResolveError, ManifestVerifier,
    PiecedRoot,
};
use crate::control::{record_hash, sign_record, RecordBody};

const fn sequence<const N: usize>(start: u8) -> [u8; N] {
    let mut bytes = [0; N];
    let mut i = 0;
    while i < N {
        bytes[i] = start + i as u8;
        i += 1;
    }
    bytes
}

const ACCOUNT: [u8; 16] = sequence(0x20);
const KEYSET: [u8; 16] = sequence(0x30);
const WRITER: [u8; 16] = sequence(0x40);
const OBJECT: [u8; 16] = sequence(0x50);
const BMK: [u8; 32] = sequence(0x80);
const MACHINE: [u8; 16] = sequence(0xa0);
const FINGERPRINT: [u8; 16] = sequence(0xb0);
const NONCE: [u8; 24] = sequence(0xc0);
const EPOCH: u32 = 0x0102a3b4;

fn key() -> SigningKey {
    SigningKey::from_bytes(&sequence(0))
}

fn vector_binding() -> Binding {
    Binding {
        account_id: ACCOUNT,
        keyset_id: KEYSET,
        writer_device_id: WRITER,
        object_id: OBJECT,
        commit_hash: sequence(0x60),
        key_epoch: EPOCH,
    }
}

// Calculated independently with libsodium (Ed25519 and XChaCha20-Poly1305)
// and HMAC-SHA256 (HKDF), not by running the format encoder under test.
#[test]
fn pinned_v1_vectors() {
    let binding = vector_binding();
    let expected_binding = crate::wire_hex::decode::<BINDING_LEN>(concat!(
        "656e6772616d2f6261636b75702d736f757263652f7631",
        "202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f",
        "404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f",
        "606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f0102a3b4",
    ))
    .unwrap();
    assert_eq!(binding.bytes(), expected_binding);
    for (fingerprint, nonce, expected_plaintext, expected_transport) in [
        (
            None,
            NONCE,
            concat!(
                "01a0a1a2a3a4a5a6a7a8a9aaabacadaeaf00000000000000000000000000000000",
                "3cf71b54c6faf65bcf2c6856ef06b54e39226486f377cf32a5522d8f2b9e8fe9",
                "4f543cca09f340dd2b70ff1267ea54b11f4910501d33fa99e47c44c2eb9cbd07",
            ),
            concat!(
                "c0c1c2c3c4c5c6c7c8c9cacbcccdcecfd0d1d2d3d4d5d6d7",
                "4e8160b41cab84c64afb8c2ce2df93c59ce3184879fd628b6aa5bb7b48104ad8",
                "d4e649eeff4e67a5dad2144215ce5d7660fa3144144ec9b97a9941af3ce3187f",
                "4dbe3bf650377405210b90d5007395c1144a16e091a705e4e52109000867a6b6",
                "dc2b87969a7b84f1ca3b0dabaf47983cc4",
            ),
        ),
        (
            Some(FINGERPRINT),
            sequence(0xd8),
            concat!(
                "03a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf",
                "d9dc0e7876a11670769097a5bd9748e37c1d603c1515ee453d9c7c7dac781b001",
                "255441d433331d7a3e6dc084e9a2d777b5fe111a9e86d4f32102c61efd11e0a",
            ),
            concat!(
                "d8d9dadbdcdddedfe0e1e2e3e4e5e6e7e8e9eaebecedeeef",
                "b3f57f3967ba19c8950f649a546617841e0f44f1a015fc3b979c12168ed2b1131",
                "fae4b6cc4e0fbef2412988273b645ea5fd9e3ab47a5ebf25c12bd322d34000c6",
                "df22ac8d9d8753b3014afaa0e86fd131e886fe926c46ed5e1aa8f37d29021393",
                "12ae0104a737648ca36776b4cb0baad27",
            ),
        ),
    ] {
        let source = BackupSource {
            machine_id: MACHINE,
            account_fingerprint: fingerprint,
        };
        let sealed = seal_field(&BMK, &binding, &key(), &source.field(), &nonce).unwrap();
        assert_eq!(
            sealed,
            crate::wire_hex::decode::<137>(expected_transport).unwrap()
        );
        assert_eq!(encode_transport(&sealed), expected_transport);
        assert_eq!(expected_transport.len(), 274);
        assert!(is_valid_transport(expected_transport));

        // Decrypt the pinned ciphertext independently of the source decoder
        // to check the exact field and signature order in the AEAD plaintext.
        use chacha20poly1305::aead::{Aead, Payload};
        let plaintext = binding
            .cipher(&BMK)
            .decrypt(
                XNonce::from_slice(&nonce),
                Payload {
                    msg: &sealed[24..],
                    aad: &expected_binding,
                },
            )
            .unwrap();
        assert_eq!(
            plaintext,
            crate::wire_hex::decode::<97>(expected_plaintext).unwrap()
        );
        assert!(open_sealed(&BMK, &binding, &key().verifying_key(), &sealed) == Some(source));
    }
}

fn manifest(header: CommitHeader, pieced: bool) -> (SignedCommit, Vec<u8>) {
    if pieced {
        let root = PiecedRoot {
            pieces: Vec::new(),
            entries: Vec::new(),
        };
        let commit = SignedCommit::build_pieced(header, &[], &root, &key()).unwrap();
        let plaintext = commit.to_pieced_root_plaintext(&root).unwrap();
        (commit, plaintext)
    } else {
        let commit = SignedCommit::build(header, &[], &key()).unwrap();
        let plaintext = commit.to_manifest_plaintext(&[]).unwrap();
        (commit, plaintext)
    }
}

fn header(control_head: [u8; 32]) -> CommitHeader {
    CommitHeader {
        fmt_features: 0,
        writer_device_id: WRITER,
        writer_device_seq: 42,
        control_head,
        parents: Vec::new(),
        key_epoch: EPOCH,
        entries_hash: [0; 32],
        state_root: [0; 32],
        checkpoint: false,
        checkpoint_anchors: Vec::new(),
        header_archives: Vec::new(),
    }
}

fn expected(commit: &SignedCommit, object_id: [u8; 16]) -> CommitRef {
    CommitRef {
        object_id,
        commit_hash: commit.commit_hash(),
        key_epoch: commit.header.key_epoch,
        encoding_id: 1,
    }
}

fn verify(pieced: bool, header: CommitHeader, object_id: [u8; 16]) -> AuthenticatedManifest {
    let (commit, plaintext) = manifest(header, pieced);
    verify_manifest_root_object(
        object_id,
        &plaintext,
        &expected(&commit, object_id),
        None,
        &[key().verifying_key()],
    )
    .unwrap()
}

fn source() -> BackupSource {
    BackupSource {
        machine_id: MACHINE,
        account_fingerprint: Some(FINGERPRINT),
    }
}

fn read(root: &AuthenticatedManifest, sealed: &[u8; SEALED_LEN]) -> Option<BackupSource> {
    open(&BMK, ACCOUNT, KEYSET, root, Some(&encode_transport(sealed)))
}

#[test]
fn production_seals_keep_the_snapshot_and_use_fresh_nonces() {
    let root = verify(true, header([1; 32]), OBJECT);
    let original = source();
    let new_account_key = BackupSource {
        account_fingerprint: Some([9; 16]),
        ..original.clone()
    };
    let registered_replacement = BackupSource {
        machine_id: [8; 16],
        ..new_account_key.clone()
    };
    let machine_only = BackupSource {
        account_fingerprint: None,
        ..registered_replacement.clone()
    };
    let seal_one =
        |source| seal(&BMK, ACCOUNT, KEYSET, OBJECT, root.commit(), &key(), source).unwrap();
    let first = seal_one(&original);
    let second = seal_one(&new_account_key);
    let third = seal_one(&registered_replacement);
    let fourth = seal_one(&machine_only);
    let repeat = seal_one(&original);
    assert_ne!(first[..24], repeat[..24]);
    assert!(read(&root, &first) == Some(original.clone()));
    assert!(read(&root, &second) == Some(new_account_key));
    assert!(read(&root, &third) == Some(registered_replacement));
    assert!(read(&root, &fourth) == Some(machine_only));
    assert!(read(&root, &repeat) == Some(original.clone()));
    assert!(open(&BMK, ACCOUNT, KEYSET, &root, None).is_none());

    // Build the expected binding fields independently of the seal/open entry points.
    let binding = Binding {
        commit_hash: root.commit().commit_hash(),
        ..vector_binding()
    };
    assert!(open_sealed(&BMK, &binding, root.signer_key(), &first) == Some(original));
}

#[test]
fn correctly_signed_and_sealed_fields_must_use_canonical_flags_and_padding() {
    let root = verify(true, header([1; 32]), OBJECT);
    let binding = Binding::new(ACCOUNT, KEYSET, OBJECT, root.commit());
    let key = key();
    let wrong_flags = (0..=u8::MAX).filter(|flag| !matches!(flag, 1 | 3));
    for flags in wrong_flags {
        let mut field = *source().field();
        field[0] = flags;
        let mut nonce = NONCE;
        nonce[0] = flags;
        let sealed = seal_field(&BMK, &binding, &key, &field, &nonce).unwrap();
        assert!(read(&root, &sealed).is_none(), "flags {flags} accepted");
    }
    let mut field = *source().field();
    field[0] = 1;
    let sealed = seal_field(&BMK, &binding, &key, &field, &[1; 24]).unwrap();
    assert!(read(&root, &sealed).is_none());

    let zeros_present = BackupSource {
        account_fingerprint: Some([0; 16]),
        ..source()
    };
    let sealed = seal_field(&BMK, &binding, &key, &zeros_present.field(), &[3; 24]).unwrap();
    assert!(read(&root, &sealed) == Some(zeros_present));
}

#[test]
fn every_binding_field_and_the_epoch_key_are_required() {
    type Change = fn(&mut Binding);

    let binding = vector_binding();
    let signer = key();
    let sealed = seal_field(&BMK, &binding, &signer, &source().field(), &NONCE).unwrap();
    let vk = signer.verifying_key();
    assert!(open_sealed(&BMK, &binding, &vk, &sealed).is_some());
    let changes: [(&str, Change); 6] = [
        ("account", |b| b.account_id[0] ^= 1),
        ("keyset", |b| b.keyset_id[0] ^= 1),
        ("writer", |b| b.writer_device_id[0] ^= 1),
        ("object", |b| b.object_id[0] ^= 1),
        ("signed commit hash", |b| b.commit_hash[0] ^= 1),
        ("epoch", |b| b.key_epoch ^= 1),
    ];
    for (field, change) in changes {
        let mut wrong = vector_binding();
        change(&mut wrong);
        assert!(
            open_sealed(&BMK, &wrong, &vk, &sealed).is_none(),
            "substituted {field}"
        );
    }
    assert!(open_sealed(&[0; 32], &binding, &vk, &sealed).is_none());

    let root = verify(true, header([1; 32]), OBJECT);
    let sealed = seal(
        &BMK,
        ACCOUNT,
        KEYSET,
        OBJECT,
        root.commit(),
        &signer,
        &source(),
    )
    .unwrap();
    let other_object = verify(true, header([1; 32]), [4; 16]);
    let mut changed_header = header([1; 32]);
    changed_header.writer_device_seq += 1;
    let other_commit = verify(true, changed_header, OBJECT);
    assert!(read(&other_object, &sealed).is_none());
    assert!(read(&other_commit, &sealed).is_none());
}

#[test]
fn unusable_transport_never_yields_an_identity() {
    let root = verify(true, header([1; 32]), OBJECT);
    let sealed = seal(
        &BMK,
        ACCOUNT,
        KEYSET,
        OBJECT,
        root.commit(),
        &key(),
        &source(),
    )
    .unwrap();
    let valid = encode_transport(&sealed);
    assert!(is_valid_transport(&valid));
    assert!(open(&BMK, ACCOUNT, KEYSET, &root, Some(&valid)).is_some());
    for wrong in [
        String::new(),
        valid[..240].to_owned(),
        valid[..272].to_owned(),
        valid[..273].to_owned(),
        format!("{valid}00"),
        format!("G{}", &valid[1..]),
        format!(" {}", &valid[1..]),
        format!("é{}", &valid[2..]),
        "A".repeat(274),
    ] {
        assert!(!is_valid_transport(&wrong));
        assert!(open(&BMK, ACCOUNT, KEYSET, &root, Some(&wrong)).is_none());
    }
    assert!(is_valid_transport(&"0".repeat(274)));
    assert!(open(&BMK, ACCOUNT, KEYSET, &root, Some(&"0".repeat(274))).is_none());
    for i in 0..sealed.len() {
        let mut tampered = sealed;
        tampered[i] ^= 1;
        assert!(is_valid_transport(&encode_transport(&tampered)));
        assert!(read(&root, &tampered).is_none(), "tampered byte {i}");
    }
}

#[test]
fn historical_verification_keeps_only_the_key_that_matched() {
    let signer = key();
    let other = SigningKey::from_bytes(&[7; 32]);
    let genesis = sign_record(
        [0; 32],
        0,
        &signer,
        RecordBody::Genesis {
            account_id: ACCOUNT,
            keyset_id: KEYSET,
            device_pseudonym: WRITER,
            recovery_authority_pubkey: other.verifying_key().to_bytes(),
            bmk_commitment: [0; 32],
            wrapper_locator: [0; 32],
            ts: 0,
        },
    );
    let added = sign_record(
        record_hash(&genesis),
        1,
        &signer,
        RecordBody::RosterAdd {
            new_pubkey: other.verifying_key().to_bytes(),
            device_pseudonym: [2; 16],
            ts: 1,
        },
    );
    let head = record_hash(&added);
    let revoked = sign_record(
        head,
        2,
        &other,
        RecordBody::RosterRevoke {
            revoked_pubkey: signer.verifying_key().to_bytes(),
            reason_class: 0,
            ts: 2,
        },
    );
    let verifier = ManifestVerifier::new(&[genesis, added, revoked]).unwrap();
    for pieced in [false, true] {
        let (commit, plaintext) = manifest(header(head), pieced);
        let expected = expected(&commit, OBJECT);
        let root = verifier
            .verify_root_object(OBJECT, &plaintext, &expected, None)
            .unwrap();
        assert_eq!(*root.signer_key(), signer.verifying_key());

        let source = source();
        let valid = seal(&BMK, ACCOUNT, KEYSET, OBJECT, &commit, &signer, &source).unwrap();
        assert!(read(&root, &valid) == Some(source.clone()));
        assert_eq!(
            seal(&BMK, ACCOUNT, KEYSET, OBJECT, &commit, &other, &source),
            Err(SealError::SignerMismatch),
        );
        let binding = Binding::new(ACCOUNT, KEYSET, OBJECT, &commit);
        let wrong_signer = seal_field(&BMK, &binding, &other, &source.field(), &NONCE).unwrap();
        assert!(open_sealed(&BMK, &binding, &other.verifying_key(), &wrong_signer) == Some(source));
        assert!(read(&root, &wrong_signer).is_none());

        let reordered_keys = [other.verifying_key(), signer.verifying_key()];
        let checked =
            verify_manifest_root_object(OBJECT, &plaintext, &expected, None, &reordered_keys)
                .unwrap();
        assert_eq!(*checked.signer_key(), signer.verifying_key());

        let mut tampered_manifest = plaintext;
        let header_len = u32::from_le_bytes(tampered_manifest[..4].try_into().unwrap()) as usize;
        tampered_manifest[4 + header_len] ^= 1;
        assert_eq!(
            verifier.verify_root_object(OBJECT, &tampered_manifest, &expected, None),
            Err(ManifestResolveError::UnauthorizedSignature),
        );
    }
}

#[test]
fn an_edited_commit_cannot_use_another_roots_authentication() {
    let mut root = verify(true, header([1; 32]), OBJECT);
    let original = seal(
        &BMK,
        ACCOUNT,
        KEYSET,
        OBJECT,
        root.commit(),
        &key(),
        &source(),
    )
    .unwrap();
    let AuthenticatedManifest::Pieced(pieced) = &mut root else {
        unreachable!();
    };
    pieced.commit.sig[0] ^= 1;
    assert!(read(&root, &original).is_none());

    let mut changed_header = header([1; 32]);
    changed_header.writer_device_seq += 1;
    let (other, _) = manifest(changed_header, true);
    let sealed_for_other = seal(&BMK, ACCOUNT, KEYSET, OBJECT, &other, &key(), &source()).unwrap();
    let AuthenticatedManifest::Pieced(pieced) = &mut root else {
        unreachable!();
    };
    pieced.commit = other;
    assert!(read(&root, &sealed_for_other).is_none());
}
