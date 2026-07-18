use ed25519_dalek::SigningKey;
use engram_core::account::{create_account, verify_transferred_bmks, GenesisEntropy};
use engram_core::control::{bmk_commitment, record_hash, sign_record, verify_chain, RecordBody};
use engram_core::enrollment::{
    build_challenge, open_approve_blob, open_challenge, seal_approve_blob, EnrollmentRequest,
    EnrollmentRetiredRoot, EnrollmentTokenRoot, EnrollmentTransfer,
};
use engram_core::envelope::{self, Encoding, ObjectContext, ObjectType};
use engram_core::signed_req::{self, sign_req, Operation, ReqError};
use engram_core::wrapper::ArgonParams;

fn genesis() -> (engram_core::account::GenesisOutput, SigningKey) {
    let entropy = GenesisEntropy {
        bmk: [0x42; 32],
        device_seed: [0x11; 32],
        recovery_seed: [0x99; 32],
        code: [0x07; 16],
        device_pseudonym: [0x01; 16],
        keyset_id: [0xBB; 16],
        wrapper_salt: [0x51; 16],
        wrapper_nonce: [0x52; 24],
        locator_salt: [0x53; 32],
    };
    let output = create_account([0xAA; 16], entropy, ArgonParams::default(), 1).unwrap();
    let device = SigningKey::from_bytes(&[0x11; 32]);
    (output, device)
}

fn two_epoch_chain() -> (
    Vec<engram_core::control::ControlRecord>,
    SigningKey,
    SigningKey,
    [u8; 32],
) {
    let (output, device_a) = genesis();
    let device_b = SigningKey::from_bytes(&[0x22; 32]);
    let add = sign_record(
        record_hash(&output.genesis),
        1,
        &device_a,
        RecordBody::RosterAdd {
            new_pubkey: device_b.verifying_key().to_bytes(),
            device_pseudonym: [0x02; 16],
            ts: 2,
        },
    );
    let bmk = [0x77; 32];
    let rotate = sign_record(
        record_hash(&add),
        2,
        &device_a,
        RecordBody::KeyRotate {
            new_key_epoch: 1,
            new_wrapper_locator: [0x31; 32],
            new_wrapper_ct_hash: [0x32; 32],
            new_recovery_authority_pubkey: device_a.verifying_key().to_bytes(),
            bmk_commitment: bmk_commitment(&[0xBB; 16], 1, &bmk),
            ts: 3,
        },
    );
    (vec![output.genesis, add, rotate], device_a, device_b, bmk)
}

#[test]
fn enrollment_e2e_transfers_all_epochs_and_rejects_replay() {
    let (chain, _device_a, device_b, epoch_one_bmk) = two_epoch_chain();
    let roster = verify_chain(&chain).unwrap();
    let request_secret = x25519_dalek::StaticSecret::from([0x41; 32]);
    let request = EnrollmentRequest::new(
        roster.account_id,
        device_b.verifying_key().to_bytes(),
        x25519_dalek::PublicKey::from(&request_secret).to_bytes(),
    );
    let request_wire = request.encode();
    let challenge = build_challenge(&request_wire, [0x33; 32], [0x51; 32]).unwrap();
    let recomputed = open_challenge(&request_wire, [0x41; 32], &challenge.challenge_wire).unwrap();
    assert_eq!(challenge.sas, recomputed.sas);

    let transfer = EnrollmentTransfer {
        account_id: roster.account_id,
        keyset_id: roster.keyset_id,
        bmks: vec![(0, [0x42; 32]), (1, epoch_one_bmk)],
        genesis_wire: engram_core::control::record_to_bytes(&chain[0]),
        control_records: chain
            .iter()
            .map(engram_core::control::record_to_bytes)
            .collect(),
        last_data_root: engram_core::roots::RootSet::default()
            .canonical_bytes()
            .unwrap(),
        last_control_root: roster.head,
        token_roots: vec![EnrollmentTokenRoot {
            session_ref: [0x61; 16],
            token_hash: [0x62; 32],
            token_seq: 9,
        }],
        retired_terminal_roots: vec![EnrollmentRetiredRoot {
            session_ref: [0x63; 16],
            terminal_header_hash: [0x64; 32],
            terminal_token_seq: 10,
        }],
    };
    let approve = seal_approve_blob(
        &request_wire,
        &challenge.challenge_wire,
        [0x51; 32],
        &transfer,
    )
    .unwrap();
    let received = open_approve_blob(
        &request_wire,
        [0x41; 32],
        &challenge.challenge_wire,
        &approve,
    )
    .unwrap();
    assert_eq!(received, transfer);
    assert_eq!(verify_transferred_bmks(&roster, &received.bmks), Ok(()));

    // A second request is a distinct transcript; an approval copied to it
    // must fail before the receiver can trust any transferred key.
    let mut replay_request = request_wire.clone();
    replay_request[25] ^= 1;
    assert!(open_approve_blob(
        &replay_request,
        [0x41; 32],
        &challenge.challenge_wire,
        &approve
    )
    .is_err());

    // The receiving device can open objects sealed under every transferred
    // epoch, including the epoch created by rotation.
    for (epoch, bmk) in received.bmks.clone() {
        let context = ObjectContext {
            account_id: roster.account_id,
            keyset_id: roster.keyset_id,
            object_id: [epoch as u8; 16],
            object_type: ObjectType::Chunk,
            key_epoch: epoch,
            encoding: Encoding::Raw,
        };
        let wire = envelope::seal(&bmk, &context, &[epoch as u8; 24], b"enrolled bytes").unwrap();
        assert_eq!(
            envelope::open(&bmk, &context, &wire).unwrap(),
            b"enrolled bytes"
        );
    }
}

#[test]
fn revocation_e2e_rotates_epoch_and_closes_old_signed_requests() {
    let (mut chain, device_a, device_b, epoch_one_bmk) = two_epoch_chain();
    // The helper chain already contains the rotation; append a revocation
    // and a second rotation to exercise the exact ceremony order.
    let current = verify_chain(&chain).unwrap();
    let revoke = sign_record(
        current.head,
        current.head_seq + 1,
        &device_a,
        RecordBody::RosterRevoke {
            revoked_pubkey: device_b.verifying_key().to_bytes(),
            reason_class: 1,
            ts: 4,
        },
    );
    let next_bmk = [0x88; 32];
    let rotate = sign_record(
        record_hash(&revoke),
        revoke.seq + 1,
        &device_a,
        RecordBody::KeyRotate {
            new_key_epoch: current.key_epoch + 1,
            new_wrapper_locator: [0x41; 32],
            new_wrapper_ct_hash: [0x42; 32],
            new_recovery_authority_pubkey: device_a.verifying_key().to_bytes(),
            bmk_commitment: bmk_commitment(&current.keyset_id, current.key_epoch + 1, &next_bmk),
            ts: 5,
        },
    );
    chain.extend([revoke, rotate]);
    let after = verify_chain(&chain).unwrap();
    assert_eq!(after.key_epoch, 2);
    assert!(!after
        .devices
        .contains_key(&device_b.verifying_key().to_bytes()));
    assert_eq!(
        after.bmk_commitments.get(&1),
        Some(&bmk_commitment(&[0xBB; 16], 1, &epoch_one_bmk))
    );
    assert_eq!(
        after.bmk_commitments.get(&2),
        Some(&bmk_commitment(&[0xBB; 16], 2, &next_bmk))
    );

    let body = vec![1, 2, 3];
    let old_request = sign_req(
        &device_b,
        after.account_id,
        Operation::ManifestHeadCas,
        [0; 32],
        &body,
        [1; 16],
        [2; 24],
        u64::MAX,
        after.head,
        0,
    );
    assert_eq!(
        signed_req::verify_req(&old_request, &body, &after, 0),
        Err(ReqError::UnauthorizedSigner)
    );
}

#[test]
fn coupled_rotation_invariant_seals_with_matching_new_epoch() {
    let (_chain, _device_a, _device_b, new_bmk) = two_epoch_chain();
    let context = ObjectContext {
        account_id: [0xAA; 16],
        keyset_id: [0xBB; 16],
        object_id: [0x91; 16],
        object_type: ObjectType::Manifest,
        key_epoch: 1,
        encoding: Encoding::Raw,
    };
    let wire = envelope::seal(&new_bmk, &context, &[0x92; 24], b"post-rotation").unwrap();
    assert_eq!(
        envelope::open(&new_bmk, &context, &wire).unwrap(),
        b"post-rotation"
    );
    let mismatched_context = ObjectContext {
        key_epoch: 0,
        ..context
    };
    assert!(envelope::open(&new_bmk, &mismatched_context, &wire).is_err());
}

#[test]
fn purge_confirmation_wire_is_exact_and_replayable_only_at_gateway_boundary() {
    let device = SigningKey::from_bytes(&[0x19; 32]);
    let context = engram_core::client_ops::OpContext {
        account_id: [0xAA; 16],
        control_head: [0xBB; 32],
        account_generation: 3,
        expiry_do_ms: u64::MAX,
    };
    let wire = engram_core::client_ops::account_purge_request(&device, &context, [0xCC; 24]);
    let request_len = u32::from_le_bytes(wire[..4].try_into().unwrap()) as usize;
    assert_eq!(&wire[4 + request_len..], b"purge-this-account-permanently");
    assert_ne!(
        &wire[4 + request_len..],
        b"delete my cloud backups permanently"
    );
}
