use std::collections::BTreeSet;

use ed25519_dalek::SigningKey;
use engram_core::cloud::sync::{
    device_pseudonym, issue_challenge, open_sync_response, sign_request, verify_and_seal,
    SyncError, SyncStateView,
};
use x25519_dalek::{PublicKey, StaticSecret};

#[test]
fn stale_jwt_less_device_learns_current_head_only_from_sealed_sync() {
    let account = [0x11; 16];
    let do_key = [0x22; 32];
    let device = SigningKey::from_bytes(&[0x33; 32]);
    let now_ms = 5_000_000;
    let challenge = issue_challenge(
        &do_key,
        account,
        device.verifying_key().to_bytes(),
        now_ms,
        [0x44; 16],
    );
    let requester_secret = [0x55; 32];
    let requester_public = PublicKey::from(&StaticSecret::from(requester_secret)).to_bytes();
    let request = sign_request(&device, challenge, now_ms, requester_public);
    let enrolled = BTreeSet::from([device_pseudonym(&device.verifying_key().to_bytes())]);

    // The device's local head is deliberately two generations stale. There is
    // no account JWT input anywhere in the sync API.
    let local_head = [0x60; 32];
    let current_head = [0x62; 32];
    assert_ne!(local_head, current_head);
    let response = verify_and_seal(
        &do_key,
        &enrolled,
        &request,
        now_ms,
        &SyncStateView {
            current_head,
            chain_tail: vec![vec![0x61], vec![0x62]],
        },
        [0x66; 32],
    )
    .unwrap();
    assert!(!response
        .ciphertext
        .windows(32)
        .any(|window| window == current_head));

    let learned = open_sync_response(&account, requester_secret, &response).unwrap();
    assert_eq!(learned.current_head, current_head);
    assert_eq!(learned.chain_tail.len(), 2);

    let mut forged = response;
    *forged.ciphertext.last_mut().unwrap() ^= 1;
    assert_eq!(
        open_sync_response(&account, requester_secret, &forged),
        Err(SyncError::ResponseForged)
    );
}

#[test]
fn challenge_is_bound_to_the_intended_device_key() {
    let account = [1; 16];
    let do_key = [2; 32];
    let intended = SigningKey::from_bytes(&[3; 32]);
    let attacker = SigningKey::from_bytes(&[4; 32]);
    let challenge = issue_challenge(
        &do_key,
        account,
        intended.verifying_key().to_bytes(),
        100,
        [5; 16],
    );
    let request = sign_request(&attacker, challenge, 100, [6; 32]);
    let enrolled = BTreeSet::from([device_pseudonym(&intended.verifying_key().to_bytes())]);
    assert_eq!(
        verify_and_seal(
            &do_key,
            &enrolled,
            &request,
            100,
            &SyncStateView {
                current_head: [7; 32],
                chain_tail: Vec::new(),
            },
            [8; 32],
        ),
        Err(SyncError::ChallengeInvalid)
    );
}
