use std::collections::BTreeSet;

use ed25519_dalek::SigningKey;
use engram_core::cloud::sync::{
    device_pseudonym, issue_challenge, open_sync_response, sign_request, verify_and_seal,
    verify_request, SyncError, SyncStateView, CHALLENGE_TTL_MS, SYNC_FRESHNESS_MS,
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
            account_generation: 1,
            current_head,
            chain_tail: vec![vec![0x61], vec![0x62]],
        },
        [0x66; 32],
    )
    .unwrap();
    assert_eq!(
        device_pseudonym(&device.verifying_key().to_bytes()),
        [175, 61, 160, 159, 15, 11, 69, 198, 79, 50, 89, 251, 56, 112, 36, 158]
    );
    assert_eq!(
        request.challenge.tag,
        [
            1, 156, 111, 127, 148, 81, 208, 60, 122, 207, 215, 15, 254, 184, 175, 170, 143, 210,
            122, 159, 54, 78, 191, 137, 33, 236, 244, 251, 146, 94, 37, 98
        ]
    );
    assert_eq!(
        request.signature,
        [
            248, 249, 4, 139, 93, 228, 198, 213, 252, 85, 251, 10, 248, 172, 17, 23, 223, 91, 232,
            148, 69, 226, 129, 221, 160, 79, 92, 72, 183, 11, 54, 15, 38, 156, 248, 145, 1, 4, 71,
            87, 20, 89, 106, 19, 134, 154, 44, 252, 249, 18, 200, 46, 89, 198, 15, 202, 21, 164,
            244, 66, 83, 65, 23, 10
        ]
    );
    assert_eq!(
        response.server_ephemeral_public,
        [
            33, 158, 77, 128, 13, 169, 104, 210, 165, 252, 176, 9, 199, 132, 244, 116, 108, 113,
            56, 237, 185, 238, 72, 68, 183, 57, 232, 48, 176, 92, 244, 36
        ]
    );
    assert_eq!(
        response.nonce,
        [127, 64, 21, 152, 204, 34, 93, 174, 158, 48, 155, 223]
    );
    assert_eq!(
        response.ciphertext,
        [
            183, 57, 123, 109, 68, 92, 201, 149, 57, 242, 214, 198, 210, 130, 94, 114, 157, 158,
            57, 57, 142, 115, 118, 20, 90, 0, 122, 198, 124, 87, 147, 166, 221, 155, 50, 100, 64,
            51, 221, 179, 221, 178, 210, 155, 205, 226, 148, 152, 39, 54, 251, 167, 97, 67, 105,
            49, 123, 42, 140, 121, 154, 106, 12, 132, 54, 174, 249, 204, 175, 25, 28, 38, 42, 16,
            177, 161, 176, 93, 240, 69, 189, 107, 206, 57, 175, 50, 175, 29, 211, 254, 172, 54, 10,
            241, 206, 14, 184, 175, 27, 51, 52, 103, 70, 112, 26, 77, 87, 99, 220, 91, 248, 144,
            139, 6, 137, 119, 84, 195, 249, 209, 133, 129, 138, 104, 165, 135, 60, 164, 146, 118,
            164, 201, 150, 24, 146, 44, 43, 238, 7, 55, 8, 79, 17, 26, 244, 19, 74, 125, 177, 121,
            230, 122, 95, 41, 144
        ]
    );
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
fn challenge_expiry_and_freshness_boundaries_are_inclusive_only_at_the_limit() {
    let account = [9; 16];
    let do_key = [10; 32];
    let device = SigningKey::from_bytes(&[11; 32]);
    let enrolled = BTreeSet::from([device_pseudonym(&device.verifying_key().to_bytes())]);
    let issued_at = 1_000_000;
    let challenge = issue_challenge(
        &do_key,
        account,
        device.verifying_key().to_bytes(),
        issued_at,
        [12; 16],
    );
    let request = sign_request(
        &device,
        challenge.clone(),
        challenge.expires_at_ms,
        [13; 32],
    );
    assert_eq!(
        verify_request(&do_key, &enrolled, &request, issued_at + CHALLENGE_TTL_MS),
        Ok(())
    );
    assert_eq!(
        verify_request(
            &do_key,
            &enrolled,
            &request,
            issued_at + CHALLENGE_TTL_MS + 1,
        ),
        Err(SyncError::ChallengeExpired)
    );

    for freshness_ms in [issued_at - SYNC_FRESHNESS_MS, issued_at + SYNC_FRESHNESS_MS] {
        let request = sign_request(&device, challenge.clone(), freshness_ms, [14; 32]);
        assert_eq!(
            verify_request(&do_key, &enrolled, &request, issued_at),
            Ok(())
        );
    }
    for freshness_ms in [
        issued_at - SYNC_FRESHNESS_MS - 1,
        issued_at + SYNC_FRESHNESS_MS + 1,
    ] {
        let request = sign_request(&device, challenge.clone(), freshness_ms, [15; 32]);
        assert_eq!(
            verify_request(&do_key, &enrolled, &request, issued_at),
            Err(SyncError::FreshnessInvalid)
        );
    }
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
                account_generation: 1,
                current_head: [7; 32],
                chain_tail: Vec::new(),
            },
            [8; 32],
        ),
        Err(SyncError::ChallengeInvalid)
    );
}
