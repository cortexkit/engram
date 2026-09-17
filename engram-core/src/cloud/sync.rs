//! Stateless Cloud Plane v2 sync challenge and sealed response protocol.
//!
//! Sync deliberately does not use an account JWT or claim a control head. The
//! caller proves possession of a currently enrolled device key, and the reply
//! is encrypted to a fresh X25519 key supplied by that caller.

use std::collections::BTreeSet;

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use x25519_dalek::{PublicKey, StaticSecret};

pub const CHALLENGE_TTL_MS: u64 = 60_000;
pub const SYNC_FRESHNESS_MS: u64 = 60_000;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncChallenge {
    pub account: [u8; 16],
    pub device_public: [u8; 32],
    pub expires_at_ms: u64,
    pub random: [u8; 16],
    pub tag: [u8; 32],
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncRequest {
    pub account: [u8; 16],
    pub challenge: SyncChallenge,
    pub freshness_ms: u64,
    pub device_public: [u8; 32],
    pub ephemeral_public: [u8; 32],
    pub signature: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncStateView {
    pub current_head: [u8; 32],
    pub chain_tail: Vec<Vec<u8>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SealedSyncResponse {
    pub server_ephemeral_public: [u8; 32],
    pub nonce: [u8; 24],
    pub ciphertext: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SyncError {
    ChallengeInvalid,
    ChallengeExpired,
    FreshnessInvalid,
    SignatureInvalid,
    DeviceNotEnrolled,
    EphemeralKeyInvalid,
    SealFailed,
    ResponseForged,
}

pub fn device_pseudonym(device_public: &[u8; 32]) -> [u8; 16] {
    let digest = blake3::hash(device_public);
    let mut pseudonym = [0u8; 16];
    pseudonym.copy_from_slice(&digest.as_bytes()[..16]);
    pseudonym
}

pub fn issue_challenge(
    do_key: &[u8; 32],
    account: [u8; 16],
    device_public: [u8; 32],
    now_ms: u64,
    random: [u8; 16],
) -> SyncChallenge {
    let expires_at_ms = now_ms.saturating_add(CHALLENGE_TTL_MS);
    let tag = challenge_tag(do_key, &account, &device_public, expires_at_ms, &random);
    SyncChallenge {
        account,
        device_public,
        expires_at_ms,
        random,
        tag,
    }
}

pub fn sign_request(
    signing_key: &SigningKey,
    challenge: SyncChallenge,
    freshness_ms: u64,
    ephemeral_public: [u8; 32],
) -> SyncRequest {
    let mut request = SyncRequest {
        account: challenge.account,
        device_public: signing_key.verifying_key().to_bytes(),
        challenge,
        freshness_ms,
        ephemeral_public,
        signature: Vec::new(),
    };
    request.signature = signing_key
        .sign(&request.signing_bytes())
        .to_bytes()
        .to_vec();
    request
}

pub fn verify_and_seal(
    do_key: &[u8; 32],
    enrolled_devices: &BTreeSet<[u8; 16]>,
    request: &SyncRequest,
    now_ms: u64,
    view: &SyncStateView,
    server_ephemeral_secret: [u8; 32],
) -> Result<SealedSyncResponse, SyncError> {
    verify_request(do_key, enrolled_devices, request, now_ms)?;
    seal_view(request, view, server_ephemeral_secret)
}

pub fn verify_request(
    do_key: &[u8; 32],
    enrolled_devices: &BTreeSet<[u8; 16]>,
    request: &SyncRequest,
    now_ms: u64,
) -> Result<(), SyncError> {
    if request.account != request.challenge.account
        || request.device_public != request.challenge.device_public
        || challenge_tag(
            do_key,
            &request.challenge.account,
            &request.challenge.device_public,
            request.challenge.expires_at_ms,
            &request.challenge.random,
        ) != request.challenge.tag
    {
        return Err(SyncError::ChallengeInvalid);
    }
    if now_ms > request.challenge.expires_at_ms {
        return Err(SyncError::ChallengeExpired);
    }
    if request.freshness_ms > now_ms.saturating_add(SYNC_FRESHNESS_MS)
        || now_ms > request.freshness_ms.saturating_add(SYNC_FRESHNESS_MS)
    {
        return Err(SyncError::FreshnessInvalid);
    }
    let verifying_key = VerifyingKey::from_bytes(&request.device_public)
        .map_err(|_| SyncError::SignatureInvalid)?;
    let signature =
        Signature::from_slice(&request.signature).map_err(|_| SyncError::SignatureInvalid)?;
    verifying_key
        .verify(&request.signing_bytes(), &signature)
        .map_err(|_| SyncError::SignatureInvalid)?;
    if !enrolled_devices.contains(&device_pseudonym(&request.device_public)) {
        return Err(SyncError::DeviceNotEnrolled);
    }
    Ok(())
}

pub fn open_sync_response(
    account: &[u8; 16],
    request_ephemeral_secret: [u8; 32],
    response: &SealedSyncResponse,
) -> Result<SyncStateView, SyncError> {
    let secret = StaticSecret::from(request_ephemeral_secret);
    let shared = secret.diffie_hellman(&PublicKey::from(response.server_ephemeral_public));
    if shared.as_bytes().iter().all(|byte| *byte == 0) {
        return Err(SyncError::EphemeralKeyInvalid);
    }
    let key = response_key(shared.as_bytes(), account);
    let plaintext = XChaCha20Poly1305::new((&key).into())
        .decrypt(
            XNonce::from_slice(&response.nonce),
            Payload {
                msg: &response.ciphertext,
                aad: account,
            },
        )
        .map_err(|_| SyncError::ResponseForged)?;
    serde_json::from_slice(&plaintext).map_err(|_| SyncError::ResponseForged)
}

impl SyncRequest {
    fn signing_bytes(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(16 + 32 + 8 + 16 + 32 + 8 + 32);
        bytes.extend_from_slice(&self.account);
        bytes.extend_from_slice(&self.challenge.device_public);
        bytes.extend_from_slice(&self.challenge.expires_at_ms.to_be_bytes());
        bytes.extend_from_slice(&self.challenge.random);
        bytes.extend_from_slice(&self.challenge.tag);
        bytes.extend_from_slice(&self.freshness_ms.to_be_bytes());
        bytes.extend_from_slice(&self.ephemeral_public);
        bytes
    }
}

fn seal_view(
    request: &SyncRequest,
    view: &SyncStateView,
    server_ephemeral_secret: [u8; 32],
) -> Result<SealedSyncResponse, SyncError> {
    let secret = StaticSecret::from(server_ephemeral_secret);
    let peer = PublicKey::from(request.ephemeral_public);
    let shared = secret.diffie_hellman(&peer);
    if shared.as_bytes().iter().all(|byte| *byte == 0) {
        return Err(SyncError::EphemeralKeyInvalid);
    }
    let server_ephemeral_public = PublicKey::from(&secret).to_bytes();
    let key = response_key(shared.as_bytes(), &request.account);
    let mut nonce = [0u8; 24];
    let digest = blake3::keyed_hash(&key, &request.signing_bytes());
    nonce.copy_from_slice(&digest.as_bytes()[..24]);
    let plaintext = serde_json::to_vec(view).map_err(|_| SyncError::SealFailed)?;
    let ciphertext = XChaCha20Poly1305::new((&key).into())
        .encrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: &plaintext,
                aad: &request.account,
            },
        )
        .map_err(|_| SyncError::SealFailed)?;
    Ok(SealedSyncResponse {
        server_ephemeral_public,
        nonce,
        ciphertext,
    })
}

fn challenge_tag(
    do_key: &[u8; 32],
    account: &[u8; 16],
    device_public: &[u8; 32],
    expires_at_ms: u64,
    random: &[u8; 16],
) -> [u8; 32] {
    let mut material = Vec::with_capacity(16 + 32 + 8 + 16);
    material.extend_from_slice(account);
    material.extend_from_slice(device_public);
    material.extend_from_slice(&expires_at_ms.to_be_bytes());
    material.extend_from_slice(random);
    *blake3::keyed_hash(do_key, &material).as_bytes()
}

fn response_key(shared: &[u8; 32], account: &[u8; 16]) -> [u8; 32] {
    let mut material = Vec::with_capacity(48);
    material.extend_from_slice(shared);
    material.extend_from_slice(account);
    *blake3::hash(&material).as_bytes()
}
