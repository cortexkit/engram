//! Stateless Cloud Plane v2 sync challenge and sealed response protocol.
//!
//! Sync deliberately does not use an account JWT or claim a control head. The
//! caller proves possession of a currently enrolled device key, and the reply
//! is encrypted to a fresh X25519 key supplied by that caller.

use std::collections::BTreeSet;

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use hkdf::Hkdf;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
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
    pub account_generation: u64,
    pub current_head: [u8; 32],
    pub chain_tail: Vec<Vec<u8>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SealedSyncResponse {
    pub server_ephemeral_public: [u8; 32],
    pub nonce: [u8; 12],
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
        || blake3::Hash::from(challenge_tag(
            do_key,
            &request.challenge.account,
            &request.challenge.device_public,
            request.challenge.expires_at_ms,
            &request.challenge.random,
        )) != blake3::Hash::from(request.challenge.tag)
    {
        return Err(SyncError::ChallengeInvalid);
    }
    if now_ms >= request.challenge.expires_at_ms {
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
    // Authentication adapters may prefilter enrollment, but this standalone
    // verifier still needs the roster check for callers without that boundary.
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
    let request_ephemeral_public = PublicKey::from(&secret).to_bytes();
    let shared = secret.diffie_hellman(&PublicKey::from(response.server_ephemeral_public));
    if shared.as_bytes().iter().all(|byte| *byte == 0) {
        return Err(SyncError::EphemeralKeyInvalid);
    }
    let (key, nonce) = hpke_key_schedule(
        shared.as_bytes(),
        &response.server_ephemeral_public,
        &request_ephemeral_public,
        account,
    )?;
    if response.nonce != nonce {
        return Err(SyncError::ResponseForged);
    }
    let plaintext = ChaCha20Poly1305::new((&key).into())
        .decrypt(
            Nonce::from_slice(&nonce),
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
    let (key, nonce) = hpke_key_schedule(
        shared.as_bytes(),
        &server_ephemeral_public,
        &request.ephemeral_public,
        &request.account,
    )?;
    let plaintext = serde_json::to_vec(view).map_err(|_| SyncError::SealFailed)?;
    let ciphertext = ChaCha20Poly1305::new((&key).into())
        .encrypt(
            Nonce::from_slice(&nonce),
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

const HPKE_KEM_ID: u16 = 0x0020;
const HPKE_KDF_ID: u16 = 0x0001;
const HPKE_AEAD_ID: u16 = 0x0003;

fn hpke_key_schedule(
    dh: &[u8; 32],
    encapsulated_key: &[u8; 32],
    recipient_public: &[u8; 32],
    account: &[u8; 16],
) -> Result<([u8; 32], [u8; 12]), SyncError> {
    let mut kem_suite = Vec::with_capacity(5);
    kem_suite.extend_from_slice(b"KEM");
    kem_suite.extend_from_slice(&HPKE_KEM_ID.to_be_bytes());
    let mut kem_context = Vec::with_capacity(64);
    kem_context.extend_from_slice(encapsulated_key);
    kem_context.extend_from_slice(recipient_public);
    let eae_prk = labeled_extract(&kem_suite, &[], b"eae_prk", dh);
    let shared_secret = labeled_expand::<32>(&kem_suite, &eae_prk, b"shared_secret", &kem_context)?;

    let mut suite = Vec::with_capacity(10);
    suite.extend_from_slice(b"HPKE");
    suite.extend_from_slice(&HPKE_KEM_ID.to_be_bytes());
    suite.extend_from_slice(&HPKE_KDF_ID.to_be_bytes());
    suite.extend_from_slice(&HPKE_AEAD_ID.to_be_bytes());
    let psk_id_hash = labeled_extract(&suite, &[], b"psk_id_hash", &[]);
    let mut info = b"engram/cloud-plane-v2/sync".to_vec();
    info.extend_from_slice(account);
    let info_hash = labeled_extract(&suite, &[], b"info_hash", &info);
    let mut key_schedule_context = Vec::with_capacity(65);
    // The first byte identifies the HPKE mode; zero selects base mode, which
    // uses neither a preshared key nor sender authentication.
    key_schedule_context.push(0);
    key_schedule_context.extend_from_slice(&psk_id_hash);
    key_schedule_context.extend_from_slice(&info_hash);
    let secret = labeled_extract(&suite, &shared_secret, b"secret", &[]);
    let key = labeled_expand::<32>(&suite, &secret, b"key", &key_schedule_context)?;
    let nonce = labeled_expand::<12>(&suite, &secret, b"base_nonce", &key_schedule_context)?;
    Ok((key, nonce))
}

fn labeled_extract(suite: &[u8], salt: &[u8], label: &[u8], input: &[u8]) -> [u8; 32] {
    let mut labeled_input = Vec::with_capacity(7 + suite.len() + label.len() + input.len());
    labeled_input.extend_from_slice(b"HPKE-v1");
    labeled_input.extend_from_slice(suite);
    labeled_input.extend_from_slice(label);
    labeled_input.extend_from_slice(input);
    let (prk, _) = Hkdf::<Sha256>::extract(Some(salt), &labeled_input);
    prk.into()
}

fn labeled_expand<const N: usize>(
    suite: &[u8],
    prk: &[u8; 32],
    label: &[u8],
    info: &[u8],
) -> Result<[u8; N], SyncError> {
    let mut labeled_info = Vec::with_capacity(2 + 7 + suite.len() + label.len() + info.len());
    labeled_info.extend_from_slice(&(N as u16).to_be_bytes());
    labeled_info.extend_from_slice(b"HPKE-v1");
    labeled_info.extend_from_slice(suite);
    labeled_info.extend_from_slice(label);
    labeled_info.extend_from_slice(info);
    let mut output = [0u8; N];
    Hkdf::<Sha256>::from_prk(prk)
        .map_err(|_| SyncError::SealFailed)?
        .expand(&labeled_info, &mut output)
        .map_err(|_| SyncError::SealFailed)?;
    Ok(output)
}
