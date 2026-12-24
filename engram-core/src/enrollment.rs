//! The out-of-band second-device enrollment codec.
//!
//! Enrollment is a three-blob ceremony: REQUEST, CHALLENGE, then the
//! seal-after-confirm APPROVE.  The request and challenge use canonical,
//! role-tagged encodings.  The transcript binds both identities and both
//! ephemeral keys, and the approval AEAD binds that same transcript.

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use hkdf::Hkdf;
use sha2::Sha256;
use thiserror::Error;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroize;

pub mod refresh;

const REQUEST_MAGIC: &[u8; 8] = b"ENRQv002";
const CHALLENGE_MAGIC: &[u8; 8] = b"ENCHv002";
const APPROVE_MAGIC: &[u8; 8] = b"ENAPv002";
pub const ENROLL_VERSION: u8 = 2;
const REQUEST_ROLE: &[u8] = b"engram/enroll/request";
const CHALLENGE_ROLE: &[u8] = b"engram/enroll/challenge";
const TRANSCRIPT_ROLE: &[u8] = b"engram/enroll/transcript";
const SAS_INFO: &[u8] = b"engram/enroll/sas-key/v2";
const TRANSFER_INFO: &[u8] = b"engram/enroll/transfer-key/v2";
const SAS_ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
const MAX_RECORDS: usize = 4096;
// The paged-record sentinel exceeds the v2 reader's record-count limit, so
// readers without paging support return OverLimit before interpreting page bytes.
const PAGED_RECORDS: u32 = u32::MAX;
const RECORD_PAGES_VERSION: u8 = 1;
const MAX_RECORD_BYTES: usize = 1024 * 1024;
const MAX_EPOCHS: usize = 4096;
const MAX_ROOTS: usize = 256;
const MAX_ROOT_BLOB: usize = 64 * 1024;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum EnrollmentCodecError {
    #[error("malformed enrollment blob")]
    Malformed,
    #[error("enrollment blob exceeds a safety limit")]
    OverLimit,
    #[error("unsupported enrollment record-pages version")]
    UnsupportedRecordPagesVersion,
    #[error("unsupported message version")]
    UnsupportedVersion,
    #[error("enrollment blob authentication failed")]
    Authentication,
    #[error("enrollment account binding failed")]
    AccountMismatch,
    #[error("enrollment request binding failed")]
    RequestMismatch,
    #[error("enrollment challenge binding failed")]
    ChallengeMismatch,
    #[error("enrollment DH input is non-contributory")]
    NonContributoryDh,
}

/// The public, non-secret part of a new device's request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnrollmentRequest {
    pub account_id: [u8; 16],
    pub initiator_signing_public: [u8; 32],
    pub initiator_ephemeral_public: [u8; 32],
    /// Digest of the canonical request header without this field.
    pub request_digest: [u8; 32],
}

impl EnrollmentRequest {
    pub fn new(
        account_id: [u8; 16],
        initiator_signing_public: [u8; 32],
        initiator_ephemeral_public: [u8; 32],
    ) -> Self {
        let mut request = Self {
            account_id,
            initiator_signing_public,
            initiator_ephemeral_public,
            request_digest: [0; 32],
        };
        request.request_digest = *blake3::hash(&request.header_bytes()).as_bytes();
        request
    }

    fn header_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(8 + 1 + 16 + 32 + 32 + REQUEST_ROLE.len());
        out.extend_from_slice(REQUEST_ROLE);
        out.extend_from_slice(REQUEST_MAGIC);
        out.push(ENROLL_VERSION);
        out.extend_from_slice(&self.account_id);
        // The order is part of the protocol: initiator identity precedes its
        // ephemeral contribution and neither side sorts these keys.
        out.extend_from_slice(&self.initiator_signing_public);
        out.extend_from_slice(&self.initiator_ephemeral_public);
        out
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = self.header_bytes();
        let digest = *blake3::hash(&out).as_bytes();
        out.extend_from_slice(&digest);
        out
    }

    pub fn decode(wire: &[u8]) -> Result<Self, EnrollmentCodecError> {
        let mut c = Cursor::new(wire);
        if c.take(REQUEST_ROLE.len())? != REQUEST_ROLE
            || c.take(8)? != REQUEST_MAGIC
            || c.u8()? != ENROLL_VERSION
        {
            return Err(EnrollmentCodecError::Malformed);
        }
        let account_id = c.fixed16()?;
        let initiator_signing_public = c.fixed32()?;
        let initiator_ephemeral_public = c.fixed32()?;
        let request_digest = c.fixed32()?;
        if !c.done() {
            return Err(EnrollmentCodecError::Malformed);
        }
        let request = Self {
            account_id,
            initiator_signing_public,
            initiator_ephemeral_public,
            request_digest,
        };
        if request.request_digest != *blake3::hash(&request.header_bytes()).as_bytes() {
            return Err(EnrollmentCodecError::RequestMismatch);
        }
        Ok(request)
    }

    /// The immutable session identifier, distinct from the request's embedded
    /// header digest.  It identifies the exact bytes copied by the user.
    pub fn digest(wire: &[u8]) -> [u8; 32] {
        *blake3::hash(wire).as_bytes()
    }
}

/// The public challenge emitted by the enrolled approver.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnrollmentChallenge {
    pub account_id: [u8; 16],
    pub responder_signing_public: [u8; 32],
    pub responder_ephemeral_public: [u8; 32],
    /// Digest of the exact REQUEST wire, not a replacement request's fields.
    pub request_digest: [u8; 32],
}

impl EnrollmentChallenge {
    fn header_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(8 + 1 + 16 + 32 + 32 + 32 + CHALLENGE_ROLE.len());
        out.extend_from_slice(CHALLENGE_ROLE);
        out.extend_from_slice(CHALLENGE_MAGIC);
        out.push(ENROLL_VERSION);
        out.extend_from_slice(&self.account_id);
        out.extend_from_slice(&self.responder_signing_public);
        out.extend_from_slice(&self.responder_ephemeral_public);
        out.extend_from_slice(&self.request_digest);
        out
    }

    pub fn encode(&self) -> Vec<u8> {
        self.header_bytes()
    }

    pub fn decode(wire: &[u8]) -> Result<Self, EnrollmentCodecError> {
        let mut c = Cursor::new(wire);
        if c.take(CHALLENGE_ROLE.len())? != CHALLENGE_ROLE
            || c.take(8)? != CHALLENGE_MAGIC
            || c.u8()? != ENROLL_VERSION
        {
            return Err(EnrollmentCodecError::Malformed);
        }
        let challenge = Self {
            account_id: c.fixed16()?,
            responder_signing_public: c.fixed32()?,
            responder_ephemeral_public: c.fixed32()?,
            request_digest: c.fixed32()?,
        };
        if !c.done() {
            return Err(EnrollmentCodecError::Malformed);
        }
        Ok(challenge)
    }

    pub fn digest(wire: &[u8]) -> [u8; 32] {
        *blake3::hash(wire).as_bytes()
    }
}

/// Public material shared by both sides after decoding the same challenge.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnrollmentChallengeMaterial {
    pub challenge: EnrollmentChallenge,
    pub challenge_wire: Vec<u8>,
    pub challenge_digest: [u8; 32],
    pub transcript_hash: [u8; 32],
    /// Unhyphenated 13-character Crockford Base32 SAS.
    pub sas: String,
}

impl EnrollmentChallengeMaterial {
    pub fn sas_display(&self) -> String {
        // Public material can be assembled by a caller, not only the decoder.
        // Group by characters so malformed UTF-8 boundaries cannot panic.
        let mut chars = self.sas.chars();
        let first: String = chars.by_ref().take(4).collect();
        let second: String = chars.by_ref().take(4).collect();
        let rest: String = chars.collect();
        format!("{first}-{second}-{rest}")
    }
}

#[cfg(test)]
mod secret_regression_tests {
    use super::*;

    #[test]
    fn security_regression_transfer_debug_redacts_bmks() {
        let transfer = EnrollmentTransfer {
            account_id: [0; 16],
            keyset_id: [0; 16],
            bmks: vec![(0, [42; 32])],
            genesis_wire: vec![],
            control_records: vec![],
            last_data_root: vec![],
            last_control_root: [0; 32],
            token_roots: vec![],
            retired_terminal_roots: vec![],
        };
        assert!(!format!("{transfer:?}").contains("42"));
    }

    #[test]
    fn security_regression_transfer_encoding_does_not_grow() {
        let transfer = EnrollmentTransfer {
            account_id: [0; 16],
            keyset_id: [0; 16],
            bmks: vec![(0, [42; 32])],
            genesis_wire: vec![0; 513],
            control_records: vec![vec![1; 273]],
            last_data_root: vec![2; 177],
            last_control_root: [0; 32],
            token_roots: vec![],
            retired_terminal_roots: vec![],
        };
        let encoded = transfer.encode().unwrap();
        assert_eq!(
            encoded.len(),
            encoded.capacity(),
            "secret encoding must preallocate its exact length"
        );
    }
}

/// Build and validate a CHALLENGE on the approver.  The caller must persist
/// the returned wire, transcript, and responder secret before showing it.
pub fn build_challenge(
    request_wire: &[u8],
    responder_signing_public: [u8; 32],
    responder_ephemeral_secret: [u8; 32],
) -> Result<EnrollmentChallengeMaterial, EnrollmentCodecError> {
    let request = EnrollmentRequest::decode(request_wire)?;
    let responder_secret = StaticSecret::from(responder_ephemeral_secret);
    let responder_ephemeral_public = PublicKey::from(&responder_secret).to_bytes();
    let shared =
        responder_secret.diffie_hellman(&PublicKey::from(request.initiator_ephemeral_public));
    reject_zero_shared(&shared)?;
    let challenge = EnrollmentChallenge {
        account_id: request.account_id,
        responder_signing_public,
        responder_ephemeral_public,
        request_digest: EnrollmentRequest::digest(request_wire),
    };
    let challenge_wire = challenge.encode();
    let transcript_hash = transcript_hash_for_parts(&request, &challenge);
    let mut sas_key = sas_key(&shared, &transcript_hash);
    let sas = sas_from_transcript(&sas_key);
    sas_key.zeroize();
    Ok(EnrollmentChallengeMaterial {
        challenge,
        challenge_digest: EnrollmentChallenge::digest(&challenge_wire),
        challenge_wire,
        sas,
        transcript_hash,
    })
}

/// Recompute the challenge transcript and SAS on the new device.  The DH
/// check is deliberately repeated here so low-order input is rejected on both
/// sides, even if the challenge arrived through an untrusted courier.
pub fn open_challenge(
    request_wire: &[u8],
    initiator_ephemeral_secret: [u8; 32],
    challenge_wire: &[u8],
) -> Result<EnrollmentChallengeMaterial, EnrollmentCodecError> {
    let request = EnrollmentRequest::decode(request_wire)?;
    let challenge = EnrollmentChallenge::decode(challenge_wire)?;
    if challenge.account_id != request.account_id {
        return Err(EnrollmentCodecError::AccountMismatch);
    }
    if challenge.request_digest != EnrollmentRequest::digest(request_wire) {
        return Err(EnrollmentCodecError::RequestMismatch);
    }
    let initiator_secret = StaticSecret::from(initiator_ephemeral_secret);
    let shared =
        initiator_secret.diffie_hellman(&PublicKey::from(challenge.responder_ephemeral_public));
    reject_zero_shared(&shared)?;
    let transcript_hash = transcript_hash_for_parts(&request, &challenge);
    let mut sas_key = sas_key(&shared, &transcript_hash);
    let sas = sas_from_transcript(&sas_key);
    sas_key.zeroize();
    Ok(EnrollmentChallengeMaterial {
        challenge,
        challenge_digest: EnrollmentChallenge::digest(challenge_wire),
        challenge_wire: challenge_wire.to_vec(),
        sas,
        transcript_hash,
    })
}

/// Compute the transcript hash without holding an ephemeral secret.  This is
/// used when confirming the immutable, persisted challenge on the approver.
pub fn transcript_hash(
    request_wire: &[u8],
    challenge_wire: &[u8],
) -> Result<[u8; 32], EnrollmentCodecError> {
    let request = EnrollmentRequest::decode(request_wire)?;
    let challenge = EnrollmentChallenge::decode(challenge_wire)?;
    if challenge.account_id != request.account_id {
        return Err(EnrollmentCodecError::AccountMismatch);
    }
    if challenge.request_digest != EnrollmentRequest::digest(request_wire) {
        return Err(EnrollmentCodecError::RequestMismatch);
    }
    Ok(transcript_hash_for_parts(&request, &challenge))
}

/// Render the exact 65-bit SAS as 13 Crockford Base32 characters.
pub fn sas_from_transcript(sas_key: &[u8; 32]) -> String {
    // 13 base32 digits are exactly 65 bits.  Read the first 65 bits in
    // network order; no modulo reduction or shorter-than-canonical truncation
    // is possible here.
    let mut first_nine = [0u8; 9];
    first_nine.copy_from_slice(&sas_key[..9]);
    let mut encoded = [0u8; 16];
    encoded[7..].copy_from_slice(&first_nine);
    let bits = u128::from_be_bytes(encoded) >> 7;
    (0..13)
        .map(|position| {
            let shift = 60 - (position * 5);
            SAS_ALPHABET[((bits >> shift) & 0x1f) as usize] as char
        })
        .collect()
}

/// Seal the transfer only after the human has confirmed the SAS.  The
/// approval header includes both blob digests and the transcript hash, and the
/// AEAD authenticates the same values as AAD.
pub fn seal_approve_blob(
    request_wire: &[u8],
    challenge_wire: &[u8],
    responder_ephemeral_secret: [u8; 32],
    transfer: &EnrollmentTransfer,
) -> Result<Vec<u8>, EnrollmentCodecError> {
    let request = EnrollmentRequest::decode(request_wire)?;
    let challenge = EnrollmentChallenge::decode(challenge_wire)?;
    if transfer.account_id != request.account_id || challenge.account_id != request.account_id {
        return Err(EnrollmentCodecError::AccountMismatch);
    }
    if challenge.request_digest != EnrollmentRequest::digest(request_wire) {
        return Err(EnrollmentCodecError::RequestMismatch);
    }
    let responder_secret = StaticSecret::from(responder_ephemeral_secret);
    let expected_public = PublicKey::from(&responder_secret).to_bytes();
    if expected_public != challenge.responder_ephemeral_public {
        return Err(EnrollmentCodecError::ChallengeMismatch);
    }
    let shared =
        responder_secret.diffie_hellman(&PublicKey::from(request.initiator_ephemeral_public));
    reject_zero_shared(&shared)?;
    let transcript_hash = transcript_hash_for_parts(&request, &challenge);
    let challenge_digest = EnrollmentChallenge::digest(challenge_wire);
    let request_digest = EnrollmentRequest::digest(request_wire);
    let mut key = derive_key(&shared, &transcript_hash, TRANSFER_INFO);
    let mut plaintext = match transfer.encode() {
        Ok(plaintext) => plaintext,
        Err(error) => {
            key.zeroize();
            return Err(error);
        }
    };
    let mut nonce = [0u8; 24];
    if getrandom::getrandom(&mut nonce).is_err() {
        key.zeroize();
        plaintext.zeroize();
        return Err(EnrollmentCodecError::Authentication);
    }
    let aad = approve_aad(
        &request.account_id,
        &request_digest,
        &challenge_digest,
        &transcript_hash,
        &challenge,
    );
    let ciphertext = XChaCha20Poly1305::new((&key).into())
        .encrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: &plaintext,
                aad: &aad,
            },
        )
        .map_err(|_| EnrollmentCodecError::Authentication);
    key.zeroize();
    plaintext.zeroize();
    let ciphertext = ciphertext?;

    let mut out = Vec::with_capacity(8 + 1 + 16 + 32 * 5 + 24 + ciphertext.len());
    out.extend_from_slice(APPROVE_MAGIC);
    out.push(ENROLL_VERSION);
    out.extend_from_slice(&request.account_id);
    out.extend_from_slice(&request_digest);
    out.extend_from_slice(&challenge_digest);
    out.extend_from_slice(&transcript_hash);
    out.extend_from_slice(&challenge.responder_signing_public);
    out.extend_from_slice(&challenge.responder_ephemeral_public);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

/// Open an APPROVE only against the exact CHALLENGE whose SAS was compared.
pub fn open_approve_blob(
    request_wire: &[u8],
    initiator_ephemeral_secret: [u8; 32],
    challenge_wire: &[u8],
    approve_wire: &[u8],
) -> Result<EnrollmentTransfer, EnrollmentCodecError> {
    let request = EnrollmentRequest::decode(request_wire)?;
    let challenge = EnrollmentChallenge::decode(challenge_wire)?;
    if challenge.account_id != request.account_id {
        return Err(EnrollmentCodecError::AccountMismatch);
    }
    if challenge.request_digest != EnrollmentRequest::digest(request_wire) {
        return Err(EnrollmentCodecError::RequestMismatch);
    }
    let mut c = Cursor::new(approve_wire);
    if c.take(8)? != APPROVE_MAGIC || c.u8()? != ENROLL_VERSION {
        return Err(EnrollmentCodecError::Malformed);
    }
    if c.fixed16()? != request.account_id {
        return Err(EnrollmentCodecError::AccountMismatch);
    }
    let request_digest = c.fixed32()?;
    let challenge_digest = c.fixed32()?;
    let bound_transcript = c.fixed32()?;
    let responder_signing_public = c.fixed32()?;
    let responder_ephemeral_public = c.fixed32()?;
    let nonce = c.fixed24()?;
    let ciphertext = c.rest();
    if ciphertext.len() < 16 {
        return Err(EnrollmentCodecError::Malformed);
    }
    if request_digest != EnrollmentRequest::digest(request_wire)
        || challenge_digest != EnrollmentChallenge::digest(challenge_wire)
        || responder_signing_public != challenge.responder_signing_public
        || responder_ephemeral_public != challenge.responder_ephemeral_public
    {
        return Err(EnrollmentCodecError::ChallengeMismatch);
    }
    let transcript_hash = transcript_hash_for_parts(&request, &challenge);
    if bound_transcript != transcript_hash {
        return Err(EnrollmentCodecError::ChallengeMismatch);
    }
    let initiator_secret = StaticSecret::from(initiator_ephemeral_secret);
    let shared = initiator_secret.diffie_hellman(&PublicKey::from(responder_ephemeral_public));
    reject_zero_shared(&shared)?;
    let mut key = derive_key(&shared, &transcript_hash, TRANSFER_INFO);
    let aad = approve_aad(
        &request.account_id,
        &request_digest,
        &challenge_digest,
        &transcript_hash,
        &challenge,
    );
    let plaintext_result = XChaCha20Poly1305::new((&key).into()).decrypt(
        XNonce::from_slice(&nonce),
        Payload {
            msg: ciphertext,
            aad: &aad,
        },
    );
    key.zeroize();
    let mut plaintext = plaintext_result.map_err(|_| EnrollmentCodecError::Authentication)?;
    let transfer = EnrollmentTransfer::decode(&plaintext);
    plaintext.zeroize();
    let transfer = transfer?;
    if transfer.account_id != request.account_id {
        return Err(EnrollmentCodecError::AccountMismatch);
    }
    Ok(transfer)
}

fn transcript_hash_for_parts(
    request: &EnrollmentRequest,
    challenge: &EnrollmentChallenge,
) -> [u8; 32] {
    let mut transcript = Vec::with_capacity(TRANSCRIPT_ROLE.len() + 1 + 16 + 32 * 5);
    transcript.extend_from_slice(TRANSCRIPT_ROLE);
    transcript.push(ENROLL_VERSION);
    transcript.extend_from_slice(&request.account_id);
    transcript.extend_from_slice(&request.initiator_signing_public);
    transcript.extend_from_slice(&challenge.responder_signing_public);
    transcript.extend_from_slice(&request.initiator_ephemeral_public);
    transcript.extend_from_slice(&challenge.responder_ephemeral_public);
    transcript.extend_from_slice(&challenge.request_digest);
    *blake3::hash(&transcript).as_bytes()
}

fn approve_aad(
    account_id: &[u8; 16],
    request_digest: &[u8; 32],
    challenge_digest: &[u8; 32],
    transcript_hash: &[u8; 32],
    challenge: &EnrollmentChallenge,
) -> Vec<u8> {
    let mut aad = Vec::with_capacity(8 + 1 + 16 + 32 * 6);
    aad.extend_from_slice(APPROVE_MAGIC);
    aad.push(ENROLL_VERSION);
    aad.extend_from_slice(account_id);
    aad.extend_from_slice(request_digest);
    aad.extend_from_slice(challenge_digest);
    aad.extend_from_slice(transcript_hash);
    aad.extend_from_slice(&challenge.responder_signing_public);
    aad.extend_from_slice(&challenge.responder_ephemeral_public);
    aad
}

fn derive_key(
    shared: &x25519_dalek::SharedSecret,
    transcript_hash: &[u8; 32],
    domain: &[u8],
) -> [u8; 32] {
    let hk = Hkdf::<Sha256>::new(Some(transcript_hash), shared.as_bytes());
    let mut info = Vec::with_capacity(domain.len() + transcript_hash.len());
    info.extend_from_slice(domain);
    info.extend_from_slice(transcript_hash);
    let mut key = [0u8; 32];
    hk.expand(&info, &mut key)
        .expect("32-byte HKDF output is valid");
    key
}

fn sas_key(shared: &x25519_dalek::SharedSecret, transcript_hash: &[u8; 32]) -> [u8; 32] {
    derive_key(shared, transcript_hash, SAS_INFO)
}

fn reject_zero_shared(shared: &x25519_dalek::SharedSecret) -> Result<(), EnrollmentCodecError> {
    if shared.as_bytes().iter().all(|byte| *byte == 0) {
        Err(EnrollmentCodecError::NonContributoryDh)
    } else {
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnrollmentTokenRoot {
    pub session_ref: [u8; 16],
    pub token_hash: [u8; 32],
    pub token_seq: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnrollmentRetiredRoot {
    pub session_ref: [u8; 16],
    pub terminal_header_hash: [u8; 32],
    pub terminal_token_seq: u64,
}

/// The complete transfer set.  Secret BMKs are protected by the approval
/// frame; the chain and roots are included so the receiving device verifies
/// exactly the state from which those BMK commitments came.
#[derive(Clone, PartialEq, Eq)]
pub struct EnrollmentTransfer {
    pub account_id: [u8; 16],
    pub keyset_id: [u8; 16],
    pub bmks: Vec<(u32, [u8; 32])>,
    pub genesis_wire: Vec<u8>,
    pub control_records: Vec<Vec<u8>>,
    pub last_data_root: Vec<u8>,
    pub last_control_root: [u8; 32],
    pub token_roots: Vec<EnrollmentTokenRoot>,
    pub retired_terminal_roots: Vec<EnrollmentRetiredRoot>,
}

impl std::fmt::Debug for EnrollmentTransfer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EnrollmentTransfer")
            .field("bmks", &"[REDACTED]")
            .finish_non_exhaustive()
    }
}

impl Drop for EnrollmentTransfer {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        for (_, bmk) in &mut self.bmks {
            bmk.zeroize();
        }
        self.genesis_wire.zeroize();
        for record in &mut self.control_records {
            record.zeroize();
        }
        self.last_data_root.zeroize();
        for root in &mut self.token_roots {
            root.token_hash.zeroize();
        }
        for root in &mut self.retired_terminal_roots {
            root.terminal_header_hash.zeroize();
        }
    }
}

struct BmkDecodeGuard(Vec<(u32, [u8; 32])>);

impl Drop for BmkDecodeGuard {
    fn drop(&mut self) {
        for (_, bmk) in &mut self.0 {
            bmk.zeroize();
        }
    }
}

impl EnrollmentTransfer {
    pub fn encode(&self) -> Result<zeroize::Zeroizing<Vec<u8>>, EnrollmentCodecError> {
        if self.bmks.len() > MAX_EPOCHS
            || self.genesis_wire.len() > MAX_RECORD_BYTES
            || self.last_data_root.len() > MAX_ROOT_BLOB
            || self.control_records.len().div_ceil(MAX_RECORDS) > u32::MAX as usize
            || self.token_roots.len() > MAX_ROOTS
            || self.retired_terminal_roots.len() > MAX_ROOTS
            || self
                .control_records
                .iter()
                .any(|record| record.len() > MAX_RECORD_BYTES)
        {
            return Err(EnrollmentCodecError::OverLimit);
        }
        let record_framing = if self.control_records.len() <= MAX_RECORDS {
            4
        } else {
            9 + 4 * self.control_records.len().div_ceil(MAX_RECORDS)
        };
        let capacity = [
            8 + 1 + 16 + 16 + 4,
            self.bmks.len() * 36,
            4 + self.genesis_wire.len(),
            record_framing,
            4 + self.last_data_root.len(),
            32 + 4 + 4,
            self.token_roots.len() * 56,
            self.retired_terminal_roots.len() * 56,
        ]
        .into_iter()
        .chain(self.control_records.iter().map(|r| 4 + r.len()))
        .try_fold(0usize, |total, n| total.checked_add(n))
        .ok_or(EnrollmentCodecError::OverLimit)?;
        // Preallocation prevents BMKs surviving in freed growth allocations.
        let mut out = zeroize::Zeroizing::new(Vec::with_capacity(capacity));
        out.extend_from_slice(b"ENPLv002");
        out.push(ENROLL_VERSION);
        out.extend_from_slice(&self.account_id);
        out.extend_from_slice(&self.keyset_id);
        put_u32(&mut out, self.bmks.len());
        for (epoch, bmk) in &self.bmks {
            out.extend_from_slice(&epoch.to_le_bytes());
            out.extend_from_slice(bmk);
        }
        put_bytes(&mut out, &self.genesis_wire);
        if self.control_records.len() <= MAX_RECORDS {
            put_u32(&mut out, self.control_records.len());
            for record in &self.control_records {
                put_bytes(&mut out, record);
            }
        } else {
            out.extend_from_slice(&PAGED_RECORDS.to_le_bytes());
            out.push(RECORD_PAGES_VERSION);
            put_u32(&mut out, self.control_records.len().div_ceil(MAX_RECORDS));
            for page in self.control_records.chunks(MAX_RECORDS) {
                put_u32(&mut out, page.len());
                for record in page {
                    put_bytes(&mut out, record);
                }
            }
        }
        put_bytes(&mut out, &self.last_data_root);
        out.extend_from_slice(&self.last_control_root);
        put_u32(&mut out, self.token_roots.len());
        for root in &self.token_roots {
            out.extend_from_slice(&root.session_ref);
            out.extend_from_slice(&root.token_hash);
            out.extend_from_slice(&root.token_seq.to_le_bytes());
        }
        put_u32(&mut out, self.retired_terminal_roots.len());
        for root in &self.retired_terminal_roots {
            out.extend_from_slice(&root.session_ref);
            out.extend_from_slice(&root.terminal_header_hash);
            out.extend_from_slice(&root.terminal_token_seq.to_le_bytes());
        }
        Ok(out)
    }

    pub fn decode(wire: &[u8]) -> Result<Self, EnrollmentCodecError> {
        let mut c = Cursor::new(wire);
        if c.take(8)? != b"ENPLv002" || c.u8()? != ENROLL_VERSION {
            return Err(EnrollmentCodecError::Malformed);
        }
        let account_id = c.fixed16()?;
        let keyset_id = c.fixed16()?;
        let epoch_count = c.count(MAX_EPOCHS)?;
        let mut bmk_guard = BmkDecodeGuard(Vec::with_capacity(epoch_count));
        for _ in 0..epoch_count {
            bmk_guard.0.push((c.u32()?, c.fixed32()?));
        }
        let genesis_wire = c.bytes(MAX_RECORD_BYTES)?;
        let count = c.u32()?;
        let mut control_records = Vec::new();
        if count == PAGED_RECORDS {
            if c.u8()? != RECORD_PAGES_VERSION {
                return Err(EnrollmentCodecError::UnsupportedRecordPagesVersion);
            }
            let pages = c.u32()? as usize;
            // Each page requires a count and at least one length-prefixed record.
            // Bound iteration by bytes already received, never by a claimed count.
            if pages == 0 || pages > (c.bytes.len() - c.at) / 8 {
                return Err(EnrollmentCodecError::OverLimit);
            }
            for page in 0..pages {
                let record_count = c.count(MAX_RECORDS)?;
                if record_count == 0 || (page + 1 < pages && record_count != MAX_RECORDS) {
                    return Err(EnrollmentCodecError::Malformed);
                }
                for _ in 0..record_count {
                    control_records.push(c.bytes(MAX_RECORD_BYTES)?);
                }
            }
            if control_records.len() <= MAX_RECORDS {
                return Err(EnrollmentCodecError::Malformed);
            }
        } else {
            if count as usize > MAX_RECORDS {
                return Err(EnrollmentCodecError::OverLimit);
            }
            for _ in 0..count {
                control_records.push(c.bytes(MAX_RECORD_BYTES)?);
            }
        }
        let last_data_root = c.bytes(MAX_ROOT_BLOB)?;
        let last_control_root = c.fixed32()?;
        let token_count = c.count(MAX_ROOTS)?;
        let mut token_roots = Vec::with_capacity(token_count);
        for _ in 0..token_count {
            token_roots.push(EnrollmentTokenRoot {
                session_ref: c.fixed16()?,
                token_hash: c.fixed32()?,
                token_seq: c.u64()?,
            });
        }
        let retired_count = c.count(MAX_ROOTS)?;
        let mut retired_terminal_roots = Vec::with_capacity(retired_count);
        for _ in 0..retired_count {
            retired_terminal_roots.push(EnrollmentRetiredRoot {
                session_ref: c.fixed16()?,
                terminal_header_hash: c.fixed32()?,
                terminal_token_seq: c.u64()?,
            });
        }
        if !c.done() {
            return Err(EnrollmentCodecError::Malformed);
        }
        let bmks = std::mem::take(&mut bmk_guard.0);
        Ok(Self {
            account_id,
            keyset_id,
            bmks,
            genesis_wire,
            control_records,
            last_data_root,
            last_control_root,
            token_roots,
            retired_terminal_roots,
        })
    }
}

fn put_u32(out: &mut Vec<u8>, value: usize) {
    out.extend_from_slice(&(value as u32).to_le_bytes());
}

fn put_bytes(out: &mut Vec<u8>, bytes: &[u8]) {
    put_u32(out, bytes.len());
    out.extend_from_slice(bytes);
}

struct Cursor<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl<'a> Cursor<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, at: 0 }
    }

    fn take(&mut self, count: usize) -> Result<&'a [u8], EnrollmentCodecError> {
        let end = self
            .at
            .checked_add(count)
            .ok_or(EnrollmentCodecError::Malformed)?;
        let value = self
            .bytes
            .get(self.at..end)
            .ok_or(EnrollmentCodecError::Malformed)?;
        self.at = end;
        Ok(value)
    }

    fn rest(&mut self) -> &'a [u8] {
        let value = &self.bytes[self.at..];
        self.at = self.bytes.len();
        value
    }

    fn u8(&mut self) -> Result<u8, EnrollmentCodecError> {
        Ok(*self
            .take(1)?
            .first()
            .ok_or(EnrollmentCodecError::Malformed)?)
    }
    fn u32(&mut self) -> Result<u32, EnrollmentCodecError> {
        Ok(u32::from_le_bytes(
            self.take(4)?
                .try_into()
                .map_err(|_| EnrollmentCodecError::Malformed)?,
        ))
    }
    fn u64(&mut self) -> Result<u64, EnrollmentCodecError> {
        Ok(u64::from_le_bytes(
            self.take(8)?
                .try_into()
                .map_err(|_| EnrollmentCodecError::Malformed)?,
        ))
    }
    fn count(&mut self, max: usize) -> Result<usize, EnrollmentCodecError> {
        let value = self.u32()? as usize;
        (value <= max)
            .then_some(value)
            .ok_or(EnrollmentCodecError::OverLimit)
    }
    fn bytes(&mut self, max: usize) -> Result<Vec<u8>, EnrollmentCodecError> {
        let len = self.u32()? as usize;
        if len > max {
            return Err(EnrollmentCodecError::OverLimit);
        }
        Ok(self.take(len)?.to_vec())
    }
    fn fixed16(&mut self) -> Result<[u8; 16], EnrollmentCodecError> {
        self.take(16)?
            .try_into()
            .map_err(|_| EnrollmentCodecError::Malformed)
    }
    fn fixed24(&mut self) -> Result<[u8; 24], EnrollmentCodecError> {
        self.take(24)?
            .try_into()
            .map_err(|_| EnrollmentCodecError::Malformed)
    }
    fn fixed32(&mut self) -> Result<[u8; 32], EnrollmentCodecError> {
        self.take(32)?
            .try_into()
            .map_err(|_| EnrollmentCodecError::Malformed)
    }
    fn done(&self) -> bool {
        self.at == self.bytes.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::SigningKey;

    #[test]
    fn approval_identity_is_the_responder_key() {
        let (request_wire, secret) = request();
        let challenge = build_challenge(&request_wire, [15; 32], [16; 32]).unwrap();
        let approve = seal_approve_blob(
            &request_wire,
            &challenge.challenge_wire,
            [16; 32],
            &transfer([1; 16]),
        )
        .unwrap();
        assert!(
            open_approve_blob(&request_wire, secret, &challenge.challenge_wire, &approve).is_ok()
        );
    }

    #[test]
    fn transfer_rejects_oversized_root_on_encode() {
        let mut value = transfer([1; 16]);
        value.last_data_root = vec![0; MAX_ROOT_BLOB + 1];
        assert_eq!(value.encode(), Err(EnrollmentCodecError::OverLimit));
    }

    #[test]
    fn enrollment_approval_transfers_chain_past_4096_records() {
        use crate::control::{
            bmk_commitment, record_hash, record_to_bytes, sign_record, verify_chain, RecordBody,
        };
        let key = SigningKey::from_bytes(&[15; 32]);
        let mut chain = vec![sign_record(
            [0; 32],
            0,
            &key,
            RecordBody::Genesis {
                account_id: [1; 16],
                keyset_id: [2; 16],
                device_pseudonym: [1; 16],
                recovery_authority_pubkey: key.verifying_key().to_bytes(),
                bmk_commitment: bmk_commitment(&[2; 16], 0, &[3; 32]),
                wrapper_locator: [4; 32],
                ts: 0,
            },
        )];
        for seq in 1..4100 {
            chain.push(sign_record(
                record_hash(chain.last().unwrap()),
                seq,
                &key,
                RecordBody::GcPlan {
                    plan_digest: [5; 32],
                    sweep_epoch: seq,
                    ts: seq,
                },
            ));
        }
        let roster = verify_chain(&chain).unwrap();
        let mut value = transfer([1; 16]);
        value.genesis_wire = record_to_bytes(&chain[0]);
        value.control_records = chain.iter().map(record_to_bytes).collect();
        value.last_control_root = roster.head;
        let (request_wire, secret) = request();
        let challenge =
            build_challenge(&request_wire, key.verifying_key().to_bytes(), [16; 32]).unwrap();
        let approve =
            seal_approve_blob(&request_wire, &challenge.challenge_wire, [16; 32], &value).unwrap();
        let opened =
            open_approve_blob(&request_wire, secret, &challenge.challenge_wire, &approve).unwrap();
        assert_eq!(opened.control_records, value.control_records);
        let decoded: Vec<_> = opened
            .control_records
            .iter()
            .map(|wire| crate::control::record_from_bytes(wire).unwrap())
            .collect();
        assert_eq!(
            verify_chain(&decoded).unwrap().head,
            opened.last_control_root
        );
    }

    #[test]
    fn paged_transfer_has_version_and_named_legacy_refusal() {
        let mut value = transfer([1; 16]);
        value.control_records = vec![vec![6, 7]; MAX_RECORDS + 1];
        let mut wire = value.encode().unwrap();
        let mut old_reader = Cursor::new(&wire);
        old_reader.take(8 + 1 + 16 + 16).unwrap();
        let epochs = old_reader.count(MAX_EPOCHS).unwrap();
        old_reader.take(epochs * 36).unwrap();
        old_reader.bytes(MAX_RECORD_BYTES).unwrap();
        assert_eq!(
            old_reader.count(MAX_RECORDS),
            Err(EnrollmentCodecError::OverLimit)
        );
        let version_at = old_reader.at;
        assert!(EnrollmentTransfer::decode(&wire).is_ok());
        wire[version_at] = RECORD_PAGES_VERSION + 1;
        assert!(matches!(
            EnrollmentTransfer::decode(&wire),
            Err(EnrollmentCodecError::UnsupportedRecordPagesVersion)
        ));
    }

    fn request() -> (Vec<u8>, [u8; 32]) {
        let initiator_secret = [7u8; 32];
        let signing_secret = SigningKey::from_bytes(&[8u8; 32]);
        let request = EnrollmentRequest::new(
            [1u8; 16],
            signing_secret.verifying_key().to_bytes(),
            PublicKey::from(&StaticSecret::from(initiator_secret)).to_bytes(),
        );
        (request.encode(), initiator_secret)
    }

    fn transfer(account_id: [u8; 16]) -> EnrollmentTransfer {
        EnrollmentTransfer {
            account_id,
            keyset_id: [2u8; 16],
            bmks: vec![(0, [3u8; 32])],
            genesis_wire: vec![4, 5],
            control_records: vec![vec![6, 7]],
            last_data_root: vec![9u8; 32],
            last_control_root: [10u8; 32],
            token_roots: vec![EnrollmentTokenRoot {
                session_ref: [11u8; 16],
                token_hash: [12u8; 32],
                token_seq: 4,
            }],
            retired_terminal_roots: vec![EnrollmentRetiredRoot {
                session_ref: [13u8; 16],
                terminal_header_hash: [14u8; 32],
                terminal_token_seq: 5,
            }],
        }
    }

    #[test]
    fn request_and_challenge_are_canonical_and_legacy_is_rejected() {
        let (request_wire, initiator_secret) = request();
        assert_eq!(request_wire.len(), REQUEST_ROLE.len() + 121);
        assert!(EnrollmentRequest::decode(&request_wire).is_ok());
        // Corrupt the VERSION byte, which sits after the role prefix and the
        // magic. Both of those are checked in the same `if` and return the same
        // Malformed error, so a wire corrupted anywhere earlier is refused
        // before the version is ever read -- the refusal would be real and
        // would say nothing about version handling.
        let version_offset = REQUEST_ROLE.len() + REQUEST_MAGIC.len();
        let mut legacy = request_wire.clone();
        legacy[version_offset] = ENROLL_VERSION.wrapping_sub(1);
        assert_eq!(
            &legacy[..version_offset],
            &request_wire[..version_offset],
            "precondition: the role and magic must be intact, so only the \
             version check can refuse this wire"
        );
        assert_eq!(
            EnrollmentRequest::decode(&legacy),
            Err(EnrollmentCodecError::Malformed)
        );
        let challenge = build_challenge(&request_wire, [15u8; 32], [16u8; 32]).unwrap();
        assert_eq!(challenge.sas.len(), 13);
        assert!(challenge
            .sas
            .chars()
            .all(|ch| SAS_ALPHABET.contains(&(ch as u8))));
        let opened =
            open_challenge(&request_wire, initiator_secret, &challenge.challenge_wire).unwrap();
        assert_eq!(opened.transcript_hash, challenge.transcript_hash);
        assert_eq!(opened.sas, challenge.sas);
        assert_eq!(challenge.sas_display().len(), 15);
    }

    #[test]
    fn request_substitution_changes_sas_and_low_order_dh_is_rejected() {
        let (request_wire, initiator_secret) = request();
        let first = build_challenge(&request_wire, [15u8; 32], [16u8; 32]).unwrap();
        let substituted_request = EnrollmentRequest::new(
            [1u8; 16],
            SigningKey::from_bytes(&[8u8; 32])
                .verifying_key()
                .to_bytes(),
            PublicKey::from(&StaticSecret::from([9u8; 32])).to_bytes(),
        )
        .encode();
        let second = build_challenge(&substituted_request, [15u8; 32], [16u8; 32]).unwrap();
        assert_ne!(first.sas, second.sas);
        let low_order = EnrollmentRequest::new(
            [1u8; 16],
            SigningKey::from_bytes(&[8u8; 32])
                .verifying_key()
                .to_bytes(),
            [0u8; 32],
        )
        .encode();
        let error = build_challenge(&low_order, [15u8; 32], [16u8; 32]).unwrap_err();
        assert_eq!(error, EnrollmentCodecError::NonContributoryDh);
        let low_challenge = EnrollmentChallenge {
            responder_ephemeral_public: [0u8; 32],
            ..first.challenge.clone()
        }
        .encode();
        assert_eq!(
            open_challenge(&request_wire, initiator_secret, &low_challenge).unwrap_err(),
            EnrollmentCodecError::NonContributoryDh
        );
    }

    #[test]
    fn approval_is_bound_to_exact_challenge_and_transcript() {
        let (request_wire, initiator_secret) = request();
        let challenge = build_challenge(&request_wire, [15u8; 32], [16u8; 32]).unwrap();
        let approve = seal_approve_blob(
            &request_wire,
            &challenge.challenge_wire,
            [16u8; 32],
            &transfer([1u8; 16]),
        )
        .unwrap();
        let received = open_approve_blob(
            &request_wire,
            initiator_secret,
            &challenge.challenge_wire,
            &approve,
        )
        .unwrap();
        assert_eq!(received, transfer([1u8; 16]));

        let other = build_challenge(&request_wire, [15u8; 32], [17u8; 32]).unwrap();
        assert!(open_approve_blob(
            &request_wire,
            initiator_secret,
            &other.challenge_wire,
            &approve
        )
        .is_err());
        let mut tampered = approve.clone();
        tampered[8 + 1 + 16 + 32] ^= 1;
        assert!(open_approve_blob(
            &request_wire,
            initiator_secret,
            &challenge.challenge_wire,
            &tampered
        )
        .is_err());
    }

    #[test]
    fn golden_sas_has_exact_canonical_length() {
        let hash = [0xA5; 32];
        assert_eq!(sas_from_transcript(&hash), "MPJTB9D5MPJTB");
    }
}
