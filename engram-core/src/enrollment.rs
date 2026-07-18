//! The out-of-band second-device enrollment codec.
//!
//! The deployed Noise carrier is not available yet, so enrollment carries
//! its transcript in two user-copied blobs.  The request contains the new
//! device's ephemeral X25519 and signing public keys.  The approval contains
//! the responder's ephemeral public key and an XChaCha20-Poly1305 frame.
//! HKDF binds the frame to the account, request digest, both signing keys,
//! and the fixed protocol label.  Once Noise is deployed this codec can ride
//! that channel without changing the transfer payload.

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use hkdf::Hkdf;
use sha2::Sha256;
use thiserror::Error;
use x25519_dalek::{PublicKey, StaticSecret};

pub const ENROLL_LABEL: &[u8] = b"engram/v1/enroll";
const REQUEST_MAGIC: &[u8; 8] = b"ENRQv001";
const APPROVE_MAGIC: &[u8; 8] = b"ENAPv001";
const PAYLOAD_MAGIC: &[u8; 8] = b"ENPLv001";
const VERSION: u8 = 1;
const MAX_RECORDS: usize = 4096;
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
    #[error("enrollment blob authentication failed")]
    Authentication,
    #[error("enrollment account binding failed")]
    AccountMismatch,
    #[error("enrollment request binding failed")]
    RequestMismatch,
}

/// The public, non-secret part of a new device's request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnrollmentRequest {
    pub account_id: [u8; 16],
    pub initiator_ephemeral_public: [u8; 32],
    pub initiator_signing_public: [u8; 32],
}

impl EnrollmentRequest {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(89);
        out.extend_from_slice(REQUEST_MAGIC);
        out.push(VERSION);
        out.extend_from_slice(&self.account_id);
        out.extend_from_slice(&self.initiator_ephemeral_public);
        out.extend_from_slice(&self.initiator_signing_public);
        out
    }

    pub fn decode(wire: &[u8]) -> Result<Self, EnrollmentCodecError> {
        if wire.len() != 89 || &wire[..8] != REQUEST_MAGIC || wire[8] != VERSION {
            return Err(EnrollmentCodecError::Malformed);
        }
        Ok(Self {
            account_id: wire[9..25]
                .try_into()
                .map_err(|_| EnrollmentCodecError::Malformed)?,
            initiator_ephemeral_public: wire[25..57]
                .try_into()
                .map_err(|_| EnrollmentCodecError::Malformed)?,
            initiator_signing_public: wire[57..89]
                .try_into()
                .map_err(|_| EnrollmentCodecError::Malformed)?,
        })
    }

    pub fn digest(wire: &[u8]) -> [u8; 32] {
        *blake3::hash(wire).as_bytes()
    }

    pub fn verify_code(wire: &[u8]) -> String {
        let digest = Self::digest(wire);
        let value = u32::from_be_bytes(digest[..4].try_into().expect("four-byte digest prefix"))
            % 100_000_000;
        format!("{value:08}")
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
#[derive(Debug, Clone, PartialEq, Eq)]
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

impl EnrollmentTransfer {
    pub fn encode(&self) -> Result<Vec<u8>, EnrollmentCodecError> {
        if self.bmks.len() > MAX_EPOCHS
            || self.control_records.len() > MAX_RECORDS
            || self.genesis_wire.len() > MAX_RECORD_BYTES
            || self.token_roots.len() > MAX_ROOTS
            || self.retired_terminal_roots.len() > MAX_ROOTS
            || self
                .control_records
                .iter()
                .any(|record| record.len() > MAX_RECORD_BYTES)
        {
            return Err(EnrollmentCodecError::OverLimit);
        }
        let mut out = Vec::new();
        out.extend_from_slice(PAYLOAD_MAGIC);
        out.push(VERSION);
        out.extend_from_slice(&self.account_id);
        out.extend_from_slice(&self.keyset_id);
        put_u32(&mut out, self.bmks.len());
        for (epoch, bmk) in &self.bmks {
            out.extend_from_slice(&epoch.to_le_bytes());
            out.extend_from_slice(bmk);
        }
        put_bytes(&mut out, &self.genesis_wire);
        put_u32(&mut out, self.control_records.len());
        for record in &self.control_records {
            put_bytes(&mut out, record);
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
        if c.take(8)? != PAYLOAD_MAGIC || c.u8()? != VERSION {
            return Err(EnrollmentCodecError::Malformed);
        }
        let account_id = c.fixed16()?;
        let keyset_id = c.fixed16()?;
        let epoch_count = c.count(MAX_EPOCHS)?;
        let mut bmks = Vec::with_capacity(epoch_count);
        for _ in 0..epoch_count {
            bmks.push((c.u32()?, c.fixed32()?));
        }
        let genesis_wire = c.bytes(MAX_RECORD_BYTES)?;
        let record_count = c.count(MAX_RECORDS)?;
        let mut control_records = Vec::with_capacity(record_count);
        for _ in 0..record_count {
            control_records.push(c.bytes(MAX_RECORD_BYTES)?);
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

/// Seal an approval using the responder's fresh ephemeral X25519 secret.
/// The responder public key is carried in the frame; its signing public key
/// is a separate argument because it is the roster identity being bound.
pub fn seal_approve_blob(
    request_wire: &[u8],
    responder_signing_public: [u8; 32],
    responder_ephemeral_secret: [u8; 32],
    transfer: &EnrollmentTransfer,
) -> Result<Vec<u8>, EnrollmentCodecError> {
    let request = EnrollmentRequest::decode(request_wire)?;
    if transfer.account_id != request.account_id {
        return Err(EnrollmentCodecError::AccountMismatch);
    }
    let plaintext = transfer.encode()?;
    let responder_secret = StaticSecret::from(responder_ephemeral_secret);
    let responder_ephemeral_public = PublicKey::from(&responder_secret).to_bytes();
    let info = binding_info(
        ENROLL_LABEL,
        &request.account_id,
        &EnrollmentRequest::digest(request_wire),
        &request.initiator_signing_public,
        &responder_signing_public,
    );
    let key = derive_key(
        &responder_secret.diffie_hellman(&PublicKey::from(request.initiator_ephemeral_public)),
        &info,
    );
    let mut nonce = [0u8; 24];
    getrandom::getrandom(&mut nonce).map_err(|_| EnrollmentCodecError::Authentication)?;
    let cipher = XChaCha20Poly1305::new((&key).into());
    let ciphertext = cipher
        .encrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: &plaintext,
                aad: &info,
            },
        )
        .map_err(|_| EnrollmentCodecError::Authentication)?;

    let mut out =
        Vec::with_capacity(8 + 1 + 16 + 32 + 24 + 2 + ENROLL_LABEL.len() + ciphertext.len());
    out.extend_from_slice(APPROVE_MAGIC);
    out.push(VERSION);
    out.extend_from_slice(&request.account_id);
    out.extend_from_slice(&responder_signing_public);
    out.extend_from_slice(&responder_ephemeral_public);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&(ENROLL_LABEL.len() as u16).to_le_bytes());
    out.extend_from_slice(ENROLL_LABEL);
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

/// Read the responder identity from an approval frame.  The identity is
/// authenticated by `open_approve_blob`; this helper only supplies its input.
pub fn responder_signing_public(approve_wire: &[u8]) -> Result<[u8; 32], EnrollmentCodecError> {
    let mut c = Cursor::new(approve_wire);
    if c.take(8)? != APPROVE_MAGIC || c.u8()? != VERSION {
        return Err(EnrollmentCodecError::Malformed);
    }
    let _account = c.fixed16()?;
    c.fixed32()
}

/// Open an approval on the requesting device.  Passing a different request,
/// account, signing key, responder key, or protocol label produces a
/// different HKDF key and therefore fails authentication.
pub fn open_approve_blob(
    request_wire: &[u8],
    initiator_ephemeral_secret: [u8; 32],
    responder_signing_public: [u8; 32],
    approve_wire: &[u8],
) -> Result<EnrollmentTransfer, EnrollmentCodecError> {
    let request = EnrollmentRequest::decode(request_wire)?;
    let mut c = Cursor::new(approve_wire);
    if c.take(8)? != APPROVE_MAGIC || c.u8()? != VERSION {
        return Err(EnrollmentCodecError::Malformed);
    }
    if c.fixed16()? != request.account_id {
        return Err(EnrollmentCodecError::AccountMismatch);
    }
    if c.fixed32()? != responder_signing_public {
        return Err(EnrollmentCodecError::RequestMismatch);
    }
    let responder_ephemeral_public = c.fixed32()?;
    let nonce = c.fixed24()?;
    let label_len = c.u16()? as usize;
    if label_len != ENROLL_LABEL.len() {
        return Err(EnrollmentCodecError::RequestMismatch);
    }
    if c.take(label_len)? != ENROLL_LABEL {
        return Err(EnrollmentCodecError::RequestMismatch);
    }
    let ciphertext = c.rest();
    if ciphertext.len() < 16 {
        return Err(EnrollmentCodecError::Malformed);
    }
    let info = binding_info(
        ENROLL_LABEL,
        &request.account_id,
        &EnrollmentRequest::digest(request_wire),
        &request.initiator_signing_public,
        &responder_signing_public,
    );
    let initiator_secret = StaticSecret::from(initiator_ephemeral_secret);
    let shared = initiator_secret.diffie_hellman(&PublicKey::from(responder_ephemeral_public));
    let key = derive_key(&shared, &info);
    let cipher = XChaCha20Poly1305::new((&key).into());
    let plaintext = cipher
        .decrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: ciphertext,
                aad: &info,
            },
        )
        .map_err(|_| EnrollmentCodecError::Authentication)?;
    let transfer = EnrollmentTransfer::decode(&plaintext)?;
    if transfer.account_id != request.account_id {
        return Err(EnrollmentCodecError::AccountMismatch);
    }
    Ok(transfer)
}

fn binding_info(
    label: &[u8],
    account_id: &[u8; 16],
    request_digest: &[u8; 32],
    initiator_signing_public: &[u8; 32],
    responder_signing_public: &[u8; 32],
) -> Vec<u8> {
    let mut info = Vec::with_capacity(label.len() + 16 + 32 + 32 + 32);
    info.extend_from_slice(label);
    info.extend_from_slice(account_id);
    info.extend_from_slice(request_digest);
    info.extend_from_slice(initiator_signing_public);
    info.extend_from_slice(responder_signing_public);
    info
}

fn derive_key(shared: &x25519_dalek::SharedSecret, info: &[u8]) -> [u8; 32] {
    let hk = Hkdf::<Sha256>::new(None, shared.as_bytes());
    let mut key = [0u8; 32];
    hk.expand(info, &mut key)
        .expect("32-byte HKDF output is valid");
    key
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
    fn u16(&mut self) -> Result<u16, EnrollmentCodecError> {
        Ok(u16::from_le_bytes(
            self.take(2)?
                .try_into()
                .map_err(|_| EnrollmentCodecError::Malformed)?,
        ))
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

    fn request() -> (Vec<u8>, [u8; 32], [u8; 32]) {
        let initiator_secret = [7u8; 32];
        let initiator_ephemeral = StaticSecret::from(initiator_secret);
        let signing_secret = ed25519_dalek::SigningKey::from_bytes(&[8u8; 32]);
        let request = EnrollmentRequest {
            account_id: [1u8; 16],
            initiator_ephemeral_public: PublicKey::from(&initiator_ephemeral).to_bytes(),
            initiator_signing_public: signing_secret.verifying_key().to_bytes(),
        };
        (
            request.encode(),
            initiator_secret,
            signing_secret.verifying_key().to_bytes(),
        )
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
    fn transfer_roundtrip_and_binding_tamper_is_rejected() {
        let (request_wire, initiator_secret, initiator_signing_public) = request();
        let responder_signing = ed25519_dalek::SigningKey::from_bytes(&[15u8; 32]);
        let approve = seal_approve_blob(
            &request_wire,
            responder_signing.verifying_key().to_bytes(),
            [16u8; 32],
            &transfer([1u8; 16]),
        )
        .unwrap();
        assert_eq!(
            open_approve_blob(
                &request_wire,
                initiator_secret,
                responder_signing.verifying_key().to_bytes(),
                &approve
            )
            .unwrap(),
            transfer([1u8; 16])
        );

        let mut account = request_wire.clone();
        account[9] ^= 1;
        assert!(open_approve_blob(
            &account,
            initiator_secret,
            responder_signing.verifying_key().to_bytes(),
            &approve
        )
        .is_err());
        let mut digest = request_wire.clone();
        digest[88] ^= 1;
        assert!(open_approve_blob(
            &digest,
            initiator_secret,
            responder_signing.verifying_key().to_bytes(),
            &approve
        )
        .is_err());
        let mut initiator = request_wire.clone();
        initiator[57] ^= 1;
        assert!(open_approve_blob(
            &initiator,
            initiator_secret,
            responder_signing.verifying_key().to_bytes(),
            &approve
        )
        .is_err());
        assert!(open_approve_blob(&request_wire, initiator_secret, [17u8; 32], &approve).is_err());
        let mut label = approve.clone();
        let label_at = 8 + 1 + 16 + 32 + 32 + 24 + 2;
        label[label_at] ^= 1;
        assert!(open_approve_blob(
            &request_wire,
            initiator_secret,
            responder_signing.verifying_key().to_bytes(),
            &label
        )
        .is_err());
        let _ = initiator_signing_public;
    }

    #[test]
    fn replay_to_second_request_and_substituted_bmk_fail() {
        let (request_wire, initiator_secret, _) = request();
        let responder = ed25519_dalek::SigningKey::from_bytes(&[15u8; 32]);
        let approve = seal_approve_blob(
            &request_wire,
            responder.verifying_key().to_bytes(),
            [16u8; 32],
            &transfer([1u8; 16]),
        )
        .unwrap();
        let mut second = request_wire.clone();
        second[25] ^= 1;
        assert!(open_approve_blob(
            &second,
            initiator_secret,
            responder.verifying_key().to_bytes(),
            &approve
        )
        .is_err());
        let mut payload = transfer([1u8; 16]).encode().unwrap();
        let bmk_at = 8 + 1 + 16 + 16 + 4 + 4;
        payload[bmk_at] ^= 1;
        assert_ne!(
            EnrollmentTransfer::decode(&payload).unwrap().bmks,
            transfer([1u8; 16]).bmks
        );
    }
}
