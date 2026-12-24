//! A computer that is still on the account's list asks another one for backup
//! keys that were made without it.
//!
//! The keys travel in the same sealed transfer that lets a new computer join.
//! Around it, both sides sign: the asking computer proves that it holds the
//! device key which the account lists, and the answering one signs its answer
//! to exactly this request, at exactly the history head it carries. Each
//! signature covers a text that starts with the name of its purpose, so neither
//! can be taken for another signature made with the same device key.

use super::{
    build_challenge, open_approve_blob, seal_approve_blob, Cursor, EnrollmentChallenge,
    EnrollmentCodecError, EnrollmentRequest, EnrollmentTransfer, MAX_RECORD_BYTES,
};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};

const REQUEST_ROLE: &[u8] = b"engram/key-refresh/request";
const ANSWER_ROLE: &[u8] = b"engram/key-refresh/answer";
const VERSION: u8 = 1;
const SIGNATURE_LEN: usize = 64;
/// Far above a history of the length that the cloud allows.
const MAX_ANSWER_BYTES: usize = 16 * MAX_RECORD_BYTES;

/// A request whose signature was checked.
#[derive(Debug, PartialEq, Eq)]
pub struct RefreshRequest {
    pub account_id: [u8; 16],
    /// The device key that signed, which the account has to list.
    pub device_key: [u8; 32],
    /// The newest entry of the account's history that the asking computer knows.
    pub known_head: [u8; 32],
}

/// An answer whose signature was checked. The caller still has to find
/// `responder` on the account's list, and to check the transfer against it.
#[derive(Debug)]
pub struct RefreshAnswer {
    pub responder: [u8; 32],
    pub transfer: EnrollmentTransfer,
}

/// `ephemeral_public` belongs to a one-time key: only its secret half opens
/// the answer.
pub fn sign_request(
    account_id: [u8; 16],
    device_key: &SigningKey,
    known_head: [u8; 32],
    ephemeral_public: [u8; 32],
) -> Vec<u8> {
    let request = EnrollmentRequest::new(
        account_id,
        device_key.verifying_key().to_bytes(),
        ephemeral_public,
    )
    .encode();
    let mut wire = Vec::with_capacity(REQUEST_ROLE.len() + 1 + 4 + request.len() + 32 + 64);
    wire.extend_from_slice(REQUEST_ROLE);
    wire.push(VERSION);
    super::put_bytes(&mut wire, &request);
    wire.extend_from_slice(&known_head);
    sign(wire, device_key)
}

pub fn open_request(wire: &[u8]) -> Result<RefreshRequest, EnrollmentCodecError> {
    Ok(parse_request(wire)?.1)
}

/// Seal `transfer` for the one-time key in `request`. `responder_ephemeral_secret`
/// must be fresh for every answer.
pub fn seal_answer(
    request: &[u8],
    responder: &SigningKey,
    responder_ephemeral_secret: [u8; 32],
    transfer: &EnrollmentTransfer,
) -> Result<Vec<u8>, EnrollmentCodecError> {
    let (enrollment, _) = parse_request(request)?;
    let challenge = build_challenge(
        enrollment,
        responder.verifying_key().to_bytes(),
        responder_ephemeral_secret,
    )?
    .challenge_wire;
    let sealed = seal_approve_blob(enrollment, &challenge, responder_ephemeral_secret, transfer)?;
    let mut wire = Vec::with_capacity(
        ANSWER_ROLE.len() + 1 + 32 + 32 + 4 + challenge.len() + 4 + sealed.len() + 64,
    );
    wire.extend_from_slice(ANSWER_ROLE);
    wire.push(VERSION);
    wire.extend_from_slice(blake3::hash(request).as_bytes());
    wire.extend_from_slice(&transfer.last_control_root);
    super::put_bytes(&mut wire, &challenge);
    super::put_bytes(&mut wire, &sealed);
    Ok(sign(wire, responder))
}

pub fn open_answer(
    request: &[u8],
    ephemeral_secret: [u8; 32],
    wire: &[u8],
) -> Result<RefreshAnswer, EnrollmentCodecError> {
    let (enrollment, _) = parse_request(request)?;
    let mut c = signed_part(wire, ANSWER_ROLE)?;
    if c.fixed32()? != *blake3::hash(request).as_bytes() {
        return Err(EnrollmentCodecError::RequestMismatch);
    }
    let head = c.fixed32()?;
    let challenge = c.bytes(MAX_ANSWER_BYTES)?;
    let sealed = c.bytes(MAX_ANSWER_BYTES)?;
    if !c.done() {
        return Err(EnrollmentCodecError::Malformed);
    }
    let responder = EnrollmentChallenge::decode(&challenge)?.responder_signing_public;
    check_signature(wire, &responder)?;
    let transfer = open_approve_blob(enrollment, ephemeral_secret, &challenge, &sealed)?;
    if transfer.last_control_root != head {
        return Err(EnrollmentCodecError::Malformed);
    }
    Ok(RefreshAnswer {
        responder,
        transfer,
    })
}

/// The enrollment request inside, which the transfer is sealed to, and what
/// the whole request says.
fn parse_request(wire: &[u8]) -> Result<(&[u8], RefreshRequest), EnrollmentCodecError> {
    let mut c = signed_part(wire, REQUEST_ROLE)?;
    let length = c.u32()? as usize;
    let enrollment = c.take(length)?;
    let known_head = c.fixed32()?;
    if !c.done() {
        return Err(EnrollmentCodecError::Malformed);
    }
    let request = EnrollmentRequest::decode(enrollment)?;
    check_signature(wire, &request.initiator_signing_public)?;
    let request = RefreshRequest {
        account_id: request.account_id,
        device_key: request.initiator_signing_public,
        known_head,
    };
    Ok((enrollment, request))
}

fn sign(mut wire: Vec<u8>, key: &SigningKey) -> Vec<u8> {
    let signature = key.sign(&wire);
    wire.extend_from_slice(&signature.to_bytes());
    wire
}

/// What follows the role and the version, without the signature.
fn signed_part<'a>(wire: &'a [u8], role: &[u8]) -> Result<Cursor<'a>, EnrollmentCodecError> {
    let end = wire
        .len()
        .checked_sub(SIGNATURE_LEN)
        .ok_or(EnrollmentCodecError::Malformed)?;
    let mut c = Cursor::new(&wire[..end]);
    if c.take(role.len())? != role {
        return Err(EnrollmentCodecError::Malformed);
    }
    if c.u8()? != VERSION {
        return Err(EnrollmentCodecError::UnsupportedVersion);
    }
    Ok(c)
}

fn check_signature(wire: &[u8], key: &[u8; 32]) -> Result<(), EnrollmentCodecError> {
    let (signed, signature) = wire
        .split_last_chunk::<SIGNATURE_LEN>()
        .ok_or(EnrollmentCodecError::Malformed)?;
    VerifyingKey::from_bytes(key)
        .and_then(|key| key.verify_strict(signed, &Signature::from_bytes(signature)))
        .map_err(|_| EnrollmentCodecError::Authentication)
}

#[cfg(test)]
mod tests {
    use super::*;
    use x25519_dalek::{PublicKey, StaticSecret};

    const ACCOUNT: [u8; 16] = [1; 16];
    const ONE_TIME: [u8; 32] = [7; 32];

    fn key(seed: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed; 32])
    }

    fn request_at(head: [u8; 32]) -> Vec<u8> {
        let public = PublicKey::from(&StaticSecret::from(ONE_TIME)).to_bytes();
        sign_request(ACCOUNT, &key(2), head, public)
    }

    fn transfer() -> EnrollmentTransfer {
        EnrollmentTransfer {
            account_id: ACCOUNT,
            keyset_id: [3; 16],
            bmks: vec![(0, [40; 32]), (1, [41; 32])],
            genesis_wire: vec![5],
            control_records: vec![vec![5], vec![6]],
            last_data_root: Vec::new(),
            last_control_root: [9; 32],
            token_roots: Vec::new(),
            retired_terminal_roots: Vec::new(),
        }
    }

    #[test]
    fn an_answer_opens_only_with_the_one_time_key_of_its_own_request() {
        let request = request_at([8; 32]);
        let opened = open_request(&request).unwrap();
        assert_eq!(
            opened,
            RefreshRequest {
                account_id: ACCOUNT,
                device_key: key(2).verifying_key().to_bytes(),
                known_head: [8; 32],
            }
        );
        let answer = seal_answer(&request, &key(4), [11; 32], &transfer()).unwrap();
        for secret in [[40; 32], [41; 32]] {
            assert!(!answer.windows(32).any(|window| window == secret));
        }
        let received = open_answer(&request, ONE_TIME, &answer).unwrap();
        assert_eq!(received.responder, key(4).verifying_key().to_bytes());
        assert!(received.transfer == transfer());

        assert_eq!(
            open_answer(&request, [6; 32], &answer).unwrap_err(),
            EnrollmentCodecError::Authentication
        );
        // The same computer asked again, at another head but with the same key.
        assert_eq!(
            open_answer(&request_at([10; 32]), ONE_TIME, &answer).unwrap_err(),
            EnrollmentCodecError::RequestMismatch
        );
    }

    #[test]
    fn every_byte_of_a_request_and_an_answer_is_signed() {
        let request = request_at([8; 32]);
        let answer = seal_answer(&request, &key(4), [11; 32], &transfer()).unwrap();
        for at in 0..request.len() {
            let mut changed = request.clone();
            changed[at] ^= 1;
            assert!(open_request(&changed).is_err(), "byte {at}");
        }
        for at in 0..answer.len() {
            let mut changed = answer.clone();
            changed[at] ^= 1;
            assert!(
                open_answer(&request, ONE_TIME, &changed).is_err(),
                "byte {at}"
            );
        }
        for wire in [&request[..request.len() - 1], &[][..]] {
            assert!(open_request(wire).is_err());
        }
    }

    #[test]
    fn a_signature_for_another_purpose_or_by_another_key_is_refused() {
        let request = request_at([8; 32]);
        let body = &request[..request.len() - SIGNATURE_LEN];
        assert_eq!(
            open_request(&sign(body.to_vec(), &key(4))).unwrap_err(),
            EnrollmentCodecError::Authentication
        );
        let answer = seal_answer(&request, &key(4), [11; 32], &transfer()).unwrap();
        assert_eq!(
            open_request(&answer).unwrap_err(),
            EnrollmentCodecError::Malformed
        );
        let body = &answer[..answer.len() - SIGNATURE_LEN];
        assert_eq!(
            open_answer(&request, ONE_TIME, &sign(body.to_vec(), &key(2))).unwrap_err(),
            EnrollmentCodecError::Authentication
        );
    }

    #[test]
    fn a_newer_version_is_told_apart_from_a_broken_message() {
        let mut newer = request_at([8; 32]);
        newer.truncate(newer.len() - SIGNATURE_LEN);
        newer[REQUEST_ROLE.len()] = VERSION + 1;
        assert_eq!(
            open_request(&sign(newer, &key(2))).unwrap_err(),
            EnrollmentCodecError::UnsupportedVersion
        );
    }
}
