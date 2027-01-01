//! Account-issued credentials and recovery proofs for pre-enrollment reads.

use crate::jwt::{b64url_decode, JwksKey};
use ed25519_dalek::{Signature, VerifyingKey};
use serde::Deserialize;

pub const TOKEN_TYP: &str = "ck-worker+jwt";
pub const TOKEN_AUD: &str = "cortexkit-engram:restore";
pub const BACKUP_TOKEN_AUD: &str = "cortexkit-engram:backup";
pub const TOKEN_MAX_LIFETIME_SECS: u64 = 900;
pub const HEAD_HEADER: &str = "x-engram-restore-head";
pub const SIGNATURE_HEADER: &str = "x-engram-restore-signature";

const PROOF_DOMAIN: &str = "engram/restore-preview/v1";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestoreToken {
    pub account: [u8; 16],
    pub device: [u8; 16],
    pub jti: [u8; 16],
    pub expires_at_unix_s: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TokenError {
    Malformed,
    WrongType,
    WrongAudience,
    UnknownKid,
    BadSignature,
    Expired,
    FutureIssued,
    ExcessiveLifetime,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Header {
    alg: String,
    typ: String,
    kid: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Claims {
    account: String,
    device: String,
    iat: u64,
    exp: u64,
    aud: serde_json::Value,
    jti: String,
}

/// A dispatch hint only. Admission always requires `verify_token`.
pub fn has_restore_type(token: &str) -> bool {
    token
        .split_once('.')
        .and_then(|(header, _)| b64url_decode(header))
        .and_then(|bytes| serde_json::from_slice::<serde_json::Value>(&bytes).ok())
        .is_some_and(|header| header["typ"].as_str() == Some(TOKEN_TYP))
}

fn canonical_id(text: &str) -> Result<[u8; 16], TokenError> {
    crate::ulid::decode(text).ok_or(TokenError::Malformed)
}

/// Verify an account-key JWS without admitting it as an account JWT or
/// enrolled-device credential. The JSON shapes reject duplicates, extensions
/// and claims from the other profiles.
pub fn verify_token(
    token: &str,
    jwks: &[JwksKey],
    now_unix_s: u64,
) -> Result<RestoreToken, TokenError> {
    verify_token_for_audience(token, jwks, now_unix_s, TOKEN_AUD)
}

/// Backup mints use the same account credential profile with a separate audience.
pub fn verify_backup_token(
    token: &str,
    jwks: &[JwksKey],
    now_unix_s: u64,
) -> Result<RestoreToken, TokenError> {
    verify_token_for_audience(token, jwks, now_unix_s, BACKUP_TOKEN_AUD)
}

fn verify_token_for_audience(
    token: &str,
    jwks: &[JwksKey],
    now_unix_s: u64,
    audience: &str,
) -> Result<RestoreToken, TokenError> {
    let (signed, sig) = token.rsplit_once('.').ok_or(TokenError::Malformed)?;
    let (header, payload) = signed.split_once('.').ok_or(TokenError::Malformed)?;
    let decode = |segment: &str| b64url_decode(segment).ok_or(TokenError::Malformed);
    let header: Header =
        serde_json::from_slice(&decode(header)?).map_err(|_| TokenError::Malformed)?;
    if header.alg != "EdDSA" || header.typ != TOKEN_TYP {
        return Err(TokenError::WrongType);
    }
    let mut keys = jwks.iter().filter(|key| key.kid == header.kid);
    let key = keys.next().ok_or(TokenError::UnknownKid)?;
    if keys.next().is_some() {
        return Err(TokenError::Malformed);
    }
    let sig = Signature::from_slice(&decode(sig)?).map_err(|_| TokenError::Malformed)?;
    key.key
        .verify_strict(signed.as_bytes(), &sig)
        .map_err(|_| TokenError::BadSignature)?;

    let claims: Claims =
        serde_json::from_slice(&decode(payload)?).map_err(|_| TokenError::Malformed)?;
    if claims.aud.as_str() != Some(audience) {
        return Err(TokenError::WrongAudience);
    }
    if claims.exp <= claims.iat {
        return Err(TokenError::Malformed);
    }
    if now_unix_s >= claims.exp {
        return Err(TokenError::Expired);
    }
    if claims.iat > now_unix_s {
        return Err(TokenError::FutureIssued);
    }
    if claims.exp - claims.iat > TOKEN_MAX_LIFETIME_SECS {
        return Err(TokenError::ExcessiveLifetime);
    }
    Ok(RestoreToken {
        account: canonical_id(&claims.account)?,
        device: canonical_id(&claims.device)?,
        jti: canonical_id(&claims.jti)?,
        expires_at_unix_s: claims.exp,
    })
}

/// The Ed25519 message binds a recovery signature to one account, exact chain
/// head and token. All three inputs have fixed widths and this domain is not
/// used by control records or wrapper writes.
pub fn signing_message(account: [u8; 16], head: [u8; 32], jti: [u8; 16]) -> [u8; 32] {
    let mut input = [0; 64];
    input[..16].copy_from_slice(&account);
    input[16..48].copy_from_slice(&head);
    input[48..].copy_from_slice(&jti);
    blake3::derive_key(PROOF_DOMAIN, &input)
}

pub fn verify_proof(
    recovery_key: [u8; 32],
    account: [u8; 16],
    head: [u8; 32],
    jti: [u8; 16],
    signature: [u8; 64],
) -> bool {
    VerifyingKey::from_bytes(&recovery_key).is_ok_and(|key| {
        key.verify_strict(
            &signing_message(account, head, jti),
            &Signature::from_bytes(&signature),
        )
        .is_ok()
    })
}
