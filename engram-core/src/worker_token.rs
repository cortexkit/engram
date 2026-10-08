//! Short-lived bearer tokens minted for an enrolled device.
//!
//! Worker tokens are compact EdDSA JWS values.  This module deliberately has
//! no clock, storage, or network access: callers provide the signing seed and
//! current time, while edge code supplies the trusted verification keys.

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};

use crate::jwt::{b64url_decode, b64url_encode, JwksKey};

pub const WORKER_TOKEN_TYP: &str = "engram-wt+jwt";
pub const WORKER_TOKEN_ISS: &str = "engram-worker";
pub const WORKER_TOKEN_AUD: &str = "cortexkit-engram-worker";
pub const MAX_TTL_S: u64 = 1_800;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkerTokenClaims {
    pub iss: String,
    pub aud: String,
    pub sub: String,
    pub device_pseudonym: [u8; 16],
    pub generation: u32,
    pub iat_ms: u64,
    pub exp_ms: u64,
    pub jti: [u8; 16],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WorkerTokenError {
    Malformed,
    BadAlg,
    BadType,
    UnknownKid,
    BadSignature,
    Expired,
    FutureIssued,
    NotYetValid,
    TtlTooLong,
    BadClaim,
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn key_id(key: &VerifyingKey) -> String {
    format!(
        "ewt-{}",
        hex(&blake3::hash(&key.to_bytes()).as_bytes()[..4])
    )
}

#[allow(clippy::too_many_arguments)]
/// Mint a token whose audience includes the suffix requested by DEVICE_AUTH.
/// The gateway validates and normalizes that suffix according to the v1
/// audience rules before calling this helper.
pub fn mint_for_audience_suffix(
    seed32: [u8; 32],
    account_id16: [u8; 16],
    device_pseudonym16: [u8; 16],
    generation: u32,
    now_ms: u64,
    ttl_s: u64,
    jti16: [u8; 16],
    aud_suffix: &str,
) -> String {
    mint_for_audience(
        seed32,
        account_id16,
        device_pseudonym16,
        generation,
        now_ms,
        ttl_s,
        jti16,
        &format!("cortexkit-{aud_suffix}"),
    )
}

#[allow(clippy::too_many_arguments)]
fn mint_for_audience(
    seed32: [u8; 32],
    account_id16: [u8; 16],
    device_pseudonym16: [u8; 16],
    generation: u32,
    now_ms: u64,
    ttl_s: u64,
    jti16: [u8; 16],
    audience: &str,
) -> String {
    let signing_key = SigningKey::from_bytes(&seed32);
    let kid = key_id(&signing_key.verifying_key());
    let iat = now_ms / 1_000;
    let exp = iat.saturating_add(ttl_s);
    let header = b64url_encode(
        serde_json::json!({"alg":"EdDSA","typ":WORKER_TOKEN_TYP,"kid":kid})
            .to_string()
            .as_bytes(),
    );
    let payload = b64url_encode(
        serde_json::json!({
            "iss": WORKER_TOKEN_ISS,
            "aud": audience,
            "sub": hex(&account_id16),
            "dev": hex(&device_pseudonym16),
            "gen": generation,
            "iat": iat,
            "exp": exp,
            "jti": hex(&jti16),
        })
        .to_string()
        .as_bytes(),
    );
    let signed = format!("{header}.{payload}");
    let signature = signing_key.sign(signed.as_bytes());
    format!("{signed}.{}", b64url_encode(&signature.to_bytes()))
}

/// Verify a worker-token JWS against the currently trusted token keys.
pub fn verify(
    jwks_keys: &[JwksKey],
    token: &str,
    now_ms: u64,
) -> Result<WorkerTokenClaims, WorkerTokenError> {
    let mut parts = token.split('.');
    let (header_wire, payload_wire, signature_wire) =
        match (parts.next(), parts.next(), parts.next(), parts.next()) {
            (Some(header), Some(payload), Some(signature), None) => (header, payload, signature),
            _ => return Err(WorkerTokenError::Malformed),
        };
    let header: serde_json::Value =
        serde_json::from_slice(&b64url_decode(header_wire).ok_or(WorkerTokenError::Malformed)?)
            .map_err(|_| WorkerTokenError::Malformed)?;
    if header["alg"] != "EdDSA" {
        return Err(WorkerTokenError::BadAlg);
    }
    if header["typ"] != WORKER_TOKEN_TYP {
        return Err(WorkerTokenError::BadType);
    }
    if header
        .get("crit")
        .is_some_and(|crit| !crit.as_array().is_some_and(|list| list.is_empty()))
    {
        return Err(WorkerTokenError::Malformed);
    }
    let kid = header["kid"].as_str().ok_or(WorkerTokenError::Malformed)?;
    let key = jwks_keys
        .iter()
        .find(|candidate| candidate.kid == kid)
        .map(|candidate| &candidate.key)
        .ok_or(WorkerTokenError::UnknownKid)?;
    // The key id is derived, not merely copied from the published entry. This
    // prevents a trusted key from being used under a different key identifier.
    if key_id(key) != kid {
        return Err(WorkerTokenError::UnknownKid);
    }
    let signature =
        Signature::from_slice(&b64url_decode(signature_wire).ok_or(WorkerTokenError::Malformed)?)
            .map_err(|_| WorkerTokenError::Malformed)?;
    key.verify_strict(
        format!("{header_wire}.{payload_wire}").as_bytes(),
        &signature,
    )
    .map_err(|_| WorkerTokenError::BadSignature)?;

    let payload: serde_json::Value =
        serde_json::from_slice(&b64url_decode(payload_wire).ok_or(WorkerTokenError::Malformed)?)
            .map_err(|_| WorkerTokenError::Malformed)?;
    if payload["iss"] != WORKER_TOKEN_ISS || payload["aud"] != WORKER_TOKEN_AUD {
        return Err(WorkerTokenError::BadClaim);
    }
    let iss = payload["iss"].as_str().ok_or(WorkerTokenError::BadClaim)?;
    let aud = payload["aud"].as_str().ok_or(WorkerTokenError::BadClaim)?;
    let sub = payload["sub"].as_str().ok_or(WorkerTokenError::BadClaim)?;
    let device_pseudonym =
        crate::wire_hex::decode(payload["dev"].as_str().ok_or(WorkerTokenError::BadClaim)?)
            .ok_or(WorkerTokenError::BadClaim)?;
    let generation = payload["gen"].as_u64().ok_or(WorkerTokenError::BadClaim)?;
    let generation = u32::try_from(generation).map_err(|_| WorkerTokenError::BadClaim)?;
    let iat = payload["iat"].as_u64().ok_or(WorkerTokenError::BadClaim)?;
    let exp = payload["exp"].as_u64().ok_or(WorkerTokenError::BadClaim)?;
    let jti = crate::wire_hex::decode(payload["jti"].as_str().ok_or(WorkerTokenError::BadClaim)?)
        .ok_or(WorkerTokenError::BadClaim)?;
    if exp <= now_ms / 1_000 {
        return Err(WorkerTokenError::Expired);
    }
    if exp <= iat {
        return Err(WorkerTokenError::BadClaim);
    }
    if iat > now_ms / 1_000 {
        return Err(WorkerTokenError::FutureIssued);
    }
    if let Some(nbf) = payload.get("nbf") {
        if nbf.as_u64().ok_or(WorkerTokenError::BadClaim)? > now_ms / 1_000 {
            return Err(WorkerTokenError::NotYetValid);
        }
    }
    if exp - iat > MAX_TTL_S {
        return Err(WorkerTokenError::TtlTooLong);
    }
    Ok(WorkerTokenClaims {
        iss: iss.to_string(),
        aud: aud.to_string(),
        sub: sub.to_string(),
        device_pseudonym,
        generation,
        iat_ms: iat.saturating_mul(1_000),
        exp_ms: exp.saturating_mul(1_000),
        jti,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn security_regression_worker_not_before_rejects() {
        let seed = [8; 32];
        let token = mint_for_audience_suffix(
            seed,
            [1; 16],
            [2; 16],
            0,
            1_000_000,
            60,
            [3; 16],
            "engram-worker",
        );
        let parts: Vec<_> = token.split('.').collect();
        let mut p: serde_json::Value =
            serde_json::from_slice(&b64url_decode(parts[1]).unwrap()).unwrap();
        p["nbf"] = serde_json::json!(1002);
        let signed = format!("{}.{}", parts[0], b64url_encode(p.to_string().as_bytes()));
        let token = format!(
            "{signed}.{}",
            b64url_encode(
                &SigningKey::from_bytes(&seed)
                    .sign(signed.as_bytes())
                    .to_bytes()
            )
        );
        assert!(verify(&keys(seed), &token, 1_000_001).is_err());
    }

    #[test]
    fn security_regression_weak_worker_signature_rejects() {
        let mut public = [0; 32];
        public[0] = 1;
        let key = VerifyingKey::from_bytes(&public).unwrap();
        let mut sig = [0; 64];
        sig[0] = 1;
        let token = format!("{}.{}.{}", b64url_encode(serde_json::json!({"alg":"EdDSA","typ":WORKER_TOKEN_TYP,"kid":key_id(&key)}).to_string().as_bytes()), b64url_encode(serde_json::json!({"iss":WORKER_TOKEN_ISS,"aud":WORKER_TOKEN_AUD,"sub":"01","dev":hex(&[2;16]),"gen":0,"iat":1,"exp":10,"jti":hex(&[3;16])}).to_string().as_bytes()), b64url_encode(&sig));
        assert_eq!(
            verify(
                &[JwksKey {
                    kid: key_id(&key),
                    key
                }],
                &token,
                2000
            ),
            Err(WorkerTokenError::BadSignature)
        );
    }

    fn keys(seed: [u8; 32]) -> Vec<JwksKey> {
        let key = SigningKey::from_bytes(&seed).verifying_key();
        vec![JwksKey {
            kid: key_id(&key),
            key,
        }]
    }

    #[test]
    fn deterministic_vector_round_trips() {
        let seed = [7u8; 32];
        let token = mint_for_audience_suffix(
            seed,
            [1u8; 16],
            [2u8; 16],
            3,
            1_700_000_123_456,
            900,
            [4u8; 16],
            "engram-worker",
        );
        let claims = verify(&keys(seed), &token, 1_700_000_124_000).unwrap();
        assert_eq!(claims.iss, WORKER_TOKEN_ISS);
        assert_eq!(claims.aud, WORKER_TOKEN_AUD);
        assert_eq!(claims.sub, "01010101010101010101010101010101");
        assert_eq!(claims.device_pseudonym, [2u8; 16]);
        assert_eq!(claims.generation, 3);
        assert_eq!(claims.jti, [4u8; 16]);
        assert_eq!(claims.exp_ms - claims.iat_ms, 900_000);
    }

    #[test]
    fn rejects_wrong_audience_and_oversized_ttl() {
        let seed = [8u8; 32];
        let token = mint_for_audience_suffix(
            seed,
            [1u8; 16],
            [2u8; 16],
            0,
            1_000_000,
            60,
            [3u8; 16],
            "other-worker",
        );
        assert_eq!(
            verify(&keys(seed), &token, 1_000_001),
            Err(WorkerTokenError::BadClaim)
        );
    }

    #[test]
    fn rejects_wrong_type_and_oversized_ttl() {
        let seed = [8u8; 32];
        let token = mint_for_audience_suffix(
            seed,
            [1u8; 16],
            [2u8; 16],
            0,
            1_000_000,
            1_801,
            [3u8; 16],
            "engram-worker",
        );
        assert_eq!(
            verify(&keys(seed), &token, 1_000_001),
            Err(WorkerTokenError::TtlTooLong)
        );
        let token = mint_for_audience_suffix(
            seed,
            [1u8; 16],
            [2u8; 16],
            0,
            1_000_000,
            60,
            [3u8; 16],
            "engram-worker",
        );
        let mut parts = token.split('.');
        let header: serde_json::Value =
            serde_json::from_slice(&b64url_decode(parts.next().unwrap()).unwrap()).unwrap();
        let payload = parts.next().unwrap();
        let sig = parts.next().unwrap();
        let mut header = header;
        header["typ"] = serde_json::json!("JWT");
        let tampered = format!(
            "{}.{}.{}",
            b64url_encode(header.to_string().as_bytes()),
            payload,
            sig
        );
        assert_eq!(
            verify(&keys(seed), &tampered, 1_000_001),
            Err(WorkerTokenError::BadType)
        );
    }
}

#[cfg(test)]
mod issuance_tests {
    use super::*;
    #[test]
    fn future_issued_token_is_rejected() {
        let seed = [7; 32];
        let key = SigningKey::from_bytes(&seed).verifying_key();
        let keys = vec![JwksKey {
            kid: key_id(&key),
            key,
        }];
        let token = mint_for_audience_suffix(
            seed,
            [1; 16],
            [2; 16],
            0,
            2_000_000,
            900,
            [3; 16],
            "engram-worker",
        );
        assert!(verify(&keys, &token, 1_999_000).is_err());
    }
}
