//! Shared account authorization and object-type predicates used by row-backed
//! Worker routes. Storage decisions live in AccountRows implementations.
use crate::envelope::ObjectType;
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};

use crate::control::RosterState;
use crate::signed_req::{verify_req, ReqError, SignedReq};

/// Classify types that may consume a publication reservation.
///
/// Match the wire enum rather than a discriminant range so adding a new object
/// type remains fail-closed until its publication semantics are set.
pub fn is_publication_object_type(object_type: u8) -> bool {
    matches!(
        ObjectType::from_u8(object_type),
        Some(
            ObjectType::Chunk
                | ObjectType::Slab
                | ObjectType::Manifest
                | ObjectType::HeaderArchive
                | ObjectType::PageMap
                | ObjectType::IndexPiece
        )
    )
}

/// Classify payloads that may be members of a generation closure.
///
/// Closure membership is deliberately distinct from GC collectibility:
/// neither policy can silently widen when the other changes.
pub fn is_closure_member_type(object_type: u8) -> bool {
    matches!(
        ObjectType::from_u8(object_type),
        Some(ObjectType::Chunk | ObjectType::Slab | ObjectType::PageMap | ObjectType::IndexPiece)
    )
}

/// Worker device-token issuance receipt, persisted alongside replay evidence.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IssuedToken {
    pub jti: [u8; 16],
    pub device_pseudonym: [u8; 16],
    pub iat_ms: u64,
    pub exp_ms: u64,
}

/// Pure output of the DeviceAuth mint predicate. The Worker persists the
/// receipt and nonce in the same Durable Object transaction before returning
/// the bearer token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceAuthMint {
    pub token: String,
    pub receipt: IssuedToken,
}

/// Maximum enrolled devices whose session root attestations are retained.
pub const SESSION_ATTEST_DEVICE_CAP: usize = 256;

const RETIRED_OBJECT_TOMBSTONE_PREFIX: &[u8] = b"engram/r2-retired/v1";

/// Encode the permanent canonical-key fence installed when an expired upload
/// claim may still have an R2 PUT in flight. Replacing the payload with this
/// short value is linearizable with R2's create-if-absent upload: an earlier
/// PUT is overwritten, while a later PUT sees an occupied key and is refused.
pub fn retired_object_tombstone(delete_token: [u8; 16]) -> Vec<u8> {
    let mut body = Vec::with_capacity(RETIRED_OBJECT_TOMBSTONE_PREFIX.len() + delete_token.len());
    body.extend_from_slice(RETIRED_OBJECT_TOMBSTONE_PREFIX);
    body.extend_from_slice(&delete_token);
    body
}

/// Recognize a canonical-key retirement fence without interpreting arbitrary
/// short or malformed object bytes as a tombstone.
pub fn retired_object_tombstone_token(body: &[u8]) -> Option<[u8; 16]> {
    let token = body.strip_prefix(RETIRED_OBJECT_TOMBSTONE_PREFIX)?;
    (token.len() == 16).then(|| token.try_into().expect("tombstone token length checked"))
}

/// Server-side ceiling on a signed request's declared freshness window
/// (client proofs use a ~2-minute lifetime). Without this cap a captured
/// envelope with an attacker-chosen distant `expiry_do_ms` would stay
/// replayable until that expiry and pin its nonce in the durable nonce
/// map for the same unbounded window. A small allowance above the
/// client's 120s covers clock skew between client mint and DO receipt.
pub const MAX_ENVELOPE_WINDOW_MS: u64 = 5 * 60 * 1_000;

/// Why a request that is valid for too long is refused. The refusal of a sign-in
/// carries this text to the client, which tells from it that its clock is ahead,
/// so changing it takes that away from every installed client.
pub const EXPIRY_TOO_FAR: &str = "envelope expiry exceeds the freshness window";

/// Envelope freshness, both directions: not yet expired (DO clock) and
/// not declaring a window beyond the server ceiling.
fn check_envelope_freshness(req: &SignedReq, now_do_ms: u64) -> Result<(), GatewayError> {
    if now_do_ms >= req.expiry_do_ms {
        return Err(GatewayError::Expired);
    }
    if req.expiry_do_ms.saturating_sub(now_do_ms) > MAX_ENVELOPE_WINDOW_MS {
        return Err(GatewayError::Precondition(EXPIRY_TOO_FAR));
    }
    Ok(())
}

fn verify_write_envelope_fences(
    req: &SignedReq,
    now_do_ms: u64,
    current_generation: u32,
    nonce_seen: bool,
    purging: bool,
    reseed_frozen: bool,
    allow_when_purging: bool,
) -> Result<(), GatewayError> {
    check_envelope_freshness(req, now_do_ms)?;
    if nonce_seen {
        return Err(GatewayError::NonceReplayed);
    }
    if req.account_generation != current_generation {
        return Err(GatewayError::Req(ReqError::StaleGeneration));
    }
    if purging && !allow_when_purging {
        return Err(GatewayError::Precondition("account is being purged"));
    }
    if reseed_frozen {
        return Err(GatewayError::Precondition(
            "account writes are frozen pending post-reseed head confirmation",
        ));
    }
    Ok(())
}

/// Enforce freshness, replay, generation and reseed fences for DeviceAuth.
pub fn verify_device_auth_fences(
    req: &SignedReq,
    now_do_ms: u64,
    current_generation: u32,
    nonce_seen: bool,
    purging: bool,
    reseed_frozen: bool,
) -> Result<(), GatewayError> {
    verify_write_envelope_fences(
        req,
        now_do_ms,
        current_generation,
        nonce_seen,
        purging,
        reseed_frozen,
        true,
    )
}

/// Verify the roster-bound DeviceAuth envelope and mint its unchanged worker
/// token format. `verify_req` is the single line enforcing signature/body
/// binding, exact control-head equality, roster membership, and exact account
/// generation for both the full Gateway and the narrow Worker path.
pub fn mint_device_auth(
    req: &SignedReq,
    op_body: &[u8],
    roster: &RosterState,
    account_generation: u32,
    now_do_ms: u64,
    worker_token_seed: Option<[u8; 32]>,
) -> Result<DeviceAuthMint, GatewayError> {
    verify_req(req, op_body, roster, account_generation).map_err(GatewayError::Req)?;
    if op_body.len() < 5 {
        return Err(GatewayError::Malformed);
    }
    let suffix_len = op_body[0] as usize;
    if op_body.len() != 1 + suffix_len + 4 {
        return Err(GatewayError::Malformed);
    }
    let suffix = &op_body[1..1 + suffix_len];
    if !suffix.is_ascii() {
        return Err(GatewayError::Malformed);
    }
    let suffix = std::str::from_utf8(suffix).map_err(|_| GatewayError::Malformed)?;
    if suffix != "engram-worker" {
        return Err(GatewayError::Precondition(
            "unsupported worker token audience",
        ));
    }
    let requested_ttl_s = u32::from_le_bytes(
        op_body[1 + suffix_len..]
            .try_into()
            .map_err(|_| GatewayError::Malformed)?,
    ) as u64;
    let ttl_s = requested_ttl_s.clamp(60, crate::worker_token::MAX_TTL_S);
    let seed = worker_token_seed.ok_or(GatewayError::Precondition("token minting unavailable"))?;
    let device_pseudonym = *roster
        .devices
        .get(&req.signer_pubkey)
        .ok_or(GatewayError::Req(ReqError::UnauthorizedSigner))?;
    let mut jti = [0u8; 16];
    // Token identifiers need fresh cryptographic entropy; this minting helper
    // is intentionally nondeterministic, unlike the row decision functions.
    OsRng.fill_bytes(&mut jti);
    let token = crate::worker_token::mint_for_audience_suffix(
        seed,
        req.account_id,
        device_pseudonym,
        account_generation,
        now_do_ms,
        ttl_s,
        jti,
        suffix,
    );
    let exp_ms = (now_do_ms / 1_000)
        .saturating_add(ttl_s)
        .saturating_mul(1_000);
    Ok(DeviceAuthMint {
        token,
        receipt: IssuedToken {
            jti,
            device_pseudonym,
            iat_ms: (now_do_ms / 1_000).saturating_mul(1_000),
            exp_ms,
        },
    })
}

#[derive(Debug, PartialEq, Eq)]
pub enum GatewayError {
    Malformed,
    Req(ReqError),
    /// Nonce already seen inside its expiry window (replay).
    NonceReplayed,
    /// Envelope expiry is in the past (DO time).
    Expired,
    /// The op's precondition failed (CAS mismatch, bad chain append).
    Precondition(&'static str),
}

#[cfg(test)]
mod mint_receipt_tests {
    use super::*;
    use crate::signed_req::Operation;
    #[test]
    fn minted_receipt_expiry_matches_token_at_subsecond_clock() {
        let key = ed25519_dalek::SigningKey::from_bytes(&[1; 32]);
        let mut roster = RosterState {
            account_id: [2; 16],
            head: [3; 32],
            ..Default::default()
        };
        roster
            .devices
            .insert(key.verifying_key().to_bytes(), [4; 16]);
        let mut body = vec![13];
        body.extend_from_slice(b"engram-worker");
        body.extend_from_slice(&900u32.to_le_bytes());
        let req = crate::signed_req::sign_req(
            &key,
            roster.account_id,
            Operation::DeviceAuth,
            [0; 32],
            &body,
            [5; 16],
            [6; 24],
            2_001_000,
            roster.head,
            0,
        );
        let seed = [7; 32];
        let minted = mint_device_auth(&req, &body, &roster, 0, 2_000_999, Some(seed)).unwrap();
        let verifying = ed25519_dalek::SigningKey::from_bytes(&seed).verifying_key();
        let keys = vec![crate::jwt::JwksKey {
            kid: serde_json::from_slice::<serde_json::Value>(
                &crate::jwt::b64url_decode(minted.token.split('.').next().unwrap()).unwrap(),
            )
            .unwrap()["kid"]
                .as_str()
                .unwrap()
                .to_string(),
            key: verifying,
        }];
        let claims = crate::worker_token::verify(&keys, &minted.token, 2_000_999).unwrap();
        assert_eq!(minted.receipt.exp_ms, claims.exp_ms);
        assert_eq!(minted.receipt.iat_ms, claims.iat_ms);
    }
}
