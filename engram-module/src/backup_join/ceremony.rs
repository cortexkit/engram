use super::ports::{refusal, unavailable, Refusal};
use crate::{backup_app::jobs::blocking, EngramState};
use engram_core::{enrollment::EnrollmentRequest, jwt::b64url_decode};
use serde_json::{json, Value};
use std::sync::Arc;
use zeroize::{Zeroize, Zeroizing};

/// The key of the computer that sent this request to join.
pub(super) fn requesting_key(blob: &str) -> Result<[u8; 32], Refusal> {
    decode_request(blob).map(|request| request.initiator_signing_public)
}

fn decode_request(blob: &str) -> Result<EnrollmentRequest, Refusal> {
    b64url_decode(blob)
        .and_then(|bytes| EnrollmentRequest::decode(&bytes).ok())
        .ok_or_else(|| refusal("invalid_request", "Invalid enrollment request blob."))
}

pub(super) fn check_request(blob: &str, account: [u8; 16]) -> Result<(), Refusal> {
    if decode_request(blob)?.account_id != account {
        return Err(refusal(
            "account_mismatch",
            "The request belongs to another backup account.",
        ));
    }
    Ok(())
}

fn take_string(value: &mut Value, field: &str) -> Option<String> {
    value.get_mut(field).and_then(|value| match value.take() {
        Value::String(value) => Some(value),
        _ => None,
    })
}

// Operator enrollment replies and paired-computer joins carry the same blobs, and
// so does an answer to a request for changed keys.
// Scrub both after their management replies have been serialized.
pub(crate) fn scrub_reply(value: &mut Value) -> bool {
    let fields = ["challengeBlob", "approveBlob", "refreshBlob"];
    let mut found = false;
    for field in fields {
        if let Some(mut blob) = take_string(value, field) {
            found = true;
            blob.zeroize();
        }
    }
    found
}

pub(super) struct SealedAnswer {
    pub(super) challenge: Zeroizing<String>,
    pub(super) approval: Zeroizing<String>,
}

pub(super) enum ApprovalError {
    FreshChallenge,
    Retry,
    Failed(String),
}

pub(crate) fn is_permanent(code: &str) -> bool {
    // Transport, storage and vault failures say nothing about the validity of
    // the request. Retry unless the ceremony rejected the request or the keys.
    matches!(
        code,
        "invalid_request"
            | "not_enrolled"
            | "account_mismatch"
            | "challenge_invalid"
            | "challenge_rejected"
            | "intent_invalid"
            | "already_enrolled"
            | "new_key_refused"
            | "control_chain_full"
            | "enrollment_recipient_revoked"
            | "keys_out_of_date"
    )
}

#[async_trait::async_trait]
pub(super) trait Ceremony: Sync {
    async fn account(&self) -> Result<Option<[u8; 16]>, Refusal>;
    async fn challenge(&self, request_blob: &str) -> Result<String, Refusal>;
    async fn approve(&self, challenge_id: &str) -> Result<SealedAnswer, ApprovalError>;
    /// Take the computer that `approve` added off the account's list again.
    async fn undo(&self, request_blob: &str, challenge_id: &str) -> Result<(), Refusal>;
    /// Whether the account lists the computer that sent this request, as far as this
    /// computer knows.
    async fn listed(&self, request_blob: &str) -> Result<bool, Refusal>;
    /// The backup keys, sealed for the computer that asks for them.
    async fn hand_over_keys(&self, blob: &str) -> Result<Zeroizing<String>, Refusal>;
}

#[async_trait::async_trait]
impl Ceremony for Arc<EngramState> {
    async fn account(&self) -> Result<Option<[u8; 16]>, Refusal> {
        blocking(self, |state| {
            let Some(keys) = state
                .enrollment_checked()?
                .filter(|ks| ks.is_cloud_enrollment())
                // It can't let anybody in if it is off the list itself.
                .filter(|ks| !state.membership.is_removed(ks.device_pseudonym))
            else {
                return Ok(None);
            };
            keys.require_current_bmks()?;
            Ok(Some(keys.account_id))
        })
        .await
        .map_err(|_| unavailable())?
    }

    async fn challenge(&self, request_blob: &str) -> Result<String, Refusal> {
        let request = json!({"requestBlob": request_blob});
        blocking(self, move |state| {
            let mut reply = state.enroll_challenge(&request)?;
            scrub_reply(&mut reply);
            for name in ["sas", "sasDisplay"] {
                take_string(&mut reply, name).zeroize();
            }
            take_string(&mut reply, "challengeId").ok_or_else(unavailable)
        })
        .await
        .map_err(|_| unavailable())?
    }

    async fn approve(&self, challenge_id: &str) -> Result<SealedAnswer, ApprovalError> {
        let id = challenge_id.to_owned();
        blocking(self, move |state| {
            let digest =
                digest_of(&id).ok_or_else(|| ApprovalError::Failed("invalid_request".into()))?;
            let store = state.store.as_ref().ok_or(ApprovalError::Retry)?;
            let mut answer =
                match state.enroll_approve(&json!({"challengeId": id, "confirm": true})) {
                    Ok(answer) => answer,
                    Err((code, _)) => {
                        return Err(match code.as_str() {
                            "enrollment_conflict" | "enrollment_expired" => {
                                // Do not discard an intent whose signed roster addition
                                // might already have landed. The ceremony retires a
                                // displaced intent only after checking the chain.
                                match store.enrollment_intent(digest) {
                                    Ok(None) => ApprovalError::FreshChallenge,
                                    _ => ApprovalError::Retry,
                                }
                            }
                            _ if is_permanent(&code) => ApprovalError::Failed(code),
                            _ => ApprovalError::Retry,
                        });
                    }
                };
            let approval = Zeroizing::new(
                take_string(&mut answer, "approveBlob").ok_or(ApprovalError::Retry)?,
            );
            let intent = store
                .enrollment_intent(digest)
                .map_err(|_| ApprovalError::Retry)?
                .ok_or(ApprovalError::Retry)?;
            let challenge = Zeroizing::new(engram_core::jwt::b64url_encode(&intent.challenge_blob));
            Ok(SealedAnswer {
                challenge,
                approval,
            })
        })
        .await
        .map_err(|_| ApprovalError::Retry)?
    }

    async fn undo(&self, request_blob: &str, challenge_id: &str) -> Result<(), Refusal> {
        let request = decode_request(request_blob)?;
        let id = digest_of(challenge_id).ok_or_else(unavailable)?;
        blocking(self, move |state| state.undo_unanswered_add(&request, id))
            .await
            .map_err(|_| unavailable())?
    }

    async fn listed(&self, request_blob: &str) -> Result<bool, Refusal> {
        let key = requesting_key(request_blob)?;
        blocking(self, move |state| {
            let keys = state.enrollment_checked()?.ok_or_else(unavailable)?;
            Ok(keys.roster_devices.iter().any(|(listed, _)| *listed == key))
        })
        .await
        .map_err(|_| unavailable())?
    }

    async fn hand_over_keys(&self, blob: &str) -> Result<Zeroizing<String>, Refusal> {
        let blob = blob.to_owned();
        blocking(self, move |state| state.answer_key_request(&blob))
            .await
            .map_err(|_| unavailable())?
    }
}

fn digest_of(challenge_id: &str) -> Option<[u8; 32]> {
    b64url_decode(challenge_id)?.try_into().ok()
}
