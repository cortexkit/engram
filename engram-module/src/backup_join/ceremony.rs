use super::ports::{refusal, unavailable, Refusal};
use crate::{backup_app::jobs::blocking, EngramState};
use engram_core::{enrollment::EnrollmentRequest, jwt::b64url_decode};
use serde_json::{json, Value};
use std::sync::Arc;
use zeroize::{Zeroize, Zeroizing};

pub(super) fn check_request(blob: &str, account: [u8; 16]) -> Result<(), Refusal> {
    let malformed = || refusal("invalid_request", "Invalid enrollment request blob.");
    let decoded = b64url_decode(blob).ok_or_else(malformed)?;
    let request = EnrollmentRequest::decode(&decoded).map_err(|_| malformed())?;
    if request.account_id != account {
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

pub(crate) fn scrub_reply(value: &mut Value) -> bool {
    let fields = ["challengeBlob", "approveBlob"];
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

#[async_trait::async_trait]
pub(super) trait Ceremony: Sync {
    async fn account(&self) -> Result<Option<[u8; 16]>, Refusal>;
    async fn challenge(&self, request_blob: &str) -> Result<String, Refusal>;
    async fn approve(&self, challenge_id: &str) -> Result<SealedAnswer, ApprovalError>;
}

#[async_trait::async_trait]
impl Ceremony for Arc<EngramState> {
    async fn account(&self) -> Result<Option<[u8; 16]>, Refusal> {
        blocking(self, |state| {
            state.enrollment_checked().map(|ks| {
                ks.filter(|ks| ks.cloud_account || ks.cloud_quota_bytes.is_some())
                    .map(|ks| ks.account_id)
            })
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
            let digest: [u8; 32] = b64url_decode(&id)
                .and_then(|bytes| bytes.try_into().ok())
                .ok_or_else(|| ApprovalError::Failed("invalid_request".into()))?;
            let store = state.store.as_ref().ok_or(ApprovalError::Retry)?;
            let mut answer =
                match state.enroll_approve(&json!({"challengeId": id, "confirm": true})) {
                    Ok(answer) => answer,
                    Err((code, _)) => {
                        return Err(match code.as_str() {
                            "displaced" | "enrollment_conflict" | "enrollment_expired" => {
                                // Do not discard an intent whose signed roster addition
                                // might already have landed. The ceremony retires a
                                // displaced intent only after checking the chain.
                                match store.enrollment_intent(digest) {
                                    Ok(None) => ApprovalError::FreshChallenge,
                                    _ => ApprovalError::Retry,
                                }
                            }
                            "cloud_unreachable" | "unavailable" => ApprovalError::Retry,
                            _ => ApprovalError::Failed(code),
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
}
