use super::{settle_by_readback, CloudError, CloudTarget};
use ed25519_dalek::SigningKey;
use engram_core::control::LifecycleAct;
use serde_json::Value;

const QUOTA_ABOVE_ACCOUNT_LIMIT: &str = "quota_above_account_limit";

pub(crate) fn account_limit_refusal(max_quota_bytes: u64, requested: u64) -> (String, String) {
    let gb = max_quota_bytes / 1_000_000_000;
    (
        QUOTA_ABOVE_ACCOUNT_LIMIT.into(),
        serde_json::json!({
            "message": format!("One account can store at most {gb} GB for now. Write to help@cortexkit.io if you need more."),
            "detail": {"maxQuotaBytes": max_quota_bytes, "quotaBytes": requested},
        }).to_string(),
    )
}

pub(crate) fn quota_above_account_limit(error: &CloudError) -> Option<(String, String)> {
    let CloudError::Rejected(409, body) = error else {
        return None;
    };
    let body: Value = serde_json::from_str(body).ok()?;
    if body["code"] != QUOTA_ABOVE_ACCOUNT_LIMIT {
        return None;
    }
    Some(account_limit_refusal(
        body["detail"]["maxQuotaBytes"].as_u64()?,
        body["detail"]["quotaBytes"].as_u64()?,
    ))
}

impl CloudTarget {
    pub fn current_quota(&self, account_id: &[u8; 16]) -> Result<u64, CloudError> {
        self.quota_limits(account_id).map(|(current, _)| current)
    }

    pub(crate) fn quota_limits(
        &self,
        account_id: &[u8; 16],
    ) -> Result<(u64, Option<u64>), CloudError> {
        let state = self.get_state(account_id)?;
        let current = quota_bytes(&state)
            .ok_or_else(|| CloudError::Http("state response has no quota_bytes".into()))?;
        Ok((current, state["max_quota_bytes"].as_u64()))
    }

    pub fn quota_adjust(
        &self,
        account_id: [u8; 16],
        signer: &SigningKey,
        requested: u64,
    ) -> Result<Value, CloudError> {
        // Both directions are device-signed. Lowering can stop every publish,
        // so the Worker requires a distinct act for it.
        if requested < self.current_quota(&account_id)? {
            self.write_quota(account_id, signer, requested, true)
        } else {
            self.quota_raise(account_id, signer, requested)
        }
    }

    pub fn quota_raise(
        &self,
        account_id: [u8; 16],
        signer: &SigningKey,
        requested: u64,
    ) -> Result<Value, CloudError> {
        // A routine approval permits only a raise. The Worker refuses this
        // act if another request has already raised the limit past it.
        self.write_quota(account_id, signer, requested, false)
    }

    fn write_quota(
        &self,
        account_id: [u8; 16],
        signer: &SigningKey,
        requested: u64,
        lower: bool,
    ) -> Result<Value, CloudError> {
        let act = if lower {
            LifecycleAct::QuotaLower {
                quota_bytes: requested,
            }
        } else {
            LifecycleAct::QuotaRaise {
                quota_bytes: requested,
            }
        };
        let mutation = self.post_lifecycle_act(&account_id, signer, act);
        if matches!(&mutation, Err(error) if quota_above_account_limit(error).is_some()) {
            // This refusal guarantees the record was not appended. A failed
            // state read must not turn it into an ambiguous mutation failure.
            return mutation;
        }
        settle_by_readback(
            "quota mutation",
            "/state",
            mutation,
            self.get_state(&account_id),
            |state| quota_bytes(state) == Some(requested),
        )
    }
}

fn quota_bytes(state: &Value) -> Option<u64> {
    state.get("quota_bytes").and_then(Value::as_u64)
}
