use super::{settle_by_readback, CloudError, CloudTarget};
use ed25519_dalek::SigningKey;
use engram_core::control::LifecycleAct;
use serde_json::Value;

impl CloudTarget {
    pub fn current_quota(&self, account_id: &[u8; 16]) -> Result<u64, CloudError> {
        quota_bytes(&self.get_state(account_id)?)
            .ok_or_else(|| CloudError::Http("state response has no quota_bytes".into()))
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
