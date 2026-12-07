use super::*;
use engram_core::control::{record_from_bytes, LifecycleAct, RecordBody};
use serde_json::{json, Value};

impl CloudTarget {
    /// Send the exact signed act, never signing against a newer head. Wipe
    /// and deletion callers journal these bytes so restarts reuse them.
    pub fn post_signed_lifecycle_act(
        &self,
        account_id: &[u8; 16],
        record_wire: &[u8],
    ) -> Result<Value, CloudError> {
        let record = record_from_bytes(record_wire)
            .ok_or_else(|| CloudError::Http("malformed saved lifecycle record".into()))?;
        let delete_generations = matches!(
            record.body,
            RecordBody::Lifecycle(LifecycleAct::DeleteGenerations { .. })
        );
        let body = serde_json::to_vec(&json!({"operation": "signed_act", "record": record_wire}))
            .map_err(|error| CloudError::Http(error.to_string()))?;
        // On transport loss, check whether this exact record landed before resending.
        // The Worker can also answer an exact deletion replay directly.
        let reply = fenced_write(
            "lifecycle act",
            || self.post_signed_lifecycle_once(account_id, body.clone(), delete_generations),
            || {
                control_record_landing(
                    self.get_chain_device_or_account(account_id, record.seq),
                    record_wire,
                )
            },
        )?;
        Ok(match reply {
            Fenced::Answered(reply) => reply,
            Fenced::LandedUnanswered => json!({"applied": true}),
        })
    }

    /// The edge names the device from the token; no pseudonym header is sent.
    fn post_signed_lifecycle_once(
        &self,
        account_id: &[u8; 16],
        body: Vec<u8>,
        delete_generations: bool,
    ) -> Result<Value, AttemptError> {
        let url = format!("{}/a/{}/lifecycle", self.base_url, hex(account_id));
        let reply = exchange(
            self.client()
                .post(url)
                .bearer_auth(self.bearer_or_account_jwt())
                .header("content-type", "application/json")
                .body(body),
        )?;
        if reply.status != 200 {
            // A deletion refusal can name all 256 ranks. Preserve the structured
            // conflict for this operation without raising the general log limit.
            let text = if delete_generations && reply.status == 409 && reply.body.len() <= 32 * 1024
            {
                reply.text()
            } else {
                reply.error_text()
            };
            self.maybe_discard_stale_token(reply.status, &text);
            return Err(CloudError::Rejected(reply.status, text).into());
        }
        serde_json::from_slice(&reply.body)
            .map_err(|error| CloudError::Http(format!("bad json: {error}")).into())
    }
}
