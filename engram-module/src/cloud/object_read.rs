use super::*;

impl CloudTarget {
    /// GET one object's wire bytes (restore path). 404 → None so the
    /// caller distinguishes absent from transport failure.
    pub fn get_object(&self, object_id: &[u8; 16]) -> Result<Option<Vec<u8>>, CloudError> {
        self.get_object_with_restore_pin(object_id, None)
    }

    /// GET one object, optionally on behalf of a restore run. Only the restore
    /// run passes its `CloudRestorePin`; the pin id then goes out in the
    /// `x-engram-restore-pin` header, and the worker counts the body bytes as
    /// the account's `restored_bytes` product usage. Verification, session
    /// reads and publication readback call `get_object` (no pin) because they
    /// are not restores, and the account must not be metered as restoring for
    /// them.
    pub fn get_object_with_restore_pin(
        &self,
        object_id: &[u8; 16],
        pin: Option<&CloudRestorePin>,
    ) -> Result<Option<Vec<u8>>, CloudError> {
        let url = format!("{}/o/{}", self.base_url, hex(object_id));
        // Immutable reads can safely resend server failures, but a typed 503
        // remains an unavailable verdict rather than a lost reply.
        retrying_with_policy(
            "object read",
            || {
                let mut request = self.client().get(&url).bearer_auth(self.bearer()?);
                if let Some(pin) = pin {
                    pin.ensure_valid()?;
                    request = request.header("x-engram-restore-pin", hex(&pin.pin_id));
                }
                let reply = exchange(request)?;
                match reply.status {
                    200 => Ok(Some(reply.body)),
                    404 => Ok(None),
                    status => Err(CloudError::Rejected(status, reply.error_text()).into()),
                }
            },
            |error| error.http_status() != Some(503) && retryable_upload_error(error),
        )
    }
}
