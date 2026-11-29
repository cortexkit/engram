use super::{exchange, hex, retry_on_upload, retrying, AttemptError, CloudError, CloudTarget};

impl CloudTarget {
    /// PUT the recovery wrapper at its locator. Repeating the same bytes is
    /// idempotent, while conflicting bytes at that locator are refused. This
    /// bootstrap route uses the account JWT explicitly; `bearer()` never falls
    /// back to that credential for normal device operations.
    pub fn put_wrapper(&self, locator: &[u8; 32], wire: &[u8]) -> Result<(), CloudError> {
        let url = format!("{}/wrapper/{}", self.base_url, hex(locator));
        // Identical bytes at a bound locator are answered "exists"
        // (wrapper_routes.rs:put_wrapper), so a lost reply is resent as is.
        retry_on_upload(
            "wrapper PUT",
            |_| Ok(()),
            || {
                let mut req = self
                    .client()
                    .put(&url)
                    .bearer_auth(&self.jwt)
                    .body(wire.to_vec());
                if let Some(att) = &self.attestation {
                    req = req.header("x-engram-enable-attestation", att);
                }
                let reply = exchange(req)?;
                if reply.status != 200 {
                    return Err(AttemptError::UploadReply(CloudError::Rejected(
                        reply.status,
                        reply.error_text(),
                    )));
                }
                Ok(())
            },
        )
        .map(|_| ())
    }

    /// GET the recovery wrapper (total-loss path: JWT is the only
    /// credential that exists; the code does the real work locally).
    pub fn get_wrapper(&self, locator: &[u8; 32]) -> Result<Option<Vec<u8>>, CloudError> {
        let url = format!("{}/wrapper/{}", self.base_url, hex(locator));
        retrying("wrapper read", || {
            let reply = exchange(self.client().get(&url).bearer_auth(&self.jwt))?;
            match reply.status {
                200 => Ok(Some(reply.body)),
                404 => Ok(None),
                status => Err(CloudError::Rejected(status, reply.error_text()).into()),
            }
        })
    }
}
