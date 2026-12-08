use super::{exchange, hex, retry_on_upload, retrying, AttemptError, CloudError, CloudTarget};
use ed25519_dalek::{Signer, SigningKey};
use engram_core::jwt::{b64url_decode, b64url_encode};
use engram_core::wrapper_put::{signing_message, EPOCH_HEADER, SIGNATURE_HEADER};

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

    /// Upload a rotation wrapper with the enrolled device's bearer and key.
    pub(crate) fn put_rotation_wrapper(
        &self,
        account_id: &[u8; 16],
        device: &SigningKey,
        locator: &[u8; 32],
        wire: &[u8],
        epoch: u64,
    ) -> Result<(), CloudError> {
        let url = format!("{}/wrapper/{}", self.base_url, hex(locator));
        let digest = *blake3::hash(wire).as_bytes();
        retry_on_upload(
            "rotation wrapper PUT",
            |_| Ok(()),
            || {
                let token = self.bearer()?;
                let signature =
                    wrapper_signature(&token, account_id, device, locator, &digest, epoch)?;
                let reply = exchange(
                    self.client()
                        .put(&url)
                        .bearer_auth(&token)
                        .header(EPOCH_HEADER, epoch.to_string())
                        .header(SIGNATURE_HEADER, signature)
                        .body(wire.to_vec()),
                )?;
                if reply.status != 200 {
                    return Err(AttemptError::UploadReply(wrapper_refusal(
                        reply.status,
                        reply.error_text(),
                    )));
                }
                Ok(())
            },
        )
        .map(|_| ())
    }

    /// Total-loss recovery needs the account JWT. An enrolled device can
    /// instead fetch a wrapper for export using its worker token.
    pub fn get_wrapper(&self, locator: &[u8; 32]) -> Result<Option<Vec<u8>>, CloudError> {
        self.read_wrapper(locator, !self.jwt.is_empty())
    }

    pub(crate) fn get_wrapper_as_device(
        &self,
        locator: &[u8; 32],
    ) -> Result<Option<Vec<u8>>, CloudError> {
        self.read_wrapper(locator, false)
    }

    fn read_wrapper(
        &self,
        locator: &[u8; 32],
        use_account_jwt: bool,
    ) -> Result<Option<Vec<u8>>, CloudError> {
        let url = format!("{}/wrapper/{}", self.base_url, hex(locator));
        retrying("wrapper read", || {
            let bearer = if use_account_jwt {
                self.jwt.clone()
            } else {
                self.bearer()?
            };
            let reply = exchange(self.client().get(&url).bearer_auth(bearer))?;
            match reply.status {
                200 => Ok(Some(reply.body)),
                404 => Ok(None),
                status => Err(CloudError::Rejected(status, reply.error_text()).into()),
            }
        })
    }
}

fn wrapper_signature(
    token: &str,
    account_id: &[u8; 16],
    device: &SigningKey,
    locator: &[u8; 32],
    digest: &[u8; 32],
    epoch: u64,
) -> Result<String, CloudError> {
    // The Worker verifies the bearer. Here its subject must match the local
    // account whose rotation we are signing, even after a token refresh.
    let account = token
        .split('.')
        .nth(1)
        .and_then(b64url_decode)
        .and_then(|bytes| serde_json::from_slice::<serde_json::Value>(&bytes).ok())
        .and_then(|claims| engram_core::wire_hex::decode::<16>(claims["sub"].as_str()?))
        .filter(|account| account == account_id)
        .ok_or_else(|| {
            CloudError::Http("worker token does not name the rotation account".into())
        })?;
    let message = signing_message(&account, locator, digest, epoch);
    Ok(b64url_encode(&device.sign(&message).to_bytes()))
}

fn wrapper_refusal(status: u16, detail: String) -> CloudError {
    let body = serde_json::from_str::<serde_json::Value>(&detail).ok();
    let code = match (status, body.as_ref().and_then(|body| body["code"].as_str())) {
        (400, Some("wrapper_header_invalid")) => "wrapper_header_invalid",
        (403, Some("wrapper_signer_inactive")) => "wrapper_signer_inactive",
        (403, Some("wrapper_signature_invalid")) => "wrapper_signature_invalid",
        (409, Some("wrapper_epoch_mismatch")) => "wrapper_epoch_mismatch",
        (409, Some("wrapper_count_limit")) => "wrapper_count_limit",
        _ => return CloudError::Rejected(status, detail),
    };
    CloudError::WrapperRefusal {
        status,
        code,
        detail,
    }
}

#[cfg(test)]
#[path = "../../../engram-worker/tests/support/wrapper_put_vector.rs"]
mod vector;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wrapper_signed_daemon_matches_the_worker_vector() {
        let key = SigningKey::from_bytes(&vector::DEVICE_SEED);
        let device = engram_core::cloud::sync::device_pseudonym(&key.verifying_key().to_bytes());
        let token = engram_core::worker_token::mint_for_audience_suffix(
            [0x90; 32],
            vector::ACCOUNT,
            device,
            1,
            1_000_000,
            60,
            [0; 16],
            "engram-worker",
        );
        let wire = vector::body(0x95);
        let digest = blake3::hash(&wire);
        for epoch in [1, 0x0102_0304_0506_0708] {
            let signature = wrapper_signature(
                &token,
                &vector::ACCOUNT,
                &key,
                &vector::LOCATOR,
                digest.as_bytes(),
                epoch,
            )
            .unwrap();
            assert_eq!(
                signature,
                vector::signature(&token, &vector::LOCATOR, &wire, epoch)
            );
        }
        assert!(wrapper_signature(
            &token,
            &[0; 16],
            &key,
            &vector::LOCATOR,
            digest.as_bytes(),
            1
        )
        .is_err());
    }

    #[test]
    fn wrapper_signed_daemon_surfaces_only_the_expected_status_code_pairs() {
        for (status, code) in [
            (400, "wrapper_header_invalid"),
            (403, "wrapper_signer_inactive"),
            (403, "wrapper_signature_invalid"),
            (409, "wrapper_epoch_mismatch"),
            (409, "wrapper_count_limit"),
        ] {
            let body = serde_json::json!({"code": code}).to_string();
            let error = wrapper_refusal(status, body.clone());
            assert!(
                matches!(&error, CloudError::WrapperRefusal { status: actual, code: reason, .. } if *actual == status && *reason == code)
            );
            assert_eq!(crate::cloud_route_error(error).0, code);
            assert!(matches!(
                wrapper_refusal(422, body),
                CloudError::Rejected(422, _)
            ));
        }
        assert!(matches!(
            wrapper_refusal(400, "wrapper_header_invalid".into()),
            CloudError::Rejected(400, _)
        ));
    }
}
