//! The only two writes authorized by a backup-enable attestation alone.

use super::{exchange, hex, AttemptError, CloudError, CloudTarget};
use crate::https::LocalFault;
use reqwest::header::HeaderValue;

const ATTESTATION_HEADER: &str = "x-engram-enable-attestation";

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum WriteVerdict {
    Written,
    AlreadyExists,
    Unanswered,
    /// Unanswered because of this computer's proxy or clock.
    NotPastProxy(LocalFault),
    ExpiredOrInvalid,
    NeedsCredit,
    AccountInactive,
    TryAgain,
    RecoveryCopyMissing,
    /// The account still removes the backup that a purge deleted.
    OldBackupCleanup {
        until_ms: Option<u64>,
    },
    Internal,
    Refused,
}

pub(super) struct GenesisPayload {
    pub(super) control_head: [u8; 32],
    pub(super) body: Vec<u8>,
}

pub(super) fn genesis_payload(
    account_id: [u8; 16],
    genesis_wire: Vec<u8>,
    quota_bytes: u64,
) -> Result<GenesisPayload, CloudError> {
    use engram_core::control::{record_from_bytes, record_hash, RecordBody};
    if quota_bytes == 0 {
        return Err(CloudError::Http(
            "genesis quota_bytes must be positive".into(),
        ));
    }
    let record = record_from_bytes(&genesis_wire)
        .ok_or_else(|| CloudError::Http("genesis control record is malformed".into()))?;
    if record.seq != 0 || record.parent != [0; 32] {
        return Err(CloudError::Http(
            "genesis control record has a non-genesis sequence or parent".into(),
        ));
    }
    let device = match record.body {
        RecordBody::Genesis {
            account_id: named_account,
            device_pseudonym,
            ..
        } if named_account == account_id => device_pseudonym,
        _ => {
            return Err(CloudError::Http(
                "genesis control record names a different account".into(),
            ))
        }
    };
    let control_head = record_hash(&record);
    let body = serde_json::to_vec(&serde_json::json!({
        "operation": "genesis_create", "account_generation": 0, "quota_bytes": quota_bytes,
        "control_head": control_head, "control_record": genesis_wire, "device": device,
    }))
    .map_err(|error| CloudError::Http(error.to_string()))?;
    Ok(GenesisPayload { control_head, body })
}

impl CloudTarget {
    pub(crate) fn for_backup_setup(base: String) -> Result<Self, CloudError> {
        use std::time::Duration;
        let target = Self::new(base, String::new(), None);
        // A redirect would forward our custom header to a different URL,
        // and the attestation is only for the two exact backup routes.
        let client = super::client_builder()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(10))
            .timeout(Duration::from_secs(20))
            .build()
            .map_err(|_| CloudError::Http("could not initialize backup setup transport".into()))?;
        let _ = target.client.set(client);
        Ok(target)
    }

    pub(crate) fn put_setup_wrapper(
        &self,
        keys: &crate::keystore::Keystore,
        jwt: &str,
    ) -> WriteVerdict {
        let url = format!("{}/wrapper/{}", self.base_url, hex(&keys.wrapper_locator));
        setup_write(
            self.client()
                .put(url)
                .timeout(std::time::Duration::from_secs(6))
                .body(keys.wrapper_wire.clone()),
            jwt,
            |status, code| status == 403 && code == Some("wrapper_signature_required"),
            |_| true,
        )
    }

    pub(crate) fn post_setup_genesis(
        &self,
        keys: &crate::keystore::Keystore,
        quota_bytes: u64,
        jwt: &str,
    ) -> WriteVerdict {
        let Ok(genesis) = genesis_payload(keys.account_id, keys.genesis_wire.clone(), quota_bytes)
        else {
            return WriteVerdict::Refused;
        };
        let url = format!("{}/a/{}/lifecycle", self.base_url, hex(&keys.account_id));
        setup_write(
            self.client()
                .post(url)
                .header("content-type", "application/json")
                .body(genesis.body),
            jwt,
            |status, code| status == 409 && code == Some("genesis_exists"),
            |body| {
                serde_json::from_slice::<serde_json::Value>(body)
                    .is_ok_and(|value| value["applied"] == true)
            },
        )
    }
}

fn setup_write(
    request: reqwest::blocking::RequestBuilder,
    jwt: &str,
    exists: impl FnOnce(u16, Option<&str>) -> bool,
    is_success: impl FnOnce(&[u8]) -> bool,
) -> WriteVerdict {
    let Ok(mut attestation) = HeaderValue::from_str(jwt) else {
        return WriteVerdict::Refused;
    };
    attestation.set_sensitive(true);
    let reply = match exchange(request.header(ATTESTATION_HEADER, attestation)) {
        Ok(reply) => reply,
        Err(AttemptError::Transport(detail)) => {
            return LocalFault::marked_in(&detail)
                .map_or(WriteVerdict::Unanswered, WriteVerdict::NotPastProxy)
        }
        Err(_) => return WriteVerdict::Refused,
    };
    let refusal = CloudError::Rejected(reply.status, reply.error_text());
    if let Some(cleanup) = old_backup_cleanup(&refusal) {
        return cleanup;
    }
    let code = super::typed_refusal_code(&reply.error_text());
    classify(reply.status, code.as_deref(), exists, || {
        is_success(&reply.body)
    })
}

fn old_backup_cleanup(refusal: &CloudError) -> Option<WriteVerdict> {
    refusal
        .is_purge_followup_pending()
        .then(|| WriteVerdict::OldBackupCleanup {
            until_ms: refusal.purge_cleanup_until_ms(),
        })
}

fn classify(
    status: u16,
    code: Option<&str>,
    exists: impl FnOnce(u16, Option<&str>) -> bool,
    is_success: impl FnOnce() -> bool,
) -> WriteVerdict {
    match (status, code) {
        (200, _) if is_success() => WriteVerdict::Written,
        (200, _) => WriteVerdict::Unanswered,
        (_, Some("out_of_credit" | "credit_exhausted")) => WriteVerdict::NeedsCredit,
        (_, Some("account_deleted" | "account_not_active")) => WriteVerdict::AccountInactive,
        (_, Some("engram_enable_attestation_expired")) | (401, _) => WriteVerdict::ExpiredOrInvalid,
        (_, Some("quota_out_of_range" | "engram_enable_attestation_forbidden")) => {
            WriteVerdict::Internal
        }
        (_, Some("purge_in_progress" | "unavailable")) => WriteVerdict::TryAgain,
        (409, Some("recovery_copy_missing")) => WriteVerdict::RecoveryCopyMissing,
        (status, code) if exists(status, code) => WriteVerdict::AlreadyExists,
        (429 | 500..=599, _) => WriteVerdict::Unanswered,
        (400 | 422, _) => WriteVerdict::Internal,
        _ => WriteVerdict::Refused,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_cleanup_after_a_purge_keeps_the_time_it_ends() {
        let refused =
            |status, body: &str| old_backup_cleanup(&CloudError::Rejected(status, body.into()));
        for (body, until_ms) in [
            (
                r#"{"code":"purge_followup_pending","cleanupUntilMs":1704110700000}"#,
                Some(1_704_110_700_000),
            ),
            (r#"{"code":"purge_followup_pending"}"#, None),
        ] {
            assert_eq!(
                refused(409, body),
                Some(WriteVerdict::OldBackupCleanup { until_ms })
            );
        }
        assert_eq!(refused(409, r#"{"code":"genesis_exists"}"#), None);
    }

    #[test]
    fn backup_enable_worker_refusals_keep_their_meaning() {
        for (status, code, expected) in [
            (402, "credit_exhausted", WriteVerdict::NeedsCredit),
            (403, "account_deleted", WriteVerdict::AccountInactive),
            (
                401,
                "engram_enable_attestation_expired",
                WriteVerdict::ExpiredOrInvalid,
            ),
            (
                403,
                "engram_enable_attestation_forbidden",
                WriteVerdict::Internal,
            ),
            (400, "quota_out_of_range", WriteVerdict::Internal),
            (409, "purge_in_progress", WriteVerdict::TryAgain),
            (503, "unavailable", WriteVerdict::TryAgain),
            (
                409,
                "recovery_copy_missing",
                WriteVerdict::RecoveryCopyMissing,
            ),
        ] {
            assert_eq!(
                classify(status, Some(code), |_, _| false, || false),
                expected,
                "{code}"
            );
        }
    }

    #[test]
    fn a_first_upload_that_does_not_get_past_the_proxy_says_so() {
        use crate::https::test_proxy::{refusing_proxy, run_child, server};
        let server = server();
        let proxy = refusing_proxy("403 Forbidden");
        run_child(
            "cloud::backup_setup::tests::sends_the_first_upload",
            server.address,
            &[("HTTPS_PROXY", &proxy.proxy_url("http"))],
        );
        assert_eq!(proxy.requests().len(), 1);
    }

    #[test]
    #[ignore = "runs in a child process with a proxy"]
    fn sends_the_first_upload() {
        let base = crate::https::test_proxy::server_url();
        let target = CloudTarget::for_backup_setup(base.clone()).unwrap();
        let verdict = setup_write(target.client().put(base), "jwt", |_, _| false, |_| true);
        assert_eq!(verdict, WriteVerdict::NotPastProxy(LocalFault::Refused));
    }
}
