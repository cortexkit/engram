use super::CloudError;
use crate::https::LocalFault;

impl CloudError {
    /// Whether the cloud gave no verdict: no reply arrived, the server failed or
    /// was too busy, it wants a newer sign-in, which the next attempt gets by
    /// itself, or this computer's clock was wrong at that time.
    ///
    /// The schedule stops making backups after three failures that somebody has to
    /// deal with. An outage passes without that, so it isn't one of them.
    pub(crate) fn is_outage(&self) -> bool {
        matches!(
            self,
            Self::Unanswered(_) | Self::NotAsked | Self::UploadTransport { .. }
        ) || matches!(self.http_status(), Some(401 | 408 | 429 | 500..=599))
            || self.is_stale_head_mint_refusal()
            || matches!(self, Self::Rejected(_, detail)
                if LocalFault::marked_in(detail) == Some(LocalFault::Clock))
    }

    /// An error that only says in words what an earlier error or refusal was, and
    /// keeps whether that was an outage.
    pub(crate) fn lost_if(outage: bool, text: String) -> Self {
        if outage {
            Self::Unanswered(text)
        } else {
            Self::Http(text)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cloud::{
        classify_publish_refusal, fenced_write_bounded, settle_by_readback, AttemptError, Landing,
    };

    #[test]
    fn only_a_missing_verdict_is_an_outage() {
        let refused = |status, body: &str| CloudError::Rejected(status, body.into());
        let publish = |status, body: &str| {
            CloudError::PublishRefusal(classify_publish_refusal(status, body.into()))
        };
        for error in [
            CloudError::Unanswered("reset".into()),
            CloudError::NotAsked,
            CloudError::UploadTransport {
                attempts: 8,
                detail: "reset".into(),
            },
            refused(401, "invalid token"),
            refused(409, r#"{"code":"device_auth_account_mismatch"}"#),
            refused(408, "timeout"),
            refused(429, "too many requests"),
            refused(500, "failed"),
            refused(503, "unavailable"),
            refused(409, &LocalFault::Clock.mark("device_auth_fence:Expired")),
            publish(401, "invalid token"),
            publish(503, "unavailable"),
        ] {
            assert!(error.is_outage(), "{error:?}");
        }
        for error in [
            // Such as a full disk while an upload keeps its progress.
            CloudError::Http("database or disk is full".into()),
            CloudError::CertificateUnverified,
            CloudError::InvalidStateReply("bad json".into()),
            CloudError::CasNotLanded,
            refused(400, "malformed"),
            refused(403, r#"{"code":"device_not_enrolled"}"#),
            refused(404, "account not found"),
            refused(409, r#"{"code":"purge_followup_pending"}"#),
            refused(409, r#"{"code":"device_auth_fence:NonceReplayed"}"#),
            publish(409, r#"{"code":"storage_ceiling_exceeded"}"#),
            publish(403, "request verification failed"),
        ] {
            assert!(!error.is_outage(), "{error:?}");
        }
    }

    #[test]
    fn a_write_and_the_look_at_its_effect_are_an_outage_only_if_neither_got_a_verdict() {
        let lost_write = |look: fn() -> Result<Landing, CloudError>| {
            let write = || Err::<(), _>(AttemptError::Transport("reset".into()));
            let error = fenced_write_bounded("a write", 1, write, look).unwrap_err();
            error.is_outage()
        };
        assert!(lost_write(|| Ok(Landing::NotLanded)));
        assert!(lost_write(|| Err(CloudError::Unanswered("reset".into()))));
        assert!(!lost_write(|| Err(CloudError::Rejected(403, "no".into()))));

        let both_failed = |write, look| {
            let failed = |status| Err::<(), _>(CloudError::Rejected(status, "failed".into()));
            settle_by_readback("a write", "a look", failed(write), failed(look), |()| false)
                .unwrap_err()
                .is_outage()
        };
        assert!(both_failed(503, 503));
        assert!(!both_failed(400, 503));
        assert!(!both_failed(503, 400));
    }
}
