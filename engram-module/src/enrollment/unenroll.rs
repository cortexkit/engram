use super::*;
use crate::keystore::erasure::{erasure_failure, ErasureMarker};
use engram_core::control::{record_hash, verify_chain, RecordBody};

#[derive(PartialEq, Eq)]
pub(crate) struct UnenrollPlan {
    account_id: [u8; 16],
    keyset_id: [u8; 16],
    device: Option<[u8; 16]>,
    account_stays_live: bool,
    /// Generations staged on this computer and not yet uploaded, which
    /// unenrolling deletes with the rest of the staging folder.
    staged_unpublished: u64,
}

impl UnenrollPlan {
    pub(super) fn resuming(marker: &ErasureMarker) -> Self {
        Self {
            account_id: marker.account_id,
            keyset_id: marker.keyset_id,
            device: None,
            account_stays_live: false,
            // The interrupted unenroll already cleared the store and the
            // staging folder before it wrote the erasure marker.
            staged_unpublished: 0,
        }
    }

    /// The confirmation prompt. It names the staged backups that unenrolling
    /// deletes, which are the only copy of work that has not reached the cloud.
    pub(crate) fn description(&self) -> String {
        let staged = match self.staged_unpublished {
            0 => "any staged backups".to_owned(),
            1 => "its 1 staged backup".to_owned(),
            count => format!("its {count} staged backups"),
        };
        if self.account_stays_live {
            format!("remove this computer's local engram enrollment and delete {staged} not yet uploaded; the account stays live and local session data is kept")
        } else {
            format!("erase this computer's local engram enrollment and keys and delete {staged} not yet uploaded; local session data is kept")
        }
    }

    pub(super) fn recheck(&self, approved: Option<&Self>) -> Result<(), (String, String)> {
        if approved.is_some_and(|approved| approved != self) {
            return Err(("unenroll_changed".into(), "This computer’s enrollment changed while you were confirming. Review the current request and try again.".into()));
        }
        Ok(())
    }

    pub(super) fn marker(&self) -> ErasureMarker {
        ErasureMarker {
            account_id: self.account_id,
            keyset_id: self.keyset_id,
        }
    }
}

impl EngramState {
    pub(super) fn unenroll_candidate(
        &self,
        file: &keystore::KeystoreFile,
        params: &serde_json::Value,
    ) -> Result<UnenrollPlan, (String, String)> {
        let enrollment = file
            .reporting_enrollment(false)
            .map_err(ceremony_failure)?
            .ok_or(("not_enrolled".into(), "run engram.enroll first".into()))?
            .state;
        let still_live = || {
            ("account_still_live".into(), "This computer is still enrolled, or its removal has not been verified. If another computer removed it, retry with a fresh account sign-in.".into())
        };
        if !enrollment.cloud_purged {
            // A removed device can no longer mint a worker token (the short-lived
            // device sign-in used for routine cloud calls), because the account
            // no longer lists its key. The person's account sign-in can still read
            // the history, so we verify the removal with that instead.
            let target = self
                .cloud_target_for_publish(params)?
                .filter(|target| !target.jwt.is_empty())
                .ok_or_else(still_live)?;
            let wires = target
                .get_chain_with_account_jwt(&enrollment.account_id, 0)
                .map_err(cloud_route_error)?;
            let chain = decode_verified_chain(&wires)?;
            let roster = verify_chain(&chain)
                .map_err(|error| ("chain_invalid".into(), format!("{error:?}")))?;
            if (roster.account_id, roster.keyset_id)
                != (enrollment.account_id, enrollment.keyset_id)
            {
                return Err((
                    "account_mismatch".into(),
                    "The verified history belongs to a different enrollment.".into(),
                ));
            }
            let hashes: Vec<_> = chain.iter().map(record_hash).collect();
            check_persisted_root(&hashes, enrollment.control_seq, enrollment.control_head)?;
            let device = enrollment.device_pseudonym;
            let was_enrolled = chain.iter().any(|record| match record.body {
                RecordBody::Genesis {
                    device_pseudonym, ..
                }
                | RecordBody::RosterAdd {
                    device_pseudonym, ..
                }
                | RecordBody::RecoveryReset {
                    device_pseudonym, ..
                } => device_pseudonym == device,
                _ => false,
            });
            if !was_enrolled
                || roster
                    .devices
                    .values()
                    .any(|pseudonym| *pseudonym == device)
            {
                return Err(still_live());
            }
        }
        let staged_unpublished = self
            .store
            .as_ref()
            .ok_or(("no_storage".into(), "no managed storage".into()))?
            .unpublished_count()
            .map_err(store_error)?;
        Ok(UnenrollPlan {
            account_id: enrollment.account_id,
            keyset_id: enrollment.keyset_id,
            device: Some(enrollment.device_pseudonym),
            account_stays_live: !enrollment.cloud_purged,
            staged_unpublished,
        })
    }

    pub(crate) fn unenroll_preflight(
        &self,
        params: &serde_json::Value,
    ) -> Result<UnenrollPlan, (String, String)> {
        let guard = ceremony_lock();
        let file = self
            .keystore
            .as_ref()
            .ok_or(("no_storage".into(), "no keystore home".into()))?;
        if let Some(marker) = guard.erasure_marker(file).map_err(erasure_failure)? {
            return Ok(UnenrollPlan::resuming(&marker));
        }
        self.store
            .as_ref()
            .ok_or(("no_storage".into(), "no managed storage".into()))?;
        self.unenroll_candidate(file, params)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every unenroll prompt must pass the daemon's check: at most 200
    /// printable ASCII characters, including the largest staged count.
    #[test]
    fn every_unenroll_prompt_fits_the_confirmation_limit() {
        let marker = ErasureMarker {
            account_id: [1; 16],
            keyset_id: [2; 16],
        };
        let mut plans = vec![UnenrollPlan::resuming(&marker)];
        for account_stays_live in [true, false] {
            for staged_unpublished in [0, 1, 2, u64::MAX] {
                plans.push(UnenrollPlan {
                    account_id: [1; 16],
                    keyset_id: [2; 16],
                    device: Some([3; 16]),
                    account_stays_live,
                    staged_unpublished,
                });
            }
        }
        for plan in plans {
            let prompt = plan.description();
            assert!(prompt.contains("not yet uploaded"), "{prompt}");
            crate::operator_confirm::summary(prompt.clone()).unwrap_or_else(|refusal| {
                panic!("{prompt:?} ({} chars): {refusal:?}", prompt.len())
            });
        }
    }
}
