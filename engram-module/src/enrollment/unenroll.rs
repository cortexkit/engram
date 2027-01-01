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
    /// Archive files on this computer that are protected by an account's keys.
    /// Unenrolling erases those of the account that is gone and of all earlier
    /// setups. Zero while the account lives: its other computers can open them,
    /// and the keys of earlier setups stay.
    lost_archives: u64,
}

/// A count for a question, which has little room.
pub(crate) fn count(value: u64) -> String {
    if value > 999 {
        "999+".into()
    } else {
        value.to_string()
    }
}

/// The number of archive files here that a purge or an unenroll makes
/// unreadable, for its question.
pub(crate) fn archive_files(files: u64) -> String {
    match files {
        1 => "1 archive file here".into(),
        files => format!("{} archive files here", count(files)),
    }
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
            lost_archives: 0,
        }
    }

    /// The confirmation prompt. It names what is gone afterwards: archive files
    /// that nobody can open any more, the older part of long conversations, of
    /// which only the cloud has a copy, and the staged backups that have not
    /// reached the cloud.
    pub(crate) fn description(&self) -> String {
        let staged = match self.staged_unpublished {
            0 => "any staged backups".to_owned(),
            1 => "its 1 staged backup".to_owned(),
            staged => format!("its {} staged backups", count(staged)),
        };
        if self.account_stays_live {
            format!("remove this computer's backup enrollment, after which long conversations can't be moved or archived from here; delete {staged} not yet uploaded; the account stays live")
        } else {
            let archives = match self.lost_archives {
                0 => String::new(),
                files => format!("{} can't be opened and ", archive_files(files)),
            };
            format!("erase this computer's backup enrollment and keys, after which {archives}long conversations can't be moved or archived; delete {staged} not yet uploaded")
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
            earlier_keys_too: !self.account_stays_live,
            for_new_setup: false,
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
            .ok_or((
                "not_enrolled".into(),
                crate::enrollment::NOT_ENROLLED_SENTENCE.into(),
            ))?
            .state;
        let still_live = || {
            ("account_still_live".into(), "This computer is still enrolled, or its removal has not been verified. If another computer removed it, retry with a fresh account sign-in.".into())
        };
        // No sign-in is needed for an account that isn't there any more. Without
        // an answer, the check below decides and says why it can't.
        let account_is_gone =
            enrollment.cloud_purged || self.confirm_account_is_gone().unwrap_or(false);
        if !account_is_gone {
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
        let lost_archives = if account_is_gone {
            // With the keys of all setups erased, no such file opens here.
            crate::archive::ops::files_of_account(self, None)?
        } else {
            0
        };
        Ok(UnenrollPlan {
            account_id: enrollment.account_id,
            keyset_id: enrollment.keyset_id,
            device: Some(enrollment.device_pseudonym),
            account_stays_live: !account_is_gone,
            staged_unpublished,
            lost_archives,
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

    /// Every unenroll prompt must pass the daemon's check of at most 200
    /// characters, including the largest counts.
    #[test]
    fn every_unenroll_prompt_fits_the_confirmation_limit() {
        let marker = ErasureMarker {
            account_id: [1; 16],
            keyset_id: [2; 16],
            earlier_keys_too: true,
            for_new_setup: false,
        };
        let mut plans = vec![UnenrollPlan::resuming(&marker)];
        for account_stays_live in [true, false] {
            for staged_unpublished in [0, 1, 2, u64::MAX] {
                for lost_archives in [0, 1, 2, u64::MAX] {
                    plans.push(UnenrollPlan {
                        account_id: [1; 16],
                        keyset_id: [2; 16],
                        device: Some([3; 16]),
                        account_stays_live,
                        staged_unpublished,
                        lost_archives,
                    });
                }
            }
        }
        for plan in plans {
            let prompt = plan.description();
            assert!(prompt.contains("not yet uploaded"), "{prompt}");
            assert!(
                prompt.contains("long conversations can't be moved"),
                "{prompt}"
            );
            let archives = match (plan.account_stays_live, plan.lost_archives) {
                (true, _) | (_, 0) => None,
                (_, 1) => Some("after which 1 archive file here can't be opened"),
                (_, 2) => Some("after which 2 archive files here can't be opened"),
                _ => Some("after which 999+ archive files here can't be opened"),
            };
            match archives {
                Some(archives) => assert!(prompt.contains(archives), "{prompt}"),
                None => assert!(!prompt.contains("archive file"), "{prompt}"),
            }
            crate::operator_confirm::summary(prompt.clone()).unwrap_or_else(|refusal| {
                panic!("{prompt:?} ({} chars): {refusal:?}", prompt.len())
            });
        }
    }
}
