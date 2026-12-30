use engram_core::{cloud::v3::publish_wire::Source, commit::AuthenticatedManifest};
use serde::{Deserialize, Serialize};

pub(crate) use super::super::handoff_source::ReuseReadError as ReadError;
use super::super::handoff_source::{
    check_reuse_generation, verify_manifest_for_reuse, BackupIdentity,
};
use super::{Answer, EngramState, Ledger, Refusal, RunRecord};
use crate::{cloud::CloudTarget, keystore::Keystore};

/// Identifies the verified backup; unlike a restore run, this does not hold a pin.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub(crate) struct RestoreReuse {
    pub account: String,
    pub device: String,
    pub rank: u64,
    pub manifest_id: String,
    pub commit_hash: String,
    pub key_epoch: u32,
}

/// Local reservation metadata. The cloud client reads this as a `Source`,
/// so only the device and rank go over the wire.
#[derive(Deserialize, Serialize)]
pub(crate) struct SavedSource {
    #[serde(flatten)]
    pub source: Source,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub restored: Option<RestoreReuse>,
}

impl RestoreReuse {
    pub(crate) fn belongs_to(&self, ks: &Keystore) -> bool {
        ks.is_cloud_enrollment()
            && !ks.cloud_purged
            && self.account == engram_core::ulid::encode(ks.account_id)
    }

    pub(crate) fn source(&self) -> Option<Source> {
        Some(Source {
            device: engram_core::cloud::v3::session::Hex(crate::hex_to_16(&self.device)?),
            rank: self.rank,
        })
    }

    fn identity(&self) -> Result<BackupIdentity, ReadError> {
        let source = self.source().ok_or(ReadError::Damaged)?;
        Ok(BackupIdentity {
            device: source.device.0,
            rank: source.rank,
            manifest_id: crate::hex_to_16(&self.manifest_id).ok_or(ReadError::Damaged)?,
            commit_hash: crate::hex_to_32(&self.commit_hash).ok_or(ReadError::Damaged)?,
        })
    }

    pub(crate) fn check_retained(
        &self,
        target: &CloudTarget,
        ks: &Keystore,
    ) -> Result<(), ReadError> {
        check_reuse_generation(self.identity()?, target, ks)
    }

    pub(crate) fn root(
        &self,
        target: &CloudTarget,
        ks: &Keystore,
    ) -> Result<AuthenticatedManifest, ReadError> {
        verify_manifest_for_reuse(self.identity()?, self.key_epoch, target, ks)
    }
}

pub(super) fn remember_at_admission(
    state: &EngramState,
    ledger: &mut Ledger,
    run: &RunRecord,
) -> Answer<()> {
    let store = state.store.as_ref().ok_or_else(|| {
        super::refusal(
            "store_unavailable",
            "The backup history could not be opened.",
        )
    })?;
    if !store.has_published_full_backup().map_err(|error| {
        let (code, message) = crate::store_error(error);
        super::refusal(&code, &message)
    })? {
        ledger.reuse = Some(RestoreReuse {
            account: run.account.clone(),
            device: run.device.clone(),
            rank: run.rank,
            manifest_id: run.manifest_id.clone(),
            commit_hash: run.commit_hash.clone(),
            key_epoch: run.key_epoch,
        });
    } else {
        // A full publication may have landed just before a restart, without
        // completing the cleanup of its local note.
        ledger.reuse = None;
    }
    Ok(())
}

/// What the backup and account code answers with: a code and a sentence.
type Failure = (String, String);

pub(crate) fn read(state: &EngramState) -> Result<Option<RestoreReuse>, Failure> {
    if state.keystore.is_none() {
        return Ok(None);
    }
    let mut reuse = None;
    Ledger::inspect(state, |ledger| reuse = ledger.reuse).map_err(Refusal::legacy)?;
    Ok(reuse)
}

/// A local test for scheduling and health; only capture can verify the source.
pub(crate) fn awaiting_first_full(state: &EngramState) -> bool {
    awaiting_first_full_account(state).is_some()
}

pub(crate) fn awaiting_first_full_account(state: &EngramState) -> Option<[u8; 16]> {
    let note = read(state).ok().flatten()?;
    let ks = state.enrollment_checked().ok().flatten()?;
    if note.belongs_to(&ks) && !state.store.as_ref()?.has_published_full_backup().ok()? {
        Some(ks.account_id)
    } else {
        None
    }
}

/// A report about an older base must not forget a newer restore.
pub(crate) fn forget(state: &EngramState, expected: Option<&RestoreReuse>) -> Result<(), Failure> {
    forget_if(state, |note| {
        expected.is_none_or(|expected| note == expected)
    })
}

pub(crate) fn forget_other_account(
    state: &EngramState,
    account_id: [u8; 16],
) -> Result<(), Failure> {
    let account = engram_core::ulid::encode(account_id);
    forget_if(state, |note| note.account != account)
}

fn forget_if(
    state: &EngramState,
    forget: impl FnOnce(&RestoreReuse) -> bool,
) -> Result<(), Failure> {
    if state.keystore.is_none() {
        return Ok(());
    }
    Ledger::edit(state, |ledger| {
        let remove = ledger.reuse.as_ref().is_some_and(forget);
        if remove {
            ledger.reuse = None;
        }
        Ok(remove)
    })
    .map_err(Refusal::legacy)
}

#[cfg(test)]
mod tests {
    use super::*;
    use engram_core::cloud::v3::{publish_wire::decimal, session::Hex};

    #[test]
    fn a_previous_publication_reader_ignores_the_local_restore_identity() {
        #[derive(Debug, Deserialize, Eq, PartialEq, Serialize)]
        struct PreviousSource {
            device: Hex<16>,
            #[serde(with = "decimal")]
            rank: u64,
        }
        let expected = vec![PreviousSource {
            device: Hex([2; 16]),
            rank: 7,
        }];
        let note = RestoreReuse {
            account: engram_core::ulid::encode([1; 16]),
            device: crate::hex16(&[2; 16]),
            rank: 7,
            manifest_id: crate::hex16(&[3; 16]),
            commit_hash: crate::hex32(&[4; 32]),
            key_epoch: 1,
        };
        let saved = vec![SavedSource {
            source: note.source().unwrap(),
            restored: Some(note.clone()),
        }];
        let bytes = serde_json::to_vec(&saved).unwrap();
        assert_eq!(
            serde_json::from_slice::<Vec<PreviousSource>>(&bytes).unwrap(),
            expected
        );
        assert_eq!(
            serde_json::from_slice::<Vec<SavedSource>>(&bytes).unwrap()[0].restored,
            Some(note)
        );
        let old_bytes = serde_json::to_vec(&expected).unwrap();
        assert!(
            serde_json::from_slice::<Vec<SavedSource>>(&old_bytes).unwrap()[0]
                .restored
                .is_none()
        );
        assert_eq!(
            serde_json::from_slice::<Vec<Source>>(&bytes).unwrap(),
            serde_json::from_slice::<Vec<Source>>(&old_bytes).unwrap()
        );
    }
}
