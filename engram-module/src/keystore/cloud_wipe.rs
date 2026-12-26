//! What this computer has done about backup wipes that the account's signed
//! history records.
//!
//! A wipe empties the cloud for every computer of the account, but each
//! computer has to notice by itself that its own upload records describe
//! copies that are gone.

use super::roster_additions::addition;
use super::{KeystoreError, KeystoreFile, UnknownFields};
use engram_core::control::{ControlRecord, LifecycleAct, RecordBody};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::sync::atomic::Ordering;

const FIELD: &str = "cloud_wipe";

/// Both are positions in the signed history. Before a wipe's position, all
/// uploads are gone; the cloud itself says what was uploaded after it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct CloudWipeState {
    /// The newest wipe, while this computer's upload records may still
    /// describe what it removed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) pending: Option<u64>,
    /// The newest wipe that this computer's upload records take into account.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) settled: Option<u64>,
}

impl CloudWipeState {
    pub(super) fn read(fields: &BTreeMap<String, serde_json::Value>) -> Self {
        fields
            .get(FIELD)
            .and_then(|value| Self::deserialize(value).ok())
            .unwrap_or_default()
    }

    fn record(self, fields: &mut UnknownFields) {
        fields.insert(
            FIELD,
            serde_json::to_value(self).expect("fixed cloud wipe fields"),
        );
    }
}

/// The position of the newest wipe that can have removed something `device`
/// uploaded: one from after it joined.
fn newest_wipe(chain: &[ControlRecord], device: [u8; 16]) -> Option<u64> {
    for record in chain.iter().rev() {
        if matches!(record.body, RecordBody::Lifecycle(LifecycleAct::BackupWipe)) {
            return Some(record.seq);
        }
        if addition(&record.body).is_some_and(|(added, _)| added == device) {
            return None;
        }
    }
    None
}

impl super::PersistedState {
    /// The newest wipe that this computer's upload records take into account.
    pub(crate) fn settled_cloud_wipe(&self) -> Option<u64> {
        CloudWipeState::read(self.unknown.fields()).settled
    }
}

impl KeystoreFile {
    /// Note a wipe that `chain`, the account's verified history, records and
    /// this computer hasn't dealt with. Returns whether one is waiting.
    ///
    /// Builds from before this record existed may have passed a wipe without
    /// noticing it, so every wipe since this computer joined counts until it
    /// is settled, however old it is.
    pub(crate) fn observe_cloud_wipe(
        &self,
        account_id: [u8; 16],
        device: [u8; 16],
        chain: &[ControlRecord],
    ) -> Result<bool, KeystoreError> {
        let Some(wipe) = newest_wipe(chain, device) else {
            return Ok(false);
        };
        let mut waiting = false;
        self.update_state(|state| {
            if state.account_id != account_id || state.device_pseudonym != device {
                return Err(KeystoreError::Conflict(
                    "the keystore belongs to another enrollment",
                ));
            }
            let before = CloudWipeState::read(state.unknown.fields());
            let mut next = before;
            if next.settled.is_none_or(|settled| settled < wipe) {
                next.pending = Some(wipe);
            }
            waiting = next.pending.is_some();
            if next != before {
                next.record(&mut state.unknown);
            }
            Ok(next != before)
        })?;
        Ok(waiting)
    }

    /// Record that this computer's upload records take the wipe at `wipe` into
    /// account. A newer one that arrived meanwhile keeps waiting.
    pub(crate) fn settle_cloud_wipe(
        &self,
        account_id: [u8; 16],
        wipe: u64,
    ) -> Result<(), KeystoreError> {
        self.update_state(|state| {
            if state.account_id != account_id {
                return Err(KeystoreError::Conflict(
                    "the keystore is enrolled in another account",
                ));
            }
            let before = CloudWipeState::read(state.unknown.fields());
            let next = CloudWipeState {
                pending: before.pending.filter(|pending| *pending > wipe),
                settled: before.settled.max(Some(wipe)),
            };
            if next != before {
                next.record(&mut state.unknown);
            }
            Ok(next != before)
        })
    }

    /// Let the newest settled wipe wait again, because the upload records were replaced
    /// by ones from before it.
    pub(crate) fn reopen_cloud_wipe(&self, account_id: [u8; 16]) -> Result<(), KeystoreError> {
        self.update_state(|state| {
            if state.account_id != account_id {
                return Err(KeystoreError::Conflict(
                    "the keystore is enrolled in another account",
                ));
            }
            let before = CloudWipeState::read(state.unknown.fields());
            let next = CloudWipeState {
                pending: before.pending.max(before.settled),
                ..before
            };
            if next != before {
                next.record(&mut state.unknown);
            }
            Ok(next != before)
        })
    }

    /// Whether a wipe is waiting, as of the last time this process read or
    /// wrote the keystore file. A request that needs the answer has just read
    /// the file to check the enrollment, so it isn't read a second time.
    pub(crate) fn cloud_wipe_waiting(&self) -> bool {
        self.cloud_wipe_waiting.load(Ordering::Acquire)
    }

    pub(super) fn remember_cloud_wipe(&self, fields: &UnknownFields) {
        self.cloud_wipe_waiting.store(
            CloudWipeState::read(fields.fields()).pending.is_some(),
            Ordering::Release,
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use engram_core::control::{record_hash, sign_record};

    const OWN: [u8; 16] = [1; 16];
    const OTHER: [u8; 16] = [2; 16];

    fn chain(bodies: Vec<RecordBody>) -> Vec<ControlRecord> {
        let signer = ed25519_dalek::SigningKey::from_bytes(&[7; 32]);
        let mut chain: Vec<ControlRecord> = Vec::new();
        for (seq, body) in bodies.into_iter().enumerate() {
            let parent = chain.last().map_or([0; 32], record_hash);
            chain.push(sign_record(parent, seq as u64, &signer, body));
        }
        chain
    }

    fn joins(device: [u8; 16]) -> RecordBody {
        RecordBody::RosterAdd {
            new_pubkey: [3; 32],
            device_pseudonym: device,
            ts: 1,
        }
    }

    fn wipe() -> RecordBody {
        RecordBody::Lifecycle(LifecycleAct::BackupWipe)
    }

    #[test]
    fn only_a_wipe_from_after_this_computer_joined_counts() {
        let seen = |bodies| newest_wipe(&chain(bodies), OWN);
        assert_eq!(seen(vec![joins(OWN), joins(OTHER)]), None);
        assert_eq!(seen(vec![joins(OTHER), wipe(), joins(OWN)]), None);
        assert_eq!(seen(vec![joins(OWN), wipe(), joins(OTHER)]), Some(1));
        assert_eq!(seen(vec![joins(OWN), wipe(), wipe()]), Some(2));
        assert_eq!(
            seen(vec![joins(OTHER), wipe(), joins(OWN), wipe()]),
            Some(3)
        );
    }
}
