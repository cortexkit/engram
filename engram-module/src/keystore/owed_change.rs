//! Removals after which the backup keys still have to change, as this computer
//! last saw them in the account's signed history.
//!
//! The history itself is the memory. What it can't tell is how long the change
//! has been outstanding: the times in it come from the clocks of other
//! computers. So each removal is noted here with the moment this computer first
//! saw it.

use super::state_file::UnknownFields;
use super::{KeystoreError, KeystoreFile, PersistedState};
use serde::{Deserialize, Serialize};

const FIELD: &str = "key_change_owed";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct OwedRemoval {
    /// Digest of the signed removal.
    pub(crate) record: [u8; 32],
    /// The computer that was removed.
    pub(crate) device: [u8; 16],
    /// When this computer first saw the removal, by its own clock.
    pub(crate) since_ms: u64,
}

fn read(fields: &UnknownFields) -> Vec<OwedRemoval> {
    fields
        .fields()
        .get(FIELD)
        .and_then(|value| Vec::deserialize(value).ok())
        .unwrap_or_default()
}

impl PersistedState {
    /// The newest removal comes first.
    pub(crate) fn owed_removals(&self) -> Vec<OwedRemoval> {
        read(&self.unknown)
    }
}

impl KeystoreFile {
    /// Replace the note by `owed`, what the history says now: the digest and the
    /// computer of each removal, the newest first. One that is noted already
    /// keeps its time, unless that lies in the future because the clock was put
    /// back.
    pub(crate) fn note_owed_removals(
        &self,
        account_id: [u8; 16],
        owed: &[([u8; 32], [u8; 16])],
        now_ms: u64,
    ) -> Result<(), KeystoreError> {
        self.update_state(|state| {
            if state.account_id != account_id {
                return Err(KeystoreError::Conflict(
                    "the keystore is enrolled in another account",
                ));
            }
            let before = state.owed_removals();
            let next: Vec<_> = owed
                .iter()
                .map(|&(record, device)| {
                    let since_ms = before
                        .iter()
                        .find(|noted| noted.record == record)
                        .map_or(now_ms, |noted| noted.since_ms.min(now_ms));
                    OwedRemoval {
                        record,
                        device,
                        since_ms,
                    }
                })
                .collect();
            if next == before {
                return Ok(false);
            }
            if next.is_empty() {
                state.unknown.remove(FIELD);
            } else {
                let next = serde_json::to_value(next).expect("fixed fields");
                state.unknown.insert(FIELD, next);
            }
            Ok(true)
        })
    }
}
