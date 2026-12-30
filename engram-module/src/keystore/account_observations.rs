use super::{KeystoreError, PersistedState, UnknownFields};
use crate::keystore::{Keystore, KeystoreFile};
use engram_core::control::{self, ControlRecord, RecordBody};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

const FIELD: &str = "connected_devices";

#[cfg(test)]
#[path = "account_observations_tests.rs"]
mod tests;

#[derive(Default, Deserialize, Serialize)]
struct Observations {
    owner: [u8; 16],
    devices: BTreeMap<String, Observation>,
}

#[derive(Default, Deserialize, Serialize)]
struct Observation {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    first: Option<[u8; 32]>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    receipt: Option<Receipt>,
}

#[derive(Deserialize, Serialize)]
struct Receipt {
    digest: [u8; 32],
    parent: [u8; 32],
    ts: u64,
    #[serde(default)]
    landed: bool,
}

impl Observations {
    fn read(fields: &UnknownFields, owner: [u8; 16]) -> Self {
        fields
            .fields()
            .get(FIELD)
            .and_then(|value| Self::deserialize(value).ok())
            .filter(|saved| saved.owner == owner)
            .unwrap_or_else(|| Self {
                owner,
                devices: BTreeMap::new(),
            })
    }

    fn save(self, fields: &mut UnknownFields) {
        fields.insert(
            FIELD,
            serde_json::to_value(self).expect("fixed observation fields"),
        );
    }
}

impl PersistedState {
    /// An attempt based on the verified head cannot be in the history yet.
    /// Attempts with an older parent should already be confirmed or cleared.
    pub(crate) fn account_attempts_checked_at_head(&self) -> bool {
        Observations::read(&self.unknown, self.device_pseudonym)
            .devices
            .values()
            .filter_map(|row| row.receipt.as_ref())
            .all(|receipt| receipt.landed || receipt.parent == self.control_head)
    }

    pub(crate) fn has_unchecked_account_removal(&self) -> bool {
        Observations::read(&self.unknown, self.device_pseudonym)
            .devices
            .values()
            .any(|row| row.receipt.as_ref().is_some_and(|receipt| !receipt.landed))
    }

    pub(crate) fn first_account_registrations(&self) -> BTreeMap<[u8; 16], [u8; 32]> {
        Observations::read(&self.unknown, self.device_pseudonym)
            .devices
            .into_iter()
            .filter_map(|(id, row)| Some((crate::hex_to_16(&id)?, row.first?)))
            .collect()
    }

    pub(crate) fn account_removal_ts(&self, device: [u8; 16], parent: [u8; 32]) -> Option<u64> {
        let observations = Observations::read(&self.unknown, self.device_pseudonym);
        let receipt = observations
            .devices
            .get(&crate::hex16(&device))?
            .receipt
            .as_ref()?;
        (!receipt.landed && receipt.parent == parent).then_some(receipt.ts)
    }

    pub(crate) fn own_account_removals(&self) -> BTreeMap<[u8; 16], [u8; 32]> {
        Observations::read(&self.unknown, self.device_pseudonym)
            .devices
            .into_iter()
            .filter_map(|(id, row)| {
                let receipt = row.receipt.filter(|receipt| receipt.landed)?;
                Some((crate::hex_to_16(&id)?, receipt.digest))
            })
            .collect()
    }
}

impl KeystoreFile {
    pub(crate) fn remember_account_registrations(
        &self,
        ks: &Keystore,
        seen: BTreeMap<[u8; 16], [u8; 32]>,
    ) -> Result<(), KeystoreError> {
        self.update_state(|state| {
            same_enrollment(state, ks)?;
            let mut rows = Observations::read(&state.unknown, state.device_pseudonym);
            let mut changed = false;
            for (device, registration) in seen {
                if device != state.device_pseudonym
                    && state.roster_devices.iter().any(|(_, id)| *id == device)
                {
                    let row = rows.devices.entry(crate::hex16(&device)).or_default();
                    if row.first.is_none() {
                        row.first = Some(registration);
                        changed = true;
                    }
                }
            }
            if changed {
                rows.save(&mut state.unknown);
            }
            Ok(changed)
        })
    }

    pub(crate) fn remember_account_attempt(
        &self,
        ks: &Keystore,
        device: [u8; 16],
        parent: [u8; 32],
        ts: u64,
        wire: &[u8],
    ) -> Result<(), KeystoreError> {
        self.update_state(|state| {
            same_enrollment(state, ks)?;
            if state.control_head != parent {
                return Err(KeystoreError::Conflict(
                    "the backup changed while checking the account",
                ));
            }
            let mut rows = Observations::read(&state.unknown, state.device_pseudonym);
            let row = rows.devices.entry(crate::hex16(&device)).or_default();
            let digest = *blake3::hash(wire).as_bytes();
            if let Some(receipt) = &row.receipt {
                if receipt.digest == digest {
                    return Ok(false);
                }
                if receipt.landed || receipt.parent == parent {
                    return Err(KeystoreError::Conflict(
                        "the earlier removal is still being checked",
                    ));
                }
            }
            row.receipt = Some(Receipt {
                digest,
                parent,
                ts,
                landed: false,
            });
            rows.save(&mut state.unknown);
            Ok(true)
        })
    }

    pub(crate) fn confirm_account_attempts(
        &self,
        account: [u8; 16],
        chain: &[ControlRecord],
    ) -> Result<(), KeystoreError> {
        self.update_state(|state| {
            if state.account_id != account {
                return Err(KeystoreError::Conflict(
                    "the keystore is enrolled in another account",
                ));
            }
            let mut rows = Observations::read(&state.unknown, state.device_pseudonym);
            if !rows
                .devices
                .values()
                .any(|row| row.receipt.as_ref().is_some_and(|receipt| !receipt.landed))
            {
                return Ok(false);
            }
            let committed: BTreeSet<_> = chain
                .iter()
                .filter(|record| matches!(record.body, RecordBody::RosterRevoke { .. }))
                .map(|record| *blake3::hash(&control::record_to_bytes(record)).as_bytes())
                .collect();
            let passed: BTreeSet<_> = chain
                .iter()
                .take(chain.len().saturating_sub(1))
                .map(control::record_hash)
                .collect();
            let mut changed = false;
            for row in rows.devices.values_mut() {
                let Some(receipt) = row.receipt.as_mut().filter(|receipt| !receipt.landed) else {
                    continue;
                };
                if committed.contains(&receipt.digest) {
                    receipt.landed = true;
                    changed = true;
                } else if passed.contains(&receipt.parent) {
                    // This parent already has a different successor. The old
                    // send can no longer land, even if it is still in flight.
                    row.receipt = None;
                    changed = true;
                }
            }
            if changed {
                rows.save(&mut state.unknown);
            }
            Ok(changed)
        })
    }
}

fn same_enrollment(state: &PersistedState, ks: &Keystore) -> Result<(), KeystoreError> {
    if (state.account_id, state.keyset_id, state.device_pseudonym)
        != (ks.account_id, ks.keyset_id, ks.device_pseudonym)
    {
        return Err(KeystoreError::Conflict(
            "the backup changed while checking the account",
        ));
    }
    Ok(())
}
