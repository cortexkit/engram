use super::{Keystore, KeystoreFile};
use engram_core::control::{record_from_bytes, ControlRecord, RecordBody, RosterState};
use std::collections::{BTreeMap, BTreeSet};

pub(super) struct RosterAdditions {
    account: [u8; 16],
    head: [u8; 32],
    added_at: BTreeMap<[u8; 16], u64>,
}

impl KeystoreFile {
    /// Keep just the active devices' signed addition times from a verified
    /// chain. Listing computers need not replay the chain or fetch it again.
    pub(crate) fn remember_roster_additions(&self, chain: &[ControlRecord], roster: &RosterState) {
        let active: BTreeSet<_> = roster.devices.values().copied().collect();
        let added_at = chain
            .iter()
            .filter_map(|record| addition(&record.body))
            .filter(|(device, _)| active.contains(device))
            .collect();
        if let Ok(mut cache) = self.roster_additions.lock() {
            *cache = Some(RosterAdditions {
                account: roster.account_id,
                head: roster.head,
                added_at,
            });
        }
    }

    pub(crate) fn roster_added_at(&self, ks: &Keystore) -> BTreeMap<[u8; 16], u64> {
        if let Some(added_at) = self.roster_additions.lock().ok().and_then(|cache| {
            let cached = cache.as_ref()?;
            (cached.account == ks.account_id && cached.head == ks.control_head)
                .then(|| cached.added_at.clone())
        }) {
            return added_at;
        }
        // The enrollment keeps its own genesis record on disk. Other
        // addition times are unknown until a chain has been checked.
        if let Some(ControlRecord {
            body:
                RecordBody::Genesis {
                    account_id,
                    device_pseudonym,
                    ts,
                    ..
                },
            ..
        }) = record_from_bytes(&ks.genesis_wire)
        {
            if account_id == ks.account_id && device_pseudonym == ks.device_pseudonym {
                return BTreeMap::from([(device_pseudonym, ts / 1000)]);
            }
        }
        BTreeMap::new()
    }
}

pub(super) fn addition(body: &RecordBody) -> Option<([u8; 16], u64)> {
    match body {
        RecordBody::Genesis {
            device_pseudonym,
            ts,
            ..
        }
        | RecordBody::RosterAdd {
            device_pseudonym,
            ts,
            ..
        }
        | RecordBody::RecoveryReset {
            device_pseudonym,
            ts,
            ..
        } => Some((*device_pseudonym, ts / 1000)),
        _ => None,
    }
}
