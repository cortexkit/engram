//! The two on-disk shapes of `keystore.json`.
//!
//! - [`PersistedState`] is what engram writes: every non-secret field, plus
//!   fields from a newer build that this one keeps verbatim. It has no secret
//!   field, and its writer drops the three secret names even if one were ever
//!   put among the unknown fields.
//! - [`FileShape`] is what engram reads. It is the persisted state plus, in a
//!   file written before the keys moved to the vault, the three secret fields.
//!   Those are taken into a scrubbing [`KeysItem`] as the migration input, so
//!   they never reach the unknown-field catch-all.
//!
//! The runtime `Keystore` is a third shape, assembled from the persisted state
//! and the vault's keys, and is never serialized to the state file.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

use super::keys_item::KeysItem;

/// The secret field names a pre-vault keystore file holds. The state file's
/// writer never emits them.
pub(crate) const SECRET_FIELDS: [&str; 3] = ["device_seed", "pending_device_seed", "bmks"];

/// Every non-secret field of the enrollment, as `keystore.json` stores it.
/// The field attributes keep the file's JSON shape unchanged apart from the
/// secrets, so older and newer builds read the same names.
#[derive(Serialize, Deserialize, Clone)]
pub(crate) struct PersistedState {
    pub(crate) account_id: [u8; 16],
    pub(crate) keyset_id: [u8; 16],
    pub(crate) device_pseudonym: [u8; 16],
    pub(crate) wrapper_locator: [u8; 32],
    pub(crate) control_head: [u8; 32],
    pub(crate) control_seq: u64,
    #[serde(default)]
    pub(crate) account_generation: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) cloud_quota_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub(crate) cloud_account: bool,
    #[serde(default)]
    pub(crate) genesis_wire: Vec<u8>,
    #[serde(default)]
    pub(crate) wrapper_wire: Vec<u8>,
    #[serde(default)]
    pub(crate) roster_devices: Vec<([u8; 32], [u8; 16])>,
    #[serde(default)]
    pub(crate) cloud_purged: bool,
    #[serde(default)]
    pub(crate) genesis_recovery_confirmed: bool,
    /// Fields written by a newer build, preserved verbatim (see
    /// `Keystore::unknown`).
    #[serde(flatten)]
    pub(crate) unknown: UnknownFields,
}

/// Fields this build does not know. Serializing skips the secret names, so the
/// state file's writer cannot write a secret through this catch-all.
#[derive(Default, Clone)]
pub(crate) struct UnknownFields(BTreeMap<String, serde_json::Value>);

impl UnknownFields {
    /// Keep every field except the secret names.
    pub(crate) fn new(mut fields: BTreeMap<String, serde_json::Value>) -> Self {
        for name in SECRET_FIELDS {
            fields.remove(name);
        }
        Self(fields)
    }

    pub(crate) fn into_inner(self) -> BTreeMap<String, serde_json::Value> {
        self.0
    }
}

impl Serialize for UnknownFields {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_map(
            self.0
                .iter()
                .filter(|(name, _)| !SECRET_FIELDS.contains(&name.as_str())),
        )
    }
}

impl<'de> Deserialize<'de> for UnknownFields {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        BTreeMap::deserialize(deserializer).map(Self::new)
    }
}

/// `keystore.json` as read: the persisted state plus any secret fields a file
/// written before the vault migration still holds. The secrets are named
/// fields here, so serde reads them straight into these arrays and never
/// buffers them with the unknown fields.
#[derive(Deserialize)]
pub(crate) struct FileShape {
    #[serde(default)]
    device_seed: Option<[u8; 32]>,
    #[serde(default)]
    pending_device_seed: Option<[u8; 32]>,
    #[serde(default)]
    bmks: Option<Vec<(u32, [u8; 32])>>,
    #[serde(flatten)]
    state: PersistedState,
}

impl Drop for FileShape {
    fn drop(&mut self) {
        self.device_seed.zeroize();
        self.pending_device_seed.zeroize();
        if let Some(bmks) = self.bmks.as_mut() {
            for (_, bmk) in bmks.iter_mut() {
                bmk.zeroize();
            }
        }
    }
}

/// The secret fields were partly present: a seed without BMKs, BMKs without a
/// seed, or only a pending seed. No build wrote that shape.
#[derive(Debug)]
pub(crate) struct PartialSecrets;

impl FileShape {
    /// Split into the persisted state and, for an unstripped file, the keys it
    /// holds, bound to the file's own account and keyset ids.
    pub(crate) fn split(self) -> Result<(PersistedState, Option<KeysItem>), PartialSecrets> {
        let state = self.state.clone();
        let keys = match (self.device_seed, self.bmks.as_ref()) {
            (None, None) if self.pending_device_seed.is_none() => None,
            (Some(device_seed), Some(bmks)) => {
                let mut keys = KeysItem {
                    account_id: state.account_id,
                    keyset_id: state.keyset_id,
                    device_seed,
                    pending_device_seed: self.pending_device_seed,
                    bmks: bmks.clone(),
                };
                keys.sort_epochs();
                Some(keys)
            }
            _ => return Err(PartialSecrets),
        };
        // `self` is dropped here, and its Drop scrubs the copies it still holds.
        Ok((state, keys))
    }
}

/// The pre-vault file shape, with the secrets beside the state. Engram no
/// longer writes it; tests use it to stage a file from before the keys moved.
#[cfg(test)]
#[derive(Serialize)]
pub(crate) struct LegacyFile<'a> {
    #[serde(flatten)]
    pub(crate) state: &'a PersistedState,
    pub(crate) device_seed: &'a [u8; 32],
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) pending_device_seed: &'a Option<[u8; 32]>,
    pub(crate) bmks: &'a Vec<(u32, [u8; 32])>,
}
