//! The two on-disk shapes of `keystore.json`.
//!
//! - [`PersistedState`] is what engram writes: every non-secret field, plus
//!   fields from a newer build that this one keeps verbatim. It has no secret
//!   field, and its writer drops the three secret names even if one were ever
//!   put among the unknown fields.
//! - [`FileShape`] is what engram reads. It is the persisted state plus, in a
//!   file written before the keys moved to the vault, the three secret fields.
//!   Serde deserializes the named secret fields directly into scrubbing types;
//!   only the remaining state fields are buffered for flattening. The secrets
//!   go into a scrubbing [`KeysItem`] as the migration input.
//!
//! The runtime `Keystore` is a third shape, assembled from the persisted state
//! and the vault's keys, and is never serialized to the state file.

use std::collections::BTreeMap;
use std::fmt;
use std::fs::File;
use std::io::{self, Read};
use std::path::Path;

use serde::de::{Error as _, SeqAccess, Visitor};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

use super::keys_item::KeysItem;
use super::KeystoreError;

#[path = "account_observations.rs"]
mod account_observations;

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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) verified_key_epoch: Option<u32>,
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

impl PersistedState {
    pub(crate) fn completed_recovery_lock(
        &self,
    ) -> Option<crate::enrollment::recovery_lock::CompletedCall> {
        use crate::enrollment::recovery_lock::{CompletedCall, OBSERVATION_FIELD};
        CompletedCall::deserialize(self.unknown.0.get(OBSERVATION_FIELD)?)
            .ok()
            .filter(|call| call.belongs_to(self))
    }

    /// The recovery copy this computer last read, unless it already knows that
    /// the account has another one now.
    pub(crate) fn cached_recovery_frame(&self) -> Option<engram_core::wrapper::WrapperFrame> {
        if self.unknown.verified_recovery_copy().is_some() {
            return self.current_recovery_frame();
        }
        engram_core::wrapper::parse_wrapper_frame(&self.wrapper_wire).ok()
    }

    pub(crate) fn current_recovery_frame(&self) -> Option<engram_core::wrapper::WrapperFrame> {
        use engram_core::control::{record_from_bytes, record_hash, RecordBody};

        let current = self.unknown.verified_recovery_copy().or_else(|| {
            // An older keystore has no separate locator witness. Only the
            // saved genesis record can prove it without replaying the chain.
            let genesis = record_from_bytes(&self.genesis_wire)?;
            if self.control_seq != 0 || record_hash(&genesis) != self.control_head {
                return None;
            }
            let RecordBody::Genesis {
                wrapper_locator, ..
            } = genesis.body
            else {
                return None;
            };
            Some(VerifiedRecoveryCopy {
                locator: wrapper_locator,
                ct_hash: None,
            })
        })?;
        if current.locator != self.wrapper_locator
            || current
                .ct_hash
                .is_some_and(|hash| blake3::hash(&self.wrapper_wire).as_bytes() != &hash)
        {
            return None;
        }
        let frame = engram_core::wrapper::parse_wrapper_frame(&self.wrapper_wire).ok()?;
        (self.verified_key_epoch.unwrap_or(0) == frame.wrapper_epoch).then_some(frame)
    }
}

/// Fields this build does not know. Serializing skips the secret names, so the
/// state file's writer cannot write a secret through this catch-all.
#[derive(Default, Clone)]
pub(crate) struct UnknownFields(BTreeMap<String, serde_json::Value>);

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct RecoveryRenewalState {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) last_matched_id: Option<[u8; 16]>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) journal: Option<RecoveryRenewalJournal>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub(crate) different_key: bool,
}

#[derive(Clone, Copy, Serialize, Deserialize)]
pub(crate) struct CompletedRecoveryCheck {
    pub(crate) at_ms: u64,
    pub(crate) local_key_id: Option<[u8; 16]>,
}

#[derive(Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct UploadLapses {
    pub(crate) generation: u64,
    pub(crate) count: u32,
    pub(crate) uploaded: Option<u64>,
    pub(crate) total: Option<u64>,
}

impl UploadLapses {
    pub(crate) fn notice(self) -> Option<String> {
        if self.count < 2 {
            return None;
        }
        let progress = match (self.uploaded, self.total) {
            (Some(uploaded), Some(total)) => format!(
                "The last upload sent {uploaded} of {total} pieces before it had to start over."
            ),
            (Some(0), None) => {
                "The last upload had to start over before any pieces were sent.".into()
            }
            (Some(1), None) => "The last upload sent 1 piece before it had to start over.".into(),
            (Some(uploaded), None) => {
                format!("The last upload sent {uploaded} pieces before it had to start over.")
            }
            (None, _) => "How far the last upload got is unknown.".into(),
        };
        Some(format!(
            "Keep this computer on and online longer, until the backup finishes. {progress}"
        ))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct RecoveryRenewalJournal {
    pub(crate) derivation_seed: [u8; 32],
    pub(crate) recovery_key_id: [u8; 16],
}

/// The copy named by the last verified roster. The cached copy can lag when
/// the control chain was readable but the copy download failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct VerifiedRecoveryCopy {
    pub(crate) locator: [u8; 32],
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) ct_hash: Option<[u8; 32]>,
}

impl VerifiedRecoveryCopy {
    pub(super) fn read(fields: &BTreeMap<String, serde_json::Value>) -> Option<Self> {
        Self::deserialize(fields.get("verified_recovery_copy")?).ok()
    }
}

/// What this computer last learned about moving a format-1 account's
/// recovery copy to the vault's recovery key. It holds device pseudonyms,
/// never computer names, which stay sealed on disk.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct RecoveryMoveState {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) gate: Option<RecoveryMoveGate>,
    /// The person declined the computer's check for the move. The move is
    /// no longer offered, but `engram.recovery_move` can still run it.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub(crate) declined: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum RecoveryMoveGate {
    /// Every active computer reads RecoveryRenew and this vault has a
    /// recovery key.
    Ready,
    /// These computers have not reported a reader that knows RecoveryRenew.
    Waiting(Vec<[u8; 16]>),
}

impl RecoveryMoveState {
    pub(super) fn read(fields: &BTreeMap<String, serde_json::Value>) -> Self {
        fields
            .get("recovery_move")
            .and_then(|value| Self::deserialize(value).ok())
            .unwrap_or_default()
    }
}

impl RecoveryRenewalState {
    pub(crate) fn matched(id: [u8; 16]) -> Self {
        Self {
            last_matched_id: Some(id),
            ..Self::default()
        }
    }

    pub(super) fn read(fields: &BTreeMap<String, serde_json::Value>) -> Self {
        fields
            .get("recovery_renewal")
            .and_then(|value| Self::deserialize(value).ok())
            .unwrap_or_default()
    }

    pub(crate) fn record(self, fields: &mut BTreeMap<String, serde_json::Value>) {
        fields.insert(
            "recovery_renewal".into(),
            serde_json::to_value(self).expect("fixed recovery journal fields"),
        );
    }
}

impl UnknownFields {
    /// Remove a field if it still has this value. Returns whether it had.
    pub(super) fn remove_if(&mut self, name: &str, value: &serde_json::Value) -> bool {
        self.0.get(name) == Some(value) && self.0.remove(name).is_some()
    }

    pub(super) fn remove(&mut self, name: &str) {
        self.0.remove(name);
    }

    pub(super) fn verified_recovery_copy(&self) -> Option<VerifiedRecoveryCopy> {
        VerifiedRecoveryCopy::read(&self.0)
    }

    pub(crate) fn record_verified_recovery_copy(&mut self, copy: VerifiedRecoveryCopy) {
        self.0.insert(
            "verified_recovery_copy".into(),
            serde_json::to_value(copy).expect("fixed recovery copy fields"),
        );
    }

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

    pub(super) fn fields(&self) -> &BTreeMap<String, serde_json::Value> {
        &self.0
    }

    pub(super) fn insert(&mut self, name: &str, value: serde_json::Value) {
        self.0.insert(name.into(), value);
    }

    pub(crate) fn missing_recovery_key(&self) -> bool {
        self.0
            .get("recovery_key_missing")
            .and_then(serde_json::Value::as_bool)
            == Some(true)
    }

    pub(super) fn record_missing_recovery_key(&mut self, missing: bool) {
        if missing {
            self.0.insert("recovery_key_missing".into(), true.into());
        } else {
            self.0.remove("recovery_key_missing");
        }
    }

    pub(crate) fn recovery_renewal(&self) -> RecoveryRenewalState {
        RecoveryRenewalState::read(&self.0)
    }

    pub(crate) fn record_recovery_renewal(&mut self, recovery: RecoveryRenewalState) {
        recovery.record(&mut self.0);
    }

    pub(crate) fn completed_recovery_check(&self) -> Option<CompletedRecoveryCheck> {
        CompletedRecoveryCheck::deserialize(self.0.get("completed_recovery_check")?).ok()
    }

    pub(super) fn record_completed_recovery_check(&mut self, check: CompletedRecoveryCheck) {
        self.0.insert(
            "completed_recovery_check".into(),
            serde_json::to_value(check).expect("fixed recovery check fields"),
        );
    }

    pub(crate) fn upload_lapses(&self) -> UploadLapses {
        self.0
            .get("upload_lapses")
            .and_then(|value| UploadLapses::deserialize(value).ok())
            .unwrap_or_default()
    }

    pub(super) fn record_upload_lapses(&mut self, lapses: UploadLapses) {
        if lapses.count == 0 {
            self.remove("upload_lapses");
        } else {
            self.0.insert(
                "upload_lapses".into(),
                serde_json::to_value(lapses).expect("fixed upload lapse fields"),
            );
        }
    }

    pub(crate) fn recovery_move(&self) -> RecoveryMoveState {
        RecoveryMoveState::read(&self.0)
    }

    pub(crate) fn record_recovery_move(&mut self, recovery_move: &RecoveryMoveState) {
        if *recovery_move == RecoveryMoveState::default() {
            self.0.remove("recovery_move");
        } else {
            self.0.insert(
                "recovery_move".into(),
                serde_json::to_value(recovery_move).expect("fixed recovery move fields"),
            );
        }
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
/// written before the vault migration still holds. Each decoded key owns its
/// scrubber so it gets wiped even if a later field fails to deserialize.
#[derive(Deserialize)]
pub(crate) struct FileShape {
    #[serde(default)]
    device_seed: Option<SecretKey>,
    #[serde(default)]
    pending_device_seed: Option<SecretKey>,
    // Growing or sorting this Vec moves epochs and pointers, not key bytes.
    #[serde(default)]
    bmks: Option<Vec<(u32, SecretKey)>>,
    #[serde(flatten)]
    state: PersistedState,
}

struct SecretKey(Box<Zeroizing<[u8; 32]>>);

impl SecretKey {
    fn copy_bytes(&self) -> [u8; 32] {
        **self.0
    }
}

impl<'de> Deserialize<'de> for SecretKey {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct KeyVisitor;

        impl<'de> Visitor<'de> for KeyVisitor {
            type Value = SecretKey;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("an array of 32 bytes")
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<SecretKey, A::Error> {
                // Guard even a partial key if a byte is missing or malformed.
                let mut bytes = Box::new(Zeroizing::new([0; 32]));
                for (index, byte) in bytes.iter_mut().enumerate() {
                    *byte = seq
                        .next_element()?
                        .ok_or_else(|| A::Error::invalid_length(index, &self))?;
                }
                Ok(SecretKey(bytes))
            }
        }

        deserializer.deserialize_tuple(32, KeyVisitor)
    }
}

/// The secret fields were partly present: a seed without BMKs, BMKs without a
/// seed, or only a pending seed. No build wrote that shape.
#[derive(Debug)]
pub(crate) struct PartialSecrets;

impl FileShape {
    pub(crate) fn read(path: &Path) -> Result<Self, KeystoreError> {
        let file = File::open(path)?;
        // Atomic replacement leaves the opened handle's length unchanged. A
        // writer modifying that same file in place may exceed this margin;
        // refuse rather than grow a buffer that already holds plaintext.
        const GROWTH_MARGIN: usize = 1024;
        let capacity = usize::try_from(file.metadata()?.len())
            .ok()
            .and_then(|len| len.checked_add(GROWTH_MARGIN + 1))
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "keystore file too large"))?;
        let mut body = Zeroizing::new(Vec::new());
        body.try_reserve_exact(capacity).map_err(io::Error::other)?;
        body.resize(capacity, 0);
        let len = read_bounded(file, &mut body)?;
        parse_and_scrub(&mut body[..len]).map_err(|_| KeystoreError::Malformed)
    }

    /// Split into the persisted state and, for an unstripped file, the keys it
    /// holds, bound to the file's own account and keyset ids.
    pub(crate) fn split(self) -> Result<(PersistedState, Option<KeysItem>), PartialSecrets> {
        let Self {
            device_seed,
            pending_device_seed,
            bmks,
            state,
        } = self;
        let keys = match (device_seed, bmks) {
            (None, None) if pending_device_seed.is_none() => None,
            (Some(device_seed), Some(mut bmks)) => {
                bmks.sort_by_key(|(epoch, _)| *epoch);
                let ordered = Vec::with_capacity(bmks.len());
                let mut keys = KeysItem {
                    account_id: state.account_id,
                    keyset_id: state.keyset_id,
                    device_seed: device_seed.copy_bytes(),
                    pending_device_seed: pending_device_seed.as_ref().map(SecretKey::copy_bytes),
                    bmks: ordered,
                };
                for (epoch, bmk) in bmks {
                    keys.bmks.push((epoch, bmk.copy_bytes()));
                }
                Some(keys)
            }
            _ => return Err(PartialSecrets),
        };
        Ok((state, keys))
    }
}

/// Read only into the given buffer. Its last byte is reserved to detect growth
/// beyond the limit without allocating another plaintext buffer.
fn read_bounded(mut reader: impl Read, mut buf: &mut [u8]) -> io::Result<usize> {
    let capacity = buf.len();
    while !buf.is_empty() {
        match reader.read(buf) {
            Ok(0) => return Ok(capacity - buf.len()),
            Ok(read) => buf = &mut buf[read..],
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidData,
        "keystore file grew while being read",
    ))
}

fn parse_and_scrub(bytes: &mut [u8]) -> serde_json::Result<FileShape> {
    let result = serde_json::from_slice(bytes);
    bytes.zeroize();
    result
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

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    // Insert legacy fields in front of the state so a later state-field error
    // can happen after a key has been fully decoded.
    fn body(legacy_fields: &str) -> Vec<u8> {
        let state = json!({
            "account_id": vec![1; 16],
            "keyset_id": vec![2; 16],
            "device_pseudonym": vec![3; 16],
            "wrapper_locator": vec![4; 32],
            "control_head": vec![5; 32],
            "control_seq": 7,
            "future_field": {"epoch": 9},
        });
        format!("{{{legacy_fields}{}", &state.to_string()[1..]).into_bytes()
    }

    #[test]
    fn parsing_scrubs_the_raw_buffer_before_returning() {
        let seed = json!(vec![41; 32]);
        for (fields, valid) in [
            (format!("\"device_seed\":{seed},\"bmks\":[],"), true),
            (
                format!("\"device_seed\":{seed},\"control_seq\":null,"),
                false,
            ),
        ] {
            let mut bytes = body(&fields);
            let parsed = parse_and_scrub(&mut bytes);
            assert_eq!(parsed.is_ok(), valid);
            assert!(bytes.iter().all(|&byte| byte == 0), "plaintext remains");
        }
    }

    #[test]
    fn legacy_read_preserves_keys_and_epoch_order() {
        let seed = json!(vec![41; 32]);
        let pending = json!(vec![42; 32]);
        let bmks = json!([(8, [43u8; 32]), (2, [44; 32]), (8, [45; 32])]);
        let mut bytes = body(&format!(
            r#""device_seed":{seed},"pending_device_\u0073eed":{pending},"bmks":{bmks},"future_field":0,"#
        ));
        let (state, keys) = parse_and_scrub(&mut bytes).unwrap().split().unwrap();
        let keys = keys.unwrap();
        assert_eq!(keys.account_id, [1; 16]);
        assert_eq!(keys.keyset_id, [2; 16]);
        assert_eq!(keys.device_seed, [41; 32]);
        assert_eq!(keys.pending_device_seed, Some([42; 32]));
        assert_eq!(keys.bmks, vec![(2, [44; 32]), (8, [43; 32]), (8, [45; 32])]);
        assert_eq!(state.control_seq, 7);
        assert_eq!(
            state.unknown.into_inner(),
            BTreeMap::from([("future_field".to_owned(), json!({"epoch": 9}))])
        );
    }

    #[test]
    fn legacy_read_retains_null_duplicate_and_partial_secret_handling() {
        let mut bytes = body(r#""device_seed":null,"pending_device_seed":null,"bmks":null,"#);
        assert!(parse_and_scrub(&mut bytes)
            .unwrap()
            .split()
            .unwrap()
            .1
            .is_none());

        let mut bytes = body(r#""bmks":[],"#);
        assert!(matches!(
            parse_and_scrub(&mut bytes).unwrap().split(),
            Err(PartialSecrets)
        ));

        for fields in [
            r#""device_seed":null,"device_seed":null,"#,
            r#""bmks":null,"bmks":null,"#,
            r#""device_seed":[1,2],"#,
            r#""bmks":[[0,[1,2]]],"#,
        ] {
            assert!(parse_and_scrub(&mut body(fields)).is_err(), "{fields}");
        }
    }

    #[test]
    fn bounded_reader_reserves_a_byte_to_detect_growth() {
        let mut buf = Zeroizing::new([0; 4]);
        assert_eq!(read_bounded(&b"123"[..], &mut buf[..]).unwrap(), 3);
        assert_eq!(
            read_bounded(&b"12345"[..], &mut buf[..])
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidData
        );
    }
}
