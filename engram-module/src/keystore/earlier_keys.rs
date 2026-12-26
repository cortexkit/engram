//! The vault item `earlier-keys`: the backup keys of setups that this computer
//! had before.
//!
//! Archive files that are protected by the backup account's keys open only with
//! the keys of that time. If the account is deleted, or starts again with new
//! keys, no other computer and no cloud has the old ones, so they are kept here
//! when a new setup takes their place. They open archive files and nothing else.
//! The device key of the old setup isn't kept.
//!
//! Format 1 is UTF-8 JSON with lowercase hex:
//! `{"format":1,"sets":[{"account_id":"<32 hex>","keyset_id":"<32 hex>",
//! "bmks":[[<epoch>,"<64 hex>"],...]},...]}`.

use serde::Deserialize;
use zeroize::{Zeroize, Zeroizing};

use super::keys_item::{parse_hex, push_hex, KeysItem, KeysItemError};
use super::vault::VaultSession;
use super::{crash_point, CrashPoint, KeystoreError, KeystoreFile, KEYS_ITEM_NAME};

pub(super) const ITEM: &str = "earlier-keys";

const FORMAT: u64 = 1;

/// The backup keys of one earlier setup. Scrubbed on drop.
pub(crate) struct EarlierKeys {
    pub(crate) account_id: [u8; 16],
    keyset_id: [u8; 16],
    /// Ascending by epoch, one key per epoch.
    bmks: Vec<(u32, [u8; 32])>,
}

impl Drop for EarlierKeys {
    fn drop(&mut self) {
        for (_, bmk) in &mut self.bmks {
            bmk.zeroize();
        }
    }
}

impl EarlierKeys {
    pub(crate) fn bmk(&self, epoch: u32) -> Option<&[u8; 32]> {
        self.bmks
            .iter()
            .find(|(held, _)| *held == epoch)
            .map(|(_, bmk)| bmk)
    }

    /// Add the keys of `keys` that are missing here. Returns whether there were
    /// any.
    fn add(&mut self, keys: &KeysItem) -> bool {
        let held = self.bmks.len();
        for (epoch, bmk) in &keys.bmks {
            if self.bmk(*epoch).is_none() {
                self.bmks.push((*epoch, *bmk));
            }
        }
        self.bmks.sort_by_key(|(epoch, _)| *epoch);
        self.bmks.len() > held
    }
}

fn encode(sets: &[EarlierKeys]) -> Zeroizing<Vec<u8>> {
    // The buffer is sized up front, so that growing it leaves no unscrubbed copy
    // behind: a set's ids and fixed text take at most 160 bytes, a key at most 80.
    let capacity = 32
        + sets
            .iter()
            .map(|set| 160 + 80 * set.bmks.len())
            .sum::<usize>();
    let mut out = Zeroizing::new(Vec::with_capacity(capacity));
    out.extend_from_slice(b"{\"format\":1,\"sets\":[");
    for (position, set) in sets.iter().enumerate() {
        if position > 0 {
            out.push(b',');
        }
        out.extend_from_slice(b"{\"account_id\":\"");
        push_hex(&mut out, &set.account_id);
        out.extend_from_slice(b"\",\"keyset_id\":\"");
        push_hex(&mut out, &set.keyset_id);
        out.extend_from_slice(b"\",\"bmks\":[");
        for (position, (epoch, bmk)) in set.bmks.iter().enumerate() {
            if position > 0 {
                out.push(b',');
            }
            out.push(b'[');
            out.extend_from_slice(epoch.to_string().as_bytes());
            out.extend_from_slice(b",\"");
            push_hex(&mut out, bmk);
            out.extend_from_slice(b"\"]");
        }
        out.extend_from_slice(b"]}");
    }
    out.extend_from_slice(b"]}");
    debug_assert_eq!(out.capacity(), capacity, "the encoding never reallocates");
    out
}

fn decode(bytes: &[u8]) -> Result<Vec<EarlierKeys>, KeysItemError> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Set {
        account_id: String,
        keyset_id: String,
        bmks: Vec<(u32, Zeroizing<String>)>,
    }
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Wire {
        format: u64,
        sets: Vec<Set>,
    }
    let wire: Wire = serde_json::from_slice(bytes).map_err(|_| KeysItemError::Malformed)?;
    if wire.format != FORMAT {
        return Err(KeysItemError::UnsupportedFormat);
    }
    wire.sets
        .iter()
        .map(|set| {
            let mut keys = EarlierKeys {
                account_id: parse_hex(&set.account_id)?,
                keyset_id: parse_hex(&set.keyset_id)?,
                bmks: Vec::with_capacity(set.bmks.len()),
            };
            for (epoch, bmk) in &set.bmks {
                keys.bmks.push((*epoch, parse_hex(bmk)?));
            }
            Ok(keys)
        })
        .collect()
}

fn read(session: &mut dyn VaultSession) -> Result<(Vec<EarlierKeys>, Option<u64>), KeystoreError> {
    if !session.list()?.iter().any(|item| item.name == ITEM) {
        return Ok((Vec::new(), None));
    }
    let stored = session.get(ITEM)?;
    let sets = decode(&stored.value).map_err(|error| {
        KeystoreError::KeysUnreadable(format!(
            "the earlier backup keys are unreadable ({error:?})"
        ))
    })?;
    Ok((sets, Some(stored.version)))
}

/// Keep the backup keys of `keys` before the vault's own copy is erased or
/// replaced. Repeating this changes nothing.
pub(super) fn keep(session: &mut dyn VaultSession, keys: &KeysItem) -> Result<(), KeystoreError> {
    let (mut sets, version) = read(session)?;
    let same_setup = |set: &&mut EarlierKeys| {
        (set.account_id, set.keyset_id) == (keys.account_id, keys.keyset_id)
    };
    let added = match sets.iter_mut().find(same_setup) {
        Some(set) => set.add(keys),
        None => {
            let mut set = EarlierKeys {
                account_id: keys.account_id,
                keyset_id: keys.keyset_id,
                bmks: Vec::with_capacity(keys.bmks.len()),
            };
            let added = set.add(keys);
            sets.push(set);
            added
        }
    };
    if !added {
        return Ok(());
    }
    let encoded = encode(&sets);
    session.put(ITEM, Zeroizing::new(encoded.to_vec()), version)?;
    if *session.get(ITEM)?.value != *encoded {
        return Err(KeystoreError::VaultConflict(
            "the vault returned other bytes than the earlier backup keys".into(),
        ));
    }
    crash_point(CrashPoint::EarlierKeys)
}

/// The backup keys that the vault's `keys` item holds now, with the version of
/// the item.
fn stored(session: &mut dyn VaultSession) -> Result<(KeysItem, u64), KeystoreError> {
    let stored = session.get(KEYS_ITEM_NAME)?;
    let keys = KeysItem::decode(&stored.value).map_err(|error| {
        KeystoreError::KeysUnreadable(format!("the backup keys are unreadable ({error:?})"))
    })?;
    Ok((keys, stored.version))
}

/// Keep the backup keys that the vault's `keys` item holds now. Returns the
/// version of the item that was read.
pub(super) fn keep_stored(session: &mut dyn VaultSession) -> Result<u64, KeystoreError> {
    let (keys, version) = stored(session)?;
    keep(session, &keys)?;
    Ok(version)
}

impl KeystoreFile {
    /// The keys of the setups that this computer had before.
    pub(crate) fn earlier_keys(&self) -> Result<Vec<EarlierKeys>, KeystoreError> {
        let mut session = self.custody.vault.open()?;
        Ok(read(session.as_mut())?.0)
    }

    /// Whether the backup keys that the vault holds now could be kept when a new
    /// setup takes their place. Installing one needs that. Asked before a person
    /// approves anything or the account changes, because after that the new keys
    /// would be left without a computer that can use them. A vault without such
    /// keys has nothing to keep; one that doesn't answer keeps its own error.
    pub(crate) fn check_can_keep_keys(&self) -> Result<(), KeystoreError> {
        let mut session = self.custody.vault.open()?;
        if super::listed_keys(session.as_mut())?.is_some() {
            stored(session.as_mut())?;
            read(session.as_mut())?;
        }
        Ok(())
    }

    /// The part of `check_can_keep_keys` that concerns a computer which gets back
    /// into its own account. Its backup usually has the same keys as before, and
    /// then none has to go into `earlier-keys`.
    pub(crate) fn check_keys_are_readable(&self) -> Result<(), KeystoreError> {
        let mut session = self.custody.vault.open()?;
        if super::listed_keys(session.as_mut())?.is_some() {
            stored(session.as_mut())?;
        }
        Ok(())
    }

    /// Keep the backup keys of the setup here, which is about to be set aside.
    /// If the vault lost them, there is nothing to keep.
    pub(super) fn keep_current_keys(&self) -> Result<(), KeystoreError> {
        let mut session = self.custody.vault.open()?;
        if super::listed_keys(session.as_mut())?.is_none() {
            self.custody.retry.record(Some(&KeystoreError::KeysMissing));
            // A vault that is just starting could say so by mistake.
            return if self.keys_lost() {
                Ok(())
            } else {
                Err(KeystoreError::KeysMissing)
            };
        }
        keep_stored(session.as_mut()).map(drop)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn keys(keyset: u8, epochs: &[u32]) -> KeysItem {
        KeysItem {
            account_id: [0xAA; 16],
            keyset_id: [keyset; 16],
            device_seed: [0x11; 32],
            pending_device_seed: Some([0x12; 32]),
            bmks: epochs
                .iter()
                .map(|epoch| (*epoch, [0x40 + *epoch as u8; 32]))
                .collect(),
        }
    }

    #[test]
    fn every_earlier_setup_is_kept_once_and_without_its_device_key() {
        let directory = tempfile::tempdir().unwrap();
        let file = KeystoreFile::new(directory.path());
        assert!(file.earlier_keys().unwrap().is_empty());
        let mut session = file.custody.vault.open().unwrap();
        for item in [keys(1, &[0]), keys(2, &[0, 3]), keys(1, &[0, 1])] {
            for _ in 0..2 {
                keep(session.as_mut(), &item).unwrap();
            }
        }
        let version = session.get(ITEM).unwrap().version;
        keep(session.as_mut(), &keys(1, &[1])).unwrap();
        let stored = session.get(ITEM).unwrap();
        assert_eq!(stored.version, version, "nothing new, so nothing written");
        let text = std::str::from_utf8(&stored.value).unwrap();
        assert!(!text.contains(&"11".repeat(32)) && !text.contains(&"12".repeat(32)));

        let sets = file.earlier_keys().unwrap();
        let held: Vec<_> = sets
            .iter()
            .map(|set| (set.keyset_id[0], set.bmks.clone()))
            .collect();
        let key = |epoch: u32| (epoch, [0x40 + epoch as u8; 32]);
        assert_eq!(held, [(1, vec![key(0), key(1)]), (2, vec![key(0), key(3)])]);
        assert_eq!(sets[1].bmk(3), Some(&key(3).1));
        assert_eq!(sets[1].bmk(1), None);
        assert_eq!(*encode(&sets), *stored.value);
    }

    #[test]
    fn unreadable_earlier_keys_are_never_overwritten() {
        let directory = tempfile::tempdir().unwrap();
        let file = KeystoreFile::new(directory.path());
        let mut session = file.custody.vault.open().unwrap();
        let newer = br#"{"format":2,"sets":[]}"#.to_vec();
        session
            .put(ITEM, Zeroizing::new(newer.clone()), None)
            .unwrap();
        assert!(matches!(
            keep(session.as_mut(), &keys(1, &[0])),
            Err(KeystoreError::KeysUnreadable(_))
        ));
        assert_eq!(*session.get(ITEM).unwrap().value, newer);
    }

    #[test]
    fn a_new_setup_is_refused_beforehand_only_if_it_would_have_to_keep_unreadable_keys() {
        use crate::keystore::vault::VaultError;
        let directory = tempfile::tempdir().unwrap();
        let file = KeystoreFile::new(directory.path());
        let vault = file.test_vault();
        let newer = br#"{"format":2}"#.to_vec();
        let readable = keys(1, &[0]).encode().to_vec();
        for (held, earlier, refused) in [
            (None, None, false),
            (None, Some(&newer), false),
            (Some(&readable), None, false),
            (Some(&newer), None, true),
            (Some(&readable), Some(&newer), true),
        ] {
            vault.state().items.clear();
            for (name, value) in [(KEYS_ITEM_NAME, held), (ITEM, earlier)] {
                if let Some(value) = value {
                    vault.set_item(name, 1, value.clone());
                }
            }
            let checked = file.check_can_keep_keys();
            assert_eq!(
                matches!(checked, Err(KeystoreError::KeysUnreadable(_))),
                refused,
                "{checked:?}"
            );
            assert_eq!(checked.is_err(), refused, "{checked:?}");
        }
        // A locked vault says nothing about what it holds.
        vault.state().refuse_all = Some(VaultError::Unavailable("vault_locked".into()));
        assert!(matches!(
            file.check_can_keep_keys(),
            Err(KeystoreError::KeysUnavailable(_))
        ));
    }
}
