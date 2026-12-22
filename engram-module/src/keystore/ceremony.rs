//! Vault custody for secrets that outlive a ceremony call but are not yet
//! operational keys. No secret in this item is used from a cache or a file.

use super::{KeystoreError, KeystoreFile, VaultSession};
use std::collections::BTreeMap;
use std::sync::{Mutex, MutexGuard};
use zeroize::Zeroizing;

pub(crate) const ITEM: &str = "engram.ceremony";
const FORMAT: &[u8] = b"ENGCER\x01";

static LOCK: Mutex<()> = Mutex::new(());

pub(crate) struct CeremonyGuard(MutexGuard<'static, ()>);

pub(crate) fn try_lock() -> Option<CeremonyGuard> {
    match LOCK.try_lock() {
        Ok(guard) => Some(CeremonyGuard(guard)),
        Err(std::sync::TryLockError::Poisoned(err)) => Some(CeremonyGuard(err.into_inner())),
        Err(std::sync::TryLockError::WouldBlock) => None,
    }
}

pub(crate) fn lock() -> CeremonyGuard {
    CeremonyGuard(
        LOCK.lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner),
    )
}

/// Each variant identifies both the kind and the role, so the same digest
/// can name two ceremonies without aliasing their keys.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum CeremonyKey {
    Requester([u8; 32]),
    Responder([u8; 32]),
}

pub(crate) struct RequesterSecrets {
    pub(crate) device_seed: Zeroizing<[u8; 32]>,
    pub(crate) ephemeral_secret: Zeroizing<[u8; 32]>,
}

enum Secret {
    Requester(RequesterSecrets),
    Responder(Zeroizing<[u8; 32]>),
}

type Entries = BTreeMap<CeremonyKey, Secret>;

/// Borrowing the guard prevents a caller from releasing the process lock
/// between a vault mutation and the matching SQLite transition.
pub(crate) struct Ceremonies<'a> {
    _guard: &'a MutexGuard<'static, ()>,
    session: Box<dyn VaultSession>,
    version: Option<u64>,
    entries: Entries,
}

impl CeremonyGuard {
    pub(crate) fn open(&self, file: &KeystoreFile) -> Result<Ceremonies<'_>, KeystoreError> {
        let mut session = file.custody.vault.open()?;
        let (version, entries) = if session.list()?.iter().any(|item| item.name == ITEM) {
            let item = session.get(ITEM)?;
            (Some(item.version), decode(&item.value)?)
        } else {
            (None, Entries::new())
        };
        Ok(Ceremonies {
            _guard: &self.0,
            session,
            version,
            entries,
        })
    }
}

impl Ceremonies<'_> {
    pub(crate) fn keys(&self) -> impl Iterator<Item = CeremonyKey> + '_ {
        self.entries.keys().copied()
    }

    pub(crate) fn requester(&self, id: [u8; 32]) -> Result<&RequesterSecrets, KeystoreError> {
        match self.entries.get(&CeremonyKey::Requester(id)) {
            Some(Secret::Requester(secret)) => Ok(secret),
            _ => Err(missing()),
        }
    }

    pub(crate) fn responder(&self, id: [u8; 32]) -> Result<&[u8; 32], KeystoreError> {
        match self.entries.get(&CeremonyKey::Responder(id)) {
            Some(Secret::Responder(secret)) => Ok(secret),
            _ => Err(missing()),
        }
    }

    pub(crate) fn insert_requester(
        &mut self,
        id: [u8; 32],
        secret: RequesterSecrets,
    ) -> Result<(), KeystoreError> {
        self.insert(CeremonyKey::Requester(id), Secret::Requester(secret))
    }

    pub(crate) fn insert_responder(
        &mut self,
        id: [u8; 32],
        secret: Zeroizing<[u8; 32]>,
    ) -> Result<(), KeystoreError> {
        self.insert(CeremonyKey::Responder(id), Secret::Responder(secret))
    }

    fn insert(&mut self, key: CeremonyKey, secret: Secret) -> Result<(), KeystoreError> {
        let std::collections::btree_map::Entry::Vacant(entry) = self.entries.entry(key) else {
            return Err(KeystoreError::VaultConflict(
                "the ceremony secret already exists".into(),
            ));
        };
        entry.insert(secret);
        self.persist()
    }

    pub(crate) fn remove(
        &mut self,
        keys: impl IntoIterator<Item = CeremonyKey>,
    ) -> Result<(), KeystoreError> {
        let mut changed = false;
        for key in keys {
            changed |= self.entries.remove(&key).is_some();
        }
        if changed {
            self.persist()?;
        }
        Ok(())
    }

    fn persist(&mut self) -> Result<(), KeystoreError> {
        if self.entries.is_empty() {
            if let Some(version) = self.version {
                self.session.delete(ITEM, Some(version))?;
                self.version = None;
            }
        } else {
            self.version = Some(
                self.session
                    .put(ITEM, encode(&self.entries), self.version)?,
            );
        }
        Ok(())
    }
}

fn missing() -> KeystoreError {
    KeystoreError::VaultConflict(
        "the vault has no secret for the pending enrollment ceremony".into(),
    )
}

fn malformed() -> KeystoreError {
    KeystoreError::VaultConflict(
        "the vault's ceremony item is malformed or has an unsupported format".into(),
    )
}

// Format v1: header, then tag || 32-byte ceremony id || 32 or 64 secret bytes.
// Tag 1 is the requester's seed and DH secret; 2 is the responder's DH secret.
fn encode(entries: &Entries) -> Zeroizing<Vec<u8>> {
    let mut out = Zeroizing::new(Vec::with_capacity(FORMAT.len() + 97 * entries.len()));
    out.extend_from_slice(FORMAT);
    for (key, secret) in entries {
        let (tag, id) = match key {
            CeremonyKey::Requester(id) => (1, id),
            CeremonyKey::Responder(id) => (2, id),
        };
        out.push(tag);
        out.extend_from_slice(id);
        match secret {
            Secret::Requester(request) => {
                out.extend_from_slice(request.device_seed.as_slice());
                out.extend_from_slice(request.ephemeral_secret.as_slice());
            }
            Secret::Responder(dh) => out.extend_from_slice(dh.as_slice()),
        }
    }
    out
}

fn decode(bytes: &[u8]) -> Result<Entries, KeystoreError> {
    let mut rest = bytes.strip_prefix(FORMAT).ok_or_else(malformed)?;
    let mut entries = Entries::new();
    while let Some((&tag, tail)) = rest.split_first() {
        let (id, tail) = tail.split_first_chunk::<32>().ok_or_else(malformed)?;
        let (secret, tail) = tail.split_first_chunk::<32>().ok_or_else(malformed)?;
        let (key, value, next) = match tag {
            1 => {
                let (dh, tail) = tail.split_first_chunk::<32>().ok_or_else(malformed)?;
                (
                    CeremonyKey::Requester(*id),
                    Secret::Requester(RequesterSecrets {
                        device_seed: Zeroizing::new(*secret),
                        ephemeral_secret: Zeroizing::new(*dh),
                    }),
                    tail,
                )
            }
            2 => (
                CeremonyKey::Responder(*id),
                Secret::Responder(Zeroizing::new(*secret)),
                tail,
            ),
            _ => return Err(malformed()),
        };
        if entries.insert(key, value).is_some() {
            return Err(malformed());
        }
        rest = next;
    }
    if entries.is_empty() {
        return Err(malformed());
    }
    Ok(entries)
}
