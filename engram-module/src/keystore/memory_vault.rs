//! An in-memory vault for unit tests, with the same semantics engram relies on
//! from claustrum: versions start at 1 and grow by one per replace, a put or
//! delete with a stale `expected_version` is a conflict, a put without one
//! replaces unconditionally, and a missing item is `not_found`, which engram
//! sees as unavailable. Failures can be injected per operation.
//!
//! Each data directory gets its own vault and key cache, so the many tests
//! that build a `KeystoreFile` for a directory share them the way one engram
//! process does, and parallel tests never see each other's keys.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use zeroize::Zeroizing;

use super::vault::{ItemSummary, ItemValue, KeysVault, VaultError, VaultSession};
use super::Custody;

#[derive(Default)]
pub(crate) struct MemoryVault {
    state: Mutex<MemoryState>,
}

#[derive(Default)]
pub(crate) struct MemoryState {
    pub(crate) items: BTreeMap<String, (u64, Vec<u8>)>,
    /// When set, opening a session fails with this error: no vault at all.
    pub(crate) unreachable: Option<VaultError>,
    /// When set, every operation fails with this error once a session is
    /// open: a vault that refuses, is locked, or predates module secrets.
    pub(crate) refuse_all: Option<VaultError>,
    /// Failures for the next matching operations, in order. Each entry names
    /// the operation (`list`, `get`, `put` or `delete`) it applies to.
    pub(crate) fail_next: VecDeque<(&'static str, VaultError)>,
    /// A put of this item is confirmed, but the item stays as it was.
    pub(crate) loses_puts_of: Option<&'static str>,
    /// Every operation served, in order, with the expected version it carried.
    pub(crate) calls: Vec<(&'static str, Option<u64>)>,
}

impl MemoryVault {
    pub(crate) fn state(&self) -> std::sync::MutexGuard<'_, MemoryState> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// The bytes and version of an item, as the vault holds them.
    pub(crate) fn item(&self, name: &str) -> Option<(u64, Vec<u8>)> {
        self.state().items.get(name).cloned()
    }

    pub(crate) fn set_item(&self, name: &str, version: u64, value: Vec<u8>) {
        self.state().items.insert(name.to_owned(), (version, value));
    }

    pub(crate) fn remove_item(&self, name: &str) {
        self.state().items.remove(name);
    }
}

impl KeysVault for Arc<MemoryVault> {
    fn open(&self) -> Result<Box<dyn VaultSession>, VaultError> {
        if let Some(error) = self.state().unreachable.clone() {
            return Err(error);
        }
        Ok(Box::new(MemorySession(Arc::clone(self))))
    }
}

struct MemorySession(Arc<MemoryVault>);

impl MemorySession {
    fn begin(
        &self,
        operation: &'static str,
        expected_version: Option<u64>,
    ) -> Result<std::sync::MutexGuard<'_, MemoryState>, VaultError> {
        let mut state = self.0.state();
        state.calls.push((operation, expected_version));
        if let Some(error) = state.refuse_all.clone() {
            return Err(error);
        }
        if state
            .fail_next
            .front()
            .is_some_and(|(failing, _)| *failing == operation)
        {
            return Err(state.fail_next.pop_front().expect("checked above").1);
        }
        Ok(state)
    }
}

fn not_found(operation: &str) -> VaultError {
    VaultError::Unavailable(format!("the vault answered not_found to {operation}"))
}

impl VaultSession for MemorySession {
    fn list(&mut self) -> Result<Vec<ItemSummary>, VaultError> {
        let state = self.begin("list", None)?;
        Ok(state
            .items
            .iter()
            .map(|(name, (version, _))| ItemSummary {
                name: name.clone(),
                version: *version,
            })
            .collect())
    }

    fn get(&mut self, name: &str) -> Result<ItemValue, VaultError> {
        let state = self.begin("get", None)?;
        let (version, value) = state.items.get(name).ok_or_else(|| not_found("get"))?;
        Ok(ItemValue {
            version: *version,
            value: Zeroizing::new(value.clone()),
        })
    }

    fn put(
        &mut self,
        name: &str,
        value: Zeroizing<Vec<u8>>,
        expected_version: Option<u64>,
    ) -> Result<u64, VaultError> {
        let mut state = self.begin("put", expected_version)?;
        let current = state.items.get(name).map(|(version, _)| *version);
        if expected_version.is_some() && expected_version != current {
            return Err(VaultError::VersionConflict);
        }
        let version = current.map_or(1, |version| version + 1);
        if state.loses_puts_of == Some(name) {
            return Ok(version);
        }
        state
            .items
            .insert(name.to_owned(), (version, value.to_vec()));
        Ok(version)
    }

    fn delete(&mut self, name: &str, expected_version: Option<u64>) -> Result<(), VaultError> {
        let mut state = self.begin("delete", expected_version)?;
        let current = state
            .items
            .get(name)
            .map(|(version, _)| *version)
            .ok_or_else(|| not_found("delete"))?;
        if expected_version.is_some_and(|expected| expected != current) {
            return Err(VaultError::VersionConflict);
        }
        state.items.remove(name);
        Ok(())
    }
}

/// The vault and key cache for one test data directory.
pub(crate) fn custody_for(data_dir: &Path) -> (Arc<Custody>, Arc<MemoryVault>) {
    type Entry = (Arc<Custody>, Arc<MemoryVault>);
    static REGISTRY: Mutex<Option<HashMap<PathBuf, Entry>>> = Mutex::new(None);
    let mut registry = REGISTRY
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let entry = registry
        .get_or_insert_with(HashMap::new)
        .entry(data_dir.to_path_buf())
        .or_insert_with(|| {
            let vault = Arc::new(MemoryVault::default());
            (Arc::new(Custody::new(Arc::new(Arc::clone(&vault)))), vault)
        });
    (Arc::clone(&entry.0), Arc::clone(&entry.1))
}
