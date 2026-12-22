//! Durable first-computer setup. It is not an enrollment until installed.

use serde::{Deserialize, Serialize};
use subc_protocol::machine_id::MachineId;
use zeroize::Zeroizing;

use super::{KeysItem, Keystore, KeystoreError, KeystoreFile, PersistedState};

const ITEM: &str = "backup-setup";
const FORMAT: u32 = 1;

pub(crate) struct PendingSetup {
    pub(crate) machine: MachineId,
    pub(crate) request_key: String,
    pub(crate) quota_bytes: u64,
    pub(crate) recovery_key_id: [u8; 16],
    pub(crate) keys: Keystore,
    pub(crate) attestation_expires_at_ms: Option<u64>,
    version: Option<u64>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Item {
    format: u32,
    machine: String,
    request_key: String,
    quota_bytes: u64,
    recovery_key_id: [u8; 16],
    enrollment: PersistedState,
    keys: Zeroizing<Vec<u8>>,
    attestation_expires_at_ms: Option<u64>,
}

impl PendingSetup {
    pub(crate) fn new(
        machine: MachineId,
        request_key: String,
        quota_bytes: u64,
        recovery_key_id: [u8; 16],
        keys: Keystore,
    ) -> Self {
        Self {
            machine,
            request_key,
            quota_bytes,
            recovery_key_id,
            keys,
            attestation_expires_at_ms: None,
            version: None,
        }
    }

    fn encode(&self) -> Result<Zeroizing<Vec<u8>>, KeystoreError> {
        let item = Item {
            format: FORMAT,
            machine: self.machine.to_string(),
            request_key: self.request_key.clone(),
            quota_bytes: self.quota_bytes,
            recovery_key_id: self.recovery_key_id,
            enrollment: self.keys.persisted(),
            keys: self.keys.keys().encode(),
            attestation_expires_at_ms: self.attestation_expires_at_ms,
        };
        let mut wire = Zeroizing::new(Vec::new());
        serde_json::to_writer(&mut *wire, &item).map_err(|_| invalid_item())?;
        Ok(wire)
    }

    fn decode(wire: &[u8], version: u64) -> Result<Self, KeystoreError> {
        let item: Item = serde_json::from_slice(wire).map_err(|_| invalid_item())?;
        if item.format != FORMAT || item.enrollment.cloud_quota_bytes != Some(item.quota_bytes) {
            return Err(invalid_item());
        }
        let key = KeysItem::decode(&item.keys).map_err(|_| invalid_item())?;
        if key.account_id != item.enrollment.account_id
            || key.keyset_id != item.enrollment.keyset_id
        {
            return Err(invalid_item());
        }
        Ok(Self {
            machine: item.machine.parse().map_err(|_| invalid_item())?,
            request_key: item.request_key,
            quota_bytes: item.quota_bytes,
            recovery_key_id: item.recovery_key_id,
            keys: Keystore::from_parts(item.enrollment, &key),
            attestation_expires_at_ms: item.attestation_expires_at_ms,
            version: Some(version),
        })
    }
}

impl Keystore {
    pub(crate) fn duplicate_for_setup(&self) -> Self {
        Self::from_parts(self.persisted(), &self.keys())
    }
}

fn invalid_item() -> KeystoreError {
    KeystoreError::VaultConflict("the vault's pending backup setup is invalid".into())
}

impl KeystoreFile {
    pub(crate) fn require_no_backup_setup(&self) -> Result<(), (String, String)> {
        if self.exists() || self.machine.is_none() {
            return Ok(());
        }
        if self
            .pending_backup_setup()
            .map_err(super::ceremony_failure)?
            .is_some_and(|pending| Some(&pending.machine) == self.machine.as_ref())
        {
            return Err((
                "busy".into(),
                "Wait for this computer's backup setup to finish.".into(),
            ));
        }
        Ok(())
    }
    pub(crate) fn pending_backup_setup(&self) -> Result<Option<PendingSetup>, KeystoreError> {
        let mut session = self.custody.vault.open()?;
        let Some(listed) = session.list()?.into_iter().find(|item| item.name == ITEM) else {
            return Ok(None);
        };
        let item = session.get(ITEM)?;
        if listed.version != item.version {
            return Err(KeystoreError::VaultConflict(
                "pending backup setup changed during read".into(),
            ));
        }
        PendingSetup::decode(&item.value, item.version).map(Some)
    }

    pub(crate) fn save_backup_setup(
        &self,
        pending: &mut PendingSetup,
    ) -> Result<(), KeystoreError> {
        let mut session = self.custody.vault.open()?;
        if pending.version.is_none() && session.list()?.iter().any(|item| item.name == ITEM) {
            return Err(KeystoreError::VaultConflict(
                "a pending backup setup already exists".into(),
            ));
        }
        let value = pending.encode()?;
        let version = session.put(ITEM, Zeroizing::new(value.to_vec()), pending.version)?;
        pending.version = Some(version);
        let written = session.get(ITEM)?;
        if written.version != version || *written.value != *value {
            return Err(KeystoreError::VaultConflict(
                "pending backup setup could not be verified".into(),
            ));
        }
        Ok(())
    }

    pub(crate) fn erase_backup_setup(&self, pending: &PendingSetup) -> Result<(), KeystoreError> {
        let mut session = self.custody.vault.open()?;
        let Some(listed) = session.list()?.into_iter().find(|item| item.name == ITEM) else {
            return Ok(());
        };
        if Some(listed.version) != pending.version {
            // A put with a lost reply may have advanced the version. Never
            // remove a different request just because it has the same name.
            let found = session.get(ITEM)?;
            let found = PendingSetup::decode(&found.value, found.version)?;
            if found.version != Some(listed.version)
                || found.machine != pending.machine
                || found.request_key != pending.request_key
                || found.keys.control_head != pending.keys.control_head
            {
                return Err(KeystoreError::VaultConflict(
                    "pending backup setup changed before removal".into(),
                ));
            }
        }
        session.delete(ITEM, Some(listed.version))?;
        Ok(())
    }
}
