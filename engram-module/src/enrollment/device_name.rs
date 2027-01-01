use super::account_removal::{identity, Identity};
use super::cloud_target::ensure_worker_token_resyncing;
use crate::backup_join::ports::{account_computers_at, ComputerList};
use crate::cloud::{CloudError, CloudTarget};
use crate::keystore::{Keystore, KeystoreFile, PersistedState};
use crate::operator_confirm::{quoted_to_fit, width, SUMMARY_LIMIT};
use crate::EngramState;
use engram_core::device_name::{
    self, ComputerMetadata, DeviceNameRecord, Registration, MAX_NAME_SCALARS,
};
use serde::Deserialize;
use serde_json::Value;
use std::collections::BTreeMap;
use std::sync::Mutex;
use subc_protocol::machine_id::MachineId;

const MARKER: &str = "device-name.json";

#[cfg(test)]
thread_local! {
    pub(crate) static TEST_NAME: std::cell::Cell<Option<&'static str>> = const { std::cell::Cell::new(None) };
}

pub(crate) fn system_name() -> Option<String> {
    #[cfg(test)]
    if let Some(name) = TEST_NAME.get() {
        return Some(name.to_owned());
    }
    #[cfg(target_os = "macos")]
    let name = {
        let output = std::process::Command::new("/usr/sbin/scutil")
            .env_clear()
            .args(["--get", "ComputerName"])
            .output()
            .ok()?;
        output
            .status
            .success()
            .then(|| String::from_utf8(output.stdout).ok())
            .flatten()
    };
    #[cfg(target_os = "linux")]
    let name = std::fs::read_to_string("/proc/sys/kernel/hostname").ok();
    #[cfg(windows)]
    let name = std::env::var("COMPUTERNAME").ok();
    #[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
    let name: Option<String> = None;
    let trimmed: String = name?.trim().chars().take(MAX_NAME_SCALARS).collect();
    (!trimmed.is_empty()).then_some(trimmed)
}

fn name_epoch(ks: &Keystore) -> Option<u32> {
    if ks.cloud_purged
        || !ks.is_cloud_enrollment()
        || (!ks.genesis_recovery_confirmed
            && !super::recovery_seal::uses_vault_key(&ks.wrapper_wire))
    {
        return None;
    }
    ks.verified_key_epoch
        .or_else(|| ks.bmks.iter().map(|(epoch, _)| *epoch).max())
}

fn marker(kf: &KeystoreFile, ks: &Keystore) -> Option<(u32, ComputerMetadata)> {
    std::fs::read(kf.data_dir().join(MARKER))
        .ok()
        .and_then(|bytes| serde_json::from_slice::<DeviceNameRecord>(&bytes).ok())
        .filter(|record| record.device == ks.device_pseudonym)
        .and_then(|record| Some((record.epoch, open_metadata(ks, &record)?)))
}

fn unchanged(
    kf: &KeystoreFile,
    local: Option<&(u32, ComputerMetadata)>,
    epoch: u32,
    name: &str,
    registration: Option<&Registration>,
) -> bool {
    local.is_some_and(|(previous_epoch, previous)| {
        *previous_epoch == epoch
            && previous.name == name
            && kf
                .machine
                .as_ref()
                .is_none_or(|machine| previous.machine.as_deref() == Some(machine.as_str()))
            && registration
                .is_none_or(|registration| previous.registration.as_ref() == Some(registration))
    })
}

// An absent entry means Connected Devices hasn't answered. An answer with no
// usable name is different: it lets the OS name replace a previously chosen name.
static OWN_NAMES: Mutex<BTreeMap<Identity, Option<String>>> = Mutex::new(BTreeMap::new());

fn chosen(ks: &Keystore) -> Option<Option<String>> {
    OWN_NAMES
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .get(&identity(ks))
        .cloned()
}

pub(crate) fn own_name(kf: Option<&KeystoreFile>, ks: &Keystore) -> Option<String> {
    chosen(ks).unwrap_or_else(|| {
        kf.and_then(|kf| marker(kf, ks).map(|(_, previous)| previous.name))
            .or_else(|| known(&ks.device_pseudonym))
            .or_else(system_name)
    })
}

fn observe_name(ks: &Keystore, list: &ComputerList) -> Option<String> {
    let name = list.self_name().or_else(system_name);
    OWN_NAMES
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .insert(identity(ks), name.clone());
    name
}

/// The names that this process has read so far. The question before a removal
/// or a restore must not wait for the cloud, so it takes a name from here. An
/// ID belongs to one computer of one account, so entries can't get mixed up.
static KNOWN_NAMES: Mutex<BTreeMap<[u8; 16], String>> = Mutex::new(BTreeMap::new());

/// The name of `device`, if this process has read it so far. The cloud drops the
/// name of a removed computer that has no backup, so this may be the only place
/// that knows it.
pub(crate) fn known(device: &[u8; 16]) -> Option<String> {
    KNOWN_NAMES
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .get(device)
        .cloned()
}

/// Keep a name that was read outside of an enrollment: from the list of backups
/// that a new computer shows before it has joined.
pub(crate) fn remember(device: [u8; 16], name: &str) {
    KNOWN_NAMES
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .insert(device, name.to_owned());
}

/// As after a restart, for one computer. Other tests share the names.
#[cfg(test)]
pub(crate) fn forget(device: &[u8; 16]) {
    KNOWN_NAMES.lock().unwrap().remove(device);
}

/// How a question names `device`, in at most `limit` characters: by its name
/// if that is known, otherwise by the start of its ID.
pub(crate) fn in_words(device: &[u8; 16], limit: usize) -> String {
    known_in_words(device, limit).unwrap_or_else(|| crate::hex16(device)[..8].to_owned())
}

/// `in_words` for a computer whose name is known. If another computer has the
/// same name, the start of the ID appears as well, because the name alone could
/// mean either.
pub(crate) fn known_in_words(device: &[u8; 16], limit: usize) -> Option<String> {
    let short = crate::hex16(device)[..8].to_owned();
    let names = KNOWN_NAMES
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let name = names.get(device)?;
    let shared = names
        .iter()
        .any(|(other, theirs)| other != device && theirs == name);
    let id = if shared {
        format!(" ({short})")
    } else {
        String::new()
    };
    let taken = SUMMARY_LIMIT.saturating_sub(limit) + width(&id);
    let [name] = quoted_to_fit(taken, [name]);
    Some(name + &id)
}

pub(crate) struct ApprovalName {
    name: String,
    suffix: String,
}

impl ApprovalName {
    pub(crate) fn quoted_to_fit(&self, limit: usize) -> String {
        let reserved = SUMMARY_LIMIT.saturating_sub(limit) + width(&self.suffix);
        let [mut name] = quoted_to_fit(reserved, [&self.name]);
        name.insert_str(name.len() - 1, &self.suffix);
        name
    }
}

pub(crate) fn disambiguated_for_approval(
    state: &EngramState,
    enrollment: &PersistedState,
    device: [u8; 16],
    registration: Option<&Registration>,
) -> Option<ApprovalName> {
    let (name, other_backup_names) = {
        let names = KNOWN_NAMES
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let name = names.get(&device)?.clone();
        // Not only the computers that the account still lists: a removed one can
        // have backups left under the same name.
        let others: Vec<_> = names
            .iter()
            .filter(|(other, _)| **other != device)
            .map(|(_, name)| name.clone())
            .collect();
        (name, others)
    };
    let suffix = state.account_removal.approval_name_suffix(
        enrollment,
        device,
        &name,
        registration,
        other_backup_names,
    )?;
    Some(ApprovalName { name, suffix })
}

fn open_metadata(ks: &Keystore, record: &DeviceNameRecord) -> Option<ComputerMetadata> {
    let key = ks.bmk_ref_for_epoch(record.epoch)?;
    let mut metadata = device_name::open_metadata(key, &ks.keyset_id, &ks.account_id, record)?;
    metadata.machine = metadata
        .machine
        .filter(|machine| MachineId::parse(machine).is_ok());
    Some(metadata)
}

pub(crate) fn roster_names(ks: &Keystore, reply: &Value) -> BTreeMap<[u8; 16], String> {
    roster_metadata(ks, reply)
        .into_iter()
        .map(|(device, metadata)| (device, metadata.name))
        .collect()
}

pub(crate) fn roster_metadata(
    ks: &Keystore,
    reply: &Value,
) -> BTreeMap<[u8; 16], ComputerMetadata> {
    let computers = decode_roster_metadata(ks, reply);
    KNOWN_NAMES
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .extend(
            computers
                .iter()
                .map(|(device, computer)| (*device, computer.name.clone())),
        );
    computers
}

pub(super) fn decode_roster_metadata(
    ks: &Keystore,
    reply: &Value,
) -> BTreeMap<[u8; 16], ComputerMetadata> {
    reply["names"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|row| {
            let record = DeviceNameRecord::deserialize(row).ok()?;
            Some((record.device, open_metadata(ks, &record)?))
        })
        .collect()
}

pub(crate) fn publish(target: &CloudTarget, kf: &KeystoreFile, ks: &Keystore) {
    publish_selected(target, kf, ks, None, None);
}

#[cfg(test)]
pub(crate) fn publish_name(
    target: &CloudTarget,
    kf: &KeystoreFile,
    ks: &Keystore,
    name: &str,
    registration: Option<Registration>,
) {
    publish_selected(target, kf, ks, Some(name), registration);
}

fn publish_selected(
    target: &CloudTarget,
    kf: &KeystoreFile,
    ks: &Keystore,
    explicit_name: Option<&str>,
    registration: Option<Registration>,
) {
    // Choose the name and preserve any existing registration under the same
    // lock as the write, so concurrent refreshes can't restore older metadata.
    static PUBLISH: Mutex<()> = Mutex::new(());
    let _publish = PUBLISH
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let Some(epoch) = name_epoch(ks) else { return };
    let Some(key) = ks.bmk_ref_for_epoch(epoch) else {
        return;
    };
    let chosen = explicit_name
        .map(|name| Some(name.to_owned()))
        .or_else(|| chosen(ks));
    if matches!(chosen, Some(None)) {
        return;
    }
    let local = marker(kf, ks);
    let name = chosen.flatten();
    if name
        .as_deref()
        .or_else(|| local.as_ref().map(|(_, previous)| previous.name.as_str()))
        .is_some_and(|name| unchanged(kf, local.as_ref(), epoch, name, registration.as_ref()))
    {
        return;
    }
    // An upload may have landed without its local marker. With no answer from
    // Connected Devices, keep the published name as well as the registration.
    let previous = if name.is_none() || registration.is_none() {
        let Ok(reply) = target.get_roster(&ks.account_id) else {
            return;
        };
        let existing = reply["names"]
            .as_array()
            .into_iter()
            .flatten()
            .find_map(|row| {
                let record = DeviceNameRecord::deserialize(row).ok()?;
                (record.device == ks.device_pseudonym).then_some(record)
            });
        match existing {
            None => local.map(|(_, previous)| previous),
            Some(record) => {
                let Some(previous) = open_metadata(ks, &record) else {
                    return;
                };
                Some(previous)
            }
        }
    } else {
        None
    };
    let Some(name) = name
        .or_else(|| previous.as_ref().map(|previous| previous.name.clone()))
        .or_else(system_name)
    else {
        return;
    };
    let Some(record) = device_name::seal_metadata(
        key,
        &ks.keyset_id,
        &ks.account_id,
        ks.device_pseudonym,
        epoch,
        &ComputerMetadata {
            name,
            machine: kf.machine.as_ref().map(ToString::to_string),
            registration: registration
                .or_else(|| previous.and_then(|previous| previous.registration)),
        },
    ) else {
        tracing::warn!("could not encrypt the computer name");
        return;
    };
    match target.put_device_name(&ks.account_id, &record) {
        Ok(()) => {
            // A missing or partial marker only causes a fresh seal on the next
            // start. Keep the ciphertext rather than writing the name to disk.
            let bytes = serde_json::to_vec(&record).expect("sealed name record serializes");
            if engram_core::private_fs::write(kf.data_dir().join(MARKER), bytes).is_err() {
                tracing::warn!("could not save which computer name was published last");
            }
        }
        Err(CloudError::Rejected(404, _)) => {
            tracing::warn!(
                "the cloud does not support computer names yet; trying again at the next start"
            );
        }
        Err(_) => tracing::warn!("could not publish the encrypted computer name"),
    }
}

/// Tell the cloud this computer's name in the background, unless it has it
/// already. For every start, and for the moment this computer turns backup on.
pub(crate) fn publish_in_background(state: &EngramState) -> Option<tokio::task::JoinHandle<()>> {
    let kf = state.keystore.clone()?;
    let target = state.cloud_target_for_read(&Value::Null).ok().flatten()?;
    let connection = state.connection_file_path.clone();
    Some(tokio::spawn(async move {
        let expected = tokio::task::spawn_blocking({
            let kf = kf.clone();
            move || {
                crate::outgoing::wait_until_serving(std::time::Duration::from_secs(10));
                kf.load().ok().flatten().map(|ks| identity(&ks))
            }
        })
        .await
        .ok()
        .flatten();
        let Some(expected) = expected else { return };
        let list = account_computers_at(&connection).await;
        let _ = tokio::task::spawn_blocking(move || {
            let Some(ks) = kf
                .load()
                .ok()
                .flatten()
                .filter(|ks| identity(ks) == expected)
            else {
                return;
            };
            let registration = list.as_ref().and_then(|list| {
                observe_name(&ks, list);
                list.self_registration()
            });
            publish_after_connect(&kf, &target, &ks, registration);
        })
        .await;
    }))
}

pub(super) fn refresh_from_account(state: &EngramState, ks: &Keystore, list: &ComputerList) {
    let Some(name) = observe_name(ks, list) else {
        return;
    };
    let Some(kf) = state.keystore.as_ref() else {
        return;
    };
    if marker(kf, ks).is_some_and(|(_, previous)| previous.name == name) {
        return;
    }
    if let Ok(Some(target)) = state.cloud_target_for_read(&Value::Null) {
        publish_after_connect(kf, &target, ks, list.self_registration());
    }
}

fn publish_after_connect(
    kf: &KeystoreFile,
    target: &CloudTarget,
    ks: &Keystore,
    registration: Option<Registration>,
) {
    let Some(epoch) = name_epoch(ks) else { return };
    let local = marker(kf, ks);
    let chosen = chosen(ks);
    let name = match &chosen {
        Some(None) => return,
        Some(Some(name)) => Some(name.as_str()),
        None => local.as_ref().map(|(_, previous)| previous.name.as_str()),
    };
    if ks.bmk_ref_for_epoch(epoch).is_none()
        || name
            .is_some_and(|name| unchanged(kf, local.as_ref(), epoch, name, registration.as_ref()))
    {
        return;
    }
    if ensure_worker_token_resyncing(target, ks, Some(kf)).is_ok() {
        // Token refresh may have learned a newer verified head. Do not write with
        // a retired key if this computer doesn't hold the new one yet.
        if let Some(current) = kf
            .load()
            .ok()
            .flatten()
            .filter(|current| identity(current) == identity(ks))
        {
            publish_selected(target, kf, &current, None, registration);
        }
    }
}
