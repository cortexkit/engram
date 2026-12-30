use super::{device_name, key_change, revoke, sync_cloud};
use crate::backup_join::ports::{account_computers, ComputerList};
use crate::keystore::{Keystore, KeystoreFile};
use crate::{cloud_route_error, hex_to_32, store_error, EngramState, RunGuard, RunKind};
use ed25519_dalek::SigningKey;
use engram_core::device_name::{ComputerMetadata, Registration};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};
use std::time::Duration;

type Refusal = (String, String);
type Device = [u8; 16];
type Identity = ([u8; 16], [u8; 16], Device);
const INTERVAL: Duration = Duration::from_secs(5 * 60);
pub(crate) const AMBIGUOUS: &str = "account_removal_unclear";
pub(crate) const AMBIGUOUS_SENTENCE: &str = "More than one computer in this backup matches a computer removed from your account. Check your computers and remove the right one from the backup.";

#[derive(Default)]
pub(crate) struct AccountRemoval(Mutex<Option<View>>);

struct View {
    identity: Identity,
    list: Option<ComputerList>,
    ambiguous: bool,
}

impl AccountRemoval {
    pub(crate) fn leaves_with_account(&self, ks: &Keystore, registration: &Registration) -> bool {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_ref()
            .filter(|view| view.identity == identity(ks) && !view.ambiguous)
            .and_then(|view| view.list.as_ref())
            .is_some_and(|list| list.leaves_with_account(registration))
    }

    pub(crate) fn ambiguous(&self, account: [u8; 16], device: Device) -> bool {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_ref()
            .is_some_and(|view| {
                view.identity.0 == account && view.identity.2 == device && view.ambiguous
            })
    }

    fn checked(&self, identity: Identity, list: Option<ComputerList>, ambiguous: bool) {
        *self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(View {
            identity,
            list,
            ambiguous,
        });
    }
}

pub(crate) fn identity(ks: &Keystore) -> Identity {
    (ks.account_id, ks.keyset_id, ks.device_pseudonym)
}

fn fingerprint_of_registration(registration: &Registration) -> [u8; 32] {
    // Keep only an exact equality witness, not the identifiers that link the
    // account's computers to the backup's computers.
    let bytes = serde_json::to_vec(registration).expect("fixed registration fields");
    *blake3::hash(&bytes).as_bytes()
}

pub(crate) fn remember_registrations(
    kf: &KeystoreFile,
    ks: &Keystore,
    metadata: &BTreeMap<Device, ComputerMetadata>,
) -> Result<(), Refusal> {
    let seen: BTreeMap<_, _> = metadata
        .iter()
        .filter_map(|(device, record)| {
            Some((
                *device,
                fingerprint_of_registration(record.registration.as_ref()?),
            ))
        })
        .collect();
    if seen.is_empty() {
        return Ok(());
    }
    kf.remember_account_registrations(ks, seen)
        .map_err(crate::keystore::ceremony_failure)
}

#[derive(Debug, PartialEq, Eq)]
enum Match {
    None,
    Ambiguous,
    Other(Device),
}

fn match_removal(
    own: Device,
    own_old: Option<Device>,
    devices: &BTreeSet<Device>,
    metadata: &BTreeMap<Device, ComputerMetadata>,
    first: &BTreeMap<Device, [u8; 32]>,
    account: Option<&ComputerList>,
) -> Match {
    let Some(list) = account else {
        return Match::None;
    };
    let own_registration = list.self_registration();
    let mut matched = None;
    for row in list.removed.iter().flatten() {
        let Some(registration) = row.registration().filter(|row| !list.rejoined(row)) else {
            continue;
        };
        let digest = fingerprint_of_registration(&registration);
        let mut found = devices.iter().copied().filter(|device| {
            first.get(device) == Some(&digest)
                || metadata
                    .get(device)
                    .and_then(|row| row.registration.as_ref())
                    == Some(&registration)
                || (*device == own && own_registration.as_ref() == Some(&registration))
        });
        if let Some(device) = found.next() {
            if found.next().is_some() {
                return Match::Ambiguous;
            }
            if device != own && Some(device) != own_old {
                matched.get_or_insert(device);
            }
        }
    }
    matched.map_or(Match::None, Match::Other)
}

fn enrollment_for_check(state: &EngramState) -> Option<Keystore> {
    let ks = state.enrollment_checked().ok().flatten()?;
    (ks.is_cloud_enrollment()
        && !ks.cloud_purged
        && !state.account_is_gone(&ks.persisted())
        && !state.membership.is_removed(ks.device_pseudonym)
        && state.recovery_request_refusal().is_none()
        && !state.stopped_as_a_copy())
    .then_some(ks)
}

fn has_other(ks: &Keystore) -> bool {
    ks.roster_devices
        .iter()
        .any(|(_, id)| *id != ks.device_pseudonym)
}

pub(crate) async fn run(state: Arc<EngramState>) {
    let mut failures = 0u32;
    loop {
        let checked = tokio::task::spawn_blocking({
            let state = Arc::clone(&state);
            move || enrollment_for_check(&state).map(|ks| (identity(&ks), has_other(&ks)))
        })
        .await
        .ok()
        .flatten();
        let mut delay = INTERVAL;
        if let Some((expected, more_than_one)) = checked {
            let list = if more_than_one {
                account_computers(&state).await
            } else {
                None
            };
            let checked = tokio::task::spawn_blocking({
                let state = Arc::clone(&state);
                move || check(&state, expected, list)
            })
            .await;
            if matches!(checked, Ok(Ok(()))) {
                failures = 0;
            } else {
                tracing::warn!("could not finish checking for computers removed from the account; will try again");
                delay = Duration::from_millis(key_change::cleanup_wait_ms(failures));
                failures = failures.saturating_add(1);
            }
        }
        tokio::time::sleep(delay).await;
    }
}

pub(crate) fn check(
    state: &EngramState,
    expected: Identity,
    list: Option<ComputerList>,
) -> Result<(), Refusal> {
    check_with_sender(state, expected, list, send_removal)
}

pub(super) fn send_removal(
    target: &crate::cloud::CloudTarget,
    ks: &Keystore,
    parent: [u8; 32],
    wire: Vec<u8>,
) -> Result<(), crate::cloud::CloudError> {
    target
        .control_append(
            ks.account_id,
            &SigningKey::from_bytes(&ks.device_seed),
            parent,
            wire,
        )
        .map(|_| ())
}

pub(super) fn check_with_sender(
    state: &EngramState,
    expected: Identity,
    list: Option<ComputerList>,
    send: impl FnOnce(
        &crate::cloud::CloudTarget,
        &Keystore,
        [u8; 32],
        Vec<u8>,
    ) -> Result<(), crate::cloud::CloudError>,
) -> Result<(), Refusal> {
    let Some(ks) = enrollment_for_check(state).filter(|ks| identity(ks) == expected) else {
        return Ok(());
    };
    let supported = list.as_ref().is_some_and(|list| list.removed.is_some());
    if !supported {
        state.account_removal.checked(expected, None, false);
        if !ks.persisted().has_unchecked_account_removal() {
            return Ok(());
        }
    }
    let (store, kf) = state.store_and_keystore()?;
    let Some(target) = state.cloud_target_for_read(&Value::Null)? else {
        return Ok(());
    };
    // Read the signed history even if the account lookup failed when a send's
    // outcome is unknown. Its exact record can have landed before a restart.
    let ks = sync_cloud(state, &target, kf)?;
    if identity(&ks) != expected
        || !ks
            .roster_devices
            .iter()
            .any(|(_, id)| *id == ks.device_pseudonym)
    {
        return Ok(());
    }
    let decision = if supported && has_other(&ks) {
        let reply = target
            .get_roster(&ks.account_id)
            .map_err(cloud_route_error)?;
        if reply["head"].as_str().and_then(hex_to_32) != Some(ks.control_head) {
            return Err((
                "backup_changed".into(),
                "The backup changed while checking the account.".into(),
            ));
        }
        let metadata = device_name::roster_metadata(&ks, &reply);
        remember_registrations(kf, &ks, &metadata)?;
        let first = kf
            .reporting_enrollment(false)
            .map_err(crate::state::enrollment_load_failure)?
            .filter(|report| {
                report.state.device_pseudonym == ks.device_pseudonym
                    && report.state.account_id == ks.account_id
            })
            .map(|report| report.state.first_account_registrations())
            .unwrap_or_default();
        match_removal(
            ks.device_pseudonym,
            ks.old_entry().and_then(|old| {
                ks.roster_devices
                    .iter()
                    .find_map(|(key, id)| (*key == old).then_some(*id))
            }),
            &ks.roster_devices.iter().map(|(_, id)| *id).collect(),
            &metadata,
            &first,
            list.as_ref(),
        )
    } else {
        Match::None
    };
    state
        .account_removal
        .checked(expected, list, decision == Match::Ambiguous);
    if let Match::Other(device) = decision {
        // A person who is already removing a computer has the journal. Don't
        // interrupt that removal or make it finish with a different answer.
        let _guard = RunGuard::acquire_over_upload(state, RunKind::Lifecycle)?;
        if store.revoke_journal().map_err(store_error)?.is_some()
            || store.rotation_wal().map_err(store_error)?.is_some()
        {
            return Ok(());
        }
        remove(state, kf, &target, &ks, device, send)?;
    }
    state.finish_owed_key_change();
    state.refresh_health_cache();
    state.backup_activity.notify();
    Ok(())
}

fn remove(
    state: &EngramState,
    kf: &KeystoreFile,
    target: &crate::cloud::CloudTarget,
    ks: &Keystore,
    device: Device,
    send: impl FnOnce(
        &crate::cloud::CloudTarget,
        &Keystore,
        [u8; 32],
        Vec<u8>,
    ) -> Result<(), crate::cloud::CloudError>,
) -> Result<(), Refusal> {
    let (chain, roster) = revoke::read_revoke_chain(target, ks)?;
    if !roster.devices.values().any(|id| *id == device) {
        // Another computer's removal counts just as much. Sync even if the
        // other computer changed the keys as well, so we can learn them.
        sync_cloud(state, target, kf)?;
        return Ok(());
    }
    if roster.head != ks.control_head {
        return Err((
            "backup_changed".into(),
            "The backup changed while checking the account.".into(),
        ));
    }
    let wire = revoke::stage_account_removal(kf, ks, &chain, &roster, device)?;
    let sent = send(target, ks, roster.head, wire);
    let current = sync_cloud(state, target, kf)?;
    if current.roster_devices.iter().any(|(_, id)| *id == device) {
        return Err(sent.err().map(cloud_route_error).unwrap_or_else(|| {
            (
                "removal_not_recorded".into(),
                "The backup still lists the removed computer.".into(),
            )
        }));
    }
    Ok(())
}

#[cfg(test)]
mod tests;
