use super::{device_name, key_change, revoke, sync_cloud};
use crate::backup_join::ports::{account_computers, ComputerList};
use crate::keystore::{Keystore, KeystoreFile};
use crate::{cloud_route_error, hex_to_32, store_error, EngramState, RunGuard, RunKind};
use ed25519_dalek::SigningKey;
use engram_core::device_name::{ComputerMetadata, Registration};
use serde_json::Value;
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

type Refusal = (String, String);
type Device = [u8; 16];
pub(super) type Identity = ([u8; 16], [u8; 16], Device);
type Digest = [u8; 32];
const INTERVAL: Duration = Duration::from_secs(5 * 60);
const HOUR_MS: u64 = 60 * 60 * 1_000;
const DAY_MS: u64 = 24 * HOUR_MS;
pub(crate) const AMBIGUOUS: &str = "account_removal_unclear";
pub(crate) const AMBIGUOUS_SENTENCE: &str = "More than one computer in this backup matches a computer removed from your account. Check your computers and remove the right one from the backup.";

#[derive(Default)]
pub(crate) struct AccountRemoval(Mutex<Option<View>>);

struct View {
    identity: Identity,
    list: Option<ComputerList>,
    decisions: BTreeMap<Digest, Decision>,
    receipt_check: Option<Decision>,
}

struct Decision {
    head: [u8; 32],
    at_ms: u64,
    ambiguous: bool,
}

impl Decision {
    fn is_due(&self, head: [u8; 32], now_ms: u64) -> bool {
        let wait = if self.ambiguous { HOUR_MS } else { DAY_MS };
        self.head != head || now_ms.checked_sub(self.at_ms).is_none_or(|age| age >= wait)
    }
}

struct Round {
    registrations: BTreeMap<Digest, Registration>,
    own_registration: Option<Registration>,
    due: bool,
    cleared_ambiguity: bool,
}

impl AccountRemoval {
    pub(super) fn approval_name_suffix(
        &self,
        enrollment: &crate::keystore::PersistedState,
        device: Device,
        name: &str,
        registration: Option<&Registration>,
        other_backup_names: impl IntoIterator<Item = String>,
    ) -> Option<String> {
        let current = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        // A stale inventory can only change the label. The operation still acts
        // on the backup's device ID, never on a name or Connected Devices entry.
        let list = current
            .as_ref()
            .filter(|view| {
                view.identity
                    == (
                        enrollment.account_id,
                        enrollment.keyset_id,
                        enrollment.device_pseudonym,
                    )
            })?
            .list
            .as_ref()?;
        let expected = registration
            .map(fingerprint_of_registration)
            .or_else(|| enrollment.first_account_registrations().remove(&device))?;
        let mut matches = list.same_account().filter(|row| {
            row.registration()
                .is_some_and(|registration| fingerprint_of_registration(&registration) == expected)
        });
        let target = matches.next()?;
        if matches.next().is_some()
            || !crate::backup_join::ports::valid_fingerprint(&target.fingerprint)
        {
            return None;
        }
        let suffix = crate::backup_join::ports::name_suffix(
            name,
            Some(&target.fingerprint),
            list.other_names(&target.fingerprint)
                .chain(other_backup_names),
        );
        Some(suffix.unwrap_or_default())
    }

    pub(crate) fn leaves_with_account(&self, ks: &Keystore, registration: &Registration) -> bool {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_ref()
            .filter(|view| view.identity == identity(ks))
            .and_then(|view| view.list.as_ref())
            .is_some_and(|list| list.leaves_with_account(registration))
    }

    pub(crate) fn ambiguous(&self, account: [u8; 16], device: Device) -> bool {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_ref()
            .is_some_and(|view| {
                view.identity.0 == account && view.identity.2 == device && view.ambiguous()
            })
    }

    fn observe(&self, ks: &Keystore, list: Option<ComputerList>, now_ms: u64) -> Round {
        let mut current = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let scope = identity(ks);
        if current.as_ref().is_none_or(|view| view.identity != scope) {
            *current = Some(View {
                identity: scope,
                list: None,
                decisions: BTreeMap::new(),
                receipt_check: None,
            });
        }
        let view = current.as_mut().expect("the current account has a view");
        let own_registration = list.as_ref().and_then(ComputerList::self_registration);
        let reported = list
            .as_ref()
            .and_then(|list| reported_removals(list, own_registration.as_ref()));
        let ambiguous = view.ambiguous();
        if !has_other(ks) {
            view.decisions.clear();
        } else if let Some(registrations) = &reported {
            // A fresh answer can show that a signal went away. A refusal or
            // a reader that doesn't report removals tells us nothing about it.
            view.decisions
                .retain(|digest, _| registrations.contains_key(digest));
        }
        view.list = list;
        let registrations = reported.unwrap_or_default();
        let due = registrations
            .keys()
            .any(|digest| view.is_due(digest, ks.control_head, now_ms));
        Round {
            registrations,
            own_registration,
            due,
            cleared_ambiguity: ambiguous && !view.ambiguous(),
        }
    }

    fn due(
        &self,
        ks: &Keystore,
        now_ms: u64,
        registrations: BTreeMap<Digest, Registration>,
    ) -> BTreeMap<Digest, Registration> {
        let current = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(view) = current
            .as_ref()
            .filter(|view| view.identity == identity(ks))
        else {
            return BTreeMap::new();
        };
        registrations
            .into_iter()
            .filter(|(digest, _)| view.is_due(digest, ks.control_head, now_ms))
            .collect()
    }

    fn decided(
        &self,
        scope: Identity,
        digest: Digest,
        head: [u8; 32],
        at_ms: u64,
        ambiguous: bool,
    ) {
        if let Some(view) = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_mut()
            .filter(|view| view.identity == scope)
        {
            view.decisions.insert(
                digest,
                Decision {
                    head,
                    at_ms,
                    ambiguous,
                },
            );
        }
    }

    fn receipt_due(&self, ks: &Keystore, now_ms: u64) -> bool {
        ks.persisted().has_unchecked_account_removal()
            && self
                .0
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .as_ref()
                .filter(|view| view.identity == identity(ks))
                .and_then(|view| view.receipt_check.as_ref())
                .is_none_or(|checked| checked.is_due(ks.control_head, now_ms))
    }

    fn set_receipt_check(&self, ks: &Keystore, checked_at_ms: Option<u64>) {
        if let Some(view) = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_mut()
            .filter(|view| view.identity == identity(ks))
        {
            view.receipt_check = checked_at_ms
                .filter(|_| ks.persisted().account_attempts_checked_at_head())
                .map(|at_ms| Decision {
                    head: ks.control_head,
                    at_ms,
                    ambiguous: false,
                });
        }
    }
}

impl View {
    fn ambiguous(&self) -> bool {
        self.decisions.values().any(|decision| decision.ambiguous)
    }

    fn is_due(&self, digest: &Digest, head: [u8; 32], now_ms: u64) -> bool {
        self.decisions
            .get(digest)
            .is_none_or(|decision| decision.is_due(head, now_ms))
    }
}

pub(crate) fn identity(ks: &Keystore) -> Identity {
    (ks.account_id, ks.keyset_id, ks.device_pseudonym)
}

fn reported_removals(
    list: &ComputerList,
    own_registration: Option<&Registration>,
) -> Option<BTreeMap<Digest, Registration>> {
    Some(
        list.removed
            .as_ref()?
            .iter()
            .filter_map(|row| row.registration())
            .filter(|registration| {
                own_registration != Some(registration) && !list.rejoined(registration)
            })
            .map(|registration| (fingerprint_of_registration(&registration), registration))
            .collect(),
    )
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

struct BackupMembers<'a> {
    own: Device,
    own_old: Option<Device>,
    own_registration: Option<Registration>,
    devices: &'a [Device],
    metadata: &'a BTreeMap<Device, ComputerMetadata>,
    first: &'a BTreeMap<Device, Digest>,
}

impl BackupMembers<'_> {
    fn decide(&self, digest: Digest, registration: &Registration) -> Match {
        let mut found = self.devices.iter().copied().filter(|device| {
            self.first.get(device) == Some(&digest)
                || self
                    .metadata
                    .get(device)
                    .and_then(|row| row.registration.as_ref())
                    == Some(registration)
                || (*device == self.own && self.own_registration.as_ref() == Some(registration))
        });
        match (found.next(), found.next()) {
            (Some(_), Some(_)) => Match::Ambiguous,
            (Some(device), None) if device != self.own && Some(device) != self.own_old => {
                Match::Other(device)
            }
            _ => Match::None,
        }
    }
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
    if let Some(list) = list.as_ref() {
        device_name::refresh_from_account(state, &ks, list);
    }
    let now_ms = crate::backup_app::now_ms();
    let round = state.account_removal.observe(&ks, list, now_ms);
    if round.cleared_ambiguity {
        state.backup_activity.notify();
    }
    let needs_history =
        (round.due && has_other(&ks)) || state.account_removal.receipt_due(&ks, now_ms);
    if !needs_history {
        return Ok(());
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
    state.account_removal.set_receipt_check(&ks, Some(now_ms));
    let due = state.account_removal.due(&ks, now_ms, round.registrations);
    let selected = if !due.is_empty() && has_other(&ks) {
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
        let devices: Vec<_> = ks.roster_devices.iter().map(|(_, id)| *id).collect();
        let members = BackupMembers {
            own: ks.device_pseudonym,
            own_old: ks.old_entry().and_then(|old| {
                ks.roster_devices
                    .iter()
                    .find_map(|(key, id)| (*key == old).then_some(*id))
            }),
            own_registration: round.own_registration,
            devices: &devices,
            metadata: &metadata,
            first: &first,
        };
        decide_round(state, &ks, now_ms, &members, due)
    } else {
        None
    };
    if let Some(device) = selected {
        // A person who is already removing a computer has the journal. Don't
        // interrupt that removal or make it finish with a different answer.
        let guard = RunGuard::acquire_over_upload(state, RunKind::Lifecycle)?;
        if store.revoke_journal().map_err(store_error)?.is_some()
            || store.rotation_wal().map_err(store_error)?.is_some()
        {
            return Ok(());
        }
        remove(state, kf, &target, &ks, device, now_ms, send)?;
        drop(guard);
    }
    state.finish_owed_key_change();
    state.refresh_health_cache();
    state.backup_activity.notify();
    Ok(())
}

fn decide_round(
    state: &EngramState,
    ks: &Keystore,
    now_ms: u64,
    members: &BackupMembers<'_>,
    due: BTreeMap<Digest, Registration>,
) -> Option<Device> {
    let mut selected = None;
    for (digest, registration) in due {
        match members.decide(digest, &registration) {
            Match::Other(device) => {
                // This head authorizes at most one append. Check all matched
                // rows again against the new head before caching an outcome.
                selected.get_or_insert(device);
            }
            outcome => state.account_removal.decided(
                identity(ks),
                digest,
                ks.control_head,
                now_ms,
                outcome == Match::Ambiguous,
            ),
        }
    }
    state.backup_activity.notify();
    selected
}

fn remove(
    state: &EngramState,
    kf: &KeystoreFile,
    target: &crate::cloud::CloudTarget,
    ks: &Keystore,
    device: Device,
    now_ms: u64,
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
    state.account_removal.set_receipt_check(ks, None);
    let sent = send(target, ks, roster.head, wire);
    let current = sync_cloud(state, target, kf)?;
    state
        .account_removal
        .set_receipt_check(&current, Some(now_ms));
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
