//! Where a conversation lives: on this computer, on another one of the
//! account, or nowhere yet. Never binds or takes anything.

use super::*;
use crate::cloud::CloudTarget;
use crate::enrollment::device_name;
use crate::keystore::Keystore;
use crate::session::device_lease::{moved::read_with_moved_and_tail, tails::ObservedContainer};
use crate::session_runtime::background::CloudHistoryRequest;
use engram_core::cloud::session_lease::LEASE_TTL_MS;
use engram_core::cloud::v3::session::Container;
use engram_core::cut::CutItem;
use engram_store::EngramStore;

/// How far this computer's clock may be behind the cloud's before a computer that
/// is really lost counts as seen after the recovery. Too little would lock
/// somebody out of their own conversations, too much only delays the notice that
/// the other computer is still in use.
const CLOCK_MARGIN_MS: u64 = 60 * 60 * 1000;

#[derive(Debug, PartialEq, Eq)]
pub(super) enum Place {
    /// This computer has its history and didn't hand it off.
    ThisComputer,
    /// It was given to another computer, here or by its last holder.
    MovedAway,
    /// Nobody goes on with it, so a restored copy may.
    Free,
    /// The computer with this ID has it.
    AnotherComputer([u8; 16]),
    /// This computer has no history of it, and the account has no copy.
    Nowhere,
}

/// What this computer knows without the cloud. A conversation that is about to
/// arrive counts as here: nobody else can take it any more.
pub(super) fn here(store: &EngramStore, session: [u8; 16]) -> Result<Option<Place>> {
    Ok(match store.session_cut_fence(session).map_err(storage)? {
        Some((_, true)) => Some(Place::MovedAway),
        Some((_, false)) => Some(Place::ThisComputer),
        None if store.session_has_history(session).map_err(storage)? => Some(Place::ThisComputer),
        None => None,
    })
}

/// Where the account has the conversation, for a computer without a history of
/// it. `module` is the caller, whose data may come from another computer's
/// backup. Returns the container that the answer is about.
pub(super) fn in_cloud(
    state: &EngramState,
    ks: &Keystore,
    store: &EngramStore,
    target: &CloudTarget,
    session: [u8; 16],
    module: Option<&str>,
) -> Result<(Place, Option<ObservedContainer>)> {
    let container = read_with_moved_and_tail(target, ks.account_id, session)
        .map_err(|e| storage(format!("{e:?}")))?;
    let Some(found) = container.as_ref().map(|view| &view.container) else {
        return Ok((Place::Nowhere, None));
    };
    let holder = found.holder_device.0;
    let given_to = found.handoff_to.map(|device| device.0);
    if given_to.is_some_and(|device| device != ks.device_pseudonym) || found.moved == Some(true) {
        return Ok((Place::MovedAway, container));
    }
    let restored = module
        .map(|module| store.restored_authors(module))
        .transpose()
        .map_err(storage)?
        .is_some_and(|authors| authors.contains(&holder));
    let free = holder == ks.device_pseudonym
        || given_to.is_some()
        || restored
        || lost(store, found)?
        || !on_roster(state, ks, target, holder)?;
    let place = if free {
        Place::Free
    } else {
        Place::AnotherComputer(holder)
    };
    Ok((place, container))
}

/// Whether the holder was on the list when this computer recovered the account,
/// and hasn't renewed its lease since then.
fn lost(store: &EngramStore, container: &Container) -> Result<bool> {
    let recovered = store
        .lost_at_recovery(container.holder_device.0)
        .map_err(storage)?;
    Ok(recovered.is_some_and(|at| {
        // A renewal just before the recovery still ends up to one lease later.
        let last_seen_before = at.saturating_add(LEASE_TTL_MS + CLOCK_MARGIN_MS);
        container.holder_lease_expires_at <= last_seen_before
    }))
}

/// Refuse to write a conversation that has no history here and lives elsewhere.
/// Returns its container otherwise.
pub(super) fn require_free(
    state: &EngramState,
    ks: &Keystore,
    store: &EngramStore,
    target: &CloudTarget,
    session: [u8; 16],
    module: Option<&str>,
) -> Result<Option<ObservedContainer>> {
    match in_cloud(state, ks, store, target, session, module)? {
        (Place::MovedAway | Place::AnotherComputer(_), _) => Err(refusal("container_handed_off")),
        (_, container) => Ok(container),
    }
}

pub(crate) fn needs_cloud_history(store: &EngramStore, session: [u8; 16]) -> Result<bool> {
    Ok(here(store, session)?.is_none()
        && !store.session_has_old_container(session).map_err(storage)?)
}

fn waiting_for_history(state: &EngramState, session: [u8; 16]) -> bool {
    state.session_background.cloud_history_pending(session)
        || state.session_verification_pending(session)
}

fn recover(
    state: &EngramState,
    ks: &Keystore,
    session: [u8; 16],
    module: Option<&str>,
    container: Option<ObservedContainer>,
) -> bool {
    if !container.is_some_and(|found| found.has_history()) {
        return false;
    }
    state
        .session_background
        .request_cloud_history(CloudHistoryRequest {
            session,
            account: ks.account_id,
            device: ks.device_pseudonym,
            module: module.map(str::to_owned),
        });
    true
}

/// A zero local end is not a successful deletion until the cloud has said
/// whether it holds this computer's conversation.
pub(super) fn prepare_discard(
    state: &EngramState,
    store: &EngramStore,
    session: [u8; 16],
    stream: &str,
) -> Result<()> {
    if !needs_cloud_history(store, session)? {
        return Ok(());
    }
    let Some(ks) = checked_enrollment(state)? else {
        return Ok(());
    };
    let retry = || refusal("lease_acquiring");
    if waiting_for_history(state, session) {
        return Err(retry());
    }
    let target = state.session_door_cloud_target(&ks).map_err(|_| retry())?;
    let module = module_of(stream);
    let (place, container) =
        in_cloud(state, &ks, store, &target, session, module).map_err(|_| retry())?;
    if place == Place::Free && recover(state, &ks, session, module, container) {
        return Err(retry());
    }
    Ok(())
}

/// Look for all the missing containers before starting a seal transaction.
/// A cloud container with a head token has history, but the container does
/// not name its streams. The ordinary seal checks each stream after import.
pub(crate) fn prepare_cut(
    state: &EngramState,
    store: &EngramStore,
    items: &[CutItem],
) -> Result<()> {
    let mut missing = Vec::new();
    for item in items {
        if needs_cloud_history(store, item.session_ref)? {
            missing.push(item);
        }
    }
    if missing.is_empty() {
        return Ok(());
    }
    let Some(ks) = checked_enrollment(state)? else {
        return Ok(());
    };
    let mut waiting = false;
    let mut target = None;
    for item in missing {
        let session = item.session_ref;
        if waiting_for_history(state, session) {
            waiting = true;
            continue;
        }
        let target = target.get_or_insert_with(|| state.session_door_cloud_target(&ks));
        let target = target.as_ref().map_err(|_| refusal("unavailable"))?;
        let module = module_of(&item.stream);
        match in_cloud(state, &ks, store, target, session, module) {
            Ok((Place::Free, container)) => {
                waiting |= recover(state, &ks, session, module, container)
            }
            Ok(_) => {}
            Err(_) => waiting = true,
        }
    }
    if waiting {
        return Err(refusal("unavailable"));
    }
    Ok(())
}

/// What to answer when a module starts at an offset that isn't the end of the
/// records here. Without a history here the end is 0, and a module would send
/// everything again from there. If the conversation lives elsewhere, it has to
/// hear that instead.
pub(super) fn wrong_offset(
    state: &EngramState,
    session: [u8; 16],
    stream: &str,
    mismatch: Value,
) -> Value {
    let check = || {
        let store = state.store.as_ref().ok_or_else(|| refusal("unavailable"))?;
        // A computer that may write to it now has it, also before its first byte.
        let held = writable_using(state, session, LeaseAccess::CheckOnly, None);
        if matches!(held, Ok(Some(_))) || here(store, session)?.is_some() {
            return Ok(());
        }
        let Some(ks) = checked_enrollment(state)? else {
            return Ok(());
        };
        if waiting_for_history(state, session) {
            return Err(refusal("lease_acquiring"));
        }
        let target = state
            .session_door_cloud_target(&ks)
            .map_err(|_| refusal("lease_unavailable"))?;
        let module = module_of(stream);
        let (place, container) = in_cloud(state, &ks, store, &target, session, module)?;
        match place {
            Place::MovedAway | Place::AnotherComputer(_) => Err(refusal("container_handed_off")),
            Place::Free
                if container.as_ref().is_some_and(|view| {
                    let found = &view.container;
                    view.has_history()
                        && found.holder_device.0 != ks.device_pseudonym
                        && found.handoff_to.is_none()
                        && !found.released
                        && found.holder_lease_unexpired
                }) =>
            {
                Err(refusal("lease_held_elsewhere"))
            }
            Place::Free if recover(state, &ks, session, module, container) => {
                Err(refusal("lease_acquiring"))
            }
            _ => Ok(()),
        }
    };
    check().err().unwrap_or(mismatch)
}

/// Whether the account lists `device`. This computer may not have heard yet
/// that a new one joined, so it reads the signed list again before it says no.
fn on_roster(
    state: &EngramState,
    ks: &Keystore,
    target: &CloudTarget,
    device: [u8; 16],
) -> Result<bool> {
    let lists = |ks: &Keystore| ks.roster_devices.iter().any(|(_, id)| *id == device);
    if lists(ks) {
        return Ok(true);
    }
    let kf = state
        .keystore
        .as_ref()
        .ok_or_else(|| refusal("unavailable"))?;
    crate::sync_chain(target, ks, kf).map_err(|(_, reason)| storage(reason))?;
    let current = checked_enrollment(state)?
        .filter(|current| {
            current.account_id == ks.account_id && current.device_pseudonym == ks.device_pseudonym
        })
        .ok_or_else(|| refusal("unavailable"))?;
    Ok(lists(&current))
}

fn computer_name(ks: &Keystore, target: &CloudTarget, device: [u8; 16]) -> Option<String> {
    device_name::known(&device).or_else(|| {
        let names = target.get_roster(&ks.account_id).ok()?;
        device_name::roster_names(ks, &names).remove(&device)
    })
}

/// `session.status`
pub(super) fn status(state: &EngramState, session: [u8; 16], stream: &str) -> Result<Value> {
    let store = state.store.as_ref().ok_or_else(|| refusal("unavailable"))?;
    let reply = |place: &str| json!({"sessionRef":crate::hex16(&session),"place":place});
    if let Some(older_copy) = store
        .session_old_container_status_for_display(session)
        .map_err(storage)?
    {
        let place = if matches!(here(store, session)?, Some(Place::MovedAway)) {
            "moved_away"
        } else {
            "this_computer"
        };
        let mut reply = reply(place);
        reply["cloudBackup"] = false.into();
        reply["olderCopyInBackup"] = older_copy.into();
        return Ok(reply);
    }
    match here(store, session)? {
        Some(Place::MovedAway) => return Ok(reply("moved_away")),
        Some(_) => return Ok(reply("this_computer")),
        None => {}
    }
    let Some(ks) = checked_enrollment(state)? else {
        return Ok(reply("none"));
    };
    let target = state
        .session_door_cloud_target(&ks)
        .map_err(|_| refusal("unavailable"))?;
    let (place, container) = in_cloud(state, &ks, store, &target, session, module_of(stream))?;
    let in_use = container
        .as_ref()
        .is_some_and(|c| !c.container.released && c.container.holder_lease_unexpired);
    Ok(match place {
        Place::Nowhere => reply("none"),
        Place::MovedAway => reply("moved_away"),
        Place::ThisComputer => reply("this_computer"),
        Place::Free => {
            let mut reply = reply("free");
            reply["inUse"] = in_use.into();
            reply
        }
        Place::AnotherComputer(holder) => {
            let mut reply = reply("another_computer");
            reply["inUse"] = in_use.into();
            if let Some(name) = computer_name(&ks, &target, holder) {
                reply["computerName"] = name.into();
            }
            reply
        }
    })
}

pub(super) fn module_of(stream: &str) -> Option<&str> {
    stream.strip_prefix("reserved:")
}
