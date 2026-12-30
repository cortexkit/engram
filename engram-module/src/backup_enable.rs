//! First-computer setup for cloud backup.

mod account;
mod calls;
mod coordinator;
mod flow;
mod join;
mod key_refresh;
mod own_entry;
mod vault;

#[cfg(test)]
mod contract_samples;

pub(crate) use calls::{
    handle, observe, off_setup, overview_setup, setup_scope, show_invitation, start_recovery,
    CANCEL, ENABLE,
};
pub(crate) use coordinator::Setup;
pub(crate) use coordinator::SetupCoordinator;
pub(crate) use join::JOIN;
pub(crate) use key_refresh::{run as refresh_keys, KeyRefresh};
pub(crate) use own_entry::{shares_its_entry, start as ask_for_own_entry};
