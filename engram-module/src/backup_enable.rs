//! First-computer setup for cloud backup.

mod account;
mod calls;
mod coordinator;
mod flow;
mod vault;

#[cfg(test)]
mod contract_samples;

pub(crate) use calls::{handle, observe, overview_setup, start_recovery, CANCEL, ENABLE};
pub(crate) use coordinator::Setup;
pub(crate) use coordinator::SetupCoordinator;
