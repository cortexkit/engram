//! First-computer setup for cloud backup.

#![allow(dead_code)]

mod account;
mod coordinator;
mod flow;
mod vault;

pub(crate) use coordinator::SetupCoordinator;
