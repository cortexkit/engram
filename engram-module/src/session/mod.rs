//! Session-plane drivers.  The module owns persistence and scheduling; the
//! core crate owns the lease transition and token wire rules.
pub mod lease_driver;
pub mod records;
pub mod state;
pub mod writer;
