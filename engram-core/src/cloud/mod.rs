//! In-memory models of the cloud plane.
//!
//! The account and session gateways are deterministic state machines. Their
//! callers apply the returned effects and do the network delivery; this crate
//! contains no I/O.

pub mod explore;
pub mod gateway;
pub mod rows;
pub mod session_gateway;
pub mod session_lease;
pub mod sync;
pub mod token;
pub mod types;
pub mod v3;

pub use crate::roots;
