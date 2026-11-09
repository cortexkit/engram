//! In-memory models of the cloud plane (design §7, §12, §16).
//!
//! The account and session gateways are deterministic state machines. Their
//! shells persist prepared drains and perform network delivery; this crate
//! contains no I/O.

pub mod account;
pub mod device_stream;
pub mod explore;
pub mod gateway;
pub mod reclamation;
pub mod reconstruction;
pub mod rows;
pub mod session_gateway;
pub mod session_lease;
pub mod sync;
pub mod token;
pub mod types;
pub mod v3;

pub use crate::roots;
