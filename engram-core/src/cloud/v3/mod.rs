//! Shared v3 formats and pure functions, available to both the daemon and Worker.
//!
//! Binary integers are unsigned little-endian except the publication commitment
//! chain's inherited big-endian framing. Object ids retain their byte order, so
//! sorting ids agrees with sorting their lowercase R2 keys.

pub mod claim;
pub mod closure;
mod codec;
pub mod decide;
pub mod genset;
pub mod idset;
pub mod journal;
pub mod journal_wire;
pub mod lease_wire;
pub mod mirror;
pub mod publication;
pub mod publish_wire;
pub mod refusal;
pub mod session;
pub mod session_wire;
pub mod store;

pub type Id = [u8; 16];
pub type Digest = [u8; 16];
