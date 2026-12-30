//! Optional sealed metadata for a single authenticated manifest.
//!
//! The Worker checks only the transport shape. Readers decrypt and verify the
//! record with the exact key that authenticated the manifest signature.

pub const HEADER_NAME: &str = "x-engram-backup-source";
pub const METADATA_KEY: &str = "backup-source";

const NONCE_LEN: usize = 24;
const SOURCE_LEN: usize = 33;
const SIGNATURE_LEN: usize = 64;
pub const SEALED_LEN: usize = NONCE_LEN + SOURCE_LEN + SIGNATURE_LEN + crate::fmt::TAG_LEN;

/// A shape check only; it does not authenticate any bytes.
pub fn is_valid_transport(value: &str) -> bool {
    crate::wire_hex::decode::<SEALED_LEN>(value).is_some()
}

#[cfg(feature = "client")]
pub use client::{encode_transport, open, seal, BackupSource, SealError};

#[cfg(feature = "client")]
mod client;
