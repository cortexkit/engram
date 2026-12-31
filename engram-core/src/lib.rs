//! engram-core — pure logic for CortexKit's zero-knowledge backup module.
//!
//! Everything in this crate is deterministic, side-effect-free logic:
//! the cryptographic envelope, canonical wire encodings, the manifest
//! DAG, and the cloud-plane state machines (modeled in-memory so the
//! schedule suites can exhaustively interleave them). No I/O, no subc
//! dependency, no network. The `engram-module` crate wires this into
//! the fleet.
//!
//! Public contracts for the wire formats and cloud-plane rules implemented
//! here are collected in `ARCHITECTURE.md` under "Deeper documents".

#![cfg_attr(not(test), deny(clippy::print_stderr, clippy::print_stdout))]

pub mod account;
#[cfg(feature = "client")]
pub mod allocator;
#[cfg(feature = "client")]
pub mod archive_file;
pub mod backup_source;
#[cfg(feature = "capture-db")]
pub mod capture_db;
#[cfg(feature = "client")]
pub mod catalog;
#[cfg(feature = "client")]
pub mod catalog_placement;
pub mod chunker;
pub mod client_ops;
pub mod cloud;
pub mod commit;
pub mod control;
pub mod cut;
#[cfg(feature = "client")]
pub mod dedup;
pub mod device_name;
#[cfg(feature = "client")]
pub mod durability;
pub mod enrollment;
pub mod envelope;
#[cfg(feature = "client")]
pub mod filetree_pack;
#[cfg(feature = "client")]
pub mod hub_cut;
pub mod jwt;
#[cfg(not(target_arch = "wasm32"))]
pub mod low_priority;
#[cfg(all(feature = "client", target_os = "macos"))]
pub mod macos_network;
#[cfg(feature = "client")]
pub mod native_paths;
#[cfg(feature = "capture-db")]
pub mod page_exclude;
pub mod path_identity;
#[cfg(feature = "client")]
pub mod private_fs;
#[cfg(feature = "client")]
pub mod publish;
pub mod recovery_derivation;
pub mod reference_budget;
pub mod repo_backup;
#[cfg(feature = "client")]
pub mod restore;
#[cfg(feature = "client")]
mod restore_fs;
#[cfg(feature = "client")]
pub mod restore_handoff;
#[cfg(feature = "client")]
pub mod restore_inventory;
pub mod restore_preview;
#[cfg(all(feature = "client", windows))]
mod restore_windows;
pub mod roots;
pub mod saturation;
pub mod scheduler;
pub mod session_index;
pub mod session_plane;
#[cfg(feature = "client")]
pub mod session_prefix_note;
pub mod signed_req;
#[cfg(feature = "client")]
pub mod staging;
#[cfg(test)]
mod test_heap;
pub mod ulid;
#[cfg(feature = "client")]
pub mod volume_identity;
#[cfg(all(feature = "client", windows))]
pub mod windows_file;
#[cfg(all(feature = "client", windows))]
pub mod windows_network;
#[cfg(feature = "client")]
pub mod windows_power;
pub mod wire_hex;
pub mod worker_token;
pub mod wrapper;
pub mod wrapper_put;

/// Test teardown must not turn a capture deadlock into an unbounded suite hang.
#[cfg(test)]
pub(crate) fn join_test_thread<T>(thread: std::thread::JoinHandle<T>) -> std::thread::Result<T> {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    while !thread.is_finished() {
        assert!(
            std::time::Instant::now() < deadline,
            "fixture thread never completed"
        );
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    thread.join()
}

/// Object format constants pinned by `ENGRAM_FMT = 1` and shared framing constants.
///
/// A change to any value here is a format break and requires a new format
/// version: the format version pins the entire encoding and crypto suite,
/// and nothing is negotiated.
pub mod fmt {
    /// The current object format version. Recovery wrappers are versioned separately.
    pub const ENGRAM_FMT: u8 = 1;

    /// Object header magic ("ENGR").
    pub const OBJECT_MAGIC: [u8; 4] = *b"ENGR";

    /// Recovery wrapper magic ("ENGW") — its own frame, never an object.
    pub const WRAPPER_MAGIC: [u8; 4] = *b"ENGW";

    /// Object header length: magic 4 + fmt 1 + object_type 1 +
    /// key_epoch 4 + encoding_id 1 + nonce 24 + ct_len 8.
    pub const OBJECT_HEADER_LEN: usize = 43;

    /// Plaintext length prefix inside every object: encoded_len u64 +
    /// raw_len u64.
    pub const PLAINTEXT_PREFIX_LEN: usize = 16;

    /// AEAD tag length (XChaCha20-Poly1305).
    pub const TAG_LEN: usize = 16;
}
