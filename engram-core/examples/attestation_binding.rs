//! Recompute the three values an engram-enable attestation binds, from the
//! LIVE keystore, using the same functions the gateway checks against.
//!
//! The attestation binds one specific wrapper and one specific genesis record.
//! If the values a ceremony was started with came from an earlier enrollment,
//! the mint succeeds, the attestation verifies, and the gateway refuses the
//! genesis for naming a different record -- a refusal that is currently
//! swallowed by the client's 409 arm. Recomputing them locally is the only way
//! to tell a stale binding from a live one without spending a tap.
use std::path::PathBuf;

#[path = "support/cli.rs"]
mod cli;

/// base64url without padding, written out rather than pulled in as a
/// dependency for one call site in a diagnostic.
fn b64(bytes: &[u8]) -> String {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let b = [
            chunk[0],
            chunk.get(1).copied().unwrap_or(0),
            chunk.get(2).copied().unwrap_or(0),
        ];
        let n = ((b[0] as u32) << 16) | ((b[1] as u32) << 8) | b[2] as u32;
        let take = chunk.len() + 1;
        for i in 0..take {
            out.push(ALPHABET[((n >> (18 - 6 * i)) & 0x3f) as usize] as char);
        }
    }
    out
}

fn main() {
    // `--help` prints usage before the live keystore is opened, and an
    // unknown option is refused by name.
    const USAGE: &str = "usage: attestation_binding [--help]\nRecompute the engram-enable attestation binding from the live keystore.";
    let args: Vec<String> = std::env::args().skip(1).collect();
    cli::check_help(&args, USAGE);
    for arg in &args {
        if arg.starts_with('-') {
            cli::refuse_unknown(arg);
        }
    }
    let path = PathBuf::from(std::env::var("HOME").unwrap())
        .join(".local/share/cortexkit/engram/keystore.json");
    let raw = std::fs::read_to_string(&path).expect("keystore");
    let ks: serde_json::Value = serde_json::from_str(&raw).expect("keystore json");

    let bytes = |key: &str| -> Vec<u8> {
        ks[key]
            .as_array()
            .unwrap_or_else(|| panic!("{key} missing"))
            .iter()
            .map(|v| v.as_u64().unwrap() as u8)
            .collect()
    };

    let wrapper_locator = bytes("wrapper_locator");
    let wrapper_wire = bytes("wrapper_wire");
    let genesis_wire = bytes("genesis_wire");

    println!("wrapper_locator      = {}", b64(&wrapper_locator));
    println!(
        "wrapper_ct_hash      = {}",
        b64(blake3::hash(&wrapper_wire).as_bytes())
    );

    // genesis_hash is the CONTROL RECORD's hash, not a hash of the wire bytes.
    // Decoding first is what makes this comparable to the gateway's check.
    match engram_core::control::record_from_bytes(&genesis_wire) {
        Some(record) => {
            let hash = engram_core::control::record_hash(&record);
            println!("genesis_hash         = {}", b64(&hash));
        }
        None => println!("genesis_hash         = <genesis_wire did not decode>"),
    }
}
