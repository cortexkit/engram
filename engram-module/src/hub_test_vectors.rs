use std::path::Path;

use serde_json::Value;
use sha2::{Digest, Sha256};

/// Verify the entire pinned pack before using any of its cases.
pub(crate) fn json(pack: &str, file: &str) -> Value {
    serde_json::from_slice(&bytes(pack, file)).unwrap()
}

pub(crate) fn bytes(pack: &str, file: &str) -> Vec<u8> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/vectors")
        .join(pack);
    let manifest = std::fs::read_to_string(root.join("SHA256SUMS")).unwrap();
    let mut selected = None;
    for line in manifest.lines() {
        let (expected, name) = line.split_once("  ").unwrap();
        let bytes = std::fs::read(root.join(name)).unwrap();
        let actual = format!("{:x}", Sha256::digest(&bytes));
        assert_eq!(actual, expected, "pinned vector {pack}/{name} changed");
        if name == file {
            selected = Some(bytes);
        }
    }
    selected.expect("requested file in pinned SHA256SUMS")
}
