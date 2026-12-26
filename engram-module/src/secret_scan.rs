//! A test scan for key bytes in the files engram writes.
//!
//! Keys must live only in the vault, so a test that knows its keys can scan
//! every file engram wrote and expect to find none of them. A key could reach
//! a file in more than one encoding, so each is searched for as raw bytes, as
//! the decimal integer array `serde_json` writes for a byte array (compact or
//! pretty), as lowercase and uppercase hex, and as standard and URL-safe
//! base64 at each of the three byte alignments a key can have inside a longer
//! base64 text. The daemon unit tests and the integration tests share this
//! file.

use std::collections::HashMap;
use std::io;
use std::path::{Path, PathBuf};

use base64::Engine as _;

/// The length of the prefix every search pattern is indexed by. Every
/// encoding of a 32-byte key is longer than this.
const PREFIX: usize = 16;

/// One key found in one file.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct Finding {
    pub(crate) path: PathBuf,
    /// The name the test gave the key; the key bytes are never reported.
    pub(crate) secret: String,
    pub(crate) encoding: &'static str,
}

struct Pattern {
    secret: usize,
    encoding: &'static str,
    bytes: Vec<u8>,
    /// Searched in the file with ASCII whitespace removed, so that a pretty
    /// printed integer array matches its compact form.
    in_stripped: bool,
}

/// Every encoding searched for, by name, for one key.
fn encodings(secret: &[u8]) -> Vec<(&'static str, Vec<u8>, bool)> {
    let mut out = vec![
        ("raw bytes", secret.to_vec(), false),
        (
            "serde_json integer array",
            secret
                .iter()
                .map(u8::to_string)
                .collect::<Vec<_>>()
                .join(",")
                .into_bytes(),
            true,
        ),
        ("lowercase hex", hex(secret, b"0123456789abcdef"), false),
        ("uppercase hex", hex(secret, b"0123456789ABCDEF"), false),
    ];
    // Inside a longer base64 text the key starts at some offset modulo three,
    // which changes every character. For each offset, keep only the characters
    // of the 3-byte groups that lie wholly inside the key: those depend on
    // nothing around it.
    for (name, engine) in [
        ("base64", &base64::engine::general_purpose::STANDARD),
        (
            "url-safe base64",
            &base64::engine::general_purpose::URL_SAFE,
        ),
    ] {
        for offset in 0..3 {
            let mut shifted = vec![0u8; offset];
            shifted.extend_from_slice(secret);
            let text = engine.encode(&shifted).into_bytes();
            let first_group = offset.div_ceil(3);
            let end_group = (offset + secret.len()) / 3;
            out.push((name, text[first_group * 4..end_group * 4].to_vec(), false));
        }
    }
    out
}

fn hex(bytes: &[u8], digits: &[u8; 16]) -> Vec<u8> {
    bytes
        .iter()
        .flat_map(|byte| {
            [
                digits[usize::from(byte >> 4)],
                digits[usize::from(byte & 15)],
            ]
        })
        .collect()
}

/// Every named key found in the file at `path`, in any encoding.
pub(crate) fn scan_file(path: &Path, secrets: &[(String, impl AsRef<[u8]>)]) -> Vec<Finding> {
    let body =
        std::fs::read(path).unwrap_or_else(|error| panic!("scan {}: {error}", path.display()));
    scan_contents(path, &body, secrets)
}

fn scan_contents(path: &Path, body: &[u8], secrets: &[(String, impl AsRef<[u8]>)]) -> Vec<Finding> {
    let stripped = body
        .iter()
        .copied()
        .filter(|byte| !byte.is_ascii_whitespace())
        .collect::<Vec<_>>();
    let patterns = secrets
        .iter()
        .enumerate()
        .flat_map(|(secret, (_, bytes))| {
            encodings(bytes.as_ref())
                .into_iter()
                .map(move |(encoding, bytes, in_stripped)| Pattern {
                    secret,
                    encoding,
                    bytes,
                    in_stripped,
                })
        })
        .collect::<Vec<_>>();
    let mut found = Vec::new();
    for (text, stripped_text) in [(body, false), (&stripped, true)] {
        let mut by_prefix: HashMap<&[u8], Vec<&Pattern>> = HashMap::new();
        for pattern in patterns.iter().filter(|p| p.in_stripped == stripped_text) {
            assert!(
                pattern.bytes.len() >= PREFIX,
                "a key shorter than the scan's prefix"
            );
            by_prefix
                .entry(&pattern.bytes[..PREFIX])
                .or_default()
                .push(pattern);
        }
        for (at, window) in text.windows(PREFIX).enumerate() {
            let Some(candidates) = by_prefix.get(window) else {
                continue;
            };
            for pattern in candidates {
                if text[at..].starts_with(&pattern.bytes) {
                    found.push(Finding {
                        path: path.to_path_buf(),
                        secret: secrets[pattern.secret].0.clone(),
                        encoding: pattern.encoding,
                    });
                }
            }
        }
    }
    found.sort();
    found.dedup();
    found
}

/// Every named key found in any regular file under `root`. Symbolic links
/// are not followed, so the scan stays inside `root`.
pub(crate) fn scan_tree(root: &Path, secrets: &[(String, impl AsRef<[u8]>)]) -> Vec<Finding> {
    scan_tree_with(root, secrets, None, |path| std::fs::read(path))
}

/// A live scan may defer only the known store lease, and only when Windows
/// refuses a read because it is locked. The fixture must scan again after
/// releasing the lease.
pub(crate) fn scan_live_tree(
    root: &Path,
    secrets: &[(String, impl AsRef<[u8]>)],
    store_lease: &Path,
) -> Vec<Finding> {
    assert_store_lease_present(store_lease);
    scan_tree_with(
        root,
        secrets,
        cfg!(windows).then_some(store_lease),
        |path| std::fs::read(path),
    )
}

pub(crate) fn scan_tree_with(
    root: &Path,
    secrets: &[(String, impl AsRef<[u8]>)],
    deferred_store_lease: Option<&Path>,
    read: impl Fn(&Path) -> io::Result<Vec<u8>>,
) -> Vec<Finding> {
    const ERROR_LOCK_VIOLATION: i32 = 33;
    let mut found = Vec::new();
    let mut pending = vec![root.to_path_buf()];
    while let Some(dir) = pending.pop() {
        let entries = std::fs::read_dir(&dir)
            .unwrap_or_else(|error| panic!("scan {}: {error}", dir.display()));
        for entry in entries {
            let entry = entry.unwrap();
            let path = entry.path();
            let kind = entry.file_type().unwrap();
            if kind.is_dir() {
                pending.push(path);
            } else if kind.is_file() {
                match read(&path) {
                    Ok(body) => found.extend(scan_contents(&path, &body, secrets)),
                    Err(error)
                        if deferred_store_lease == Some(path.as_path())
                            && error.raw_os_error() == Some(ERROR_LOCK_VIOLATION) => {}
                    Err(error) => panic!("scan {}: {error}", path.display()),
                }
            }
        }
    }
    found.sort();
    found
}

/// Derive the exact lease filename using the library in an empty directory,
/// without guessing from the files that the fixture later needs to scan.
pub(crate) fn sqlite_store_lease(dir: &Path, module: &str, namespace: &str) -> PathBuf {
    use cortexkit_lease::{FileLeaseStore, LeaseKey, LeaseStore};

    let example = tempfile::tempdir().unwrap();
    let lease = FileLeaseStore::new(example.path())
        .acquire(&LeaseKey::new(module, "sqlite", namespace))
        .unwrap();
    let mut files = std::fs::read_dir(example.path()).unwrap();
    let name = files.next().unwrap().unwrap().file_name();
    assert!(files.next().is_none());
    drop(lease);
    dir.join(name)
}

/// Unlocking leaves the lease file behind. Assert the complete scan can see
/// it rather than silently accepting a missing or substituted file.
pub(crate) fn assert_store_lease_present(path: &Path) {
    assert!(
        std::fs::symlink_metadata(path).is_ok_and(|entry| entry.file_type().is_file()),
        "expected store lease at {}",
        path.display()
    );
}

/// How many regular files a complete scan reads under `root`.
pub(crate) fn file_count(root: &Path) -> usize {
    let mut count = 0;
    let mut pending = vec![root.to_path_buf()];
    while let Some(dir) = pending.pop() {
        for entry in std::fs::read_dir(&dir).unwrap() {
            let entry = entry.unwrap();
            let kind = entry.file_type().unwrap();
            if kind.is_dir() {
                pending.push(entry.path());
            } else if kind.is_file() {
                count += 1;
            }
        }
    }
    count
}
