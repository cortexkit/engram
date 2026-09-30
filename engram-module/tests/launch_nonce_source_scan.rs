#![forbid(unsafe_code)]

//! No shipped engram code reads the subc launch nonce by itself.
//!
//! The daemon hands the nonce over once, on a descriptor, and also in the
//! `SUBC_LAUNCH_NONCE` environment variable. The only correct reader is
//! `subc_os::launch_nonce::launch_nonce()`, which takes the descriptor once
//! and caches it for the process. The daemon still sets the environment
//! copy while modules move over and has announced it will stop. Any other reader of either variable
//! (`SUBC_LAUNCH_NONCE`, `SUBC_LAUNCH_NONCE_FD`, or the `subc_protocol` and
//! `subc_os` constants naming them) either stops working when the
//! environment copy goes, or reads a descriptor the accessor has already
//! consumed. A module that reports `launch_nonce_source: fd` can still have
//! such a reader on a path its HELLO never takes, so this scans the source.

use std::path::{Path, PathBuf};

/// The `src/` trees of every crate that ships. Tests, examples and the test
/// harness crate are not scanned: they may set these variables to drive the
/// module the way the daemon does.
const SHIPPED_SRC_TREES: [&str; 4] = [
    "engram-core/src",
    "engram-store/src",
    "engram-module/src",
    "engram-worker/src",
];

/// Substrings that name either variable: the literals themselves, and the
/// constants `subc_protocol::SUBC_LAUNCH_NONCE_ENV`,
/// `subc_os::launch_nonce::LAUNCH_NONCE_ENV` and
/// `subc_os::launch_nonce::LAUNCH_NONCE_FD_ENV` (also re-exported at the
/// `subc_os` root).
const FORBIDDEN: [&str; 3] = ["SUBC_LAUNCH_NONCE", "LAUNCH_NONCE_ENV", "LAUNCH_NONCE_FD"];

/// The accessor call, and the only files allowed to make it: the startup read
/// for HELLO in `main.rs`, and the owner-call identity in `restore_unit.rs`.
const ACCESSOR_CALL: &str = "launch_nonce::launch_nonce(";
const ACCESSOR_SITES: [&str; 2] = [
    "engram-module/src/main.rs",
    "engram-module/src/restore_unit.rs",
];

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("engram-module sits in the workspace root")
        .to_path_buf()
}

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let entries =
        std::fs::read_dir(dir).unwrap_or_else(|error| panic!("{}: {error}", dir.display()));
    for entry in entries {
        let path = entry.unwrap().path();
        if path.is_dir() {
            rust_files(&path, out);
        } else if path.extension().is_some_and(|ext| ext == "rs") {
            out.push(path);
        }
    }
}

/// A line that is only a comment. Prose may name the variables; code may not.
/// A comment trailing code is scanned with its code, which can only produce a
/// false alarm, never hide a read.
fn is_comment(line: &str) -> bool {
    let line = line.trim_start();
    line.starts_with("//") || line.starts_with("/*") || line.starts_with('*')
}

/// Every non-comment line under `root`'s scanned trees that names a nonce
/// variable, and every accessor call outside the allowed files, as
/// `path:line: text` with paths relative to `root`.
fn scan(root: &Path, trees: &[&str], accessor_sites: &[&str]) -> Vec<String> {
    let mut findings = Vec::new();
    for tree in trees {
        let mut files = Vec::new();
        rust_files(&root.join(tree), &mut files);
        files.sort();
        for file in files {
            let relative = file
                .strip_prefix(root)
                .unwrap()
                .to_string_lossy()
                .replace('\\', "/");
            let text = std::fs::read_to_string(&file).unwrap();
            for (index, line) in text.lines().enumerate() {
                if is_comment(line) {
                    continue;
                }
                let names_variable = FORBIDDEN.iter().any(|name| line.contains(name));
                let stray_accessor =
                    line.contains(ACCESSOR_CALL) && !accessor_sites.contains(&relative.as_str());
                if names_variable || stray_accessor {
                    findings.push(format!("{relative}:{}: {}", index + 1, line.trim()));
                }
            }
        }
    }
    findings
}

#[test]
fn shipped_source_reads_the_launch_nonce_only_through_the_accessor() {
    let root = workspace_root();
    let findings = scan(&root, &SHIPPED_SRC_TREES, &ACCESSOR_SITES);
    assert!(
        findings.is_empty(),
        "read the launch nonce only through subc_os::launch_nonce::launch_nonce(), \
         and only from the files listed in ACCESSOR_SITES:\n{}",
        findings.join("\n")
    );
    // The allowed files must still make the call; otherwise the list above
    // is permitting sites that no longer exist.
    for site in ACCESSOR_SITES {
        let text = std::fs::read_to_string(root.join(site)).unwrap();
        assert!(
            text.contains(ACCESSOR_CALL),
            "{site} no longer calls the accessor; update ACCESSOR_SITES"
        );
    }
}

/// The scan finds what it is for: a planted direct read of each variable and
/// constant, and an accessor call in a file not on the list, while prose in a
/// comment and an allowed accessor call pass.
#[test]
fn the_scan_finds_planted_direct_reads() {
    let root = std::env::temp_dir().join(format!(
        "engram-nonce-scan-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let src = root.join("crate/src");
    std::fs::create_dir_all(src.join("nested")).unwrap();
    std::fs::write(
        src.join("allowed.rs"),
        "// SUBC_LAUNCH_NONCE is named in prose only.\n\
         fn read() { let _ = subc_os::launch_nonce::launch_nonce(); }\n",
    )
    .unwrap();
    std::fs::write(
        src.join("nested/planted.rs"),
        "fn a() { let _ = std::env::var(\"SUBC_LAUNCH_NONCE\"); }\n\
         fn b() { let _ = std::env::var_os(\"SUBC_LAUNCH_NONCE_FD\"); }\n\
         fn c() { let _ = std::env::var(subc_protocol::SUBC_LAUNCH_NONCE_ENV); }\n\
         fn d() { let _ = std::env::var(subc_os::launch_nonce::LAUNCH_NONCE_ENV); }\n\
         fn e() { let _ = std::env::var(subc_os::LAUNCH_NONCE_FD_ENV); }\n\
         fn f() { let _ = subc_os::launch_nonce::launch_nonce(); }\n",
    )
    .unwrap();

    let findings = scan(&root, &["crate/src"], &["crate/src/allowed.rs"]);
    let _ = std::fs::remove_dir_all(&root);

    let lines: Vec<&str> = findings
        .iter()
        .map(|finding| finding.split(": ").next().unwrap())
        .collect();
    assert_eq!(
        lines,
        [
            "crate/src/nested/planted.rs:1",
            "crate/src/nested/planted.rs:2",
            "crate/src/nested/planted.rs:3",
            "crate/src/nested/planted.rs:4",
            "crate/src/nested/planted.rs:5",
            "crate/src/nested/planted.rs:6",
        ],
        "{findings:#?}"
    );
}
