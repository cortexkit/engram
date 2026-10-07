//! Tests must never run cargo's `ck-engram` build under its production name.
//!
//! On this machine a `ck-*` process means a placed production binary. Every
//! test spawn goes through `support::ckdev_engram`, which runs a `ckdev-engram`
//! hard link. This scan fails on any other way of reaching the cargo build:
//! its path variable, or a `target/<profile>/ck-` path written out.

use std::path::{Path, PathBuf};

/// Written split so this file does not match its own scan.
fn needles() -> [String; 3] {
    [
        format!("CARGO_BIN_EXE_{}", "ck-"),
        format!("target/debug/{}", "ck-"),
        format!("target/release/{}", "ck-"),
    ]
}

/// Line numbers (1-based) that reach the cargo build outside the helper.
/// `helper_file` marks the one file whose `fn ckdev_engram` body is allowed.
fn violations(source: &str, helper_file: bool) -> Vec<usize> {
    let needles = needles();
    let mut inside_helper = false;
    let mut found = Vec::new();
    for (index, line) in source.lines().enumerate() {
        if helper_file && line.starts_with("pub(crate) fn ckdev_engram(") {
            inside_helper = true;
        }
        let hit = needles.iter().any(|needle| line.contains(needle.as_str()));
        if hit && !inside_helper {
            found.push(index + 1);
        }
        if inside_helper && line == "}" {
            inside_helper = false;
        }
    }
    found
}

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            rust_files(&path, out);
        } else if path.extension().is_some_and(|ext| ext == "rs") {
            out.push(path);
        }
    }
}

#[test]
fn every_test_spawn_runs_the_ckdev_name() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let helper = root.join("tests/support/mod.rs");
    let mut files = Vec::new();
    rust_files(&root.join("tests"), &mut files);
    rust_files(&root.join("src"), &mut files);
    // A scan that read nothing would pass vacuously.
    assert!(files.len() >= 5, "scanned only {} files", files.len());
    assert!(files.contains(&helper), "the helper file was not scanned");
    let mut bad = Vec::new();
    for file in &files {
        let source = std::fs::read_to_string(file).unwrap();
        for line in violations(&source, file == &helper) {
            bad.push(format!("{}:{line}", file.display()));
        }
    }
    assert!(
        bad.is_empty(),
        "spawn cargo's ck-engram through support::ckdev_engram, not directly: {bad:?}"
    );
}

/// The matcher must see each way in, including one right after the helper.
#[test]
fn the_scan_catches_planted_violations() {
    let needle = &needles()[0];
    let direct = format!("    let mut c = Command::new(env!(\"{needle}engram\"));\n");
    assert_eq!(violations(&direct, false), vec![1]);
    let written = format!("    let p = \"{}engram\";\n", needles()[1]);
    assert_eq!(violations(&written, false), vec![1]);
    let helper = format!(
        "pub(crate) fn ckdev_engram() -> &'static Path {{\n    let built = env!(\"{needle}engram\");\n}}\nfn other() {{\n    let x = env!(\"{needle}engram\");\n}}\n"
    );
    // Allowed inside the helper, refused one function later.
    assert_eq!(violations(&helper, true), vec![5]);
    // The same text outside the helper file is refused at both sites.
    assert_eq!(violations(&helper, false), vec![2, 5]);
}
