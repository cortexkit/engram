//! Help behavior for `engram-core` example tools.
//!
//! `--help` and `-h` print usage and exit 0 before anything is opened, and an
//! unknown option is refused by name with exit 2. Building every core example
//! in a test is slow, so this covers only `catalog_check`, the catalog
//! checker module owners run on their descriptors.

use std::path::{Path, PathBuf};
use std::process::Command;

fn run(bin: &Path, args: &[&str]) -> (i32, String, String) {
    let output = Command::new(bin)
        .args(args)
        .env_clear()
        .output()
        .expect("spawn example");
    (
        output.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&output.stdout).into_owned(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
}

fn example_bin(package: &str, name: &str) -> PathBuf {
    let manifest = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let workspace_root = manifest
        .parent()
        .expect("package sits in workspace")
        .to_path_buf();
    let target_dir = std::env::var("CARGO_TARGET_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|_| workspace_root.join("target"));
    #[cfg(not(windows))]
    let bin = target_dir.join("debug").join("examples").join(name);
    #[cfg(windows)]
    let bin = {
        let mut stamped = target_dir.join("debug").join("examples").join(name);
        stamped.set_extension("exe");
        stamped
    };
    // Always rebuild so the binary under test includes the working tree's
    // help handling, not a stale copy from an earlier build.
    let status = Command::new("cargo")
        .args(["build", "--locked", "-p", package, "--example", name])
        .status()
        .expect("cargo builds the example");
    assert!(status.success(), "building example {name} failed");
    assert!(bin.exists(), "example binary missing: {}", bin.display());
    bin
}

#[test]
fn core_examples_print_help_and_refuse_unknown() {
    let bin = example_bin("engram-core", "catalog_check");
    let (code, stdout, _) = run(&bin, &["--help"]);
    assert_eq!(code, 0, "catalog_check --help exits 0");
    assert!(!stdout.is_empty(), "catalog_check --help prints usage");
    let (code, _, _) = run(&bin, &["-h"]);
    assert_eq!(code, 0, "catalog_check -h exits 0");
    let (code, _, stderr) = run(&bin, &["--bogus"]);
    assert_eq!(code, 2, "catalog_check unknown option exits 2");
    assert!(
        stderr.contains("unknown option `--bogus`"),
        "catalog_check refuses by name:\n{stderr}"
    );
}
