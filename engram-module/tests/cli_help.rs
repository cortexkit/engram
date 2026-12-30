//! Help behavior for `ck-engram` and its module examples.
//!
//! `--help` and `-h` print usage and exit 0 before any store, network or
//! daemon contact; an unknown option is refused by name with exit 2. The
//! usage names every option the parser accepts. Spawned binaries run with a
//! cleared environment so no registration variables leak into the child.

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

fn run(bin: &Path, args: &[&str]) -> (i32, String, String) {
    let output = Command::new(bin)
        .args(args)
        .env_clear()
        .output()
        .expect("spawn binary");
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
fn ck_engram_help_names_every_option_and_refuses_unknown() {
    // Run under the staged `ckdev-` name: the production name is reserved for
    // the installed module.
    let bin = cortexkit_test_support::ckdev_binary(env!("CARGO_BIN_EXE_ck-engram"));
    let (code, stdout, _) = run(&bin, &["--help"]);
    assert_eq!(code, 0, "--help exits 0");
    assert!(stdout.contains("--subc"), "--help names --subc:\n{stdout}");
    assert!(
        stdout.contains("--version"),
        "--help names --version:\n{stdout}"
    );
    assert!(
        stdout.contains("--manifest"),
        "--help names --manifest:\n{stdout}"
    );
    assert!(
        stdout.contains("--causes"),
        "--help names --causes:\n{stdout}"
    );
    assert!(stdout.contains("--help"), "--help names --help:\n{stdout}");
    assert!(stdout.contains("-h"), "--help names -h:\n{stdout}");
    assert!(
        stdout.contains("Backup and Restore"),
        "usage says what the binary is:\n{stdout}"
    );

    let (code_h, stdout_h, _) = run(&bin, &["-h"]);
    assert_eq!(code_h, 0, "-h exits 0");
    assert_eq!(stdout_h, stdout, "-h prints the same usage as --help");

    let (code, _, stderr) = run(&bin, &["--bogus"]);
    assert_eq!(code, 2, "unknown option exits 2");
    assert!(
        stderr.contains("unknown option `--bogus`"),
        "unknown option is refused by name:\n{stderr}"
    );

    let (code, _, stderr) = run(&bin, &[]);
    assert_eq!(code, 1, "missing --subc keeps exit 1");
    assert!(
        stderr.contains("--subc <connection-file> is required"),
        "missing --subc keeps today's sentence:\n{stderr}"
    );
    assert!(
        !stderr.contains("Message("),
        "missing --subc is a plain sentence, not Debug:\n{stderr}"
    );
}

#[test]
fn ck_engram_causes_prints_exact_registry_offline() {
    let bin = cortexkit_test_support::ckdev_binary(env!("CARGO_BIN_EXE_ck-engram"));
    let cwd = tempfile::tempdir().unwrap();
    let output = Command::new(bin)
        .arg("--causes")
        .env_clear()
        .current_dir(cwd.path())
        .stdin(Stdio::null())
        .output()
        .expect("spawn ck-engram --causes");

    assert!(output.status.success(), "{output:?}");
    assert!(output.stderr.is_empty(), "{output:?}");
    let expected =
        std::fs::read(Path::new(env!("CARGO_MANIFEST_DIR")).join("../causes-engram.json")).unwrap();
    assert_eq!(output.stdout, expected);
    assert!(cwd.path().read_dir().unwrap().next().is_none());
}

#[test]
fn ck_engram_version_names_the_build_commit() {
    // Run under the staged `ckdev-` name: the production name is reserved for
    // the installed module.
    let bin = cortexkit_test_support::ckdev_binary(env!("CARGO_BIN_EXE_ck-engram"));
    let (code, stdout, _) = run(&bin, &["--version"]);
    assert_eq!(code, 0, "--version exits 0");
    // Expected format: `ck-engram 0.1.0 (<12-hex commit>)`, the bare version
    // when the build stamped no commit, with `-dirty` kept when the tree was
    // not clean. The child runs with a cleared environment, but the commit is
    // stamped at compile time so clearing changes nothing.
    let version = env!("CARGO_PKG_VERSION");
    assert_version_shape(&stdout, version);
    match option_env!("ENGRAM_BUILD_REV") {
        Some(revision) => assert!(
            stdout.contains(&revision[..12]),
            "the stamped commit must appear in --version output:\n{stdout}"
        ),
        None => assert_eq!(
            stdout,
            format!("ck-engram {version}\n"),
            "with no stamped commit --version prints the bare version"
        ),
    }
}

/// Check the `--version` line against
/// `^ck-engram \d+\.\d+\.\d+( \([0-9a-f]{12}(-dirty)?\))?\n$` without a
/// regex dependency: exactly one line, the bare version plus an optional
/// `(<12-hex>[-dirty])` suffix.
fn assert_version_shape(stdout: &str, version: &str) {
    assert!(stdout.ends_with('\n'), "--version ends with a newline");
    let body = stdout.strip_suffix('\n').unwrap();
    assert!(
        !body.contains('\n'),
        "--version prints exactly one line:\n{stdout}"
    );
    let rest = body
        .strip_prefix(&format!("ck-engram {version}"))
        .unwrap_or_else(|| panic!("--version starts with the package version:\n{stdout}"));
    if rest.is_empty() {
        return;
    }
    let inner = rest
        .strip_prefix(" (")
        .and_then(|rest| rest.strip_suffix(')'))
        .unwrap_or_else(|| panic!("the commit suffix is `(<12-hex>[-dirty])`:\n{stdout}"));
    let hex = inner.strip_suffix("-dirty").unwrap_or(inner);
    assert_eq!(hex.len(), 12, "the commit is 12 hex characters:\n{stdout}");
    assert!(
        hex.bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()),
        "the commit is lowercase hex:\n{stdout}"
    );
}

#[test]
fn ck_engram_manifest_prints_registration_manifest_offline() {
    // `ck daemon lint` runs `<program> --manifest` with stdin closed and a
    // timeout, expecting the registration manifest on stdout and exit 0 with
    // no store, network, vault or daemon contact. The child runs with a
    // cleared environment, so the module id falls back to its default.
    let bin = cortexkit_test_support::ckdev_binary(env!("CARGO_BIN_EXE_ck-engram"));
    let output = Command::new(&bin)
        .arg("--manifest")
        .env_clear()
        .stdin(Stdio::null())
        .output()
        .expect("spawn ck-engram --manifest");
    let code = output.status.code().unwrap_or(-1);
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    assert_eq!(code, 0, "--manifest exits 0: {stderr}");
    assert!(stdout.ends_with('\n'), "--manifest ends with a newline");
    // The binary crate keeps `manifest()` private, so the pinned unit tests
    // in `startup::tests::protocol` are the source of truth for its exact
    // value; here the key registration fields are asserted instead.
    let manifest: subc_protocol::manifest::ModuleManifest =
        serde_json::from_str(stdout.trim_end()).expect("--manifest prints a ModuleManifest");
    let wire = serde_json::to_value(&manifest).expect("manifest serializes");
    // The release script reads this member. It isn't part of the registration.
    let mut printed: serde_json::Value = serde_json::from_str(stdout.trim_end()).unwrap();
    assert_eq!(
        printed["provenance"]
            .as_object_mut()
            .unwrap()
            .remove("release_store_format"),
        Some(serde_json::json!(
            engram_store::RELEASE_STORE_FORMAT.to_string()
        ))
    );
    assert_eq!(printed, wire);
    assert_eq!(wire["module_id"], serde_json::json!("engram"));
    assert_eq!(
        wire["protocol_ver"],
        serde_json::json!(subc_protocol::PROTOCOL_VERSION)
    );
    assert_eq!(wire["module_name"], serde_json::json!("Engram"));
    assert_eq!(
        wire["display_name"],
        serde_json::json!("Backup and Restore")
    );
    let provides = wire["capabilities"]["provides"]
        .as_array()
        .expect("capabilities.provides is an array");
    assert!(
        provides
            .iter()
            .any(|capability| capability == "operator-app/v1"),
        "manifest declares operator-app/v1: {wire}"
    );
    let mut operations = Vec::new();
    for role in wire["provides"].as_array().expect("provides is an array") {
        if let Some(ops) = role.get("operations").and_then(|ops| ops.as_array()) {
            for op in ops {
                if let Some(name) = op.get("name").and_then(|name| name.as_str()) {
                    operations.push(name.to_string());
                }
            }
        }
    }
    for expected in ["backup.status", "backup.run", "restore.run"] {
        assert!(
            operations.iter().any(|name| name == expected),
            "manifest declares {expected}: {operations:?}"
        );
    }
}

#[test]
fn module_examples_print_help_and_refuse_unknown() {
    // Building every module example in a test is slow, so this covers only
    // the operator client.
    let bin = example_bin("engram-module", "fleet_op");
    let (code, stdout, _) = run(&bin, &["--help"]);
    assert_eq!(code, 0, "fleet_op --help exits 0");
    assert!(!stdout.is_empty(), "fleet_op --help prints usage");
    let (code, _, _) = run(&bin, &["-h"]);
    assert_eq!(code, 0, "fleet_op -h exits 0");
    let (code, stdout, _) = run(&bin, &["--bogus", "-h"]);
    assert_eq!(
        code, 0,
        "fleet_op help takes precedence over unknown options"
    );
    assert!(!stdout.is_empty(), "fleet_op help prints usage");
    let (code, _, stderr) = run(&bin, &["--bogus"]);
    assert_eq!(code, 2, "fleet_op unknown option exits 2");
    assert!(
        stderr.contains("unknown option `--bogus`"),
        "fleet_op refuses by name:\n{stderr}"
    );
}
