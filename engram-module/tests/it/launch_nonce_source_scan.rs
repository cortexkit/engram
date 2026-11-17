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
//!
//! A child process is the other way the nonce leaks: it inherits the
//! environment copy and the descriptor variable unless its environment is
//! replaced. So every `Command::new` in shipped code must clear its
//! environment in the same statement, which also keeps the variables unnamed
//! there.

use std::path::{Path, PathBuf};

/// The `src/` trees of every crate that ships. Tests, examples and the test
/// harness crate are not scanned: they may set these variables to drive the
/// module the way the daemon does.
///
/// A crate's `src/tests/` directory holds test fixtures, which a shipped binary
/// never contains: they start helper programs the product never runs.
const SHIPPED_SRC_TREES: [&str; 4] = [
    "engram-core/src",
    "engram-store/src",
    "engram-module/src",
    "engram-worker/src",
];

/// A path under a scanned tree that the scan leaves out.
fn is_test_fixture(path: &Path) -> bool {
    path.components().any(|part| part.as_os_str() == "tests")
}

/// Substrings that name either variable: the literals themselves, and the
/// constants `subc_protocol::SUBC_LAUNCH_NONCE_ENV`,
/// `subc_os::launch_nonce::LAUNCH_NONCE_ENV` and
/// `subc_os::launch_nonce::LAUNCH_NONCE_FD_ENV` (also re-exported at the
/// `subc_os` root).
const FORBIDDEN: [&str; 3] = ["SUBC_LAUNCH_NONCE", "LAUNCH_NONCE_ENV", "LAUNCH_NONCE_FD"];

/// The accessor call, and the only files allowed to make it: the startup read
/// for HELLO in `startup/mod.rs`, and the module caller identity used to open
/// routes to restored data's owner module in `restore_unit.rs`.
const ACCESSOR_CALL: &str = "launch_nonce::launch_nonce(";
const ACCESSOR_SITES: [&str; 2] = [
    "engram-module/src/startup/mod.rs",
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
        files.retain(|file| !is_test_fixture(file));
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

/// The first line of a test-only module: the attribute rustfmt puts on its
/// own line directly above `mod name {`. Such a module never ships, and its
/// children may need the environment (a test that runs `git`, say).
const TEST_MODULE_ATTRIBUTE: &str = "#[cfg(test)]";

/// Every `Command::new` under `root`'s scanned trees whose statement (the
/// code from the call up to the next `;`) does not call `env_clear()`, as
/// `path:line: text`. Comment lines are left out of the statement, so a
/// comment naming `env_clear()` cannot stand in for the call. A
/// `#[cfg(test)] mod name {` block is skipped up to the `}` rustfmt puts at
/// the `mod` line's indentation.
fn children_that_inherit_the_environment(root: &Path, trees: &[&str]) -> Vec<String> {
    let mut findings = Vec::new();
    for tree in trees {
        let mut files = Vec::new();
        rust_files(&root.join(tree), &mut files);
        files.retain(|file| !is_test_fixture(file));
        files.sort();
        for file in files {
            let relative = file
                .strip_prefix(root)
                .unwrap()
                .to_string_lossy()
                .replace('\\', "/");
            let text = std::fs::read_to_string(&file).unwrap();
            let lines: Vec<&str> = text.lines().collect();
            let mut index = 0;
            while index < lines.len() {
                let line = lines[index];
                if line.trim() == TEST_MODULE_ATTRIBUTE {
                    let next = lines.get(index + 1).copied().unwrap_or_default();
                    let trimmed = next.trim();
                    if trimmed.starts_with("mod ") && trimmed.ends_with('{') {
                        let indent = &next[..next.len() - next.trim_start().len()];
                        let close = format!("{indent}}}");
                        index += 2;
                        while index < lines.len() && lines[index] != close {
                            index += 1;
                        }
                        index += 1;
                        continue;
                    }
                }
                if !is_comment(line) {
                    if let Some(start) = line.find("Command::new(") {
                        let mut statement = line[start..].to_string();
                        let mut end = index;
                        while !statement.contains(';') && end + 1 < lines.len() {
                            end += 1;
                            if !is_comment(lines[end]) {
                                statement.push_str(lines[end]);
                            }
                        }
                        let statement = statement.split(';').next().unwrap_or_default();
                        if !statement.contains(".env_clear()") {
                            findings.push(format!("{relative}:{}: {}", index + 1, line.trim()));
                        }
                    }
                }
                index += 1;
            }
        }
    }
    findings
}

#[test]
fn shipped_child_processes_start_with_a_cleared_environment() {
    let findings = children_that_inherit_the_environment(&workspace_root(), &SHIPPED_SRC_TREES);
    assert!(
        findings.is_empty(),
        "a child process inherits the launch nonce variables unless its Command \
         calls env_clear() in the same statement:\n{}",
        findings.join("\n")
    );
}

/// The child-process scan finds a `Command::new` without `env_clear()`,
/// including one whose only mention of it is a comment or a later statement,
/// and passes a cleared one, one inside a test module, and prose.
#[test]
fn the_scan_finds_a_planted_child_that_inherits_the_environment() {
    let root = std::env::temp_dir().join(format!(
        "engram-child-scan-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let src = root.join("crate/src");
    std::fs::create_dir_all(&src).unwrap();
    std::fs::write(
        src.join("children.rs"),
        "// Command::new(\"prose\") in a comment is not a spawn.\n\
         fn cleared() {\n\
         \x20   let _ = std::process::Command::new(\"/usr/bin/true\")\n\
         \x20       .env_clear()\n\
         \x20       .output();\n\
         }\n\
         fn inherits() {\n\
         \x20   let _ = std::process::Command::new(\"/usr/bin/true\")\n\
         \x20       // .env_clear()\n\
         \x20       .output();\n\
         }\n\
         fn cleared_too_late() {\n\
         \x20   let mut command = std::process::Command::new(\"/usr/bin/true\");\n\
         \x20   command.env_clear();\n\
         }\n\
         #[cfg(test)]\n\
         mod tests {\n\
         \x20   fn in_a_test() {\n\
         \x20       let _ = std::process::Command::new(\"git\").output();\n\
         \x20   }\n\
         }\n\
         fn after_the_tests() {\n\
         \x20   let _ = std::process::Command::new(\"/usr/bin/true\").output();\n\
         }\n",
    )
    .unwrap();

    let findings = children_that_inherit_the_environment(&root, &["crate/src"]);
    let _ = std::fs::remove_dir_all(&root);

    let lines: Vec<&str> = findings
        .iter()
        .map(|finding| finding.split(": ").next().unwrap())
        .collect();
    assert_eq!(
        lines,
        [
            "crate/src/children.rs:8",
            "crate/src/children.rs:13",
            "crate/src/children.rs:23",
        ],
        "{findings:#?}"
    );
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
