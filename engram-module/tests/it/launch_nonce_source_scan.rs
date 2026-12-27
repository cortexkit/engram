#![forbid(unsafe_code)]

//! Engram adopts its private registration channel through the SDK and uses
//! self claims for outgoing calls. Shipped code must not read launch nonces,
//! send legacy consumer identities, or access registration descriptor variables
//! directly. Every child clears its environment so it inherits neither the
//! registration descriptor variable nor the legacy nonce variables.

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

/// Literal and constant names for nonce or registration descriptor variables.
const FORBIDDEN: [&str; 6] = [
    "SUBC_LAUNCH_NONCE",
    "LAUNCH_NONCE_ENV",
    "LAUNCH_NONCE_FD",
    "SUBC_REGISTRATION",
    "REGISTRATION_FD_ENV",
    "REGISTRATION_PIPE_ENV",
];

const ACCESSOR_CALL: &str = "launch_nonce::launch_nonce(";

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

/// Matching shipped lines as `path:line: text` with paths relative to `root`.
/// Test-only modules and prose are excluded, not legacy incoming callers.
fn scan_for(root: &Path, trees: &[&str], forbidden: impl Fn(&str) -> bool) -> Vec<String> {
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
                if let Some(after) = after_test_module(&lines, index) {
                    index = after;
                    continue;
                }
                let line = lines[index];
                if !is_comment(line) && forbidden(line) {
                    findings.push(format!("{relative}:{}: {}", index + 1, line.trim()));
                }
                index += 1;
            }
        }
    }
    findings
}

#[test]
fn shipped_source_never_reads_nonce_or_registration_environment() {
    let root = workspace_root();
    let findings = scan(&root, &SHIPPED_SRC_TREES);
    assert!(
        findings.is_empty(),
        "adopt the registration channel through the SDK; never read launch nonces \
         or registration descriptor variables directly:\n{}",
        findings.join("\n")
    );
}

/// The first line of a test-only module: the attribute rustfmt puts on its
/// own line directly above `mod name {`. Such a module never ships, and its
/// children may need the environment (a test that runs `git`, say).
const TEST_MODULE_ATTRIBUTE: &str = "#[cfg(test)]";

/// Skip a test module through the closing brace at its declaration's indent,
/// matching the layout rustfmt gives test-only module blocks.
fn after_test_module(lines: &[&str], index: usize) -> Option<usize> {
    if lines[index].trim() != TEST_MODULE_ATTRIBUTE {
        return None;
    }
    let next = lines.get(index + 1)?;
    let declaration = next.trim();
    // Other test modules can use the helpers of a `pub(crate)` one.
    let module = declaration
        .strip_prefix("pub(crate) ")
        .unwrap_or(declaration);
    if !module.starts_with("mod ") || !module.ends_with('{') {
        return None;
    }
    let indent = &next[..next.len() - next.trim_start().len()];
    let close = format!("{indent}}}");
    let mut after = index + 2;
    while after < lines.len() && lines[after] != close {
        after += 1;
    }
    Some(after + 1)
}

fn scan(root: &Path, trees: &[&str]) -> Vec<String> {
    scan_for(root, trees, |line| {
        FORBIDDEN.iter().any(|name| line.contains(name)) || line.contains(ACCESSOR_CALL)
    })
}

/// Outgoing routes must use a self claim rather than the legacy launch-nonce
/// identity. Test-only modules may still exercise incoming legacy callers.
fn legacy_consumer_identities(root: &Path, trees: &[&str]) -> Vec<String> {
    scan_for(root, trees, |line| line.contains("consumer_identity"))
}

#[test]
fn shipped_outgoing_routes_never_send_consumer_identity() {
    let findings = legacy_consumer_identities(&workspace_root(), &SHIPPED_SRC_TREES);
    assert!(
        findings.is_empty(),
        "outgoing routes must open through SubcConsumer with a self claim:\n{}",
        findings.join("\n")
    );
}

#[test]
fn the_scan_finds_a_planted_consumer_identity() {
    let root = std::env::temp_dir().join(format!(
        "engram-consumer-scan-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let src = root.join("crate/src");
    std::fs::create_dir_all(src.join("tests")).unwrap();
    std::fs::write(
        src.join("routes.rs"),
        "// consumer_identity in prose is allowed.\n\
         #[cfg(test)]\n\
         mod daemon_tests {\n\
         \x20   fn legacy() { let _ = json!({\"consumer_identity\": \"nonce\"}); }\n\
         }\n\
         fn outgoing() { let _ = json!({\"consumer_identity\": \"nonce\"}); }\n",
    )
    .unwrap();
    std::fs::write(src.join("tests/legacy.rs"), "consumer_identity\n").unwrap();
    let findings = legacy_consumer_identities(&root, &["crate/src"]);
    let _ = std::fs::remove_dir_all(&root);
    assert_eq!(findings.len(), 1, "{findings:#?}");
    assert!(findings[0].starts_with("crate/src/routes.rs:6: "));
}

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
                if let Some(after) = after_test_module(&lines, index) {
                    index = after;
                    continue;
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
        "a child process inherits registration and nonce variables unless its Command \
         calls env_clear() in the same statement:\n{}",
        findings.join("\n")
    );
}

/// Clearing a child's environment is worth nothing if the whole environment is
/// put back in the same call. A child that needs a variable gets it by name.
#[test]
fn shipped_source_never_reads_the_whole_environment() {
    let findings = scan_for(&workspace_root(), &SHIPPED_SRC_TREES, |line| {
        line.contains("env::vars")
    });
    assert!(
        findings.is_empty(),
        "pass a child process only the variables it needs, each by its name:\n{}",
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
/// constant, plus an accessor call. Only prose in comments and test modules
/// may name the legacy variables.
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
         fn f() { let _ = subc_os::launch_nonce::launch_nonce(); }\n\
         fn g() { let _ = std::env::var(\"SUBC_REGISTRATION_FD\"); }\n\
         fn h() { let _ = std::env::var(subc_os::registration_channel::REGISTRATION_PIPE_ENV); }\n\
         #[cfg(test)]\n\
         mod tests {\n\
         \x20   fn legacy() { let _ = subc_os::launch_nonce::launch_nonce(); }\n\
         }\n",
    )
    .unwrap();

    let findings = scan(&root, &["crate/src"]);
    let _ = std::fs::remove_dir_all(&root);

    let lines: Vec<&str> = findings
        .iter()
        .map(|finding| finding.split(": ").next().unwrap())
        .collect();
    assert_eq!(
        lines,
        [
            "crate/src/allowed.rs:2",
            "crate/src/nested/planted.rs:1",
            "crate/src/nested/planted.rs:2",
            "crate/src/nested/planted.rs:3",
            "crate/src/nested/planted.rs:4",
            "crate/src/nested/planted.rs:5",
            "crate/src/nested/planted.rs:6",
            "crate/src/nested/planted.rs:7",
            "crate/src/nested/planted.rs:8",
        ],
        "{findings:#?}"
    );
}
