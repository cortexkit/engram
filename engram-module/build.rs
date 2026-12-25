//! Embeds the commit this binary was built from, so `ck provenance engram`
//! and the placement gate can tell which source is running.
//!
//! Sets two optional compile-time variables: `ENGRAM_BUILD_REV` (the
//! 40-character HEAD commit) and `ENGRAM_BUILD_TREE` (`clean` or `dirty`).
//! Both stay unset when git is unavailable (a source tarball, a vendored
//! copy), and the module then declares the commit absent with a reason rather
//! than a placeholder that two unidentified builds would share.
//!
//! It also gives the Windows program the name that people see in the Task
//! Manager and in the firewall's question.

use cortexkit_windows_program_info::{embed, module_name, Program};
use std::path::Path;
use std::process::Command;

fn main() {
    embed(&Program {
        file: "ck-engram",
        description: module_name("engram"),
        version: env!("CARGO_PKG_VERSION"),
    });
    let manifest_dir = std::env::var("CARGO_MANIFEST_DIR").unwrap_or_default();
    let workspace = Path::new(&manifest_dir).join("..");
    // HEAD and the branch ref move on a commit, checkout or fast-forward, and
    // the index on `git add`. `--git-path` resolves them inside linked
    // worktrees too, where `.git` is a file. A commit refreshes the index even
    // when the branch was packed and its loose ref did not exist at build time.
    // Missing paths would make Cargo rerun this script on every build.
    for path in ["HEAD", "packed-refs", "index"] {
        if let Some(resolved) = git(&manifest_dir, &["rev-parse", "--git-path", path]) {
            if Path::new(&manifest_dir).join(&resolved).exists() {
                println!("cargo:rerun-if-changed={resolved}");
            }
        }
    }
    if let Some(branch_ref) = git(&manifest_dir, &["symbolic-ref", "-q", "HEAD"]) {
        if let Some(resolved) = git(&manifest_dir, &["rev-parse", "--git-path", &branch_ref]) {
            if Path::new(&manifest_dir).join(&resolved).exists() {
                println!("cargo:rerun-if-changed={resolved}");
            }
        }
    }
    // An unstaged edit moves none of those, and a cached "clean" stamp over
    // edited sources would attest code HEAD does not describe. So the sources
    // this binary is built from also rerun the script. Watch build inputs, not
    // whole crate directories: documentation and unrelated tests are not code
    // in the binary. The module's included test fixture is a build input too.
    for path in [
        "engram-core/src",
        "engram-core/Cargo.toml",
        "engram-store/src",
        "engram-store/Cargo.toml",
        "engram-module/src",
        "engram-module/Cargo.toml",
        "engram-module/build.rs",
        "engram-module/tests/fixtures/state_reclamation_capture.json",
        "Cargo.toml",
        "Cargo.lock",
    ] {
        println!("cargo:rerun-if-changed={}", workspace.join(path).display());
    }

    // Remote build servers copy the tree without `.git`, so git has no answer
    // there. Re-run when the fallback changes, whatever git says.
    println!("cargo:rerun-if-env-changed=CK_REMOTE_SOURCE_COMMIT");
    println!("cargo:rerun-if-env-changed=CK_REMOTE_SOURCE_CLEAN");
    let git_revision = git(&manifest_dir, &["rev-parse", "HEAD"])
        .filter(|revision| revision.len() == 40 && revision.bytes().all(|b| b.is_ascii_hexdigit()));
    if let Some(revision) = git_revision {
        // A dirty tree runs code HEAD does not describe, so the build is stamped
        // dirty and provenance reports no commit for it rather than attributing it
        // to HEAD. Status runs without optional locks so it does not refresh the
        // watched index and trigger another build.
        let Some(status) = git(
            &manifest_dir,
            &["--no-optional-locks", "status", "--porcelain"],
        ) else {
            return;
        };
        let tree = if status.is_empty() { "clean" } else { "dirty" };
        println!("cargo:rustc-env=ENGRAM_BUILD_REV={revision}");
        println!("cargo:rustc-env=ENGRAM_BUILD_TREE={tree}");
        return;
    }
    // Fall back to the source commit the `.git`-less copy was taken from. The
    // server compares the copy's tracked files with that commit and sets
    // `CK_REMOTE_SOURCE_CLEAN` to `1` when they are equal, which stamps the
    // build clean. With any other value the copy may carry edits the commit
    // does not describe, so no `ENGRAM_BUILD_TREE` is stamped: the existing
    // mapping treats any state other than `clean` as dirty, which declines the
    // commit in provenance while `--version` still names it with a `-dirty`
    // mark. A missing or malformed commit leaves the build unstamped rather
    // than attesting a commit the binary was not built from.
    if let Some(revision) = remote_source_commit() {
        println!("cargo:rustc-env=ENGRAM_BUILD_REV={revision}");
        if std::env::var("CK_REMOTE_SOURCE_CLEAN").as_deref() == Ok("1") {
            println!("cargo:rustc-env=ENGRAM_BUILD_TREE=clean");
        }
    }
}

/// The source commit a remote build server took its `.git`-less tree copy
/// from.
fn remote_source_commit() -> Option<String> {
    let value = std::env::var("CK_REMOTE_SOURCE_COMMIT").ok()?;
    let commit = value.trim().to_ascii_lowercase();
    if commit.len() == 40 && commit.bytes().all(|b| b.is_ascii_hexdigit()) {
        Some(commit)
    } else {
        None
    }
}

fn git(dir: &str, args: &[&str]) -> Option<String> {
    let output = Command::new("git")
        .args(args)
        .current_dir(dir)
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    Some(String::from_utf8(output.stdout).ok()?.trim().to_string())
}
