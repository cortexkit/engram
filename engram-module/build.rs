//! Embeds the commit this binary was built from, so `ck provenance engram`
//! and the placement gate can tell which source is running.
//!
//! Sets two optional compile-time variables: `ENGRAM_BUILD_REV` (the
//! 40-character HEAD commit) and `ENGRAM_BUILD_TREE` (`clean` or `dirty`).
//! Both stay unset when git is unavailable (a source tarball, a vendored
//! copy), and the module then declares the commit absent with a reason rather
//! than a placeholder that two unidentified builds would share.

use std::path::Path;
use std::process::Command;

fn main() {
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

    let Some(revision) = git(&manifest_dir, &["rev-parse", "HEAD"]) else {
        return;
    };
    if revision.len() != 40 || !revision.bytes().all(|b| b.is_ascii_hexdigit()) {
        return;
    }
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
