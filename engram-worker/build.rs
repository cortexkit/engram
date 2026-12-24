use std::path::Path;
use std::process::Command;

fn git(args: &[&str]) -> Option<String> {
    Command::new("git")
        .args(args)
        .output()
        .ok()
        .filter(|output| output.status.success())
        .and_then(|output| String::from_utf8(output.stdout).ok())
        .map(|text| text.trim().to_string())
        .filter(|text| !text.is_empty())
}

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    // Usage records report the commit this Worker was built from as their
    // meter version, so the commit must be re-read whenever it can change.
    // Cargo caches a build script's output
    // until a watched path changes: watch HEAD (a checkout or detach), the
    // branch ref it points at (a commit or fast-forward), and packed-refs
    // (where git may move that ref). The index is refreshed by a commit even
    // when the loose branch ref was packed away. `--git-path` resolves these
    // inside linked worktrees too. Missing paths would force a rebuild forever.
    for path in ["HEAD", "index", "packed-refs"] {
        if let Some(resolved) = git(&["rev-parse", "--git-path", path]) {
            if Path::new(&resolved).exists() {
                println!("cargo:rerun-if-changed={resolved}");
            }
        }
    }
    if let Some(branch_ref) = git(&["symbolic-ref", "-q", "HEAD"]) {
        if let Some(resolved) = git(&["rev-parse", "--git-path", &branch_ref]) {
            if Path::new(&resolved).exists() {
                println!("cargo:rerun-if-changed={resolved}");
            }
        }
    }
    // A build server's copy of the sources has no git history, so
    // scripts/build-worker.sh names the commit.
    println!("cargo:rerun-if-env-changed=ENGRAM_WORKER_GIT_SHA");
    let sha = std::env::var("ENGRAM_WORKER_GIT_SHA")
        .ok()
        .or_else(|| git(&["rev-parse", "HEAD"]))
        .filter(|sha| sha.len() == 40)
        .unwrap_or_else(|| "unknown".to_string());
    println!("cargo:rustc-env=ENGRAM_WORKER_GIT_SHA={sha}");
}
