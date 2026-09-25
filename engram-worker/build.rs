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
    // The metering facts name the build that measured them, so the commit must
    // be re-read whenever it can change. Cargo caches a build script's output
    // until a watched path changes: watch HEAD (a checkout or detach), the
    // branch ref it points at (a commit or fast-forward), and packed-refs
    // (where git may move that ref). `--git-path` resolves these inside
    // linked worktrees too.
    for path in ["HEAD", "packed-refs"] {
        if let Some(resolved) = git(&["rev-parse", "--git-path", path]) {
            println!("cargo:rerun-if-changed={resolved}");
        }
    }
    if let Some(branch_ref) = git(&["symbolic-ref", "-q", "HEAD"]) {
        if let Some(resolved) = git(&["rev-parse", "--git-path", &branch_ref]) {
            println!("cargo:rerun-if-changed={resolved}");
        }
    }
    let sha = git(&["rev-parse", "HEAD"])
        .filter(|sha| sha.len() == 40)
        .unwrap_or_else(|| "unknown".to_string());
    println!("cargo:rustc-env=ENGRAM_WORKER_GIT_SHA={sha}");
}
