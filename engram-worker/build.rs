use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    let sha = Command::new("git")
        .args(["rev-parse", "HEAD"])
        .output()
        .ok()
        .filter(|output| output.status.success())
        .and_then(|output| String::from_utf8(output.stdout).ok())
        .map(|sha| sha.trim().to_string())
        .filter(|sha| sha.len() == 40)
        .unwrap_or_else(|| "unknown".to_string());
    println!("cargo:rustc-env=ENGRAM_WORKER_GIT_SHA={sha}");
}
