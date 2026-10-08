#!/usr/bin/env bash
# The integration tests spawn the module's non-test binary. Refresh it after
# each mutant as well as after restoration, or a stale fixture hides a break.
set -euo pipefail
cd "$(dirname "$0")/.."
echo "mutation fixture source diff:"
git diff --stat
# Git worktree refs live outside .git (which is a file here). Refresh build
# stamps even when a new commit changes no Rust source or manifest bytes.
touch engram-module/build.rs engram-worker/build.rs
cargo build --locked -p engram-module --bin ck-engram
