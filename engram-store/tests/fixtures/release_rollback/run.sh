#!/bin/sh
# Run in an isolated Linux verification job from the current checkout's root.
set -eu

fixtures=engram-store/tests/fixtures/release_rollback
proof=$(mktemp -d)
trap 'rm -rf -- "$proof"' EXIT
tar -xzf "$1" -C "$proof"
cp engram-store/src/session_generations.sql "$proof/probe_migration.sql"
cp "$fixtures/store_probe.rs" "$proof/engram-store/src/session_history_rollback_probe.rs"
printf '\n#[cfg(test)]\nmod session_history_rollback_probe;\n' >> "$proof/engram-store/src/lib.rs"
cp "$fixtures/startup_probe.rs" "$proof/engram-module/src/doctor/session_history_startup_probe.rs"
printf '\ninclude!("session_history_startup_probe.rs");\n' >> "$proof/engram-module/src/doctor/tests.rs"

cd "$proof"
cargo test --locked -p engram-store --features engram-core/client,engram-core/capture-db --lib previous_release_rolls_back_clears_and_cannot_access_renamed_history -- --nocapture
cargo test --locked -p engram-module --bin ck-engram previous_release_starts_on_renamed_store -- --nocapture
