#!/usr/bin/env bash
set -euo pipefail
script_dir="$(cd "$(dirname "$0")" && pwd)"
checker="$script_dir/check-no-external-path-deps.sh"
tmp="$(mktemp -d)"
# Under bash 3.2 with -e, -u and an EXIT trap, an unbound name exits 0, so a
# self-test that died early would read as passed. Only a run that reaches the
# end sets finished; any other exit status 0 becomes 1.
finished=
finish() {
  local status=$?
  rm -rf "$tmp"
  if [[ $status -eq 0 && -z "${finished:-}" ]]; then
    status=1
  fi
  exit "$status"
}
trap finish EXIT
workspace="$tmp/workspace"
outside="$tmp/outside-crate"
mkdir -p "$workspace/first/src" "$workspace/second/src" "$outside/src"
cat > "$workspace/Cargo.toml" <<'EOF'
[workspace]
resolver = "2"
members = ["first", "second"]
EOF
for crate in first second; do
  cat > "$workspace/$crate/Cargo.toml" <<EOF
[package]
name = "$crate"
version = "0.1.0"
edition = "2021"
EOF
  printf 'pub fn value() -> u8 { 1 }\n' > "$workspace/$crate/src/lib.rs"
done
cat > "$outside/Cargo.toml" <<'EOF'
[package]
name = "outside-crate"
version = "0.1.0"
edition = "2021"
EOF
printf 'pub fn value() -> u8 { 2 }\n' > "$outside/src/lib.rs"
# Metadata uses --locked; seed the disposable workspace lockfile once.
cargo generate-lockfile --manifest-path "$workspace/Cargo.toml" --quiet

refresh_lock() {
  cargo generate-lockfile --manifest-path "$workspace/Cargo.toml" --quiet
}
expect_pass() {
  refresh_lock
  if ! "$checker" "$workspace"; then
    echo "self-test FAILED: $1 should pass" >&2
    exit 1
  fi
  echo "self-test passed: $1"
}
expect_fail() {
  local label="$1" expected="$2" output
  refresh_lock
  local status=0
  output="$("$checker" "$workspace" 2>&1)" || status=$?
  if [[ "$status" -ne 3 ]]; then
    printf 'self-test FAILED: %s should exit 3 (violation), got %s\n%s\n' "$label" "$status" "$output" >&2
    exit 1
  fi
  if [[ "$output" != *"$expected"* ]]; then
    printf 'self-test FAILED: %s did not name %s\n%s\n' "$label" "$expected" "$output" >&2
    exit 1
  fi
  echo "self-test passed: $label rejected and named target"
}

expect_pass clean-workspace
cat >> "$workspace/first/Cargo.toml" <<EOF

[dependencies]
outside-crate = { path = "$outside" }
EOF
expect_fail outside-path-dependency outside-crate
python3 - "$workspace/first/Cargo.toml" <<'PY'
import sys
p = sys.argv[1]
s = open(p).read()
s = s[:s.index("\n[dependencies]")]
open(p, "w").write(s)
PY
cat >> "$workspace/Cargo.toml" <<EOF

[patch.crates-io]
outside-crate = { path = "$outside" }
EOF
expect_fail outside-patch outside-crate
python3 - "$workspace/Cargo.toml" <<'PY'
import sys
p = sys.argv[1]
s = open(p).read()
s = s[:s.index("\n[patch.crates-io]")]
open(p, "w").write(s)
PY
cat >> "$workspace/first/Cargo.toml" <<'EOF'

[dependencies]
second = { path = "../second" }
EOF
expect_pass inside-path-dependency
echo "all external path dependency self-tests passed"
finished=1
