#!/usr/bin/env bash
set -euo pipefail
script_dir="$(cd "$(dirname "$0")" && pwd)"
checker="$script_dir/check-file-sizes.sh"
tmp="$(mktemp -d)"
# Bash 3.2 can exit with status 0 for an unbound name when an EXIT trap is set.
# Only a self-test that reaches the end should report success.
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
mkdir -p "$workspace"
git -C "$workspace" init -q
cd "$workspace"

make_lines() {
  python3 - "$1" "$2" <<'PY'
import sys
with open(sys.argv[1], "w") as output:
    output.write("line\n" * int(sys.argv[2]))
PY
}
expect_pass() {
  local output
  if ! output="$("$checker" 2>&1)"; then
    printf 'self-test FAILED: %s should pass\n%s\n' "$1" "$output" >&2
    exit 1
  fi
  echo "self-test passed: $1"
}
expect_fail() {
  local label="$1" expected="$2" output status=0
  output="$("$checker" 2>&1)" || status=$?
  if [[ "$status" -ne 1 || "$output" != *"$expected"* ]]; then
    printf 'self-test FAILED: %s should exit 1 and report %s (got %s)\n%s\n' "$label" "$expected" "$status" "$output" >&2
    exit 1
  fi
  echo "self-test passed: $label"
}

make_lines large.rs 5001
git add large.rs
expect_fail oversized-unlisted 'large.rs: 5001 lines, ceiling 4999'
make_lines large.rs 5000
expect_fail boundary-unlisted 'large.rs: 5000 lines, ceiling 4999'
make_lines large.rs 4999
expect_pass below-limit
rm large.rs
git rm --cached -q large.rs
mkdir -p engram-core/src
make_lines engram-core/src/staging.rs 6071
git add engram-core/src/staging.rs
expect_pass exception-at-ceiling
make_lines engram-core/src/staging.rs 6072
expect_fail exception-over-ceiling 'engram-core/src/staging.rs: 6072 lines, ceiling 6071'
make_lines engram-core/src/staging.rs 6070
output="$("$checker")"
if [[ "$output" != *'ceiling can be lowered'* ]]; then
  echo 'self-test FAILED: shrinking an exception should suggest lowering its ceiling' >&2
  exit 1
fi
echo 'self-test passed: exception-shrunk'
mkdir -p nested/tests nested/examples
make_lines nested/tests/helper.rs 5001
make_lines nested/tests.rs 5001
make_lines nested/unit_tests.rs 5001
git add nested
expect_pass exempt-test-files
make_lines nested/examples/probe.rs 5001
git add nested/examples/probe.rs
expect_fail oversized-example 'nested/examples/probe.rs: 5001 lines, ceiling 4999'
git rm -q -f nested/examples/probe.rs
make_lines untracked.rs 5001
expect_pass untracked-file
printf 'last line' >> engram-core/src/staging.rs
expect_pass unterminated-line-at-ceiling
printf '\nanother' >> engram-core/src/staging.rs
expect_fail unterminated-line-over-ceiling 'engram-core/src/staging.rs: 6072 lines, ceiling 6071'
echo 'all file size self-tests passed'
finished=1
