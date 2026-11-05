#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/.."
checker="$PWD/scripts/check-train-preconditions.sh"
original="$PWD/.github/workflows/ci.yml"
tmpdir="$(mktemp -d)"
workflow="$tmpdir/ci.yml"
# Under bash 3.2 with -e, -u and an EXIT trap, an unbound name exits 0, so a
# self-test that died early would read as passed. Only a run that reaches the
# end sets finished; any other exit status 0 becomes 1.
finished=
finish() {
  local status=$?
  rm -rf "$tmpdir"
  if [[ $status -eq 0 && -z "${finished:-}" ]]; then
    status=1
  fi
  exit "$status"
}
trap finish EXIT

fail() {
  printf 'selftest FAILED: %s\n' "$1" >&2
  exit 1
}

reset_fixture() {
  cp "$original" "$workflow"
}

assert_contains() {
  local arm="$1"
  local output="$2"
  local expected="$3"
  if [[ "$output" != *"$expected"* ]]; then
    printf '%s\n' "$output" >&2
    fail "$arm: checker output did not name $expected"
  fi
}

apply_mutation() {
  local mutation="$1"
  python3 - "$workflow" "$mutation" <<'PY'
from pathlib import Path
import sys

path = Path(sys.argv[1])
mutation = sys.argv[2]
text = path.read_text()

replacements = {
    "m1": ("    branches: [master, 'train/**', '**']", "    branches: [master]"),
    "m2": ("    branches: [master, 'train/**', '**']", "    branches: ['train/**']"),
    # Anchored on the step name only, so bumping the checkout action's
    # version does not break this arm.
    "m3": (
        "      - name: Checkout engram\n",
        "      - name: Checkout engram\n        if: >-\n"
        "          github.ref == 'refs/heads/master'\n",
    ),
    "m4": ("  group: ci-${{ github.ref }}", "  group: all-ci-runs"),
    "m5": ("\njobs:\n", "\n"),
}
old, new = replacements[mutation]
if mutation == "m5":
    before, separator, _ = text.partition(old)
    text = before + new if separator else text
else:
    text = text.replace(old, new, 1)
path.write_text(text)
PY
}

assert_mutant_ready() {
  local arm="$1"
  if cmp -s "$original" "$workflow"; then
    fail "$arm: anchor matched nothing"
  fi
  if ! python3 -c 'import yaml,sys; yaml.safe_load(open(sys.argv[1]))' "$workflow"; then
    fail "$arm: mutant does not parse as YAML"
  fi
}

assert_refused() {
  local arm="$1"
  local expected="$2"
  local output
  local status

  set +e
  output="$(TRAIN_PRECONDITIONS_WORKFLOW="$workflow" "$checker" 2>&1)"
  status=$?
  set -e

  if [[ $status -ne 1 ]]; then
    printf '%s\n' "$output" >&2
    fail "$arm: checker exited $status; expected 1"
  fi
  if [[ "$output" == *"train preconditions hold:"* ]]; then
    printf '%s\n' "$output" >&2
    fail "$arm: refused mutant printed the healthy denominator"
  fi
  if [[ -n "$expected" ]]; then
    assert_contains "$arm" "$output" "$expected"
  fi
}

reset_fixture
set +e
control_output="$(TRAIN_PRECONDITIONS_WORKFLOW="$workflow" "$checker" 2>&1)"
control_status=$?
set -e
if [[ $control_status -ne 0 ]]; then
  printf '%s\n' "$control_output" >&2
  fail "control: unmutated fixture exited $control_status"
fi
assert_contains "control" "$control_output" "train preconditions hold: branches=["
printf '%s\n' "$control_output"

reset_fixture
apply_mutation m1
assert_mutant_ready m1
assert_refused m1 "push trigger lacks train/**"
reset_fixture

apply_mutation m2
assert_mutant_ready m2
assert_refused m2 "push trigger lacks master (the only observer while unprotected)"
reset_fixture

apply_mutation m3
assert_mutant_ready m3
assert_refused m3 "github.ref == 'refs/heads/master'"
reset_fixture

apply_mutation m4
assert_mutant_ready m4
assert_refused m4 "concurrency.group"
reset_fixture

apply_mutation m5
assert_mutant_ready m5
assert_refused m5 ""
reset_fixture

printf 'selftest: control=ok m1=refused m2=refused m3=refused m4=refused m5=refused\n'
finished=1
