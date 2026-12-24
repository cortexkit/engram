#!/usr/bin/env bash
set -euo pipefail

script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
deploy_script="$script_dir/deploy-worker.sh"
tmpdir="$(mktemp -d)"
stub_dir="$tmpdir/bin"
npx_log="$tmpdir/npx.log"
mkdir -p "$stub_dir"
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
  printf 'deploy-worker selftest FAILED: %s\n' "$1" >&2
  exit 1
}

assert_contains() {
  local label="$1"
  local output="$2"
  local expected="$3"
  if [[ "$output" != *"$expected"* ]]; then
    printf '%s\n' "$output" >&2
    fail "$label: expected output to contain: $expected"
  fi
}

cat > "$stub_dir/git" <<'STUB'
#!/usr/bin/env bash
set -euo pipefail
case "$*" in
  'status --porcelain')
    if [[ "${TEST_DIRTY:-0}" == '1' ]]; then
      printf ' M ARCHITECTURE.md\n'
    fi
    ;;
  'fetch origin master:refs/remotes/origin/master') ;;
  'merge-base --is-ancestor HEAD origin/master')
    [[ "${TEST_ON_MASTER:-1}" == '1' ]]
    ;;
  'rev-parse HEAD')
    printf '%s\n' "${TEST_COMMIT:-0123456789abcdef0123456789abcdef01234567}"
    ;;
  *)
    printf 'unexpected git invocation: %s\n' "$*" >&2
    exit 97
    ;;
esac
STUB

cat > "$stub_dir/gh" <<'STUB'
#!/usr/bin/env bash
set -euo pipefail
expected="run list --commit ${TEST_COMMIT:-0123456789abcdef0123456789abcdef01234567} --workflow ci.yml --json conclusion,headSha"
if [[ "$*" != "$expected" ]]; then
  printf 'unexpected gh invocation: %s\n' "$*" >&2
  exit 97
fi
if [[ "${TEST_CI_SHA_MATCH:-1}" == '1' ]]; then
  ci_sha="${TEST_COMMIT:-0123456789abcdef0123456789abcdef01234567}"
else
  ci_sha='different-commit'
fi
if [[ "${TEST_CI_GREEN:-1}" == '1' ]]; then
  printf '[{"conclusion":"success","headSha":"%s"}]\n' "$ci_sha"
else
  printf '[{"conclusion":"failure","headSha":"%s"}]\n' "$ci_sha"
fi
STUB

cat > "$stub_dir/npx" <<'STUB'
#!/usr/bin/env bash
set -euo pipefail
if [[ "${PWD##*/}" != 'engram-worker' ]]; then
  printf 'Wrangler was invoked outside engram-worker: %s\n' "$PWD" >&2
  exit 97
fi
printf '%s\n' "$*" >> "$NPX_LOG"
case "$*" in
  'wrangler deployments list --json')
    if [[ "${TEST_SPLIT_TRAFFIC:-0}" == '1' ]]; then
      printf '[{"created_on":"2025-01-02T00:00:00.000Z","versions":[{"percentage":50,"version_id":"version-a"},{"percentage":50,"version_id":"version-b"}]}]\n'
    else
      printf '[{"created_on":"2025-01-01T00:00:00.000Z","versions":[{"percentage":100,"version_id":"old-version"}]},{"created_on":"2025-01-02T00:00:00.000Z","versions":[{"percentage":100,"version_id":"previous-version"}]}]\n'
    fi
    ;;
  'wrangler deploy')
    printf 'Current Version ID: new-version\n'
    ;;
  *)
    printf 'unexpected npx invocation: %s\n' "$*" >&2
    exit 97
    ;;
esac
STUB

# The health probe is stubbed too, so the happy path never contacts a live Worker.
cat > "$stub_dir/curl" <<'STUB'
#!/usr/bin/env bash
set -euo pipefail
if [[ "${!#}" != 'https://backup.cortexkit.io/health' ]]; then
  printf 'unexpected curl invocation: %s\n' "$*" >&2
  exit 97
fi
printf '%s' "${TEST_HEALTH_CODE:-200}"
STUB
chmod +x "$stub_dir/git" "$stub_dir/gh" "$stub_dir/npx" "$stub_dir/curl"

run_deploy() {
  PATH="$stub_dir:$PATH" \
    TEST_COMMIT='0123456789abcdef0123456789abcdef01234567' \
    TEST_DIRTY="${1:-0}" \
    TEST_ON_MASTER="${2:-1}" \
    TEST_CI_GREEN="${3:-1}" \
    TEST_HEALTH_CODE="${4:-200}" \
    TEST_CI_SHA_MATCH="${5:-1}" \
    TEST_SPLIT_TRAFFIC="${6:-0}" \
    ENGRAM_LOCAL_GATE_SHA="${LOCAL_GATE_SHA:-}" \
    NPX_LOG="$npx_log" \
    "$deploy_script"
}

assert_refused() {
  local label="$1"
  local expected="$2"
  local dirty="$3"
  local on_master="$4"
  local ci_green="$5"
  local ci_sha_match="${6:-1}"
  local output
  local status

  : > "$npx_log"
  if output="$(run_deploy "$dirty" "$on_master" "$ci_green" 200 "$ci_sha_match" 2>&1)"; then
    status=0
  else
    status=$?
  fi
  if [[ $status -ne 1 ]]; then
    printf '%s\n' "$output" >&2
    fail "$label: expected refusal exit 1, got $status"
  fi
  assert_contains "$label" "$output" "$expected"
  if [[ -s "$npx_log" ]]; then
    fail "$label: refusal reached the Wrangler commands"
  fi
  printf 'selftest: %s=refused\n' "$label"
}

assert_refused \
  'not-on-master' \
  'HEAD is not an ancestor of the fetched origin/master' \
  0 0 1
assert_refused \
  'ci-not-green' \
  'the CI workflow has no successful run for commit' \
  0 1 0
assert_refused \
  'ci-wrong-commit' \
  'the CI workflow has no successful run for commit' \
  0 1 1 0
assert_refused \
  'dirty-tree' \
  'the working tree has uncommitted changes' \
  1 1 1

: > "$npx_log"
if split_output="$(run_deploy 0 1 1 200 1 1 2>&1)"; then
  fail 'split deployment unexpectedly supplied a rollback target'
else
  split_status=$?
fi
if [[ $split_status -ne 1 ]]; then
  printf '%s\n' "$split_output" >&2
  fail "split deployment: expected refusal exit 1, got $split_status"
fi
assert_contains 'split-deployment' "$split_output" \
  'Wrangler did not report exactly one current version receiving 100% of traffic'
if [[ "$(< "$npx_log")" != 'wrangler deployments list --json' ]]; then
  printf 'npx calls:\n%s\n' "$(< "$npx_log")" >&2
  fail 'split deployment proceeded beyond the read-only version lookup'
fi
printf 'selftest: split-deployment=refused\n'

: > "$npx_log"
if happy_output="$(run_deploy 0 1 1 200 1 2>&1)"; then
  :
else
  printf '%s\n' "$happy_output" >&2
  fail 'happy path did not complete'
fi
assert_contains 'happy-path' "$happy_output" 'Rollback target: previous-version'
assert_contains 'happy-path' "$happy_output" \
  'Worker deploy: commit 0123456789abcdef0123456789abcdef01234567, version new-version, rollback previous-version, health HTTP 200'
expected_calls=$'wrangler deployments list --json\nwrangler deploy'
actual_calls="$(< "$npx_log")"
if [[ "$actual_calls" != "$expected_calls" ]]; then
  printf 'npx calls:\n%s\n' "$actual_calls" >&2
  fail 'happy path did not read the rollback target and reach deploy exactly once'
fi
printf 'selftest: happy-path=deployed-with-stubs\n'

: > "$npx_log"
if failed_health_output="$(run_deploy 0 1 1 503 1 2>&1)"; then
  fail 'failed health check unexpectedly succeeded'
fi
assert_contains 'failed-health' "$failed_health_output" \
  'Rollback command: npx wrangler rollback previous-version'
assert_contains 'failed-health' "$failed_health_output" \
  'Worker deploy: commit 0123456789abcdef0123456789abcdef01234567, version new-version, rollback previous-version, health failed (HTTP 503)'
if [[ "$(< "$npx_log")" != "$expected_calls" ]]; then
  printf 'npx calls:\n%s\n' "$(< "$npx_log")" >&2
  fail 'failed health check invoked an automatic Wrangler rollback'
fi
printf 'selftest: failed-health=rollback-command-printed-only\n'

# With CI unavailable, a local-gate attestation for exactly this commit stands
# in for the CI pass; one naming another commit is refused before Wrangler.
LOCAL_GATE_SHA='fedcba9876543210fedcba9876543210fedcba98' assert_refused \
  'local-gate-wrong-commit' \
  'ENGRAM_LOCAL_GATE_SHA names fedcba9876543210fedcba9876543210fedcba98, not the checkout commit' \
  0 1 0
: > "$npx_log"
if gate_output="$(LOCAL_GATE_SHA='0123456789abcdef0123456789abcdef01234567' run_deploy 0 1 0 200 1 2>&1)"; then
  :
else
  printf '%s\n' "$gate_output" >&2
  fail 'a local-gate attestation for the checkout commit did not deploy with CI red'
fi
assert_contains 'local-gate' "$gate_output" \
  'gate: local gate attested for 0123456789abcdef0123456789abcdef01234567'
printf 'selftest: local-gate=deployed-without-ci\n'

# A build made on another computer has to come from the checkout commit and be
# one for production. The copy of the script looks at a build folder of its own.
mkdir -p "$tmpdir/repo/scripts" "$tmpdir/repo/engram-worker/build"
cp "$deploy_script" "$tmpdir/repo/scripts/deploy-worker.sh"
deploy_script="$tmpdir/repo/scripts/deploy-worker.sh"
wasm="$tmpdir/repo/engram-worker/build/index_bg.wasm"
export ENGRAM_WORKER_PREBUILT=1
printf '\0asm fedcba9876543210fedcba9876543210fedcba98' > "$wasm"
assert_refused \
  'prebuilt-wrong-commit' \
  'engram-worker/build was not made from the checkout commit' \
  0 1 1
printf '\0asm 0123456789abcdef0123456789abcdef01234567 TEST_ROW_COUNTERS' > "$wasm"
assert_refused \
  'prebuilt-for-tests' \
  'engram-worker/build was made for the tests' \
  0 1 1
printf '\0asm 0123456789abcdef0123456789abcdef01234567' > "$wasm"
: > "$npx_log"
if ! prebuilt_output="$(run_deploy 0 1 1 200 1 2>&1)"; then
  printf '%s\n' "$prebuilt_output" >&2
  fail 'a build of the checkout commit did not deploy'
fi
assert_contains 'prebuilt' "$prebuilt_output" ', built elsewhere'
printf 'selftest: prebuilt=deployed\n'
finished=1
