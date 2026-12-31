#!/usr/bin/env bash
set -euo pipefail
script_dir="$(cd "$(dirname "$0")" && pwd)"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
export PATH="$tmp:$PATH" LC_ALL=C ENGRAM_NATS_SERVER="$tmp/nats-server"
unset WINDIR

cat > "$tmp/cargo" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
if [ -n "${MOCK_NATIVE_STAGE:-}" ]; then
  test -x "$ENGRAM_NATS_SERVER"
  [[ "$ENGRAM_NATS_SERVER" == */nats.*/nats-server-v2.15.3-windows-amd64/nats-server.exe ]]
fi
case "$1" in
  build) exit 0 ;;
  run) echo "ck-engram ${PROBE_VERSION:-1.2.3}"; exit 0 ;;
  metadata)
    echo '{"packages":[{"name":"engram-module","version":"1.2.3","targets":[
      {"name":"ck-engram","kind":["bin"]},{"name":"it","kind":["test"]},
      {"name":"directory_only","kind":["test"]},
      {"name":"upload_socket","kind":["test"]},
      {"name":"doctor_conformance","kind":["test"],"required-features":["doctor-conformance"]}
    ]}]}'
    exit 0 ;;
  test) shift ;;
  *) exit 99 ;;
esac
if [ "${MOCK_NATIVE_STAGE:-}" = run ] && [ "$1" = -p ] &&
   { [ "$2" = engram-core ] || [ "$2" = engram-store ]; }; then
  printf 'ran %s\n' "$2"
  exit 0
fi
targets=()
features=
while [ "$1" != -- ]; do
  case "$1" in
    --bin|--test) target="$2"; targets+=("$2"); shift ;;
    --features) features="$2"; shift ;;
  esac
  shift
done
shift

list=no exact=no serial=no
skips=() filters=()
while [ "$#" -gt 0 ]; do
  case "$1" in
    --list) list=yes ;;
    --exact) exact=yes ;;
    --test-threads=1) serial=yes ;;
    --color) shift ;;
    --skip)
      if [ "${EXPECT_NO_SKIP:-}" = yes ]; then echo 'full Windows tests must not use --skip' >&2; exit 99; fi
      skips+=("$2"); shift ;;
    *) filters+=("$1") ;;
  esac
  shift
done

if [ "${MOCK_NATIVE_STAGE:-}" = prepare ] && [ "$list" = no ]; then
  echo 'preparation must not execute tests' >&2; exit 99
fi
if [ "${MOCK_NATIVE_STAGE:-}" = run ] && [ "$list" = yes ]; then
  echo 'execution must not list tests' >&2; exit 99
fi

case "$target" in
  *_samples|*_conformance|*_credentials|*_enable|*_reserve|*_signed|cli_help|v3_*|directory_only|upload_socket)
    if [ "$serial" != yes ]; then echo 'integration tests must run serially' >&2; exit 99; fi
    for selected in "${targets[@]}"; do
      if [ "$selected" = "${MOCK_MISSING_TARGET:-}" ]; then continue; fi
      if [ "$selected" = doctor_conformance ] && [ "$features" != doctor-conformance ]; then
        echo 'doctor target requires its feature' >&2; exit 99
      fi
      printf 'ran %s\n' "$selected"
      printf 'test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; %s filtered out\n' "${MOCK_FILTERED:-0}"
    done
    exit 0 ;;
  real_worker_e2e)
    if [ "$exact/$serial/${filters[*]}" != 'yes/yes/destructive_lifecycle_acts_need_a_device_signature' ]; then
      echo 'prep must run exactly the real Worker trial' >&2; exit 99
    fi
    if [ "${MOCK_RESULT_ZERO:-}" = yes ]; then
      printf 'test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 1 filtered out\n'
    else
      mkdir "$ENGRAM_TEST_WORKER_BUILD_CACHE/ready"
      printf 'test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out\n'
    fi
    exit 0
    ;;
esac

names=(common::third common::first common::first_longer 'common::second with spaces')
case "$target" in
  ck-engram)
    names+=(
      tests::fold_scale_worker::scale
      cloud::lease_tests::lease_409_is_terminal_even_when_readback_would_match
    )
    ;;
  it)
    names+=(
      cloud_v2::other_cloud_case
      launch_nonce_e2e::other_nonce_case
      skeleton_e2e::other_skeleton_case
      skeleton_e2e::skeleton_round_trips_backup_status_over_the_wire
      skeleton_e2e::enroll_and_backup_over_the_wire
      cloud_v2::a_packed_filetree_publishes_pins_its_packs_and_restores_from_the_cloud
      cloud_v2::worker_url_only_second_device_enrollment_completes_and_retries_chain_read
    )
    ;;
  *) exit 99 ;;
esac

if [ "$list" = no ]; then
  if [ "$target" = it ] && [ "$serial" != yes ]; then
    echo 'integration tests must run serially' >&2; exit 99
  fi
  if [ "${EXPECT_EXACT:-}" = yes ] && { [ "$exact" != yes ] || [ -z "${filters[0]:-}" ]; }; then
    echo 'a part must execute only the selected exact names' >&2; exit 99
  fi
fi

count=0
ignored=0
eol=$'\n'
if [ "${EXPECT_NO_SKIP:-}" = yes ]; then eol=$'\r\n'; fi
for name in "${names[@]}"; do
  for skip in ${skips[@]+"${skips[@]}"}; do
    if [[ "$name" == *"$skip"* ]]; then continue 2; fi
  done
  matched=no
  if [ -z "${filters[0]:-}" ]; then matched=yes; fi
  for filter in ${filters[@]+"${filters[@]}"}; do
    if [[ "$name" == "$filter" ]] || { [ "$exact" = no ] && [[ "$name" == *"$filter"* ]]; }; then
      matched=yes
    fi
  done
  if [ "$matched" = yes ]; then
    if [ "$list" = no ] && [ "$name" = "${MOCK_MISSING_NAME:-}" ]; then continue; fi
    if [ "$list" = yes ]; then printf '%s: test%s' "$name" "$eol"; else printf 'ran %s\n' "$name"; fi
    count=$((count + 1))
    if [ "$name" = common::third ]; then ignored=1; fi
  fi
done
if [ "$list" = yes ]; then
  printf '\n%s tests, 0 benchmarks%s' "$((count + ${MOCK_UNPARSED:-0}))" "$eol"
else
  if [ "${MOCK_RESULT_ZERO:-}" = yes ]; then count=0; ignored=0; fi
  printf 'test result: ok. %s passed; 0 failed; %s ignored; 0 measured; 0 filtered out\n' "$((count - ignored))" "$ignored"
  exit "${MOCK_TEST_EXIT:-0}"
fi
EOF
chmod +x "$tmp/cargo"

run_ci() {
  bash "$script_dir/ci-tests.sh" "$@"
}

test_names() {
  run_ci "$@" | awk '/^ran / { sub(/^ran /, ""); print }' | sort
}

check_parts() {
  local suite="$1" mode="$2" expected="$3" part
  test_names "$suite" "$mode" > "$tmp/whole"
  if [ "$(wc -l < "$tmp/whole")" -ne "$expected" ]; then
    echo "unexpected unpartitioned test count for $suite $mode" >&2
    exit 1
  fi
  : > "$tmp/parts"
  for part in 1/3 2/3 3/3; do
    if [ "$mode" = fast ]; then
      EXPECT_EXACT=yes test_names "$suite" "$part" >> "$tmp/parts"
    else
      EXPECT_EXACT=yes test_names "$suite" "$mode" "$part" >> "$tmp/parts"
    fi
  done
  # Do not deduplicate: a test listed in two parts must fail the comparison.
  sort "$tmp/parts" > "$tmp/sorted"
  diff -u "$tmp/whole" "$tmp/sorted"
  echo "self-test passed: $suite $mode parts run every selected test once"
}

check_parts module-unit fast 5
if PROBE_VERSION=1.2.2 bash "$script_dir/ci-tests.sh" module-unit fast >"$tmp/wrong" 2>&1; then
  echo 'accepted a stale binary' >&2; exit 1
fi
grep -q 'version probe contract violated' "$tmp/wrong"
check_parts module-unit full 6
WINDIR='C:\\Windows' check_parts module-unit fast 4
check_parts module-it fast 11
check_parts module-it full 11
# Every test file of a package runs, except the one that has a suite of its own.
module_files="$(find "$script_dir/../engram-module/tests" -maxdepth 1 -name '*.rs' | wc -l)"
worker_files="$(find "$script_dir/../engram-worker/tests" -maxdepth 1 -name '*.rs' ! -name real_worker_e2e.rs | wc -l)"
check_parts module-targets fast "$((module_files))"
check_parts module-targets full "$((module_files))"
check_parts worker-targets fast "$((worker_files))"
check_parts worker-targets full "$((worker_files))"

for suite in module-it module-targets worker-targets; do
  if output="$(EXPECT_EXACT=yes run_ci "$suite" 99/99 2>&1)" ||
     [[ "$output" != *"empty test part 99/99 for $suite"* || "$output" == *'ran '* ]]; then
    printf 'self-test FAILED: an empty part must fail without executing tests\n%s\n' "$output" >&2
    exit 1
  fi
done
echo 'self-test passed: empty parts rejected'

# Exercise the Windows orchestration on Linux without downloading or running
# a Windows executable. The native job checks and runs the real archive.
mkdir -p "$tmp/windows/System32" "$tmp/cache/ready/worker"
touch "$tmp/cache/ready/worker/shim.mjs"
cat > "$tmp/curl" <<'EOF'
#!/usr/bin/env bash
test "${!#}" = 'https://github.com/nats-io/nats-server/releases/download/v2.15.3/nats-server-v2.15.3-windows-amd64.zip'
EOF
cat > "$tmp/sha256sum" <<'EOF'
#!/usr/bin/env bash
set -eu
read -r checksum archive
test "$1:$checksum:$archive" = '-c:b202c46689a56b17e88939b6c53a25294021b000b9c7225209bcb1bbda347bad:nats-server-v2.15.3-windows-amd64.zip'
echo "$archive: OK"
EOF
# On a Mac the script checks the archive with shasum.
cat > "$tmp/shasum" <<'EOF'
#!/usr/bin/env bash
set -eu
test "$1 $2" = '-a 256'
shift 2
exec "$(dirname "$0")/sha256sum" "$@"
EOF
cat > "$tmp/cygpath" <<'EOF'
#!/usr/bin/env bash
printf '%s\n' "$2"
EOF
cat > "$tmp/windows/System32/tar.exe" <<'EOF'
#!/usr/bin/env bash
set -eu
test "$*" = '-xf nats-server-v2.15.3-windows-amd64.zip'
mkdir nats-server-v2.15.3-windows-amd64
server=nats-server-v2.15.3-windows-amd64/nats-server.exe
printf '#!/usr/bin/env bash\necho "nats-server: v%s"\n' "${MOCK_NATS_VERSION:-2.15.3}" > "$server"
chmod +x "$server"
EOF
chmod +x "$tmp/curl" "$tmp/sha256sum" "$tmp/shasum" "$tmp/cygpath" "$tmp/windows/System32/tar.exe"

windows() {
  local plan="$tmp/native plan.json"
  WINDIR="$tmp/windows" ENGRAM_TEST_WORKER_BUILD_CACHE="$tmp/cache" ENGRAM_ALLOW_WORKER_RUNTIME_SKIP=0 \
    MOCK_NATIVE_STAGE=prepare EXPECT_NO_SKIP=yes \
    python3 "$script_dir/ci-windows-tests.py" prepare "$plan" "$1" --part "${2:-}" || return
  MOCK_NATIVE_STAGE=run EXPECT_EXACT=yes EXPECT_NO_SKIP=yes \
    python3 "$script_dir/ci-windows-tests.py" run "$plan"
}

for suite in module-unit module-it; do
  test_names "$suite" full > "$tmp/whole"
  for part in 1/3 2/3 3/3; do windows "$suite" "$part"; done > "$tmp/windows-run"
  awk '/^ran / { sub(/^ran /, ""); print }' "$tmp/windows-run" | sort > "$tmp/sorted"
  diff -u "$tmp/whole" "$tmp/sorted"
  grep -q '^Daemon test coverage: .*1 source-ignored' "$tmp/windows-run"
  echo "self-test passed: Windows $suite parts cover all libtest selections without skips"
done

for part in 1/2 2/2; do windows module-targets "$part"; done > "$tmp/windows-run"
awk '/^ran / { print $2 }' "$tmp/windows-run" | sort > "$tmp/sorted"
printf 'directory_only\ndoctor_conformance\nupload_socket\n' | diff -u - "$tmp/sorted"
echo 'self-test passed: Windows auxiliary targets come from Cargo metadata and use their required features'
windows core > "$tmp/windows-run"
grep '^ran engram-core$' "$tmp/windows-run"
windows store > "$tmp/windows-run"
grep '^ran engram-store$' "$tmp/windows-run"

require_failure() {
  local message="$1" output
  shift
  if output="$("$@" 2>&1)" || [[ "$output" != *"$message"* ]]; then
    printf 'self-test FAILED: expected %s\n%s\n' "$message" "$output" >&2
    exit 1
  fi
}

require_failure 'requires a part for module-unit' windows module-unit
require_failure 'empty test part 99/99 for module-unit' windows module-unit 99/99
require_failure 'empty test part 4/4 for module-targets' windows module-targets 4/4
MOCK_UNPARSED=1 require_failure 'could not read every test listed' windows module-it 1/3
MOCK_RESULT_ZERO=yes require_failure 'did not report every selected daemon test' windows module-it 1/3
MOCK_MISSING_NAME=cloud_v2::a_packed_filetree_publishes_pins_its_packs_and_restores_from_the_cloud \
  require_failure 'did not report every selected daemon test' windows module-it 1/3
MOCK_MISSING_TARGET=directory_only require_failure 'did not report every selected daemon test or target' windows module-targets
MOCK_FILTERED=1 require_failure 'did not report every selected daemon test or target' windows module-targets 1/2
MOCK_NATS_VERSION=2.15.2 require_failure 'did not report v2.15.3' windows module-unit 1/3
PROBE_VERSION=1.2.2 require_failure 'version probe contract violated' windows module-unit 1/3
rc=0
MOCK_TEST_EXIT=17 windows module-it 1/3 > "$tmp/nonzero" 2>&1 || rc=$?
if [ "$rc" -ne 17 ] || ! grep -q '^Daemon test coverage: .* in 1 target(s)' "$tmp/nonzero"; then
  printf 'self-test FAILED: expected native Cargo exit 17 with valid coverage, got %s\n' "$rc" >&2
  exit 1
fi
echo 'self-test passed: Windows mode rejects missing or incomplete selections and the wrong NATS version'

mkdir "$tmp/prep"
export ENGRAM_TEST_WORKER_BUILD_CACHE="$tmp/prep" ENGRAM_ALLOW_WORKER_RUNTIME_SKIP=0
MOCK_RESULT_ZERO=yes require_failure "didn't run" run_ci worker-prep
run_ci worker-prep
require_failure 'fresh build cache' run_ci worker-prep
echo 'self-test passed: Worker prep requires one passing exact trial and fresh ready output'
