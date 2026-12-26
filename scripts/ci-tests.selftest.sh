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
case "$1" in
  build) exit 0 ;;
  metadata) echo '{"packages":[{"name":"engram-module","version":"1.2.3"}]}'; exit 0 ;;
  run) echo "ck-engram ${PROBE_VERSION:-1.2.3}"; exit 0 ;;
  test) shift ;;
  *) exit 99 ;;
esac
targets=()
while [ "$1" != -- ]; do
  case "$1" in
    --bin|--test) target="$2"; targets+=("$2"); shift ;;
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
    --skip) skips+=("$2"); shift ;;
    *) filters+=("$1") ;;
  esac
  shift
done

case "$target" in
  *_samples|*_conformance|*_credentials|*_enable|*_reserve|*_signed|cli_help|v3_*)
    if [ "$serial" != yes ]; then echo 'integration tests must run serially' >&2; exit 99; fi
    printf 'ran %s\n' "${targets[@]}"
    exit 0
    ;;
esac

names=(common::third common::first common::first_longer common::second)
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
    if [ "$list" = yes ]; then printf '%s: test\n' "$name"; else printf 'ran %s\n' "$name"; fi
    count=$((count + 1))
  fi
done
if [ "$list" = yes ]; then printf '\n%s tests, 0 benchmarks\n' "$count"; fi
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
