#!/usr/bin/env bash
# Keep fast feedback separate from the exhaustive nightly run, using the same
# Cargo targets in both. mutation-test.py verifies each named smoke test really
# executed, so a renamed or missing test cannot silently pass as zero tests.
set -euo pipefail
cd "$(dirname "$0")/.."
suite="${1:?usage: ci-tests.sh <suite> [full]}"
mode="${2:-fast}"
case "$mode" in fast|full) ;; *) echo "unknown test mode: $mode" >&2; exit 2 ;; esac

exact_test() {
  python3 scripts/mutation-test.py "$1" --test "$2" "$3"
}

case "$suite" in
  core) cargo test -p engram-core --features test-support --locked ;;
  store) cargo test -p engram-store --locked ;;
  module-unit)
    cargo build -p engram-module --locked
    out="$(cargo run -q -p engram-module --locked -- --version)"
    echo "probe: $out"
    [ "$out" = 'ck-engram 0.1.0' ] || { echo 'version probe contract violated' >&2; exit 1; }
    args=()
    if [ "$mode" = fast ]; then args=(--skip tests::fold_scale_worker::); fi
    # The +-expansion keeps an empty array legal under set -u on bash 3.2
    # (macOS), where a bare "${args[@]}" counts as unbound.
    cargo test -p engram-module --bin ck-engram --locked -- ${args[@]+"${args[@]}"}
    ;;
  module-it)
    cargo build -p engram-module --locked
    cargo run -q -p engram-module --locked -- --version
    if [ "$mode" = full ]; then
      cargo test -p engram-module --test it --locked -- --test-threads=1
    else
      cargo test -p engram-module --test it --locked -- --skip cloud_v2:: --skip skeleton_e2e:: --skip launch_nonce_e2e:: --test-threads=1
      for test in \
        skeleton_e2e::skeleton_round_trips_backup_status_over_the_wire \
        skeleton_e2e::enroll_and_backup_over_the_wire \
        cloud_v2::a_packed_filetree_publishes_pins_its_packs_and_restores_from_the_cloud \
        cloud_v2::worker_url_only_second_device_enrollment_completes_and_retries_chain_read; do
        exact_test engram-module it "$test"
      done
    fi
    ;;
  worker-unit)
    cargo test -p engram-worker --lib --test it --locked
    ;;
  worker-real)
    if [ "$mode" = full ]; then
      cargo test -p engram-worker --test real_worker_e2e --locked -- --test-threads=1
    else
      for test in \
        required_runtime_mode_missing_exits_nonzero \
        publish_page_missing_upload_is_refused_and_all_heads_counted \
        destructive_lifecycle_acts_need_a_device_signature; do
        exact_test engram-worker real_worker_e2e "$test"
      done
    fi
    ;;
  harness) cargo test -p engram-worker-harness --locked ;;
  *) echo "unknown CI test suite: $suite" >&2; exit 2 ;;
esac
