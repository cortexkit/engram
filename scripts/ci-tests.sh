#!/usr/bin/env bash
# Keep fast feedback separate from the exhaustive nightly run, using the same
# Cargo targets in both. Fast smoke tests select individual tests by exact name.
set -euo pipefail
cd "$(dirname "$0")/.."
usage='usage: ci-tests.sh <suite> [fast|full|windows-full] [PART/TOTAL]'
suite="${1:?$usage}"
mode="${2:-fast}"
part="${3:-}"
windows_full=no
case "$mode" in
  fast|full) ;;
  windows-full) windows_full=yes; mode=full ;;
  */*)
    if [ "$#" -gt 2 ]; then echo "$usage" >&2; exit 2; fi
    part="$mode"
    mode=fast
    ;;
  *) echo "unknown test mode: $mode" >&2; exit 2 ;;
esac
if [ "$#" -gt 3 ]; then echo "$usage" >&2; exit 2; fi
if [ -n "$part" ]; then
  case "$suite" in
    module-unit|module-it|module-targets|worker-targets) ;;
    *) echo "test parts are not supported for $suite" >&2; exit 2 ;;
  esac
  if ! [[ "$part" =~ ^[1-9][0-9]{0,8}/[1-9][0-9]{0,8}$ ]] || (( ${part%/*} > ${part#*/} )); then
    echo "invalid test part: $part (expected 1 <= PART <= TOTAL)" >&2
    exit 2
  fi
  part_index=$((${part%/*} - 1))
  part_total="${part#*/}"
fi

# Keep the planner's JSON traffic separate from its logs and command output.
# The native driver answers Cargo probes; actual tests are only recorded here.
windows_message() {
  printf '%s\0' "$@" | node -e '
    const fields = require("node:fs").readFileSync(0, "utf8").split("\0");
    fields.pop();
    console.log(JSON.stringify(fields));
  ' >&3
}

start_windows_plan() {
  exec 3>&1 4<&0 >&2 </dev/null
  cargo() {
    local status output
    case "$1" in
      test)
        # Listing always passes --list as the first harness argument.
        local args=("$@")
        while [ "$#" -gt 0 ] && [ "$1" != -- ]; do shift; done
        if [ "${2:-}" != --list ]; then
          windows_message test "${CI_TEST_TARGETS:-0}" "${CI_TEST_NAMES:-0}" "${args[@]}"
          return
        fi
        set -- "${args[@]}"
        ;;
      build|run|metadata) ;;
      *) echo "unexpected Cargo command in Windows planner: $1" >&2; return 2 ;;
    esac
    windows_message probe "$@" || return
    IFS=' ' read -r status output <&4 || return
    printf '%s' "$output" | base64 -d || return
    return "$status"
  }
  # The release version helper uses Cargo metadata from a child Bash.
  export -f cargo windows_message
}

# Cargo also succeeds when no test has the given name, so a renamed test would
# go unnoticed without the check of its result.
exact_test() {
  local out
  out="$(cargo test -p "$1" --test "$2" --locked -- --exact "$3" --test-threads=1)" || { printf '%s\n' "$out"; return 1; }
  printf '%s\n' "$out"
  if ! grep -q '^test result: ok\. 1 passed; 0 failed' <<< "$out"; then
    echo "the test $3 of $2 didn't run" >&2
    return 1
  fi
}

# Run the test files directly under <package>/tests, each of which is its own
# binary, except the ones named after the package: other suites run those. The
# list comes from the folder, so a new file can't be forgotten here. A part
# takes whole binaries, because the tests inside one share a local Worker.
run_test_files() {
  local package="$1" file name excluded index=0
  local selected=()
  shift
  for file in "$package"/tests/*.rs; do
    name="$(basename "$file" .rs)"
    for excluded in "$@"; do
      if [ "$name" = "$excluded" ]; then continue 2; fi
    done
    if [ -z "$part" ] || (( index % part_total == part_index )); then
      selected+=(--test "$name")
      # Cargo refuses this file without its feature.
      if [ "$name" = doctor_conformance ]; then selected+=(--features doctor-conformance); fi
    fi
    index=$((index + 1))
  done
  if [ -z "${selected[0]:-}" ]; then
    echo "empty test part $part for $suite ($index test binaries)" >&2
    return 1
  fi
  # Without --no-fail-fast one failing binary would hide the results of the rest.
  cargo test -p "$package" --locked --no-fail-fast "${selected[@]}" -- --test-threads=1
}

# Cargo knows about every integration target, including ones whose source
# isn't a top-level .rs file. The daemon's main test binary is sharded separately.
run_windows_module_targets() {
  local targets name features index=0 count=0
  local selected=()
  targets="$(cargo metadata --locked --no-deps --format-version 1 | node -e '
    const metadata = JSON.parse(require("node:fs").readFileSync(0, "utf8"));
    const daemon = metadata.packages.find(pkg => pkg.name === "engram-module");
    for (const target of daemon.targets) {
      if (target.kind.includes("test") && target.name !== "it") {
        console.log([target.name, ...(target["required-features"] ?? [])].join(" "));
      }
    }
  ' | tr -d '\r' | LC_ALL=C sort)"
  while read -r name features; do
    [ -n "$name" ] || continue
    if [ -z "$part" ] || (( index % part_total == part_index )); then
      selected+=(--test "$name")
      if [ -n "$features" ]; then selected+=(--features "$features"); fi
      count=$((count + 1))
    fi
    index=$((index + 1))
  done <<< "$targets"
  if (( count == 0 )); then
    echo "empty test part $part for $suite ($index test binaries)" >&2
    return 1
  fi
  printf '%s part %s: %s of %s test binaries\n' "$suite" "$part" "$count" "$index"
  CI_TEST_TARGETS="$count" cargo test -p engram-module --locked --no-fail-fast "${selected[@]}" -- --test-threads=1 --color never
}

test_options=()
run_module_tests() {
  local listed sorted entry name previous='' index=0 listed_count=-1
  local selected=()
  # The +-expansions keep empty arrays legal under set -u on macOS Bash 3.2.
  if [ -z "$part" ]; then
    cargo "${test_target[@]}" -- "$@" ${test_options[@]+"${test_options[@]}"}
    return
  fi

  listed="$(cargo "${test_target[@]}" -- --list "$@")"
  # Spread neighboring tests across runners: tests in the same module often
  # share an expensive fixture, so contiguous ranges cluster the slow cases.
  sorted="$(LC_ALL=C sort <<< "$listed")"
  while IFS= read -r entry; do
    entry="${entry%$'\r'}"
    if [[ "$entry" =~ ^([0-9]+)\ tests?,\ ([0-9]+)\ benchmarks?$ ]]; then
      listed_count=$((${BASH_REMATCH[1]} + ${BASH_REMATCH[2]}))
    fi
    case "$entry" in
      *': test'|*': benchmark') name="${entry%: *}" ;;
      *) continue ;;
    esac
    if [ "$name" = "$previous" ]; then
      echo "duplicate test listed for $suite: $name" >&2
      return 1
    fi
    previous="$name"
    if (( index % part_total == part_index )); then selected+=("$name"); fi
    index=$((index + 1))
  done <<< "$sorted"

  if [ "$windows_full" = yes ] && (( listed_count != index )); then
    echo "could not read every test listed for $suite ($index of $listed_count)" >&2
    return 1
  fi
  if [ -z "${selected[0]:-}" ]; then
    echo "empty test part $part for $suite ($index tests after filters)" >&2
    return 1
  fi
  printf '%s part %s: %s of %s tests\n' "$suite" "$part" "${#selected[@]}" "$index"
  if [ "$windows_full" = yes ]; then
    CI_TEST_TARGETS=1 CI_TEST_NAMES="${#selected[@]}" \
      cargo "${test_target[@]}" -- ${test_options[@]+"${test_options[@]}"} --color never --exact "${selected[@]}"
    return
  fi
  cargo "${test_target[@]}" -- ${test_options[@]+"${test_options[@]}"} --exact "${selected[@]}"
}

# True on the Windows test runner. Git Bash there always sets WINDIR, whatever
# its uname reports, and no Unix host does.
is_windows() {
  [ -n "${WINDIR:-}" ]
}

# Windows callers outside the full native workflow may lack the Worker's npm
# dependencies and a prebuilt snapshot. Name only the tests that start the
# runtime so a module-wide exclusion cannot hide other tests.
worker_runtime_skips() {
  for skip in \
    agent_sync::daemon_tests::real_daemon_records_create_read_cas_batch_and_lost_reply_worker \
    cloud::lease_tests::lease_409_is_terminal_even_when_readback_would_match \
    cloud::lease_tests::lease_adapter_uses_the_mutation_reply_without_redundant_reads \
    cloud::lease_tests::lease_delayed_read_survives_six_seconds_and_dropped_read_retries \
    cloud::lease_tests::lease_force_acquire_and_release_response_loss_keep_the_fencing_term \
    cloud::lease_tests::lease_landed_renew_response_loss_reads_back_without_duplicate \
    cloud::lease_tests::lease_unlanded_mutation_stops_after_one_resend \
    cloud::lease_tests::lease_unlanded_renew_request_loss_reads_back_then_resends_once \
    hub_cut_jobs::takeover::restore::tests::pruned_cloud_prefix_can_be_archived_and_restored_real_worker \
    hub_cut_jobs::tests::real_nats::pruned_cloud_prefix_retries_then_moves_the_full_range_real_worker_and_nats \
    hub_cut_jobs::tests::real_nats::received_session_folds_and_moves_back_with_its_pruned_prefix_real_worker_and_nats \
    session::device_lease::tests::claim_refusal_clears_cached_device_term \
    session::device_lease::tests::clock_step_reacquires_and_extends_a_still_live_term \
    session::device_lease::tests::compat::daemon_lease_round_trips_real_worker \
    session::device_lease::tests::compat::daemon_takeover_waits_for_crashed_devices_full_grant_real_worker \
    session::device_lease::tests::index_refusal_clears_cached_device_term \
    session::device_lease::tests::local_and_persisted_deadlines_leave_five_second_margin \
    session::device_lease::tests::sleep_past_worker_expiry_binds_at_a_new_term \
    session::wall_clock_tests::idle_clock_refusal_recovers_without_restart_resume \
    session::wall_clock_tests::missing_persisted_deadline_refuses_and_recovers \
    session::wall_clock_tests::transaction_deadline_refuses_without_append_and_next_call_recovers \
    tests::archive_only_takeover_seeds_account_watermark_when_session_is_unaware_real_worker \
    tests::delayed_settlement_refreshes_claims_until_real_worker_alarm_completes \
    tests::door_admit_answers_during_a_scheduler_upload_and_a_later_pass_uploads_it_real_worker \
    tests::door_admit_racing_a_session_handoff_is_covered_or_refused_real_worker \
    tests::entorhinal_down_skips_repos_but_module_data_still_publishes \
    tests::exhausted_upload_is_transient_does_not_halt_and_next_tick_retries \
    tests::fold_scale_worker::archive_only_1025_folds_close_two_full_fanout_leaves_then_mixed_rollover_real_worker \
    tests::fold_scale_worker::empty_wal_second_device_fallback_fetches_only_open_slab_and_tails_real_worker \
    tests::fold_scale_worker::full_open_leaf_and_maximum_input_metadata_and_control_worst_cases_real_worker \
    tests::fold_scale_worker::near_limit_open_slab_uses_real_sealed_wire_allowance_real_worker \
    tests::fold_scale_worker::retention_after_cas_crash_keeps_open_records_and_next_fold_downloads_no_slab_real_worker \
    tests::fold_scale_worker::scaled_449_slab_backlog_stops_at_256_tails_drains_successive_folds_and_handoff_real_worker \
    tests::fold_scale_worker::scaled_513_slabs_200_folds_and_512_labels_replay_across_handoff_and_takeover_real_worker \
    tests::fold_scale_worker::session_retention::session_trim_sweep_releases_only_superseded_cloud_roots_real_worker \
    tests::fold_scale_worker::session_retention::session_trim_takeover_imports_floor_and_finishes_sweep_real_worker \
    tests::fold_scale_worker::upload_cursor_restart_uploads_only_new_suffix_with_retained_wal_real_worker \
    tests::manifest_limit_dropped_repo_objects_are_neither_uploaded_nor_claimed \
    tests::manifest_limit_fallback_publishes_modules_with_consistent_inventory \
    tests::obsolete_backlog_recaptures_even_when_the_current_head_is_recent \
    tests::publish_retries_internal_error_in_one_run_without_capture_failure \
    tests::session_expired_backlog_recovers_on_writer_tick_real_worker \
    tests::session_expired_claim_before_cas_rebuilds_fresh_wal_once_real_worker \
    tests::session_expired_fresh_index_before_cas_rebuilds_once_real_worker \
    tests::session_foreign_holder_loss_stops_recovery_real_worker \
    tests::session_foreign_union_stops_degraded_and_keeps_local_data_real_worker \
    tests::session_handoff_covers_records_after_previous_fold_real_worker \
    tests::session_history_unrepairable_stops_after_bounded_rebuild_and_scheduler_tick_real_worker \
    tests::session_real_worker_batch_floor_survives_writer_restart_and_retry \
    tests::session_writer_deferrals_surface_through_admit_and_status_real_worker \
    session_runtime::tests::format::session_v3_writer_recovery::direct_folds_drain_large_backlog_on_successive_writer_passes_real_worker \
    tests::uncertain_handoff_tests::required_fold_resolves_uncertain_renewal_real_worker \
    tests::uncertain_handoff_tests::session_handoff_resolves_uncertain_renewal_real_worker \
    tests::uncertain_handoff_tests::session_handoff_uncertain_foreign_holder_refuses_real_worker \
    tests::uncertain_handoff_tests::session_handoff_uncertain_readback_failure_names_state_real_worker; do
    printf '%s\n' "$skip"
  done
}

# A runner without pinned NATS can omit only these named tests. Running
# Cargo directly still requires the binary; the Rust tests never skip.
nats_runtime_skips() {
  for skip in \
    fragment_deletions::fragment_hub_tests::fragment_hub_tests_a_remote_deletion_stops_the_next_door_page \
    fragment_deletions::fragment_hub_tests::fragment_hub_tests_offline_peer_and_watch_disconnect_catch_up_after_restart \
    fragment_deletions::fragment_hub_tests::fragment_hub_tests_replacement_needs_every_seed_and_reset_reseeds \
    fragment_deletions::fragment_hub_tests::fragment_hub_tests_snapshot_reconnect_has_zero_writes \
    hub_cut_jobs::tests::delayed_hub_acks_fill_but_do_not_exceed_the_upload_window \
    hub_cut_jobs::tests::real_nats::a_four_mbit_uplink_seals_a_cut_larger_than_the_ack_window \
    hub_cut_jobs::tests::real_nats::a_move_finishes_while_nothing_on_the_hub_answers_its_releases \
    hub_cut_jobs::tests::real_nats::a_move_that_fits_gets_store_full_until_other_objects_are_removed \
    hub_cut_jobs::tests::real_nats::a_release_without_its_answer_succeeds_on_a_new_empty_hub \
    hub_cut_jobs::tests::real_nats::a_restart_in_the_middle_of_an_upload_leaves_nothing_on_the_hub \
    hub_cut_jobs::tests::real_nats::discard_new_after_the_first_chunk_fails_the_cut_and_releases_the_file \
    hub_cut_jobs::tests::real_nats::engram_may_write_only_its_own_files_and_ask_only_in_its_own_name \
    hub_cut_jobs::tests::real_nats::hub_upload_reports_client_payload_limit_distinctly_from_store_full \
    hub_cut_jobs::tests::real_nats::hub_upload_reports_stream_message_size_limit_distinctly_from_store_full \
    hub_cut_jobs::tests::real_nats::losing_the_leaf_after_the_first_chunk_fails_the_cut_and_releases_the_file \
    hub_cut_jobs::tests::real_nats::many_one_byte_streams_fit_in_a_partly_filled_hub \
    hub_cut_jobs::tests::real_nats::pruned_cloud_prefix_retries_then_moves_the_full_range_real_worker_and_nats \
    hub_cut_jobs::tests::real_nats::received_session_folds_and_moves_back_with_its_pruned_prefix_real_worker_and_nats \
    hub_cut_jobs::tests::real_nats::three_frame_streams_round_trip_and_abort_and_release_empty_the_stream \
    hub_objects::tests::nats::a_large_object_download_requests_only_one_chunk_per_poll \
    hub_objects::tests::nats::a_release_leaves_the_other_files_of_the_stream_alone \
    hub_objects::tests::nats::a_repeated_description_changes_nothing_and_goes_with_the_release \
    hub_objects::tests::nats::an_unanswered_release_waits_only_for_its_deadline \
    hub_objects::tests::nats::invalid_descriptions_and_short_reads_fail_verification \
    hub_objects::tests::nats::stream_discard_new_is_a_typed_storage_refusal \
    hub_objects::tests::nats::the_receiver_reads_and_releases_what_the_sender_wrote; do
    printf '%s\n' "$skip"
  done
}

can_install_ci_nats() {
  is_windows && return 0
  [ "${GITHUB_ACTIONS:-}" = true ] || return 1
  case "$(uname -sm)" in
    'Linux x86_64'|'Darwin arm64'|'Darwin x86_64') return 0 ;;
    *) return 1 ;;
  esac
}

install_ci_nats() {
  local archive checksum server version
  if is_windows; then
    archive=nats-server-v2.15.3-windows-amd64.zip
    checksum=b202c46689a56b17e88939b6c53a25294021b000b9c7225209bcb1bbda347bad
    server="${archive%.zip}/nats-server.exe"
  elif [ "$(uname -sm)" = 'Darwin arm64' ]; then
    archive=nats-server-v2.15.3-darwin-arm64.tar.gz
    checksum=a7e25e32247024449e32dcb7129ff416dca3a2cd569fe3c205603ecf8fe5f810
    server="${archive%.tar.gz}/nats-server"
  elif [ "$(uname -sm)" = 'Darwin x86_64' ]; then
    archive=nats-server-v2.15.3-darwin-amd64.tar.gz
    checksum=d274cfb9d6e26ffbb04007bfe744d46a8b4f4e5d218741f8ee89aa687c658bc1
    server="${archive%.tar.gz}/nats-server"
  else
    archive=nats-server-v2.15.3-linux-amd64.tar.gz
    checksum=32e18c1e78d7ef4f86e483070eef3abb2647c3d4d67e29668077c7ad81da0797
    server="${archive%.tar.gz}/nats-server"
  fi
  if [ "$windows_full" = yes ]; then
    # The native tests need the checked binary after the planner exits.
    nats_dir="$(mktemp -d "$(cygpath -u "$CI_WINDOWS_PLAN_DIR")/nats.XXXXXXXX")"
  else
    nats_dir="$(mktemp -d)"
    trap 'rm -rf "$nats_dir"' EXIT
  fi
  (
    cd "$nats_dir"
    # GitHub's release downloads fail transiently (HTTP 5xx and odd codes
    # such as 618); the checksum below still guards what lands.
    curl -fsSLO --retry 5 --retry-delay 3 --retry-all-errors \
      "https://github.com/nats-io/nats-server/releases/download/v2.15.3/$archive"
    if [ "$(uname -s)" = Darwin ]; then
      printf '%s  %s\n' "$checksum" "$archive" | shasum -a 256 -c
    else
      printf '%s  %s\n' "$checksum" "$archive" | sha256sum -c
    fi
    if is_windows; then
      # Git Bash also ships a tar that cannot read ZIP files.
      "$(cygpath -u "$WINDIR")/System32/tar.exe" -xf "$archive"
    else
      tar -xzf "$archive"
    fi
  )
  ENGRAM_NATS_SERVER="$nats_dir/$server"
  if is_windows; then
    version="$("$ENGRAM_NATS_SERVER" -v)"
    if [ "${version%$'\r'}" != 'nats-server: v2.15.3' ]; then
      echo 'installed nats-server did not report v2.15.3' >&2
      return 1
    fi
    # The native test binary reads this environment variable as a Windows path.
    ENGRAM_NATS_SERVER="$(cygpath -aw "$ENGRAM_NATS_SERVER")"
  fi
  export ENGRAM_NATS_SERVER
}

if [ "$windows_full" = yes ]; then
  if [ -z "${CI_WINDOWS_PLAN_DIR:-}" ]; then
    echo 'windows-full must be prepared by the native test driver' >&2
    exit 2
  fi
  if ! is_windows || [ "${ENGRAM_ALLOW_WORKER_RUNTIME_SKIP:-}" != 0 ] ||
     [ -z "${ENGRAM_TEST_WORKER_BUILD_CACHE:-}" ] ||
     [ ! -f "$(cygpath -u "$ENGRAM_TEST_WORKER_BUILD_CACHE")/ready/worker/shim.mjs" ]; then
    echo 'windows-full requires native Windows, required Worker runtime mode and a prepared Worker cache' >&2
    exit 2
  fi
  case "$suite" in
    module-unit|module-it)
      if [ -z "$part" ]; then echo "windows-full requires a part for $suite" >&2; exit 2; fi
      ;;
    core|store|module-targets) ;;
    *) echo "windows-full does not support $suite" >&2; exit 2 ;;
  esac
  # Never fall back to a runner-installed binary or the optional NATS test skips.
  start_windows_plan
  install_ci_nats
  windows_message nats "$ENGRAM_NATS_SERVER"
fi

case "$suite" in
  core) cargo test -p engram-core --features test-support --locked ;;
  store) cargo test -p engram-store --locked ;;
  module-unit)
    # Building the package also builds its test-only ckdev-privacy-trampoline,
    # which the unit tests that supervise a module need on macOS and which
    # `cargo test --bin ck-engram` does not build by itself.
    cargo build -p engram-module --locked
    out="$(cargo run -q -p engram-module --locked -- --version)"
    out="${out%$'\r'}"
    echo "probe: $out"
    # Expected format: `ck-engram VERSION (<12-hex commit>)`, the bare version
    # when the build stamped no commit, with `-dirty` kept when the tree was
    # not clean.
    version=$(bash scripts/release/crate-version.sh)
    shape='^ck-engram ([^[:space:]]+)( \([0-9a-f]{12}(-dirty)?\))?$'
    if [[ ! $out =~ $shape ]] || [[ ${BASH_REMATCH[1]} != "$version" ]]; then
      echo 'version probe contract violated' >&2; exit 1
    fi
    args=()
    if [ "$mode" = fast ]; then args=(--skip tests::fold_scale_worker::); fi
    skip_args=()
    if is_windows && [ "$windows_full" = no ]; then
      # One --skip per name: a single argument would be read as one filter.
      while IFS= read -r skip; do skip_args+=(--skip "$skip"); done < <(worker_runtime_skips)
    fi
    if [ "$windows_full" = no ] && [ -z "${ENGRAM_NATS_SERVER:-}" ] &&
       [ "$(nats-server -v 2>/dev/null || true)" != 'nats-server: v2.15.3' ]; then
      if can_install_ci_nats; then
        install_ci_nats
      else
        while IFS= read -r skip; do
          echo "skipping $skip: nats-server 2.15.3 not installed" >&2
          skip_args+=(--skip "$skip")
        done < <(nats_runtime_skips)
      fi
    fi
    test_target=(test -p engram-module --bin ck-engram --locked)
    run_module_tests ${args[@]+"${args[@]}"} ${skip_args[@]+"${skip_args[@]}"}
    ;;
  module-it)
    cargo build -p engram-module --locked
    cargo run -q -p engram-module --locked -- --version
    # The tests of the doctor's repair answer its question to the person
    # through a test hook that only this feature builds in.
    test_target=(test -p engram-module --test it --features doctor-conformance --locked)
    test_options=(--test-threads=1)
    run_module_tests
    ;;
  module-targets)
    # The daemon's integration tests outside `it`.
    if [ "$windows_full" = yes ]; then
      run_windows_module_targets
    else
      run_test_files engram-module
    fi
    ;;
  worker-prep)
    cache="${ENGRAM_TEST_WORKER_BUILD_CACHE:?worker-prep requires a fresh build cache}"
    if [ "${ENGRAM_ALLOW_WORKER_RUNTIME_SKIP:-}" != 0 ] || [ ! -d "$cache" ] ||
       [ -e "$cache/ready" ] || [ -L "$cache/ready" ]; then
      echo 'worker-prep requires required Worker runtime mode and a fresh build cache' >&2
      exit 2
    fi
    exact_test engram-worker real_worker_e2e destructive_lifecycle_acts_need_a_device_signature
    if [ ! -d "$cache/ready" ]; then echo 'the real Worker test did not populate the build cache' >&2; exit 1; fi
    ;;
  worker-unit)
    cargo test -p engram-worker --lib --test it --locked
    ;;
  worker-real)
    # One Worker serves these tests in turn; all of them take about three minutes.
    cargo test -p engram-worker --test real_worker_e2e --locked -- --test-threads=1
    ;;
  worker-targets)
    # The cloud side's own rules, against the real local Worker: publish, quota,
    # retention, deletion, conversations, wipe and purge.
    run_test_files engram-worker real_worker_e2e
    ;;
  harness) cargo test -p engram-worker-harness --locked ;;
  *) echo "unknown CI test suite: $suite" >&2; exit 2 ;;
esac
