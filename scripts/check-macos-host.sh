#!/usr/bin/env bash
# Check the machine as well as the process so Rosetta can't stand in for Intel.
set -euo pipefail

case "${1:-}" in
  arm64) arch=ARM64 ;;
  x86_64) arch=X64 ;;
  *) echo 'expected macOS architecture arm64 or x86_64' >&2; exit 2 ;;
esac

machine=$(uname -sm)
if [[ "$machine" != "Darwin $1" ]] ||
   [[ "${GITHUB_ACTIONS:-}" == true && "${RUNNER_ARCH:-}" != "$arch" ]]; then
  echo "expected native Darwin $1; got $machine (runner architecture: ${RUNNER_ARCH:-unknown})" >&2
  exit 1
fi

# Intel does not have this sysctl; -i ignores that missing key.
translated=$(sysctl -in sysctl.proc_translated)
if [[ -n "$translated" && "$translated" != 0 ]]; then
  echo 'expected native macOS, not a process running under Rosetta' >&2
  exit 1
fi
printf 'Verified native %s\n' "$machine"
