#!/usr/bin/env bash
# Build the Worker for a deploy on another computer than the one that deploys.
#
#   scripts/build-worker.sh <commit>
#
# Copy engram-worker/build/ into a clean checkout of that commit and run
# ENGRAM_WORKER_PREBUILT=1 scripts/deploy-worker.sh there. The commit is an
# argument because a copy of the sources on a build server has no git history.
set -euo pipefail

if [[ ! "${1:-}" =~ ^[0-9a-f]{40}$ ]]; then
  printf 'usage: scripts/build-worker.sh <commit, 40 hex digits>\n' >&2
  exit 2
fi
cd "$(dirname -- "${BASH_SOURCE[0]}")/../engram-worker"
# The same steps that Wrangler runs when it builds the Worker itself.
command="$(python3 -c 'import tomllib; print(tomllib.load(open("wrangler.toml", "rb"))["build"]["command"])')"
env -u ENGRAM_WORKER_PREBUILT ENGRAM_WORKER_GIT_SHA="$1" bash -c "$command" >/dev/null
grep -aqF "$1" build/index_bg.wasm
ls -l build
