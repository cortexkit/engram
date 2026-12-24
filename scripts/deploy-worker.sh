#!/usr/bin/env bash
# Deploy the Worker only after the commit is present on master and its CI run passed.
#
#   scripts/deploy-worker.sh
#
# The script records the current version before deploying so a failed health
# check leaves the exact manual rollback command available without rolling back
# a potentially useful deployment automatically.
set -euo pipefail

refuse() {
  printf 'deploy-worker: refusing: %s\n' "$1" >&2
  exit 1
}

script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
repo_root="$(cd -- "$script_dir/.." && pwd)"
cd "$repo_root"

if ! working_tree="$(git status --porcelain)"; then
  refuse 'could not determine whether the working tree is clean'
fi
if [[ -n "$working_tree" ]]; then
  refuse 'the working tree has uncommitted changes'
fi

# Update the exact remote-tracking ref used below rather than relying on
# FETCH_HEAD, which can leave origin/master stale in a partial fetch.
if ! git fetch origin master:refs/remotes/origin/master; then
  refuse 'could not fetch origin/master'
fi
if ! git merge-base --is-ancestor HEAD origin/master; then
  refuse 'HEAD is not an ancestor of the fetched origin/master'
fi

if ! commit="$(git rev-parse HEAD)" || [[ -z "$commit" ]]; then
  refuse 'could not resolve the checkout commit'
fi

# A full CI run takes about an hour. If this code has passed the same tests
# already, for example on its train branch before a last change that touches only
# tests, set ENGRAM_LOCAL_GATE_SHA to the checkout commit to deploy without waiting.
if [[ -n "${ENGRAM_LOCAL_GATE_SHA:-}" ]]; then
  if [[ "$ENGRAM_LOCAL_GATE_SHA" != "$commit" ]]; then
    refuse "ENGRAM_LOCAL_GATE_SHA names $ENGRAM_LOCAL_GATE_SHA, not the checkout commit $commit"
  fi
  gate_source="local gate attested for $commit"
else
if ! ci_runs="$(gh run list --commit "$commit" --workflow ci.yml --json conclusion,headSha)"; then
  refuse "could not query the CI workflow for commit $commit"
fi

# gh returns structured run data; match both fields so a similarly named or
# newer run cannot make a different commit appear safe to deploy.
if ! printf '%s\n' "$ci_runs" | python3 -c '
import json
import sys

commit = sys.argv[1]
try:
    runs = json.load(sys.stdin)
except (json.JSONDecodeError, TypeError):
    sys.exit(1)
if not isinstance(runs, list):
    sys.exit(1)
sys.exit(0 if any(
    isinstance(run, dict)
    and run.get("headSha") == commit
    and run.get("conclusion") == "success"
    for run in runs
) else 1)
' "$commit"; then
  refuse "the CI workflow has no successful run for commit $commit"
fi
  gate_source="CI passed for $commit"
fi

worker_dir="$repo_root/engram-worker"
cd "$worker_dir"

# Set ENGRAM_WORKER_PREBUILT=1 to deploy the build/ folder as it is, made by
# scripts/build-worker.sh on another computer. The program contains the commit
# it was built from. Only a build for the tests contains the name of the switch
# that turns their controls on.
if [[ -n "${ENGRAM_WORKER_PREBUILT:-}" ]]; then
  if ! grep -aqF "$commit" build/index_bg.wasm; then
    refuse "engram-worker/build was not made from the checkout commit $commit"
  fi
  if grep -aqF TEST_ROW_COUNTERS build/index_bg.wasm; then
    refuse 'engram-worker/build was made for the tests'
  fi
  gate_source="$gate_source, built elsewhere"
fi

if ! deployment_list="$(npx wrangler deployments list --json)"; then
  refuse 'could not read the currently deployed Worker version'
fi
# Wrangler orders deployments oldest first. Use the newest record's sole
# 100%-traffic version; a split deployment has no safe single rollback target.
if ! rollback_version="$(printf '%s\n' "$deployment_list" | python3 -c '
import json
import sys

try:
    deployments = json.load(sys.stdin)
    if not isinstance(deployments, list) or not deployments:
        sys.exit(1)
    if not all(
        isinstance(deployment, dict)
        and isinstance(deployment.get("created_on"), str)
        for deployment in deployments
    ):
        sys.exit(1)
    latest_time = max(deployment["created_on"] for deployment in deployments)
    latest_deployments = [
        deployment for deployment in deployments
        if deployment["created_on"] == latest_time
    ]
    if len(latest_deployments) != 1:
        sys.exit(1)
    latest = latest_deployments[0]
    versions = latest["versions"]
    if not isinstance(versions, list):
        sys.exit(1)
    active = [
        version for version in versions
        if isinstance(version, dict) and version.get("percentage") == 100
    ]
    if len(active) != 1 or not isinstance(active[0].get("version_id"), str):
        sys.exit(1)
    print(active[0]["version_id"])
except (json.JSONDecodeError, KeyError, TypeError):
    sys.exit(1)
')"; then
  refuse 'Wrangler did not report exactly one current version receiving 100% of traffic'
fi
if [[ ! "$rollback_version" =~ ^[[:alnum:]_-]+$ ]]; then
  refuse 'Wrangler did not report a valid current deployment version id'
fi
printf 'Rollback target: %s\n' "$rollback_version"

if ! deploy_output="$(npx wrangler deploy)"; then
  refuse 'Wrangler deploy failed'
fi
printf '%s\n' "$deploy_output"
new_version="$(printf '%s\n' "$deploy_output" | awk '
  /^(Current )?Version ID:/ {
    sub(/^(Current )?Version ID:[[:space:]]*/, "")
    sub(/[[:space:]].*$/, "")
    print
    exit
  }
')"
if [[ ! "$new_version" =~ ^[[:alnum:]_-]+$ ]]; then
  refuse 'Wrangler deploy did not report a valid new version id'
fi

health_url='https://backup.cortexkit.io/health'
if health_code="$(curl --silent --show-error --output /dev/null --write-out '%{http_code}' \
  --connect-timeout 10 --max-time 30 "$health_url")" && [[ "$health_code" == '200' ]]; then
  health_result='HTTP 200'
else
  health_result="failed (HTTP ${health_code:-unavailable})"
  printf 'deploy-worker: health check failed: %s\n' "$health_result" >&2
  printf 'Rollback command: npx wrangler rollback %s\n' "$rollback_version" >&2
fi

printf 'Worker deploy: commit %s, version %s, rollback %s, health %s, gate: %s\n' \
  "$commit" "$new_version" "$rollback_version" "$health_result" "$gate_source"

if [[ "$health_result" != 'HTTP 200' ]]; then
  exit 1
fi
