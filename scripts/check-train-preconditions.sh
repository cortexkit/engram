#!/usr/bin/env bash
# Assert the CI-gated train-branch preconditions still hold in ci.yml.
#
# Every one of these was verified once by hand on 2026-09-06 and reported to
# the fleet. The hold on private repos has no end date, and this workflow
# will be edited many times before protection is ever enabled -- a narrowed
# trigger or a path-gated job would go unnoticed until the day it matters,
# which is the worst moment to learn it. A note records a procedure; this
# runs it. Wired into ci.yml so the check ages with the file it checks.
#
# Three assertions:
#   1. on.push.branches includes train/**   -- else a train branch produces no
#      check and the first fast-forward lands on a run that never happened.
#   2. no job or step `if` on github.ref or github.event_name -- else the
#      workflow fires on a train and the gated job silently skips. Read each
#      `if` VALUE via YAML parse: a folded `if: >-` puts the condition on the
#      lines below the key, invisible to a line grep.
#   3. concurrency.group keys on github.ref -- else a train push cancels the
#      in-flight master run in a shared group.
set -euo pipefail
cd "$(dirname "$0")/.."
scripts/check-file-sizes.sh
# This override exists for the self-test; normal runs keep checking ci.yml.
workflow="${TRAIN_PRECONDITIONS_WORKFLOW:-.github/workflows/ci.yml}"
python3 - "$workflow" <<'PY'
import sys
try:
    import yaml
except ImportError:
    sys.exit("train preconditions: PyYAML is required; install it for python3 (python3 -m pip install PyYAML)")
d = yaml.safe_load(open(sys.argv[1]))
on = d.get(True, d.get("on", {}))
failures = []

branches = on.get("push", {}).get("branches", [])
if "train/**" not in branches:
    failures.append(f"push trigger lacks train/**: {branches}")
# While this repo is unprotected (private, no branch protection), the
# master trigger is the ONLY observer of an off-train push. Dropping it is
# safe only once protection refuses an unchecked sha -- and that day has no
# date. A workflow that quietly became train-only would pass the arm above
# and watch nothing.
if "master" not in branches:
    failures.append(f"push trigger lacks master (the only observer while unprotected): {branches}")

def _iter_ifs(o):
    if isinstance(o, dict):
        for k, v in o.items():
            if k == "if":
                yield v
            yield from _iter_ifs(v)
    elif isinstance(o, list):
        for v in o:
            yield from _iter_ifs(v)

def walk(o, path=""):
    if isinstance(o, dict):
        for k, v in o.items():
            if k == "if":
                cond = str(v)
                if "github.ref" in cond or "github.event_name" in cond:
                    failures.append(f"path-dependent `if` at {path}: {cond.strip()}")
            walk(v, f"{path}.{k}" if path else k)
    elif isinstance(o, list):
        for i, v in enumerate(o):
            walk(v, f"{path}[{i}]")
jobs = d.get("jobs", {})
if not jobs:
    failures.append("workflow defines zero jobs")
walk(jobs, "jobs")

group = str(d.get("concurrency", {}).get("group", ""))
if "github.ref" not in group:
    failures.append(f"concurrency.group does not key on github.ref: {group!r}")

if failures:
    print("train preconditions FAILED:")
    for f in failures:
        print(f"  - {f}")
    sys.exit(1)
# Name what was examined, never only the verdict: a parse that found zero
# jobs, or a step that never ran, must not print the same line as a
# healthy workflow. The counts are the denominator a reader can check.
n_if = sum(1 for _ in _iter_ifs(jobs))
print(
    f"train preconditions hold: branches={branches} if-conditions-read={n_if} "
    f"concurrency.group={group!r} jobs={list(jobs.keys())}"
)
PY
