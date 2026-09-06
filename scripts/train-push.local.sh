# Sourced by train-push.sh as the repo-local preflight. Runs the same
# precondition checker CI runs as its first step, so a workflow edit that
# would fail the train's own gate is refused here, before the push, with the
# checker's denominator line rather than a red run twelve minutes later.
scripts/check-train-preconditions.sh || refuse "train preconditions do not hold -- see the line above"
