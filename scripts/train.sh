#!/usr/bin/env bash
# Only the fast ci.yml workflow gates a landing. Full tests and mutation replay
# run independently; neither delays a train or a deploy. Set the workflow before
# train-push.sh starts so its precondition probe and watcher use the same gate.
#
# The layout check runs here too, so a force-added internal file under
# .cortexkit/ is refused before anything is pushed, not only once CI runs.
"$(dirname "$0")/check-cortexkit-layout.sh" || exit $?
exec env WATCH_CI_WORKFLOW=ci.yml "$(dirname "$0")/train-push.sh" "$@"
