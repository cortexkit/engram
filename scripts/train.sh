#!/usr/bin/env bash
# The gating workflow here is ci.yml. train-push.sh reads WATCH_CI_WORKFLOW at
# its line 93, before it sources scripts/train-push.local.sh, so an export
# inside the hook arrives too late for the workflow existence check -- the
# variable must come from the caller. This wrapper is the caller, and it is
# shorter to type than the spelling that forgets the variable.
exec env WATCH_CI_WORKFLOW=ci.yml "$(dirname "$0")/train-push.sh" "$@"
