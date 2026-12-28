# Engram causes v1 management recordings

Each JSON file is a map keyed by scenario. `method` names the request,
`frame` names the response frame type, and `reply` is the frame's decoded JSON
body (including the `result` envelope on a response). Replay `reply` as-is:
do not strip causes before feeding it to an app. `errors.json` also includes
the request `params`; each overview request has empty params.

* `errors.json`: an eligible desktop binding receives refusals for a missing
  archive, an unknown restore or export job, a watch of an unknown job, and an
  unmatched restore selection. The unmatched selection was refused before
  work started; the read refusals have no `started` member.
* `overview.json`: a setup requiring an update has `setup.causes` on both the
  overview response and watch event. The test drives the normal setup
  classifier with a fixture cloud refusal.

The management tests `restore_export_archive_and_watch_refusals_are_enriched_at_egress`
and `overview_causes_record_setup_update_on_reply_and_watch` compare actual
handler frames to these recordings. Check file bytes with `sha256sum -c SHA256SUMS`
from this directory. The old contract sample sets are not updated by these
tests. In-repository legacy decoding is synthetic and is not replay in a
released app.
