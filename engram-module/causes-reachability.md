# Auditing Engram cause reachability

`causes-reachability.json` accounts for the active Engram codes in the published
registry. Each path is conditional on the caller's eligibility, the selected
problem or operation outcome, and the frame having room. The path starts with
an Engram production condition, not an outbound string that happens to match a
registry code. There are no active codes without a production path in this account.

## Retired codes (no cause emitter)

| Code | Legacy condition or reason for retirement |
| --- | --- |
| `archive_ticket_unknown` | Unknown, expired or wrong-purpose tickets are refused on session/archive-cut routes, not on eligible management `archive.ticket` requests, which issue tickets rather than consume them. See `src/archive/tickets.rs` and `src/session_door.rs`. |
| `backup_retired_list_unavailable` | Kept for registry compatibility only. An unused cache directory that cannot be removed has its own `backup_retired_cache_kept` cause. |
| `capture_halted` | A scheduler history code or generic health code. Health emits the applicable capture gate causes instead, and scheduler history is not enriched. See `src/capture/scheduler.rs` and `src/health/mod.rs`. |
| `job_cancelled` | Cancellation's internal stop is rendered as the `cancelled` phase, not a failed job refusal. See `src/backup_app/jobs/progress.rs` (`finish`). |
| `restore_database_check_problem` | A private-target damage refusal carries the same nonempty findings both in legacy detail and as typed facts. A rowless refusal does not establish a finding. See `src/restore_runtime/private_target.rs` and `src/restore_runtime/mod.rs` (`restore_run_staged`). |
| `restore_origin_unknown` | A legacy warning remains decodable on replay. Resolving the signer checks the digest, signature and roster keys that authenticated the source; unresolved origin is not an additive cause. See `src/restore_runtime/source.rs` and `src/backup_app/jobs/tests/reply_causes.rs`. |
| `restore_prepared_expectation_missing` | Restore verifies every entry has an expectation in the live journal's in-memory map before install; failure of this check has the legacy code `restore_journal_failed`. The core install check uses that same map. See `src/restore_runtime/mod.rs` and `src/restore_runtime/journal.rs`. |

## Egress checks

Management errors and responses pass through `body_with_causes` in
`src/main.rs`. `session_offsets_watch::emit_with_causes` uses it for the
job and overview stream events. The control health answer uses the underlying
`body_bytes_with_causes` directly in `management::handle_control_request` so it
retains its control envelope. `reply::tests::optional_enrichment_preserves_the_original_at_the_boundary`
tests the common byte guard at and above the limit. The refusal and job tests
also compare actual frame envelopes and bodies at the boundary.

Successful management enrichment is confined to restore findings, job status,
stopped uploads and overview data. Enriched structures are created for egress,
not signed, recorded or replayed as stored answers. The management handler
sends join request/status responses without an app context and passes secret
results to the existing sender and scrubbing path. The sender test
`management::tests::secrets::a_reply_with_a_recovery_code_is_wiped_after_it_is_written`
checks unchanged framed bytes and wiping for recovery codes and sealed join
answers. Tests for typed values and merge in `tests/cause_registry.rs` and
`src/management/tests/refusal_causes/` show that new entries use declared typed
facts, not free-form message or detail text. The merge retains an existing
foreign list only on the same error; the origin attribution test checks the
next reply does not acquire entries from that list.
