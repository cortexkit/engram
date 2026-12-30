# Confirmed restore run replies

The confirmed restore end-to-end test records `samples.json` from Engram's
management dispatch and from a test double for the CortexKit service on the
registered control connection. It runs the cloud side against the local
Worker. The three `engram.restore_*` calls are still switched off and not
advertised; the test opens the gate only in its fixture.

A record has `name`, `call: {op, params}`, and exactly one of `answer` or
`refusal: {code, detail}`. For a management call, `answer` is the response's
`result` object; for a service exchange it is the full service answer,
including `op`. A service request's `op` is lifted out of its frame body and
the remaining members are `params`. The record omits the transport header
and normally the refusal's human-readable `message`. `ready_needs_recovery_key`
and `ready_other_key` record the complete refusal, including that message.
`detail: null` denotes no detail
in the recorded refusal; do not require a null member in the wire response.
Missing detail means the reason is not known, not that the run doesn't exist.

- `run_unknown` has `reason: "no_such_run"` when the run is unknown
  (`ready_wrong_run`) or `reason: "not_running"` with the service's `state`
  word when the run is known but not running (`prepare_run_not_running`,
  `ready_run_stopped_while_pinning`, `ready_run_stopped_after_join`). The
  last case leaves the computer enrolled but creates no pin. `ready_service_unsupported` records
  this code without a known reason.
- `folder_unreadable` has `reason: "not_ours"` when Engram cannot establish
  ownership of the folder (`prepare_foreign_folder`), `reason: "changed"`
  when a published folder's contents no longer verify (`prepare_failed_once`),
  or `reason: "io"` when the folder cannot be read (`prepare_folder_io`).
- `ready_needs_recovery_key` records the refusal when the Vault forgot the
  entered words after confirmation and the run's key request needs them again.
  `ready_other_key` records that the entered key differs from the one that
  opens the recovery copy; its detail names the required key's public ID.
- The fresh-computer readiness cases refuse when the Vault lost the key,
  replies for a different selection or run, or cannot supply credentials;
  when the selected backup is gone or its recovery copy cannot be opened;
  when the computer belongs to another account; and when the history is full
  or changes on every attempt. They also cover an unavailable cloud and a
  restore read that hits the cloud's rate limit. None reports `backup_ready`
  before the pin.

Compare operation names, member names and types, phases, refusal codes and
which optional members are present. `check_only` is optional (false when
omitted). A preparing reply contains the two byte counters; SQLite `progress`
is only present when there are check callbacks to report. Its `what` is
`"sqlite_check"` and its `done` counts callbacks; there is no `total` for
that check. The running examples are polled before the service acknowledges
publication, so both byte counters can already be equal. A successful
prepared reply includes `document_sha256`. A check-only reply always has
`prepared_bytes` and has a digest only when that module has a reusable
folder. It is an all-or-nothing count per module: the two partial-plan cases
show one usable module and one missing module, not a byte count for an
unfinished folder. For the service replies, `restore.active` omits `run`
when idle, and `restore.run` has a `step` only when the service includes
one; the step's `document_sha256` appears after `restore.prepared`.

Run IDs, account and backup IDs, digests, timestamps, paths, and sizes in
the file describe a synthetic fixture. Don't use their literal values for a
real restore. `/example/engram-restore/` stands for the fixture's temporary
folder; the recorder also substitutes synthetic backup IDs and recomputes
`plan_sha256` for the resulting plan. Document digests are consistent aliases
per module, not hashes of files under that example path. Byte counts are
the fixture's observed logical sizes. Live byte counters and SQLite callback
counts depend on the data, the SQLite build, and when the caller polls; they
are not fixed values or a measure of how far SQLite has to go.

## Verify or refresh

With the local Worker runtime available, run:

```sh
cargo test --locked -p engram-module --bin ck-engram \
  confirmed_run_holds_before_ready_reuses_after_restart_recovers_expired_pin_and_finishes_two_modules
```

The test compares fresh cases and their serialized bytes with `samples.json`
and checks `SHA256SUMS`. To refresh, set `ENGRAM_RESTORE_RUN_SAMPLE_OUTPUT` to
an absolute scratch directory and run the same test. Review both generated
files before replacing the checked-in pair. Don't edit recorded replies by
hand.
