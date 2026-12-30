# Restore preview management calls v1

`cases.json` records actual management replies, with the `result` envelope on
success and the error body on refusal. The fixtures use a synthetic account,
signed roots and encrypted test objects. No words, bearer tokens, recovery
keys, seeds or backup contents are recorded here. The test only replaces the
credential service and publishes synthetic fixtures; the cloud reads go to a
real local Worker.

The list has one row per computer by default. `{device}` lists that device's
backups. `next_cursor` is present only with `more: true`; pass it back with the
same selectors. Do not treat an omitted field as a zero, an unknown identity
as this computer, or a stale backup selection as the next available backup.
`can_recover: false` currently carries `cannot_recover_reason: control_chain_full`;
readers should accept future reason codes. The capture times are signed, not
the dates the cloud received the uploads. Earlier copies carried forward into
a backup keep their original `read_at_ms`. Conversations' streams are outside
the backup inventory.

To regenerate against the local Worker on the build server:

```sh
ENGRAM_TEST_WORKER_BUILD_CACHE=$(mktemp -d) ENGRAM_RECORD_RESTORE_PREVIEW=1 \
  cargo test --locked -p engram-module --bin ck-engram -- \
  restore_preview_real_worker_dispatch_reads_without_enrollment_or_writes
```

Take `cases.received.json` from that run, review it, rename it to `cases.json`,
and refresh `SHA256SUMS` for `cases.json`.
