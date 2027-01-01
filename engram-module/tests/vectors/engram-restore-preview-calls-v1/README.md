# Restore preview management calls v1

`cases.json`, `unreadable.json` and `removed.json` record actual management replies, with the `result` envelope on
success and the error body on refusal. The fixtures use a synthetic account,
signed roots and encrypted test objects. No words, bearer tokens, recovery
keys, seeds or backup contents are recorded here. The tests replace the
credential service and publish synthetic fixtures; the cloud reads go to a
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

`computers[].removed` is `true` for a computer that was taken out of the backup
or was set up anew under another entry. Its backups can be restored like any
other. The member is left out for a computer that still belongs to the backup.

A root that cannot be read or verified does not hide the rest of the list.
`computers[].newest.unreadable` or `backups[].unreadable` is `true` for that
backup. The row still carries its selection IDs and any sizes supplied by the
cloud, but no `made_at_ms` or identity from the root. A computer row can still
show its sealed name and `more_backups: true`. Exact inventory for the affected
backup still refuses. A refusal that affects the whole read, such as a rate
limit or account erasure, is not an unreadable row.

`backup-seen.json` records `restore.backup_seen` on the registered CortexKit
connection. Each `service` exchange has a request and a typed reply. The
successful reports show both optional source values, only a machine ID, and
neither value. Where an exchange includes an outer `reply`, it is the resulting
inventory management reply: success for an older service that doesn't know the
operation, or refusal for an unexpected acknowledgement, a busy service, or
an explicit `restore_unavailable` error. A refusal never includes the inventory.

`before-key.json` records refusals when the account can say whether a backup
exists before the recovery words are available. `plan-facts.json` records an
inventory first page with optional hints from two modules, one packed and one
stored in the older chunk format. The reserved files are not inventory entries.

To regenerate against the local Worker on the build server:

```sh
ENGRAM_TEST_WORKER_BUILD_CACHE=$(mktemp -d) ENGRAM_RECORD_RESTORE_PREVIEW=1 \
  cargo test --locked -p engram-module --bin ck-engram -- \
  restore_runtime::preview::tests
```

Take the `.received.json` files from that run, review them, remove `.received` from
the names, and refresh `SHA256SUMS`.
