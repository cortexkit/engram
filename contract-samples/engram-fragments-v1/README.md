# Session fragment door replies (`session-fragments/v1`)

`samples.json` records requests and their reply bodies from the registered
session door. A fixture sets aside two histories and supplies fixed part IDs
and times so the replies can be compared byte for byte. It puts the caller
on a single computer, with an unavailable deletion check for the refusal,
and records a peer deletion before the final read.

Regenerate from a worktree with a writable samples directory:

```sh
ENGRAM_REGEN_FRAGMENT_SAMPLES=1 cargo test --locked -p engram-module --bin ck-engram \
  fragment_tests_real_door_records_replies_and_checks_deletion_on_every_read
cd contract-samples/engram-fragments-v1
sha256sum samples.json > SHA256SUMS
```

To record to a different file, set `ENGRAM_REGEN_FRAGMENT_SAMPLES` to that
path instead of `1`.

The [participant contract](../../SESSION_WRITER_CONTRACT.md#held-session-fragments)
defines the request fields, pagination, and retry rules.
