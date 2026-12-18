# Plain session-door samples

Each JSON file contains the request and unmodified reply bodies recorded from
the real daemon's `session-door`, called as the attested `reserved:basal`
module on a computer without cloud backup. No request has a `cutId`. The test
admits two records, `abc` and `defg`, at offsets 0 and 3, making the durable
end 7. Offsets and limits count bytes; payloads are lowercase hexadecimal.

| File | Recorded behavior |
| --- | --- |
| `read-mid-stream.json` | Read across the record boundary, starting inside the first record. |
| `read-end.json` | Empty read at the durable end. |
| `read-out-of-range.json` | Read beyond the end, with `detail.streamEnd`. |
| `read-too-large.json` | Limit above 1 MiB, with `detail.cap`. |
| `read-invalid-session.json` | Malformed session reference, with `detail.field`. |
| `digest-durable-end.json` | Digest at the default durable end. |
| `digest-earlier-end.json` | Digest at the first record end. |
| `digest-empty.json` | Digest of empty input at end zero. |
| `digest-out-of-range.json` | Digest beyond the end, with `detail.streamEnd`. |
| `digest-unindexed.json` | Digest at an offset inside a record. |
| `checkpoint-no-cloud.json` | Checkpoint refused `cloud_backup_off`. |
| `trim-no-cloud.json` | Trim refused `cloud_backup_off`. |
| `discard-local-floor.json` | Discard sets the local floor to the durable end. |
| `read-below-floor.json` | Read below the discard-created floor. |
| `digest-below-floor.json` | Digest below the discard-created floor. |

Checkpoint and trim cannot establish a floor without cloud backup on this
computer. The below-floor examples instead follow `session.discard`; they do
not demonstrate a cloud-confirmed trim.

The contract test compares the full set of regenerated requests and replies
against these files. To inspect regenerated values without overwriting them:

```sh
ENGRAM_SESSION_DOOR_SAMPLE_OUTPUT=/absolute/path/samples.json \
  cargo test -p engram-module --locked --test session_door_contract_samples \
  session_door_contract_samples_match_production_replies -- --exact --test-threads=1
```

Review the filename-to-sample map before updating individual files. Unset the
variable to run the comparison. After updating samples or this README, run in
this directory:

```sh
(export LC_ALL=C; shasum -a 256 README.md *.json > SHA256SUMS)
```
