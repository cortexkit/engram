# Second-computer backup setup: `engram-backup-join/v1`

- `app.json` records the join and shared cancel methods plus the setup object
  from `backup.overview`. The app sees the other computer's name and the card's
  deadline, but never sees the enrollment blobs.
- `peers.json` records the replies of the two operations shared with other
  computers. Only a status read includes the sealed answer. The blobs in the
  sample are stand-ins, not usable enrollment data.

Each sample records the management method, reply frame type and decoded JSON
body. The app samples exercise the management handlers; the peer samples run
the incoming handler with scripted Connected Devices, Approvals and enrollment,
and encode its replies using the production management response helpers.

Regenerate both files from the repository root:

```sh
UPDATE_ENGRAM_BACKUP_JOIN_SAMPLES=1 cargo test --locked -p engram-module --bin ck-engram samples_match_management_frames
```
