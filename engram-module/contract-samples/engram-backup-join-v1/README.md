# Second-computer backup setup: `engram-backup-join/v1`

- `app.json` records the join and shared cancel methods plus the setup object
  from `backup.overview`. The app sees the other computer's name and the card's
  deadline, but never sees the enrollment blobs.
- `peers.json` records the replies of the two operations shared with other
  computers. Only a status read includes the sealed answer. The blobs in the
  sample are stand-ins, not usable enrollment data.
- `changed-keys.json` records the replies to a computer that is in the backup
  already and asks for backup keys that were made without it. The sealed keys
  are a stand-in, too.
- `way-back.json` records the overview and the join of a computer that was in the
  backup and fell out of it, because it was removed or lost its keys. It has
  every state that the setup page draws for that. `when` is not part of a reply:
  it says when the state comes. A computer that is back in looks like
  `overview_on` in `app.json`.
- `copied.json` records the same for a computer that shares its entry with
  another one, after a copied disk or a restored copy. It has `when`, too.
- `asked-too-often.json` records the wait for a computer that takes no request
  for now, because three in the last hour weren't allowed. It has `when`, too.
- `introduced-card.json` records the approval card that is filed for a computer
  that another of the person's computers introduced. It has the fact
  `Paired through`.

Each sample records the management method, reply frame type and decoded JSON
body. The app samples exercise the management handlers; the peer samples run
the incoming handler with scripted Connected Devices, Approvals and enrollment,
and encode its replies using the production management response helpers.

Regenerate the files from the repository root:

```sh
UPDATE_ENGRAM_BACKUP_JOIN_SAMPLES=1 cargo test --locked -p engram-module --bin ck-engram samples_match_management_frames
```
