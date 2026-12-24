# Backup enable management samples

This set records the `engram-backup-enable/v1` capability: `engram.backup_enable`,
`engram.backup_enable_cancel` and the additive `setup` member of
`backup.overview` and `backup.overview_watch`. Use the frame type to interpret
the body: unary success uses `result`, a subscription item does not, and refusals
that include the current setup use `detail.setup`.

The recorder sends requests through Engram's management route handler and
delivers setup states using the same coordinator as the live setup flow. Names,
request keys and timestamps are fixtures. The existing backup-app sets are
unchanged and describe the pre-setup fields.

`way-back.json` records what turning backup on answers for a computer that was in
the backup and fell out of it: its current setup, with the way back in. `when` is
not part of a reply: it says when the state comes.

To regenerate and verify the replies:

```sh
UPDATE_ENGRAM_BACKUP_ENABLE_SAMPLES=1 cargo test --locked -p engram-module --bin ck-engram samples_match_management_frames
cargo test --locked -p engram-module --bin ck-engram samples_match_management_frames
```
