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

`account-changed.json` records overview when the computer left the backup
account, after it joined another account with or without a backup, and after
it returned to its backup account.

`invitation.json` records the Desktop-only `setup.invitation` field on overview
replies and items from an already-open overview watch. It distinguishes pending
or invalid evidence from a definite invitation or refusal. A fresh eligibility
read checks access before credit, so `out_of_credit` means backup is open to
the account. A credit error alone from the vault or an upload proves nothing.
Existing backups omit the field. The POST refusal example shows that a
previous invitation does not authorize turning on backup.

`before-the-first-backup.json` records what the backup page reads on a computer
whose account may turn on backup and never did. `backup.list` is refused with
`not_enrolled` there, which means that there are no backups yet: the page has to
offer the first one. Any other refusal of `backup.list` says nothing about that.

To regenerate and verify the replies:

```sh
UPDATE_ENGRAM_BACKUP_ENABLE_SAMPLES=1 cargo test --locked -p engram-module --bin ck-engram samples_match_management_frames
cargo test --locked -p engram-module --bin ck-engram samples_match_management_frames
UPDATE_ENGRAM_BACKUP_ENABLE_SAMPLES=1 cargo test --locked -p engram-module --bin ck-engram matches_management_recording
cargo test --locked -p engram-module --bin ck-engram matches_management_recording
```
