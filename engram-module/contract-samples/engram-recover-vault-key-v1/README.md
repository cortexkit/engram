# `engram-recover-vault-key-v1`

[`samples.json`](samples.json) shows the request and reply bodies for
`engram.recover`. Use an account JWT and either `derivedKey`, the unpadded
base64url 32-byte key derived by the vault for `engram/recovery-copy/v1`
(format 2), or `recoveryCode` for an unmoved account (format 1). Recovery uses
the built-in cloud address; a request that names `workerUrl` is refused.

The derived key in the sample is a synthetic test vector, not an account
credential. Angle-bracket placeholders must be replaced with actual values.
Only `complete: true` means the computer holds an operational key. If the
reply is lost, retry with the same credential. A pending rekey blocks
`restore.run` until recovery finishes. The device list shows computers that
remain enrolled; recovery does not revoke them.

[`restore-run.json`](restore-run.json) was captured from the live `restore.run`
handler after recovery against a local Worker. Pass `privateTarget: true`,
choose the backup with `device` and `generation`, and name its vault entry
IDs in `paths`. `targetRoot` must be an existing, empty directory outside
the vault's data root, owned by the daemon user. On Unix it must have mode
0700 and not be a symlink. On Windows it must have a protected DACL that
grants access only to that user, and must not be a reparse point (including
a junction). A preview with `dryRun: true` does not write to the target or
show a confirmation. A private-target restore uses
the names recorded in the backup, not names from a local catalog, and the
dry run lists those same names. Send the same request without
`dryRun` to restore. The success reply lists the verified entries in `restored`.
The recorded refusals cover an unsafe target and a pending recovery rekey.
The examples use Unix paths, but show the same request, response, and refusal
codes on Windows. The `restore_target_unsafe` message describes the platform's
directory requirements.

Both `engram.recover` and `restore.run` are operator management operations.
Before acting, they ask for the computer's own confirmation (except restore
previews). The displayed summaries are:

- `recover backup account <accountId> using your vault's recovery key and enroll this computer with a fresh device key`
- `restore "store" of Credential Vault, "trust" of Credential Vault from backup <generation> of computer <first 8 characters of source-device> into "<targetRoot>"; no existing file is replaced`

A long path loses its middle, so that the question stays within 200 characters.
The computer appears by its name in quotation marks instead of the 8 characters
when Engram has already read that name. The questions are text for a person: the
wording may change, so don't compare it.

To regenerate the live restore samples after installing the local Worker,
set `ENGRAM_VAULT_RESTORE_SAMPLE_OUTPUT` to an absolute path to a new file and
run `cargo test --locked -p engram-module --bin ck-engram -- vault_restore_contract_samples_match_production_replies`.
The same test without that variable checks the recorded replies.
