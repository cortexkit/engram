# `engram-recover-vault-key-v1`

`samples.json` shows the operator management request and reply bodies for
`engram.recover`. Use an account JWT and either the unpadded base64url vault key
for a copy sealed by the vault key (format 2), or the backup recovery code for
a copy still sealed by the old code (format 1). If the request omits
`workerUrl`, the daemon uses its managed Worker setting.

The derived key in the sample is a synthetic test vector, not an account
credential. Angle-bracket placeholders must be replaced with actual values.
Only `complete: true` means the computer holds an operational key. If the
reply is lost, retry with the same credential. A pending rekey blocks
`restore.run` until recovery finishes. The device list shows computers that
remain enrolled; recovery does not revoke them.
