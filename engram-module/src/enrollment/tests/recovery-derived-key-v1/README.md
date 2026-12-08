The Credential Vault's recorded wire for `recovery.derived_key`: the request engram
sends and each reply the vault can give (the derived key with its recovery key id,
and every refusal). Engram's tests replay these bytes to check that its vault client
sends the right request and maps each reply as the design says.

Copied byte-for-byte from the Credential Vault repository (claustrum) at commit
`1f69ee8ceb631a5f97590e169ff596fe0d74e41c`, folder
`crates/credentials-module/tests/fixtures/recovery-derived-key-v1/`. If the vault
changes this wire, it publishes a new set under a new name; don't edit these files.
