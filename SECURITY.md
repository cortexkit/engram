# Security

## Reporting a vulnerability

Report vulnerabilities privately through GitHub. On this repository's
**Security** tab, choose [Report a vulnerability](https://github.com/cortexkit/engram/security/advisories/new).
Do not open a public issue for an unpatched vulnerability.

Include the affected commit or release, platform, impact and the shortest
reproduction you can share safely. Redact recovery codes, keys, tokens,
connection files and private backup or session data from logs and examples.

## Trust boundaries

- **Local computer.** Backup and Restore (`ck-engram`) trusts the local
  CortexKit daemon to launch it and attest the caller and route. The daemon
  connection file is a credential. Protect the local account, daemon, module
  binaries, vault and recovery material. A compromised local account or an
  enrolled device with access to plaintext is outside the confidentiality
  guarantee.
- **Backup cloud.** Engram encrypts objects before uploading them. The Worker
  does not hold backup decryption keys. It does see protocol metadata, such as
  object sizes, identifiers and request timing. Encryption protects backup
  contents, not their availability; a hosting operator can still remove
  stored objects. See [Architecture](ARCHITECTURE.md) for what the client and
  cloud each verify.
- **Destructive operations.** A CortexKit account login alone cannot destroy
  backups. The Worker verifies signed lifecycle acts, and the module also
  checks operator presence before starting destructive management operations.
  See [Destructive authorization](DESTRUCTIVE_AUTH.md).
- **Restore and moves.** Engram verifies bytes and restores them beside live
  data. The owner is responsible for validation and import into its live
  store. Encrypted hub cuts carry participant streams separately from cloud
  backup; Agents and Projects drives the move. See the [restore contract](RESTORE_CONTRACT.md)
  and [agent moves](AGENT_MOVES.md).

Report issues in the daemon, vault or account service itself to the affected
project. If Engram mishandles data or authority it receives from one of those
components, report that here.
