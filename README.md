# Engram

> [!WARNING]
> **Alpha.** Engram is in early development and is not yet released for general use.
> Breaking changes will happen between versions, including changes to its settings,
> stored data and interfaces. Pin an exact version if you depend on it.

Engram is the encrypted backup module for CortexKit. A local daemon module
(`ck-engram`) captures the data other CortexKit modules declare, encrypts every
object on the computer before it leaves, and publishes nightly backups to a
cloud service that never holds the keys. It also stores agents' session
streams, so an agent can be moved from one computer to another.

Where to read next:

- [ARCHITECTURE.md](ARCHITECTURE.md): how the crates, the daemon and the cloud
  plane fit together.
- [STRUCTURE.md](STRUCTURE.md): the workspace layout and where new code goes.
- [CLOUD_PLANE_V3.md](CLOUD_PLANE_V3.md): the cloud side: publish, quota,
  retention and deletion.
- [SESSION_WRITER_CONTRACT.md](SESSION_WRITER_CONTRACT.md) and
  [RESTORE_CONTRACT.md](RESTORE_CONTRACT.md): what other modules can rely on.
