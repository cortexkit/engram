# Engram

> [!WARNING]
> **Alpha.** Engram is in early development and is not yet released for general use.
> Breaking changes will happen between versions, including changes to its settings,
> stored data and interfaces. Pin an exact version if you depend on it.

Engram is the encrypted backup module for CortexKit. A local daemon module
(`ck-engram`) captures the data other CortexKit modules declare, encrypts every
object on the computer before it leaves, and publishes nightly backups to a
cloud service that never holds the keys. It also stores Fonsos' session
streams, so a Fonso can be moved from one computer to another.

Where to read next:

- [ARCHITECTURE.md](ARCHITECTURE.md): how the crates, the daemon and the cloud
  plane fit together.
- [STRUCTURE.md](STRUCTURE.md): the workspace layout and where new code goes.
- [CLOUD_PLANE_V3.md](CLOUD_PLANE_V3.md): the cloud side: publish, quota,
  retention and deletion.
- [SESSION_WRITER_CONTRACT.md](SESSION_WRITER_CONTRACT.md) and
  [RESTORE_CONTRACT.md](RESTORE_CONTRACT.md): what other modules can rely on.

## Checking Windows builds

Build `ck-engram.exe` with `cargo build --locked --release -p engram-module --bin
ck-engram --target <target>`, using `x86_64-pc-windows-msvc` or
`aarch64-pc-windows-msvc`. Both targets link the C runtime statically so the
binary does not need a separate Visual C++ redistributable install.

Run `python scripts/check-windows-imports.py target/<target>/release/ck-engram.exe`
on each executable before shipping. The gate uses Python's standard library
to list both regular and delay-loaded PE imports and fails on Visual C++
redistributable imports. Windows' UCRT (`ucrtbase.dll` and `api-ms-win-crt-*`)
is allowed.

When inspecting native libraries with `dumpbin /DIRECTIVES`, ARM64 `ring_core`
is built with Clang and has no CRT `/DEFAULTLIB` directive. It does not select
a runtime; `ck-engram.exe`'s import tables show what the final link requires.
