# Engram

> [!WARNING]
> **Alpha.** Backup and Restore is part of the CortexKit alpha, which is open to
> everybody. It works, but expect rough edges and changes between versions.

Engram is the encrypted backup module for CortexKit. A local daemon module
(`ck-engram`) captures the data other CortexKit modules declare, encrypts every
object on the computer before it leaves, and publishes nightly backups to a
cloud service that never holds the keys. It also stores Fonsos' session
streams, so a Fonso can be moved from one computer to another.

**Install:** it comes with CortexKit. On macOS and Linux:
`curl -fsSL https://cortexkit.io/install | bash`. On Windows, in PowerShell:
`irm https://cortexkit.io/install/win | iex`.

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

## Releases

A version is built once. Starting `.github/workflows/release.yml` by hand on a
commit makes its packages and publishes nothing, so that people can install and
test them. Pushing the tag `v<version>` on the same commit builds nothing and
publishes exactly those files.

The release requires six archives: `darwin-arm64`, `darwin-x64`, `linux-x64`,
`linux-arm64`, `windows-x64` and `windows-arm64`. Each `ck-engram-<target>.zip`
holds the program and `THIRD-PARTY-NOTICES.md`, our own license and the license
texts of everything in it. The release also carries a `.sha256` file per archive,
the module page and `release-manifest.json`, which the CortexKit installer reads.
An Engram Intel Mac archive alone does not make CortexKit Setup or the release
list available on Intel Macs: the whole set to be installed must support Intel.

That file declares a format number for `store.db`. Only if it differs from the
installed release's does `ck upgrade` copy the database before the update, and
`ck upgrade --undo` put that copy back. The number is `RELEASE_STORE_FORMAT` in
`engram-store/src/lib.rs`: the oldest format whose program can still use the
database, not the newest migration. `ck-engram --manifest` prints both, as
`release_store_format` and `store_schema_version`.

A tag is published only when all of this holds:

- The tag equals the version in `Cargo.toml`, and its commit is on `master` with
  a green CI run in which every job passed. A newer push cancels the CI run of
  an older commit, so tag a commit whose own run finished.
- `ENGRAM_REQUIRES_CORE` in the workflow names the oldest CortexKit core that
  accepts this version.
- The documentation page, `https://docs.cortexkit.io/engram/`, answers.
- From the second version on, `.cortexkit/release-notes/v<version>.md` says what
  is new, in a few lines for the people who use Backup and Restore. The rest of
  the release's title and text comes from a step that all CortexKit modules share.
- The license of every library and tool in the program is known. The license step
  stops at an unknown one; its version is pinned in
  `scripts/release/third_party_notices.py`.
- Every program reports exactly this version and commit, contains no path of the
  build machine, and passes its system's check: at most glibc 2.28 on Linux, no
  Visual C++ runtime imports on Windows, a notarized Developer ID signature with
  the hardened runtime on macOS. Each macOS archive must also start on a native
  macOS 15 runner for its architecture.
- Exactly one successful run by hand made packages from this commit. With two,
  nobody could tell which files were tested; delete the run whose files weren't.
- The files downloaded back from the draft release equal the ones of that run.

The Linux arm64 program contains one glibc start-up file under the LGPL. That is
why its notices point to engram's public source.

To try the publishing part, start the workflow by hand with `rehearse_publishing`
on a commit that has its packages. It does what a tag does up to the draft
release, then deletes the draft.

To build archives by hand, commit first and run this on the system you build
for (Git Bash on Windows):

```sh
scripts/release/rehearse.sh <output-dir> <target>...
```

It needs Rust, Git and Python 3.11 or newer, and it never publishes. Linux arm64
also builds on an x64 computer; the finished program is then checked under
QEMU. Windows arm64 also builds on Windows x64, which can't run the program, so
there only its commit stamp, imports and paths are checked. GitHub builds every
target on its own kind of processor and always runs the program.
macOS archives built by hand get an ad hoc signature and are for testing only.

The license step needs network access. On a computer without it, such as a
build server, build only the program, then package it elsewhere:

```sh
# On the Windows build server:
RUST_TARGET=x86_64-pc-windows-msvc bash scripts/release-build.sh
# On Linux, with the program copied to programs/windows-x64/ck-engram.exe:
RUSTUP_TOOLCHAIN=<version used on Windows> RELEASE_REVISION=<commit> \
  scripts/release/rehearse.sh --programs programs <output-dir> windows-x64
```

A Windows arm64 build on Windows x64 also needs `RELEASE_RUNNER=cannot-run`.
