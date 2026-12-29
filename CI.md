# Fast feedback and exhaustive audits

`scripts/train.sh` watches **only `ci.yml`**. Deploys and trains do not wait for
`full-tests.yml`. Independent
suites use separate runners rather than a single sequential workspace test.
Each workflow has one runner label in its `matrix.runner` value. CI exports its
preflight runner to the downstream jobs; changing that one value moves the whole
workflow. The suites have been exercised on the Linux build server with 4 vCPUs,
not designed around an assumed 8-vCPU runner allocation.

## Default CI

On every branch push and pull request:

- Preflight: train-branch workflow preconditions, internal layout, Cargo path
  dependencies and Rust file sizes, plus their self-tests, the CI test partition
  self-test, formatting, tooling regression tests, locked Cargo metadata, and
  the doctor manifest. It must pass before compilation.
- `scripts/check-doctor-manifest.sh` refuses an `engram-module/doctor-manifest.json`
  that doesn't match our logging calls. After changing the text or the fields of
  one, run it with `--write` and commit the result.
- Workers run `scripts/check-file-sizes.sh` before delivery and
  `scripts/check-file-sizes.selftest.sh` when changing the file-size gate.
- Parallel native and Windows Clippy (all workspace targets) and wasm build/Clippy.
- Parallel tests: core (including database and integration tests), store,
  module units except `tests::fold_scale_worker::` (8 parts), the complete
  `module-it` suite (8 parts), other module integration targets (2 parts), Worker native
  units/integration, real-Worker smoke, every other Worker test file (4 parts), and
  the Worker harness.
- The module unit jobs also check that `ck-engram --version` prints the expected
  version with an optional Git commit suffix.

`bash scripts/ci-tests.sh <suite>` is the local fast slice. Suite names are `core`,
`store`, `module-unit`, `module-it`, `module-targets`, `worker-unit`, `worker-real`,
`worker-targets` and `harness`. To run one CI part, use `bash scripts/ci-tests.sh module-unit 2/8`
or `bash scripts/ci-tests.sh module-it 2/8`. Parts use the binary's filtered test
list and take turns picking from the sorted names; `module-targets` and
`worker-targets` deal out whole test files instead, and find them in the package's
`tests` folder, so a new file runs without being listed anywhere. Without a part, the script runs the whole selected
slice. Module integration tests still run one at a time
within each job. Worker smoke checks required-runtime refusal and device
signatures, using `--exact` selection, and fails when a named test didn't run. Runtime skipping
stays disabled.

For a bug fix, add a test that fails without the fix and record that failure once
in the worker's delivery evidence. During development, run only the tests for the
behavior you touched, selected by a Cargo test filter (use `--exact` for one test).

Every Rust job uses the shared setup action and a suite-specific Rust cache
identity (toolchain plus lockfile), also shared with that suite's nightly job.
Runtime jobs use setup-node's npm download cache keyed by the Worker's lockfile,
then `npm ci --ignore-scripts`; `node_modules` is not treated as a lockfile check.

## Full coverage, outside the landing path

`full-tests.yml` runs nightly at 02:17 UTC and on demand. It runs each suite
without parts using `bash scripts/ci-tests.sh <suite> full`: no unit scale
exclusion or real-Worker smoke selection. `module-it` runs the same test selection
as default CI. Ignored tests retain their existing semantics; live-cloud tests
still require explicit setup.
Module integration and real-Worker suites run with one test thread to avoid
fixture contention and shared-runtime database interference.

The full-test workflow uses a different concurrency group from CI and cannot
cancel CI. A failed full-test run stays red and observable but is not a
train/deploy prerequisite.

`macos-15.yml` runs the same core, store, module unit and module integration
suites every night on native Apple silicon (`macos-15`) and Intel
(`macos-15-intel`), the oldest macOS version we support. This workflow does not
block changes from landing.
Before a release, look at both sets of results. Runtime jobs cache the native
wasm-bindgen and Binaryen tools by architecture after verifying their pinned
SHA-256 digests, and module unit jobs can download a checksum-verified native
NATS server when needed.

## macOS release archives

`ck-engram-darwin-arm64.zip` and `ck-engram-darwin-x64.zip` each contain
`CortexKit.app` (`io.cortexkit.projects`), with the target's `ck-engram` in
`Contents/MacOS` and the third-party notices in
`Contents/Resources`. macOS permission prompts show **CortexKit** and explain why
it needs access. The CortexKit installer must support installing the whole app,
not just the program. Intel availability in Setup and the release list also
requires every component in the installed set to support Intel. Linux and
Windows keep their existing ZIP layout.

The release workflow pins the shared `macos-module-app` action. It signs the
app with Developer ID and the hardened runtime, notarizes it and staples the
ticket to the app. Before artifact upload, the action's check mode verifies the
finished ZIP and `.sha256` against our Apple team, whose id stands in the
workflow. Both packages build and are signed on Apple silicon. The Intel build
uses the `x86_64-apple-darwin` Rust target and uses Rosetta only for checks on
the build runner. Before assembly, each ZIP is checked on a native macOS 15
runner for its architecture: verify the checksum and executable architecture,
apply quarantine, validate the stapled ticket, assess with Gatekeeper, and run
`--version` and `--manifest`. Assembly checks the complete six-target inventory.

Use the Release workflow's manual dispatch on the branch to build and check all
targets without publishing. It still uses the Developer ID and App Store
Connect credentials to notarize the macOS app. For a local macOS rehearsal,
`scripts/release/rehearse.sh <output-dir> darwin-arm64` (or `darwin-x64`) uses the
same pinned packager with an ad hoc signature and no notarization. You need
Python 3.11 or newer and the selected Rust target. Rehearsing `darwin-x64` on
Apple silicon also needs Rosetta to run the executable checks; that is not a
substitute for the native startup gate. Rehearsal archives are for testing only,
not for distribution.

## The Windows runner

Native behaviour is verified on a Windows Server runner (MSVC, Git Bash, real
NTFS and ACLs, no network), where every suite runs with
`ENGRAM_ALLOW_WORKER_RUNTIME_SKIP=0` so a missing runtime fails instead of
skipping. What that runner does not have is a local Worker runtime: no Node
dependencies, so no `wrangler` and no bundled `workerd`. The module unit suite
therefore names every test that starts one, one `--skip` per test in
`scripts/ci-tests.sh`, with the missing runtime as the reason, and those tests
keep running on Linux. Those exclusions are not scale exclusions: they apply
to the script's `full` mode too, because the runtime stays absent there. A test
that only returns early on Windows does not count as verified: it either
asserts there or it is listed as an exclusion.

## Module unit tests on macOS

The unit tests that supervise a module need the test-only privacy trampoline in Cargo's
build-output directory, next to the `deps` directory that holds the test
executable, and a filtered `cargo test -p engram-module --bin ck-engram` does
not build it. Build it first on a fresh target directory:

    cargo build -p engram-module --locked --bin ckdev-privacy-trampoline

`bash scripts/ci-tests.sh module-unit` already does this, through its package build.

## Measurements

Minutes per job on GitHub's `ubuntu-24.04` runners on 22 December 2026, from the
last run before the suites were split
([51063032222](https://github.com/cortexkit/engram/actions/runs/51063032222))
and a green run with parts
([51115205212](https://github.com/cortexkit/engram/actions/runs/51115205212)).
The jobs run side by side after the preflight, so the longest one decides when CI
is done.

| Job | One job | In parts |
| --- | ---: | ---: |
| preflight, native and wasm lint, store | 1 to 2 | |
| core, harness, worker-real | 4 to 10 | |
| worker-unit | 8 to 11 | |
| module-targets | 18 to 22 | 9 and 17 (2 parts) |
| module-it | 34 for half of the tests, 64 for all | 9 to 16 (8 parts, all tests) |
| module-unit | 58 | 9 to 14 (8 parts) |

A part spends about four minutes on its build and setup before the first test
runs, so many more parts would not make CI much faster. The Windows lint takes
under a minute once its compiler is installed, but Ubuntu's mirror has needed 14
minutes to deliver that. This is why it is a job of its own.
