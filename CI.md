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
  dependencies and Rust file sizes, plus their self-tests, formatting, tooling
  regression tests, and locked Cargo metadata. It must pass before compilation.
- Workers run `scripts/check-file-sizes.sh` before delivery and
  `scripts/check-file-sizes.selftest.sh` when changing the file-size gate.
- Parallel native Clippy (all workspace targets) and wasm build/Clippy.
- Parallel tests: core (including database and integration tests), store,
  module units except `tests::fold_scale_worker::`, module integration smoke,
  Worker native units/integration, real-Worker smoke, and the Worker harness.
- The module unit job also checks the binary's version-probe contract.

`bash scripts/ci-tests.sh <suite>` is the local fast slice. Suite names are `core`,
`store`, `module-unit`, `module-it`, `worker-unit`, `worker-real`, and `harness`.
Module integration smoke keeps source/spawn checks and exact wire backup/status,
cloud capture/publish/restore and second-device enrollment cases. Worker smoke
checks required-runtime refusal, missing-upload admission and device signatures.
Smoke tests use Cargo's `--exact` selection. Runtime skipping stays disabled.

For a bug fix, add a test that fails without the fix and record that failure once
in the worker's delivery evidence. During development, run only the tests for the
behavior you touched, selected by a Cargo test filter (use `--exact` for one test).

Every Rust job uses the shared setup action and a suite-specific Rust cache
identity (toolchain plus lockfile), also shared with that suite's nightly job.
Runtime jobs use setup-node's npm download cache keyed by the Worker's lockfile,
then `npm ci --ignore-scripts`; `node_modules` is not treated as a lockfile check.

## Full coverage, outside the landing path

`full-tests.yml` runs nightly at 02:17 UTC and on demand. It runs the same suite
matrix with `bash scripts/ci-tests.sh <suite> full`: no scale exclusion or smoke
selection. This retains all existing tests, including fold-scale unit tests,
large-session/cloud-v2 integration and the full real-Worker target. Ignored tests
retain their existing semantics; live-cloud tests still require explicit setup.
Module integration and real-Worker suites run with one test thread to avoid
fixture contention and shared-runtime database interference.

The full-test workflow uses a different concurrency group from CI and cannot
cancel CI. A failed full-test run stays red and observable but is not a
train/deploy prerequisite. The release
script builds and stages the binary with hardened-runtime signing, strip checks,
LC_UUID output and checksum sidecars.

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

No CI runner is macOS, so these run on developer machines. The unit tests that
supervise a module need the test-only privacy trampoline in Cargo's
build-output directory, next to the `deps` directory that holds the test
executable, and a filtered `cargo test -p engram-module --bin ck-engram` does
not build it. Build it first on a fresh target directory:

    cargo build -p engram-module --locked --bin ckdev-privacy-trampoline

`bash scripts/ci-tests.sh module-unit` already does this, through its package build.

## Measurements

Minutes per job on GitHub's `ubuntu-24.04` runners, from two complete runs on
22 December 2026. The jobs run side by side, so the longest one decides when CI
is done.

| Job | Minutes |
| --- | ---: |
| preflight, both lint jobs, store | 1 to 2 |
| core, harness, worker-real | 7 to 10 |
| worker-unit | 11 |
| module-targets | 16 to 18 |
| module-it | 26 to 34 |
| module-unit | about 60 |

`module-unit` runs its tests in one process. Splitting it is the next step to
faster feedback.
