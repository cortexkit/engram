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

Historical figures below are actual GitHub run durations, not estimates from a
developer machine. Detailed downloaded logs and job JSON are
kept with the delivery evidence. GitHub logs include queue/runtime contention;
suite durations must not be interpreted as isolated per-test benchmarks.

| Stage | Before: [CI 38794243537](https://github.com/cortexkit/engram/actions/runs/38794243537) | New placement |
| --- | ---: | --- |
| Entire CI job | 107m 52s (+85s until workflow completion) | Independent preflight, two lint and seven test jobs |
| Train self-test / check / layout | 1s / <1s / <1s | Preflight, unchanged |
| Path self-test / check | 16s / 3s | Preflight, unchanged |
| Toolchain / fmt / tooling | 17s / 3s / 1s | Preflight; same toolchain setup on all jobs |
| Rust cache restore / save | 2s / 8s | Per-suite cache on every job |
| Workspace build / version probe | 73s / 27s | Targeted test builds; version probe in module units |
| npm install | 12s | Runtime jobs only, now with npm download caching |
| Workspace tests | 102m 54s | Parallel suites and fast selections below |
| Native Clippy / wasm | 33s / 56s | Separate parallel jobs |

That run's test summaries show: core unit **161.47s** (537 passed), core
integration **443.61s** (175), module unit **2472.60s** (588), module integration
**2530.29s** (59), Worker unit **100.83s** (164), Worker integration **47.34s**
(191), real Worker **309.37s** (123).
Other targets took 0–101s each. The longest interval between successful module
unit verdicts was **1534s**, ending at
`tests::fold_scale_worker::archive_only_1025_folds_close_two_full_fanout_leaves_then_mixed_rollover_real_worker`.
In module integration, the full-WAL 64/256 MiB case ended a **535s** verdict
interval; the two-stream fold/handoff case ended a **138s** interval. These are
serialized verdict intervals, not isolated runtimes, because other tests wait on
shared fixture locks. All these cases remain in the full workflow.

[CI 38843837223](https://github.com/cortexkit/engram/actions/runs/38843837223)
spent **191m 20s** in its test step, including an initial failing target and
repeated earlier suites before a successful completion.

### Before/after follow-up

The Linux build-server precondition baseline (4 vCPUs, Python 3.14.4, Cargo
1.99.0) was layout **0.007s**, train check **0.032s**, train self-test **0.391s**,
Cargo path check **0.235s**, path self-test **0.224s**, and local train's general
path checker **0.229s**. These checks are not the iteration bottleneck and were
not weakened or replaced with stale/tracked-files-only shortcuts.

Post-change **Linux build-server runs** (4 vCPUs, Rust/Cargo 1.99.0) measured:

| New fast slice | Wall time, including its builds | Tests |
| --- | ---: | --- |
| core | 445.87s | 536 unit + 175 integration passed; 3 ignored |
| store | 23.05s | 96 passed |
| module-unit | 575.74s | 581 passed; 1 ignored; 8 scale tests filtered |
| module-it | 163.59s | 6 source/spawn + 4 exact integration tests passed |
| worker-unit | 189.66s | 165 native unit + 191 integration passed; 4 ignored |
| worker-real | 217.66s | 3 exact runtime tests passed |
| harness | 98.36s | 41 passed; 1 ignored |

The selected module integration tests themselves took **11.47s** (wire status),
**12.16s** (wire backup), **76.87s** (packed cloud publish/pin/restore) and
**52.48s** (second-device enrollment). The 100,000-row PageDb integration case
was considered but belongs in the full suite, not the small-file smoke slice.
Its exploratory run failed at the unchanged storage route-open fixture before
Worker RPC; no product/test assertion or timeout was modified to accommodate it.
The final selected smoke tests passed with runtime skipping disabled.

Native workspace/all-target Clippy covered all five packages in **58.17s**;
the wasm build and wasm Clippy finished in **50.86s** and **21.74s** respectively.
These are separate real build-server measurements, not a predicted CI wall time.

**Post-change GitHub wall times are pending the operator's train.** No CI run was
triggered or branch pushed for this change. The intended warm-cache critical path
is a few minutes to roughly 20 minutes; runner capacity, cold compilation and
new cache namespaces still need observation. Record the first train and master
run IDs, queue time, each matrix job and npm/Rust cache hit status before claiming
an achieved speedup. Do not compare a Linux build-server measurement directly
with an 8-vCPU Latchkey result.
