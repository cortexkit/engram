# Standing mutation proofs

Install the reviewed fleet runner, not a floating branch. The catalogue and
release gate use the same 0.12.0 runner as the build server:

```sh
cargo install --locked --git https://github.com/cortexkit/commons --rev 81f532a07acb2dea29bcd1f8c4f0b9431b8f7cad cortexkit-mutate
npm ci --prefix engram-worker --ignore-scripts
mkdir -p target/mutations
ENGRAM_ALLOW_WORKER_RUNTIME_SKIP=0 ckdev-mutate check
ENGRAM_ALLOW_WORKER_RUNTIME_SKIP=0 ckdev-mutate run --all --report target/mutations/full.json
ENGRAM_ALLOW_WORKER_RUNTIME_SKIP=0 ckdev-mutate run --all --broad --report target/mutations/broad.json
```

Rust, the wasm32 target, Node/Wrangler, and `worker-build` are prerequisites for
the real Worker. Missing runtime support is a failure by default, not a green
skip. On a machine without npm runtime support, set
`ENGRAM_ALLOW_WORKER_RUNTIME_SKIP=1` only for runs where skipping real-Worker
tests is intentional; CI and release gates explicitly disable that opt-out.
The catalogue uses the runner's default deadlines. Set performance budgets only
from clean Sengi runs; shared-machine compile queues and desk timings are not
measurements of CI cost.

## Scope and execution evidence

`mutations.toml` records independent source replacements and exact guarding test
names. Every row has `expect_message`: the intended assertion, not merely a
nonzero Cargo exit. The original seven IDs and their original expected tests and
messages are retained. `scripts/stage-binary.sh` explicitly replays only those
seven before building and signing a release, in a separate target directory.

The pinned 0.12.0 Cargo runner provides strict named-test and executed-count
accounting. A whole-target serial baseline of the engram-module bin
(--test-threads=1, about 437 tests) exceeded the default deadline on the
maintainer's machine.
Its inline guards use `select = "expected"`: only the exact `expect_red` names run
on both the baseline and the mutant. Core restore rows also select exact guards
rather than repeat unrelated large capture fixtures. Store and Worker unit rows
retain whole-target baselines and nightly package breadth observation. No test
binaries were split and no deadlines were increased.

Heavy consolidated integration targets use command rows through
`scripts/mutation-test.py`. Their libtest-mimic harness prints a name before running
the test; Cargo's combined stdout/stderr can splice runtime diagnostics into that
verdict line even with 0.9.1. The bridge captures the streams separately, validates
the exact stdout verdict against the passed/failed/ignored summary, and reports
executed tests, not discovered tests. Eight parser regressions and an independent
mutation defend this fail-closed protocol.

Expected-only and command rows cannot observe collateral outside their exact test
selection, even under `--broad`. They are not claimed as HUB or as breadth-audited
proofs. Whole-target unit rows remain subject to the nightly package audit; any
cross-target catch must be narrowed or explicitly documented as HUB with its shared
property. `only = true` means no other tests may fail, not that only expected tests
run. No row claims equivalence, unreachability or a desktop-only exemption.

The prebuild refreshes the module binary that integration tests spawn after every
break and after restoration. It prints `git diff --stat` so reports retain the
nonempty planted-source diff and the empty restored diff. Stage implementation
edits first before replaying in a development worktree; never check out a file
while the runner or its children are live. Reports and fixture artifacts belong
under ignored `target/`, not in the source tree.

## CI

The fast, gating `ci.yml` runs no mutation replay. The independent, non-gating
`mutations.yml` replays touched rows on pushes and pull requests, in four shards
on `latchkey-large`. The pinned runner selects rows whose edit or guarding-test
files changed, whose definitions changed, or whose prebuild changed. It does not
infer transitive dependencies; nightly breadth is still necessary.

Push selection compares the event's immutable `before` SHA with HEAD, including
on master. For a new branch, the base is its common ancestor with `origin/master`;
the diff still ends at HEAD. Pull requests compare the checked-out merge with
the event's base SHA. Comparing master with
`origin/master` after checkout would select nothing. A missing diff base fails
the replay instead of silently selecting no controls. Full checkout history
preserves these bases, including the train's commits on a new branch.

Scheduled and manual runs replay `--all --broad`. Their concurrency groups are
separate from push replays so a push cannot cancel the nightly audit. Neither
workflow is watched by `scripts/train.sh` or required before deploy. The seven
release data-safety controls in `scripts/stage-binary.sh` are unchanged. See
`CI.md` for the fast/full test split and measured costs.

## Test gaps closed

- **Session claim batch ceiling:** a real Worker test refuses 521 otherwise valid,
  distinct claims before charging quota, then admits 520. The audit raised the old
  512 ceiling to 520 to cover a maximum fold plan and its unpublished input tails;
  the boundary fixture remains explicit rather than deriving its expected answer
  from the production constant.
- **Restore park/flush ordering:** a test-only observer reads the actual undo bytes
  at directory fsync and requires both changed parents to have been flushed while
  live is absent, before replacement. The earlier test counted flushes before
  `Installed`, which alone did not prove they preceded replacement.
- **Agent-sync dispatch authorization:** a direct caller's identity-log append
  is exercised through `serve`, not just the `admit` helper, and must return
  `caller_forbidden`. A removed `claim.read` method is refused as `invalid_request`.
- **Unenroll store ledger:** the existing test checked that *some* store-owned
  table remained populated, so an erased migration ledger could hide behind the
  surviving fence row. It now compares every store-owned table's row count before
  and after the real `clear_for_unenroll` transaction. The independent erase-ledger
  break first survived, then failed on the strengthened assertion.
- **Command execution protocol:** missing, renamed, ignored and crashed tests cannot
  count as execution of a guard merely because another test printed a summary.

Existing tests guard the remaining rows. Reserved peer principals and scoped
agent binds use the existing daemon binding representations; no new principal
type or production authorization policy was invented.

## Outcome/order instead of elapsed-time assertions

- `capture_db::tests::one_step_snapshot_finishes_under_continuous_commits` now
  asserts snapshot success while the writer remains active, using the receive
  deadline only to stop a hang.
- `capture_db::tests::snapshot_busy_retry_stops_at_capture_deadline` checks the
  typed busy refusal before releasing the exclusive transaction, not elapsed
  lower/upper bounds.
- `tests::the_module_exits_promptly_while_blocking_work_is_still_running` parks
  blocking work and observes the runtime's connection-closed result before
  releasing that work. It no longer compares shutdown duration.
- `cloud::paging_and_pin_tests::final_restore_pin_drop_releases_once_without_blocking_async_worker`
  observes final drop completing before the HTTP response is released, rather
  than asserting a 100 ms threshold.
- `skeleton_e2e::health_probe_answers_while_a_wire_publish_is_in_flight` handshakes
  the parked HTTP request, asserts successful probe replies and the in-flight
  metric, then releases the mock. It no longer asserts 5-second probe durations.
- The runtime-gate test inspects the held lock and checks entry after release,
  instead of interpreting a 100 ms receive timeout as exclusion proof.

The wait audit also bounds aggregate correlated RPC loops (unrelated frames
cannot restart a deadline), consumer connects, HTTP fixture accepts/read/write,
the JWKS server's I/O, proxy forwarding, unscoped fixture-thread joins, and the
store's crash-test child. Accepted mock sockets explicitly clear inherited
nonblocking mode on macOS before applying I/O deadlines. The crash child's stdout
is isolated so the nested libtest banner
cannot split the parent test's verdict line; stderr is retained for diagnostics.
Scoped joins cover already bounded operations; finite page walks and polling
loops retain their existing outcome checks and hang deadlines. Diagnostic timing
output and signed/server deadline arithmetic are not elapsed-time assertions.

## Replay results

The pinned 0.9.1 full replay completed with **37/37 CAUGHT** after the legacy
seven had independently passed. No HUB, EQUIVALENT, platform skip or unreachable
claim was needed. Identity-log CAS and ID-reuse rows also reddened the purge
fixture's shared equivalence assertions in the same unit target; those are not
additional catalogue proofs. Exact standalone replays of the named equivalence
test caught each break without any other failure.

The delivery record carries per-test failure identities and restoration evidence.
`target/mutations/merged-delivery.json` and `merged-delivery.log` retain the latest
merged-tree report and all 37 nonempty planted-source diffs, with empty initial
and final restored diffs. CI uploads its own reports even on failure. The local full replay
is not a breadth audit: nightly `--broad` remains a separate check, and selected
rows explicitly report that breadth was not observed. No budget was inferred from
the shared Mac.

## Audit integration replay

The catalogue was replayed after merging audit integration
`cf08c3fafbaa86642f37054324f4b783267c727f`. The merge was automatic; audit
production logic and the existing outcome/order tests were both retained.
The restore socket fixture still uses `/private/tmp` on macOS and `/tmp`
elsewhere.

Two rows needed alignment; no row was dropped:

- `destructive-act-verifies-device-signature`: the verified-fold API now uses
  `push_new`, so the anchor follows that call. Omitting it still breaks the
  production signer check and the same real Worker guarding test catches it.
- `session-claim-batch-cap`: the protocol now derives a 520-claim ceiling from
  the maximum fold plan and input tails. The row raises that ceiling by one;
  its fixture explicitly refuses 521 and admits 520, using the audited compact
  claim wire shape. Keeping the old 513/512 fixture would contradict the audited
  protocol and would not exercise its boundary.

All **37 rows were CAUGHT** with the worktree-local pinned 0.9.1 runner after
integration. The new settlement-register test also catches the terminal-refusal
break in the same unit target; it is shared-property collateral, not a new row
or a HUB claim. No row survived, and no exemption or deadline increase was used.

The audit added four elapsed-time assertions. Their outcome/order checks remain,
without duration comparisons: the image-command test requires a typed timeout
and a reaped child; the hung-probe test requires no answer; the silent-owner test
requires the typed transport refusal within its existing fixture deadline; and
egress shutdown must return while the writer still awaits the in-flight sender.

Staging has exactly one mutation mechanism: the catalogue's original seven rows.
A controlled execution of the actual staging script checked all seven replay
calls before release compilation, refusal on a failed control, and refusal of an
unpinned runner. Signing and placement were intentionally not exercised by that
check; the seven mutation proofs themselves used the real pinned runner.

The test-binary source scanner is implemented and self-tested by
`cortexkit-test-support`. Engram's `test-spawns-use-shared-ckdev-helper` control
instead defends its integration: bypassing `ckdev_binary` in the module spawn
helper must fail `ckdev_names::every_test_spawn_runs_the_ckdev_name`. The old
local-scanner implementation control no longer applies after that migration.
