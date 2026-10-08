# Standing mutation proofs

Install the reviewed fleet runner, not a floating branch:

```sh
cargo install --locked --git https://github.com/cortexkit/commons --rev 46cc166b0df2edcfd14b3eb54ed6eeac588fed69 cortexkit-mutate
npm ci --prefix engram-worker --ignore-scripts
mkdir -p target/mutations
ENGRAM_REQUIRE_WORKER_RUNTIME=1 ckdev-mutate check
ENGRAM_REQUIRE_WORKER_RUNTIME=1 ckdev-mutate run --all --report target/mutations/full.json
ENGRAM_REQUIRE_WORKER_RUNTIME=1 ckdev-mutate run --all --broad --report target/mutations/broad.json
```

Rust, the wasm32 target, Node/Wrangler, and `worker-build` are prerequisites for
the real Worker. Missing runtime support is a failure, not a green skip.
The catalogue uses the runner's default deadlines. Set performance budgets only
from clean Sengi runs; shared-machine compile queues and desk timings are not
measurements of CI cost.

## Scope and execution evidence

`mutations.toml` records independent source replacements and exact guarding test
names. Every row has `expect_message`: the intended assertion, not merely a
nonzero Cargo exit. The original seven IDs and their original expected tests and
messages are retained. `scripts/stage-binary.sh` explicitly replays only those
seven before building and signing a release, in a separate target directory.

Core, store and Worker unit targets use Cargo rows and retain the runner's baseline,
name resolution, and package-wide nightly breadth observation. The consolidated
module bin's serial whole-target baseline exceeded the 600-second default on this
Mac; its inline guards therefore use command rows too, rather than inventing a
budget. A clean-runner measurement may allow returning them to Cargo rows later.
The consolidated integration targets intentionally stay consolidated to avoid
extra test binaries and build load. Command rows run exactly the named guard through
`scripts/mutation-test.py`. The bridge checks the exact test's own libtest
verdict against the final summary's passed/failed/ignored counts, then prints
`mutation-test: executed 1 test(s)`. A renamed, ignored, unexecuted, crashed or
uncompiled test prints zero; the runner refuses zero on both baseline and mutant.
`running 1 test` alone is not proof: Cargo includes ignored tests in that count.
Eight independent parser tests cover these cases, and the catalogue independently
breaks the named-verdict requirement.

Command rows cannot observe collateral outside their exact test invocation,
even under `--broad`. They are not claimed as HUB or as breadth-audited proofs.
All unit Cargo rows remain subject to the nightly package audit; any cross-target
catch must be narrowed or explicitly documented as HUB with its shared property.
`only = true` means no other tests may fail, not that only expected tests run.
No row claims equivalence, unreachability or a desktop-only exemption.

The prebuild refreshes the module binary that integration tests spawn after every
break and after restoration. It prints `git diff --stat` so reports retain the
nonempty planted-source diff and the empty restored diff. Stage implementation
edits first before replaying in a development worktree; never check out a file
while the runner or its children are live. Reports and fixture artifacts belong
under ignored `target/`, not in the source tree.

## CI

CI unconditionally runs `ckdev-mutate run --diff origin/master` on every change,
including train and master. The full catalogue runs on master in `mutations.yml`,
and its scheduled run adds `--broad`. All runners are
`sengi-standard-4-ubuntu-2404`. Full checkout history preserves diff selection;
the train-precondition self-test still checks the identical train/master gates.

## Test gaps closed

- **Session claim batch ceiling:** a real Worker test refuses 513 otherwise valid,
  distinct claims before charging quota, then admits 512. Previously there was
  no guarding test at the batch boundary.
- **Restore park/flush ordering:** a test-only observer reads the actual undo bytes
  at directory fsync and requires both changed parents to have been flushed while
  live is absent, before replacement. The earlier test counted flushes before
  `Installed`, which alone did not prove they preceded replacement.
- **Agent-sync dispatch authorization:** a direct caller's append and move are
  exercised through `serve`, not just the `admit` helper, and must return
  `caller_forbidden` before enrollment or network work.
- **Command execution protocol:** missing/renamed, ignored and crashed tests are
  distinguished from a genuine named test's green/red execution.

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
store's crash-test child. Its stdout is isolated so the nested libtest banner
cannot split the parent test's verdict line; stderr is retained for diagnostics.
Scoped joins cover already bounded operations; finite page walks and polling
loops retain their existing outcome checks and hang deadlines. Diagnostic timing
output and signed/server deadline arithmetic are not elapsed-time assertions.

## Replay results

The delivery record carries the replay verdicts, per-test failure identities and
restoration evidence. `target/mutations/*.json` is the machine-readable local/CI
evidence, and CI uploads it even on failure.
