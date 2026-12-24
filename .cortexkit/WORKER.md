# Working in engram as a worker

## What to run before you deliver

Run only what proves your change, and keep it to minutes:

- Run `scripts/check-file-sizes.sh`; run `scripts/check-file-sizes.selftest.sh` when changing the size gate.
- Hand-written Rust files must stay under 5,000 lines; existing exceptions must not grow and should be split by area when next worked on.
- `cargo fmt --check` and `cargo lint` (workspace clippy). Add `cargo wasm`
  when you touched `engram-core` or `engram-worker`, because a core change can
  fail only on wasm.
- The tests for the files and behaviour you changed, selected by name or module
  path, for example
  `cargo test -p engram-module --bin ck-engram -- session::lease_driver::tests`.
- For a bug fix, one test that fails without the fix. Show it failing once, then
  passing. To show it failing, make the change locally and push it, or apply it
  to a scratch copy under `$TMPDIR` inside the job. Never edit, restore or
  check out a tracked file inside a build-server job: Linux jobs can't write
  tracked files, so the edit fails and the test would run against the fix and
  read as a false red-first proof.
- If a test you didn't touch fails, rerun that one test by name on the base
  commit. Never rerun a whole suite to compare.

Never run a whole package suite, the full daemon unit suite, `--test it` without
a filter, or a full gate. The head runs the full suites once over a batch of
merged deliveries. A filtered run that takes more than about 15 minutes means
the filter is too broad. Narrow it rather than waiting on it, and don't loop
`bash_watch` against a long job.

## Where and how to run tests

- Run builds and tests on the build server (`runon: "linux,4c"`), never on
  this Mac: somebody works on it, and Rust builds make it unusable. Use 8 CPUs
  only when the brief asks for it.
- Tests that start the local Worker runtime need it installed first:
  `npm ci --prefix engram-worker --ignore-scripts`. Set
  `ENGRAM_TEST_WORKER_BUILD_CACHE=$(mktemp -d)` so the Worker builds once per
  job, not once per test process.
- Keep the normal build directory. Don't set your own `CARGO_TARGET_DIR`, which
  forces a cold build every run.
- In build-server jobs, run cargo with `--locked` and formatting as
  `cargo fmt --check`. A job must not rewrite any tracked file. To regenerate a
  tracked fixture or vector, name it in `return_paths`.

## Writing the change

- Comments are for the next engineer, who has none of your context. Explain the
  reason, never a task id or discussion.
- Never weaken a test, a type or a check to get a green result.
- Never commit an ignored `.cortexkit/` file. Internal documents go in
  `.cortexkit/internal-docs/`, where git ignores them.
- Stop and ask before a store migration, a Worker or wire change, or anything
  that changes what the cloud protects from deletion, unless the brief already
  names that change as the task. A brief that asks for a Worker fix is the
  approval for that fix; ask only when you need a change the brief doesn't
  name.
