# Test harness assumptions in this crate

Three harness properties have each cost a diagnostic detour by presenting as a product
failure. They are recorded here with their mechanism so the next encounter is a lookup
rather than a rediscovery.

## 1. `real_worker_e2e` must run serially

**Symptom:** tests that pass alone fail in a group, usually with a fault-injection helper
asserting it updated exactly one row.

**Mechanism:** the suite shares a single `WorkerHarness` and therefore a single
`persist_dir`. Helpers that scan for SQLite files in that directory see every Durable
Object database created by every test in the run, not just the one under test.

**Remedy:** run with `--test-threads=1`. Helpers that reach a database should scope to the
DO under test via `__miniflare_do_name == hex(account_id)`.

## 2. `skeleton_e2e` times a cold binary

**Symptom:** `module <id> did not register within 10s` at `wait_for_registration`, with the
number of failures varying run to run against unchanged code. Counter-intuitively, a
*faster* overall run can fail *more*.

**Mechanism:** each test spawns a freshly built `ck-engram` and gives it `SETUP_TIMEOUT`
(10s) to register. On macOS a binary that has never been executed pays a first-execution
cost — measured elsewhere on this host at ~8s typical and minutes at worst under load.
The first tests to spawn pay it inside a timed assertion; later tests reuse the now-warm
image. A run with less spacing between spawns gives the image less time to settle, which
is why the faster run fails more.

**Remedy:** warm the binary once before the suite times anything. Do NOT raise the
timeout — a larger constant is retry-until-green wearing a number, and leaves the
assumption in place. The defect is asserting an upper bound on startup over a cost the
harness itself introduced.

**Diagnosing it:** a control run on a pre-change commit establishes non-causation. It does
NOT establish severity, because an unstable failure rate means the control discriminates
between load states rather than code states.

## 3. A truncated gate block reads as green

**Symptom:** a batched gate run ends after a step's header with no verdict, and scanning
for red finds none.

**Mechanism:** the batch hit its time cap mid-gate. Absence of failure output is not
evidence of success.

**Remedy:** a missing verdict is not a pass. Re-run the interrupted gate on its own.

## The general shape

All three are harness assumptions presenting as product failures. When a test failure's
mechanism turns out to live in the fixture rather than the code, it belongs here.
