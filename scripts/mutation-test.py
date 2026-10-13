#!/usr/bin/env python3
"""Run an exact folded integration guard with an executed-test count.

libtest-mimic writes its test name before invoking the test. Cargo combines stdout
and stderr, so runtime diagnostics can split that name from its verdict. Capture
the two streams separately and validate the stdout protocol before reporting a
count to ckdev-mutate. Discovered or ignored tests are not executed tests.
"""
import os
import re
import subprocess
import sys


def executed_count(output, test):
    verdicts = re.findall(r"^test " + re.escape(test) + r" \.\.\. (ok|FAILED|ignored)\b",
                          output, re.MULTILINE)
    summaries = re.findall(r"^test result: (?:ok|FAILED)\. (\d+) passed; (\d+) failed; (\d+) ignored;",
                           output, re.MULTILINE)
    executed = 0
    if len(verdicts) == 1 and summaries:
        passed, failed, ignored = map(int, summaries[-1])
        expected = (1, 0, 0) if verdicts[0] == "ok" else (0, 1, 0)
        if verdicts[0] != "ignored" and (passed, failed, ignored) == expected:
            executed = passed + failed
    return executed


def main():
    package, selector, target, test = sys.argv[1:]
    if selector != "--test":
        raise ValueError("mutation integration tests select an explicit Cargo test target")
    env = dict(
        os.environ,
        ENGRAM_REQUIRE_WORKER_RUNTIME="1",
        ENGRAM_ALLOW_WORKER_RUNTIME_SKIP="0",
        CARGO_TERM_COLOR="never",
    )
    command = [
        "cargo", "test", "--locked", "-p", package, selector, target,
        "--", "--exact", test, "--test-threads=1",
    ]
    print("$ " + " ".join(command), flush=True)
    run = subprocess.run(command, env=env, capture_output=True, text=True)
    print(run.stdout, end="", flush=True)
    print(run.stderr, end="", file=sys.stderr, flush=True)
    executed = executed_count(run.stdout, test)
    print(f"mutation-test: executed {executed} test(s)", flush=True)
    if executed != 1:
        print(f"mutation-test: missing or inconsistent execution verdict for {test}", file=sys.stderr)
        return 2
    return run.returncode


if __name__ == "__main__":
    sys.exit(main())
