#!/usr/bin/env python3
"""Run one exact integration guard and report executed, not discovered, tests.

ckdev-mutate's command protocol needs a count on both the clean and broken tree.
Cargo's 'running N tests' includes ignored tests, so it is not execution proof.
Require the named test's verdict and the outer libtest summary to agree instead.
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
    if selector not in ("--test", "--bin"):
        raise ValueError("mutation tests select an explicit Cargo test or bin target")
    env = dict(os.environ, ENGRAM_REQUIRE_WORKER_RUNTIME="1", CARGO_TERM_COLOR="never")
    command = [
        "cargo", "test", "--locked", "-p", package, selector, target,
        "--", "--exact", test, "--test-threads=1",
    ]
    print("$ " + " ".join(command), flush=True)
    # libtest-mimic prints a test name before running it, then its verdict.
    # Runtime diagnostics on stderr must not split that stdout verdict line.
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
