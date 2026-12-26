"""Prepare and execute the Cargo invocations selected by ci-tests.sh."""

import argparse
import base64
import json
import os
from pathlib import Path
import re
import subprocess
import sys


ROOT = Path(__file__).resolve().parents[1]
SUMMARY = re.compile(
    r"^test result: (?:ok|FAILED)\. (\d+) passed; (\d+) failed; (\d+) ignored; "
    r"(\d+) measured; (\d+) filtered out"
)


def prepare(bash, suite, part, path):
    env = dict(os.environ, CI_WINDOWS_PLAN_DIR=str(path.resolve().parent))
    server = None
    invocations = []
    with subprocess.Popen(
        [bash, "scripts/ci-tests.sh", suite, "windows-full", part], cwd=ROOT, env=env,
        stdin=subprocess.PIPE, stdout=subprocess.PIPE,
    ) as planner:
        assert planner.stdout is not None and planner.stdin is not None
        try:
            for line in planner.stdout:
                kind, *args = json.loads(line)
                if kind == "nats" and server is None:
                    server, = args
                elif kind == "probe" and server is not None:
                    result = subprocess.run(
                        ["cargo", *args], cwd=ROOT, env=dict(os.environ, ENGRAM_NATS_SERVER=server),
                        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                    )
                    # Bash may be reading via a command substitution. One encoded
                    # line preserves multiline output and keeps the response framed.
                    status = b"1" if result.returncode else b"0"
                    planner.stdin.write(status + b" " + base64.b64encode(result.stdout) + b"\n")
                    planner.stdin.flush()
                elif kind == "test" and server is not None:
                    targets, tests, *cargo_args = args
                    invocations.append(dict(args=cargo_args, targets=int(targets), tests=int(tests)))
                else:
                    raise ValueError(f"unexpected message from the Windows test planner: {kind}")
        except BaseException:
            planner.kill()
            raise
        if planner.wait():
            raise ValueError("Windows test preparation failed")
    if not server or not invocations:
        raise ValueError("Windows test plan is missing NATS or Cargo invocations")
    path.write_text(json.dumps(dict(nats=server, invocations=invocations)), encoding="utf-8")


def run_test(invocation, env):
    args = invocation["args"]
    targets, tests = invocation["targets"], invocation["tests"]
    if (args[:1] != ["test"] or "--locked" not in args or
            any(arg == "--skip" or arg.startswith("--skip=") for arg in args)):
        raise ValueError(f"invalid Cargo test command in the Windows plan: {args!r}")
    with subprocess.Popen(
        ["cargo", *args], cwd=ROOT, env=env, stdout=subprocess.PIPE if targets else None,
        encoding="utf-8", errors="replace",
    ) as cargo:
        count = ran = ignored = 0
        empty_or_filtered = False
        if targets:
            assert cargo.stdout is not None
            for line in cargo.stdout:
                print(line, end="", flush=True)
                result = SUMMARY.match(line)
                if result:
                    passed, failed, source_ignored, measured, filtered = map(int, result.groups())
                    count += 1
                    ran += passed + failed + measured
                    ignored += source_ignored
                    if passed + failed + measured + source_ignored == 0 or (not tests and filtered):
                        empty_or_filtered = True
        status = cargo.wait()
    if targets:
        print(f"Daemon test coverage: {ran} ran, {ignored} source-ignored in {count} target(s)", flush=True)
        # Cargo can succeed without running the intended tests. Check the real
        # harness output even when Cargo reports a successful exit.
        if count != targets or empty_or_filtered or (tests and ran + ignored != tests):
            print("Cargo did not report every selected daemon test or target", file=sys.stderr)
            return status or 1
    return status


def run_plan(path):
    plan = json.loads(path.read_text(encoding="utf-8"))
    server = Path(plan["nats"])
    if not server.is_file() or not plan["invocations"]:
        raise ValueError("Windows test plan is missing NATS or Cargo invocations")
    env = dict(os.environ, ENGRAM_NATS_SERVER=str(server))
    for invocation in plan["invocations"]:
        status = run_test(invocation, env)
        if status:
            return status
    return 0


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    plan = commands.add_parser("prepare")
    plan.add_argument("path", type=Path)
    plan.add_argument("suite")
    plan.add_argument("--part", default="")
    plan.add_argument("--bash", default="bash")
    run = commands.add_parser("run")
    run.add_argument("path", type=Path)
    args = parser.parse_args()
    try:
        if args.command == "prepare":
            prepare(args.bash, args.suite, args.part, args.path)
            return 0
        return run_plan(args.path)
    except (OSError, ValueError) as error:
        print(error, file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
