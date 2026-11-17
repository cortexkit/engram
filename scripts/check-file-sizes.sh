#!/bin/sh
# Keep hand-written Rust files below the workspace size limit.
exec python3 - "$@" <<'PY'

import subprocess
import sys
from pathlib import Path

LIMIT = 5000
# Existing oversized files must not grow; split them by area when next worked on.
EXCEPTIONS = {
    "engram-core/src/capture_db.rs": (9335, "over the limit before the rule; split by area when next worked on"),
    "engram-core/src/restore.rs": (7357, "over the limit before the rule; split by area when next worked on"),
    "engram-core/src/staging.rs": (6098, "over the limit before the rule; split by area when next worked on"),
    "engram-module/src/cloud.rs": (6687, "over the limit before the rule; split by area when next worked on"),
    "engram-module/src/main.rs": (47245, "over the limit before the rule; split by area when next worked on"),
    "engram-store/src/lib.rs": (14533, "over the limit before the rule; split by area when next worked on"),
}


def exempt(path):
    parts = path.split("/")
    return (
        "tests" in parts[:-1]
        or parts[-1].endswith("_tests.rs")
        or parts[-1] == "tests.rs"
    )


def main():
    root = Path(subprocess.check_output(["git", "rev-parse", "--show-toplevel"], text=True).strip())
    paths = subprocess.check_output(["git", "ls-files", "-z", "--", "*.rs"], cwd=root)
    failed = False
    checked = 0
    for raw_path in paths.split(b"\0"):
        if not raw_path:
            continue
        path = raw_path.decode(sys.getfilesystemencoding(), errors="surrogateescape")
        if exempt(path):
            continue
        checked += 1
        with (root / path).open("rb") as source:
            count = 0
            last_chunk = b""
            for chunk in iter(lambda: source.read(65536), b""):
                count += chunk.count(b"\n")
                last_chunk = chunk
            if last_chunk and not last_chunk.endswith(b"\n"):
                count += 1
        if path in EXCEPTIONS:
            ceiling, reason = EXCEPTIONS[path]
            if count > ceiling:
                print(f"FAIL {path}: {count} lines, ceiling {ceiling}; {reason}")
                failed = True
            elif count < ceiling:
                print(f"NOTE {path}: {count} lines, ceiling {ceiling}; ceiling can be lowered")
        elif count >= LIMIT:
            print(f"FAIL {path}: {count} lines, ceiling {LIMIT - 1}; hand-written Rust files must stay under {LIMIT} lines")
            failed = True
    if not failed:
        print(f"file size check passed: {checked} non-exempt Rust files checked")
    return int(failed)


if __name__ == "__main__":
    sys.exit(main())
PY
