#!/usr/bin/env bash
# Print the version that a release tag and `ck-engram --version` must carry.
set -euo pipefail
cd "$(dirname "$0")/../.."
python=python3
command -v python3 >/dev/null 2>&1 || python=python
cargo metadata --locked --no-deps --format-version 1 | "$python" -c '
import json, sys
print(next(package["version"] for package in json.load(sys.stdin)["packages"] if package["name"] == "engram-module"))' \
    | tr -d '\r'
