#!/usr/bin/env bash
# Reject Linux release binaries that cannot run on glibc 2.28.
set -euo pipefail

LC_ALL=C python3 - "$1" <<'PY'
import re
import subprocess
import sys

binary = sys.argv[1]
try:
    version_info = subprocess.check_output(
        ["readelf", "--wide", "--version-info", "--", binary], text=True,
    )
except (OSError, subprocess.CalledProcessError) as error:
    sys.exit(f"{binary}: readelf version inspection failed: {error}")

# readelf prints Name before Flags for requirements; definitions describe exports.
versions = re.findall(r"^\s*0x[0-9a-f]+:\s+Name: GLIBC_([0-9]+(?:\.[0-9]+)+)\s+Flags:", version_info, re.M)
required = max((tuple(map(int, version.split("."))) for version in versions), default=None)
if required is not None:
    version = "GLIBC_" + ".".join(map(str, required))
    if required > (2, 28):
        sys.exit(f"{binary}: requires {version}, exceeds GLIBC_2.28")
    print(f"{binary}: requires {version} (limit GLIBC_2.28)")
PY
