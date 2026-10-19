#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
# tomllib is part of Python 3.11+, not macOS's older system Python.
python=python3
if ! "$python" -c 'import tomllib' 2>/dev/null; then
    python=python3.11
fi
"$python" - <<'PY'
import pathlib
import sys
import tomllib

root = pathlib.Path.cwd().resolve()
workspace = tomllib.loads((root / "Cargo.toml").read_text())
manifests = [root / "Cargo.toml"] + [root / member / "Cargo.toml" for member in workspace["workspace"]["members"]]
checked = 0
errors = []

def visit(value, manifest, section=""):
    global checked
    if not isinstance(value, dict):
        return
    for name, entry in value.items():
        location = f"{section}.{name}" if section else name
        if name in ("dependencies", "dev-dependencies", "build-dependencies") and isinstance(entry, dict):
            for dependency, spec in entry.items():
                if not isinstance(spec, dict):
                    continue
                if "path" in spec:
                    checked += 1
                    target = (manifest.parent / spec["path"]).resolve()
                    if not target.is_relative_to(root):
                        errors.append(f"{manifest.relative_to(root)} [{location}.{dependency}]: path dependency escapes the worktree: {spec['path']}")
                if "git" in spec:
                    errors.append(f"{manifest.relative_to(root)} [{location}.{dependency}]: git dependency is not offline registry-resolvable")
        else:
            visit(entry, manifest, location)

for manifest in manifests:
    visit(tomllib.loads(manifest.read_text()), manifest)

print(f"Python {sys.version.split()[0]}")
if errors:
    print("path_dependency_fence FAILED:", file=sys.stderr)
    print("\n".join(errors), file=sys.stderr)
    sys.exit(1)
print(f"path_dependency_fence passed: {checked} path dependencies across {len(manifests)} manifests; no external paths or git dependencies")
PY
