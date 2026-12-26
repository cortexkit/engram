#!/usr/bin/env bash
# Keep Cargo path packages and local overrides inside this repository, and
# refuse every package that comes from a Git source.
set -euo pipefail
repo_root="${1:-$(cd "$(dirname "$0")/.." && pwd)}"
repo_root="$(cd "$repo_root" && pwd -P)"
cd "$repo_root"
python3 - "$repo_root" <<'PY'
import json
import os
import subprocess
import sys
import re

root = os.path.realpath(sys.argv[1])
metadata = json.loads(subprocess.check_output(
    ["cargo", "metadata", "--locked", "--format-version", "1"], text=True
))
violations = []
packages = metadata["packages"]
by_id = {package["id"]: package for package in packages}
workspace_packages = [by_id[package_id] for package_id in metadata["workspace_members"]]


def inside_repo(path):
    try:
        return os.path.commonpath([root, path]) == root
    except ValueError:
        return False


def report(label, path):
    resolved = os.path.realpath(path)
    if not inside_repo(resolved):
        violations.append(f"{label}: {resolved}")

for package in packages:
    if package["source"] is None:
        report(f"package {package['name']}", package["manifest_path"])
    elif package["source"].startswith("git+"):
        # The resolved list also shows a Git source that no dependency table
        # names, because an override in [patch] put it there.
        violations.append(f"package {package['name']} from Git: {package['source']}")

manifests = {os.path.join(root, "Cargo.toml")}
manifests.update(package["manifest_path"] for package in workspace_packages)
for manifest in sorted(manifests):
    section = ""
    with open(manifest, encoding="utf-8") as stream:
        for line in stream:
            header = re.match(r"^\s*\[([^]]+)\]\s*(?:#.*)?$", line)
            if header:
                section = header.group(1)
                continue
            if not (section.startswith("patch.") or section == "replace" or section.startswith("replace.")):
                continue
            key = re.match(r"^\s*([^=]+?)\s*=\s*(.*?)\s*(?:#.*)?$", line)
            if key:
                name, value = key.groups()
                path_match = re.match(r"['\"]([^'\"]+)['\"]", value) if name.strip() == "path" else re.search(r"\bpath\s*=\s*['\"]([^'\"]+)['\"]", value)
                if path_match:
                    path = path_match.group(1)
                    resolved = os.path.realpath(os.path.join(os.path.dirname(manifest), path))
                    if not inside_repo(resolved):
                        violations.append(f"[{section}] {name.strip()} in {manifest}: {resolved}")

checked = sum(p['source'] is None for p in packages)
print(f"Cargo path dependency packages checked: {checked}")
# Workspace members are path packages themselves, so a real run always sees
# at least one; zero means the check looked at nothing.
if checked == 0:
    print("external Cargo path dependency check saw no packages")
    sys.exit(2)
# Violations exit 3 so that a crash (exit 1) can't pass for a refusal.
if violations:
    print("Cargo packages from outside the repository and the registry FAILED:")
    for violation in violations:
        print(f"  - {violation}")
    sys.exit(3)
print("Cargo path dependencies are inside the repository, and no package comes from Git")
PY
