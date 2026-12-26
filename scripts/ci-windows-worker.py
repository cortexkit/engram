"""Transfer only the real Worker harness's portable build output to Windows."""

import argparse
import hashlib
import json
from pathlib import Path
import re
import shutil
import stat


# worker-build bundles the runtime into these three files. Wrangler config,
# package metadata, and the repository's entrypoint are not part of the transfer.
MODULES = ("index.js", "index_bg.wasm", "worker/shim.mjs")


def checked_mode(path):
    info = path.lstat()
    if stat.S_ISLNK(info.st_mode) or (
        getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
    ):
        raise ValueError(f"links and reparse points are not allowed: {path}")
    return info.st_mode


def require_directory(path):
    if not stat.S_ISDIR(checked_mode(path)):
        raise ValueError(f"not a directory: {path}")


def modules(root, *, staging):
    require_directory(root)
    worker = root / "worker"
    require_directory(worker)
    files = set()
    for directory in (root, worker):
        for path in directory.iterdir():
            if path == worker:
                continue
            relative = path.relative_to(root).as_posix()
            if not stat.S_ISREG(checked_mode(path)):
                raise ValueError(f"not a regular build file: {path}")
            if relative in MODULES:
                files.add(relative)
            elif not staging or path.suffix in {".js", ".mjs", ".wasm"}:
                raise ValueError(f"unexpected file in Worker artifact: {relative}")
    if files != set(MODULES):
        raise ValueError("Worker build must include its shim, index.js and Wasm")
    return MODULES


def checksums(root, files):
    digests = {}
    for name in files:
        digest = hashlib.sha256()
        with (root / name).open("rb") as stream:
            for block in iter(lambda: stream.read(1024 * 1024), b""):
                digest.update(block)
        digests[name] = digest.hexdigest()
    return digests


def copy_modules(source, destination, files):
    destination.mkdir()
    for name in files:
        output = destination / name
        output.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(source / name, output)


def stage(cache, artifact, commit):
    require_directory(cache)
    ready = cache / "ready"
    files = modules(ready, staging=True)
    artifact.mkdir()
    copy_modules(ready, artifact / "ready", files)
    manifest = {"commit": commit, "sha256": checksums(artifact / "ready", files)}
    (artifact / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    print(f"Staged {len(files)} Worker modules for {commit}")


def restore(artifact, cache, commit):
    require_directory(artifact)
    if {entry.name for entry in artifact.iterdir()} != {"ready", "manifest.json"}:
        raise ValueError("Worker artifact must contain only ready/ and manifest.json")
    manifest_path = artifact / "manifest.json"
    if not stat.S_ISREG(checked_mode(manifest_path)):
        raise ValueError("Worker artifact manifest is not a regular file")
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    if not isinstance(manifest, dict) or manifest.get("commit") != commit:
        raise ValueError("Worker artifact commit does not match the checkout SHA")
    source = artifact / "ready"
    files = modules(source, staging=False)
    digests = checksums(source, files)
    if manifest.get("sha256") != digests:
        raise ValueError("Worker artifact checksums or file list do not match the manifest")

    # Only publish ready/ after the verified snapshot has been fully copied.
    cache.mkdir()
    pending = cache / "pending"
    copy_modules(source, pending, files)
    pending.rename(cache / "ready")
    print(f"Restored {len(files)} verified Worker modules for {commit}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("operation", choices=("stage", "restore"))
    parser.add_argument("source", type=Path)
    parser.add_argument("destination", type=Path)
    parser.add_argument("commit")
    args = parser.parse_args()
    if not re.fullmatch(r"[a-f0-9]{40}", args.commit):
        parser.error("expected a full checkout SHA")
    operation = stage if args.operation == "stage" else restore
    try:
        operation(args.source, args.destination, args.commit)
    except (OSError, ValueError) as error:
        parser.exit(1, f"Worker artifact: {error}\n")


if __name__ == "__main__":
    main()
