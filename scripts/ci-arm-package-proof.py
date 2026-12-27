"""Run the ARM package proof without rebuilding or republishing a release."""

import argparse
import json
import os
from pathlib import Path
import struct
import subprocess
import tempfile
from zipfile import ZipFile

from release import assets


TEST = "packaged_arm::starts_verified_package_and_answers_health"
TARGETS = ("linux-arm64", "windows-arm64")


def sha256(path):
    return assets.checksum(path).split(maxsplit=1)[0].decode("ascii")


def fetch(destination, revision):
    run_id = int(os.environ["SOURCE_RUN_ID"])
    actions = f"repos/{os.environ['GITHUB_REPOSITORY']}/actions"
    run = assets.github(f"{actions}/runs/{run_id}")
    if (
        run["id"], run["head_sha"], run["path"].partition("@")[0],
        run["event"], run["status"], run["conclusion"],
    ) != (run_id, revision, assets.WORKFLOW, "workflow_dispatch", "completed", "success"):
        raise ValueError(f"run {run_id} is not a successful release build of {revision}")

    result = assets.github(f"{actions}/runs/{run_id}/artifacts?name=release-assets")
    if result["total_count"] != 1 or len(result["artifacts"]) != 1:
        raise ValueError(f"run {run_id} must have exactly one release-assets artifact")
    artifact = result["artifacts"][0]
    source = artifact["workflow_run"]
    if (artifact["name"], artifact["expired"], source["id"], source["head_sha"]) != (
        "release-assets", False, run_id, revision,
    ):
        raise ValueError(f"release-assets is expired or does not belong to run {run_id} ({revision})")

    artifact_id = int(artifact["id"])
    with destination.open("xb") as archive:
        subprocess.run(["gh", "api", f"{actions}/artifacts/{artifact_id}/zip"],
                       stdout=archive, check=True)
    digest = f"sha256:{sha256(destination)}"
    if digest != artifact.get("digest"):
        raise ValueError(f"GitHub artifact {artifact_id} did not match its published archive digest")
    print(f"Verified release.yml run {run_id} at {revision}, release-assets {artifact_id} {digest}", flush=True)


def verify_arm_image(program, target):
    with program.open("rb") as image:
        header = image.read(64)
        if target == "linux-arm64":
            # ELF64 little-endian, EM_AARCH64.
            valid = header.startswith(b"\x7fELF\x02\x01") and header[18:20] == b"\xb7\x00"
        else:
            # Read the COFF machine field at the PE header, not the DOS stub.
            image.seek(struct.unpack_from("<I", header, 60)[0])
            valid = header.startswith(b"MZ") and image.read(6) == b"PE\0\0\x64\xaa"
    if not valid:
        raise ValueError(f"{program} is not a native {target} image")


def stage(artifact, scratch, target, revision):
    release = scratch / "release-assets"
    inventory = assets.archive_files(assets.TARGETS) | assets.PUBLISHED_BESIDE
    with ZipFile(artifact) as archive:
        if sorted(archive.namelist()) != sorted(inventory):
            raise ValueError("unexpected inventory in the release-assets artifact")
        archive.extractall(release)
    for path in assets.check_archives(release, assets.TARGETS)[::2]:
        print(path.with_suffix(".zip.sha256").read_text(encoding="ascii"), end="", flush=True)

    package = assets.archive_path(release, target)
    with ZipFile(package) as archive:
        member = assets.archive_member(archive, target)
        program = Path(archive.extract(member, scratch / "package"))
    program.chmod(0o755)
    verify_arm_image(program, target)
    digest = sha256(program)

    release_manifest = json.loads((release / assets.MANIFEST).read_bytes())
    manifest = json.loads(subprocess.check_output([program, "--manifest"], timeout=60))
    provenance = manifest["provenance"]
    if (provenance["build_git_sha"] != revision or
            release_manifest["binaries"][assets.BINARY]["reports"] != assets.reported_commit(revision)):
        raise ValueError(f"{package.name} does not report source commit {revision}")
    # The installer uses the oldest compatible reader. A fresh store must
    # instead reach the last migration of this exact binary.
    floor = release_manifest["stores"][assets.STORE]
    if type(floor) is not int or floor != 91 or provenance["release_store_format"] != str(floor):
        raise ValueError(f"{package.name} does not report the expected reader floor")
    schema = 92
    if provenance["store_schema_version"] != str(schema):
        raise ValueError(f"{package.name} does not report the expected migration head")
    return program, digest, schema


def require_test_result(output, digest):
    lines = output.splitlines()
    if sum(line.startswith("test result: ok. 1 passed; 0 failed; 0 ignored;") for line in lines) != 1:
        raise ValueError(f"did not run exactly one passing test: {TEST}")
    if sum(line.startswith(f"PACKAGED_ENGRAM_PROOF sha256={digest} pid=") for line in lines) != 1:
        raise ValueError("missing proof for the verified archive member")


def prove(artifact, target, revision):
    with tempfile.TemporaryDirectory(prefix="eg-proof-", dir=artifact.parent.resolve()) as folder:
        program, digest, schema = stage(artifact, Path(folder), target, revision)
        env = dict(os.environ, ENGRAM_PACKAGED_BINARY=str(program), ENGRAM_PACKAGED_SHA256=digest,
                   ENGRAM_PACKAGED_STORE_SCHEMA=str(schema))
        # Cargo builds the integration test runner. The daemon fixture must
        # launch only the extracted program; the test checks its process image.
        result = subprocess.run(
            ["cargo", "test", "--locked", "-p", "engram-module", "--test", "it", TEST,
             "--", "--ignored", "--exact", "--nocapture", "--color", "never"],
            env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, errors="replace",
        )
        print(result.stdout, end="", flush=True)
        result.check_returncode()
        require_test_result(result.stdout, digest)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("fetch").add_argument("artifact", type=Path)
    proof = commands.add_parser("prove")
    proof.add_argument("artifact", type=Path)
    proof.add_argument("target", choices=TARGETS)
    args = parser.parse_args()
    revision = os.environ["SOURCE_SHA"]
    assets.validate_revision(revision)
    if args.command == "fetch":
        fetch(args.artifact, revision)
    else:
        prove(args.artifact, args.target, revision)


if __name__ == "__main__":
    main()
