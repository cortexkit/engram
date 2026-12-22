"""Write or check the third-party license texts in an engram release archive.

    python third_party_notices.py generate --target <rust triple> --output <file>
    python third_party_notices.py check --target <rust triple> --archive <zip>

The work is done by the release step that all CortexKit programs share,
.github/actions/third-party-notices in github.com/cortexkit/commons. This script
fetches the step at PIN and runs it with engram's inputs, so that GitHub and a
build by hand use the same reviewed version. Needs Python 3.11 or newer.

A computer without network access needs two folders prepared elsewhere:
CORTEXKIT_COMMONS_REPOSITORY, a clone of commons that has the pinned commit, and
CARGO_ABOUT_ARCHIVES, which holds the cargo-about release archive that the step
otherwise downloads. The commit hash and the step's own checksum verify both.
"""

import argparse
import hashlib
import os
from pathlib import Path
import subprocess
import sys
import tempfile


ROOT = Path(__file__).resolve().parents[2]
# The one place that names the version of the shared step. It is a full commit
# hash, so Git itself refuses any other content under it.
PIN = "1ea438a063c3b98a566cbf6f8e8b99b2ae873d2e"
# Versions of the shared step that can't yet describe an engram release. A pin
# listed here needs --rehearsal-incomplete, which a tagged release never gets.
INCOMPLETE_PINS = {
    "1ea438a063c3b98a566cbf6f8e8b99b2ae873d2e": (
        "it refuses SQLite's `blessing` license, doesn't list C code that crates compile in, "
        "and refuses engram's own crates because they declare `UNLICENSED`"
    ),
}
# Runs the step with cargo-about read from a folder instead of downloaded. The
# step's command line has no option for it.
OFFLINE_STEP = """
import pathlib, sys
sys.path.insert(0, sys.argv.pop(1))
import notices
install, archives = notices.install_cargo_about, pathlib.Path(sys.argv.pop(1))
notices.install_cargo_about = lambda directory, archive_cache=None: install(directory, archives)
sys.exit(notices.main(sys.argv[1:]))
"""
STEP = ".github/actions/third-party-notices"
REPOSITORY = "https://github.com/cortexkit/commons"


class NoticesError(Exception):
    pass


def git(directory, *args):
    # Windows checkouts may turn on line-ending conversion, which would change
    # license texts that the step compares by checksum.
    command = ["git", "-c", "core.autocrlf=false", "-c", "core.eol=lf", "-C", str(directory), *args]
    # Build servers may restrict Git's protocols; these two are the ones used here.
    env = {**os.environ, "GIT_ALLOW_PROTOCOL": "file:https"}
    return subprocess.run(command, check=True, stdout=subprocess.PIPE, text=True, env=env).stdout.strip()


def fetch_step(directory):
    """Check out the pinned step. The source may be a local clone when there is no network."""
    source = os.environ.get("CORTEXKIT_COMMONS_REPOSITORY") or REPOSITORY
    git(directory, "init", "--quiet")
    git(directory, "fetch", "--quiet", "--depth", "1", source, PIN)
    if git(directory, "rev-parse", "FETCH_HEAD") != PIN:
        raise NoticesError(f"{source} did not deliver commit {PIN}")
    git(directory, "checkout", "--quiet", PIN, "--", STEP)
    return directory / STEP


def in_tagged_release():
    if os.environ.get("GITHUB_REF_TYPE") == "tag" or os.environ.get("GITHUB_EVENT_NAME") == "push":
        return True
    tags = subprocess.run(["git", "-C", str(ROOT), "tag", "--points-at", "HEAD", "--list", "v*"],
                          capture_output=True, text=True, check=False)
    return bool(tags.stdout.strip())


def accept_own_crates(step):
    """Let the pinned step read engram's own crates, for a rehearsal only.

    They declare `UNLICENSED`, which isn't an SPDX identifier, and the step
    stops on them although it never lists a program's own crates. Naming an
    accepted license for them here changes nothing in the text it writes.
    """
    lines = []
    for crate in ("engram-core", "engram-module", "engram-store"):
        digest = hashlib.sha256((ROOT / crate / "Cargo.toml").read_bytes()).hexdigest()
        lines.append(f'\n[{crate}.clarify]\nlicense = "MIT"\n'
                     f'[[{crate}.clarify.files]]\npath = "Cargo.toml"\nchecksum = "{digest}"\n')
    with (step / "about.toml").open("a", encoding="utf-8") as policy:
        policy.write("".join(lines))


def from_root(path):
    """Name a file as seen from the checkout, so that logs don't show where the checkout is."""
    path = path.absolute()
    return str(path.relative_to(ROOT)) if path.is_relative_to(ROOT) else str(path)


def run(args):
    if args.rehearsal_incomplete and in_tagged_release():
        raise NoticesError("--rehearsal-incomplete is refused in a tagged release")
    if PIN in INCOMPLETE_PINS:
        if not args.rehearsal_incomplete:
            raise NoticesError(f"the shared step at {PIN} can't describe engram: {INCOMPLETE_PINS[PIN]}. "
                               "Move PIN to a fixed version, or pass --rehearsal-incomplete for a build nobody publishes")
        print("REHEARSAL ONLY: the third-party notices are INCOMPLETE. Do not publish this archive.", file=sys.stderr)
    with tempfile.TemporaryDirectory(prefix="engram-notices-", ignore_cleanup_errors=True) as scratch:
        step = fetch_step(Path(scratch))
        if PIN in INCOMPLETE_PINS:
            accept_own_crates(step)
        command = [sys.executable, "-B", str(step / "notices.py")]
        archives = os.environ.get("CARGO_ABOUT_ARCHIVES")
        if archives:
            command = [sys.executable, "-B", "-c", OFFLINE_STEP, str(step), os.path.abspath(archives)]
        command += [args.mode, "--manifest-paths", "engram-module/Cargo.toml", "--target", args.target,
                   "--program-name", "Backup and Restore"]
        if args.mode == "generate":
            command += ["--output", from_root(args.output)]
        else:
            command += ["--archive", from_root(args.archive)]
        subprocess.run(command, cwd=ROOT, check=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    modes = parser.add_subparsers(dest="mode", required=True)
    for mode in ("generate", "check"):
        sub = modes.add_parser(mode)
        sub.add_argument("--target", required=True, help="Rust target triple of the program")
        if mode == "generate":
            sub.add_argument("--output", required=True, type=Path)
        else:
            sub.add_argument("--archive", required=True, type=Path)
        sub.add_argument("--rehearsal-incomplete", action="store_true",
                         help="go on with a pinned step known to leave license texts out; refused in a tagged release")
    args = parser.parse_args()
    try:
        run(args)
    except subprocess.CalledProcessError as error:
        # The command holds local paths, and its own output already says what failed.
        parser.exit(1, f"third-party notices: {Path(error.cmd[0]).name} failed with exit code {error.returncode}\n")
    except (NoticesError, OSError) as error:
        parser.exit(1, f"third-party notices: {error}\n")


if __name__ == "__main__":
    main()
