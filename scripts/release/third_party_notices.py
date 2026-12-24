"""Write or check the third-party license texts in an engram release archive.

    python third_party_notices.py generate --target <rust triple> --output <file>
    python third_party_notices.py check --target <rust triple> --archive <zip>

The work is done by the release step that all CortexKit programs share,
.github/actions/third-party-notices in github.com/cortexkit/commons. This script
fetches the step at PIN and runs it with engram's inputs, so that GitHub and a
build by hand use the same reviewed version. Needs Python 3.11 or newer and
network access. For Linux, the Zig that linked the program must be on PATH,
because the notices also cover the libraries that Zig puts into it.
"""

import argparse
import os
from pathlib import Path
import subprocess
import sys
import tempfile


ROOT = Path(__file__).resolve().parents[2]
# The one place that names the version of the shared step. It is a full commit
# hash, so Git itself refuses any other content under it.
PIN = "515876ab5958063bb4d0a41f7d2fa00908c88d6e"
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


def step_target(target):
    """The step's arguments for a Rust target. Linux programs are linked by Zig against glibc 2.28."""
    if target.endswith("-linux-gnu"):
        return ["--target", f"{target}.2.28", "--linker", "zig"]
    return ["--target", target]


def from_root(path):
    """Name a file as seen from the checkout, so that logs don't show where the checkout is."""
    path = path.absolute()
    return str(path.relative_to(ROOT)) if path.is_relative_to(ROOT) else str(path)


def run(args):
    with tempfile.TemporaryDirectory(prefix="engram-notices-", ignore_cleanup_errors=True) as scratch:
        step = fetch_step(Path(scratch))
        command = [sys.executable, "-B", str(step / "notices.py"), args.mode,
                   "--manifest-paths", "engram-module/Cargo.toml", *step_target(args.target),
                   "--program-name", "Backup and Restore"]
        if args.mode == "generate":
            command += ["--output", from_root(args.output)]
        else:
            # The pinned checker reads notices at the ZIP root or inside an app's Resources.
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
