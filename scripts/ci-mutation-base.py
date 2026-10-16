#!/usr/bin/env python3
"""Print the push/PR's comparison commit; exit 3 to request a full audit instead."""
import json
import os
import subprocess
import sys


def git(*args):
    return subprocess.check_output(["git", *args], text=True).strip()


def diff_base(event_name, event):
    if event_name in ("schedule", "workflow_dispatch"):
        return None
    if event_name == "pull_request":
        # GitHub checks out the PR merged into its target branch. Compare with
        # that target's SHA from the event, not a branch ref that may have moved.
        return event["pull_request"]["base"]["sha"]
    if event_name != "push":
        raise ValueError(f"unsupported mutation event: {event_name}")
    before = event["before"]
    if before and set(before) != {"0"}:
        return before
    # A newly created train/feature branch has no previous tip. Use its fork
    # point, rather than replaying the catalogue for the entire repository.
    return git("merge-base", "HEAD", "origin/master")


def main():
    with open(os.environ["GITHUB_EVENT_PATH"], encoding="utf-8") as stream:
        base = diff_base(os.environ["GITHUB_EVENT_NAME"], json.load(stream))
    if base is None:
        return 3
    # After a force-push, the event's previous tip may no longer be reachable
    # from HEAD. Fetch that exact commit if checkout did not bring it along.
    if subprocess.run(["git", "cat-file", "-e", f"{base}^{{commit}}"],
                      stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode:
        subprocess.run(["git", "fetch", "--no-tags", "origin", base], check=True)
    print(git("rev-parse", "--verify", f"{base}^{{commit}}"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
