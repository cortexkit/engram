#!/usr/bin/env bash
# Nothing under .cortexkit/ may be tracked except the allowed folders and files.
#
# The shared CortexKit repository layout keeps internal material (design notes, investigations, tool state)
# under .cortexkit/, ignored by git. Git tracks only release-notes/, rules/, WORKER.md
# and top-level project settings files (.cortexkit/<module>.jsonc, which the daemon
# reads as a project's settings). Skills live in .agents/skills/<id>/, not here.
#
# The check lists every tracked path under .cortexkit/ and refuses any outside that
# list. Listing only tracked files that are also ignored (`git ls-files -ci`) is not
# enough: a stray `!` rule in .gitignore can un-ignore a private file, which that
# listing would then miss. A failing `git ls-files` also fails the check, so an empty
# listing can't pass by accident.
#
# The ignore controls below still run: they show that the .gitignore block keeps
# internal paths out of `git add` in the first place. If either fails, or git itself
# fails, the checker can't tell what is tracked: it prints a message starting with
# BLIND and exits 2 rather than passing.
#
# Exit 0 clean, 1 a disallowed file is tracked, 2 the ignore rules or git don't work.

set -u
cd "$(dirname "${BASH_SOURCE[0]}")/.." || exit 2

if ! git check-ignore -q --no-index .cortexkit/internal-docs/designs/control.md; then
  echo "BLIND: .cortexkit/internal-docs/ is not ignored; the .cortexkit block is missing from .gitignore" >&2
  exit 2
fi
if git check-ignore -q --no-index .cortexkit/release-notes/control.md; then
  echo "BLIND: .cortexkit/release-notes/ is ignored; the block's allow lines are missing" >&2
  exit 2
fi

if ! tracked="$(git ls-files -z -- .cortexkit | tr '\0' '\n')"; then
  echo "BLIND: git ls-files failed, so tracked paths under .cortexkit/ are unknown" >&2
  exit 2
fi

disallowed=()
while IFS= read -r path; do
  [ -n "$path" ] || continue
  case "$path" in
    .cortexkit/release-notes/* | .cortexkit/rules/* | .cortexkit/WORKER.md) ;;
    .cortexkit/*/*) disallowed+=("$path") ;;
    .cortexkit/*.jsonc) ;;
    *) disallowed+=("$path") ;;
  esac
done <<<"$tracked"

if [ "${#disallowed[@]}" -gt 0 ]; then
  echo "tracked files under .cortexkit/ that the layout keeps out of git:" >&2
  printf '  %s\n' "${disallowed[@]}" >&2
  echo "move them to .cortexkit/internal-docs/ (or remove them) and 'git rm --cached' them" >&2
  exit 1
fi
echo "controls hold; no disallowed file is tracked under .cortexkit/"
