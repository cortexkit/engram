#!/usr/bin/env bash
# Build ck-engram from the current commit and stage it for placement.
#
#   scripts/stage-binary.sh [staging-dir]
#
# The module holds the account's backup keys in memory. Without macOS's
# hardened runtime, any process running as the same user can attach a
# debugger and read them, with no prompt. So the staged binary is always
# signed with `--options runtime`, and this script refuses to stage one that
# does not carry the runtime flag or that carries `get-task-allow` (the
# entitlement that re-opens debugger attach).
#
# The signature is ad-hoc. `--identifier ck-engram` is required: without it
# ad-hoc signing derives the identity from the file name, so two copies of
# the same build would not match. Ad-hoc signing is deterministic, so the
# sha256 sidecar written here stays valid for the placed copy.
#
# Prints the staged path and its LC_UUID; the caller places it.
set -euo pipefail

cd "$(dirname "$0")/.."

if [ -n "$(git status --porcelain)" ]; then
  echo "stage-binary: refusing: the working tree has uncommitted changes" >&2
  exit 1
fi

# No release ships while a safety rule's guarding test has stopped failing
# when the rule is broken. Replay just the original seven data-safety rows in
# an isolated target directory. ckdev-mutate restores sources and refreshes the
# clean fixture before returning, so no mutant can reach the release below.
# The runner is pinned in CI; refuse another local version rather than silently
# running a different proof protocol before a release.
if [ "$(ckdev-mutate --version)" != "ckdev-mutate 0.12.0" ]; then
  echo "stage-binary: refusing: install the pinned ckdev-mutate from MUTATIONS.md" >&2
  exit 1
fi
mkdir -p target/mutations
for control in publish-readback reclaim-recheck-before-delete declaration-commitment \
  r2-head-before-admit restore-symlink-refusal retention-keeps-newest control-head-sync; do
  if ! ENGRAM_REQUIRE_WORKER_RUNTIME=1 ENGRAM_ALLOW_WORKER_RUNTIME_SKIP=0 CARGO_TARGET_DIR="$PWD/target/mutations" \
    ckdev-mutate run --only "$control" --report "target/mutations/stage-$control.json"; then
    echo "stage-binary: refusing: mutation control $control did not report CAUGHT" >&2
    exit 1
  fi
done

staging_dir=${1:-"$HOME/.local/share/cortexkit/engram/staging-bin"}
short=$(git rev-parse --short=8 HEAD)
target_dir=$(cargo metadata --locked --no-deps --format-version 1 | python3 -c 'import json,sys; print(json.load(sys.stdin)["target_directory"])')
built="$target_dir/release/ck-engram"
staged="$staging_dir/ck-engram-$short"

cargo build --locked --release -p engram-module
codesign --force --sign - --identifier ck-engram --options runtime "$built"

flags=$(codesign -dvv "$built" 2>&1 | sed -n 's/^CodeDirectory .*flags=\(0x[0-9a-f]*\)(\([^)]*\)).*/\2/p')
case ",$flags," in
  *,runtime,*) ;;
  *) echo "stage-binary: refusing: signed without the hardened runtime (flags: $flags)" >&2; exit 1 ;;
esac
# Capture first, then match: with pipefail, `codesign ... | grep -q` can fail
# when grep exits on the first match before codesign finishes writing, which
# would skip this refusal exactly when the entitlement is present.
entitlements=$(codesign -d --entitlements - "$built" 2>/dev/null || true)
if [ "$(printf '%s' "$entitlements" | grep -c get-task-allow)" -ne 0 ]; then
  echo "stage-binary: refusing: the signature carries get-task-allow" >&2
  exit 1
fi

# A binary that cannot start under the hardened runtime fails here rather
# than at placement.
"$built" --version >/dev/null

# A release build strips debug info with rust-objcopy, and a failed strip is
# only a warning: the build still succeeds and ships a larger binary carrying
# this machine's build paths. A stripped binary has no debug-map (STABS)
# entries. Capture first, then count, so pipefail cannot misread nm.
symbols=$(nm -a "$built" 2>/dev/null || true)
debug_map=$(printf '%s\n' "$symbols" | awk '$2 == "-"' | wc -l | tr -d ' ')
if [ "$debug_map" -ne 0 ]; then
  echo "stage-binary: refusing: $debug_map debug-map entries; the debug-info strip failed" >&2
  exit 1
fi

mkdir -p -m 700 "$staging_dir"
chmod 700 "$staging_dir"
cp "$built" "$staged.tmp"
mv "$staged.tmp" "$staged"
(cd "$staging_dir" && shasum -a 256 "$(basename "$staged")" > "$(basename "$staged").sha256" \
  && shasum -a 256 -c "$(basename "$staged").sha256" >/dev/null)

# The placement gate places only the build that `ck-engram.current` names, by
# checksum, so a card staged without updating it is refused. Write it last,
# through a rename, so it never names a binary whose sidecar has not passed.
(cd "$staging_dir" && printf '%s  %s\n' "$(cat "$(basename "$staged").sha256" | cut -d' ' -f1)  $(basename "$staged")" \
  "$(date -u +%Y-%m-%dT%H:%M:%SZ)" > ck-engram.current.tmp && mv ck-engram.current.tmp ck-engram.current)

echo "staged $staged ($flags)"
dwarfdump --uuid "$staged"
