#!/usr/bin/env bash
# Build and verify release archives by hand, without publishing anything.
#
#   scripts/release/rehearse.sh [--rehearsal-incomplete] [--programs <dir>] <output-dir> <target>...
#
# Targets: darwin-arm64 linux-x64 linux-arm64 windows-x64 windows-arm64. Run it
# from a clean commit on macOS, on Linux x64 or arm64, or in Git Bash on
# Windows, for targets of that system. It runs the same scripts, in the same
# order, as .github/workflows/release.yml. macOS archives get an ad hoc
# signature, because the Developer ID certificate exists only on GitHub.
#
# --rehearsal-incomplete goes on although the pinned license step is known to
# leave texts out; see third_party_notices.py.
#
# --programs packages <dir>/<target>/ck-engram[.exe] instead of building it. Use
# it when release-build.sh ran on a computer without network access, where the
# license step can't run. Set RUSTUP_TOOLCHAIN to the Rust version of that build,
# because the notices include that version's own licenses, and RELEASE_REVISION
# to its commit.
set -euo pipefail

cd "$(dirname "$0")/../.."
if [[ "${GITHUB_ACTIONS:-}" == true ]]; then
    echo 'rehearse.sh is for builds by hand; GitHub uses .github/workflows/release.yml' >&2
    exit 1
fi

notices_flags=()
programs=''
while [[ "${1:-}" == --* ]]; do
    case "$1" in
        --rehearsal-incomplete) notices_flags=(--rehearsal-incomplete) ;;
        --programs) programs=${2:?--programs needs a folder}; shift ;;
        *) echo "unknown option: $1" >&2; exit 1 ;;
    esac
    shift
done
output=${1:?usage: $0 [--rehearsal-incomplete] [--programs <dir>] <output-dir> <target>...}
shift
(($# > 0)) || { echo 'name at least one target' >&2; exit 1; }
mkdir -p "$output"

python=python3
system=$(uname -s)
case "$system" in
    MINGW*|MSYS*|CYGWIN*) python=python system=Windows ;;
esac
tools=$PWD/target/release-tools
version=$(bash scripts/release/crate-version.sh)
if [[ -n "${RELEASE_REVISION:-}" ]]; then
    revision=$RELEASE_REVISION
elif ! revision=$(git rev-parse HEAD 2>/dev/null); then
    revision=${CK_REMOTE_SOURCE_COMMIT:?no Git checkout and no CK_REMOTE_SOURCE_COMMIT}
fi

for target in "$@"; do
    printf '\n== %s ==\n' "$target"
    case "$target" in
        darwin-arm64) rust_target=aarch64-apple-darwin ;;
        linux-x64) rust_target=x86_64-unknown-linux-gnu ;;
        linux-arm64) rust_target=aarch64-unknown-linux-gnu ;;
        windows-x64) rust_target=x86_64-pc-windows-msvc ;;
        windows-arm64) rust_target=aarch64-pc-windows-msvc ;;
        *) echo "unknown target: $target" >&2; exit 1 ;;
    esac
    # A subshell keeps one target's RELEASE_RUNNER out of the next build.
    (
        if [[ "$target" == windows-* && "$system" != Windows ]] ||
            [[ "$target" == windows-arm64 && "${PROCESSOR_ARCHITECTURE:-}" == AMD64 ]]; then
            # Only Windows runs Windows programs, and Windows x64 can't run ARM64 ones.
            export RELEASE_RUNNER=cannot-run
        fi
        if [[ "$target" == linux-* ]]; then
            if [[ ! -w "$(rustup show home)" ]]; then
                # The build server's Rust folder is read-only, so the target's
                # standard library can't be added to it.
                export RUSTUP_HOME=$tools/rustup RUSTUP_TOOLCHAIN=stable
                rustup toolchain install stable --profile minimal --no-self-update
            fi
            bash scripts/release/install-linux-tools.sh "$tools" "$rust_target"
            # shellcheck disable=SC1091
            source "$tools/env.sh"
        fi
        export RUST_TARGET=$rust_target RELEASE_REVISION=$revision RELEASE_VERSION=$version
        if [[ -n "$programs" ]]; then
            release_dir=$programs/$target
        else
            bash scripts/release-build.sh
            release_dir=${CARGO_TARGET_DIR:-target}/$rust_target/release
        fi
        notices=target/THIRD-PARTY-NOTICES.md
        "$python" scripts/release/third_party_notices.py generate --target "$rust_target" \
            --output "$notices" ${notices_flags[@]+"${notices_flags[@]}"}
        verify_flags=()
        if [[ "$target" == darwin-* ]]; then
            bash scripts/release/macos-sign-notarize.sh --ad-hoc "$release_dir" "$output" "$target" "$notices"
            verify_flags=(--ad-hoc)
        else
            "$python" scripts/release/assets.py pack "$release_dir" "$output" "$target" --notices "$notices"
        fi
        "$python" scripts/release/assets.py verify-target "$output" "$target" "$version" "$revision" \
            ${verify_flags[@]+"${verify_flags[@]}"}
        "$python" scripts/release/third_party_notices.py check --target "$rust_target" \
            --archive "$output/ck-engram-$target.zip" ${notices_flags[@]+"${notices_flags[@]}"}
    )
done

printf '\nREHEARSAL of %s at %s: not published.\n' "$version" "$revision"
cat "$output"/*.sha256
