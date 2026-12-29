#!/usr/bin/env bash
# Build and verify release archives by hand, without publishing anything.
#
#   scripts/release/rehearse.sh [--programs <dir>] <output-dir> <target>...
#
# Targets: darwin-arm64 darwin-x64 linux-x64 linux-arm64 windows-x64 windows-arm64. Run it
# from a clean commit on macOS, on Linux x64 or arm64, or in Git Bash on
# Windows, for targets of that system. It runs the same scripts, in the same
# order, as .github/workflows/release.yml. macOS archives get an ad hoc
# signature, because the Developer ID certificate exists only on GitHub.
# The list of causes Engram can report and its checksum go beside the verified archives.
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

programs=''
while [[ "${1:-}" == --* ]]; do
    case "$1" in
        --programs) programs=${2:?--programs needs a folder}; shift ;;
        --help)
            printf '%s\n' "usage: $0 [--programs <dir>] <output-dir> <target>..." \
                'Verify release archives without publishing; --programs packages existing binaries.' \
                'The output includes causes-engram.json and its .sha256 beside the archives.'
            exit 0 ;;
        *) echo "unknown option: $1" >&2; exit 1 ;;
    esac
    shift
done
output=${1:?usage: $0 [--programs <dir>] <output-dir> <target>...}
shift
(($# > 0)) || { echo 'name at least one target' >&2; exit 1; }
mkdir -p "$output"

python=python3
system=$(uname -s)
case "$system" in
    MINGW*|MSYS*|CYGWIN*) python=python system=Windows ;;
esac
"$python" scripts/release/assets.py causes-pair "$output" --check-only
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
        darwin-x64) rust_target=x86_64-apple-darwin ;;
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
        # The license step reads the versions of the standard library's own crates
        # from its sources.
        rustup component add rust-src
        notices=target/THIRD-PARTY-NOTICES.md
        "$python" scripts/release/third_party_notices.py generate --target "$rust_target" \
            --output "$notices"
        asset="ck-engram-$target.zip"
        asset_dir=$output
        if [[ "$target" == darwin-* ]]; then
            for name in "$asset" "$asset.sha256"; do
                if [[ -e "$output/$name" || -L "$output/$name" ]]; then
                    echo "refusing to overwrite $output/$name" >&2
                    exit 1
                fi
            done
            # Keep the loose .app out of the rehearsal's release asset inventory.
            scratch=$(mktemp -d "$output/.macos-app.XXXXXXXX")
            trap 'rm -rf "$scratch"' EXIT
            pin=5a820206fed9f3e3822a08bcc8823418b3e9558b
            step=.github/actions/macos-module-app
            git -C "$scratch" init --quiet
            GIT_ALLOW_PROTOCOL=file:https git -C "$scratch" fetch --quiet --depth 1 \
                "${CORTEXKIT_COMMONS_REPOSITORY:-https://github.com/cortexkit/commons}" "$pin"
            git -C "$scratch" -c core.autocrlf=false checkout --quiet "$pin" -- "$step"
            app_script="$scratch/$step/module_app.py"
            asset_dir="$scratch/assets"
            "$python" -B "$app_script" build --module-id engram --identity ad-hoc --version "$version" \
                --program "$release_dir/ck-engram" --notices "$notices" --output "$asset_dir"
        else
            "$python" scripts/release/assets.py pack "$release_dir" "$output" "$target" --notices "$notices"
        fi
        "$python" scripts/release/assets.py verify-target "$asset_dir" "$target" "$version" "$revision"
        "$python" scripts/release/third_party_notices.py check --target "$rust_target" \
            --archive "$asset_dir/$asset"
        if [[ "$target" == darwin-* ]]; then
            "$python" -B "$app_script" check --module-id engram --team-id ad-hoc --notarized false \
                --version "$version" --notices "$notices" --archive "$asset_dir/$asset"
            mv "$asset_dir/$asset" "$asset_dir/$asset.sha256" "$output/"
        fi
    )
done

"$python" scripts/release/assets.py causes-pair "$output"
printf '\nREHEARSAL of %s at %s: not published.\n' "$version" "$revision"
cat "$output"/*.sha256
