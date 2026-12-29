#!/usr/bin/env bash
# Build a release binary and verify that it names the clean source commit.
#
#   RUST_TARGET=<triple> scripts/release-build.sh
#
# RELEASE_REVISION and RELEASE_VERSION, when set, are what the build must be.
# The binary is left in <target dir>/<triple>/release/.
set -euo pipefail

cd "$(dirname "$0")/.."

die() { printf 'release-build.sh: %s\n' "$*" >&2; exit 1; }

# Set revision and dirty from Git. A build server may copy the checkout without
# its Git data; it then names the commit in CK_REMOTE_SOURCE_COMMIT and sets
# CK_REMOTE_SOURCE_CLEAN to 1 when the tracked files equal that commit.
read_source() {
    if revision=$(git rev-parse HEAD 2>/dev/null); then
        dirty=$(git status --porcelain --untracked-files=all)
    else
        revision=${CK_REMOTE_SOURCE_COMMIT:-}
        dirty='unverified copy'
        [[ "${CK_REMOTE_SOURCE_CLEAN:-}" != 1 ]] || dirty=''
    fi
}

read_source
[[ "$revision" =~ ^[0-9a-f]{40}$ ]] || die 'expected a full Git commit SHA'
[[ "$revision" == "${RELEASE_REVISION:-$revision}" ]] || die "expected $RELEASE_REVISION, checked out $revision"
[[ -z "$dirty" ]] || die "refusing to build a dirty tree as $revision: commit first, or use a plain cargo build"
built_revision=$revision

rust_target=${RUST_TARGET:-$(rustc -vV | awk '/^host: / { print $2 }')}
binary=ck-engram
build=(build)
binary_checks=()
cargo_target=$rust_target
case "$rust_target" in
    aarch64-apple-darwin) binary_checks=(--mac-target darwin-arm64) ;;
    x86_64-apple-darwin) binary_checks=(--mac-target darwin-x64) ;;
    x86_64-pc-windows-msvc|aarch64-pc-windows-msvc) binary+=.exe ;;
    x86_64-unknown-linux-gnu|aarch64-unknown-linux-gnu)
        # Pin the linker sysroot so AWS-LC and SQLite cannot pick up the build host's glibc.
        build=(zigbuild)
        cargo_target+=.2.28
        ;;
    *) die "unsupported Rust target: $rust_target" ;;
esac

# Panic messages carry source paths. Replace the build machine's folders in
# them, so that no user name or private folder ships in the program. The flags
# go through --config because RUSTFLAGS would replace the ones that
# .cargo/config.toml sets for Windows instead of adding to them.
unset RUSTFLAGS CARGO_ENCODED_RUSTFLAGS
remap_flags=''
remap() { # <folder> <name in the program>
    local folder=$1
    # On a fresh computer, Cargo's home appears only with the first download.
    mkdir -p "$folder"
    folder=$(cd "$folder" && pwd)
    if [[ "$binary" == *.exe ]]; then folder=$(cygpath -w "$folder"); fi
    [[ "$folder" != *[\'$'\n']* ]] || die 'a build folder has a quote or a line break in its name'
    remap_flags+="'--remap-path-prefix=$folder=$2',"
}
target_dir=${CARGO_TARGET_DIR:-target}
mkdir -p "$target_dir"
remap "${RUSTUP_HOME:-$HOME/.rustup}" /rustup
remap "${CARGO_HOME:-$HOME/.cargo}" /cargo
remap . /engram
# rustc uses the last matching prefix, and the output folder is often inside the checkout.
remap "$target_dir" /target

# aws-lc-sys renames its own C source paths everywhere except on Windows, where
# they would name the build user. The crate passes short (8.3) paths to the
# compiler, and files that those include appear under their long path, so both
# forms of Cargo's home must go. x64 uses Microsoft's compiler, where -d1trimfile
# cuts a prefix off; ARM64 uses clang-cl, which knows Clang's option.
if [[ "$binary" == *.exe ]]; then
    cargo_home=${CARGO_HOME:-$HOME/.cargo}
    long=$(cygpath -w "$cargo_home")
    short=$(cygpath -d "$cargo_home")
    # The crate splits the value at spaces.
    [[ "$long" != *' '* ]] || die "Cargo's home folder must not have a space in its name"
    if [[ "$rust_target" == aarch64-* ]]; then
        AWS_LC_SYS_CFLAGS="-clang:-fmacro-prefix-map=${long//\\//}=/cargo -clang:-fmacro-prefix-map=${short//\\//}=/cargo"
    else
        AWS_LC_SYS_CFLAGS="-d1trimfile:$long -d1trimfile:$short"
    fi
    # Git Bash would otherwise rewrite the paths in the value.
    export AWS_LC_SYS_CFLAGS MSYS2_ENV_CONV_EXCL=AWS_LC_SYS_CFLAGS
fi

printf 'building ck-engram at %s for %s\n' "$revision" "$cargo_target"
# --quiet, because cargo's progress lines print the checkout's full path.
# Git Bash would rewrite the new folder names, such as /cargo, into Windows paths.
CARGO_TARGET_DIR=$target_dir MSYS2_ARG_CONV_EXCL='*' cargo "${build[@]}" --quiet --locked --release --target "$cargo_target" \
    --config "target.$rust_target.rustflags=[${remap_flags%,}]" -p engram-module --bin ck-engram

read_source
[[ "$revision" == "$built_revision" && -z "$dirty" ]] || die "checkout changed during the build (expected clean $built_revision)"

artifact_dir=$target_dir/$rust_target/release
if [[ "$cargo_target" == *.2.28 ]]; then
    bash scripts/check-release-binaries.sh "$artifact_dir/$binary"
fi
python=python3
if [[ "$binary" == *.exe ]]; then
    python=python
    "$python" scripts/check-windows-imports.py "$artifact_dir/$binary"
fi
version=${RELEASE_VERSION:-$(bash scripts/release/crate-version.sh)}
"$python" scripts/release/assets.py check-binary "$artifact_dir/$binary" "$version" "$built_revision" \
    ${binary_checks[@]+"${binary_checks[@]}"}

# macOS ships shasum; Linux and Git Bash can use sha256sum.
printf '\nsha256:\n'
cd "$artifact_dir"
if command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$binary"
else
    sha256sum "$binary"
fi
