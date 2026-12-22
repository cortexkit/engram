#!/usr/bin/env bash
# Install the pinned tools that build Linux releases into <tools-dir>/bin.
#
#   scripts/release/install-linux-tools.sh <tools-dir> <rust-target>
#
# Zig and cargo-zigbuild link against glibc 2.28 whatever the build host has.
# When the target's processor differs from the host's, this also installs QEMU
# and a glibc 2.28 root for that processor, because the release checks run the
# finished program. Every download is checked against a SHA-256 pinned here.
set -euo pipefail

tools=${1:?usage: $0 <tools-dir> <rust-target>}
rust_target=${2:?Rust target is required}

die() { printf 'install-linux-tools.sh: %s\n' "$*" >&2; exit 1; }

zig_version=0.15.2
zigbuild_version=0.23.0
host_arch=$(uname -m)
case "$host_arch" in
    x86_64)
        zig_sha256=02aa270f183da276e5b5920b1dac44a63f1a49e55050ebde3aecc9eb82f93239
        zigbuild_sha256=c636e4f72b6f40a40ddf0414c8c6056f78b87eea3be0edf01f08d65fa028a373
        ;;
    aarch64)
        zig_sha256=958ed7d1e00d0ea76590d27666efbf7a932281b3d7ba0c6b01b0ff26498f667f
        zigbuild_sha256=5917d5416884cba0f23c2653016f7f2df2ec04e74eb6b259598fecc066f8c429
        ;;
    *) die "no pinned Zig for a $host_arch host" ;;
esac

mkdir -p "$tools/bin"
tools=$(cd "$tools" && pwd)

fetch() { # <file> <sha256> <url>
    [[ -f "$tools/$1" ]] || curl --fail --silent --show-error --location --retry 3 -o "$tools/$1" "$3"
    printf '%s  %s\n' "$2" "$tools/$1" | sha256sum --check --quiet || { rm -f "$tools/$1"; die "wrong SHA-256 for $1"; }
}

zig="zig-$host_arch-linux-$zig_version"
fetch "$zig.tar.xz" "$zig_sha256" "https://ziglang.org/download/$zig_version/$zig.tar.xz"
tar -xJf "$tools/$zig.tar.xz" -C "$tools"
ln -sf "$tools/$zig/zig" "$tools/bin/zig"

zigbuild="cargo-zigbuild-$host_arch-unknown-linux-gnu"
fetch "$zigbuild.tar.xz" "$zigbuild_sha256" \
    "https://github.com/rust-cross/cargo-zigbuild/releases/download/v$zigbuild_version/$zigbuild.tar.xz"
tar -xJf "$tools/$zigbuild.tar.xz" -C "$tools"
ln -sf "$tools/$zigbuild/cargo-zigbuild" "$tools/bin/cargo-zigbuild"

installed=$(rustup target list --installed)
if ! grep -qx "$rust_target" <<<"$installed"; then
    rustup target add "$rust_target"
fi

runner=()
if [[ "${rust_target%%-*}" != "$host_arch" ]]; then
    [[ "$host_arch:$rust_target" == x86_64:aarch64-unknown-linux-gnu ]] || die "can't run $rust_target programs on $host_arch"
    # Debian's archive snapshots keep these exact files available.
    fetch qemu-user.deb ca6ede739327a20ae5a3498230c8a3a9a072c586e131bc6bcc1201eb1725e336 \
        'https://snapshot.debian.org/archive/debian/20261201T000000Z/pool/main/q/qemu/qemu-user_10.0.13%2Bds-0%2Bdeb13u1_amd64.deb'
    fetch glibc-2.28-arm64.deb 80f98b3c20ef093d9bdd88c150cf3d6467209d4d3b1f61abbe8379de2680a08d \
        https://snapshot.debian.org/archive/debian/20190801T000000Z/pool/main/g/glibc/libc6_2.28-10_arm64.deb
    dpkg-deb -x "$tools/qemu-user.deb" "$tools/qemu"
    dpkg-deb -x "$tools/glibc-2.28-arm64.deb" "$tools/glibc-2.28-arm64"
    runner=("$tools/qemu/usr/bin/qemu-aarch64" -L "$tools/glibc-2.28-arm64")
fi

# assets.py splits RELEASE_RUNNER like a shell does.
printf -v quoted '%q ' ${runner[@]+"${runner[@]}"}
if ((${#runner[@]} == 0)); then quoted=''; fi
printf 'export PATH=%q:"$PATH"\nexport RELEASE_RUNNER=%q\n' "$tools/bin" "$quoted" > "$tools/env.sh"
printf 'Installed Zig %s and cargo-zigbuild %s. Load them with: source <tools-dir>/env.sh\n' "$zig_version" "$zigbuild_version"
