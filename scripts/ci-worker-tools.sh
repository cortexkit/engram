#!/usr/bin/env bash
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# Match worker-build 0.8.7's CUR_WASM_OPT_VERSION (src/versions.rs).
binaryen_version=132
wasm_bindgen_version="$(python3 - "$root/Cargo.lock" <<'PY'
import sys
import tomllib

with open(sys.argv[1], "rb") as stream:
    packages = tomllib.load(stream).get("package", [])
versions = {p["version"] for p in packages if p["name"] == "wasm-bindgen"}
if len(versions) != 1:
    sys.exit("expected exactly one wasm-bindgen version in Cargo.lock")
print(versions.pop())
PY
)"

download() {
  # GitHub release assets can return transient 504s. A cache hit skips this entirely.
  curl --fail --location --silent --show-error \
    --retry 10 --retry-delay 30 --retry-all-errors "$1" --output "$2"
}

install_mac_archive() {
  local url=$1 checksum=$2 destination=$3 bundle="$tools/${1##*/}"
  download "$url" "$bundle"
  printf '%s  %s\n' "$checksum" "$bundle" | shasum -a 256 -c
  mkdir -p "$destination"
  tar -xzf "$bundle" --strip-components=1 -C "$destination"
  rm "$bundle"
}

install_mac_tools() {
  local arch=$1 bindgen_target binaryen_target bindgen_sha binaryen_sha
  # GitHub's published SHA-256 digests for the native release archives. A lockfile
  # or Binaryen bump needs matching digests before either new archive is used.
  case "$wasm_bindgen_version:$binaryen_version:$arch" in
    0.2.126:132:arm64)
      bindgen_target=aarch64-apple-darwin
      binaryen_target=arm64-macos
      bindgen_sha=7df536babe345deb68828148dbdc71179118afdab42d83547c7cebfbf1426bd5
      binaryen_sha=98aad827847af7ef990ed7098d885725c8e5b5aae75073403635617ae4e259aa ;;
    0.2.126:132:x86_64)
      bindgen_target=x86_64-apple-darwin
      binaryen_target=x86_64-macos
      bindgen_sha=6014dca993c8bf8a6ec10b6fccfbeabf599842d011f58a4abb7669afef784422
      binaryen_sha=40c3de90bb3766bd0282a895e139a6f50253dba49b4f5bb89e66faca162d832e ;;
    *) echo "no pinned macOS CI tool checksums for wasm-bindgen $wasm_bindgen_version, Binaryen $binaryen_version ($arch)" >&2; exit 1 ;;
  esac
  install_mac_archive "https://github.com/wasm-bindgen/wasm-bindgen/releases/download/$wasm_bindgen_version/wasm-bindgen-$wasm_bindgen_version-$bindgen_target.tar.gz" \
    "$bindgen_sha" "$tools/bin"
  install_mac_archive "https://github.com/WebAssembly/binaryen/releases/download/version_${binaryen_version}/binaryen-version_${binaryen_version}-${binaryen_target}.tar.gz" \
    "$binaryen_sha" "$tools/binaryen"
}

case "${1:?expected versions, install or activate}" in
  versions)
    printf 'wasm_bindgen=%s\nbinaryen=%s\n' "$wasm_bindgen_version" "$binaryen_version"
    ;;
  install)
    mkdir -p "${2:?expected tool directory}"
    tools="$(cd "$2" && pwd)"
    case "$(uname -s)-$(uname -m)" in
      Darwin-arm64) install_mac_tools arm64; exit ;;
      Darwin-x86_64) install_mac_tools x86_64; exit ;;
      Linux-x86_64) target=x86_64-linux ;;
      Linux-aarch64) target=aarch64-linux ;;
      *) echo 'Worker build tools require an x64 or arm64 Linux or macOS runner' >&2; exit 1 ;;
    esac
    cargo install wasm-bindgen-cli --version "$wasm_bindgen_version" --locked --root "$tools"
    archive="binaryen-version_${binaryen_version}-${target}.tar.gz"
    download \
      "https://github.com/WebAssembly/binaryen/releases/download/version_${binaryen_version}/$archive" \
      "$tools/binaryen.tar.gz"
    mkdir -p "$tools/binaryen"
    tar -xzf "$tools/binaryen.tar.gz" --strip-components=1 -C "$tools/binaryen"
    rm "$tools/binaryen.tar.gz"
    ;;
  activate)
    tools="$(cd "${2:?expected tool directory}" && pwd)"
    bindgen="$tools/bin/wasm-bindgen"
    opt="$tools/binaryen/bin/wasm-opt"
    if [[ "$(uname -s)" == Darwin ]]; then
      arch="$(uname -m)"
      for binary in "$bindgen" "$opt"; do
        archs="$(lipo -archs "$binary")"
        [[ "$archs" == "$arch" ]] || {
          echo "${binary##*/} is '$archs'; expected only $arch" >&2; exit 1;
        }
      done
    fi
    bindgen_output="$("$bindgen" --version)"
    [[ "$bindgen_output" == "wasm-bindgen $wasm_bindgen_version" ]] || {
      echo 'cached wasm-bindgen does not match Cargo.lock' >&2; exit 1;
    }
    opt_output="$("$opt" --version)"
    case "$opt_output" in
      "wasm-opt version $binaryen_version" | "wasm-opt version $binaryen_version "*) ;;
      *) echo 'cached wasm-opt does not match the Binaryen pin' >&2; exit 1 ;;
    esac
    # worker-build checks these overrides before its private cache or release downloads;
    # PATH alone is not sufficient. engram-worker-harness and Wrangler inherit them.
    printf 'WASM_BINDGEN_BIN=%s\nWASM_OPT_BIN=%s\n' "$bindgen" "$opt" >> "${GITHUB_ENV:?}"
    printf '%s\n%s\n' "$tools/bin" "$tools/binaryen/bin" >> "${GITHUB_PATH:?}"
    printf 'Worker build overrides (no tool downloads):\nWASM_BINDGEN_BIN=%s (%s)\nWASM_OPT_BIN=%s (%s)\n' \
      "$bindgen" "$wasm_bindgen_version" "$opt" "$binaryen_version"
    ;;
  *) echo 'expected versions, install or activate' >&2; exit 1 ;;
esac
