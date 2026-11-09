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

case "${1:?expected versions, install or activate}" in
  versions)
    printf 'wasm_bindgen=%s\nbinaryen=%s\n' "$wasm_bindgen_version" "$binaryen_version"
    ;;
  install)
    case "$(uname -s)-$(uname -m)" in
      Linux-x86_64) target=x86_64-linux ;;
      Linux-aarch64) target=aarch64-linux ;;
      *) echo 'Worker build tools require a Linux x86_64 or aarch64 runner' >&2; exit 1 ;;
    esac
    mkdir -p "${2:?expected tool directory}"
    tools="$(cd "$2" && pwd)"
    cargo install wasm-bindgen-cli --version "$wasm_bindgen_version" --locked --root "$tools"
    archive="binaryen-version_${binaryen_version}-${target}.tar.gz"
    # Only a cache miss reaches this download. GitHub release assets return
    # transient 504s during its incidents, so retry long enough to ride one out;
    # once cached, no run downloads again.
    curl --fail --location --silent --show-error \
      --retry 10 --retry-delay 30 --retry-all-errors \
      "https://github.com/WebAssembly/binaryen/releases/download/version_${binaryen_version}/$archive" \
      --output "$tools/binaryen.tar.gz"
    mkdir -p "$tools/binaryen"
    tar -xzf "$tools/binaryen.tar.gz" --strip-components=1 -C "$tools/binaryen"
    rm "$tools/binaryen.tar.gz"
    ;;
  activate)
    tools="$(cd "${2:?expected tool directory}" && pwd)"
    bindgen="$tools/bin/wasm-bindgen"
    opt="$tools/binaryen/bin/wasm-opt"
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
