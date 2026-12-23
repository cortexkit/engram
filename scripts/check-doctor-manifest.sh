#!/usr/bin/env bash
# engram-module/doctor-manifest.json lists the log texts and harmless fields
# that `ck doctor --issue` may publish. It is generated from our logging calls.
#
#   check-doctor-manifest.sh           refuse a manifest that doesn't match the code
#   check-doctor-manifest.sh --write   generate it again
#
# Both also refuse a logging call the generator can't read, because its lines
# would silently be missing from every report: a value inside the text, or a
# call inside another macro such as `tokio::select!`.
set -euo pipefail
cd "$(dirname "$0")/.."

mode="${1:---check}"
case "$mode" in
  --check) check=(--check) ;;
  --write) check=() ;;
  *) echo "usage: check-doctor-manifest.sh [--check|--write]" >&2; exit 2 ;;
esac

version=0.3.4
# Does nothing when this version is installed already, for example from the CI cache.
cargo install --quiet --locked "cortexkit-log-manifest@$version"
PATH="${CARGO_INSTALL_ROOT:-${CARGO_HOME:-$HOME/.cargo}}/bin:$PATH"

skipped="$(mktemp)"
trap 'rm -f "$skipped"' EXIT
status=0
cortexkit-log-manifest ${check[@]+"${check[@]}"} \
  --crate engram-core --crate engram-module --crate engram-store \
  --out engram-module/doctor-manifest.json \
  --module-id engram --repository https://github.com/cortexkit/engram \
  --log-glob 'logs/engram.*.log' 2>"$skipped" || status=$?
cat "$skipped" >&2
if [ "$status" -ne 0 ]; then
  echo "doctor manifest: run scripts/check-doctor-manifest.sh --write and commit the result" >&2
  exit "$status"
fi
if [ -s "$skipped" ]; then
  echo "doctor manifest: the generator skipped the logging calls above" >&2
  exit 1
fi
echo "doctor manifest: $(python3 -c 'import json; print(len(json.load(open("engram-module/doctor-manifest.json"))["templates"]))') log texts match the code"
