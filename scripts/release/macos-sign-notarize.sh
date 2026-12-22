#!/usr/bin/env bash
# Sign and package the macOS archive. Sign before packaging; the release
# workflow checksums only the final ZIPs.
#
#   macos-sign-notarize.sh <source-dir> <asset-dir> <darwin-target> <notices-file>
#   macos-sign-notarize.sh --ad-hoc <source-dir> <asset-dir> <darwin-target> <notices-file>
#
# Without --ad-hoc this needs the Developer ID certificate and the App Store
# Connect key, and fails if either is missing. --ad-hoc makes a test archive on
# a computer without the certificate. It is never chosen automatically, and it
# is refused on GitHub, where every archive must be signed and notarized.
set -euo pipefail

ad_hoc=false
if [[ "${1:-}" == --ad-hoc ]]; then
    ad_hoc=true
    shift
fi
source_dir="${1:?usage: $0 [--ad-hoc] <source-dir> <asset-dir> <darwin-target> <notices-file>}"
asset_dir="${2:?asset directory is required}"
target="${3:?darwin target is required}"
notices="${4:?third-party notices file is required}"
case "$target" in
    darwin-arm64) ;;
    *) echo "not a darwin target: $target" >&2; exit 1 ;;
esac

binary=ck-engram
assets="$(dirname "$0")/assets.py"

# The module holds the account's backup keys in memory. The hardened runtime
# keeps other programs of the same user from attaching a debugger to read them,
# so both kinds of signature turn it on.
if [[ "$ad_hoc" == true ]]; then
    if [[ "${GITHUB_ACTIONS:-}" == true ]]; then
        echo "--ad-hoc is refused on GitHub: a release must be signed and notarized" >&2
        exit 1
    fi
    codesign --force --sign - --identifier "$binary" --options runtime "$source_dir/$binary"
    codesign --verify --strict --verbose=2 "$source_dir/$binary"
    python3 "$assets" pack "$source_dir" "$asset_dir" "$target" --notices "$notices"
    echo "AD HOC SIGNED: $binary-$target.zip has no Developer ID signature and is not notarized. Use it for testing only."
    exit 0
fi

: "${APP_STORE_CONNECT_API_KEY_PATH:?App Store Connect API key path is required}"
: "${APP_STORE_CONNECT_API_KEY_ID:?App Store Connect API key ID is required}"
: "${APP_STORE_CONNECT_API_ISSUER_ID:?App Store Connect API issuer ID is required}"
[[ -r "$APP_STORE_CONNECT_API_KEY_PATH" ]] || { echo "App Store Connect API key is not readable" >&2; exit 1; }

# Apple Development can sign the file but cannot notarize it. Fail before
# signing if there isn't exactly one valid Developer ID Application identity.
identities=$(security find-identity -v -p codesigning)
identity=$(printf '%s\n' "$identities" | awk -F'"' '$2 ~ /^Developer ID Application:/ { print $2 }')
if [[ -z "$identity" || "$identity" == *$'\n'* ]]; then
    echo "release requires exactly one valid Developer ID Application signing identity" >&2
    exit 1
fi

codesign --force --options runtime --identifier "$binary" --timestamp --sign "$identity" "$source_dir/$binary"
codesign --verify --strict --verbose=2 "$source_dir/$binary"
python3 "$assets" pack "$source_dir" "$asset_dir" "$target" --notices "$notices"
archive="$asset_dir/$binary-$target.zip"
result=$(xcrun notarytool submit "$archive" \
    --key "$APP_STORE_CONNECT_API_KEY_PATH" \
    --key-id "$APP_STORE_CONNECT_API_KEY_ID" \
    --issuer "$APP_STORE_CONNECT_API_ISSUER_ID" \
    --output-format json --wait)
printf '%s\n' "$result"
if [[ $(printf '%s\n' "$result" | python3 -c 'import json, sys; print(json.load(sys.stdin)["status"])') != Accepted ]]; then
    echo "notarization was not accepted for $archive" >&2
    exit 1
fi
# ZIPs cannot reliably carry stapled tickets. With notarization accepted,
# Gatekeeper can still look up the ticket online.
if ! xcrun stapler staple "$archive"; then
    echo "::warning title=staple-pending::$archive is notarized but not stapled"
fi
