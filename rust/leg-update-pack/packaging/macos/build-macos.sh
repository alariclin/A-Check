#!/bin/bash
# Build A-Check.app (universal arm64+x86_64), optionally sign+notarize.
# Usage:
#   VERSION=4.17.10 BIN_ARM64=... BIN_X86_64=... ./build-macos.sh
#   SIGN=1 SIGN_IDENTITY="Developer ID Application: ..." \
#     NOTARY_PROFILE=<notarytool keychain profile> ./build-macos.sh
# Without BIN_* it cargo-builds both darwin targets from $CRATE_DIR
# (default: the rust/ workspace root three levels up from this
# script; binary name $BIN_NAME=acheck-rs).
# SIGN=1 is fail-closed: missing identity/profile aborts before any
# signing. This script never creates credentials or keychains.
# MACOSX_DEPLOYMENT_TARGET=10.15 matches Info.plist LSMinimumSystemVersion.
set -euo pipefail
# Sweep-A A5: relative BIN_*/ICON/OUT/CRATE_DIR are relative to the
# caller's cwd (release-draft.yml passes target/... from rust/),
# not to this script's directory. Absolutize before cd.
for _v in BIN_ARM64 BIN_X86_64 ICON OUT CRATE_DIR; do
    eval "_val=\${$_v:-}"
    case "$_val" in
        ""|/*) ;;
        *) printf -v "$_v" '%s/%s' "$PWD" "$_val" ;;
    esac
done
cd "$(dirname "$0")"
VERSION="${VERSION:?set VERSION=x.y.z}"
case "$VERSION" in
  *[!0-9.]*|.*|*.|*..*) echo "bad VERSION: $VERSION (want x.y.z)" >&2; exit 1 ;;
esac
[ "$(printf %s "$VERSION" | tr -cd . | wc -c)" = 2 ] || { echo "bad VERSION: $VERSION (want x.y.z)" >&2; exit 1; }
OUT="${OUT:-$PWD/dist}"
APP="$OUT/A-Check.app"
export MACOSX_DEPLOYMENT_TARGET="${MACOSX_DEPLOYMENT_TARGET:-10.15}"

# Exactly one BIN_* set used to fall into the build-both branch and
# silently discard the caller's provided slice.
if { [ -z "${BIN_ARM64:-}" ] && [ -n "${BIN_X86_64:-}" ]; } || \
   { [ -n "${BIN_ARM64:-}" ] && [ -z "${BIN_X86_64:-}" ]; }; then
    echo "provide both BIN_ARM64 and BIN_X86_64, or neither" >&2
    exit 1
fi
if [ -z "${BIN_ARM64:-}" ] || [ -z "${BIN_X86_64:-}" ]; then
    CRATE_DIR="${CRATE_DIR:-$PWD/../../..}"
    BIN_NAME="${BIN_NAME:-acheck-rs}"
    for t in aarch64-apple-darwin x86_64-apple-darwin; do
        (cd "$CRATE_DIR" && cargo build --release --locked -p acheck-rs --target "$t")
    done
    BIN_ARM64="$CRATE_DIR/target/aarch64-apple-darwin/release/$BIN_NAME"
    BIN_X86_64="$CRATE_DIR/target/x86_64-apple-darwin/release/$BIN_NAME"
fi
for b in "$BIN_ARM64" "$BIN_X86_64"; do
    [ -f "$b" ] || { echo "missing binary: $b" >&2; exit 1; }
done
# Identity gate: the host-arch slice must run and report $VERSION,
# so a stale/wrong binary cannot ship under a fresh version label.
case "$(uname -m)" in
  arm64) HOST_BIN="$BIN_ARM64" ;;
  x86_64) HOST_BIN="$BIN_X86_64" ;;
  *) HOST_BIN="" ;;
esac
if [ -n "$HOST_BIN" ]; then
    BIN_VER="$("$HOST_BIN" --version 2>/dev/null || true)"
    # Exact-token match (L5): substring let 14.17.100 impersonate 4.17.10.
    case " $BIN_VER " in
      *" $VERSION "*|*" v$VERSION "*) ;;
      *) echo "binary version mismatch: '$BIN_VER' is not $VERSION" >&2; exit 1 ;;
    esac
fi

rm -rf "$APP"
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources"
sed "s/__VERSION__/$VERSION/g" Info.plist > "$APP/Contents/Info.plist"
install -m 0755 A-Check-launcher.sh "$APP/Contents/MacOS/A-Check"
if command -v lipo >/dev/null 2>&1; then
    lipo -create "$BIN_ARM64" "$BIN_X86_64" -output "$APP/Contents/MacOS/acheck-bin"
    LIPO_INFO="$(lipo -info "$APP/Contents/MacOS/acheck-bin")"
    echo "$LIPO_INFO"
    # A8: match whole arch words from the arch list only — a
    # substring match over the full line (which contains the file
    # path) false-positives when OUT's path contains x86_64/arm64.
    LIPO_ARCHS="$(lipo -archs "$APP/Contents/MacOS/acheck-bin" 2>/dev/null || true)"
    if [ -z "$LIPO_ARCHS" ]; then
        case "$LIPO_INFO" in
            *" are: "*) LIPO_ARCHS="${LIPO_INFO##* are: }" ;;
            *"is architecture: "*) LIPO_ARCHS="${LIPO_INFO##*is architecture: }" ;;
        esac
    fi
    case " $LIPO_ARCHS " in *" arm64 "*) ;; *) echo "universal binary lacks arm64 slice" >&2; exit 1 ;; esac
    case " $LIPO_ARCHS " in *" x86_64 "*) ;; *) echo "universal binary lacks x86_64 slice" >&2; exit 1 ;; esac
else
    echo "lipo not found (not macOS): cannot make universal binary" >&2
    exit 1
fi
chmod 0755 "$APP/Contents/MacOS/acheck-bin"
if [ -f "${ICON:-}" ]; then
    install -m 0644 "$ICON" "$APP/Contents/Resources/A-Check.icns"
elif [ "${SIGN:-0}" = "1" ]; then
    echo "SIGN=1 requires ICON (release bundle must carry .icns)" >&2; exit 1
else
    echo "note: no ICON given; bundle has no .icns (release must set ICON)" >&2
fi

if [ "${SIGN:-0}" = "1" ]; then
    : "${SIGN_IDENTITY:?SIGN=1 requires SIGN_IDENTITY (Developer ID Application)}"
    : "${NOTARY_PROFILE:?SIGN=1 requires NOTARY_PROFILE (notarytool keychain profile)}"
    # Sign inside-out: nested binary first, then the bundle. Hardened
    # runtime + timestamp are notarization requirements.
    codesign --force --options runtime --timestamp \
        --entitlements entitlements.plist \
        --sign "$SIGN_IDENTITY" "$APP/Contents/MacOS/acheck-bin"
    codesign --force --options runtime --timestamp \
        --entitlements entitlements.plist \
        --sign "$SIGN_IDENTITY" "$APP"
    codesign --verify --deep --strict --verbose=2 "$APP"
    # A8: never let an archive tool update a stale/partial zip.
    rm -f "$OUT/A-Check-$VERSION-macos.zip"
    ditto -c -k --keepParent "$APP" "$OUT/A-Check-$VERSION-macos.zip"
    xcrun notarytool submit "$OUT/A-Check-$VERSION-macos.zip" \
        --keychain-profile "$NOTARY_PROFILE" --wait
    xcrun stapler staple "$APP"
    spctl --assess --type execute --verbose=2 "$APP"
    # Re-zip after stapling so the shipped archive carries the ticket.
    rm -f "$OUT/A-Check-$VERSION-macos.zip"
    ditto -c -k --keepParent "$APP" "$OUT/A-Check-$VERSION-macos.zip"
else
    echo "SIGN=0: unsigned local bundle (Gatekeeper will block on other Macs)"
    # A8: remove any stale/partial zip first; if ditto fails
    # midway, remove its partial output before the zip fallback
    # (zip -qr would otherwise keep the partial entries).
    rm -f "$OUT/A-Check-$VERSION-macos-unsigned.zip"
    ditto -c -k --keepParent "$APP" "$OUT/A-Check-$VERSION-macos-unsigned.zip" 2>/dev/null || {
        rm -f "$OUT/A-Check-$VERSION-macos-unsigned.zip"
        (cd "$OUT" && zip -qr "A-Check-$VERSION-macos-unsigned.zip" "A-Check.app")
    }
fi
echo "built: $APP (version $VERSION, deployment target $MACOSX_DEPLOYMENT_TARGET)"
