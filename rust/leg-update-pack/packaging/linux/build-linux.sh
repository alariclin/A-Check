#!/bin/bash
# Assemble the Linux bundle (H1: macOS/Windows had bundle scripts,
# Linux had none, so packaging/run.sh's expected ./acheck binary was
# assembled by nobody). Usage:
#   VERSION=4.17.1 BIN=path/to/acheck-rs ARCH=x86_64 ./build-linux.sh
# Produces $OUT/acheck-$VERSION-linux-$ARCH.tar.gz (+ .sha256) with
# a top-level acheck-$VERSION-linux-$ARCH/ containing acheck + run.sh.
set -euo pipefail
cd "$(dirname "$0")"
VERSION="${VERSION:?set VERSION=x.y.z}"
BIN="${BIN:?set BIN=path/to/acheck-rs}"
ARCH="${ARCH:-x86_64}"
case "$VERSION" in
  *[!0-9.]*|.*|*.|*..*) echo "bad VERSION: $VERSION (want x.y.z)" >&2; exit 1 ;;
esac
[ "$(printf %s "$VERSION" | tr -cd . | wc -c)" = 2 ] || { echo "bad VERSION: $VERSION (want x.y.z)" >&2; exit 1; }
case "$ARCH" in
  *[!A-Za-z0-9_-]*|"") echo "bad ARCH: $ARCH" >&2; exit 1 ;;
esac
[ -f "$BIN" ] || { echo "missing binary: $BIN" >&2; exit 1; }
# Identity gate (same as build-macos.sh, exact-token match so a binary
# reporting 14.17.10 cannot impersonate 4.17.1 -- L5): the binary must
# run on this host and report $VERSION. Cross-arch bundles set
# SKIP_VERSION_CHECK=1 explicitly (CI smokes the native arch instead).
if [ "${SKIP_VERSION_CHECK:-0}" != "1" ]; then
    BIN_VER="$("$BIN" --version 2>/dev/null || true)"
    case " $BIN_VER " in
      *" $VERSION "*|*" v$VERSION "*) ;;
      *) echo "binary version mismatch: '$BIN_VER' is not $VERSION" >&2; exit 1 ;;
    esac
fi
OUT="${OUT:-$PWD/dist}"
NAME="acheck-$VERSION-linux-$ARCH"
STAGE="$OUT/$NAME"
rm -rf "$STAGE"
mkdir -p "$STAGE"
install -m 0755 "$BIN" "$STAGE/acheck"
install -m 0755 ../run.sh "$STAGE/run.sh"
# LICENSE lives at the repo root, four levels up from packaging/linux.
if [ -f ../../../../LICENSE ]; then
    install -m 0644 ../../../../LICENSE "$STAGE/LICENSE"
fi
mkdir -p "$OUT"
tar -czf "$OUT/$NAME.tar.gz" -C "$OUT" "$NAME"
rm -rf "$STAGE"
if command -v sha256sum >/dev/null 2>&1; then
    (cd "$OUT" && sha256sum "$NAME.tar.gz" > "$NAME.tar.gz.sha256")
else
    (cd "$OUT" && shasum -a 256 "$NAME.tar.gz" > "$NAME.tar.gz.sha256")
fi
echo "built: $OUT/$NAME.tar.gz (version $VERSION, arch $ARCH)"
