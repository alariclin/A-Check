#!/bin/bash
# Assemble the Linux bundle (H1: macOS/Windows had bundle scripts,
# Linux had none, so packaging/run.sh's expected ./acheck binary was
# assembled by nobody). Usage:
#   VERSION=4.17.10 BIN=path/to/acheck-rs ARCH=x86_64 ./build-linux.sh
# Produces $OUT/acheck-$VERSION-linux-$ARCH.tar.gz (+ .sha256) with
# a top-level acheck-$VERSION-linux-$ARCH/ containing acheck + run.sh.
set -euo pipefail
# Sweep-A A5: relative BIN/OUT are relative to the caller's cwd,
# not to this script's directory. Absolutize before cd.
for _v in BIN OUT; do
    eval "_val=\${$_v:-}"
    case "$_val" in
        ""|/*) ;;
        *) printf -v "$_v" '%s/%s' "$PWD" "$_val" ;;
    esac
done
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
# ARCH only named the archive; nothing checked the binary actually
# is that architecture (ARCH=aarch64 + x86_64 BIN shipped mislabeled,
# and SKIP_VERSION_CHECK removed even the runnability hint). Parse
# the ELF header directly (no readelf dependency).
python3 - "$BIN" "$ARCH" <<'PYEOF'
import struct, sys
path, arch = sys.argv[1], sys.argv[2]
want = {"x86_64": 62, "amd64": 62, "aarch64": 183, "arm64": 183,
        "armv7": 40, "arm": 40, "i386": 3, "i686": 3,
        "riscv64": 243, "ppc64le": 21, "s390x": 22,
        "loongarch64": 258}.get(arch)
if want is None:
    print(f"unknown ARCH {arch!r}: add its ELF e_machine to build-linux.sh",
          file=sys.stderr); sys.exit(1)
with open(path, "rb") as f:
    head = f.read(20)
if len(head) < 20 or head[:4] != b"\x7fELF":
    print(f"BIN is not an ELF binary: {path}", file=sys.stderr); sys.exit(1)
endian = "<" if head[5] == 1 else ">"
machine = struct.unpack(endian + "H", head[18:20])[0]
if machine != want:
    print(f"ELF e_machine {machine} does not match ARCH={arch} (want {want})",
          file=sys.stderr); sys.exit(1)
PYEOF
# Identity gate (same as build-macos.sh, exact-token match so a binary
# reporting 14.17.100 cannot impersonate 4.17.10 -- L5): the binary must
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
