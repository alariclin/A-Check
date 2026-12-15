#!/bin/bash
# A-Check - Linux/macOS: resolve symlink chain (<=40 hops, baseline
# run.sh semantics) then exec the binary in the real directory.
set -e
case "${LANG:-}" in
    ""|C|POSIX) export LANG="en_US.UTF-8" ;;
esac
SOURCE="$0"
for _ in $(seq 1 40); do
    [ -L "$SOURCE" ] || break
    TARGET="$(readlink "$SOURCE")" || { echo "readlink failed: $SOURCE" >&2; exit 1; }
    case "$TARGET" in
        /*) SOURCE="$TARGET" ;;
        *) SOURCE="$(dirname "$SOURCE")/$TARGET" ;;
    esac
done
DIR="$(cd "$(dirname "$SOURCE")" && pwd)"
# Rust default, Python fallback (same semantics as root run.sh).
for _bin in acheck-rs acheck; do
    if [ -x "$DIR/$_bin" ]; then exec "$DIR/$_bin" "$@"; fi
done
for _py in python3 python; do
    if command -v "$_py" >/dev/null 2>&1 && "$_py" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 8) else 1)' 2>/dev/null; then
        exec "$_py" "$DIR/acheck.py" "$@"
    fi
done
echo "未找到 acheck-rs/acheck 二进制或 Python 3.8+ / no Rust binary or Python 3.8+ found" >&2
exit 1
