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
    TARGET="$(readlink "$SOURCE"; printf 'x')" || { echo "readlink failed: $SOURCE" >&2; exit 1; }
    TARGET="${TARGET%x}"; TARGET="${TARGET%$'\n'}"
    [ -n "$TARGET" ] || { echo "readlink failed: $SOURCE" >&2; exit 1; }
    case "$TARGET" in
        /*) SOURCE="$TARGET" ;;
        *) _D="$(dirname "$SOURCE"; printf 'x')"; _D="${_D%x}"; _D="${_D%$'\n'}"
           SOURCE="$_D/$TARGET" ;;
    esac
done
[ ! -L "$SOURCE" ] || { echo "run.sh: symlink hops exceed 40: $0" >&2; exit 1; }
_D="$(dirname "$SOURCE"; printf 'x')"; _D="${_D%x}"; _D="${_D%$'\n'}"
DIR="$(cd "$_D" && { pwd; printf 'x'; })" || exit 1
DIR="${DIR%x}"; DIR="${DIR%$'\n'}"
# Rust only: bundled binary, no Python fallback.
for _bin in acheck-rs acheck; do
    if [ -f "$DIR/$_bin" ] && [ -x "$DIR/$_bin" ]; then exec "$DIR/$_bin" "$@"; fi
done
echo "未找到 acheck-rs/acheck 二进制 / no Rust binary found" >&2
exit 1
