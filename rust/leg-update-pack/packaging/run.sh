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
exec "$DIR/acheck" "$@"
