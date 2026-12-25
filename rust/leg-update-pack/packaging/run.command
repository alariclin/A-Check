#!/bin/bash
# A-Check - macOS double-click (no .app): run bundled binary beside us.
# Rust binary needs no Python.
# Resolve symlink chain (<=40 hops, packaging run.sh semantics) so a
# linked launcher runs the binary beside the real file, not the link.
_SRC="$0"; _HOPS=0
while [ -L "$_SRC" ]; do
    _HOPS=$((_HOPS + 1))
    [ "$_HOPS" -le 40 ] || { echo "run.command: symlink hops exceed 40: $0" >&2; exit 1; }
    _TGT="$(readlink "$_SRC"; printf 'x')" || { echo "run.command: cannot resolve symlink: $_SRC" >&2; exit 1; }
    _TGT="${_TGT%x}"; _TGT="${_TGT%$'\n'}"
    [ -n "$_TGT" ] || { echo "run.command: cannot resolve symlink: $_SRC" >&2; exit 1; }
    case "$_TGT" in
        /*) _SRC="$_TGT" ;;
        *)  _D="$(dirname "$_SRC"; printf 'x')"; _D="${_D%x}"; _D="${_D%$'\n'}"
            _SRC="$_D/$_TGT" ;;
    esac
done
_FINAL_DIR="$(dirname "$_SRC"; printf 'x')"; _FINAL_DIR="${_FINAL_DIR%x}"; _FINAL_DIR="${_FINAL_DIR%$'\n'}"
cd "$_FINAL_DIR" || exit 1
case "${LANG:-}" in
    ""|C|POSIX) export LANG="en_US.UTF-8" ;;
esac
for _bin in acheck-rs acheck; do
    if [ -f "./$_bin" ] && [ -x "./$_bin" ]; then exec "./$_bin" "$@"; fi
done
echo "未找到 acheck-rs/acheck 二进制 / no Rust binary found"
read -r -p "按回车退出 / Press Enter to exit..."
exit 1
