#!/bin/bash
# A-Check - macOS double-click (no .app): run bundled binary beside us.
# Baseline run.command found Python >=3.8; Rust binary needs none.
# Resolve symlink chain (<=40 hops, packaging run.sh semantics) so a
# linked launcher runs the binary beside the real file, not the link.
_SRC="$0"; _HOPS=0
while [ -L "$_SRC" ]; do
    _HOPS=$((_HOPS + 1))
    [ "$_HOPS" -le 40 ] || { echo "run.command: symlink hops exceed 40: $0" >&2; exit 1; }
    _TGT="$(readlink "$_SRC")" || { echo "run.command: cannot resolve symlink: $_SRC" >&2; exit 1; }
    case "$_TGT" in
        /*) _SRC="$_TGT" ;;
        *)  _SRC="$(dirname "$_SRC")/$_TGT" ;;
    esac
done
cd "$(dirname "$_SRC")" || exit 1
case "${LANG:-}" in
    ""|C|POSIX) export LANG="en_US.UTF-8" ;;
esac
for _bin in acheck-rs acheck; do
    if [ -x "./$_bin" ]; then exec "./$_bin" "$@"; fi
done
for _py in /opt/homebrew/bin/python3 /usr/local/bin/python3 python3; do
    if [ -x "$(command -v "$_py" 2>/dev/null || echo "$_py")" ] && "$_py" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 8) else 1)' 2>/dev/null; then
        exec "$_py" ./acheck.py "$@"
    fi
done
echo "未找到 acheck-rs/acheck 二进制或 Python 3.8+ / no Rust binary or Python 3.8+ found"
read -r -p "按回车退出 / Press Enter to exit..."
exit 1
