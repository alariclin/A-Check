#!/bin/bash
# A-Check - macOS double-click (no .app): run bundled binary beside us.
# Baseline run.command found Python >=3.8; Rust binary needs none.
cd "$(dirname "$0")" || exit 1
case "${LANG:-}" in
    ""|C|POSIX) export LANG="en_US.UTF-8" ;;
esac
if [ ! -x ./acheck ]; then
    echo "未找到 acheck 二进制 / acheck binary not found next to run.command"
    read -r -p "按回车退出 / Press Enter to exit..."
    exit 1
fi
exec ./acheck "$@"
