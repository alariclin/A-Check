#!/bin/bash
# A-Check - macOS 双击运行
# 首次运行如被 Gatekeeper 拦截：右键 → 打开 → 仍要打开

# audit3 P-14: resolve symlinks like run.sh -- via a link, dirname
# points at the link's directory and would run the wrong binary.
_SRC="$0"
_HOPS=0
while [ -L "$_SRC" ]; do
    _HOPS=$((_HOPS + 1))
    if [ "$_HOPS" -gt 40 ]; then
        echo "run.command: 符号链接跳数超过 40，疑似环路 / symlink hops exceed 40: $0" >&2
        exit 1
    fi
    _DIR="$(dirname "$_SRC"; printf 'x')"; _DIR="${_DIR%x}"; _DIR="${_DIR%$'\n'}"
    _TGT="$(readlink "$_SRC"; printf 'x')"; _TGT="${_TGT%x}"; _TGT="${_TGT%$'\n'}"
    if [ -z "$_TGT" ]; then
        echo "run.command: 无法解析符号链接 / cannot resolve symlink: $_SRC" >&2
        exit 1
    fi
    case "$_TGT" in
        /*) _SRC="$_TGT" ;;
        *)  _SRC="$_DIR/$_TGT" ;;
    esac
done
_FINAL_DIR="$(dirname "$_SRC"; printf 'x')"; _FINAL_DIR="${_FINAL_DIR%x}"; _FINAL_DIR="${_FINAL_DIR%$'\n'}"
cd "$_FINAL_DIR" || exit 1

# N-35(d)：LANG 未设/C/POSIX 时兜底 UTF-8 locale（Finder 启动环境常无
# LANG，终端编码与 acheck 语言判定都受益）；用户已有 locale 不动。
case "${LANG:-}" in
    ""|C|POSIX) export LANG="en_US.UTF-8" ;;
esac

# Rust only (v4.17.10): bundled acheck-rs binary, no Python needed.
if [ -f "$PWD/acheck-rs" ] && [ -x "$PWD/acheck-rs" ]; then exec "$PWD/acheck-rs" "$@"; fi
echo "未找到 acheck-rs 二进制，请从 Releases 下载 macOS 包 / acheck-rs binary not found, download the macOS package: https://github.com/alariclin/A-Check/releases"
read -r -p "按回车退出 / Press Enter to exit..."
exit 1
