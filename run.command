#!/bin/bash
# A-Check - macOS 双击运行
# 首次运行如被 Gatekeeper 拦截：右键 → 打开 → 仍要打开

# audit3 P-14: resolve symlinks like run.sh -- via a link, dirname
# points at the link's directory and would run the wrong acheck.py.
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
cd "$(dirname "$_SRC")" || exit 1

# N-35(d)：LANG 未设/C/POSIX 时兜底 UTF-8 locale（Finder 启动环境常无
# LANG，终端编码与 acheck 语言判定都受益）；用户已有 locale 不动。
case "${LANG:-}" in
    ""|C|POSIX) export LANG="en_US.UTF-8" ;;
esac

# Rust default: bundled acheck-rs needs no Python (fallback below).
if [ -x "$PWD/acheck-rs" ]; then exec "$PWD/acheck-rs" "$@"; fi

# 候选解释器（按序，与 A-Check.app 启动器同款）：Homebrew (Apple Silicon)、
# Homebrew (Intel)、python.org 框架版，最后取 PATH 中的 python3。
# 只认 >= 3.8 的解释器。注意：/usr/bin/python3 在未装 CLT 时是 xcrun 桩，
# 调用会弹安装提示；须先用 xcode-select -p 确认 CLT 已装，才可取用该路径。
_py_ok() {  # $1=解释器路径：存在、可执行且版本 >= 3.8 即真
    [ -x "$1" ] || return 1
    "$1" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 8) else 1)' 2>/dev/null
}

PY=""
_FOUND_ANY=""
for _cand in /opt/homebrew/bin/python3 /usr/local/bin/python3 \
    /Library/Frameworks/Python.framework/Versions/Current/bin/python3; do
    if [ -x "$_cand" ]; then
        _FOUND_ANY=1
        if _py_ok "$_cand"; then
            PY="$_cand"
            break
        fi
    fi
done
if [ -z "$PY" ]; then
    _pv="$(command -v python3 || true)"
    if [ -n "$_pv" ]; then
        if [ "$_pv" = "/usr/bin/python3" ]; then
            # xcrun 桩：先确认 CLT 已装，否则调用会弹安装提示。
            # N-17：桩本身不是已装的 Python，不得提前置 _FOUND_ANY，
            # 否则全新 Mac 误弹「需要 Python 3.8+」而非「需要 Python 3」；
            # CLT 已装时它才是真解释器，版本不达标才算 _FOUND_ANY。
            if xcode-select -p >/dev/null 2>&1; then
                _FOUND_ANY=1
                if _py_ok "$_pv"; then
                    PY="$_pv"
                fi
            fi
        else
            _FOUND_ANY=1
            if _py_ok "$_pv"; then
                PY="$_pv"
            fi
        fi
    fi
fi
if [ -z "$PY" ]; then
    echo "未找到 Python 3.8+，请先安装 / Python 3.8+ not found, please install it first"
    echo "下载 / Download: https://www.python.org/downloads/"
    read -r -p "按回车退出 / Press Enter to exit..."
    exit 1
fi

exec "$PY" "$PWD/acheck.py" "$@"
