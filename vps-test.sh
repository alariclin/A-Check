#!/bin/bash
# A-Check VPS 测试 (Rust 二进制) - 跑完自动清理
# 用法: bash vps-test.sh [./acheck-rs]
#   无参数: 按架构从 GitHub Releases 下载最新 linux 包后测试
#   VPS_TEST_LOCAL_ONLY=1: 只跑本地确定性冒烟, 不联网查 IP
set -u
WORK="$(mktemp -d)" || exit 1
trap 'rm -rf "$WORK"' EXIT
BIN="${1:-}"
if [ -n "$BIN" ]; then
    case "$BIN" in /*) ;; *) BIN="$PWD/$BIN" ;; esac
    [ -x "$BIN" ] || { echo "FAIL: 二进制不可执行: $BIN"; exit 1; }
    cp "$BIN" "$WORK/acheck-rs"
else
    case "$(uname -m)" in
        x86_64|amd64) _asset="linux-x64" ;;
        aarch64|arm64) _asset="linux-arm64" ;;
        *) echo "FAIL: 不支持的架构 $(uname -m)"; exit 1 ;;
    esac
    _tag="$(curl -fsSL --connect-timeout 10 --max-time 30 https://api.github.com/repos/alariclin/A-Check/releases/latest | sed -n 's/.*"tag_name": *"\([^"]*\)".*/\1/p' | head -1)"
    [ -n "$_tag" ] || { echo "FAIL: 无法获取最新 Release 版本"; exit 2; }
    # M30: _tag is interpolated into download URLs and file names;
    # a malformed/compromised API response must not smuggle path
    # or URL metacharacters into them.
    case "$_tag" in
        v[0-9]*.[0-9]*.[0-9]*) ;;
        *) echo "FAIL: Release tag 格式异常: $_tag"; exit 2 ;;
    esac
    case "$_tag" in
        *[!0-9A-Za-z.-]*) echo "FAIL: Release tag 含非法字符: $_tag"; exit 2 ;;
    esac
    curl -fSL --connect-timeout 10 --max-time 120 -o "$WORK/acheck.zip" \
        "https://github.com/alariclin/A-Check/releases/download/${_tag}/A-Check-${_tag}-${_asset}.zip" \
        || { echo "FAIL: 下载失败（网络/发布问题）"; exit 2; }
    # M3: verify against the same Release's SHA256SUMS.txt
    # before executing anything from the zip.
    curl -fsSL --connect-timeout 10 --max-time 30 -o "$WORK/SHA256SUMS.txt" \
        "https://github.com/alariclin/A-Check/releases/download/${_tag}/SHA256SUMS.txt" \
        || { echo "FAIL: SHA256SUMS 下载失败"; exit 2; }
    _want="$(awk -v f="A-Check-${_tag}-${_asset}.zip" '$2==f{print $1}' "$WORK/SHA256SUMS.txt")"
    [ -n "$_want" ] || { echo "FAIL: SHA256SUMS 无该资产条目"; exit 1; }
    if command -v sha256sum >/dev/null 2>&1; then _got="$(sha256sum "$WORK/acheck.zip" | awk '{print $1}')";
    else _got="$(shasum -a 256 "$WORK/acheck.zip" | awk '{print $1}')"; fi
    [ "$_got" = "$_want" ] || { echo "FAIL: sha256 不匹配"; exit 1; }
    echo "PASS sha256 校验"
    (cd "$WORK" && unzip -q -o acheck.zip) || { echo "FAIL: 解压失败（需 unzip）"; exit 1; }
    cp "$WORK/acheck-${_asset}/acheck-rs" "$WORK/acheck-rs" || { echo "FAIL: 包内无 acheck-rs"; exit 1; }
fi
chmod +x "$WORK/acheck-rs"
cd "$WORK" || exit 1
export NO_COLOR=1 ACHECK_NO_GEO_UPDATE=1
timeout 30 ./acheck-rs --help >/dev/null </dev/null || { echo "FAIL: --help"; exit 1; }
timeout 30 ./acheck-rs --en --help >/dev/null </dev/null || { echo "FAIL: --en --help"; exit 1; }
timeout 30 ./acheck-rs --explain >/dev/null </dev/null || { echo "FAIL: --explain"; exit 1; }
timeout 30 ./acheck-rs --json --nonexistent >/dev/null 2>&1; [ $? -eq 2 ] || { echo "FAIL: 未知参数应 rc=2"; exit 1; }
echo "PASS 本地冒烟"
if [ "${VPS_TEST_LOCAL_ONLY:-}" = "1" ]; then exit 0; fi
timeout 90 ./acheck-rs 8.8.8.8 --json > result.json </dev/null || { echo "FAIL: 被动查询失败"; exit 2; }
grep -qF '"schema_version"' result.json || { echo "FAIL: JSON 无 schema_version"; exit 1; }
echo "PASS 被动查询 8.8.8.8"
timeout 120 ./acheck-rs 2606:4700:4700::1111 --json > result6.json </dev/null || { echo "FAIL: IPv6 被动查询失败"; exit 2; }
grep -qF '"schema_version"' result6.json || { echo "FAIL: IPv6 JSON 无 schema_version"; exit 1; }
echo "PASS IPv6 被动查询"
echo "ALL PASS"
