#!/bin/bash
# A-Check VPS 测试 - 跑完自动清理
set -e
set -o pipefail
# 断言不受调用方 PYTHONOPTIMIZE 继承剥离（-O 会剥离 assert，致断言段恒绿）
unset PYTHONOPTIMIZE
if python3 -c "assert False" 2>/dev/null; then
    echo "FAIL: Python 断言被优化剥离，测试无效"
    exit 1
fi
# N-30: resolve paths before cd (relative SRC/$0 vs caller cwd).
case "$0" in
    */*) _SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)" ;;
    # v4150F: bare name -- bash opened ./$0 first when it exists in
    # the cwd; only fall back to PATH when there is no local copy,
    # else a PATH namesake's acheck.py gets tested instead.
    *) if [ -f "./$0" ]; then
           _SCRIPT_DIR="$PWD"
       else
           _SCRIPT_DIR="$(cd "$(dirname "$(command -v "$0")")" && pwd)"
       fi ;;
esac
SRC="${1:-}"
case "$SRC" in
    ""|/*) ;;
    *) SRC="$PWD/$SRC" ;;
esac
# N-30: LOCAL_ONLY strict =1; normalize env for inner Python ("0" is truthy there).
if [ "${VPS_TEST_LOCAL_ONLY:-}" = "1" ]; then
    _LOCAL_ONLY=1
    VPS_TEST_LOCAL_ONLY=1
    export VPS_TEST_LOCAL_ONLY
else
    _LOCAL_ONLY=0
    unset VPS_TEST_LOCAL_ONLY
fi
# N-30: timeout fallback timeout -> gtimeout -> direct (stock macOS).
_run_timeout() {
    _t="$1"; shift
    if command -v timeout >/dev/null 2>&1; then
        timeout "$_t" "$@"
    elif command -v gtimeout >/dev/null 2>&1; then
        gtimeout "$_t" "$@"
    else
        # v4150F: no GNU timeout (stock macOS) -- enforce the limit
        # via the Python stdlib instead of running unbounded;
        # timeout exits 124 like GNU timeout.
        python3 -c '
import os, signal, subprocess, sys
t = float(sys.argv[1]); cmd = sys.argv[2:]
p = subprocess.Popen(cmd, start_new_session=True)
try:
    sys.exit(p.wait(timeout=t))
except subprocess.TimeoutExpired:
    try:
        os.killpg(p.pid, signal.SIGTERM)
    except OSError:
        pass
    try:
        p.wait(timeout=5)
    except subprocess.TimeoutExpired:
        try:
            os.killpg(p.pid, signal.SIGKILL)
        except OSError:
            pass
        p.wait()
    sys.exit(124)
' "$_t" "$@"
    fi
}
TDIR=$(mktemp -d /tmp/ipcheck-test-XXXXXX)
trap 'rm -rf "$TDIR"; echo "[清理] 临时文件已删除"' EXIT
cd "$TDIR"
echo "=== [1/10] [联网] 下载发布代码 ==="
if [ -n "$SRC" ]; then
    # 显式传入本地脚本：直接复制，不联网
    [ -f "$SRC" ] || { echo "FAIL: [本地] 本地脚本不存在: $SRC"; exit 1; }
    cp "$SRC" acheck.py || { echo "FAIL: [本地] 复制本地脚本失败"; exit 1; }
    echo "本地脚本 OK: $SRC"
elif [ "$_LOCAL_ONLY" = "1" ]; then
    # 本地回归模式：复制脚本所在仓库的 acheck.py，不联网
    _LOCAL="$_SCRIPT_DIR/acheck.py"
    [ -f "$_LOCAL" ] || { echo "FAIL: [本地] 本地仓库无 acheck.py: $_LOCAL"; exit 1; }
    cp "$_LOCAL" acheck.py || { echo "FAIL: [本地] 复制本地脚本失败"; exit 1; }
    echo "本地仓库脚本 OK: $_LOCAL"
else
    # C-01：不再 pin 写死的发版 tag（新版本号的 tag 在发版前不存在，
    # curl -f 遇 404，[1/10] 发版前必败）。改为解析最新已存在 tag：
    # N-30: releases/latest tag_name (Tags API has no ordering contract);
    # 不静默回落 main/旧版，避免测到非预期版本还报通过。
    # tag must pass vX.Y.Z whitelist before raw URL use.
    # C-01 BEGIN
    _TAG="$(curl -fsSL --connect-timeout 10 --max-time 30 'https://api.github.com/repos/alariclin/A-Check/releases/latest' | python3 -c 'import json,re,sys; d=json.load(sys.stdin); t=d.get("tag_name","") if isinstance(d,dict) else ""; print(t if re.fullmatch(r"v[0-9]+\.[0-9]+\.[0-9]+", t) else "")')" || { echo "FAIL: [联网] 解析最新 tag 失败"; exit 2; }
    [ -n "$_TAG" ] || { echo "FAIL: [联网] 未取到最新 tag"; exit 2; }
    echo "最新已发布 tag: $_TAG"
    curl -fSL --connect-timeout 10 --max-time 60 -o acheck.py "https://raw.githubusercontent.com/alariclin/A-Check/${_TAG}/acheck.py" || { echo "FAIL: [联网] 下载失败（网络/发布问题）"; exit 2; }
    # C-01 END
fi
python3 -m py_compile acheck.py || { echo "FAIL: [本地] 编译失败"; exit 1; }
echo "编译 OK"

echo "=== [2/10] [本地] 帮助/参数解析 ==="
python3 acheck.py --help > /dev/null || { echo "FAIL: [本地] help 失败"; exit 1; }
echo "help OK"
python3 acheck.py --en --help > /dev/null || { echo "FAIL: [本地] en help 失败"; exit 1; }
echo "en help OK"
# 错误探针：--nonexistent 预期 exit 2（JSON 错误体）+ JSON 格式双断言
_json_err="$(python3 acheck.py --json --nonexistent 2>&1)" && _json_rc=0 || _json_rc=$?
[ "$_json_rc" -ne 0 ] || { echo "FAIL: [本地] JSON错误探针 exit 0"; exit 1; }
printf '%s' "$_json_err" | python3 -c "import json,sys; json.load(sys.stdin)" || { echo "FAIL: [本地] JSON错误格式失败"; exit 1; }
echo "JSON错误格式 OK"

# audit3 P-14: rejection probes must assert BOTH the message and a
# non-zero exit code -- printing "不支持" with exit 0 is a false pass.
_expect_reject() {  # $1=label $2=grep-pattern, rest=args
    _label="$1"; _pat="$2"; shift 2
    _out="$(python3 acheck.py "$@" 2>&1)" && _rc=0 || _rc=$?
    if [ "$_rc" -eq 0 ]; then
        echo "FAIL: [本地] $_label 拒绝失败（exit 0）"; exit 1
    fi
    printf '%s' "$_out" | grep -q "$_pat" || { echo "FAIL: [本地] $_label 拒绝失败"; exit 1; }
    echo "$_label OK (rc=$_rc)"
}
echo "=== [3/10] [本地] 输入校验 ==="
_expect_reject "组播拒绝" "不支持" 224.0.0.1
_expect_reject "私网拒绝" "不支持" 192.168.1.1
_expect_reject "Fake-IP拒绝" "不支持" 198.18.0.1
_expect_reject "无效IP拒绝" "无效" 999.999.999.999

echo "=== [4/10] [联网] 被动查询 8.8.8.8 (JSON) ==="
if [ "$_LOCAL_ONLY" = "1" ]; then
    echo "SKIP: [联网] 被动查询 8.8.8.8（VPS_TEST_LOCAL_ONLY=1）"
else
_run_timeout 90 python3 acheck.py 8.8.8.8 --json > result.json || { echo "FAIL: [联网] 被动查询失败"; exit 2; }
python3 << 'PYEOF' || { echo "FAIL: [联网] ASN 断言失败"; exit 2; }
import json
d = json.load(open("result.json"))
p = d["profile"]
assert p["asn"] == 15169, f"ASN错误: {p['asn']}"
assert isinstance(p["asn"], int), "ASN不是int"
print(f"ASN={p['asn']} (int) OK, ISP={p['isp']}, 国家={p['country']}")
# 检查各源 asn 类型
for name, src in d["sources"].items():
    if "asn" in src and src["asn"] is not None:
        assert isinstance(src["asn"], int), f"{name} asn不是int: {src['asn']}"
print("所有源 ASN 类型统一 OK")
PYEOF
fi

echo "=== [5/10] [联网] 被动查询文本模式 (流媒体分级) ==="
if [ "$_LOCAL_ONLY" = "1" ]; then
    echo "SKIP: [联网] 被动查询文本模式（VPS_TEST_LOCAL_ONLY=1）"
else
    if ! out=$(_run_timeout 90 python3 acheck.py 8.8.8.8 2>&1 | grep -E "可能屏蔽|可能受限|可能可用"); then
        echo "FAIL: [联网] 流媒体分级无输出"
        exit 2
    fi
    echo "$out" | head -5
    echo "(分级显示正常)"
fi

echo "=== [6/10] [展示] --active 提示 ==="
if [ "$_LOCAL_ONLY" = "1" ]; then
    echo "SKIP: [展示] --active 提示（VPS_TEST_LOCAL_ONLY=1）"
else
    # 仅展示：10 秒 peek，不计入通过/失败（--active 完整自检远超 10 秒，timeout 124 为预期）
    out=$(_run_timeout 10 python3 acheck.py --active 8.8.8.8 2>&1 || true)
    echo "$out" | head -3
    echo "(--active 提示仅展示，不计入通过/失败）"
fi

echo "=== [7/10] [本地] DNSBL 数量 ==="
COUNT=$(python3 -c 'import acheck; print(len(acheck.DNSBL_LISTS))')
echo "DNSBL数量=$COUNT"
[ "$COUNT" = "29" ] || { echo "FAIL: [本地] DNSBL 数量期望29, 实际$COUNT"; exit 1; }
echo "DNSBL=29 OK"

echo "=== [8/10] [本地] 代理诊断模块 ==="
python3 << 'PYEOF' || { echo "FAIL: [本地] 代理诊断模块失败"; exit 1; }
import acheck
import os
import socket
import threading
# 受控本地服务：接受连接后直接关闭（非 SOCKS5 响应），负向断言不依赖固定端口占用
srv = socket.socket()
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("127.0.0.1", 0))
srv.listen(1)
port = srv.getsockname()[1]
def _serve():
    try:
        conn, _ = srv.accept()
        conn.close()
    except Exception:
        pass
threading.Thread(target=_serve, daemon=True).start()
r = acheck.socks5_probe("127.0.0.1", port, timeout=2)
assert r["ok"] == False, "受控非 SOCKS5 服务应返回失败"
assert "error" in r, "失败时应有 error 字段"
srv.close()
# TCP 延迟统计
r = acheck.tcp_ping_stats("127.0.0.1", 22, count=2, timeout=2)
assert "avg_ms" in r or "loss_pct" in r, "TCP 统计应返回字段"
# DNS 解析器检测（VPS_TEST_LOCAL_ONLY=1 时跳过联网解析）
if os.environ.get("VPS_TEST_LOCAL_ONLY"):
    print("SKIP: get_resolver_ips（VPS_TEST_LOCAL_ONLY=1）")
else:
    rips = acheck.get_resolver_ips(probes=1, timeout=5)
    assert isinstance(rips, list), "应返回列表"
print("代理诊断模块 OK")
PYEOF

echo "=== [9/10] [联网] IPv6 被动查询 (JSON) ==="
if [ "$_LOCAL_ONLY" = "1" ]; then
    echo "SKIP: [联网] IPv6 被动查询（VPS_TEST_LOCAL_ONLY=1）"
else
_run_timeout 120 python3 acheck.py 2606:4700:4700::1111 --json > result6.json || { echo "FAIL: [联网] IPv6 被动查询失败"; exit 2; }
python3 << 'PYEOF' || { echo "FAIL: [联网] IPv6 断言失败"; exit 2; }
import json
d = json.load(open("result6.json"))
assert d.get("ipv6") is True, "ipv6 flag missing"
assert d["profile"]["asn"] == 13335, f"v6 ASN wrong: {d['profile'].get('asn')}"
assert d["completeness"]["ok"] >= 10, f"too few v6 sources ok: {d['completeness']}"
print(f"IPv6 passive OK (sources {d['completeness']['ok']}/{d['completeness']['total']})")
PYEOF
fi

echo "=== [10/10] [本地/联网] IPv6 校验与双栈基础 ==="
_expect_reject "v6 link-local reject" "不支持" fe80::1
python3 << 'PYEOF' || { echo "FAIL: [本地] IP 解析失败"; exit 1; }
import acheck
ip, ver = acheck.parse_any_ip("2001:4860:4860::8888")
assert ver == 6 and ip is not None, "parse_any_ip v6 failed"
ip, ver = acheck.parse_any_ip("8.8.8.8")
assert ver == 4, "parse_any_ip v4 failed"
print("IP 解析 OK")
PYEOF
if [ "$_LOCAL_ONLY" = "1" ]; then
    echo "SKIP: [联网] IPv6 出口 TCP（VPS_TEST_LOCAL_ONLY=1）"
else
python3 << 'PYEOF' || { echo "FAIL: [联网] IPv6 出口 TCP 失败"; exit 2; }
import acheck
e6 = acheck.get_egress_ip6()
print("IPv6 egress:", e6 if e6 else "none (single-stack host, stack asserts skipped)")
if e6:
    r = acheck.tcp_ping_stats("2606:4700:4700::1111", 443, count=2, timeout=3, family=6)
    assert r.get("ok"), "IPv6 pinned TCP failed"
    print("IPv6 pinned-stack TCP OK")
else:
    print("SKIP: 无 IPv6 出口，跳过 v6 断言")
PYEOF
fi


echo ""
echo "=========================================="
if [ "$_LOCAL_ONLY" = "1" ]; then
    echo "本地回归：通过；联网检查：SKIP（VPS_TEST_LOCAL_ONLY=1）"
else
    echo "本地回归：通过；联网检查：通过"
    echo "全部测试通过 ✅"
fi
echo "=========================================="
