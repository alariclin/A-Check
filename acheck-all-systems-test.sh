#!/bin/bash
# A-Check 全系统兼容性测试 (harness, 类比 A-Box vps-all-systems-test.sh)
# 用法 (在 Docker 宿主机/沙箱上跑):
#   bash acheck-all-systems-test.sh [./acheck.py]
#   ACHECK_LOCAL_ONLY=1 bash acheck-all-systems-test.sh [./acheck.py]  # 本机自验证, 不用 docker
#
# 每系统三层 (全部本地确定性, 不依赖外部服务):
#   1. py_compile (该系统 python 版本下的语法)
#   2. --help 冒烟 (模块导入 + 参数解析)
#   3. --explain 冒烟 (STR 渲染, 默认语言)
# 覆盖外: 被动/主动网络检测 (由 P1 真机 + 宿主夹具覆盖; 容器内外部 API 波动会让门 flaky,
#   故不进本 harness)、容器无 systemd 的真实部署层。
# python3 缺失时尝试按发行版包管理器安装; 装不上则 SKIP (非 FAIL), 如实上报。
# 本地/容器内层均用 mktemp -d 独占临时目录放副本与缓存, 退出清理; 复制失败为 FAIL, 不记 SKIP。
# 退出码: FAIL==0 且 PASS>0 且 SKIP==0 时为 0; 否则为 1
# (自审2 P-9: 全 SKIP 旧版 rc=0 假绿; 验收口径 13 PASS 0 SKIP
# 由脚本自身强制, CI 只看 rc 也不再假绿)。
# 旧 Debian (bullseye) 的 apt 源已迁 archive.debian.org, 自动改源 + 忽略过期校验。
# Python 3.8+ 前置条件 (F55): 内层先验版本门, 低于 3.8 记 SKIP (Python 版本低于支持下限);
# Rocky/Alma 8 改装 AppStream 的 python3.11 跑门禁。
# Debian 10 已正式放弃 (2026-12-11 拍板): Python 3.7 低于下限且无官方 3.8+ 包,
# 从矩阵移除 (不再记 SKIP), 该系统改用 Rust musl 静态版。
# 接受门禁口径: 13 系统全 PASS, 0 SKIP, 0 FAIL。

set -u
ACHEK="${1:-./acheck.py}"
# R3-L-03(c)：realpath 在旧 macOS/BSD 上可能不存在，缺失时回退 cd+pwd 拼绝对路径。
if command -v realpath >/dev/null 2>&1; then
    ACHEK_ABS="$(realpath "$ACHEK")"
else
    case "$ACHEK" in
        /*) ACHEK_ABS="$ACHEK" ;;
        *) ACHEK_ABS="$(cd "$(dirname "$ACHEK")" && pwd)/$(basename "$ACHEK")" ;;
    esac
fi
[ -f "$ACHEK_ABS" ] || { echo "acheck.py not found: $ACHEK_ABS" >&2; exit 2; }

# 系统列表: 镜像|名称|包管理器|是否旧 Debian
SYSTEMS=(
    "debian:trixie-slim|Debian 13|apt|0"
    "debian:bookworm-slim|Debian 12|apt|0"
    "debian:bullseye-slim|Debian 11|apt|1"
    "ubuntu:24.04|Ubuntu 24.04|apt|0"
    "ubuntu:22.04|Ubuntu 22.04|apt|0"
    "ubuntu:20.04|Ubuntu 20.04|apt|0"
    "rockylinux:9|Rocky Linux 9|dnf|0"
    "rockylinux:8|Rocky Linux 8|dnf|0"
    "almalinux:9|AlmaLinux 9|dnf|0"
    "almalinux:8|AlmaLinux 8|dnf|0"
    "alpine:3.19|Alpine 3.19|apk|0"
    "alpine:3.18|Alpine 3.18|apk|0"
    "fedora:40|Fedora 40|dnf|0"
)

PASS=0
FAIL=0
SKIP=0
RESULTS=""

# 内层检查脚本（本地/docker 共用一份，L-03：两处 53 行 heredoc 去重）。
IFS= read -r -d '' INNER_SCRIPT <<'INNER_EOF' || true
WORKDIR="$(mktemp -d)" || { echo "FAIL: cannot create temp dir"; exit 1; }
trap 'rm -rf "$WORKDIR"' EXIT
cp "${ACHECK_SRC:-/acheck.py}" "$WORKDIR/acheck.py" || { echo "FAIL: cannot copy acheck.py"; exit 1; }
# 解释器选择: 落实 Python 3.8+ 前置条件 (F55)。assert 在 PYTHONOPTIMIZE 下会被剥离,
# 故用不受优化影响的 sys.exit 门判断版本; 只打印 --version 不判版本是不够的。
_py_ok() {  # $1=命令名: 存在且 >= 3.8 即真
    command -v "$1" >/dev/null 2>&1 || return 1
    "$1" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 8) else 1)' 2>/dev/null
}
PYBIN=""
if _py_ok python3; then
    PYBIN=python3
elif _py_ok python3.11; then
    PYBIN=python3.11
else
    case "$1" in
        apt)
            if [ "$2" = "1" ]; then
                sed -i 's|deb.debian.org|archive.debian.org|g; s|security.debian.org|archive.debian.org|g' /etc/apt/sources.list /etc/apt/sources.list.d/*.list 2>/dev/null || true
            fi
            apt-get update -o Acquire::Check-Valid-Until=false >/dev/null 2>&1 </dev/null
            apt-get install -y python3 >/dev/null 2>&1 </dev/null
            if _py_ok python3; then PYBIN=python3; fi
            ;;
        dnf)
            # Rocky/Alma 8 默认 python3 为 3.6: 优先装 AppStream 提供的 python3.11 跑门禁
            dnf install -y python3.11 >/dev/null 2>&1 </dev/null || dnf install -y python3 >/dev/null 2>&1 </dev/null
            if _py_ok python3.11; then
                PYBIN=python3.11
            elif _py_ok python3; then
                PYBIN=python3
            fi
            ;;
        apk)
            apk add --no-cache python3 >/dev/null 2>&1 </dev/null
            if _py_ok python3; then PYBIN=python3; fi
            ;;
        none) : ;;  # 本地模式: 不安装, 只验宿主解释器
    esac
fi
if [ -z "$PYBIN" ]; then
    if command -v python3 >/dev/null 2>&1; then
        echo "SKIP: Python 版本低于支持下限 ($(python3 --version 2>&1))"
    else
        echo "SKIP: python3 unavailable"
    fi
    exit 3
fi
"$PYBIN" --version
"$PYBIN" -m py_compile "$WORKDIR/acheck.py" || { echo "FAIL: py_compile"; exit 1; }
"$PYBIN" "$WORKDIR/acheck.py" --help >/dev/null </dev/null || { echo "FAIL: --help"; exit 1; }
"$PYBIN" "$WORKDIR/acheck.py" --explain >/dev/null </dev/null || { echo "FAIL: --explain"; exit 1; }
echo "PASS"
INNER_EOF

# R3-L-03(c)：timeout 在旧 macOS/BSD 上可能不存在，缺失时直接跑（无外层时限；
# 内层命令自带超时）。stdin 由调用方管道传入，经本函数透传给命令。
_run_timeout() {  # $1=秒数，其余=命令
    _t="$1"; shift
    if command -v timeout >/dev/null 2>&1; then
        timeout "$_t" "$@"
    else
        "$@"
    fi
}

# 内层检查: $1=包管理器, $2=是否旧 Debian, $3=镜像 (仅 docker 模式)。
# docker 模式: 文件经只读挂载进 /acheck.py; 本地模式: 经 ACHECK_SRC 指到宿主文件。
# 内层脚本经 stdin 喂给 sh -s, 故内层一切可能读 stdin 的命令都显式 </dev/null。
run_inner() {
    if [ "${ACHECK_LOCAL_ONLY:-0}" = "1" ]; then
        printf '%s\n' "$INNER_SCRIPT" | ACHECK_SRC="$ACHEK_ABS" _run_timeout 420 sh -s "$1" "$2"
    else
        printf '%s\n' "$INNER_SCRIPT" | _run_timeout 420 docker run --rm -i -v "$ACHEK_ABS:/acheck.py:ro" "$3" sh -s "$1" "$2"
    fi
}

report_one() {
    # $1=名称 $2=rc $3=日志文件
    if [ "$2" -eq 0 ] && grep -q "^PASS$" "$3"; then
        PASS=$((PASS + 1)); RESULTS="$RESULTS
$1: PASS"
    elif [ "$2" -eq 3 ] || grep -q "^SKIP:" "$3"; then
        SKIP=$((SKIP + 1)); RESULTS="$RESULTS
$1: SKIP"
    else
        FAIL=$((FAIL + 1)); RESULTS="$RESULTS
$1: FAIL"
        echo "--- tail ($1) ---"
        tail -20 "$3"
    fi
}

echo "=========================================="
echo "A-Check 全系统兼容性测试: $ACHEK_ABS"
echo "=========================================="
echo ""

# F5: docker 模式须先确认 docker 可用；缺失时一次明确报错退出，
# 不进入 14 系统循环（否则每系统各记一 FAIL，掩盖真正原因）。
# 本地模式 (ACHECK_LOCAL_ONLY=1) 不用 docker，不受影响。
if [ "${ACHECK_LOCAL_ONLY:-0}" != "1" ] && ! command -v docker >/dev/null 2>&1; then
    echo "ERROR: docker 未找到 (docker not found)，无法运行 docker 模式的 14 系统测试" >&2
    echo "请先安装 Docker，或改用本地模式: ACHECK_LOCAL_ONLY=1 bash acheck-all-systems-test.sh [./acheck.py]" >&2
    exit 2
fi

if [ "${ACHECK_LOCAL_ONLY:-0}" = "1" ]; then
    echo "--- local (host python3) ---"
    log="$(mktemp)"
    run_inner "none" "0" "" >"$log" 2>&1
    rc=$?
    cat "$log"
    report_one "local" "$rc" "$log"
    rm -f "$log"
else
    for sys in "${SYSTEMS[@]}"; do
        img="${sys%%|*}"
        rest="${sys#*|}"
        name="${rest%%|*}"
        rest="${rest#*|}"
        pkgmgr="${rest%%|*}"
        olddebian="${rest#*|}"
        echo "--- $name ($img) ---"
        log="$(mktemp)"
        run_inner "$pkgmgr" "$olddebian" "$img" >"$log" 2>&1
        rc=$?
        cat "$log"
        report_one "$name" "$rc" "$log"
        rm -f "$log"
        echo ""
    done
fi

echo "=========================================="
echo "结果: PASS=$PASS FAIL=$FAIL SKIP=$SKIP"
echo "$RESULTS"
echo "=========================================="
[ "$FAIL" -eq 0 ] && [ "$PASS" -gt 0 ] && [ "$SKIP" -eq 0 ]
