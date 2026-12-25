#!/bin/bash
# A-Check 全系统兼容性测试 (Rust 二进制, 14 系统容器矩阵)
# 用法 (在 Docker 宿主机/沙箱上跑):
#   bash acheck-all-systems-test.sh [./acheck-rs]
#   ACHECK_LOCAL_ONLY=1 bash acheck-all-systems-test.sh [./acheck-rs]  # 本机自验证, 不用 docker
#
# 每系统本地确定性冒烟 (不依赖外部服务):
#   --help / --explain --json / 私网 IP 拒绝 (rc=1) / 未知参数 (rc=2)
# 二进制须为对应架构的 musl 静态构建 (x86_64 宿主用 linux-x64 包)。
# 退出码: FAIL==0 且 PASS==14 (本地模式 PASS==1) 时为 0; 否则为 1。
set -u
BIN="${1:-./acheck-rs}"
case "$BIN" in
    /*) BIN_ABS="$BIN" ;;
    *) BIN_ABS="$PWD/$BIN" ;;
esac
[ -x "$BIN_ABS" ] || { echo "acheck-rs not found/executable: $BIN_ABS" >&2; exit 2; }
VER="${ACHECK_VERSION:-$(sed -n 's/^version = "\([0-9.]*\)"/\1/p' "$(dirname "$0")/rust/integration/Cargo.toml" 2>/dev/null | head -1)}"
# L7: missing VER must fail, not silently skip the version assert.
[ -n "$VER" ] || { echo "FAIL: cannot determine expected version (set ACHECK_VERSION)" >&2; exit 2; }
SMOKE_DIR="$(mktemp -d)" || exit 2
trap 'rm -rf "$SMOKE_DIR"' EXIT

smoke() {  # $1=二进制路径; 本机/容器内同一口径
    _b="$1"
    NO_COLOR=1 ACHECK_NO_GEO_UPDATE=1 "$_b" --help --en >"$SMOKE_DIR/h.txt" 2>&1; _rc1=$?
    NO_COLOR=1 ACHECK_NO_GEO_UPDATE=1 "$_b" --explain --json --zh >"$SMOKE_DIR/e.txt" 2>&1; _rc2=$?
    NO_COLOR=1 ACHECK_NO_GEO_UPDATE=1 "$_b" --json 10.0.0.1 >"$SMOKE_DIR/j.txt" 2>&1; _rc3=$?
    NO_COLOR=1 ACHECK_NO_GEO_UPDATE=1 "$_b" --act >"$SMOKE_DIR/u.txt" 2>&1; _rc4=$?
    [ $_rc1 -eq 0 ] && [ $_rc2 -eq 0 ] && [ $_rc3 -eq 1 ] && [ $_rc4 -eq 2 ] \
        && grep -qF '"language": "zh"' "$SMOKE_DIR/e.txt" \
        && grep -qF "invalid or non-public" "$SMOKE_DIR/j.txt" \
        && grep -qF "$VER" "$SMOKE_DIR/h.txt"
}

if [ "${ACHECK_LOCAL_ONLY:-}" = "1" ]; then
    if smoke "$BIN_ABS"; then echo "PASS local"; echo "TOTAL pass=1 fail=0"; exit 0
    else echo "FAIL local"; echo "TOTAL pass=0 fail=1"; exit 1; fi
fi

command -v docker >/dev/null 2>&1 || { echo "请先安装 Docker，或改用本地模式: ACHECK_LOCAL_ONLY=1 bash acheck-all-systems-test.sh [./acheck-rs]" >&2; exit 2; }
IMAGES="debian:trixie-slim debian:bookworm-slim debian:bullseye-slim debian:buster-slim ubuntu:24.04 ubuntu:22.04 ubuntu:20.04 rockylinux:9 rockylinux:8 almalinux:9 almalinux:8 alpine:3.19 alpine:3.18 fedora:40"
pass=0; fail=0
for img in $IMAGES; do
  # M30: timeout kills the docker CLIENT, not the container; a
  # hung container kept running (and --rm never fired). Name the
  # container and kill/remove it explicitly on timeout.
  _cname="acheck-smoke-$$-$(echo "$img" | tr -c 'a-zA-Z0-9' '-')"
  out=$(timeout --foreground 300 docker run --rm --name "$_cname" -v "$BIN_ABS:/acheck-rs:ro" -e NO_COLOR=1 -e ACHECK_NO_GEO_UPDATE=1 -e VER="$VER" "$img" sh -c '
    /acheck-rs --help --en >/tmp/h 2>&1; rc1=$?
    /acheck-rs --explain --json --zh >/tmp/e 2>&1; rc2=$?
    /acheck-rs --json 10.0.0.1 >/tmp/j 2>&1; rc3=$?
    /acheck-rs --act >/tmp/u 2>&1; rc4=$?
    grep -qF "\"language\": \"zh\"" /tmp/e && grep -qF "invalid or non-public" /tmp/j \
      && grep -qF "$VER" /tmp/h \
      && [ $rc1 -eq 0 ] && [ $rc2 -eq 0 ] && [ $rc3 -eq 1 ] && [ $rc4 -eq 2 ] && echo SMOKE_OK || echo "SMOKE_FAIL rc=$rc1,$rc2,$rc3,$rc4"
  ' 2>&1); _rc=$?
  if [ $_rc -eq 124 ]; then docker kill "$_cname" >/dev/null 2>&1; docker rm -f "$_cname" >/dev/null 2>&1; fi
  if echo "$out" | grep -q SMOKE_OK; then echo "PASS $img"; pass=$((pass+1));
  else echo "FAIL $img: $out"; fail=$((fail+1)); fi
done
echo "TOTAL pass=$pass fail=$fail"
[ "$fail" -eq 0 ] && [ "$pass" -eq 14 ]
