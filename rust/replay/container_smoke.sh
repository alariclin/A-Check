#!/bin/bash
# 14-system container smoke for acheck-rs musl static binary (run on S1 docker host).
BIN=${1:-/tmp/acheck-rs}
# Docker -v with a missing host path creates a root-owned directory
# there, and a relative path is not a bind mount at all: require an
# existing executable file and mount its absolute path.
case "$BIN" in /*) ;; *) BIN="$PWD/$BIN" ;; esac
[ -f "$BIN" ] && [ -x "$BIN" ] || { echo "FAIL: BIN not an executable file: $BIN"; exit 1; }
# Expected version from the repo baseline, not a hardcoded literal
# that silently goes stale on the next VERSION bump.
VER=${ACHECK_VERSION:-$(sed -n 's/^version = "\([0-9.]*\)"/\1/p' "$(dirname "$0")/../integration/Cargo.toml" | head -1)}
[ -n "$VER" ] || { echo "FAIL: cannot determine expected version"; exit 1; }
IMAGES="debian:trixie-slim debian:bookworm-slim debian:bullseye-slim debian:buster-slim ubuntu:24.04 ubuntu:22.04 ubuntu:20.04 rockylinux:9 rockylinux:8 almalinux:9 almalinux:8 alpine:3.19 alpine:3.18 fedora:40"
pass=0; fail=0
for img in $IMAGES; do
  # timeout: a hung pull/dockerd/container must FAIL this image,
  # not hang the whole 14-image run (rc 124 -> no SMOKE_OK -> FAIL).
  out=$(timeout --foreground 300 sudo docker run --rm -v "$BIN:/acheck-rs:ro" -e NO_COLOR=1 -e ACHECK_NO_GEO_UPDATE=1 -e VER="$VER" "$img" sh -c '
    /acheck-rs --help --en >/tmp/h 2>&1; rc1=$?
    /acheck-rs --explain --json --zh >/tmp/e 2>&1; rc2=$?
    /acheck-rs --json 10.0.0.1 >/tmp/j 2>&1; rc3=$?
    /acheck-rs --act >/tmp/u 2>&1; rc4=$?
    grep -q "$VER" /tmp/h && grep -q "\"language\": \"zh\"" /tmp/e && grep -q "invalid or non-public" /tmp/j \
      && [ $rc1 -eq 0 ] && [ $rc2 -eq 0 ] && [ $rc3 -eq 1 ] && [ $rc4 -eq 2 ] && echo SMOKE_OK || echo "SMOKE_FAIL rc=$rc1,$rc2,$rc3,$rc4"
  ' 2>&1)
  if echo "$out" | grep -q SMOKE_OK; then echo "PASS $img"; pass=$((pass+1));
  else echo "FAIL $img: $out"; fail=$((fail+1)); fi
done
echo "TOTAL pass=$pass fail=$fail"
# Failures must fail the script: TOTAL line alone let CI/manual runs
# read rc=0 with every image failing (false success).
[ "$fail" -eq 0 ] && [ "$pass" -gt 0 ]
