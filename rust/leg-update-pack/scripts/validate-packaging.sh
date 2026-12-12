#!/bin/bash
# Local packaging validation (no macOS/Windows needed):
# shell syntax, plist parse + baseline identity, bat CRLF, YAML parse,
# fail-closed gates present in build/sign scripts.
set -euo pipefail
cd "$(dirname "$0")/.."
fail=0
check() { if eval "$2"; then echo "ok: $1"; else echo "FAIL: $1"; fail=1; fi; }

for s in packaging/macos/build-macos.sh packaging/macos/A-Check-launcher.sh \
         packaging/run.command packaging/run.sh \
         scripts/sign-manifest.sh scripts/validate-packaging.sh; do
    check "bash -n $s" "bash -n $s"
done

check "Info.plist identity + 10.15" "python3 - <<'PY'
import plistlib
p = plistlib.load(open('packaging/macos/Info.plist','rb'))
assert p['CFBundleIdentifier'] == 'com.alariclin.ipcheck', p
assert p['LSMinimumSystemVersion'] == '10.15'
assert p['CFBundleExecutable'] == 'A-Check'
assert p['CFBundleName'] == 'A-Check'
e = plistlib.load(open('packaging/macos/entitlements.plist','rb'))
assert e == {'com.apple.security.automation.apple-events': True,
             'com.apple.security.network.client': True}, e
PY"

# run.bat in repo may be LF; the shipped copy is CRLF-normalized by
# build-windows.ps1. Gate: script contains the normalization + chcp.
check "run.bat chcp/pause/exit-code" \
  "grep -q 'chcp 65001' packaging/windows/run.bat && grep -q 'pause' packaging/windows/run.bat && grep -q 'exit /b %EXIT_CODE%' packaging/windows/run.bat"
check "build-windows static CRT + CRLF + dumpbin gate" \
  "grep -q crt-static packaging/windows/build-windows.ps1 && grep -q VCRUNTIME packaging/windows/build-windows.ps1 && grep -q ReadAllText packaging/windows/build-windows.ps1"
check "build-macos universal + sign fail-closed + notarize" \
  "grep -q 'lipo -create' packaging/macos/build-macos.sh && grep -q 'NOTARY_PROFILE:?' packaging/macos/build-macos.sh && grep -q 'notarytool submit' packaging/macos/build-macos.sh && grep -q 'stapler staple' packaging/macos/build-macos.sh && grep -q 'MACOSX_DEPLOYMENT_TARGET:-10.15' packaging/macos/build-macos.sh"
check "CI draft yaml parses" "python3 - <<'PY'
import sys
try:
    import yaml
except ImportError:
    print('pyyaml absent, structural check only')
    t = open('packaging/ci/release-draft.yml').read()
    assert 'macos-universal:' in t and 'windows-msvc:' in t
    sys.exit(0)
d = yaml.safe_load(open('packaging/ci/release-draft.yml'))
assert set(d['jobs']) == {'macos-universal', 'windows-msvc', 'windows-arm64'}, d['jobs'].keys()
assert d['permissions'] == {'contents': 'read'}
PY"
check "sign-manifest refuses overwrite + key env" \
  "grep -q 'refusing to overwrite' scripts/sign-manifest.sh && grep -q 'SIGNING_KEY_FILE:?' scripts/sign-manifest.sh"
check "windows manifest UTF-8" \
  "grep -q 'activeCodePage' packaging/windows/acheck.exe.manifest && grep -q 'UTF-8' packaging/windows/acheck.exe.manifest"

check "acheck-rs binary name in CI/build scripts" \
  "grep -q 'release/acheck-rs' packaging/ci/release-draft.yml && grep -q 'BIN_NAME:-acheck-rs' packaging/macos/build-macos.sh && grep -q 'BinName = \"acheck-rs\"' packaging/windows/build-windows.ps1 && ! grep -q 'release/acheck[[:space:]\\\\]' packaging/ci/release-draft.yml"
check "sign-manifest validation gates" \
  "grep -q 'already expired' scripts/sign-manifest.sh && grep -q 'duplicate asset' scripts/sign-manifest.sh && grep -q '64 bytes' scripts/sign-manifest.sh"

check "release-draft keychain on search list + cleanup" \
  "grep -q 'list-keychains -d user -s build.keychain' packaging/ci/release-draft.yml && grep -q 'unlock-keychain' packaging/ci/release-draft.yml && grep -q 'delete-keychain build.keychain' packaging/ci/release-draft.yml && grep -q 'find-identity' packaging/ci/release-draft.yml"
check "version single source + format gates" \
  "grep -q 'CARGO_PKG_VERSION' ../integration/src/main.rs && grep -q 'bad VERSION' packaging/macos/build-macos.sh && grep -q 'bad -Version' packaging/windows/build-windows.ps1"

check "default crate dir is workspace root (H1)" \
  "grep -q 'CRATE_DIR:-\$PWD/../../..' packaging/macos/build-macos.sh && grep -q 'Join-Path \$PSScriptRoot \"..\\\\..\\\\..\"' packaging/windows/build-windows.ps1"
check "mt.exe + lipo arch + version gates fail closed (M6/M7)" \
  "grep -q 'AllowNoManifest' packaging/windows/build-windows.ps1 && grep -q 'refusing to package' packaging/windows/build-windows.ps1 && grep -q 'lacks arm64 slice' packaging/macos/build-macos.sh && grep -q 'binary version mismatch' packaging/macos/build-macos.sh"
check "release-draft x64 --help rc checked (M1)" \
  "[ \$(grep -c -- '--help smoke failed' packaging/ci/release-draft.yml) -ge 2 ]"

[ "$fail" = 0 ] && echo "VALIDATE_OK" || { echo "VALIDATE_FAILED"; exit 1; }
