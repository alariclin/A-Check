#!/bin/bash
# Local packaging validation (no macOS/Windows needed):
# shell syntax, plist parse + baseline identity, bat CRLF, YAML parse,
# fail-closed gates present in build/sign scripts.
set -euo pipefail
cd "$(dirname "$0")/.."
fail=0
check() { if eval "$2"; then echo "ok: $1"; else echo "FAIL: $1"; fail=1; fi; }

for s in packaging/macos/build-macos.sh packaging/macos/A-Check-launcher.sh \
         packaging/linux/build-linux.sh \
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
# M1: __VERSION__ placeholders must exist -- if deleted, build-macos.sh
# sed silently no-ops and ships a stale-version bundle.
assert p['CFBundleShortVersionString'] == '__VERSION__', p
assert p['CFBundleVersion'] == '__VERSION__', p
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
# M1: crt-static must be in the config that actually takes effect
# (rust/.cargo/config.toml, both MSVC targets), not only mentioned in
# build-windows.ps1 comments; the ci/ snippet copy must not drift.
check "crt-static in rust/.cargo/config.toml (both targets, no drift)" \
  "[ \$(grep -c 'target-feature=+crt-static' ../.cargo/config.toml) -ge 2 ] && grep -q 'x86_64-pc-windows-msvc' ../.cargo/config.toml && grep -q 'aarch64-pc-windows-msvc' ../.cargo/config.toml && cmp -s packaging/ci/config.toml ../.cargo/config.toml"
check "build-macos universal + sign fail-closed + notarize" \
  "grep -q 'lipo -create' packaging/macos/build-macos.sh && grep -q 'NOTARY_PROFILE:?' packaging/macos/build-macos.sh && grep -q 'notarytool submit' packaging/macos/build-macos.sh && grep -q 'stapler staple' packaging/macos/build-macos.sh && grep -q 'MACOSX_DEPLOYMENT_TARGET:-10.15' packaging/macos/build-macos.sh"
# M1: PyYAML absence must FAIL, not degrade to a two-string grep that
# still prints VALIDATE_OK (rust-ci packaging leg installs pyyaml).
check "CI draft yaml parses + H1 structure" "python3 - <<'PY'
import yaml
d = yaml.safe_load(open('packaging/ci/release-draft.yml'))
assert set(d['jobs']) == {'macos-universal', 'windows-msvc',
                          'windows-arm64', 'linux-musl'}, d['jobs'].keys()
assert d['permissions'] == {'contents': 'read'}
# H1: every job time-boxed; tag trigger present; signing step passes
# ICON (SIGN=1 without ICON always died in build-macos.sh).
for name, job in d['jobs'].items():
    assert job.get('timeout-minutes'), name
on = d.get(True) or d.get('on')  # YAML 1.1: bare on parses as True
assert on and 'v*.*.*' in str(on.get('push', {}).get('tags')), on
t = open('packaging/ci/release-draft.yml').read()
assert 'ICON=' in t and 'A-Check.icns' in t
assert 'build-linux.sh' in t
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

# M1/M5: root launchers, .app plist version and Formula are part of
# packaging too -- previously unchecked here.
check "root launchers + app plist + Formula sha/version" "python3 - <<'PY'
import pathlib, plistlib, re
root = pathlib.Path('../..')
for f in ('run.sh', 'run.command', 'run.bat'):
    assert (root / f).is_file(), f
ver = re.search(r'^version\s*=\s*\"([0-9.]+)\"',
                (root / 'rust/integration/Cargo.toml').read_text(), re.M).group(1)
plist = plistlib.load(open(root / 'A-Check.app/Contents/Info.plist', 'rb'))
assert plist['CFBundleShortVersionString'] == ver, plist
formula = (root / 'Formula/a-check.rb').read_text()
assert 'version \"%s\"' % ver in formula
m = re.search(r'sha256 \"([0-9a-f]{64})\"', formula)
assert m and set(m.group(1)) != {'0'}, 'Formula sha256 placeholder'
PY"

[ "$fail" = 0 ] && echo "VALIDATE_OK" || { echo "VALIDATE_FAILED"; exit 1; }
