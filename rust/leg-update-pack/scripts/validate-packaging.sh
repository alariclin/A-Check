#!/bin/bash
# Packaging validation against the REAL release path
# (.github/workflows/release.yml + repo-root launchers/.app),
# stdlib-only (no pip/PyYAML). The old packaging/ tree of draft
# build scripts was deleted 2026-12-25 (Neon H12: build-macos
# wc-space and build-windows mt.exe-PATH bugs, never wired into
# CI); entitlements/manifest live in assets/ as the single copy.
set -euo pipefail
cd "$(dirname "$0")/.."
fail=0
check() { if eval "$2"; then echo "ok: $1"; else echo "FAIL: $1"; fail=1; fi; }

for s in scripts/sign-manifest.sh scripts/validate-packaging.sh \
         ../../run.sh ../../run.command \
         "../../A-Check.app/Contents/MacOS/A-Check" \
         ../../acheck-all-systems-test.sh ../../vps-test.sh; do
    check "bash -n $s" "bash -n \"$s\""
done

check "packaging draft tree stays deleted" \
  "[ ! -e packaging ]"
check ".app Info.plist identity + 10.15 + assets entitlements/manifest" "python3 - <<'PY'
import plistlib, sys
def req(cond, msg):
    if not cond:
        print('FAIL:', msg); sys.exit(1)
p = plistlib.load(open('../../A-Check.app/Contents/Info.plist','rb'))
req(p['CFBundleIdentifier'] == 'com.alariclin.ipcheck', p)
req(p['LSMinimumSystemVersion'] == '10.15', p)
req(p['CFBundleExecutable'] == 'A-Check', p)
e = plistlib.load(open('assets/entitlements.plist','rb'))
req(e == {'com.apple.security.automation.apple-events': True,
             'com.apple.security.network.client': True}, e)
m = open('assets/acheck.exe.manifest').read()
req('activeCodePage' in m and 'UTF-8' in m and 'longPathAware' in m, m)
PY"
check "run.bat CRLF + chcp/pause/exit-code" "python3 - <<'PY'
import pathlib, sys
data = pathlib.Path('../../run.bat').read_bytes()
if not data or data.count(b'\n') != data.count(b'\r\n'):
    print('FAIL: bare LF in run.bat'); sys.exit(1)
t = data.decode('utf-8', 'replace')
for needle in ('chcp 65001', 'pause', 'exit /b %EXIT_CODE%'):
    if needle not in t:
        print('FAIL: run.bat missing', needle); sys.exit(1)
PY"
# crt-static must be in the config cargo actually reads for both
# repo-root builds (release/Formula) and rust/ builds (rust-ci):
# the repo-root .cargo/config.toml, and no drifting duplicate.
check "crt-static in root .cargo/config.toml (both targets, no duplicate)" \
  "[ \$(grep -c 'target-feature=+crt-static' ../../.cargo/config.toml) -ge 2 ] && grep -q 'x86_64-pc-windows-msvc' ../../.cargo/config.toml && grep -q 'aarch64-pc-windows-msvc' ../../.cargo/config.toml && [ ! -e ../.cargo/config.toml ]"
check "sign-manifest refuses overwrite + key env + gates" \
  "grep -q 'refusing to overwrite' scripts/sign-manifest.sh && grep -q 'SIGNING_KEY_FILE:?' scripts/sign-manifest.sh && grep -q 'already expired' scripts/sign-manifest.sh && grep -q 'duplicate asset' scripts/sign-manifest.sh && grep -q '64 bytes' scripts/sign-manifest.sh"
# A4: url_ok must mirror the client's valid_asset_url (bad URLs
# refused at validation, before any signing/seq burn).
check "sign-manifest url_ok mirrors client valid_asset_url (A4)" \
  "python3 scripts/test-sign-manifest-url.py"
# M29/H11: the gates must exist in release.yml itself, not in a
# draft nobody runs.
check "release.yml deployment target + setup-python + manifest/CRT/smoke gates" \
  "grep -q 'MACOSX_DEPLOYMENT_TARGET: \"10.15\"' ../../.github/workflows/release.yml && grep -q 'actions/setup-python@' ../../.github/workflows/release.yml && grep -q 'assets/acheck.exe.manifest' ../../.github/workflows/release.yml && grep -q 'mt.exe' ../../.github/workflows/release.yml && grep -q 'VCRUNTIME|MSVCP' ../../.github/workflows/release.yml && grep -q 'smoke (all platforms)' ../../.github/workflows/release.yml && grep -q 'Contents/MacOS/acheck-rs' ../../.github/workflows/release.yml && ! grep -q 'Contents/Resources/acheck-rs' ../../.github/workflows/release.yml"
check "launcher expects binary in Contents/MacOS" \
  "grep -q 'BIN=\"\$APP_DIR/acheck-rs\"' \"../../A-Check.app/Contents/MacOS/A-Check\" && ! grep -q 'Resources' \"../../A-Check.app/Contents/MacOS/A-Check\""
check "root launchers + app plist + Formula sha/version/url/--bin" "python3 - <<'PY'
import pathlib, plistlib, re, sys
def req(cond, msg):
    if not cond:
        print('FAIL:', msg); sys.exit(1)
root = pathlib.Path('../..')
for f in ('run.sh', 'run.command', 'run.bat'):
    req((root / f).is_file(), f)
ver = re.search(r'^version\s*=\s*\"([0-9.]+)\"',
                (root / 'rust/integration/Cargo.toml').read_text(), re.M).group(1)
plist = plistlib.load(open(root / 'A-Check.app/Contents/Info.plist', 'rb'))
req(plist['CFBundleShortVersionString'] == ver, plist)
formula = (root / 'Formula/a-check.rb').read_text()
req('version \"%s\"' % ver in formula, 'Formula version')
url = re.search(r'url \"([^\"]+)\"', formula)
req(url and url.group(1).endswith('/v%s.tar.gz' % ver),
    'Formula url tag != version %s: %s' % (ver, url.group(1) if url else None))
req('--bin\", \"acheck-rs\"' in formula, 'Formula missing --bin acheck-rs')
m = re.search(r'sha256 \"([0-9a-f]{64})\"', formula)
req(m and set(m.group(1)) != {'0'}, 'Formula sha256 placeholder')
# A stale-but-real sha passes the shape check and only fails at
# brew install time. Verifying it needs the release tarball
# (GitHub-generated; the tag may not exist yet on a bump PR), so
# it is opt-in only -- CI does NOT download it by default:
# FORMULA_TARBALL=/path checks a local file,
# CHECK_FORMULA_SHA=1 downloads the formula url.
import hashlib, os
tarball = os.environ.get('FORMULA_TARBALL')
if tarball:
    digest = hashlib.sha256(open(tarball, 'rb').read()).hexdigest()
    req(digest == m.group(1),
        'Formula sha256 %s != tarball %s' % (m.group(1), digest))
elif os.environ.get('CHECK_FORMULA_SHA') == '1':
    import urllib.request
    with urllib.request.urlopen(url.group(1), timeout=60) as r:
        digest = hashlib.sha256(r.read()).hexdigest()
    req(digest == m.group(1),
        'Formula sha256 %s != downloaded tarball %s' % (m.group(1), digest))
PY"

[ "$fail" = 0 ] && echo "VALIDATE_OK" || { echo "VALIDATE_FAILED"; exit 1; }
