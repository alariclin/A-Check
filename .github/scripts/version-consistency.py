#!/usr/bin/env python3
"""Version consistency: no stale A-Check version strings anywhere.

Extracted from the workflow inline step (N-31d) so the filter is
fixture-testable. A three-component dotted token counts as an A-Check
version when it differs from VERSION and either:
  - same major as VERSION (any file), or
  - older major AND v-prefixed, or any other major in a known
    version-bearing file (README*.md, A-Check.app/Contents/Info.plist):
    a newer-major README/plist token is stale too (a bump that never
    landed must not read as current), while v-prefixed newer-major
    pins elsewhere (actions/checkout v6.1.0 comments, test fixtures)
    stay exempt as other tools' versions.
The older-major arm closes the cross-major blind spot (a major bump
with residual previous-major strings previously skipped wholesale)
while keeping other tools' bare versions in code and newer-major
pins (actions/checkout comment) out. v4150F: a token directly
preceded by a tool name (Python X.Y.Z in a README) is that tool's
version, not A-Check's, and this script never scans itself.
Residual: a bare older-major token in code/comments outside the known
files is not flagged (indistinguishable from other tools' versions).
NOTE: do not write a stale same-major X.Y.Z literal in this file.
Exit 0 = OK, 1 = stale strings found.
"""
import pathlib
import re
import sys

KNOWN = re.compile(r"^(README[^/]*\.md|A-Check\.app/Contents/Info\.plist)$")
SELF = ".github/scripts/version-consistency.py"
TOOL_CTX = re.compile(
    r"(python3?|checkout|setup-python|node|openssl|curl|bash|ubuntu|"
    r"debian|golang|rustc|java|perl|ruby)\W{0,4}$", re.I)
PAT = re.compile(r"(?<![0-9A-Za-z.])(v?)([0-9]+(?:\.[0-9]+)+)(?![0-9])")


def main():
    root = pathlib.Path("acheck.py").read_text(encoding="utf-8")
    m = re.search(r'^VERSION\s*=\s*"([0-9]+\.[0-9]+\.[0-9]+)"', root, re.M)
    if not m:
        sys.exit("ERROR: VERSION not found in acheck.py")
    ver = m.group(1)
    major = int(ver.split(".")[0])
    bad = []
    skip = {".git", "__pycache__", ".ruff_cache"}
    for p in sorted(pathlib.Path(".").rglob("*")):
        if not p.is_file() or any(part in skip for part in p.parts):
            continue
        if p.as_posix() == SELF:
            continue
        try:
            text = p.read_text(encoding="utf-8", errors="strict")
        except (UnicodeDecodeError, ValueError):
            continue
        known = bool(KNOWN.match(p.as_posix()))
        for hit in PAT.finditer(text):
            parts = hit.group(2).split(".")
            if len(parts) != 3 or hit.group(2) == ver:
                continue
            tok_major = int(parts[0])
            if TOOL_CTX.search(text[max(0, hit.start() - 32):hit.start()]):
                continue
            if tok_major == major or known or (
                    tok_major < major and hit.group(1)):
                bad.append(f"{p}: {hit.group(0)}")
                break
    if bad:
        print("ERROR: stale version strings (expected %s):" % ver)
        for b in bad[:20]:
            print("  - " + b)
        return 1
    print(f"OK: all version strings are {ver}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
