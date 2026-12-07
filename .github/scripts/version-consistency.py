#!/usr/bin/env python3
"""Version consistency: no stale A-Check version strings anywhere.

Extracted from the workflow inline step (N-31d) so the filter is
fixture-testable. A three-component dotted token counts as an A-Check
version when it differs from VERSION and either:
  - same major as VERSION (any file), or
  - older major AND (v-prefixed, or in a known version-bearing file:
    README*.md, A-Check.app/Contents/Info.plist).
The older-major arm closes the cross-major blind spot (VERSION 5.0.0
with residual 4.x strings previously skipped wholesale) while keeping
other tools' bare versions in code (Python 3.8.0-3.9.4) and newer-major
pins (actions/checkout v6.1.0 comment while VERSION is 4.x/5.x) out.
Residual: a bare older-major token in code/comments outside the known
files is not flagged (indistinguishable from other tools' versions).
NOTE: do not write a stale same-major X.Y.Z literal in this file.
Exit 0 = OK, 1 = stale strings found.
"""
import pathlib
import re
import sys

KNOWN = re.compile(r"^(README[^/]*\.md|A-Check\.app/Contents/Info\.plist)$")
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
            if tok_major == major or (
                    tok_major < major and (hit.group(1) or known)):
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
