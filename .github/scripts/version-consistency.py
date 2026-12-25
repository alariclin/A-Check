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

KNOWN = re.compile(r"^(README[^/]*\.md|A-Check\.app/Contents/Info\.plist|Formula/a-check\.rb)$")
SELF = ".github/scripts/version-consistency.py"
TOOL_CTX = re.compile(
    r"(python3?|checkout|setup-python|node|openssl|curl|bash|ubuntu|"
    r"debian|golang|rustc|java|perl|ruby)\W{0,4}$", re.I)
# 自审2 P-8: [vV] both count (V4.15.9 was invisible); a token glued
# to a letter (version4.14.0) counts too -- only a digit/dot before
# it makes it part of a longer number.
PAT = re.compile(r"(?<![0-9.])([vV]?)([0-9]+(?:\.[0-9]+)+)(?![0-9])")
# Action SHA-pin comments (uses: x/y@<40hex> # vX.Y.Z) name the
# action's version, not A-Check's -- same-major pins included.
ACTION_PIN_CTX = re.compile(r"@[0-9a-f]{40}\s*#\s*$")


def main():
    root = pathlib.Path("rust/integration/Cargo.toml").read_text(encoding="utf-8")
    m = re.search(r'^version\s*=\s*"([0-9]+\.[0-9]+\.[0-9]+)"', root, re.M)
    if not m:
        sys.exit("ERROR: version not found in rust/integration/Cargo.toml")
    ver = m.group(1)
    major = int(ver.split(".")[0])
    bad = []
    skip = {".git", "__pycache__", ".ruff_cache", "target"}
    # H15: never scan binary assets as text (32 PNG/WebP/ICNS
    # blobs decoded with replace could false-hit or mask); the
    # PNG gate validates those structurally instead.
    binary_ext = {".png", ".webp", ".icns", ".jpg", ".jpeg", ".gif",
                  ".ico", ".pdf", ".zip", ".gz", ".xz", ".bz2", ".7z",
                  ".exe", ".dll", ".dylib", ".so", ".o", ".a", ".bin",
                  ".woff", ".woff2", ".ttf", ".otf", ".mp3", ".mp4"}
    for p in sorted(pathlib.Path(".").rglob("*")):
        if not p.is_file() or any(part in skip for part in p.parts):
            continue
        if p.suffix.lower() in binary_ext:
            continue
        if p.as_posix() == SELF:
            continue
        # 自审2 P-8: one bad UTF-8 byte must not exempt the whole file
        # (a stale version could hide behind it); decode with replace.
        try:
            raw = p.read_bytes()
        except OSError:
            continue
        if b"\0" in raw[:8192]:
            continue  # binary content under a text-looking name
        text = raw.decode("utf-8", errors="replace")
        known = bool(KNOWN.match(p.as_posix()))
        # Dependency manifests name OTHER packages' versions: a
        # clap 4.5.0 in Cargo.lock / package.json is not a stale
        # A-Check string (same-major rule false-redded the gate).
        if p.name in ("Cargo.lock", "package.json", "package-lock.json",
                      "yarn.lock", "pnpm-lock.yaml"):
            continue
        if p.name == "Cargo.toml":
            # Only the [package] / [workspace.package] section is
            # this crate's own version; [dependencies] versions
            # belong to dependencies.
            keep, section = [], ""
            for line in text.splitlines(keepends=True):
                m = re.match(r"\s*\[([^\]]+)\]", line)
                if m:
                    section = m.group(1).strip()
                if section in ("package", "workspace.package"):
                    keep.append(line)
            text = "".join(keep)
        for hit in PAT.finditer(text):
            parts = hit.group(2).split(".")
            if len(parts) == 2:
                # Two-part vX.Y in a known file: stale if it is not the
                # current major.minor (bare X.Y elsewhere is too common
                # -- Python 3.11, TLS 1.3 -- to flag).
                if known and hit.group(1) and \
                        ".".join(parts) != ".".join(ver.split(".")[:2]) \
                        and not TOOL_CTX.search(
                            text[max(0, hit.start() - 32):hit.start()]):
                    bad.append(f"{p}: {hit.group(0)}")
                    break
                continue
            # Four-part tokens are IPv4 addresses (8.8.8.8 in every
            # README), indistinguishable from a 4-part version: not
            # flagged (documented residual).
            if len(parts) != 3 or hit.group(2) == ver:
                continue
            tok_major = int(parts[0])
            if TOOL_CTX.search(text[max(0, hit.start() - 32):hit.start()]):
                continue
            if ACTION_PIN_CTX.search(
                    text[max(0, hit.start() - 48):hit.start()]):
                continue
            if tok_major == major or known or (
                    tok_major < major and hit.group(1)):
                bad.append(f"{p}: {hit.group(0)}")
                break
    # H15: Cargo.lock is skipped by the token scan (dependency
    # versions), but the workspace members' own lock entries must
    # equal their Cargo.toml versions -- a bump that never
    # regenerated the lock shipped a stale acheck-rs version
    # string in the lockfile with every gate green.
    lock_path = pathlib.Path("rust/Cargo.lock")
    try:
        lock_text = lock_path.read_text(encoding="utf-8")
    except OSError:
        bad.append("rust/Cargo.lock: missing (lock version assertion)")
        lock_text = ""
    lock_versions = {}
    for block in lock_text.split("[[package]]")[1:]:
        name = re.search(r'^name\s*=\s*"([^"]+)"', block, re.M)
        lver = re.search(r'^version\s*=\s*"([^"]+)"', block, re.M)
        if name and lver:
            lock_versions.setdefault(name.group(1), set()).add(lver.group(1))
    for manifest in sorted(pathlib.Path("rust").glob("*/Cargo.toml")):
        mtext = manifest.read_text(encoding="utf-8", errors="replace")
        pkg = re.search(r"\[package\](.*?)(?=\n\[|\Z)", mtext, re.S)
        if not pkg:
            continue
        name = re.search(r'^name\s*=\s*"([^"]+)"', pkg.group(1), re.M)
        mver = re.search(r'^version\s*=\s*"([^"]+)"', pkg.group(1), re.M)
        if not name or not mver:
            continue
        got = lock_versions.get(name.group(1), set())
        if got != {mver.group(1)}:
            bad.append(
                f"rust/Cargo.lock: {name.group(1)} lock version "
                f"{sorted(got) or 'absent'} != {manifest} {mver.group(1)}")
    if lock_versions.get("acheck-rs") != {ver}:
        bad.append(f"rust/Cargo.lock: acheck-rs != VERSION {ver}")
    # M3: existence, not just absence of stale tokens -- deleting the
    # README badge / Formula version / plist field used to pass green.
    def _need(path, needle, what):
        try:
            t = pathlib.Path(path).read_text(encoding="utf-8",
                                             errors="replace")
        except OSError:
            bad.append(f"{path}: missing ({what})")
            return
        if needle not in t:
            bad.append(f"{path}: no {what} ({needle!r})")

    for _readme in ("README.md", "README.zh.md", "README.zh-TW.md",
                    "README.ja.md", "README.ru.md", "README.fa.md"):
        _need(_readme, "v" + ver, "current version badge/link")
    _need("Formula/a-check.rb", 'version "%s"' % ver, "formula version")
    _need("Formula/a-check.rb", "v%s.tar.gz" % ver, "formula url tag")
    _need("A-Check.app/Contents/Info.plist", ver, "plist version")
    _need("rust/integration/Cargo.toml", 'version = "%s"' % ver,
          "integration crate version")
    if bad:
        print("ERROR: stale version strings (expected %s):" % ver)
        for b in bad[:20]:
            print("  - " + b)
        return 1
    print(f"OK: all version strings are {ver}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
