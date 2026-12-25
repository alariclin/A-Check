#!/usr/bin/env python3
"""PNG version gate: report/ipv6/menu/scope screenshots follow a VERSION bump.

N-31 redesign (cumulative baseline on every run, not per-push range):
The old gate compared VERSION between the push/PR range endpoints, so a
bump pushed without PNGs failed once and the next empty push compared
equal and passed vacuously; a new branch's first push (before=ZERO_SHA)
and workflow_dispatch had no usable base and errored. Now:

  1. Existence + validity first: all 30 PNGs must exist at HEAD and be
     real PNGs (signature + IHDR, >=100x100), even when VERSION did
     not change (deletion/truncation/empty file is caught; M2).
  2. Branch / PR / dispatch-on-branch: base = merge-base(origin/main,
     HEAD) (PR: merge-base($BASE_SHA, HEAD)), recomputed every run.
     If VERSION at base != VERSION at HEAD, all 24 follow PNGs
     (report/ipv6/menu/scope -- all show the version) must change
     in base...HEAD. An empty follow-up push cannot wash the failure
     green because the cumulative range still contains the bump.
  3. main (push or dispatch): if VERSION equals the newest vX.Y.Z tag
     merged into HEAD, the bump is released and the gate is vacuous
     (existence still checked). Otherwise base = the newest first-parent
     ancestor whose VERSION differs from HEAD's (the pre-bump commit);
     all 24 follow PNGs must change in base...HEAD. Direct-to-main bumps
     therefore stay red on every push until PNGs land, and a manual
     dispatch on main is a real check, not an automatic pass.
  4. Already-merged branch (merge-base == HEAD) falls through to the
     main cumulative check instead of passing vacuously.

Env: EVENT_NAME, REF_NAME (github.event_name / github.ref_name),
BASE_SHA (PR base), HEAD_SHA (PR head, authoritative tip),
BEFORE_SHA (legacy local fallback only),
MAIN_REF (default origin/main; fixture override).
Exit 0 = PASS, 1 = FAIL, 2 = ERROR (no usable base / no VERSION).
Prints a VERDICT line in all cases.
"""
import os
import re
import struct
import zlib
import subprocess
import sys

PNGS = [f"docs/showcase-{kind}-{lang}.png"
        for kind in ("report", "ipv6", "menu", "scope")
        for lang in ("en", "zh", "zh-TW", "ja", "ru", "fa")]
# Existence+validity covers every README-referenced screenshot (5
# kinds x 6 langs); report/ipv6/menu/scope above must follow a
# VERSION bump (all four carry the version -- scope was wrongly
# exempted until the 2026-12-19 exhaustive audit found it two
# releases stale; batch shows no version and is existence/validity
# only -- see docs/release-process.md).
ALL_PNGS = [f"docs/showcase-{kind}-{lang}.png"
            for kind in ("menu", "report", "ipv6", "scope", "batch")
            for lang in ("en", "zh", "zh-TW", "ja", "ru", "fa")]
VER_RE = re.compile(r'^version\s*=\s*"([0-9]+\.[0-9]+\.[0-9]+)"', re.M)
TAG_RE = re.compile(r"^v([0-9]+)\.([0-9]+)\.([0-9]+)\Z")
ZERO_SHA = "0" * 40


def git(*args):
    return subprocess.run(["git"] + list(args), capture_output=True,
                          text=True, timeout=120)


def version_at(ref):
    # version sits near the top of Cargo.toml; head chunk first.
    # Read a head chunk first, fall back to the full blob.
    try:
        proc = subprocess.Popen(["git", "cat-file", "blob",
                                 f"{ref}:rust/integration/Cargo.toml"],
                                stdout=subprocess.PIPE,
                                stderr=subprocess.DEVNULL)
        head = proc.stdout.read(16384)
        proc.kill()
        proc.wait(timeout=10)
        proc.stdout.close()
    except (OSError, subprocess.SubprocessError):
        return None
    m = VER_RE.search(head.decode("utf-8", "replace"))
    if m:
        return m.group(1)
    r = git("show", f"{ref}:rust/integration/Cargo.toml")
    if r.returncode != 0:
        return None
    m = VER_RE.search(r.stdout)
    return m.group(1) if m else None


def usable(sha):
    return bool(sha) and sha != ZERO_SHA and \
        git("cat-file", "-e", f"{sha}^{{commit}}").returncode == 0


def changed_files(base, tip="HEAD"):
    """Files changed in base...tip; base None = empty tree (all files)."""
    if base is None:
        r = git("ls-tree", "-r", "--name-only", tip)
    else:
        r = git("diff", "--name-only", f"{base}...{tip}")
    if r.returncode != 0:
        return None
    return set(r.stdout.split())


def check_range(base, base_ver, head_ver, how, tip="HEAD"):
    print(f"base: {base or '(root)'} (via {how})")
    print(f"VERSION: base={base_ver} HEAD={head_ver}")
    if base_ver == head_ver:
        print("no VERSION change in cumulative range; gate vacuous")
        print("VERDICT: PASS")
        return 0
    # v4150F: screenshots must follow the LAST VERSION bump in the
    # range, not just any bump: V0->V1 with PNGs then V1->V2 without
    # must fail even though the cumulative range contains PNG changes.
    # Walk first-parent history from tip to the newest commit whose
    # VERSION differs from HEAD's (the pre-last-bump commit); PNGs
    # must change after it. Bump+PNGs in one commit still passes
    # (that commit is after the pre-bump commit).
    shot_base = base
    if base is not None:
        r = git("log", "--first-parent", "--format=%H",
                f"{base}..{tip}")
        if r.returncode != 0:
            # M2: silently keeping the wider base made the changed set
            # bigger and the gate easier to pass (fail-open). Error.
            print("ERROR: git log failed for cumulative range")
            print("VERDICT: ERROR")
            return 2
        for sha in r.stdout.split():
            if version_at(sha) != head_ver:
                shot_base = sha
                break
    changed = changed_files(shot_base, tip)
    if changed is None:
        print("ERROR: git diff failed")
        print("VERDICT: ERROR")
        return 2
    missing = [p for p in PNGS if p not in changed]
    if missing:
        print(f"ERROR: VERSION changed {base_ver} -> {head_ver} but "
              f"{len(missing)}/{len(PNGS)} showcase PNGs were not "
              f"changed in the cumulative range:")
        for p in missing:
            print(f"  - {p}")
        print("VERDICT: FAIL")
        return 1
    print(f"VERSION changed {base_ver} -> {head_ver} and all "
          f"{len(PNGS)} report/ipv6/menu/scope PNGs changed in "
          "cumulative range")
    print("VERDICT: PASS")
    return 0


def newest_tag_version():
    r = git("tag", "--list", "v[0-9]*.[0-9]*.[0-9]*", "--merged", "HEAD")
    if r.returncode != 0:
        return None
    best = None
    for line in r.stdout.split():
        m = TAG_RE.match(line)
        if m:
            v = tuple(int(x) for x in m.groups())
            if best is None or v > best:
                best = v
    return ".".join(str(x) for x in best) if best else None


def main_cumulative(head_ver, how):
    """Direct-main / dispatch-on-main / merged-branch cumulative check."""
    tag_ver = newest_tag_version()
    if tag_ver == head_ver:
        # v4150F: tag name alone does not vacate the gate -- a merge
        # that kept main's old PNGs while taking the new VERSION
        # would pass on the reachable tag. Vacuous only when HEAD's
        # PNG blobs are exactly the tagged snapshot's; otherwise
        # fall through to the pre-bump cumulative check.
        # One rev-parse for all blobs (per-file git spawns dominated
        # the gate's wall time).
        _refs = [f"HEAD:{p}" for p in PNGS] + \
            [f"v{tag_ver}:{p}" for p in PNGS]
        _r = git("rev-parse", *_refs)
        _blobs = _r.stdout.split()
        if _r.returncode == 0 and len(_blobs) == 2 * len(PNGS) and \
                _blobs[:len(PNGS)] == _blobs[len(PNGS):]:
            print(f"VERSION {head_ver} == newest merged tag "
                  f"v{tag_ver} and PNGs match the tag snapshot; "
                  "bump already released, gate vacuous")
            print("VERDICT: PASS")
            return 0
        print(f"VERSION {head_ver} == newest merged tag v{tag_ver} "
              "but PNGs differ from the tag snapshot; "
              "running cumulative check")
    # Walk first-parent history to the pre-bump commit.
    r = git("log", "--first-parent", "--format=%H", "HEAD")
    if r.returncode != 0:
        print("ERROR: git log failed")
        print("VERDICT: ERROR")
        return 2
    for sha in r.stdout.split():
        v = version_at(sha)
        if v is not None and v != head_ver:
            return check_range(sha, v, head_ver, how + "+pre-bump")
    # VERSION introduced at the root commit: everything is "changed".
    return check_range(None, None, head_ver, how + "+root")


def invalid_pngs(paths):
    """Paths whose HEAD blob is not a real PNG (M2).

    Existence alone let an empty/truncated/wrong file pass; blobs are
    read from HEAD (one cat-file --batch for all) so a dirty working
    tree cannot mask it. Signature + IHDR + >=100x100 required.
    """
    try:
        proc = subprocess.run(
            ["git", "cat-file", "--batch"],
            input="".join(f"HEAD:{p}\n" for p in paths).encode(),
            capture_output=True, timeout=120)
    except (OSError, subprocess.SubprocessError):
        return list(paths)
    out, pos, bad = proc.stdout, 0, []
    for i, path in enumerate(paths):
        nl = out.find(b"\n", pos)
        if nl < 0:
            # Sweep-A A7: truncated output — only the current and
            # later paths are unverified; indexing by len(bad)
            # also flagged already-verified PNGs as invalid.
            return bad + list(paths[i:])
        header = out[pos:nl].split()
        pos = nl + 1
        if len(header) < 3 or header[1] != b"blob":
            bad.append(path)
            continue
        size = int(header[2])
        data = out[pos:pos + size]
        pos += size + 1  # blob + trailing LF
        if not png_structure_ok(data):
            bad.append(path)
    return bad


def png_structure_ok(data):
    """Full chunk walk (M29): signature + IHDR >=100x100 alone let
    a truncated file (no IDAT/IEND), a bad-CRC chunk, or trailing
    garbage after IEND pass as a valid screenshot. Require:
    IHDR first, >=1 IDAT, every chunk CRC32 correct, IEND last
    and exactly at EOF."""
    if len(data) < 33 or data[:8] != b"\x89PNG\r\n\x1a\n":
        return False
    pos, seen_idat, first = 8, False, True
    while pos < len(data):
        if pos + 8 > len(data):
            return False
        length = int.from_bytes(data[pos:pos + 4], "big")
        ctype = data[pos + 4:pos + 8]
        end = pos + 8 + length
        if end + 4 > len(data):
            return False
        crc_stored = int.from_bytes(data[end:end + 4], "big")
        if zlib.crc32(data[pos + 4:end]) & 0xFFFFFFFF != crc_stored:
            return False
        if first and ctype != b"IHDR":
            return False
        if ctype == b"IHDR":
            if length != 13:
                return False
            w = int.from_bytes(data[pos + 8:pos + 12], "big")
            h = int.from_bytes(data[pos + 12:pos + 16], "big")
            if w < 100 or h < 100:
                return False
        elif ctype == b"IDAT":
            seen_idat = True
        elif ctype == b"IEND":
            return seen_idat and length == 0 and end + 4 == len(data)
        first = False
        pos = end + 4
    return False  # EOF without IEND


def main():
    # 1. Existence + validity first, before any vacuous early return.
    _tree = git("ls-tree", "-r", "--name-only", "HEAD", "docs/")
    _present = set(_tree.stdout.split()) \
        if _tree.returncode == 0 else set()
    gone = [p for p in ALL_PNGS if p not in _present]
    if gone:
        print(f"ERROR: {len(gone)}/30 showcase PNGs missing at HEAD:")
        for p in gone:
            print(f"  - {p}")
        print("VERDICT: FAIL")
        return 1
    invalid = invalid_pngs(ALL_PNGS)
    if invalid:
        print(f"ERROR: {len(invalid)}/30 showcase PNGs at HEAD are "
              "not valid PNGs (signature/IHDR/IDAT/IEND/CRC):")
        for p in invalid:
            print(f"  - {p}")
        print("VERDICT: FAIL")
        return 1
    head_ver = version_at("HEAD")
    if head_ver is None:
        print("ERROR: version not found in rust/integration/Cargo.toml at HEAD")
        print("VERDICT: ERROR")
        return 2

    event = os.environ.get("EVENT_NAME", "").strip()
    ref = os.environ.get("REF_NAME", "").strip()
    base_sha = os.environ.get("BASE_SHA", "").strip()
    before_sha = os.environ.get("BEFORE_SHA", "").strip()
    main_ref = os.environ.get("MAIN_REF", "").strip() or "origin/main"

    if event:
        # v4150F: CI fail-closed. A missing/unusable baseline is an
        # ERROR, never a fallback to an unrelated range (origin/main
        # for a PR against another branch, or BEFORE_SHA washing a
        # missing-PNG bump green on the next same-version push).
        if event == "pull_request":
            if not usable(base_sha):
                print("ERROR: PR BASE_SHA missing/unusable in CI")
                print("VERDICT: ERROR")
                return 2
            # M29 parents bypass: parents[2] is only the PR head
            # for GitHub's synthetic merge commit. A PR head that
            # is itself a merge commit (checked out directly)
            # made tip jump to its second parent, skipping the
            # head's own changes. CI passes the authoritative
            # pull_request.head.sha; parents are a local fallback
            # and an octopus merge fails closed.
            head_sha = os.environ.get("HEAD_SHA", "").strip()
            if usable(head_sha):
                tip = head_sha
            else:
                tip = "HEAD"
                parents = git("rev-list", "--parents", "-n", "1",
                              "HEAD").stdout.split()
                if len(parents) > 3:
                    print("ERROR: octopus merge HEAD without HEAD_SHA; "
                          "cannot determine PR tip")
                    print("VERDICT: ERROR")
                    return 2
                if len(parents) == 3:
                    tip = parents[2]
            mb = git("merge-base", base_sha, tip).stdout.strip()
            if not mb:
                print("ERROR: no merge-base(BASE_SHA,tip) in CI")
                print("VERDICT: ERROR")
                return 2
            # Neon M4: judge the PR branch by its own tip VERSION, not
            # the synthetic merge commit's. When main bumped VERSION
            # (with PNGs) after the branch point, the merge commit
            # carries main's new VERSION while the branch never
            # bumped; version_at(HEAD) then demanded 12 PNG changes
            # from a branch that changed no version (false red).
            tip_ver = version_at(tip)
            if tip_ver is None:
                print("ERROR: version not found in rust/integration/Cargo.toml at PR tip")
                print("VERDICT: ERROR")
                return 2
            return check_range(mb, version_at(mb), tip_ver,
                               "merge-base(BASE_SHA,HEAD)", tip=tip)
        if ref == "main":
            return main_cumulative(head_ver, f"{event} on main")
        if not usable(main_ref):
            print(f"ERROR: {main_ref} missing/unusable in CI")
            print("VERDICT: ERROR")
            return 2
        mb = git("merge-base", main_ref, "HEAD").stdout.strip()
        head = git("rev-parse", "HEAD").stdout.strip()
        if not mb:
            print(f"ERROR: no merge-base({main_ref},HEAD) in CI")
            print("VERDICT: ERROR")
            return 2
        if mb == head:
            return main_cumulative(head_ver, "already-merged branch")
        return check_range(mb, version_at(mb), head_ver,
                           f"merge-base({main_ref},HEAD)")
    if ref == "main":
        return main_cumulative(head_ver, "local on main")
    if usable(main_ref):
        mb = git("merge-base", main_ref, "HEAD").stdout.strip()
        head = git("rev-parse", "HEAD").stdout.strip()
        if mb and mb != head:
            return check_range(mb, version_at(mb), head_ver,
                               f"merge-base({main_ref},HEAD)")
        if mb == head:
            return main_cumulative(head_ver, "already-merged branch")
    if usable(base_sha):
        mb = git("merge-base", base_sha, "HEAD").stdout.strip()
        if mb:
            return check_range(mb, version_at(mb), head_ver,
                               "merge-base(BASE_SHA,HEAD)")
    if usable(before_sha):
        # Legacy local use only (no EVENT_NAME); CI handled above.
        return check_range(before_sha, version_at(before_sha), head_ver,
                           "BEFORE_SHA (legacy)")
    print("ERROR: no usable base: need EVENT_NAME/REF_NAME with "
          f"{main_ref} fetched, or BASE_SHA/BEFORE_SHA")
    print("VERDICT: ERROR")
    return 2


if __name__ == "__main__":
    sys.exit(main())
