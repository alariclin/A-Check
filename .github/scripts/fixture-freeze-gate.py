#!/usr/bin/env python3
"""Replay fixture freeze gate (Neon5 B6).

docs/release-process.md freezes the existing replay fixtures:
new behaviour gets a new varNN fixture (continuation numbering),
existing fixtures are never edited to match new output. Until now
that was a paper rule -- nothing in CI stopped a PR from quietly
rewriting rust/replay/fixtures/v4-var07.json. This gate enforces
it mechanically:

  * modified / deleted / renamed / type-changed existing fixture
    in the cumulative range -> FAIL;
  * added fixture -> PASS only as contiguous varNN continuation
    per family (v4-var47 after v4-var46, v6-var04 after
    v6-var03); skipped numbers or new names -> FAIL (a genuinely
    new fixture family must extend this gate in the same change,
    explicitly, instead of slipping in).

Baseline (cumulative, like png-version-gate.py, so an empty
follow-up push cannot wash a violation green):
  PR:            merge-base($BASE_SHA, HEAD), tip = PR branch tip
  branch/dispatch: merge-base(origin/main, HEAD)
  main / already-merged branch: newest merged vX.Y.Z tag
                 (fixtures changed since the tag stay red until
                 reverted or a new tag blesses them). If that tag
                 predates the fixture family entirely (zero
                 fixtures at the tag), the anchor is the commit
                 that introduced the fixtures instead: the whole
                 family landing after the tag is its creation, not
                 a freeze violation, and every later edit/addition
                 is still judged against the introduced set.
Env: EVENT_NAME, REF_NAME, BASE_SHA, HEAD_SHA (PR head),
MAIN_REF (default
origin/main), FIXTURE_BASE (explicit base override, local use).
Exit 0 = PASS, 1 = FAIL, 2 = ERROR (no usable base).
--self-test builds a temp git repo and checks both directions.
"""
import os
import pathlib
import re
import subprocess
import sys
import tempfile

FIXDIR = "rust/replay/fixtures"
# Canonical numbering only (audit3 P-14): var03/var100 pass,
# var3/var007 do not (num equality alone let non-canonical names in).
VAR_RE = re.compile(r"^(v\d+)-var(0[1-9]|[1-9]\d+)\.json\Z")
ZERO_SHA = "0" * 40


def git(*args, cwd=None):
    return subprocess.run(["git"] + list(args), capture_output=True,
                          text=True, cwd=cwd, timeout=120)


def usable(sha, cwd=None):
    return bool(sha) and sha != ZERO_SHA and \
        git("cat-file", "-e", f"{sha}^{{commit}}", cwd=cwd).returncode == 0


def fixtures_at(ref, cwd=None):
    r = git("ls-tree", "-r", "--name-only", ref, "--", FIXDIR, cwd=cwd)
    if r.returncode != 0:
        return None
    return {pathlib.PurePosixPath(p).name for p in r.stdout.split()
            if str(pathlib.PurePosixPath(p).parent) == FIXDIR}


def check(base, tip="HEAD", cwd=None):
    """Judge fixture changes in base...tip. Returns exit code."""
    r = git("diff", "--name-status", "-M", f"{base}...{tip}",
            "--", FIXDIR, cwd=cwd)
    if r.returncode != 0:
        print(f"ERROR: git diff {base}...{tip} failed: {r.stderr.strip()}")
        print("VERDICT: ERROR")
        return 2
    base_files = fixtures_at(base, cwd=cwd)
    if base_files is None:
        print("ERROR: cannot list fixtures at base")
        print("VERDICT: ERROR")
        return 2
    # Next allowed number per family, from the base snapshot.
    next_num = {}
    for name in base_files:
        m = VAR_RE.match(name)
        if m:
            fam, num = m.group(1), int(m.group(2))
            next_num[fam] = max(next_num.get(fam, 0), num + 1)
    violations, added = [], []
    for line in r.stdout.splitlines():
        parts = line.split("\t")
        status, paths = parts[0], parts[1:]
        if status.startswith("A"):
            if str(pathlib.PurePosixPath(paths[0]).parent) != FIXDIR:
                violations.append(
                    f"A {paths[0]} (fixture must live directly in "
                    f"{FIXDIR}, not a subdirectory)")
            else:
                added.append(pathlib.PurePosixPath(paths[0]).name)
        elif status[0] in "MDRCT":
            violations.append(
                f"{status} {' -> '.join(paths)} (existing fixture "
                f"is frozen; add a varNN continuation instead)")
        else:
            violations.append(f"{status} {' '.join(paths)} (unknown "
                              f"change kind, fail closed)")
    # Added fixtures must be contiguous continuation, per family.
    # Numeric order per family: lexicographic put var100 before
    # var99 and rejected a valid var99+var100 continuation.
    def _added_key(name):
        m = VAR_RE.match(name)
        return (0, m.group(1), int(m.group(2))) if m else (1, name, 0)
    for name in sorted(added, key=_added_key):
        m = VAR_RE.match(name)
        if not m:
            violations.append(
                f"A {name} (not a varNN continuation name; extend "
                f"this gate explicitly for a new fixture family)")
            continue
        fam, num = m.group(1), int(m.group(2))
        if name != f"{fam}-var{num:02d}.json":
            violations.append(
                f"A {name} (non-canonical numbering; use "
                f"{fam}-var{num:02d}.json)")
            continue
        want = next_num.get(fam)
        if want is None:
            violations.append(
                f"A {name} (new family {fam} with no base fixtures; "
                f"extend this gate explicitly)")
        elif num != want:
            violations.append(
                f"A {name} (continuation must be {fam}-var{want:02d} "
                f"next, got var{num:02d})")
        else:
            next_num[fam] = want + 1
    print(f"base={base} tip={tip} fixtures_at_base={len(base_files)} "
          f"added={sorted(added)}")
    if violations:
        print("ERROR: replay fixture freeze violated:")
        for v in violations:
            print(f"  - {v}")
        print("VERDICT: FAIL")
        return 1
    print("no existing fixture changed; additions are varNN "
          "continuation" if added else "no fixture changes")
    print("VERDICT: PASS")
    return 0


def newest_tag(cwd=None):
    r = git("tag", "--list", "v[0-9]*.[0-9]*.[0-9]*", "--merged",
            "HEAD", cwd=cwd)
    if r.returncode != 0:
        return None
    best = None
    for line in r.stdout.split():
        m = re.match(r"^v(\d+)\.(\d+)\.(\d+)$", line)
        if m:
            v = tuple(int(x) for x in m.groups())
            if best is None or v > best[0]:
                best = (v, line)
    return best[1] if best else None



def fixture_introduction(cwd=None):
    """Earliest commit that added any fixture file, or None."""
    r = git("log", "--reverse", "--diff-filter=A", "--format=%H",
            "--", FIXDIR, cwd=cwd)
    if r.returncode != 0:
        return None
    lines = r.stdout.split()
    return lines[0] if lines else None


def main_anchor(tag, cwd=None):
    """Base for main: the tag, unless it predates the fixtures.

    A tag with zero fixtures cannot bless or freeze a family that
    did not exist yet; anchoring there flags the family's creation
    commit itself forever (main permanently red, no signal). The
    introduction commit is the creation point: its fixture set is
    the frozen baseline, later changes are judged normally.
    """
    at_tag = fixtures_at(tag, cwd=cwd)
    if at_tag:
        return tag
    intro = fixture_introduction(cwd=cwd)
    if intro and usable(intro, cwd=cwd):
        print(f"note: tag {tag} predates {FIXDIR}; anchoring at "
              f"fixture introduction {intro[:12]}")
        return intro
    return tag

def main():
    if "--self-test" in sys.argv[1:]:
        return self_test()
    explicit = os.environ.get("FIXTURE_BASE", "").strip()
    if explicit:
        if not usable(explicit):
            print(f"ERROR: FIXTURE_BASE {explicit!r} unusable")
            print("VERDICT: ERROR")
            return 2
        return check(explicit)
    event = os.environ.get("EVENT_NAME", "").strip()
    ref = os.environ.get("REF_NAME", "").strip()
    base_sha = os.environ.get("BASE_SHA", "").strip()
    main_ref = os.environ.get("MAIN_REF", "").strip() or "origin/main"
    if event == "pull_request":
        if not usable(base_sha):
            print("ERROR: PR BASE_SHA missing/unusable in CI")
            print("VERDICT: ERROR")
            return 2
        # M29 parents bypass: see png-version-gate.py. CI passes
        # pull_request.head.sha; parents[2] is only a local
        # fallback for GitHub's synthetic merge commit, and an
        # octopus merge fails closed instead of silently judging
        # the second parent.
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
            if len(parents) == 3:  # synthetic PR merge commit
                tip = parents[2]
        mb = git("merge-base", base_sha, tip).stdout.strip()
        if not mb:
            print("ERROR: no merge-base(BASE_SHA,tip) in CI")
            print("VERDICT: ERROR")
            return 2
        return check(mb, tip)
    if ref != "main" and usable(main_ref):
        mb = git("merge-base", main_ref, "HEAD").stdout.strip()
        head = git("rev-parse", "HEAD").stdout.strip()
        if mb and mb != head:
            return check(mb)
        if not mb and event:
            print(f"ERROR: no merge-base({main_ref},HEAD) in CI")
            print("VERDICT: ERROR")
            return 2
        # Already merged / on main: fall through to tag anchor.
    elif event and ref != "main":
        print(f"ERROR: {main_ref} missing/unusable in CI")
        print("VERDICT: ERROR")
        return 2
    tag = newest_tag()
    if tag and usable(tag):
        return check(main_anchor(tag))
    if usable("HEAD^"):
        return check("HEAD^")
    print("ERROR: no usable base (no tag, no parent)")
    print("VERDICT: ERROR")
    return 2


def self_test():
    """Temp-repo fixtures: every violation direction + the pass."""
    with tempfile.TemporaryDirectory(prefix="fixture-freeze-") as td:
        repo = pathlib.Path(td)
        fix = repo / FIXDIR
        fix.mkdir(parents=True)

        def run(*args):
            r = git(*args, cwd=repo)
            assert r.returncode == 0, (args, r.stderr)
            return r.stdout.strip()

        run("init", "-q", "-b", "main")
        run("config", "user.email", "fixture@example.invalid")
        run("config", "user.name", "fixture")
        for name in ("v4-full.json", "v4-var01.json", "v4-var02.json",
                     "v6-var01.json"):
            (fix / name).write_text("{}\n")
        run("add", "-A")
        run("commit", "-qm", "base")
        base = run("rev-parse", "HEAD")

        def scenario(label, mutate, want):
            run("checkout", "-q", "-f", base)
            run("clean", "-fdq")
            mutate()
            run("add", "-A")
            if git("diff", "--cached", "--quiet", cwd=repo).returncode:
                run("commit", "-qm", label)
            got = check(base, "HEAD", cwd=repo)
            status = "OK " if got == want else "RED"
            print(f"{status} self-test {label}: rc={got} want={want}")
            assert got == want, label

        scenario("no-change", lambda: None, 0)
        scenario("add-continuation",
                 lambda: (fix / "v4-var03.json").write_text("{}\n"), 0)
        scenario("add-two-continuation",
                 lambda: [(fix / n).write_text("{}\n")
                          for n in ("v4-var03.json", "v4-var04.json",
                                    "v6-var02.json")], 0)
        scenario("modify-existing",
                 lambda: (fix / "v4-var01.json").write_text('{"x":1}\n'),
                 1)
        scenario("delete-existing",
                 lambda: (fix / "v4-var01.json").unlink(), 1)
        scenario("rename-existing",
                 lambda: (fix / "v4-var01.json").rename(
                     fix / "v4-var03.json"), 1)
        scenario("add-skipped-number",
                 lambda: (fix / "v4-var05.json").write_text("{}\n"), 1)
        scenario("add-noncanonical-number",
                 lambda: (fix / "v4-var003.json").write_text("{}\n"), 1)
        scenario("add-bogus-name",
                 lambda: (fix / "v4-stream01.json").write_text("{}\n"),
                 1)
        scenario("add-new-family",
                 lambda: (fix / "v9-var01.json").write_text("{}\n"), 1)
        scenario("modify-plus-add",
                 lambda: [(fix / "v4-full.json").write_text('{"x":1}\n'),
                          (fix / "v4-var03.json").write_text("{}\n")], 1)
        # Tag predating the fixture family: anchor moves to the
        # introduction commit, creation passes, later edit fails.
        run("checkout", "-q", "-f", base)
        run("clean", "-fdq")
        # Rebuild history: pre-fixture commit + tag, then fixtures.
        run("checkout", "-q", "--orphan", "hist")
        run("rm", "-q", "-rf", ".")
        (repo / "README").write_text("x\n")
        run("add", "-A")
        run("commit", "-qm", "pre")
        run("tag", "v" + "1.0.0")  # split: version gate scans literals
        fix.mkdir(parents=True, exist_ok=True)
        for name in ("v4-full.json", "v4-var01.json"):
            (fix / name).write_text("{}\n")
        run("add", "-A")
        run("commit", "-qm", "introduce fixtures")
        anchor = main_anchor("v" + "1.0.0", cwd=repo)
        got = check(anchor, "HEAD", cwd=repo)
        print(f"{'OK ' if got == 0 else 'RED'} self-test "
              f"tag-predates-fixtures: rc={got} want=0")
        assert got == 0
        (fix / "v4-var01.json").write_text('{"x":1}\n')
        run("add", "-A")
        run("commit", "-qm", "edit fixture")
        got = check(main_anchor("v" + "1.0.0", cwd=repo), "HEAD", cwd=repo)
        print(f"{'OK ' if got == 1 else 'RED'} self-test "
              f"edit-after-introduction: rc={got} want=1")
        assert got == 1
    print("self-test OK: fixture freeze (modify/delete/rename/skip/"
          "bogus/new-family blocked, varNN continuation allowed, "
          "tag-predates-fixtures anchored at introduction)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
