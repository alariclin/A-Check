#!/usr/bin/env python3
"""CLI byte-compare vs baseline: help/explain x6 langs, error/exit cases."""
import os, pathlib, subprocess, sys
ROOT = pathlib.Path(__file__).resolve().parents[2]
_repo_base = pathlib.Path(__file__).resolve().parents[2] / "acheck.py"
BASE = pathlib.Path(os.environ.get(
    "ACHECK_BASELINE",
    _repo_base if _repo_base.exists()
    else pathlib.Path.home() / "workspace/ipcheck-app/public/acheck.py"))
BIN = pathlib.Path(os.environ.get("ACHECK_RS", pathlib.Path(__file__).resolve().parents[1] / "target/release/acheck-rs"))
LANGS = ["--zh", "--zh-tw", "--en", "--ja", "--ru", "--fa"]
CASES = []
for lg in LANGS:
    CASES += [(f"help {lg}", ["--help", lg]), (f"explain {lg}", ["--explain", lg]),
              (f"explain-json {lg}", ["--explain", "--json", lg])]
CASES += [
    ("unknown", ["--act"]), ("unknown-json", ["--act", "--json"]),
    ("version-flag", ["--version"]), ("conflict-stack", ["--ipv4-only", "--ipv6-only"]),
    ("conflict-stack-json", ["--ipv4-only", "--ipv6-only", "--json"]),
    ("conflict-speed", ["--no-speed", "--with-speed"]),
    ("bare-json", ["--json"]), ("bad-ip-json", ["--json", "999.1.1.1"]),
    ("private-ip", ["192.168.1.1"]), ("private-ip-json", ["--json", "10.0.0.1"]),
    ("extra-pos", ["8.8.8.8", "1.1.1.1"]), ("proxy-bad", ["--proxy", "bad"]),
    ("proxy-bad-json", ["--proxy", "bad", "--json"]),
    ("proxy-onesided", ["--proxy", "127.0.0.1:1080", "--proxy-user", "u"]),
    ("batch-none", ["--batch", "junk"]), ("batch-none-json", ["--batch", "junk", "--json"]),
    ("shortcut-bad-choice", ["--shortcut", "bogus"]),
    ("names-missing", ["--names"]), ("help-precedence", ["--help", "--explain", "--active"]),
    ("explain-precedence", ["--explain", "--shortcut", "status"]),
    ("mode-conflict-help", ["--help", "--speed", "--batch", "x"]),
    ("no-tty-menu", []),
]
def run(cmd, env=None):
    p = subprocess.run(cmd, capture_output=True, timeout=60, stdin=subprocess.DEVNULL, env=env)
    # argparse "choose from" quoting changed across Python versions
    # (<=3.12 quotes choices, newer does not); normalize that one
    # version-dependent rendering on both sides.
    import re
    err = re.sub(rb"choose from (?:'[^']+'(?:, )?)+",
                 lambda m: b"choose from " + m.group(0)[len(b"choose from "):].replace(b"'", b""),
                 p.stderr)
    return p.returncode, p.stdout, err
def main():
    import hashlib
    commit = os.environ.get("ACHECK_BASELINE_COMMIT", "f01e357")
    print(f"baseline={commit} ({BASE} sha256:{hashlib.sha256(BASE.read_bytes()).hexdigest()[:12]}) rust=working-tree (binary={BIN})")
    env = dict(os.environ, NO_COLOR="1", ACHECK_NO_GEO_UPDATE="1")
    fails = 0
    for name, args in CASES:
        py = run([sys.executable, str(BASE)] + args, env)
        rs = run([str(BIN)] + args, env)
        ok = py == rs
        print(f"{'OK ' if ok else 'DIFF'} {name}: py rc={py[0]} rs rc={rs[0]} "
              f"stdout {len(py[1])}B/{len(rs[1])}B stderr {len(py[2])}B/{len(rs[2])}B")
        if not ok:
            fails += 1
            if py[1] != rs[1]:
                print("  py stdout:", py[1][:300])
                print("  rs stdout:", rs[1][:300])
            if py[2] != rs[2]:
                print("  py stderr:", py[2][:300])
                print("  rs stderr:", rs[2][:300])
    print(f"total {len(CASES)} fails {fails}")
    return 1 if fails else 0
if __name__ == "__main__":
    sys.exit(main())
