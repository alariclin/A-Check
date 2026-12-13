#!/usr/bin/env python3
"""Peak RSS, same input both sides (Neon4 A3 / release gate 10).

Rust: release binary with replay feature, ACHECK_REPLAY_FILE=
v4-full fixture, `--json 8.8.8.8` (full passive pipeline offline).
Python: same fixture through run_replay.py's monkeypatched
baseline harness in a child process. Peak = ru_maxrss of the
child (Linux KiB), median+max of N runs. No /usr/bin/time needed.
Env: ACHECK_RS, ACHECK_BASELINE, RSS_RUNS (default 5).
"""
import json, os, pathlib, statistics, subprocess, sys

ROOT = pathlib.Path(__file__).resolve().parents[2]
BIN = os.environ.get("ACHECK_RS", str(ROOT / "rust/target/release/acheck-rs"))
FIX = pathlib.Path(__file__).parent / "fixtures/v4-full.json"
N = int(os.environ.get("RSS_RUNS", "5"))

# Each measurement in a fresh helper so RUSAGE_CHILDREN is per-run.
HELPER = r"""
import os, resource, subprocess, sys
cmd = sys.argv[1:]
env = dict(os.environ)
p = subprocess.run(cmd, capture_output=True, stdin=subprocess.DEVNULL, env=env, timeout=170)
assert p.returncode == 0, (cmd, p.returncode, p.stderr[:400])
print(resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss)
"""

PY_CHILD = r"""
import json, pathlib, sys
sys.path.insert(0, sys.argv[1])
from run_replay import py_run, FIX
fixture = json.loads((FIX / "v4-full.json").read_text(encoding="utf-8"))
out, _ = py_run(fixture)
print(json.dumps(out)[:80])
"""

def measure(cmd, env_extra):
    vals = []
    for _ in range(N):
        env = dict(os.environ, NO_COLOR="1", ACHECK_NO_GEO_UPDATE="1", **env_extra)
        p = subprocess.run([sys.executable, "-c", HELPER, *cmd],
                           capture_output=True, text=True, env=env, timeout=180)
        assert p.returncode == 0, p.stderr
        vals.append(int(p.stdout.strip()))
    return vals

def main():
    rs = measure([BIN, "--json", "8.8.8.8"], {"ACHECK_REPLAY_FILE": str(FIX)})
    py = measure([sys.executable, "-c", PY_CHILD, str(pathlib.Path(__file__).parent)], {})
    for name, vals in [("rust", rs), ("python", py)]:
        print(f"{name}: runs KiB={vals} median={statistics.median(vals):.0f} "
              f"max={max(vals)} ({max(vals)/1024:.1f} MiB)")
    ok = statistics.median(rs) <= statistics.median(py)
    print(f"gate10 rust_median<=python_median: {'OK' if ok else 'FAIL'}")
    return 0 if ok else 1

if __name__ == "__main__":
    sys.exit(main())
