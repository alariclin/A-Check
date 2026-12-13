#!/usr/bin/env python3
"""Same-host perf: py baseline vs acheck-rs (release gnu). Median of N."""
import json, os, statistics, subprocess, sys, time
from pathlib import Path
ROOT = Path(__file__).resolve().parent.parent
PY = [sys.executable, os.environ.get("ACHECK_BASELINE", str(ROOT.parent / "acheck.py"))]
RS = [os.environ.get("ACHECK_RS", str(ROOT / "target/release/acheck-rs"))]
RS_REPLAY = [os.environ.get("ACHECK_RS_REPLAY", RS[0])]
ENV = {**os.environ, "NO_COLOR": "1", "ACHECK_NO_GEO_UPDATE": "1"}
def bench(cmd, n=15, env=None):
    ts = []
    for _ in range(n):
        t0 = time.perf_counter()
        subprocess.run(cmd, capture_output=True, stdin=subprocess.DEVNULL, env=env or ENV, timeout=120)
        ts.append((time.perf_counter() - t0) * 1000)
    return statistics.median(ts), min(ts)
cases = [
    ("--help --en", ["--help", "--en"], None),
    ("--explain --en", ["--explain", "--en"], None),
    ("replay passive --json 8.8.8.8", ["--json", "8.8.8.8"],
     {**ENV, "ACHECK_REPLAY_FILE": str(ROOT / "replay/fixtures/v4-full.json")}),
]
out = {}
for name, args, env in cases:
    # py replay needs harness monkeypatch; only rs runs replay env, py passive would hit network -> skip py for replay
    rs = bench((RS_REPLAY if env else RS) + args, env=env)
    py = bench(PY + args) if env is None else None
    out[name] = {"py_ms": py, "rs_ms": rs}
    print(name, "py", py, "rs", rs, ("speedup %.1fx" % (py[0] / rs[0])) if py else "")
(ROOT / "replay/results").mkdir(parents=True, exist_ok=True)
(ROOT / "replay/results/bench.json").write_text(json.dumps(out, indent=2))
