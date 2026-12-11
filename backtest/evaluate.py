#!/usr/bin/env python3
"""Offline backtest evaluator skeleton (no network access).

Reads backtest/samples.jsonl (labelled rows only; placeholders are
skipped and counted) and a results JSONL produced by the build under
test, then reports verdict accuracy overall and per kind plus a
confusion summary. Exit 0 always on well-formed input; the numbers are
the gate, judged by the human comparing runs.
"""
import argparse
import collections
import json
import pathlib
import sys


def load_jsonl(path):
    rows = []
    for line in pathlib.Path(path).read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line:
            rows.append(json.loads(line))
    return rows


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--samples", default=str(
        pathlib.Path(__file__).with_name("samples.jsonl")))
    ap.add_argument("--results", help="results JSONL from the build under test")
    args = ap.parse_args()

    samples = load_jsonl(args.samples)
    labelled = [s for s in samples if s.get("status") == "labelled"]
    placeholders = len(samples) - len(labelled)
    print("samples: %d total, %d labelled, %d placeholder （待填充）"
          % (len(samples), len(labelled), placeholders))
    if not labelled:
        print("nothing to evaluate yet: fill placeholders with verified IPs")
        return 0
    if not args.results:
        print("labelled samples present but no --results given; "
              "produce results with the build under test first")
        return 0
    results = {r["id"]: r for r in load_jsonl(args.results)}
    per_kind = collections.defaultdict(lambda: [0, 0])
    confusion = collections.Counter()
    missing = 0
    for s in labelled:
        r = results.get(s["id"])
        if r is None:
            missing += 1
            continue
        ok = r.get("verdict") == s.get("expected_verdict")
        per_kind[s["kind"]][0] += 1 if ok else 0
        per_kind[s["kind"]][1] += 1
        if not ok:
            confusion[(s.get("expected_verdict"), r.get("verdict"))] += 1
    total_ok = sum(v[0] for v in per_kind.values())
    total = sum(v[1] for v in per_kind.values())
    for kind in sorted(per_kind):
        ok, n = per_kind[kind]
        print("%-14s %d/%d (%.0f%%)" % (kind, ok, n, 100 * ok / n if n else 0))
    print("overall: %d/%d (%.1f%%), missing results: %d"
          % (total_ok, total, 100 * total_ok / total if total else 0, missing))
    for (want, got), n in sorted(confusion.items()):
        print("confusion: expected %s, got %s x%d" % (want, got, n))
    return 0


if __name__ == "__main__":
    sys.exit(main())
