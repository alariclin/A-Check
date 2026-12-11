#!/usr/bin/env python3
"""Offline backtest evaluator skeleton (no network access).

Reads backtest/samples.jsonl (labelled rows only; placeholders are
skipped and counted) and a results JSONL produced by the build under
test, then reports verdict accuracy overall and per kind plus a
confusion summary, plus false-positive rate / recall for the flagged
(medium|high) class. Gate (Neon audit2): exit 3 when FPR > --max-fpr,
recall < --min-recall, accuracy < --min-accuracy, or results are
missing for labelled samples. Rows with expected_verdict=null are
type-only labels and are compared on type, excluded from FPR/recall.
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
    ap.add_argument("--max-fpr", type=float, default=0.10)
    ap.add_argument("--min-recall", type=float, default=0.80)
    ap.add_argument("--min-accuracy", type=float, default=0.0)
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
        if s.get("expected_verdict") is None:
            ok = r.get("type") == s.get("expected_type")
        else:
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
    flagged = {"medium", "high"}
    tp = fp = fn = tn = 0
    for s in labelled:
        r = results.get(s["id"])
        if r is None or s.get("expected_verdict") is None:
            continue
        want_pos = s["expected_verdict"] in flagged
        got_pos = r.get("verdict") in flagged
        tp += want_pos and got_pos; fp += got_pos and not want_pos
        fn += want_pos and not got_pos; tn += not want_pos and not got_pos
    false_positive_rate = fp / (fp + tn) if (fp + tn) else 0.0
    recall = tp / (tp + fn) if (tp + fn) else 1.0
    accuracy = total_ok / total if total else 0.0
    print("flagged-class: TP=%d FP=%d FN=%d TN=%d "
          "false_positive_rate=%.3f recall=%.3f accuracy=%.3f"
          % (tp, fp, fn, tn, false_positive_rate, recall, accuracy))
    breaches = []
    if missing:
        breaches.append("missing results: %d" % missing)
    if false_positive_rate > args.max_fpr:
        breaches.append("FPR %.3f > %.3f" % (false_positive_rate, args.max_fpr))
    if recall < args.min_recall:
        breaches.append("recall %.3f < %.3f" % (recall, args.min_recall))
    if accuracy < args.min_accuracy:
        breaches.append("accuracy %.3f < %.3f" % (accuracy, args.min_accuracy))
    if breaches:
        print("GATE FAIL: " + "; ".join(breaches))
        return 3
    print("GATE PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
