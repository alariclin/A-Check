#!/usr/bin/env python3
"""Offline backtest evaluator skeleton (no network access).

Reads backtest/samples.jsonl (labelled rows only; placeholders are
skipped and counted) and a results JSONL produced by the build under
test, then reports verdict accuracy overall and per kind plus a
confusion summary, plus false-positive rate / recall for the flagged
(medium|high) class. Gate (Neon audit2, hardened Neon4 M-10): exit 3 when FPR >
--max-fpr, recall < --min-recall, accuracy < --min-accuracy
(defaults 0.10/0.80/0.80, all non-zero), a metric is NA (zero
denominator: no flagged positives, no negatives, or no scored
rows — NA never silently passes), or results are missing for
labelled samples. Rows with expected_verdict=null are
type-only labels and are compared on type, excluded from FPR/recall.
"""
import argparse
import collections
import json
import pathlib
import sys


# acheck.py emits localized verdict labels (STR verdict_* in six
# languages), not the clean/low/medium/high/insufficient codes used in
# samples.jsonl; map them (and common type synonyms) before comparing.
VERDICT_MAP = {
    "● 未发现明确风险信号": "clean", "● 轻微风险": "low",
    "● 中等风险": "medium", "● 高风险": "high", "● 证据不足": "insufficient",
    "● No clear risk signals": "clean", "● Minor risk": "low",
    "● Moderate risk": "medium", "● High risk": "high",
    "● Insufficient evidence": "insufficient",
    "● 未發現明確風險信號": "clean", "● 輕微風險": "low",
    "● 中等風險": "medium", "● 高風險": "high", "● 證據不足": "insufficient",
    "● 明確なリスクシグナルなし": "clean", "● 軽微なリスク": "low",
    "● 中程度のリスク": "medium", "● 高リスク": "high",
    "● 証拠不十分": "insufficient",
    "● Явных признаков риска нет": "clean", "● Незначительный риск": "low",
    "● Средний риск": "medium", "● Высокий риск": "high",
    "● Недостаточно данных": "insufficient",
    "● سیگنال خطر مشخصی یافت نشد": "clean", "● ریسک جزئی": "low",
    "● ریسک متوسط": "medium", "● ریسک بالا": "high",
    "● شواهد ناکافی": "insufficient",
}
TYPE_MAP = {"hosting": "datacenter", "dc": "datacenter",
            "data_center": "datacenter", "isp": "residential",
            "cellular": "mobile"}


def norm_verdict(v):
    return VERDICT_MAP.get(v, v)


def norm_type(t):
    t = str(t).strip().lower() if t is not None else None
    return TYPE_MAP.get(t, t)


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
    ap.add_argument("--min-accuracy", type=float, default=0.80)
    args = ap.parse_args()

    samples = load_jsonl(args.samples)
    labelled = [s for s in samples if s.get("status") == "labelled"]
    placeholders = len(samples) - len(labelled)
    print("samples: %d total, %d labelled, %d placeholder （待填充）"
          % (len(samples), len(labelled), placeholders))
    if not labelled:
        print("nothing to evaluate yet: fill placeholders with verified IPs")
        # Neon4 M-10 (GPT): results supplied against zero labelled
        # samples must not exit 0 as if the gate had passed.
        return 3 if args.results else 0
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
            # Neon4 M-10: type-only rows confuse on type, not verdict;
            # recording (None, verdict) hid what actually mismatched.
            want = "type:%s" % norm_type(s.get("expected_type"))
            got = "type:%s" % norm_type(r.get("type"))
        else:
            want = str(s.get("expected_verdict"))
            got = str(norm_verdict(r.get("verdict")))
        ok = want == got
        per_kind[s["kind"]][0] += 1 if ok else 0
        per_kind[s["kind"]][1] += 1
        if not ok:
            confusion[(want, got)] += 1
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
        got_pos = norm_verdict(r.get("verdict")) in flagged
        tp += want_pos and got_pos; fp += got_pos and not want_pos
        fn += want_pos and not got_pos; tn += not want_pos and not got_pos
    # Neon4 M-10: undefined metrics are NA and breach the gate;
    # defaulting recall=1.0/FPR=0.0 let an all-clean or all-flagged
    # sample set pass a gate it never actually exercised.
    false_positive_rate = fp / (fp + tn) if (fp + tn) else None
    recall = tp / (tp + fn) if (tp + fn) else None
    accuracy = total_ok / total if total else None
    def fmt(v):
        return "NA" if v is None else "%.3f" % v
    print("flagged-class: TP=%d FP=%d FN=%d TN=%d "
          "false_positive_rate=%s recall=%s accuracy=%s"
          % (tp, fp, fn, tn, fmt(false_positive_rate), fmt(recall),
             fmt(accuracy)))
    breaches = []
    if missing:
        breaches.append("missing results: %d" % missing)
    if false_positive_rate is None:
        breaches.append("FPR NA (no negative samples)")
    elif false_positive_rate > args.max_fpr:
        breaches.append("FPR %.3f > %.3f" % (false_positive_rate, args.max_fpr))
    if recall is None:
        breaches.append("recall NA (no flagged samples)")
    elif recall < args.min_recall:
        breaches.append("recall %.3f < %.3f" % (recall, args.min_recall))
    if accuracy is None:
        breaches.append("accuracy NA (no scored samples)")
    elif accuracy < args.min_accuracy:
        breaches.append("accuracy %.3f < %.3f" % (accuracy, args.min_accuracy))
    if breaches:
        print("GATE FAIL: " + "; ".join(breaches))
        return 3
    print("GATE PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
