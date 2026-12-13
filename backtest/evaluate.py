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

Neon4 A6: a purely type-only labelled set can never produce FPR/recall
(both NA), so the strict gate above is unpassable for it by
construction. --type-only is the explicit opt-in for that run shape:
it waives only the NA breaches, accuracy and missing results still
gate, and it is rejected (exit 3) if any labelled row carries an
expected_verdict, so it cannot be used to waive NA in a verdict run.
Default (no flag) is unchanged and strict.
"""
import argparse
import collections
import math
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
    for lineno, line in enumerate(
            pathlib.Path(path).read_text(encoding="utf-8").splitlines(), 1):
        line = line.strip()
        if line:
            row = json.loads(line)
            if not isinstance(row, dict):
                raise ValueError("%s:%d: row is not a JSON object"
                                 % (path, lineno))
            rows.append(row)
    return rows


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--samples", default=str(
        pathlib.Path(__file__).with_name("samples.jsonl")))
    ap.add_argument("--results", help="results JSONL from the build under test")
    ap.add_argument("--max-fpr", type=float, default=0.10)
    ap.add_argument("--min-recall", type=float, default=0.80)
    ap.add_argument("--min-accuracy", type=float, default=0.80)
    ap.add_argument("--type-only", action="store_true",
                    help="explicit type-only run: waive NA FPR/recall "
                         "breaches only (accuracy/missing still gate); "
                         "rejected if any labelled row has a verdict")
    ap.add_argument("--self-test", action="store_true",
                    help="run gate fixtures and exit")
    args = ap.parse_args()
    for _name in ("max_fpr", "min_recall", "min_accuracy"):
        _v = getattr(args, _name)
        if not math.isfinite(_v) or not 0.0 <= _v <= 1.0:
            ap.error("--%s must be a finite number in [0, 1], got %r"
                     % (_name.replace("_", "-"), _v))
    if args.self_test:
        return self_test()

    try:
        samples = load_jsonl(args.samples)
    except (OSError, ValueError) as exc:
        print("GATE FAIL: cannot load samples: %s" % exc)
        return 3
    # 自审2 P-6：status 拼写错误（如 "labeled"）旧版被当 placeholder
    # 静默排除、门照样 PASS。status 只许 labelled/placeholder。
    _bad_status = [s.get("status") for s in samples
                   if s.get("status") not in ("labelled", "placeholder")]
    if _bad_status:
        print("GATE FAIL: sample status must be labelled/placeholder, "
              "got %r" % (_bad_status[:5],))
        return 3
    labelled = [s for s in samples if s.get("status") == "labelled"]
    # expected_verdict 只许合法集（banana 旧版计入负类 TN 假 PASS）。
    _bad_verdict = [s.get("expected_verdict") for s in labelled
                    if s.get("expected_verdict") not in (
                        "clean", "low", "medium", "high",
                        "insufficient", None)]
    if _bad_verdict:
        print("GATE FAIL: expected_verdict outside "
              "clean/low/medium/high/insufficient/null: %r"
              % (_bad_verdict[:5],))
        return 3
    _ids = [s.get("id") for s in labelled]
    if any(not isinstance(i, (str, int)) or isinstance(i, bool)
           for i in _ids) or any(not isinstance(s.get("kind"), str)
                                  for s in labelled):
        print("GATE FAIL: labelled rows need an id and a string kind")
        return 3
    if len(set(_ids)) != len(_ids):
        print("GATE FAIL: duplicate labelled sample ids")
        return 3
    placeholders = len(samples) - len(labelled)
    print("samples: %d total, %d labelled, %d placeholder （待填充）"
          % (len(samples), len(labelled), placeholders))
    if not labelled:
        print("nothing to evaluate yet: fill placeholders with verified IPs")
        # Neon4 M-10 (GPT): results supplied against zero labelled
        # samples must not exit 0 as if the gate had passed.
        # Neon5 A6: an explicit --type-only gate run likewise must
        # not pass on an empty labelled set, results or not; the
        # bare skeleton invocation (no results, no flag) stays 0.
        return 3 if (args.results or args.type_only) else 0
    if not args.results:
        print("labelled samples present but no --results given; "
              "produce results with the build under test first")
        # An explicit --type-only gate run must not pass unevaluated.
        return 3 if args.type_only else 0
    try:
        _result_rows = load_jsonl(args.results)
    except (OSError, ValueError) as exc:
        print("GATE FAIL: cannot load results: %s" % exc)
        return 3
    _rids = [r.get("id") for r in _result_rows]
    if any(not isinstance(i, (str, int)) or isinstance(i, bool)
           for i in _rids):
        print("GATE FAIL: results rows need an id")
        return 3
    if len(set(_rids)) != len(_rids):
        print("GATE FAIL: duplicate result ids (later rows would "
              "silently overwrite earlier ones)")
        return 3
    results = {r["id"]: r for r in _result_rows}
    # 多余 result id（无对应 labelled 样本）旧版不报——结果集与样本集
    # 对不上须 breach，不能静默忽略。
    _extra_ids = [i for i in _rids if i not in set(_ids)]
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
    if _extra_ids:
        breaches.append("extra results with no labelled sample: %d (%r)"
                        % (len(_extra_ids), _extra_ids[:5]))
    if args.type_only and any(s.get("expected_verdict") is not None
                              for s in labelled):
        breaches.append("--type-only given but labelled rows carry "
                        "expected_verdict; NA waiver not applicable")
    if args.type_only and any(not norm_type(s.get("expected_type"))
                              for s in labelled):
        breaches.append("--type-only given but labelled rows lack a "
                        "usable expected_type")
    if false_positive_rate is None:
        if not args.type_only:
            breaches.append("FPR NA (no negative samples)")
    elif false_positive_rate > args.max_fpr:
        breaches.append("FPR %.3f > %.3f" % (false_positive_rate, args.max_fpr))
    if recall is None:
        if not args.type_only:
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
    if args.type_only:
        print("GATE PASS (type-only: NA FPR/recall waived by explicit "
              "--type-only; accuracy/missing gated)")
    else:
        print("GATE PASS")
    return 0


def self_test():
    """Gate fixtures (Neon4 A6): strict default, explicit waiver."""
    import subprocess
    import tempfile

    def run(samples, results, extra=()):
        # results=None: invoke without --results at all (A6).
        with tempfile.TemporaryDirectory() as d:
            sp = pathlib.Path(d, "samples.jsonl")
            rp = pathlib.Path(d, "results.jsonl")
            sp.write_text("\n".join(json.dumps(x) for x in samples),
                          encoding="utf-8")
            cmd = [sys.executable, str(pathlib.Path(__file__).resolve()),
                   "--samples", str(sp)]
            if results is not None:
                rp.write_text("\n".join(json.dumps(x) for x in results),
                              encoding="utf-8")
                cmd += ["--results", str(rp)]
            proc = subprocess.run(cmd + list(extra),
                                  capture_output=True, text=True,
                                  timeout=60)
            return proc.returncode, proc.stdout + proc.stderr

    type_row = {"id": "t1", "kind": "datacenter",
                "expected_verdict": None, "expected_type": "datacenter",
                "status": "labelled"}
    type_ok = {"id": "t1", "verdict": "clean", "type": "datacenter"}
    # 1. Strict default: perfect type-only still breaches on NA.
    rc, out = run([type_row], [type_ok])
    assert rc == 3 and "FPR NA" in out and "recall NA" in out, (rc, out)
    # 2. Explicit --type-only: same run passes.
    rc, out = run([type_row], [type_ok], ["--type-only"])
    assert rc == 0 and "GATE PASS (type-only" in out, (rc, out)
    # 3. --type-only does not waive accuracy.
    rc, out = run([type_row], [dict(type_ok, type="residential")],
                  ["--type-only"])
    assert rc == 3 and "accuracy" in out, (rc, out)
    # 4. --type-only does not waive missing results.
    rc, out = run([type_row], [], ["--type-only"])
    assert rc == 3 and "missing results" in out, (rc, out)
    # 5. --type-only rejected when a labelled row carries a verdict,
    #    so it cannot waive NA in a verdict run (here FPR is NA).
    verdict_row = {"id": "v1", "kind": "malicious",
                   "expected_verdict": "high",
                   "expected_type": "datacenter", "status": "labelled"}
    rc, out = run([verdict_row],
                  [{"id": "v1", "verdict": "high", "type": "datacenter"}],
                  ["--type-only"])
    assert rc == 3 and "--type-only given but" in out, (rc, out)
    # 5b. --type-only rejected when a row lacks a usable expected_type.
    rc, out = run([dict(type_row, expected_type=None)], [type_ok],
                  ["--type-only"])
    assert rc == 3 and "expected_type" in out, (rc, out)
    # 6. Strict verdict run with both classes present still passes.
    neg_row = {"id": "v2", "kind": "residential",
               "expected_verdict": "clean",
               "expected_type": "residential", "status": "labelled"}
    rc, out = run([verdict_row, neg_row],
                  [{"id": "v1", "verdict": "high", "type": "datacenter"},
                   {"id": "v2", "verdict": "clean", "type": "residential"}])
    assert rc == 0 and "GATE PASS" in out, (rc, out)
    # 7. Neon5 A6: empty labelled set (labelled=[]). Bare skeleton
    #    invocation passes; results or an explicit --type-only gate
    #    against zero labelled rows must not.
    placeholder = {"id": "p1", "kind": "datacenter",
                   "expected_verdict": None, "expected_type": None,
                   "status": "placeholder"}
    rc, out = run([placeholder], None)
    assert rc == 0 and "nothing to evaluate" in out, (rc, out)
    rc, out = run([placeholder], [{"id": "p1", "type": "datacenter"}])
    assert rc == 3, (rc, out)
    rc, out = run([placeholder], [{"id": "p1", "type": "datacenter"}],
                  ["--type-only"])
    assert rc == 3, (rc, out)
    rc, out = run([placeholder], None, ["--type-only"])
    assert rc == 3, (rc, out)
    rc, out = run([], None, ["--type-only"])
    assert rc == 3, (rc, out)
    # 8. Neon5 A6: results row missing `type` (absent or null) in a
    #    --type-only run scores as a mismatch, never a silent pass.
    rc, out = run([type_row], [{"id": "t1", "verdict": "clean"}],
                  ["--type-only"])
    assert rc == 3 and "accuracy" in out, (rc, out)
    rc, out = run([type_row], [{"id": "t1", "type": None}],
                  ["--type-only"])
    assert rc == 3 and "accuracy" in out, (rc, out)
    # 9. 自审2 P-6: misspelled status / illegal verdict / extra result
    # id must breach, never silently pass.
    rc, out = run([dict(verdict_row, status="labeled"), neg_row],
                  [{"id": "v1", "verdict": "high", "type": "datacenter"},
                   {"id": "v2", "verdict": "clean", "type": "residential"}])
    assert rc == 3 and "status must be" in out, (rc, out)
    rc, out = run([dict(verdict_row, expected_verdict="banana"), neg_row],
                  [{"id": "v1", "verdict": "banana", "type": "datacenter"},
                   {"id": "v2", "verdict": "clean", "type": "residential"}])
    assert rc == 3 and "expected_verdict outside" in out, (rc, out)
    rc, out = run([verdict_row, neg_row],
                  [{"id": "v1", "verdict": "high", "type": "datacenter"},
                   {"id": "v2", "verdict": "clean", "type": "residential"},
                   {"id": "ghost", "verdict": "clean",
                    "type": "residential"}])
    assert rc == 3 and "extra results" in out, (rc, out)
    print("self-test OK: strict NA gate + explicit --type-only waiver "
          "(accuracy/missing/verdict-row misuse still breach) + "
          "empty labelled set + results missing type")
    return 0


if __name__ == "__main__":
    sys.exit(main())
