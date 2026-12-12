# Backtest set / 回测集框架

Decided 2026-12-11 (Neon strategy). A labelled 100-sample set for
offline evaluation of scoring changes: before changing weights or
thresholds, run the evaluator against the set and compare verdict
accuracy instead of eyeballing single IPs.

## Layout

- `samples.jsonl` — one JSON object per line, 100 slots. Schema:

  ```json
  {"id": "bt-001", "ip": "203.0.113.10", "kind": "residential",
   "expected_verdict": "clean", "expected_type": "residential",
   "label_source": "manual", "labelled_on": "2026-12-11",
   "status": "labelled", "notes": ""}
  ```

  - `kind`: residential / datacenter / mobile / vpn / proxy / tor /
    malicious / clean-other (the known-type buckets to cover).
  - `expected_verdict`: clean / low / medium / high / insufficient.
  - `status`: `labelled` or `placeholder` （待填充）. Placeholder rows
    carry a documentation-range IP and an intended `kind` only; they
    are skipped by the evaluator until a real, verified IP replaces
    them. **Current state: 5 rows labelled** (bt-026..030, public anycast DNS
    IPs, type-only labels with operator-published sources, 2026-12-11);
    the other 95 remain placeholders — filling them needs verified real
    IPs per bucket, which is follow-up work, not something to fabricate.

- `evaluate.py` — offline evaluator skeleton. It reads `samples.jsonl`
  plus a results file (`--results results.jsonl`, one
  `{"id": ..., "verdict": ..., "type": ...}` per line, produced by
  whatever run you are evaluating) and reports per-kind accuracy and
  a confusion summary. It performs no network access itself, so it is
  safe to run in CI against recorded results.

## Workflow

1. Fill placeholders with verified IPs (record `label_source` and date;
   re-verify stale labels before trusting them — IPs change hands).
2. Produce results for the labelled set with the build under test.
3. `python3 backtest/evaluate.py --results results.jsonl`
4. Gate: `evaluate.py` exits 3 when false-positive rate > `--max-fpr`
   (default 0.10), recall < `--min-recall` (default 0.80), accuracy <
   `--min-accuracy` (default 0.80), any of those metrics is NA (zero
   denominator — NA never silently passes), or labelled results are
   missing. Type-only rows report confusion as `type:x -> type:y`.
   A purely type-only labelled set (like the current 5 rows) can never
   produce FPR/recall, so for that run shape pass the explicit
   `--type-only` flag: it waives only the NA breaches (accuracy and
   missing results still gate) and is rejected if any labelled row
   carries an `expected_verdict`. Without the flag the gate stays
   strict. Gate fixtures: `python3 backtest/evaluate.py --self-test`.
   A scoring change
   ships only if the gate passes and accuracy does not regress vs the
   previous recorded run.
