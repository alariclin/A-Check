# Backtest set / 回测集框架

Decided 2026-12-11 (Neon strategy). A labelled 120-sample set for
offline evaluation of scoring changes: before changing weights or
thresholds, run the evaluator against the set and compare verdict
accuracy instead of eyeballing single IPs.

## Layout

- `samples.jsonl` — one JSON object per line, 120 slots. Schema:

  ```json
  {"id": "bt-001", "ip": "203.0.113.10", "kind": "residential",
   "expected_verdict": "clean", "expected_type": "residential",
   "label_source": "manual", "labelled_on": "2026-12-11",
   "status": "labelled", "notes": ""}
  ```

  - `kind`: residential / datacenter / mobile / vpn / proxy / tor /
    malicious / clean-other / education / broadcast (the known-type
    buckets to cover; education = university ranges, broadcast =
    anycast/public-DNS infra whose proxy/hosting flags are often
    false).
  - `expected_verdict`: clean / low / medium / high / insufficient.
  - `status`: `labelled` or `placeholder` （待填充）. Placeholder rows
    carry a documentation-range IP and an intended `kind` only; they
    are skipped by the evaluator until a real, verified IP replaces
    them. **Current state (2026-12-15): 78/120 rows labelled**, every
    bucket covered (residential 8, datacenter 15,
    mobile 10, vpn 5, proxy 5, tor 5, malicious 5, clean-other 5,
    education 10, broadcast 10), all type-only with first-hand
    label sources (operator-published ranges/APIs, Tor bulk exit
    list, abuse.ch Feodo, RDAP registry org). The other 42 remain
    placeholders. Labels are range/infra-level for ISP/carrier/
    university buckets (the individual address may be CPE/infra);
    re-verify after 90 days — IPs change hands.

- `backtest-eval` (Rust bin in `rust/integration/src/bin/`, ported from the former `evaluate.py` 2026-12-18) — offline evaluator. It reads `samples.jsonl`
  plus a results file (`--results results.jsonl`, one
  `{"id": ..., "verdict_code": ..., "verdict": ..., "type": ...}` per line
  (`verdict_code`, the stable enum from `--json`, is preferred when
  present; localized `verdict` text is the fallback), produced by
  whatever run you are evaluating) and reports per-kind accuracy and
  a confusion summary. It performs no network access itself, so it is
  safe to run in CI against recorded results.

## Workflow

1. Fill placeholders with verified IPs (record `label_source` and date;
   re-verify stale labels before trusting them — IPs change hands).
2. Produce results for the labelled set with the build under test.
3. `cargo run --release --manifest-path rust/Cargo.toml -p acheck-rs --bin backtest-eval -- --results results.jsonl --type-only`
   (the current labelled set is purely type-only, so without
   `--type-only` the NA FPR/recall gate exits 3 by design)
4. Gate: `backtest-eval` exits 3 when false-positive rate > `--max-fpr`
   (default 0.10), recall < `--min-recall` (default 0.80), accuracy <
   `--min-accuracy` (default 0.80), any of those metrics is NA (zero
   denominator — NA never silently passes), or labelled results are
   missing. Type-only rows report confusion as `type:x -> type:y`.
   A purely type-only labelled set (like the current 78 rows) can never
   produce FPR/recall, so for that run shape pass the explicit
   `--type-only` flag: it waives only the NA breaches (accuracy and
   missing results still gate) and is rejected if any labelled row
   carries an `expected_verdict`. Without the flag the gate stays
   strict. Gate fixtures: `backtest-eval --self-test`.
   Labelled rows must carry a valid `ip` (canonical duplicates
   gate-fail) and a `labelled_on` date within 90 days (stale or
   missing dates gate-fail: re-verify the label first).
   A scoring change
   ships only if the gate passes and accuracy does not regress vs the
   previous recorded run.
