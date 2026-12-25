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
    malicious / clean-other / education / broadcast (coverage
    buckets only; education = university ranges, broadcast =
    anycast/public-DNS infra).
  - `expected_type`: product `summary.ip_type` vocabulary ONLY —
    residential / datacenter / unknown (or null). Pseudo-types
    equal to `kind` (mobile/vpn/tor/malicious/clean-other/
    broadcast/education) can never match the product output and
    are gate-rejected in labelled rows (Neon C2/C3: they made
    55/78 rows mathematically unhittable). Bucket mapping:
    mobile → residential (product folds carrier into the
    residential vote), broadcast/clean-other/vpn/tor/malicious →
    datacenter (hosting infra), education → unknown.
  - `expected_verdict`: clean / low / medium / high / insufficient,
    or a pipe-separated class set (`clean|low`, `medium|high`)
    when ground truth is the flagged class rather than the exact
    band (range/infra labels). Null = type-only row.
  - `status`: `labelled` or `placeholder` （待填充）. Placeholder rows
    carry a documentation-range IP and an intended `kind` only; they
    are skipped by the evaluator until a real, verified IP replaces
    them. **Current state (2026-12-25): 73/120 rows labelled**
    (residential 8, datacenter 15, mobile 10, vpn 5, tor 5,
    malicious 5, clean-other 5, education 10, broadcast 10;
    43 type-only + 30 verdict-class), first-hand label sources
    (operator-published ranges/APIs, Tor bulk exit list, abuse.ch
    Feodo, RDAP registry org). The 5 proxy rows were moved back to
    placeholder: they were proxy gateway *ingress* IPs, not
    verified egress addresses, so the proxy label was
    unverifiable. Public-DNS primary (datacenter bucket) and
    secondary (broadcast bucket) rows now share the datacenter
    expectation. Labels are range/infra-level for ISP/carrier/
    university buckets (the individual address may be CPE/infra);
    re-verify after 90 days — IPs change hands.

- `backtest-eval` (Rust bin in `rust/integration/src/bin/`, ported from the former `evaluate.py` 2026-12-18) — offline evaluator. It reads `samples.jsonl`
  plus a results file (`--results results.jsonl`, one
  `{"id": ..., "verdict_code": ..., "verdict": ..., "type": ...}` per line
  (`verdict_code`, the stable enum from `--json`, is preferred when
  present; localized `verdict` text is the fallback). Raw product
  `--json` rows (with an added `id`) are accepted directly:
  `summary.ip_type` / `summary.verdict_code` are read when the
  flat keys are absent, and legacy pseudo-type result values map
  onto the product vocabulary. It reports per-kind accuracy and
  a confusion summary. It performs no network access itself, so it is
  safe to run in CI against recorded results.

## Workflow

1. Fill placeholders with verified IPs (record `label_source` and date;
   re-verify stale labels before trusting them — IPs change hands).
2. Produce results for the labelled set with the build under test.
3. `cargo run --release --manifest-path rust/Cargo.toml -p acheck-rs --bin backtest-eval -- --results results.jsonl`
   (the current labelled set mixes type-only and verdict-class
   rows, so FPR/recall are computable and `--type-only` must NOT
   be passed — it is rejected when labelled rows carry
   `expected_verdict`)
4. Gate: `backtest-eval` exits 3 when false-positive rate > `--max-fpr`
   (default 0.10), recall < `--min-recall` (default 0.80), accuracy <
   `--min-accuracy` (default 0.80), any of those metrics is NA (zero
   denominator — NA never silently passes), or labelled results are
   missing. Type-only rows report confusion as `type:x -> type:y`.
   A purely type-only labelled set can never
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
