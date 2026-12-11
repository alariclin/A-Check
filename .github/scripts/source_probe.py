#!/usr/bin/env python3
"""Daily liveness probe for the 32 data sources (Neon strategy, 2026-12-11).

Runs each available provider's check() once against a documentation-range
IP and classifies the result:

  ok            provider answered (ok=True)
  rate_limited  HTTP 429 — the source is alive but throttling; this is
                NOT counted as down (shared CI egress exhausts free
                quotas routinely, and 429 must not page anyone)
  down          any other failure (connection, parse, other HTTP status)

State (consecutive down-days per source) is kept in a JSON file the
workflow caches between runs. The probe only fails (exit 2, the alert)
when a source has been down for >= 3 consecutive daily runs; a single
bad day or a 429 never alerts. A rate_limited or ok day resets the
counter.

Usage: source_probe.py [--state PATH] [--self-test]
Exit: 0 = no alert, 2 = alert (source down >= 3 days), 1 = probe error.
"""
import argparse
import importlib.util
import json
import pathlib
import sys

ALERT_AFTER_DAYS = 3
PROBE_IP = "203.0.113.10"  # RFC 5737 documentation range


def classify(result):
    if isinstance(result, dict) and result.get("ok"):
        return "ok"
    err = result.get("err") if isinstance(result, dict) else None
    if isinstance(err, str) and err.startswith("HTTP 429"):
        return "rate_limited"
    return "down"


def update_state(state, outcomes):
    """Pure state transition; returns (new_state, alerting_keys)."""
    new = {}
    alerts = []
    for key, outcome in outcomes.items():
        days = state.get(key, 0) + 1 if outcome == "down" else 0
        new[key] = days
        if days >= ALERT_AFTER_DAYS:
            alerts.append(key)
    return new, alerts


def load_providers():
    root = pathlib.Path(__file__).resolve().parents[2]
    spec = importlib.util.spec_from_file_location(
        "acheck_probe", root / "acheck.py")
    mod = importlib.util.module_from_spec(spec)
    sys.dont_write_bytecode = True
    spec.loader.exec_module(mod)
    return [p for p in mod.PROVIDERS if p.available()]


def self_test():
    cases = [
        ({"ok": True}, "ok"),
        ({"ok": False, "err": "HTTP 429: too many"}, "rate_limited"),
        ({"ok": False, "err": "HTTP 503: down"}, "down"),
        ({"ok": False, "err": "timeout"}, "down"),
        (None, "down"),
    ]
    for result, want in cases:
        got = classify(result)
        assert got == want, (result, got, want)
    state, alerts = {}, []
    for day in range(1, 5):
        state, alerts = update_state(state, {"a": "down", "b": "rate_limited"})
        assert state["b"] == 0
        assert alerts == (["a"] if day >= 3 else []), (day, alerts)
    state, alerts = update_state(state, {"a": "ok", "b": "down"})
    assert state == {"a": 0, "b": 1} and not alerts
    print("self-test OK: classify + 3-day alert + 429 reset")
    return 0


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--state", default=".source-probe-state.json")
    ap.add_argument("--self-test", action="store_true")
    args = ap.parse_args()
    if args.self_test:
        return self_test()
    providers = load_providers()
    print("probing %d sources with %s" % (len(providers), PROBE_IP))
    outcomes = {}
    for p in providers:
        try:
            result = p.check(PROBE_IP)
        except Exception as exc:  # provider blew up: counts as down
            result = {"ok": False, "err": "exception: %s" % exc}
        outcomes[p.key] = classify(result)
        print("%-16s %s" % (p.key, outcomes[p.key]))
    state_path = pathlib.Path(args.state)
    state = {}
    if state_path.exists():
        try:
            state = json.loads(state_path.read_text(encoding="utf-8"))
        except Exception:
            state = {}
    state, alerts = update_state(state, outcomes)
    state_path.write_text(json.dumps(state, indent=1, sort_keys=True),
                          encoding="utf-8")
    down = [k for k, v in outcomes.items() if v == "down"]
    limited = [k for k, v in outcomes.items() if v == "rate_limited"]
    print("summary: %d ok, %d rate_limited, %d down; state=%s"
          % (len(outcomes) - len(down) - len(limited),
             len(limited), len(down), state))
    if alerts:
        print("ALERT: down >= %d consecutive days: %s"
              % (ALERT_AFTER_DAYS, ", ".join(alerts)))
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
