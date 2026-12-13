#!/usr/bin/env python3
"""Daily liveness probe for the data sources (Neon audit2, 2026-12-11).

Probes each available provider against a real public representative IP
(rotating daily through PROBE_IPS; a documentation-range IP made many
sources answer "invalid/reserved" and was misread as downtime). A
failed first probe (except HTTP 429, to spare quota) is rechecked once
against the next IP in the rotation before classifying.

Four-state classification:
  ok               provider answered (ok=True)
  rate_limited     HTTP 429 — alive but throttling; never counts down
  waf_or_transient WAF/challenge (401/403/408/425, CF challenge text),
                   5xx, timeout/connection/DNS errors — retry tomorrow
  structural_down  other 4xx (404/410/...), schema/parse breakage
                   (missing/invalid fields) — the integration is broken

Only structural_down increments the consecutive-day counter (kept in a
JSON file the workflow caches); ok/rate_limited reset it,
waf_or_transient holds it. At >= 3 consecutive structural_down days the
probe exits 2 and the workflow opens/updates a single deduplicated
Issue per source (issues:write is the only write permission).

Low-quota sources (unauthenticated free tier <= ~50/day from a shared
CI egress: greynoise 10/day, ipapiis 30/day, iplocate 50/day) are
probed twice a week (Mon/Thu UTC) instead of daily, so the probe does
not burn the quota it is trying to watch.

Usage: source_probe.py [--state PATH] [--self-test] [--date YYYY-MM-DD]
Exit: 0 = no alert, 2 = alert (structural_down >= 3 days), 1 = error.
"""
import argparse
import datetime
import importlib.util
import json
import os
import pathlib
import re
import sys

ALERT_AFTER_DAYS = 3
PROBE_IPS = ["1.1.1.1", "8.8.8.8", "9.9.9.9", "208.67.222.222", "223.5.5.5"]
LOW_QUOTA_KEYS = {"greynoise", "ipapiis", "iplocate"}
LOW_QUOTA_WEEKDAYS = {0, 3}  # Mon, Thu (UTC)

_WAF_HTTP = {401, 403, 408, 425}
# Neon5 A2: transient hints are anchored phrases with word
# boundaries, not bare substrings. The old unanchored tuple let a
# structural error suppress its own alert whenever a hint appeared
# anywhere in it ("missing dns field", "invalid connection_type
# field", "schema changed: timeout_ms field renamed" all read as
# waf_or_transient). Patterns below match the real err shapes
# acheck.py emits: str(exception) from http_get ("<urlopen error
# [Errno 111] Connection refused>", "[SSL: ...] EOF occurred ...",
# "The read operation timed out", "Temporary failure in name
# resolution") and its exact fixed strings (deadline/query/list).
# Structural heads (below) win over every hint, so a hint quoted
# inside a structural message cannot flip the verdict either.
_TRANSIENT_RES = tuple(re.compile(p) for p in (
    r"\bdeadline exceeded\b",          # open/response read deadline
    r"\b(?:ptr|forward) query timeout\b",
    r"\bpartial forward query failure\b",
    r"\blist download failed\b",
    r"\bcf challenge\b|\bchallenge or layout\b",
    r"\btoo many requests\b",
    r"\btimed out\b|\btimeout\b",
    r"\bconnection (?:refused|reset|aborted|closed|timed out|"
    r"error|failed)\b|\bclosed connection\b|\breset by peer\b",
    r"\btemporary failure in name resolution\b"
    r"|\bname or service not known\b|\bnodename nor servname\b"
    r"|\bdns (?:resolution|query|lookup|server) "
    r"(?:failed|failure|timeout|timed out|error)\b",
    r"\beof occurred\b",
    r"\bnetwork is unreachable\b|\bhost is unreachable\b"
    r"|\bno route to host\b",
    r"\btemporarily unavailable\b|\bservice unavailable\b",
    r"<urlopen error\b",
))
# Err heads that are schema/parse breakage by construction (the
# fixed strings providers return on a 200 with a changed body).
# Checked before transient hints; the one deliberate exception is
# the CF-challenge parse failure, matched exactly first.
_STRUCTURAL_HEAD = re.compile(
    r"^(?:missing|invalid|malformed|unexpected|empty|schema|"
    r"json decode|ip mismatch|query unsuccessful|"
    r"no usable|disabled:|unusable response|"
    r"score parse failed|parse failed)\b")
_CF_CHALLENGE = "score parse failed (cf challenge or layout changed)"


# Neon4 A2: only a status at the head of the error (after a known
# wrapper prefix) is the provider's HTTP status. A free search also
# matched codes quoted inside a structural error body/hint, e.g.
# "json decode failed: body='see HTTP 429 docs'" -> rate_limited and
# "missing ip field (upstream hint: HTTP 503)" -> waf_or_transient,
# silently suppressing the structural_down alert. Known prefixes:
# probe_one's "exception:", a "provider <key>:" wrapper, and
# acheck.py's "rdap lookup failed:" (the only in-tree raw wrapper).
# Neon5 A2: wrappers stack ("exception: rdap lookup failed: HTTP
# 503" is what probe_one makes of an RDAP provider exception), so
# the prefix group repeats (*, not ?); matching is case-insensitive
# ("http 503", "Exception: Http Error 429") and leading whitespace
# is allowed. The status itself must still be at the head after
# the wrappers -- quoted codes deeper in the text stay structural.
_WRAPPER = (r"(?:exception:\s*|provider(?:\s+[\w.-]+)?:\s*"
            r"|rdap lookup failed:\s*)")
_HTTP_HEAD = re.compile(
    r"^\s*" + _WRAPPER + r"*HTTP (?:Error )?(\d{3})\b", re.IGNORECASE)
_WRAPPER_HEAD = re.compile(r"^\s*" + _WRAPPER + r"*", re.IGNORECASE)


def _classify_code(code):
    if code == 429:
        return "rate_limited"
    if code in _WAF_HTTP or code >= 500:
        return "waf_or_transient"
    return "structural_down"


def classify(result):
    # 自审2 P-7：ok 须严格 True——{"ok": "false"} 真值判断旧版判 ok。
    if isinstance(result, dict) and result.get("ok") is True:
        return "ok"
    # Structured status wins over any code quoted in the error text.
    # Neon5 A2: a 2xx with ok=False is not a verdict by itself --
    # the provider got a success status and still failed (CF
    # challenge body, deadline, schema break). Short-circuiting it
    # to structural_down skipped the transient hints entirely, so
    # 2xx falls through to err-text classification. (Today no
    # provider fills http_status and probe_one never synthesizes
    # one; this branch is defensive for providers that start to.)
    if isinstance(result, dict):
        code = result.get("http_status")
        if isinstance(code, int) and not isinstance(code, bool) \
                and 100 <= code <= 599 and not 200 <= code <= 299:
            return _classify_code(code)
    err = result.get("err") if isinstance(result, dict) else None
    if not isinstance(err, str) or not err:
        return "structural_down"
    m = _HTTP_HEAD.match(err)
    if m and not 200 <= int(m.group(1)) <= 299:
        return _classify_code(int(m.group(1)))
    low = _WRAPPER_HEAD.sub("", err, count=1).strip().lower()
    if low.startswith(_CF_CHALLENGE):
        return "waf_or_transient"
    if _STRUCTURAL_HEAD.match(low):
        return "structural_down"
    if any(r.search(low) for r in _TRANSIENT_RES):
        return "waf_or_transient"
    return "structural_down"


def daily_ips(day):
    """(primary, recheck) IPs for a date: rotate daily, recheck is next."""
    i = day.toordinal() % len(PROBE_IPS)
    return PROBE_IPS[i], PROBE_IPS[(i + 1) % len(PROBE_IPS)]


def due_today(key, day):
    if key in LOW_QUOTA_KEYS:
        return day.weekday() in LOW_QUOTA_WEEKDAYS
    return True


def probe_one(provider, ips):
    """Probe with ips[0]; on failure (not 429) recheck once with ips[1]."""
    def attempt(ip):
        try:
            return classify(provider.check(ip))
        except Exception as exc:
            return classify({"ok": False, "err": "exception: %s" % exc})
    outcome = attempt(ips[0])
    if outcome in ("ok", "rate_limited") or len(ips) < 2:
        return outcome
    second = attempt(ips[1])
    # A source alive for either representative IP is alive; prefer the
    # less severe verdict so one IP-specific rejection cannot page.
    order = {"ok": 0, "rate_limited": 1, "waf_or_transient": 2,
             "structural_down": 3}
    return min((outcome, second), key=lambda o: order[o])


def update_state(state, outcomes, day=None):
    """Pure state transition; returns (new_state, alerting_keys).

    With day given, state is {"days": {...}, "last_date": "YYYY-MM-DD"}
    (legacy flat {key: days} is accepted) and a same-day rerun does not
    recount: consecutive *days*, not consecutive runs, are what alert.
    Without day, the flat legacy shape is kept (self-test/fixtures)."""
    if day is not None:
        days_in = state.get("days", {}) if isinstance(state, dict) else {}
        if not isinstance(days_in, dict):
            days_in = {}
        if not days_in and state and "last_date" not in state:
            days_in = {k: v for k, v in state.items()
                       if isinstance(v, int)}
        # Corrupt counts (str/bool/negative) must not crash the probe
        # or inflate/deflate the alert counter; main() refuses to
        # overwrite an unparsable state file at all (see below).
        days_in = {k: v for k, v in days_in.items()
                   if isinstance(v, int) and not isinstance(v, bool)
                   and v >= 0}
        # M4: a gap since last_date breaks "consecutive": daily sources
        # allow 1 day, low-quota (Mon/Thu) allow 4. Older counts reset
        # instead of silently carrying across missed runs.
        _last = state.get("last_date") if isinstance(state, dict) else None
        if isinstance(_last, str):
            try:
                _gap = (day - datetime.date.fromisoformat(_last)).days
            except ValueError:
                _gap = None
            if _gap is not None and _gap > 1:
                days_in = {k: (v if _gap <= (4 if k in LOW_QUOTA_KEYS
                                             else 1) else 0)
                           for k, v in days_in.items()}
        if isinstance(state, dict) and state.get("last_date") == day.isoformat():
            # Same-day rerun does not recount, but a source already at
            # the alert threshold and still structural_down today
            # re-alerts: the first run's Issue step may have failed.
            alerts = [k for k, o in outcomes.items()
                      if o == "structural_down"
                      and days_in.get(k, 0) >= ALERT_AFTER_DAYS]
            return {"days": dict(days_in), "last_date": day.isoformat()}, alerts
        new_days, alerts = update_state(days_in, outcomes)
        return {"days": new_days, "last_date": day.isoformat()}, alerts
    new = dict(state)
    alerts = []
    for key, outcome in outcomes.items():
        if outcome == "structural_down":
            new[key] = state.get(key, 0) + 1
        elif outcome in ("ok", "rate_limited"):
            new[key] = 0
        else:  # waf_or_transient: hold, neither count nor reset
            new.setdefault(key, state.get(key, 0))
        if new.get(key, 0) >= ALERT_AFTER_DAYS and outcome == "structural_down":
            alerts.append(key)
    return new, alerts


def validate_state(state):
    """Raise ValueError on semantically corrupt state (自审2 P-7).

    Unparsable JSON already refused overwrite; a parseable file with
    string/bool/negative day counts was silently dropped and recounted
    from 1, suppressing the structural_down alert. Same refusal here.
    """
    if not isinstance(state, dict):
        raise ValueError("state is not a JSON object")
    if "days" in state or "last_date" in state:
        days = state.get("days", {})
        if not isinstance(days, dict):
            raise ValueError("state.days is not an object")
        last = state.get("last_date")
        if last is not None:
            if not isinstance(last, str):
                raise ValueError("state.last_date is not a string")
            datetime.date.fromisoformat(last)  # raises ValueError
    else:
        days = state  # legacy flat {key: days}
    for k, v in days.items():
        if not isinstance(k, str) or not isinstance(v, int) \
                or isinstance(v, bool) or v < 0:
            raise ValueError("corrupt day count for %r: %r" % (k, v))
    return state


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
        ({"ok": False, "err": "HTTP 403: forbidden"}, "waf_or_transient"),
        ({"ok": False, "err": "HTTP 503: down"}, "waf_or_transient"),
        ({"ok": False, "err": "timeout"}, "waf_or_transient"),
        ({"ok": False, "err": "open deadline exceeded"},
         "waf_or_transient"),
        ({"ok": False, "err": "HTTP 404: gone"}, "structural_down"),
        ({"ok": False, "err": "missing ip field"}, "structural_down"),
        ({"ok": False, "err": "exception: HTTP 429 slow"}, "rate_limited"),
        ({"ok": False, "err": "provider: HTTP 503 down"}, "waf_or_transient"),
        ({"ok": False, "err": "exception: HTTP Error 429: Too Many"}, "rate_limited"),
        # A2 counterexamples: a code quoted inside a structural error
        # is not the provider status and must not suppress the alert.
        ({"ok": False, "err": "json decode failed: body='see HTTP 429 docs'"},
         "structural_down"),
        ({"ok": False, "err": "missing ip field (upstream hint: HTTP 503)"},
         "structural_down"),
        ({"ok": False, "err": "provider geojs: HTTP 503 down"},
         "waf_or_transient"),
        ({"ok": False, "err": "rdap lookup failed: HTTP 503: x"},
         "waf_or_transient"),
        # Structured http_status beats a contradictory quoted code.
        ({"ok": False, "http_status": 404,
          "err": "json decode failed: body='see HTTP 429 docs'"},
         "structural_down"),
        ({"ok": False, "http_status": 429, "err": "missing ip field"},
         "rate_limited"),
        # Neon5 A2: 2xx + ok=False falls through to err text.
        ({"ok": False, "http_status": 200,
          "err": "score parse failed (CF challenge or layout changed)"},
         "waf_or_transient"),
        ({"ok": False, "http_status": 200,
          "err": "open deadline exceeded"}, "waf_or_transient"),
        ({"ok": False, "http_status": 200, "err": "missing ip field"},
         "structural_down"),
        ({"ok": False, "err": "HTTP 200: CF challenge page"},
         "waf_or_transient"),
        # Neon5 A2: stacked wrappers, case, leading whitespace.
        ({"ok": False,
          "err": "exception: rdap lookup failed: HTTP 503: x"},
         "waf_or_transient"),
        ({"ok": False, "err": "provider geojs: exception: HTTP 429 slow"},
         "rate_limited"),
        ({"ok": False, "err": "exception: exception: HTTP 503 down"},
         "waf_or_transient"),
        ({"ok": False, "err": "  HTTP 503 down"}, "waf_or_transient"),
        ({"ok": False, "err": "\texception: HTTP 503 down"},
         "waf_or_transient"),
        ({"ok": False, "err": "http 503 down"}, "waf_or_transient"),
        ({"ok": False, "err": "Exception: Http Error 429: Too Many"},
         "rate_limited"),
        ({"ok": False, "err": "RDAP LOOKUP FAILED: HTTP 503: x"},
         "waf_or_transient"),
        # Neon5 A2: hints quoted inside structural errors must not
        # suppress the alert; real transient shapes still match.
        ({"ok": False, "err": "missing dns field"}, "structural_down"),
        ({"ok": False, "err": "invalid connection_type field"},
         "structural_down"),
        ({"ok": False,
          "err": "missing ip field (upstream hint: connection reset "
                 "by peer)"}, "structural_down"),
        ({"ok": False, "err": "schema changed: timeout_ms field renamed"},
         "structural_down"),
        ({"ok": False, "err": "malformed dns_records field"},
         "structural_down"),
        ({"ok": False,
          "err": "<urlopen error [Errno 111] Connection refused>"},
         "waf_or_transient"),
        ({"ok": False,
          "err": "[SSL: UNEXPECTED_EOF_WHILE_READING] EOF occurred in "
                 "violation of protocol (_ssl.c:1000)"},
         "waf_or_transient"),
        ({"ok": False, "err": "The read operation timed out"},
         "waf_or_transient"),
        ({"ok": False,
          "err": "[Errno -3] Temporary failure in name resolution"},
         "waf_or_transient"),
        ({"ok": False, "err": "response read deadline exceeded"},
         "waf_or_transient"),
        (None, "structural_down"),
    ]
    for result, want in cases:
        got = classify(result)
        assert got == want, (result, got, want)
    state, alerts = {}, []
    for day in range(1, 5):
        state, alerts = update_state(state, {
            "a": "structural_down", "b": "waf_or_transient",
            "c": "rate_limited"})
        assert state["b"] == 0 and state["c"] == 0
        assert alerts == (["a"] if day >= 3 else []), (day, alerts)
    state, alerts = update_state(state, {"a": "ok"})
    assert state["a"] == 0 and not alerts
    # rotation: consecutive days differ, recheck is the next IP
    d0 = datetime.date(2026, 12, 11)
    p0, r0 = daily_ips(d0)
    p1, _ = daily_ips(d0 + datetime.timedelta(days=1))
    assert p0 != p1 and r0 == p1 and p0 in PROBE_IPS
    # low-quota: exactly 2 days in any Mon-Sun week; others daily
    mon = datetime.date(2026, 12, 7)
    week = [mon + datetime.timedelta(days=i) for i in range(7)]
    assert sum(due_today("greynoise", d) for d in week) == 2
    assert all(due_today("geojs", d) for d in week)

    class Fake:
        key = "fake"
        def __init__(self, results):
            self.results, self.seen = list(results), []
        def check(self, ip):
            self.seen.append(ip)
            return self.results.pop(0)
    f = Fake([{"ok": False, "err": "HTTP 404"}, {"ok": True}])
    assert probe_one(f, ["1.1.1.1", "8.8.8.8"]) == "ok" and len(f.seen) == 2
    f = Fake([{"ok": False, "err": "HTTP 429"}])
    assert probe_one(f, ["1.1.1.1", "8.8.8.8"]) == "rate_limited" \
        and len(f.seen) == 1
    st, _ = update_state({}, {"a": "structural_down"},
                         day=datetime.date(2026, 12, 11))
    st, al = update_state(st, {"a": "structural_down"},
                          day=datetime.date(2026, 12, 11))
    assert st["days"]["a"] == 1 and not al, st
    # 自审2 P-7: semantically corrupt counts are refused by
    # validate_state (main exits 1, file untouched), never silently
    # dropped/recounted. update_state itself stays defensive.
    for _bad in ({"days": {"a": "2"}, "last_date": "2026-12-10"},
                 {"days": [1], "last_date": "2026-12-10"},
                 {"days": {"a": -1}}, {"days": {"a": True}},
                 {"a": "2"}, {"days": {}, "last_date": "not-a-date"}):
        try:
            validate_state(_bad)
        except ValueError:
            pass
        else:
            raise AssertionError("validate_state accepted %r" % (_bad,))
    assert validate_state({"days": {"a": 2},
                           "last_date": "2026-12-10"})["days"]["a"] == 2
    assert classify({"ok": "false"}) == "structural_down"
    # M4 gap: missed days break consecutiveness (daily source).
    st, al = update_state({"days": {"a": 2}, "last_date": "2026-12-08"},
                          {"a": "structural_down"},
                          day=datetime.date(2026, 12, 11))
    assert st["days"]["a"] == 1 and not al, st
    # Low-quota Mon->Thu gap of 3 still counts as consecutive probes.
    st, al = update_state(
        {"days": {"greynoise": 2}, "last_date": "2026-12-07"},
        {"greynoise": "structural_down"}, day=datetime.date(2026, 12, 10))
    assert st["days"]["greynoise"] == 3 and al == ["greynoise"], (st, al)
    st, al = update_state({"days": {"a": 3}, "last_date": "2026-12-11"},
                          {"a": "structural_down"},
                          day=datetime.date(2026, 12, 11))
    assert st["days"]["a"] == 3 and al == ["a"], (st, al)
    print("self-test OK: 4-state classify + rotation/recheck + "
          "low-quota 2x/week + structural 3-day alert")
    return 0


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--state", default=".source-probe-state.json")
    ap.add_argument("--self-test", action="store_true")
    ap.add_argument("--date", help="probe date YYYY-MM-DD (default: today UTC)")
    args = ap.parse_args()
    if args.self_test:
        return self_test()
    if args.date:
        try:
            day = datetime.date.fromisoformat(args.date)
        except ValueError:
            ap.error("invalid --date %r (want YYYY-MM-DD)" % args.date)
    else:
        day = datetime.datetime.now(datetime.timezone.utc).date()
    ips = daily_ips(day)
    providers = [p for p in load_providers() if due_today(p.key, day)]
    print("probing %d sources on %s with %s (recheck %s)"
          % (len(providers), day, ips[0], ips[1]))
    if not providers:
        # 自审2 P-7：零提供者（注册表回归/全被过滤）旧版照常写状态
        # rc=0，每日探针全盲而不报警。 fail loud, state untouched.
        print("ERROR: zero providers due today; probe would be blind, "
              "refusing to report success")
        return 1
    outcomes = {}
    for p in providers:
        outcomes[p.key] = probe_one(p, ips)
        print("%-16s %s" % (p.key, outcomes[p.key]))
    state_path = pathlib.Path(args.state)
    state = {}
    if state_path.exists():
        try:
            state = validate_state(
                json.loads(state_path.read_text(encoding="utf-8")))
        except Exception as exc:
            # Never silently reset the consecutive-day counters (that
            # would suppress a structural_down alert) and never
            # overwrite the corrupt file: fail loud, keep evidence.
            print("ERROR: state file %s is corrupt (%s); refusing to "
                  "reset counters or overwrite it" % (state_path, exc))
            return 1
    _last = state.get("last_date") if isinstance(state, dict) else None
    if isinstance(_last, str) and day.isoformat() < _last:
        # Alternating --date could farm the counter to the alert;
        # CI only uses today, manual backdating is refused.
        print("ERROR: probe date %s is before state last_date %s; "
              "refusing to recount" % (day, _last))
        return 1
    state, alerts = update_state(state, outcomes, day=day)
    try:
        _tmp = state_path.with_name(state_path.name + ".tmp")
        with open(_tmp, "w", encoding="utf-8") as _f:
            _f.write(json.dumps(state, indent=1, sort_keys=True))
            _f.flush()
            os.fsync(_f.fileno())
        os.replace(_tmp, state_path)
    except OSError as exc:
        print("ERROR: cannot write state file %s: %s" % (state_path, exc))
        return 1
    counts = {k: list(outcomes.values()).count(k) for k in
              ("ok", "rate_limited", "waf_or_transient", "structural_down")}
    print("summary: %s; state=%s" % (counts, state))
    if alerts:
        print("ALERT: structural_down >= %d consecutive days: %s"
              % (ALERT_AFTER_DAYS, ", ".join(alerts)))
        # Machine-readable line for the workflow's deduplicated Issue step.
        print("ALERT_KEYS=" + ",".join(alerts))
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
