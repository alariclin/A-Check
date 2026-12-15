#!/usr/bin/env python3
"""2026-12-14 IP-source adoption fixtures (Blackbox 0.5 / X4B DC /
certainty). Run: python3 backtest/test_ip_adopt.py"""
import importlib.util
import pathlib
spec = importlib.util.spec_from_file_location(
    "acheck", pathlib.Path(__file__).parent.parent / "acheck.py")
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)
P = {"isp": "", "org": "", "country_code": "US"}

a = m._residential_assessment(
    {"blackbox": {"ok": True, "classification": "hosting", "confidence": 0.889},
     "x4bdc": {"ok": True, "listed": True}}, P)
assert a["label"] == "datacenter" and a["certainty"] == 100 and not a["uncertain"], a
assert "blackbox=hosting(0.89)" in a["evidence"] and "x4b_dc=listed" in a["evidence"]

a = m._residential_assessment(
    {"blackbox": {"ok": True, "classification": "residential", "confidence": 1.0},
     "iplocate": {"ok": True, "asn_type": "hosting", "hosting": True}}, P)
assert a["label"] == "datacenter" and a["certainty"] == 67, a  # half-vote loses

a = m._residential_assessment(
    {"iplocate": {"ok": True, "asn_type": "isp", "hosting": False},
     "x4bdc": {"ok": True, "listed": True}}, P)
assert a["certainty"] == 50 and a["uncertain"], a

a = m._residential_assessment(
    {"blackbox": {"ok": True, "classification": "hosting", "confidence": 0.5},
     "x4bdc": {"ok": True, "listed": False}}, P)
assert a["label"] == "unknown" and a["certainty"] is None, a

rows = dict(m._factor_rows(
    {"x4bdc": {"ok": True, "listed": False},
     "blackbox": {"ok": True, "classification": "unknown", "confidence": 1.0}},
    None))
assert rows["X4BNet DC"] == [None] * 6 and rows["Blackbox"] == [None] * 6, rows
rows = dict(m._factor_rows(
    {"x4bdc": {"ok": True, "listed": True},
     "blackbox": {"ok": True, "classification": "vpn", "confidence": 0.667}},
    None))
assert rows["X4BNet DC"][3] is True and rows["Blackbox"][1] is True, rows

assert m.score_platform({"x4bdc": {"ok": True, "listed": True}})[0] == 30
assert m.score_platform({"x4bdc": {"ok": True, "listed": False}})[0] == 0
keys = [p.key for p in m.PROVIDERS]
assert "blackbox" in keys and "x4bdc" in keys and len(keys) == 35, keys
assert "blackbox" in m.V6_PROVIDER_KEYS and "x4bdc" in m.V6_PROVIDER_KEYS
print("IP_ADOPT_OK")
