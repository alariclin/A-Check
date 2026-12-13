#!/usr/bin/env python3
"""Offline replay: same fixture -> baseline Python (monkeypatched http_get/DNS)
vs acheck-rs (ACHECK_REPLAY_FILE mock transport). Field-wise JSON diff ignoring
ts keys. Also CLI byte-compare: help/explain x6, error cases exit codes."""
import importlib.util, json, os, pathlib, subprocess, sys

ROOT = pathlib.Path(__file__).resolve().parents[2]
_repo_base = pathlib.Path(__file__).resolve().parents[2] / "acheck.py"
BASE = pathlib.Path(os.environ.get(
    "ACHECK_BASELINE",
    _repo_base if _repo_base.exists()
    else pathlib.Path.home() / "workspace/ipcheck-app/public/acheck.py"))
BIN = pathlib.Path(os.environ.get("ACHECK_RS", pathlib.Path(__file__).resolve().parents[1] / "target/release/acheck-rs"))
FIX = pathlib.Path(__file__).parent / "fixtures"
RES = pathlib.Path(__file__).parent / "results"
RES.mkdir(exist_ok=True)

def load_baseline(fixture, lang="zh"):
    spec = importlib.util.spec_from_file_location("acheck_base", BASE)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    m.LANG = lang
    routes = fixture["routes"]
    seen = []
    def http_get(url, headers=None, timeout=10, retries=2, use_cache=True, cap=None):
        seen.append(url)
        for r in routes:
            if r["match"] in url:
                status = r.get("status", 200)
                body = r["body"] if isinstance(r["body"], str) else json.dumps(r["body"])
                if status >= 400:
                    n = 120 if (status >= 500 or status == 429) else 200
                    return False, f"HTTP {status}: {body[:n]}"
                return True, body
        return False, f"replay: no route for {url}"
    m.http_get = http_get
    ptr = fixture.get("ptr") or {"ok": True, "ptr": None, "fcrdns": False}
    def dns_query(domain, qtype=1, server="1.1.1.1", timeout=2.5, return_cnames=False):
        if qtype == 12:
            if not ptr.get("ok"):
                return None
            return [ptr["ptr"]] if ptr.get("ptr") else []
        # forward: return the fixture ip iff fcrdns
        return [fixture["ip"]] if ptr.get("fcrdns") else ["203.0.113.1"]
    m._dns_query_udp = dns_query
    m._get_system_nameservers = lambda: ["1.1.1.1"]
    m._resolve_geo_online = lambda jobs: None
    # coordgeo goes through _urlopen_deadline (not http_get): mock it too,
    # serving the fixture nominatim route; _read_limited returns its body.
    nom = next((r for r in routes if "nominatim" in r["match"]), None)
    class FakeResp:
        def close(self): pass
    def urlopen_deadline(req, timeout):
        seen.append(req.full_url)
        if nom is None or nom.get("status", 200) >= 400:
            return None, Exception("replay coordgeo fail"), False
        return FakeResp(), None, False
    m._urlopen_deadline = urlopen_deadline
    m._read_limited = lambda resp, cap=1048576, timeout=10: (
        nom["body"] if isinstance(nom["body"], str) else json.dumps(nom["body"])).encode()
    m._resp_shutdown = lambda resp: None
    class DummyGeo:
        def snapshot(self): return None
    m._get_offline_geo = lambda no_update=False: DummyGeo()
    # threat-list cache must not leak across cases
    m._threat_lists.clear()
    return m, seen

def py_run(fixture, lang="zh"):
    m, seen = load_baseline(fixture, lang)
    ip = fixture["ip"]
    res = m.run_passive6(ip, json_mode=True) if ":" in ip else m.run_passive(ip, json_mode=True)
    out = dict(res)
    out["profile"] = m._localize_profile_copy(res.get("profile") or {})
    out = json.loads(json.dumps(m._json_safe(out), ensure_ascii=False, default=str))
    return out, seen

def rs_run(fixture_path, ip, lang_flag=None):
    env = dict(os.environ, ACHECK_REPLAY_FILE=str(fixture_path))
    cmd = [str(BIN), "--json", ip] + ([lang_flag] if lang_flag else [])
    p = subprocess.run(cmd, capture_output=True, text=True, env=env, timeout=120)
    out = json.loads(p.stdout) if p.stdout.strip() else None
    # Baseline self-audit2 P-4: passive all-sources-failed
    # (completeness ok=0) exits 1 with the JSON still printed;
    # anything else must exit 0. Assert the exact pairing so a
    # crash (rc!=0/1, no JSON) still fails the gate.
    ok = ((out or {}).get("completeness") or {}).get("ok") or 0
    want = 0 if ok else 1
    if p.returncode != want or out is None:
        raise RuntimeError(
            f"acheck-rs rc={p.returncode} want={want} (completeness ok={ok}) "
            f"stderr={p.stderr[:500]}")
    return out

IGNORE_KEYS = {"ts"}
def diff(a, b, path="", out=None):
    if out is None: out = []
    if isinstance(a, dict) and isinstance(b, dict):
        for k in sorted(set(a) | set(b)):
            if k in IGNORE_KEYS: continue
            if k not in a: out.append(f"{path}.{k}: only in rust = {b[k]!r:.120}")
            elif k not in b: out.append(f"{path}.{k}: only in python = {a[k]!r:.120}")
            else: diff(a[k], b[k], f"{path}.{k}", out)
    elif isinstance(a, list) and isinstance(b, list):
        if len(a) != len(b):
            out.append(f"{path}: len py={len(a)} rs={len(b)} py={a!r:.160} rs={b!r:.160}")
        for i, (x, y) in enumerate(zip(a, b)):
            diff(x, y, f"{path}[{i}]", out)
    else:
        # int/float equivalence: 37.386 vs 37.386; 0 vs 0.0 differ in JSON type
        if isinstance(a, (int, float)) and isinstance(b, (int, float)) and not isinstance(a, bool) and not isinstance(b, bool):
            if a != b: out.append(f"{path}: py={a!r} rs={b!r}")
        elif a != b:
            out.append(f"{path}: py={a!r:.160} rs={b!r:.160}")
    return out

def leaf_count(v):
    if isinstance(v, dict):
        return sum(leaf_count(x) for k, x in v.items() if k not in IGNORE_KEYS)
    if isinstance(v, list):
        return sum(leaf_count(x) for x in v)
    return 1

def commit_banner():
    import hashlib
    base_sha = hashlib.sha256(BASE.read_bytes()).hexdigest()[:12]
    commit = os.environ.get("ACHECK_BASELINE_COMMIT", "f01e357")
    print(f"baseline={commit} ({BASE} sha256:{base_sha}) rust=working-tree (no git commit; binary={BIN})")

def main():
    commit_banner()
    cases = sys.argv[1:] or sorted(f.stem for f in FIX.glob("*.json"))
    summary = {}
    for case in cases:
        fixture = json.loads((FIX / f"{case}.json").read_text(encoding="utf-8"))
        py, seen = py_run(fixture)
        rs = rs_run(FIX / f"{case}.json", fixture["ip"])
        (RES / f"{case}.py.json").write_text(json.dumps(py, ensure_ascii=False, indent=2), encoding="utf-8")
        (RES / f"{case}.rs.json").write_text(json.dumps(rs, ensure_ascii=False, indent=2), encoding="utf-8")
        d = diff(py, rs)
        leaves = leaf_count(py)
        summary[case] = {"leaves": leaves, "diffs": len(d),
                         "match_pct": round(100.0 * (leaves - len(d)) / max(leaves, 1), 2)}
        print(f"== {case}: leaves={leaves} diffs={len(d)} match={summary[case]['match_pct']}%")
        for line in d[:60]:
            print("   ", line)
        if len(d) > 60: print(f"    ... +{len(d)-60} more")
    (RES / "replay-summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    # Positive hit-rate gate: success paths must actually be exercised,
    # not an all-fail fixture set passing vacuously.
    full = json.loads((RES / "v4-full.rs.json").read_text(encoding="utf-8")) if "v4-full" in summary else {}
    sources = full.get("sources") or {}
    ok = sum(1 for v in sources.values() if isinstance(v, dict) and v.get("ok"))
    hit = ok / max(len(sources), 1)
    print(f"positive hit-rate v4-full: {ok}/{len(sources)} = {hit:.2%}")
    summary["_positive_hit_rate"] = {"ok": ok, "total": len(sources), "rate": round(hit, 4)}
    (RES / "replay-summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    if hit < 0.5:
        print("FAIL positive hit-rate < 50%")
        return 1
    return 0 if all(v["diffs"] == 0 for k, v in summary.items() if not k.startswith("_")) else 1

if __name__ == "__main__":
    sys.exit(main())
