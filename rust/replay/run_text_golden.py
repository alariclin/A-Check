#!/usr/bin/env python3
"""Text golden: baseline print_report/print_report6 vs acheck-rs (replay feature build).
NO_COLOR=1 both sides; ts line normalized; progress lines (\\r) stripped."""
import contextlib, io, json, os, pathlib, re, subprocess, sys
sys.path.insert(0, str(pathlib.Path(__file__).parent))
from run_replay import load_baseline, FIX, RES, BIN, commit_banner

LANGS = {"zh": None, "en": "--en", "zh-TW": "--zh-tw", "ja": "--ja", "ru": "--ru", "fa": "--fa"}

def norm(txt):
    txt = txt.replace("\r", "\n")
    lines = []
    for ln in txt.split("\n"):
        if "█" in ln and "/" in ln and ("[" in ln) and re.search(r"\d+/\d+", ln):
            continue  # progress bar line
        ln = re.sub(r"\|  \d{4}-\d\d-\d\d.*$", "|  <ts>", ln)
        lines.append(ln.rstrip())
    while lines and lines[0] == "":
        lines.pop(0)
    while lines and lines[-1] == "":
        lines.pop()
    return lines

def py_text(fixture, lang):
    m, _ = load_baseline(fixture, lang)
    ip = fixture["ip"]
    # collect in json_mode to suppress progress, then print report
    res = m.run_passive6(ip, json_mode=True) if ":" in ip else m.run_passive(ip, json_mode=True)
    buf = io.StringIO()
    old = os.environ.get("NO_COLOR")
    os.environ["NO_COLOR"] = "1"
    try:
        with contextlib.redirect_stdout(buf):
            if ":" in ip:
                m.print_report6(res)
            else:
                m.print_report(res, dns_rec=True)
    finally:
        if old is None:
            os.environ.pop("NO_COLOR", None)
        else:
            os.environ["NO_COLOR"] = old
    return buf.getvalue(), ((res.get("completeness") or {}).get("ok") or 0)

def rs_text(fixture_path, ip, lang, want_rc=0):
    env = dict(os.environ, ACHECK_REPLAY_FILE=str(fixture_path), NO_COLOR="1")
    cmd = [str(BIN), ip]
    if LANGS[lang]:
        cmd.append(LANGS[lang])
    p = subprocess.run(cmd, capture_output=True, text=True, env=env, timeout=120)
    # Baseline self-audit2 P-4: all-sources-failed exits 1 after
    # printing the report; the caller derives want_rc from the
    # baseline completeness count.
    if p.returncode != want_rc:
        raise RuntimeError(f"rs rc={p.returncode} want={want_rc} {p.stderr[:400]}")
    return p.stdout

def main():
    commit_banner()
    cases = ["v4-full", "v6-full", "v4-partial", "v4-allfail", "v4-var01", "v4-var02"]
    langs = sys.argv[1:] or list(LANGS)
    total_bad = 0
    for case in cases:
        fixture = json.loads((FIX / f"{case}.json").read_text(encoding="utf-8"))
        for lang in langs:
            py_raw, py_ok = py_text(fixture, lang)
            py = norm(py_raw)
            if lang == "fa":
                for ln in py:
                    assert not any(ord(c) in range(0x202A, 0x202F) or ord(c) in range(0x2066, 0x206A) for c in ln), "BiDi control in fa golden"
            rs = norm(rs_text(FIX / f"{case}.json", fixture["ip"], lang,
                              want_rc=0 if py_ok else 1))
            (RES / f"text-{case}-{lang}.py.txt").write_text("\n".join(py), encoding="utf-8")
            (RES / f"text-{case}-{lang}.rs.txt").write_text("\n".join(rs), encoding="utf-8")
            import difflib
            d = list(difflib.unified_diff(py, rs, "py", "rs", lineterm=""))
            status = "IDENTICAL" if not d else f"DIFF {len(d)} lines"
            if d:
                total_bad += 1
            print(f"== {case} {lang}: py={len(py)} rs={len(rs)} {status}")
            for ln in d[:40]:
                print("   ", ln)
    return 1 if total_bad else 0

if __name__ == "__main__":
    sys.exit(main())
