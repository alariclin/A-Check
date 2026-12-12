#!/usr/bin/env python3
"""Shortcut Python<->Rust interop end-to-end (Neon4 A3, Linux CI).

Direction 1: Python installs (legacy acheck.py launchers + state)
-> Rust status (managed OK) -> Rust partial migrate (one name)
-> Rust full migrate -> Rust remove (nothing orphaned).
Direction 2: Rust installs -> Python status (entries OK)
-> Python remove. Python's remove only retires its own managed
script path, so a Rust acheck-bin may remain; that residual is
reported, and Rust remove must then finish the job cleanly.
Hermetic: temp HOME, PATH without ac/acheck hits, no network.
Env: ACHECK_RS (default rust/target/release/acheck-rs),
     ACHECK_BASELINE (default repo acheck.py).
"""
import json, os, pathlib, subprocess, sys, tempfile

ROOT = pathlib.Path(__file__).resolve().parents[2]
BASE = pathlib.Path(os.environ.get("ACHECK_BASELINE", ROOT / "acheck.py"))
BIN = pathlib.Path(os.environ.get(
    "ACHECK_RS", ROOT / "rust/target/release/acheck-rs"))
fails = []

def check(name, cond, detail=""):
    print(f"{'OK ' if cond else 'FAIL'} {name} {detail}")
    if not cond:
        fails.append(name)

def run(cmd, home):
    env = dict(os.environ, HOME=str(home), PATH="/nonexistent",
               XDG_DATA_HOME="", NO_COLOR="1", ACHECK_NO_GEO_UPDATE="1")
    env.pop("ACHECK_SYSROOT", None)
    p = subprocess.run(cmd, capture_output=True, text=True, env=env,
                       stdin=subprocess.DEVNULL, timeout=120)
    return p.returncode, p.stdout, p.stderr

def py(home, *args):
    return run([sys.executable, str(BASE), *args], home)

def rs(home, *args):
    return run([str(BIN), *args], home)

def status_json(fn, home):
    rc, out, err = fn(home, "--shortcut", "status", "--json", "--en")
    try:
        return rc, json.loads(out)
    except Exception:
        return rc, {"_raw": out, "_err": err}

def main():
    print(f"baseline={BASE} rust={BIN}")
    assert BIN.exists(), f"rust binary missing: {BIN}"
    with tempfile.TemporaryDirectory(prefix="acheck-interop-") as td:
        # ---- direction 1: Python -> Rust ----
        home = pathlib.Path(td) / "h1"; home.mkdir()
        data = home / ".local/share/acheck"; bindir = home / ".local/bin"
        rc, out, err = py(home, "--shortcut", "install", "--names",
                          "acheck,ac", "--accept-ac-risk", "--en")
        check("py install", rc == 0, f"rc={rc} {out} {err}")
        check("py legacy script", (data / "acheck.py").exists())
        rc, doc = status_json(rs, home)
        check("rs status of py install", rc == 0 and doc.get("installed") is True, str(doc)[:200])
        check("rs status managed legacy OK",
              doc.get("managed_script", {}).get("status") == "OK"
              and str(doc.get("managed_script", {}).get("path", "")).endswith("acheck.py"),
              str(doc.get("managed_script")))
        check("rs status entries OK",
              all(e["status"] == "OK" for e in doc.get("entries", [])) and len(doc.get("entries", [])) == 2)
        rc, out, err = rs(home, "--shortcut", "install", "--names", "acheck", "--en")
        check("rs partial migrate", rc == 0, f"rc={rc} {out} {err}")
        check("legacy kept while ac unmigrated", (data / "acheck.py").exists())
        state = json.loads((data / "shortcut-state.json").read_text())
        check("legacy hash recorded", bool(state.get("legacy_managed_sha256")), str(state.keys()))
        rc, doc = status_json(py, home)
        # Python entry_intact only parses Python-format launchers:
        # migrated entry reads CHANGED there, legacy entry stays OK.
        # Fail-safe (nothing deleted), documented residual.
        by_name = {e["name"]: e["status"] for e in doc.get("entries", [])}
        check("py status after partial migrate (legacy OK, migrated CHANGED)",
              by_name.get("ac") == "OK" and by_name.get("acheck") == "CHANGED",
              str(by_name))
        rc, out, err = rs(home, "--shortcut", "install", "--accept-ac-risk", "--en")
        check("rs full migrate", rc == 0, f"rc={rc} {out} {err}")
        check("legacy retired after full migrate", not (data / "acheck.py").exists())
        rc, out, err = rs(home, "--shortcut", "remove", "--en")
        check("rs remove", rc == 0, f"rc={rc} {out} {err}")
        check("rs remove leaves nothing",
              not (bindir / "acheck").exists() and not (bindir / "ac").exists()
              and not (data / "acheck-bin").exists()
              and not (data / "shortcut-state.json").exists())

        # ---- direction 2: Rust -> Python ----
        home = pathlib.Path(td) / "h2"; home.mkdir()
        data = home / ".local/share/acheck"; bindir = home / ".local/bin"
        rc, out, err = rs(home, "--shortcut", "install", "--names",
                          "acheck,ac", "--accept-ac-risk", "--en")
        check("rs install", rc == 0, f"rc={rc} {out} {err}")
        rc, doc = status_json(py, home)
        by_name = {e["name"]: e["status"] for e in doc.get("entries", [])}
        check("py status of rs install (entries CHANGED, fail-safe)",
              len(by_name) == 2 and all(v == "CHANGED" for v in by_name.values()),
              str(by_name))
        rc, out, err = py(home, "--shortcut", "remove", "--en")
        check("py remove refuses rust launchers, keeps state",
              rc != 0 and (bindir / "acheck").exists()
              and (data / "shortcut-state.json").exists(), f"rc={rc}")
        print(f"py remove of rs install rc={rc} out={out.strip()[:200]} err={err.strip()[:200]}")
        residual = [p.name for p in data.iterdir()] if data.exists() else []
        print(f"residual after py remove: {residual}")
        # Whatever Python left, Rust remove must finish cleanly
        # (state may already be gone; then acheck-bin is an orphan
        # only if Python deleted state but not the binary).
        if (data / "shortcut-state.json").exists():
            rc, out, err = rs(home, "--shortcut", "remove", "--en")
            check("rs remove finishes py partial remove", rc == 0, f"rc={rc} {out} {err}")
            residual = [p.name for p in data.iterdir()] if data.exists() else []
        check("no orphan acheck-bin after both removes",
              not (data / "acheck-bin").exists(), f"residual={residual}")
        check("launchers gone", not (bindir / "acheck").exists() and not (bindir / "ac").exists())
    print(f"total fails {len(fails)}: {fails}")
    return 1 if fails else 0

if __name__ == "__main__":
    sys.exit(main())
