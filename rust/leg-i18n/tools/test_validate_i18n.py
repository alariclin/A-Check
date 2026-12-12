#!/usr/bin/env python3
"""Neon4-6: check_l_refs must scan integration/src recursively."""
import pathlib, shutil, subprocess, sys, tempfile

def main():
    here = pathlib.Path(__file__).resolve().parent
    root = pathlib.Path(tempfile.mkdtemp())
    try:
        return _run(root, here)
    finally:
        shutil.rmtree(root, ignore_errors=True)

def _run(root, here):
    tools = root / "leg-i18n" / "tools"
    tools.mkdir(parents=True)
    for f in ["validate_i18n.py", "extract_i18n.py"]:
        shutil.copy(here / f, tools / f)
    sub = root / "integration" / "src" / "sub"
    sub.mkdir(parents=True)
    (sub / "nested.rs").write_text('fn x() { let _ = "L9999"; }\n')
    code = (
        f"import sys; sys.path.insert(0, {str(tools)!r});"
        "import validate_i18n as v;"
        "errs = v.check_l_refs({'inline': [{'id': 'L0001', 'templates': {}}]});"
        "print(errs);"
        "sys.exit(0 if any('L9999' in e for e in errs) else 1)"
    )
    r = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True)
    print(r.stdout, r.stderr)
    assert r.returncode == 0, "nested L9999 ref must be caught by rglob scan"
    print("test_validate_i18n OK")

if __name__ == "__main__":
    main()
