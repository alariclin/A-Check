#!/usr/bin/env python3
"""Extract A-Check v4.15.2 i18n resources from baseline acheck.py (AST, no import).

Covers: STR table (T() keys), inline _L() six-language calls, _print_cli_help
f-strings, SCORING_RULES (--explain). Output: assets/i18n.json (deterministic).
Language order in resource: zh, zh-TW, en, ja, ru, fa.
_L positional order in source: zh, en, ja, ru, fa[, zh-TW] (kw zhtw= also used).
"""
import ast
import hashlib
import json
import re
import sys
from pathlib import Path
from string import Formatter

LANGS = ["zh", "zh-TW", "en", "ja", "ru", "fa"]
L_ORDER = ["zh", "en", "ja", "ru", "fa", "zh-TW"]  # _L positional order
PCT_RE = re.compile(r"%[#0\- +]*\d*(?:\.\d+)?([a-zA-Z%])")


def fields(s):
    try:
        return sorted({f for _, f, _, _ in Formatter().parse(s) if f})
    except ValueError:
        return ["<unparseable>"]


def pct_conversions(s):
    return PCT_RE.findall(s)


def template_and_args(node):
    """Return (template, [arg source exprs]) for Constant or 'tmpl' % args."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value, []
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Mod):
        if isinstance(node.left, ast.Constant) and isinstance(node.left.value, str):
            elts = node.right.elts if isinstance(node.right, ast.Tuple) else [node.right]
            return node.left.value, [ast.unparse(e) for e in elts]
    return None, None


def extract(baseline: Path):
    src = baseline.read_text(encoding="utf-8")
    tree = ast.parse(src)
    top = {}
    for node in tree.body:
        if isinstance(node, ast.Assign) and len(node.targets) == 1:
            name = getattr(node.targets[0], "id", None)
            if name in ("STR", "SCORING_RULES", "VERSION", "SHORTCUT_AC_RISK"):
                top[name] = node
    STR = ast.literal_eval(top["STR"].value)
    explain = ast.literal_eval(top["SCORING_RULES"].value)
    version = ast.literal_eval(top["VERSION"].value)
    ac_risk = ast.literal_eval(top["SHORTCUT_AC_RISK"].value)

    # --- T() call sites ---
    t_calls, dynamic_t = {}, []
    for n in ast.walk(tree):
        if isinstance(n, ast.Call) and isinstance(n.func, ast.Name) and n.func.id == "T":
            if n.args and isinstance(n.args[0], ast.Constant) and isinstance(n.args[0].value, str):
                e = t_calls.setdefault(n.args[0].value, {"count": 0, "kwargs": [], "lines": []})
                e["count"] += 1
                e["lines"].append(n.lineno)
                for kw in n.keywords:
                    if kw.arg and kw.arg not in e["kwargs"]:
                        e["kwargs"].append(kw.arg)
            else:
                dynamic_t.append({"line": n.lineno, "expr": ast.unparse(n)})
    for e in t_calls.values():
        e["lines"].sort()
        e["kwargs"].sort()

    # --- _L() inline calls, sorted by (line, col) ---
    l_nodes = [n for n in ast.walk(tree)
               if isinstance(n, ast.Call) and isinstance(n.func, ast.Name) and n.func.id == "_L"]
    l_nodes.sort(key=lambda n: (n.lineno, n.col_offset))
    inline = []
    for i, n in enumerate(l_nodes, 1):
        entry = {"id": f"L{i:04d}", "line": n.lineno}
        if len(n.args) == 1 and isinstance(n.args[0], ast.Starred):
            # _L(*SHORTCUT_AC_RISK): tuple in _L positional order
            assert ast.unparse(n.args[0].value) == "SHORTCUT_AC_RISK", ast.unparse(n)
            entry["kind"] = "starred_tuple"
            entry["source_expr"] = "SHORTCUT_AC_RISK"
            entry["templates"] = {lang: ac_risk[L_ORDER.index(lang)] for lang in LANGS}
            entry["pct_args"] = {lang: [] for lang in LANGS}
            entry["zhtw_fallback_zh"] = False
        elif all(isinstance(a, ast.IfExp) for a in n.args):
            entry["kind"] = "conditional"
            entry["condition"] = ast.unparse(n.args[0].test)
            entry["templates"] = {}
            for lang, a in zip(L_ORDER, n.args):
                assert ast.unparse(a.test) == entry["condition"]
                entry["templates"][lang] = {"then": ast.literal_eval(a.body),
                                            "else": ast.literal_eval(a.orelse)}
            entry["templates"] = {lang: entry["templates"][lang] for lang in LANGS}
            entry["pct_args"] = {lang: [] for lang in LANGS}
            entry["zhtw_fallback_zh"] = len(n.args) == 5
            if entry["zhtw_fallback_zh"]:
                entry["templates"]["zh-TW"] = entry["templates"]["zh"]
        else:
            args = list(n.args)
            zhtw_kw = [kw.value for kw in n.keywords if kw.arg == "zhtw"]
            assert not [kw for kw in n.keywords if kw.arg != "zhtw"], ast.unparse(n)
            if zhtw_kw:
                args.append(zhtw_kw[0])
            assert len(args) in (5, 6), (n.lineno, ast.unparse(n)[:200])
            templates, pct_args, kinds = {}, {}, set()
            for lang, a in zip(L_ORDER, args):
                tmpl, pargs = template_and_args(a)
                assert tmpl is not None, (n.lineno, lang, ast.unparse(a)[:200])
                templates[lang] = tmpl
                pct_args[lang] = pargs
                kinds.add("pct_format" if pargs else "const")
            entry["kind"] = "pct_format" if "pct_format" in kinds else "const"
            entry["zhtw_fallback_zh"] = len(args) == 5
            if entry["zhtw_fallback_zh"]:
                templates["zh-TW"] = templates["zh"]
                pct_args["zh-TW"] = pct_args["zh"]
            entry["templates"] = {lang: templates[lang] for lang in LANGS}
            entry["pct_args"] = {lang: pct_args[lang] for lang in LANGS}
        # placeholder signature from en (canonical) + per-lang for validator
        def sig(t):
            if isinstance(t, dict):
                return {"fields": fields(t["then"]) + fields(t["else"]),
                        "pct": pct_conversions(t["then"]) + pct_conversions(t["else"])}
            return {"fields": fields(t), "pct": pct_conversions(t)}
        entry["placeholders"] = {lang: sig(entry["templates"][lang]) for lang in LANGS}
        inline.append(entry)

    # --- help f-strings: {T('title')} -> {title}, {VERSION} -> {version} ---
    help_texts = {}
    for node in tree.body:
        if isinstance(node, ast.FunctionDef) and node.name == "_print_cli_help":
            var2lang = {"help_zh": "zh", "help_en": "en", "help_zhtw": "zh-TW",
                        "help_ja": "ja", "help_ru": "ru", "help_fa": "fa"}
            for stmt in node.body:
                if isinstance(stmt, ast.Assign) and getattr(stmt.targets[0], "id", "") in var2lang:
                    lang = var2lang[stmt.targets[0].id]
                    parts = []
                    for v in stmt.value.values:  # JoinedStr
                        if isinstance(v, ast.Constant):
                            parts.append(v.value)
                        elif isinstance(v, ast.FormattedValue):
                            expr = ast.unparse(v.value)
                            if expr == "T('title')":
                                parts.append("{title}")
                            elif expr == "VERSION":
                                parts.append("{version}")
                            else:
                                raise AssertionError(f"help {lang}: unexpected {expr}")
                    help_texts[lang] = "".join(parts)
    assert set(help_texts) == set(LANGS), help_texts.keys()
    assert set(explain) == set(LANGS), explain.keys()
    assert set(STR) == set(LANGS), STR.keys()

    str_keys = list(STR["zh"].keys())
    return {
        "schema_version": 1,
        "source": {
            "file": "acheck.py",
            "version": version,
            "sha256": hashlib.sha256(src.encode("utf-8")).hexdigest(),
            "lines": src.count("\n") + (0 if src.endswith("\n") else 1),
        },
        "languages": LANGS,
        "default_language": "zh",
        "fallback_language": "en",
        "str_keys": str_keys,
        "strings": {lang: {k: STR[lang][k] for k in str_keys} for lang in LANGS},
        "string_placeholders": {
            k: {lang: {"fields": fields(STR[lang][k]),
                       "pct": pct_conversions(STR[lang][k])} for lang in LANGS}
            for k in str_keys
        },
        "t_calls": {k: t_calls[k] for k in sorted(t_calls)},
        "dynamic_t_calls": sorted(dynamic_t, key=lambda d: d["line"]),
        "inline": inline,
        "help": {lang: help_texts[lang] for lang in LANGS},
        "help_note": "template placeholders {title}=T('title'), {version}=VERSION; "
                     "baseline print() adds one trailing newline",
        "explain": {lang: explain[lang] for lang in LANGS},
        "explain_note": "SCORING_RULES verbatim; baseline print() adds one trailing newline; "
                        "--explain --json wraps as {\"explain\": text, \"language\": LANG}",
    }


def main():
    here = Path(__file__).resolve().parent.parent
    baseline = Path(sys.argv[1]) if len(sys.argv) > 1 else \
        here / "../../acheck.py"
    data = extract(baseline.resolve())
    out = here / "assets" / "i18n.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(data, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
    print(f"wrote {out} ({out.stat().st_size} bytes)")
    print(f"STR keys/lang={len(data['str_keys'])} t_literal_keys={len(data['t_calls'])} "
          f"dynamic_t={len(data['dynamic_t_calls'])} inline_L={len(data['inline'])} "
          f"help_langs={len(data['help'])} explain_langs={len(data['explain'])}")


if __name__ == "__main__":
    main()
