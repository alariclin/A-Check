#!/usr/bin/env python3
"""Validate assets/i18n.json against baseline acheck.py.

Checks (exit 1 on any failure):
1. Six languages, STR key sets identical across languages and equal to baseline,
   every value byte-identical to baseline STR.
2. T() literal call keys subset of STR keys; unused keys reported.
3. Placeholders: {field} sets and %-conversion sequences identical across
   languages for every STR key and _L entry, except the one documented
   asymmetry speed_ask/ru extra {u4}/{u6} (Russian plural units, always
   supplied by the call site; other languages ignore extra kwargs).
4. _L entries: count, templates, pct arg exprs identical to fresh extraction;
   zh-TW fallback entries equal zh.
5. help/explain: six languages, byte-identical to fresh extraction,
   help placeholders exactly {title},{version}.
6. Protocol/tech names never translated: if the en text contains a token,
   every other language's same entry must contain it verbatim.
"""
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from extract_i18n import LANGS, extract, fields, pct_conversions  # noqa: E402

PROTOCOL_TOKENS = [
    "Trojan-Reality", "SOCKS5", "CDN", "Reality", "REALITY", "Vision",
    "Hysteria", "Shadowsocks", "VLESS", "XHTTP", "TUIC", "AnyTLS",
    "ShadowTLS", "WARP", "Trojan", "DNSBL", "IPv4", "IPv6", "TCP", "UDP",
]
# Documented placeholder asymmetry: (key, lang) -> extra fields allowed.
FIELD_EXCEPTIONS = {("speed_ask", "ru"): {"u4", "u6"}}
# Baseline itself renders DNSBL descriptively in zh/zh-TW
# ("IP地址黑名单数据库", _L@15024/@15210); extraction stays verbatim for
# replay fidelity, so these are documented exceptions, not extraction bugs.
TOKEN_EXCEPTIONS = {("L0015@15024", "DNSBL", "zh"), ("L0015@15024", "DNSBL", "zh-TW"),
                    ("L0021@15210", "DNSBL", "zh"), ("L0021@15210", "DNSBL", "zh-TW")}


def check_l_refs(data):
    """Return L-ref drift errors (empty = OK). Pure over `data` plus
    the integration sources tree next to this leg."""
    import re
    root = Path(__file__).resolve().parents[2]
    ids = {e["id"] for e in data.get("inline", [])}
    refs = set()
    src = root / "integration" / "src"
    if src.is_dir():
        for f in src.rglob("*.rs"):
            refs.update(re.findall(r'"(L\d{4})"', f.read_text(encoding="utf-8")))
    errs = [f"L refs missing from i18n.json: {sorted(refs - ids)}"] \
        if refs - ids else []
    for e in data.get("inline", []):
        if e["id"] in refs:
            for lg in LANGS:
                v = e.get("templates", {}).get(lg)
                texts = [v.get("then"), v.get("else")] if isinstance(v, dict) else [v]
                if not any(texts):
                    errs.append(f"empty template {e['id']} {lg}")
    if not errs:
        print(f"L-refs OK: {len(refs)} refs, {len(ids)} inline ids")
    return errs


def main():
    here = Path(__file__).resolve().parent.parent
    baseline = Path(sys.argv[1]) if len(sys.argv) > 1 else \
        here / "../../acheck.py"
    data = json.loads((here / "assets/i18n.json").read_text(encoding="utf-8"))
    fresh = extract(baseline.resolve())
    errors, notes = [], []

    if data["languages"] != LANGS:
        errors.append(f"languages {data['languages']} != {LANGS}")
    if data["source"]["sha256"] != fresh["source"]["sha256"]:
        errors.append("source sha256 drift vs baseline")

    # 1. STR key-set equality + verbatim values
    key_sets = {lang: set(data["strings"][lang]) for lang in LANGS}
    union = set.union(*key_sets.values())
    for lang in LANGS:
        if key_sets[lang] != union:
            errors.append(f"STR {lang} missing {sorted(union - key_sets[lang])}")
        if data["strings"][lang] != fresh["strings"][lang]:
            bad = [k for k in union
                   if data["strings"][lang].get(k) != fresh["strings"][lang].get(k)]
            errors.append(f"STR {lang} values differ from baseline: {bad[:5]}")
    if data["str_keys"] != fresh["str_keys"]:
        errors.append("str_keys order/content differs from baseline zh insertion order")

    # 2. T() coverage
    t_keys = set(data["t_calls"])
    if not t_keys <= union:
        errors.append(f"T() keys not in STR: {sorted(t_keys - union)}")
    notes.append(f"T() literal keys {len(t_keys)}/{len(union)}, "
                 f"literal-unused STR keys {sorted(union - t_keys)} "
                 f"(private_ip reached dynamically via parse_any_ip error key, "
                 f"so effective coverage 219/219), "
                 f"dynamic T() calls {len(data['dynamic_t_calls'])} "
                 f"{[d['expr'] + '@' + str(d['line']) for d in data['dynamic_t_calls']]}")
    if data["t_calls"] != fresh["t_calls"] or data["dynamic_t_calls"] != fresh["dynamic_t_calls"]:
        errors.append("t_calls metadata differs from fresh extraction")

    # 3. STR placeholders
    for key in data["str_keys"]:
        base_fields = set(fields(data["strings"]["en"][key]))
        base_pct = pct_conversions(data["strings"]["en"][key])
        for lang in LANGS:
            f = set(fields(data["strings"][lang][key]))
            extra = FIELD_EXCEPTIONS.get((key, lang), set())
            if f != base_fields | extra:
                errors.append(f"STR {key}/{lang} fields {sorted(f)} != en {sorted(base_fields)}"
                              + (f" +{sorted(extra)}" if extra else ""))
            if pct_conversions(data["strings"][lang][key]) != base_pct:
                errors.append(f"STR {key}/{lang} pct {pct_conversions(data['strings'][lang][key])}"
                              f" != en {base_pct}")
        # T() kwargs must cover en fields when the call passes kwargs
        kw = set(data["t_calls"].get(key, {}).get("kwargs", []))
        if kw and not base_fields <= kw:
            errors.append(f"T({key}) kwargs {sorted(kw)} do not cover fields {sorted(base_fields)}")

    # 4. _L inline
    if data["inline"] != fresh["inline"]:
        errors.append("inline _L entries differ from fresh extraction")
    for e in data["inline"]:
        sigs = {}
        for lang in LANGS:
            t = e["templates"][lang]
            texts = [t["then"], t["else"]] if isinstance(t, dict) else [t]
            sigs[lang] = (sorted({f for x in texts for f in fields(x)}),
                          [c for x in texts for c in pct_conversions(x)])
        if len({(tuple(v[0]), tuple(v[1])) for v in sigs.values()}) > 1:
            errors.append(f"{e['id']}@{e['line']} placeholder mismatch {sigs}")
        if e["zhtw_fallback_zh"] and e["templates"]["zh-TW"] != e["templates"]["zh"]:
            errors.append(f"{e['id']} zh-TW fallback != zh")
    notes.append(f"_L entries {len(data['inline'])}, "
                 f"zh-TW fallback-to-zh {sum(e['zhtw_fallback_zh'] for e in data['inline'])}")

    # 5. help / explain
    for name in ("help", "explain"):
        if set(data[name]) != set(LANGS):
            errors.append(f"{name} languages {sorted(data[name])}")
        if data[name] != fresh[name]:
            errors.append(f"{name} differs from fresh extraction")
    for lang in LANGS:
        if set(fields(data["help"][lang])) != {"title", "version"}:
            errors.append(f"help/{lang} fields {fields(data['help'][lang])}")

    # 6. protocol names untranslated (en -> all languages, same entry)
    def check_tokens(label, texts):
        en = texts["en"]
        en_text = en["then"] + en["else"] if isinstance(en, dict) else en
        for tok in PROTOCOL_TOKENS:
            if tok in en_text:
                for lang in LANGS:
                    t = texts[lang]
                    text = t["then"] + t["else"] if isinstance(t, dict) else t
                    if tok not in text:
                        if (label, tok, lang) in TOKEN_EXCEPTIONS:
                            notes.append(f"baseline token exception {label} {tok} absent in {lang}")
                        else:
                            errors.append(f"protocol token {tok!r} in en {label} missing in {lang}")

    for key in data["str_keys"]:
        check_tokens(f"STR {key}", {lang: data["strings"][lang][key] for lang in LANGS})
    for e in data["inline"]:
        check_tokens(f"{e['id']}@{e['line']}", e["templates"])
    check_tokens("help", data["help"])
    check_tokens("explain", data["explain"])

    # 7. L-number drift gate: every "L####" referenced from Rust
    # integration sources exists in i18n.json with non-empty templates
    # in all six languages. (Previously defined after sys.exit(main())
    # and never ran.)
    errors.extend(check_l_refs(data))

    for n in notes:
        print("note:", n)
    if errors:
        print(f"FAIL ({len(errors)}):")
        for e in errors:
            print(" -", e)
        return 1
    print(f"OK: STR {len(union)} keys x {len(LANGS)} langs key-set equal, "
          f"_L {len(data['inline'])} entries, help/explain {len(LANGS)} langs, "
          f"placeholders consistent (1 documented exception), protocol tokens verbatim")
    return 0


if __name__ == "__main__":
    sys.exit(main())

