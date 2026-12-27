use acheck_i18n::*;
use std::collections::BTreeSet;

const PROTOCOL_TOKENS: &[&str] = &[
    "Trojan-Reality",
    "SOCKS5",
    "CDN",
    "Reality",
    "REALITY",
    "Vision",
    "Hysteria",
    "Shadowsocks",
    "VLESS",
    "XHTTP",
    "TUIC",
    "AnyTLS",
    "ShadowTLS",
    "WARP",
    "Trojan",
    "DNSBL",
    "IPv4",
    "IPv6",
    "TCP",
    "UDP",
];

#[test]
fn embedded_resource_matches_asset_and_is_compressed() {
    let asset = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/assets/i18n.json"))
        .expect("read assets/i18n.json");
    // Embedded copy is the runtime subset only (build.rs strips
    // extraction metadata); metadata assertions read the asset.
    let asset_doc: serde_json::Value = serde_json::from_str(&asset).unwrap();
    let embedded: serde_json::Value = serde_json::from_str(resource_json_text()).unwrap();
    for key in ["str_keys", "strings", "help", "explain"] {
        assert_eq!(embedded[key], asset_doc[key], "embedded {key} drift");
    }
    // inline: runtime subset only (id/templates/condition);
    // extraction metadata stays in the asset for contract tests.
    let emb_inline = embedded["inline"].as_array().unwrap();
    let ast_inline = asset_doc["inline"].as_array().unwrap();
    assert_eq!(emb_inline.len(), ast_inline.len());
    for (e, a) in emb_inline.iter().zip(ast_inline) {
        for key in ["id", "templates", "condition"] {
            assert_eq!(e[key], a[key], "embedded inline {key} drift");
        }
        for dead in [
            "line",
            "kind",
            "zhtw_fallback_zh",
            "pct_args",
            "placeholders",
        ] {
            assert!(
                e.get(dead).is_none(),
                "dead inline metadata embedded: {dead}"
            );
        }
    }
    for dead in [
        "string_placeholders",
        "t_calls",
        "dynamic_t_calls",
        "source",
    ] {
        assert!(
            embedded.get(dead).is_none(),
            "dead metadata embedded: {dead}"
        );
    }
    assert!(
        EMBEDDED_GZ_LEN < asset.len() / 3,
        "gz {EMBEDDED_GZ_LEN} vs raw {}",
        asset.len()
    );
    assert_eq!(asset_doc["source"]["version"].as_str(), Some("4.17.12"));
    assert_eq!(
        asset_doc["source"]["sha256"].as_str(),
        Some("b0346f2f5117bcdb25efa55d29b0f38393c6048db0694d0870f6b5e50663784a")
    );
}

#[test]
fn str_key_sets_equal_across_six_languages() {
    let keys = str_keys();
    assert_eq!(keys.len(), 232);
    let want: BTreeSet<&str> = keys.iter().copied().collect();
    for lang in Lang::ALL {
        let table = resource()["strings"][lang.code()].as_object().unwrap();
        let got: BTreeSet<&str> = table.keys().map(|k| k.as_str()).collect();
        assert_eq!(got, want, "key set drift in {}", lang.code());
        assert!(
            table
                .values()
                .all(|v| v.as_str().is_some_and(|s| !s.is_empty()))
        );
    }
}

#[test]
fn t_call_coverage() {
    // t_calls is extraction metadata: read from the asset, it is
    // not part of the embedded runtime subset.
    let asset = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/assets/i18n.json"))
        .expect("read assets/i18n.json");
    let asset_doc: serde_json::Value = serde_json::from_str(&asset).unwrap();
    let t_calls = asset_doc["t_calls"].as_object().unwrap();
    assert_eq!(t_calls.len(), 231, "literal T() keys");
    let unused: Vec<&str> = str_keys()
        .into_iter()
        .filter(|k| !t_calls.contains_key(*k))
        .collect();
    assert_eq!(unused, vec!["private_ip"]);
    assert_eq!(asset_doc["dynamic_t_calls"].as_array().unwrap().len(), 2);
}

#[test]
fn placeholders_consistent_across_languages() {
    for key in str_keys() {
        let en = t(Lang::En, key);
        let (en_fields, en_pct) = (fields_of(en), pct_conversions_of(en));
        for lang in Lang::ALL {
            let tmpl = t(lang, key);
            let mut want_fields = en_fields.clone();
            if key == "speed_ask" && lang == Lang::Ru {
                // documented asymmetry: Russian plural units {u4}/{u6}
                want_fields.extend(["u4".to_string(), "u6".to_string()]);
                want_fields.sort();
            }
            assert_eq!(fields_of(tmpl), want_fields, "{key}/{} fields", lang.code());
            assert_eq!(
                pct_conversions_of(tmpl),
                en_pct,
                "{key}/{} pct",
                lang.code()
            );
        }
    }
    // inline _L placeholders
    for e in resource()["inline"].as_array().unwrap() {
        let mut sigs = Vec::new();
        for lang in Lang::ALL {
            let t = &e["templates"][lang.code()];
            let texts: Vec<&str> = match (t.as_str(), t["then"].as_str(), t["else"].as_str()) {
                (Some(s), _, _) => vec![s],
                (_, Some(a), Some(b)) => vec![a, b],
                _ => panic!("bad template in {}", e["id"]),
            };
            let mut f: Vec<String> = texts.iter().flat_map(|x| fields_of(x)).collect();
            f.sort();
            f.dedup();
            let p: Vec<String> = texts.iter().flat_map(|x| pct_conversions_of(x)).collect();
            sigs.push((f, p));
        }
        assert!(
            sigs.windows(2).all(|w| w[0] == w[1]),
            "{} placeholder drift",
            e["id"]
        );
    }
}

#[test]
fn inline_entries_complete() {
    // Metadata (zhtw_fallback_zh/kind) lives only in the asset;
    // the embedded copy carries id/templates/condition.
    let asset = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/assets/i18n.json"))
        .expect("read assets/i18n.json");
    let asset_doc: serde_json::Value = serde_json::from_str(&asset).unwrap();
    let inline = asset_doc["inline"].as_array().unwrap();
    assert_eq!(inline.len(), 185);
    let fallback = inline
        .iter()
        .filter(|e| e["zhtw_fallback_zh"].as_bool() == Some(true))
        .count();
    assert_eq!(fallback, 10);
    for e in inline {
        for lang in Lang::ALL {
            assert!(
                e["templates"].get(lang.code()).is_some(),
                "{} missing {}",
                e["id"],
                lang.code()
            );
        }
        if e["zhtw_fallback_zh"].as_bool() == Some(true) {
            assert_eq!(e["templates"]["zh-TW"], e["templates"]["zh"], "{}", e["id"]);
        }
    }
    // the single conditional entry
    let cond: Vec<_> = inline
        .iter()
        .filter(|e| e["kind"].as_str() == Some("conditional"))
        .collect();
    assert_eq!(cond.len(), 1);
    let id = cond[0]["id"].as_str().unwrap();
    let (condition, then, els) = inline_conditional(Lang::En, id).unwrap();
    assert_eq!(condition, "risk_unconfirmed");
    assert!(then.contains("[1/2/3/4]") && els.contains("[1/2/3]"));
    assert!(inline_template(Lang::En, id).is_none());
}

#[test]
fn help_and_explain_six_languages() {
    for lang in Lang::ALL {
        assert_eq!(fields_of(help_template(lang)), vec!["title", "version"]);
        let rendered = help(lang, "4.17.12");
        assert!(
            rendered.contains("v4.17.12"),
            "help {} version",
            lang.code()
        );
        assert!(
            rendered.contains(t(lang, "title")),
            "help {} title",
            lang.code()
        );
        assert!(!rendered.contains("{title}") && !rendered.contains("{version}"));
        assert!(explain(lang).len() > 1000, "explain {}", lang.code());
    }
    assert!(help(Lang::En, "4.17.12").contains("Usage: acheck-rs"));
    // baseline SCORING_RULES texts start with a leading newline, kept verbatim
    assert!(explain(Lang::En).starts_with("\nScoring rules (v4.17.12"));
}

#[test]
fn protocol_names_never_translated() {
    // baseline exception: zh/zh-TW render DNSBL descriptively in two _L entries
    let exceptions: BTreeSet<(&str, &str, &str)> = [
        ("L0015", "DNSBL", "zh"),
        ("L0015", "DNSBL", "zh-TW"),
        ("L0021", "DNSBL", "zh"),
        ("L0021", "DNSBL", "zh-TW"),
    ]
    .into_iter()
    .collect();
    let check = |label: &str, texts: &dyn Fn(Lang) -> String| {
        let en = texts(Lang::En);
        for tok in PROTOCOL_TOKENS {
            if en.contains(tok) {
                for lang in Lang::ALL {
                    if exceptions.contains(&(label, tok, lang.code())) {
                        continue;
                    }
                    assert!(
                        texts(lang).contains(tok),
                        "{tok} in en {label} missing in {}",
                        lang.code()
                    );
                }
            }
        }
    };
    for key in str_keys() {
        check(key, &|lang| t(lang, key).to_string());
    }
    for e in resource()["inline"].as_array().unwrap() {
        let id = e["id"].as_str().unwrap().to_string();
        check(&id, &|lang| {
            let t = &e["templates"][lang.code()];
            match t.as_str() {
                Some(s) => s.to_string(),
                None => format!(
                    "{}{}",
                    t["then"].as_str().unwrap_or(""),
                    t["else"].as_str().unwrap_or("")
                ),
            }
        });
    }
    check("help", &|lang| help_template(lang).to_string());
    check("explain", &|lang| explain(lang).to_string());
}

#[test]
fn t_semantics_fallback_and_format() {
    assert_eq!(t(Lang::Zh, "title"), "IP 信誉检测");
    assert_eq!(t(Lang::Zh, "no_such_key"), "no_such_key");
    assert_eq!(Lang::from_flag("--zh-tw"), Some(Lang::ZhTw));
    assert_eq!(Lang::from_code("zh-TW"), Some(Lang::ZhTw));
    // speed_ask: ru needs u4/u6, en ignores them
    let args = [
        ("n4", "28"),
        ("n6", "6"),
        ("cap", "1024"),
        ("cap2", "2048"),
        ("u4", "узлов"),
        ("u6", "узлов"),
    ];
    let ru = t_format(Lang::Ru, "speed_ask", &args);
    assert!(ru.contains("28 узлов IPv4") && !ru.contains("{u4}"), "{ru}");
    let en = t_format(Lang::En, "speed_ask", &args);
    assert!(en.contains("28 IPv4 nodes"), "{en}");
    // missing field -> en fallback if en fields covered, else <?>
    let partial = t_format(Lang::Zh, "v6_same_exit", &[("wrong", "x")]);
    assert!(partial.contains("<?>"), "{partial}");
    // pct templates: caller pre-formats numbers
    assert_eq!(
        pct_format("最快线路: %s · 下载 %.1f Mbps", &["Tokyo", "123.4"]),
        "最快线路: Tokyo · 下载 123.4 Mbps"
    );
    assert_eq!(pct_format("100%% %r", &["'x'"]), "100% 'x'");
    // width/precision/spec support (API robustness; templates use %s/%r)
    assert_eq!(pct_format("[%5s]", &["ab"]), "[   ab]");
    assert_eq!(pct_format("[%-5s]", &["ab"]), "[ab   ]");
    assert_eq!(pct_format("%05d", &["42"]), "00042");
    assert_eq!(pct_format("%.1f", &["3.14159"]), "3.1");
    assert_eq!(pct_format("%.1f", &["123.4"]), "123.4");
    assert_eq!(acheck_i18n::format_fields("{n:03d}", &[("n", "7")]), "007");
    assert_eq!(
        acheck_i18n::format_fields("[{n:>8}]", &[("n", "ab")]),
        "[      ab]"
    );
    assert_eq!(
        acheck_i18n::format_fields("[{n:<8}]", &[("n", "ab")]),
        "[ab      ]"
    );
    assert_eq!(
        acheck_i18n::format_fields("[{n:^8}]", &[("n", "ab")]),
        "[   ab   ]"
    );
    assert_eq!(
        acheck_i18n::format_fields("{n:.2f}", &[("n", "3.14159")]),
        "3.14"
    );
}

#[test]
fn ru_plural_matches_baseline_rules() {
    assert_eq!(ru_plural(1, "узел", "узла", "узлов"), "узел");
    assert_eq!(ru_plural(3, "узел", "узла", "узлов"), "узла");
    assert_eq!(ru_plural(28, "узел", "узла", "узлов"), "узлов");
    assert_eq!(ru_plural(11, "узел", "узла", "узлов"), "узлов");
    assert_eq!(ru_plural(21, "узел", "узла", "узлов"), "узел");
    assert_eq!(ru_plural(-2, "узел", "узла", "узлов"), "узла");
}

#[test]
fn h2_format_width_precision_capped() {
    let out = acheck_i18n::format_fields("{n:999999999}", &[("n", "x")]);
    assert!(out.chars().count() <= 1000, "{}", out.chars().count());
    let out = acheck_i18n::format_fields("{n:.999999999f}", &[("n", "1.5")]);
    assert!(out.chars().count() <= 1002, "{}", out.chars().count());
}

#[test]
fn neon_d_pct_format_python_semantics() {
    // Python: "%x" % -255 == "-ff" (sign-magnitude, not two's complement)
    assert_eq!(pct_format("%x", &["-255"]), "-ff");
    assert_eq!(pct_format("%X", &["-255"]), "-FF");
    assert_eq!(pct_format("%o", &["-8"]), "-10");
    // Python: "%e" % 12345.678 == "1.234568e+04" (signed 2-digit exp)
    assert_eq!(pct_format("%e", &["12345.678"]), "1.234568e+04");
    assert_eq!(pct_format("%.2E", &["0.00123"]), "1.23E-03");
    // Python: "%.3g" % 12345.0 == "1.23e+04"; "%g" % 0.0000123 == "1.23e-05"
    assert_eq!(pct_format("%.3g", &["12345"]), "1.23e+04");
    assert_eq!(pct_format("%g", &["0.0000123"]), "1.23e-05");
    assert_eq!(pct_format("%g", &["100000"]), "100000");
    assert_eq!(pct_format("%g", &["1000000"]), "1e+06");
    assert_eq!(pct_format("[%%]", &[]), "[%]");
}

#[test]
fn neon41710_leg_b_python_format_regressions() {
    // M28 values checked against CPython format() 2026-12-25.
    assert_eq!(format_fields("{n:x}", &[("n", "-255")]), "-ff");
    assert_eq!(
        format_fields("{n:.6e}", &[("n", "12345.678")]),
        "1.234568e+04"
    );
    assert_eq!(format_fields("{n:.2g}", &[("n", "1234567")]), "1.2e+06");
    assert_eq!(format_fields("{n:.2}", &[("n", "3.14159")]), "3.1");
    assert_eq!(format_fields("{n:.2}", &[("n", "1.0")]), "1.0");
    assert_eq!(format_fields("{n:.2}", &[("n", "10.0")]), "1e+01");
    assert_eq!(format_fields("{n:.6g}", &[("n", "999999.9")]), "1e+06");
    assert_eq!(format_fields("{n:.2g}", &[("n", "0.00009999")]), "0.0001");
    assert_eq!(format_fields("{n:g}", &[("n", "-0.0")]), "-0");
    assert_eq!(format_fields("{n:08f}", &[("n", "nan")]), "00000nan");
    assert_eq!(format_fields("{n:f}", &[("n", "inf")]), "inf");
    assert_eq!(format_fields("{n:F}", &[("n", "-inf")]), "-INF");
}
