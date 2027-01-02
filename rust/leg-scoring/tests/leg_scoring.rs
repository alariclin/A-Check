//! Boundary tests. Expected values were produced by running the Python
//! baseline (acheck.py v4.17.16) on the same inputs (differential oracle),
//! not hand-derived.

use acheck_leg_scoring::geo::*;
use acheck_leg_scoring::ip::*;
use acheck_leg_scoring::profile::build_unified_profile;
use acheck_leg_scoring::scoring::*;
use acheck_leg_scoring::value::*;
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr};

// ------------------------------------------------------------ value helpers

#[test]
fn clean_str_strips_controls_and_non_strings() {
    assert_eq!(clean_str(Some(&json!("  hi\u{202e}there \n"))), "hithere");
    assert_eq!(clean_str(Some(&json!("\u{1b}[31mred\u{1b}[0m"))), "red");
    assert_eq!(clean_str(Some(&json!(42))), "");
    assert_eq!(clean_str(Some(&json!(null))), "");
    assert_eq!(clean_str(None), "");
    // ZWNJ kept (legitimate), bidi override stripped
    assert_eq!(strip_cc("a\u{200c}b"), "a\u{200c}b");
    // F-15: truncated CSI dropped whole; C1 CSI, OSC, DEL, LRM too
    assert_eq!(strip_cc("\u{1b}[31"), "");
    assert_eq!(strip_cc("\u{9b}31mred\u{9b}0m"), "red");
    assert_eq!(strip_cc("\u{1b}]0;title\u{7}ok"), "ok");
    assert_eq!(strip_cc("a\u{7f}b\u{200e}c\u{200f}d"), "abcd");
}

#[test]
fn strict_bool_and_score_cleaning() {
    assert_eq!(strict_bool(Some(&json!(true))), Some(true));
    assert_eq!(strict_bool(Some(&json!("false"))), None);
    assert_eq!(strict_bool(Some(&json!(0))), None);
    assert_eq!(clamp_score(Some(&json!(150))), Some(Score::Int(100)));
    assert_eq!(clamp_score(Some(&json!(-5))), Some(Score::Int(0)));
    assert_eq!(clamp_score(Some(&json!(85.0))), Some(Score::Int(85)));
    assert_eq!(clamp_score(Some(&json!("85"))), None);
    assert_eq!(clamp_score(Some(&json!(true))), None);
    // coerce keeps float-ness
    assert_eq!(coerce_score(Some(&json!(85.0))), Some(Score::Float(85.0)));
    assert_eq!(coerce_score(Some(&json!(85))), Some(Score::Int(85)));
    assert_eq!(Score::Float(43.0).py_format(), "43.0");
    assert_eq!(Score::Float(85.5).py_format(), "85.5");
}

#[test]
fn supp11_py_format_float_scientific_matches_python() {
    // Expected strings are CPython str(float) output verbatim
    // (checked 2026-12-24): scientific below 1e-4 / at 1e16+,
    // signed at-least-two-digit exponent. A near-zero age_years
    // reaches this via scoring evidence ("BGP 1e-05yr").
    for (f, want) in [
        (1e-5, "1e-05"),
        (1.5e-5, "1.5e-05"),
        (9.9e-5, "9.9e-05"),
        (-1e-5, "-1e-05"),
        (2.5e-7, "2.5e-07"),
        (5e-324, "5e-324"),
        (0.0001, "0.0001"),
        (0.000123, "0.000123"),
        (1e15, "1000000000000000.0"),
        (1e16, "1e+16"),
        (1.23e16, "1.23e+16"),
        (12345678901234568.0, "1.2345678901234568e+16"),
        (-0.0, "-0.0"),
        (0.0, "0.0"),
    ] {
        assert_eq!(py_format_float(f), want, "{f}");
        assert_eq!(Score::Float(f).py_format(), want, "{f}");
    }
    assert_eq!(py_format_float(f64::NAN), "nan");
    assert_eq!(py_format_float(f64::INFINITY), "inf");
    assert_eq!(py_format_float(f64::NEG_INFINITY), "-inf");
}

#[test]
fn safe_nonneg_int_boundaries() {
    assert_eq!(safe_nonneg_int(Some(&json!(7))), Some(7));
    assert_eq!(safe_nonneg_int(Some(&json!(7.0))), Some(7));
    assert_eq!(safe_nonneg_int(Some(&json!(7.5))), None);
    assert_eq!(safe_nonneg_int(Some(&json!(-1))), None);
    assert_eq!(safe_nonneg_int(Some(&json!(true))), None);
    assert_eq!(safe_nonneg_int(Some(&json!(" 42 "))), Some(42));
    assert_eq!(safe_nonneg_int(Some(&json!("4.2"))), None);
    assert_eq!(safe_nonneg_int(Some(&json!(""))), None);
}

#[test]
fn coord_and_asn_and_misc() {
    assert_eq!(clean_coord(Some(&json!(34.5)), -90.0, 90.0), Some(34.5));
    assert_eq!(clean_coord(Some(&json!("34.5")), -90.0, 90.0), Some(34.5));
    assert_eq!(clean_coord(Some(&json!(91)), -90.0, 90.0), None);
    assert_eq!(clean_coord(Some(&json!(true)), -90.0, 90.0), None);
    assert_eq!(clean_coord(Some(&json!("Sign up")), -90.0, 90.0), None);
    assert_eq!(parse_asn(Some(&json!("AS15169"))), Some(15169));
    assert_eq!(parse_asn(Some(&json!("as 15169"))), Some(15169));
    assert_eq!(parse_asn(Some(&json!(15169.0))), Some(15169));
    assert_eq!(parse_asn(Some(&json!(4294967296u64))), None);
    assert_eq!(parse_asn(Some(&json!(true))), None);
    assert_eq!(parse_asn(Some(&json!("AS15169x"))), None);
    assert!(resp_ip_ok(&json!({}), "8.8.8.8"));
    assert!(!resp_ip_ok(&json!({"ip": null}), "8.8.8.8"));
    assert!(resp_ip_ok(
        &json!({"ip": "2606:4700:0:0::1111"}),
        "2606:4700::1111"
    ));
    assert_eq!(lucene_escape("a\\b\"c"), "a\\\\b\\\"c");
    assert!(valid_country(Some(&json!(" US "))));
    assert!(!valid_country(Some(&json!("  "))));
}

// ------------------------------------------------------------ ip

#[test]
fn validate_ip_public_v4_only() {
    assert_eq!(validate_ip("8.8.8.8"), Some(Ipv4Addr::new(8, 8, 8, 8)));
    assert_eq!(validate_ip(" 8.8.8.8 "), Some(Ipv4Addr::new(8, 8, 8, 8)));
    for bad in [
        "10.0.0.1",
        "172.16.0.1",
        "192.168.1.1",
        "127.0.0.1",
        "169.254.1.1",
        "100.64.0.1",
        "198.18.0.1",
        "198.51.100.1",
        "203.0.113.1",
        "192.0.2.1",
        "240.0.0.1",
        "255.255.255.255",
        "224.0.0.1",
        "0.0.0.0",
        "192.0.0.8",
        "192.0.0.170",
        "01.2.3.4",
        "1.2.3",
        "2606:4700::1111",
        "not-an-ip",
        "",
    ] {
        assert_eq!(validate_ip(bad), None, "{}", bad);
    }
    // IANA exceptions that ARE global
    assert!(validate_ip("192.0.0.9").is_some());
    assert!(validate_ip("192.0.0.10").is_some());
    assert!(validate_ip("192.31.196.1").is_some());
}

#[test]
fn parse_any_ip_v4_v6_mapped() {
    assert_eq!(parse_any_ip("2606:4700:4700::1111").unwrap().1, 6);
    assert_eq!(
        parse_any_ip("::ffff:8.8.8.8").unwrap(),
        (IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 4)
    );
    assert_eq!(parse_any_ip("::ffff:10.0.0.1"), Err("private_ip"));
    assert_eq!(parse_any_ip("fe80::1%en0"), Err("invalid_ip"));
    assert_eq!(parse_any_ip("8.8.8.8%00&ip=1"), Err("invalid_ip"));
    for bad in [
        "::1",
        "fe80::1",
        "fc00::1",
        "fd00::1",
        "ff02::1",
        "2001:db8::1",
        "::",
        "64:ff9b::8.8.8.8",
        "2001::1",
        "2001:2::1",
        "100::1",
        "fec0::1",
    ] {
        assert_eq!(parse_any_ip(bad), Err("private_ip"), "{}", bad);
    }
    // audit3 E-3: 2001:20::/28 ORCHIDv2 is a CPython is_global
    // exception, but the baseline parse_any_ip excludes it
    // explicitly; 2001:30::/28 (Drone Remote ID) is the same
    // non-routable identifier space and is excluded too (A12,
    // supersedes the baseline-accepts note).
    assert_eq!(parse_any_ip("2001:20::1"), Err("private_ip"));
    assert_eq!(parse_any_ip("2001:2f::1"), Err("private_ip"));
    assert_eq!(parse_any_ip("2001:30::1"), Err("private_ip"));
    assert_eq!(parse_any_ip("2001:3f::1"), Err("private_ip"));
    assert_eq!(parse_any_ip("2001:1::1").unwrap().1, 6);
    assert_eq!(parse_any_ip("2001:3::1").unwrap().1, 6);
    assert_eq!(q_ip("2606:4700::1111"), "2606:4700::1111");
    assert_eq!(
        q_ip("::ffff:8.8.8.8%en0&x=1#y/z"),
        "::ffff:8.8.8.8%25en0%26x%3D1%23y%2Fz"
    );
}

#[test]
fn public_unicast_nat64_and_transition() {
    let p = |s: &str| is_public_unicast(s.parse().unwrap());
    assert!(p("8.8.8.8"));
    assert!(!p("10.0.0.1"));
    assert!(p("64:ff9b::8.8.8.8")); // NAT64 embedded public passes here
    assert!(!p("64:ff9b::10.0.0.1"));
    assert!(!p("64:ff9b:1::8.8.8.8"));
    assert!(!p("2002:0808:0808::1")); // 6to4
    assert!(!p("2001:0:4136:e378:8000:63bf:3fff:fdd2")); // Teredo 2001::/32
    assert!(!p("3fff::1")); // documentation
    assert!(!p("2001:20::1")); // ORCHIDv2 (audit3 E-3)
    assert!(!p("2001:30::1")); // Drone Remote ID identifier space (A12)
    assert!(p("::ffff:8.8.8.8"));
    assert!(!p("::ffff:127.0.0.1"));
    assert!(!p("ff02::1"));
    assert!(!p("fec0::1"));
    assert!(p("2606:4700::1111"));
}

// ------------------------------------------------------------ scoring

#[test]
fn threat_full_and_caps() {
    let s = json!({
        "stopforumspam": {"ok": true, "frequency": 10},
        "sansisc": {"ok": true, "attack_count": 100},
        "shodan_idb": {"ok": true, "vulns": ["a","b","c","d","e"], "tags": ["Malware","c2","x"]},
        "feodo": {"ok": true, "listed": true},
        "et_compromised": {"ok": true, "listed": true},
        "spamhaus": {"ok": true, "listed": true},
        "tor_exit": {"ok": true, "is_tor_exit": true}
    });
    let (pts, ev) = score_threat(&s);
    assert_eq!(pts, 100);
    assert_eq!(
        ev,
        vec![
            "SFS 10 hits +25",
            "SANS 100 attacks +25",
            "Shodan 5 vulns +20",
            "Shodan tags(c2,malware) +15",
            "Feodo C2 listed +30",
            "EmergingThreats listed +25",
            "Spamhaus DROP listed +25",
            "Tor exit +15",
        ]
    );
}

#[test]
fn threat_sfs_semantics() {
    let one = |v: serde_json::Value| score_threat(&json!({"stopforumspam": v})).0;
    assert_eq!(one(json!({"ok": true, "appears": 1})), 3);
    assert_eq!(one(json!({"ok": true, "appears": 1, "frequency": -1})), 0);
    assert_eq!(one(json!({"ok": true, "frequency": "7"})), 21);
    assert_eq!(one(json!({"ok": true, "frequency": 0, "appears": 1})), 3);
    assert_eq!(one(json!({"ok": false, "frequency": 100})), 0);
    assert_eq!(one(json!({"ok": true, "appears": true})), 3);
    // not-ok / missing sources contribute nothing
    assert_eq!(
        score_threat(&json!({"feodo": {"ok": false, "listed": true}})).0,
        0
    );
    assert_eq!(score_threat(&json!({"spamhaus": {"listed": true}})).0, 0);
    assert_eq!(score_threat(&json!(null)).0, 0);
    assert_eq!(score_threat(&json!({"feodo": "junk"})).0, 0);
}

#[test]
fn fraud_fusion() {
    let (pts, ev) = score_fraud(&json!({
        "scamalytics": {"ok": true, "fraud_score": 40},
        "proxycheck": {"ok": true, "risk": 90, "type": "VPN"}
    }));
    assert_eq!(pts, Score::Int(45));
    assert_eq!(
        ev,
        vec!["Scamalytics 40/100", "proxycheck risk 90/100 (halved 45)"]
    );

    let (pts, ev) = score_fraud(&json!({"proxycheck": {"ok": true, "risk": 90, "type": "tor"}}));
    assert_eq!(pts, Score::Int(90));
    assert_eq!(ev, vec!["proxycheck risk 90/100 (Tor)"]);

    // float halving keeps float-ness: (85.5+1)//2 = 43.0
    let (pts, ev) = score_fraud(&json!({"proxycheck": {"ok": true, "risk": 85.5, "type": "VPN"}}));
    assert_eq!(pts, Score::Float(43.0));
    assert_eq!(ev[0], "proxycheck risk 85.5/100 (halved 43.0)");

    assert_eq!(
        score_fraud(&json!({"scamalytics": {"ok": true, "fraud_score": "85"}})).0,
        Score::Int(0)
    );
    assert_eq!(
        score_fraud(&json!({"proxycheck": {"ok": true, "risk": 0, "type": "TOR"}}))
            .1
            .len(),
        0
    );
    // scamalytics wins when higher, both evidence lines still present
    let (pts, ev) = score_fraud(&json!({
        "scamalytics": {"ok": true, "fraud_score": 80},
        "proxycheck": {"ok": true, "risk": 90, "type": "VPN"}
    }));
    assert_eq!(pts, Score::Int(80));
    assert_eq!(ev.len(), 2);
}

#[test]
fn reputation_dims() {
    let (pts, ev) = score_reputation(&json!({
        "urlscan": {"ok": true, "total": 10},
        "ripestat": {"ok": true, "age_years": 0.99},
        "ptr": {"ok": true, "ptr": null}
    }));
    assert_eq!(pts, 30);
    assert_eq!(
        ev,
        vec![
            "urlscan malicious 10 +15",
            "BGP 0.99yr (<1yr) +10",
            "No PTR +5"
        ]
    );
    assert_eq!(
        score_reputation(&json!({"ripestat": {"ok": true, "age_years": 1.0}})).0,
        0
    );
    assert_eq!(
        score_reputation(&json!({"ripestat": {"ok": true, "age_years": 0}})).0,
        10
    );
    assert_eq!(
        score_reputation(&json!({"ptr": {"ok": true, "ptr": "host.example"}})).0,
        0
    );
}

#[test]
fn combined_cap_floor_precedence() {
    assert_eq!(combined_score(15.0, 100.0, 30.0, 100.0, true), 56); // F-10 severe-fraud floor beats cap
    assert_eq!(combined_score(15.0, 89.0, 30.0, 100.0, false), 49); // cap still applies below f90
    assert_eq!(combined_score(16.0, 0.0, 0.0, 0.0, false), 6);
    assert_eq!(combined_score(25.0, 85.0, 0.0, 0.0, true), 50);
    assert_eq!(combined_score(24.0, 100.0, 0.0, 0.0, true), 40);
    assert_eq!(combined_score(50.0, 0.0, 0.0, 0.0, true), 50);
    assert_eq!(combined_score(49.0, 0.0, 0.0, 0.0, true), 20);
    assert_eq!(combined_score(20.0, 90.0, 25.0, 30.0, false), 50);
    assert_eq!(combined_score(20.0, 90.0, 24.0, 30.0, false), 43);
    assert_eq!(combined_score(100.0, 100.0, 100.0, 100.0, true), 100);
    // banker's rounding: 2.5 -> 2 via threat-only 6.25*0.4=2.5
    assert_eq!(combined_score(6.25, 0.0, 0.0, 0.0, false), 2);
}

#[test]
fn confidence_and_calibration() {
    assert_eq!(confidence(100, 4, 4, 7, 7), 100);
    assert_eq!(confidence(100, 4, 4, 0, 7), 60);
    assert_eq!(confidence(100, 4, 4, 3, 7), 77);
    assert_eq!(confidence(50, 2, 4, 7, 7), 50);
    assert_eq!(confidence(0, 0, 4, 0, 7), 0);
    assert_eq!(confidence(33, 1, 4, 1, 2), 31);
    assert_eq!(confidence(100, 4, 4, 0, 0), 100); // no threat sources: q=1
    assert_eq!(calibrate_v6_dims(60, 15), (100, 30));
    assert_eq!(calibrate_v6_dims(1, 1), (2, 2));
    assert_eq!(calibrate_v6_dims(-5, -1), (0, 0));
    assert_eq!(calibrate_v6_dims(30, 0), (50, 0));
}

#[test]
fn verdict_thresholds() {
    assert_eq!(
        verdict_label(0, 0, 100, false, false),
        Verdict::Insufficient
    );
    assert_eq!(verdict_label(0, 4, 49, false, false), Verdict::Insufficient);
    assert_eq!(verdict_label(24, 4, 50, false, false), Verdict::Clean);
    assert_eq!(verdict_label(24, 4, 50, true, false), Verdict::Low);
    assert_eq!(verdict_label(25, 4, 50, false, false), Verdict::Low);
    assert_eq!(verdict_label(49, 4, 100, false, false), Verdict::Low);
    assert_eq!(verdict_label(50, 4, 100, false, false), Verdict::Medium);
    assert_eq!(verdict_label(74, 4, 100, false, false), Verdict::Medium);
    assert_eq!(verdict_label(75, 4, 100, false, false), Verdict::High);
    assert_eq!(Verdict::Clean.key(), "verdict_clean");
    assert_eq!(verdict_label(16, 4, 90, false, true), Verdict::Strong);
    // Strong signal is never masked by the low band (gold set
    // 2026-12-24: combined 29-30 attackers read as Low).
    assert_eq!(verdict_label(25, 4, 100, false, true), Verdict::Strong);
    assert_eq!(verdict_label(49, 4, 100, false, true), Verdict::Strong);
    assert_eq!(verdict_label(24, 4, 100, true, true), Verdict::Strong);
    assert_eq!(verdict_label(50, 4, 100, false, true), Verdict::Medium);
    assert_eq!(Verdict::Strong.key(), "verdict_strong");
    assert_eq!(Verdict::High.key(), "verdict_high");
}

#[test]
fn datacenter_heuristic_boundaries() {
    assert_eq!(is_datacenter_heuristic("Amazon AWS", ""), (true, "amazon"));
    assert_eq!(
        is_datacenter_heuristic("China Telecom Cloud Computing", ""),
        (true, "cloud computing")
    );
    assert_eq!(
        is_datacenter_heuristic("Comcast Cable", "Amazon"),
        (false, "")
    ); // residential beats weak DC
    assert_eq!(is_datacenter_heuristic("Société Générale", ""), (false, "")); // oci substring no match
    assert_eq!(is_datacenter_heuristic("Colorado State", ""), (false, "")); // colo substring no match
    assert_eq!(is_datacenter_heuristic("OCI", ""), (true, "oci"));
    assert_eq!(
        is_datacenter_heuristic("Oracle Cloud", ""),
        (true, "oracle cloud")
    );
    assert_eq!(is_datacenter_heuristic("天翼云", ""), (true, "天翼云"));
    assert!(is_residential_isp("LG U+", ""));
    assert!(!is_residential_isp("xlg u+", ""));
}

#[test]
fn platform_consensus() {
    let plat = |s: serde_json::Value| score_platform(&s);
    assert_eq!(
        plat(json!({"ipwhois": {"ok": true, "isp": "Amazon AWS", "country": "United States"}})),
        (30, vec!["DC keyword 'amazon' +30".to_string()])
    );
    let (pts, ev) = plat(json!({
        "proxycheck": {"ok": true, "proxy": true, "vpn": true},
        "ipwhois": {"ok": true, "proxy": false, "vpn": false},
        "freeipapi": {"ok": true, "proxy": true},
        "iplocate": {"ok": true, "vpn": true}
    }));
    assert_eq!(pts, 80);
    assert_eq!(ev, vec!["Proxy detected +40", "VPN detected +40"]);
    // tie 1-1 hosting: not established
    assert_eq!(
        plat(json!({
            "ipwhois": {"ok": true, "hosting": true, "isp": "Foo", "org": "Bar"},
            "ipquery": {"ok": true, "datacenter": false}
        }))
        .0,
        0
    );
    // string bools abstain
    assert_eq!(
        plat(json!({"proxycheck": {"ok": true, "proxy": "false", "vpn": "true"}})).0,
        0
    );
    // tor consensus 2-1
    assert_eq!(
        plat(json!({
            "ipwhois": {"ok": true, "tor": true},
            "iplocate": {"ok": true, "tor": false},
            "ipquery": {"ok": true, "tor": true}
        }))
        .0,
        30
    );
    // hosting via asn_type / usage_type fallbacks
    assert_eq!(
        plat(json!({"iplocate": {"ok": true, "asn_type": "hosting"}})).0,
        30
    );
    assert_eq!(
        plat(json!({"iplocate": {"ok": true, "asn_type": "unknown-thing"}})).0,
        0
    );
    assert_eq!(
        plat(json!({"proxycheck": {"ok": true, "usage_type": "residential"}})).0,
        0
    );
}

#[test]
fn profile_fusion() {
    let p = build_unified_profile(
        &json!({
            "ipwhois": {"ok": true, "isp": "ISP1", "org": "ORG1", "asn": "AS12345",
                        "country": "United States", "country_code": "", "region": "California",
                        "city": "LA", "latitude": 34.0, "longitude": -118.0,
                        "timezone": "America/Los_Angeles"},
            "ipinfo": {"ok": true, "org": "ORG2", "country": "Germany", "region": "Bavaria", "city": "Munich"}
        }),
        None,
        None,
    );
    assert!(p.ok);
    assert_eq!(
        (p.isp.as_str(), p.org.as_str(), p.asn),
        ("ISP1", "ORG1", Some(12345))
    );
    assert_eq!(
        (p.country.as_str(), p.country_code.as_str()),
        ("United States", "US")
    );
    assert_eq!((p.region.as_str(), p.city.as_str()), ("California", "LA"));
    assert_eq!(p.latitude, Some(34.0));

    // same-name code borrowing; region/city only from same-country sources
    let p = build_unified_profile(
        &json!({
            "dbip": {"ok": true, "country": "Deutschland", "country_code": "DE", "state": "Bavaria", "city": "Munich"},
            "geojs": {"ok": true, "country": "Deutschland", "country_code": "", "city": "Berlin"}
        }),
        None,
        None,
    );
    assert_eq!(
        (p.country.as_str(), p.country_code.as_str(), p.city.as_str()),
        ("Deutschland", "DE", "Munich")
    );

    // code-only source
    let p = build_unified_profile(
        &json!({"countryis": {"ok": true, "country_code": "JP"}}),
        None,
        None,
    );
    assert_eq!(p.country_code, "JP");
    assert!(p.ok);
    // invalid online code ZZ dropped
    let p = build_unified_profile(
        &json!({"ipwhois": {"ok": true, "country": "", "country_code": "ZZ", "isp": "X"}}),
        None,
        None,
    );
    assert_eq!(p.country_code, "");
}

#[test]
fn score_all_v4_aggregation() {
    let avail = [
        ProviderRef {
            key: "ipwhois",
            name: "ipwho.is",
        },
        ProviderRef {
            key: "scamalytics",
            name: "Scamalytics",
        },
        ProviderRef {
            key: "proxycheck",
            name: "proxycheck",
        },
        ProviderRef {
            key: "ripestat",
            name: "RIPEstat",
        },
        ProviderRef {
            key: "greynoise",
            name: "GreyNoise",
        },
        ProviderRef {
            key: "feodo",
            name: "Feodo",
        },
    ];
    let s = json!({
        "ipwhois": {"ok": true, "isp": "Comcast", "country": "United States"},
        "scamalytics": {"ok": true, "fraud_score": 10},
        "proxycheck": {"ok": false, "err": "HTTP 429: slow down"},
        "ripestat": {"ok": true, "age_years": 5},
        "greynoise": {"ok": false, "err": "HTTP 429: quota"},
        "feodo": {"ok": true, "listed": false}
    });
    let r = score_all_v4(&s, &avail, &BTreeSet::new());
    // greynoise suppressed from denominator: 4 ok / 5 total = 80
    assert_eq!(
        (r.completeness.ok, r.completeness.total, r.completeness.pct),
        (4, 5, 80)
    );
    // Suppressed GreyNoise is in neither total nor breakdown.
    assert_eq!(r.completeness.failed, vec!["proxycheck"]);
    assert_eq!(r.completeness.rate_limited, vec!["proxycheck"]);
    assert_eq!(r.completeness.core_ok, 3);
    assert_eq!(r.verdict, Verdict::Clean);
}

#[test]
fn score_all_v6_calibration_evidence() {
    let avail = [
        ProviderRef {
            key: "spamhaus",
            name: "Spamhaus",
        },
        ProviderRef {
            key: "shodan_idb",
            name: "Shodan",
        },
    ];
    let s = json!({
        "spamhaus": {"ok": true, "listed": true},
        "shodan_idb": {"ok": true, "vulns": [], "tags": ["malware"]},
        "urlscan": {"ok": true, "total": 1}
    });
    let r = score_all_v6(&s, &avail, &BTreeSet::new());
    // raw threat 25+15=40 -> calibrated round(40*5/3)=67; rep 5 -> 10
    assert_eq!(r.threat.0, 67);
    assert!(
        r.threat
            .1
            .iter()
            .any(|e| e.contains("IPv6 calibration: threat"))
    );
    assert_eq!(r.reputation.0, 10);
    assert!(r.malicious_listed);
}

// ------------------------------------------------------------ geo

fn gz(data: &[u8]) -> Vec<u8> {
    use std::io::Write;
    let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    e.write_all(data).unwrap();
    e.finish().unwrap()
}

#[test]
fn norm_cc_and_ip_ints() {
    assert_eq!(norm_cc(" us ").as_deref(), Some("US"));
    assert_eq!(norm_cc("ß"), None); // upper() would make "SS"
    assert_eq!(norm_cc("ZZ"), None);
    assert_eq!(norm_cc("EU"), None);
    assert_eq!(norm_cc("XK").as_deref(), Some("XK"));
    assert_eq!(norm_cc("USA"), None);
    assert_eq!(ipv4int("8.8.8.8").unwrap(), 0x0808_0808);
    assert!(ipv4int("01.2.3.4").is_err());
    assert!(ipv4int("1_0.2.3.4").is_err());
    assert!(ipv4int("256.1.1.1").is_err());
    assert_eq!(ym(1, 2026, 1), "2025-12");
    assert_eq!(ym(0, 2026, 12), "2026-12");
    assert_eq!(ym(13, 2026, 1), "2024-12");
}

#[test]
fn merge_first_wins() {
    let out = merge(vec![
        (0, 10, "US".to_string()),
        (5, 20, "DE".to_string()),
        (21, 30, "DE".to_string()),
        (31, 40, "FR".to_string()),
        (50, 40, "US".to_string()),
    ]);
    assert_eq!(
        out,
        vec![
            (0, 10, "US".to_string()),
            (11, 30, "DE".to_string()),
            (31, 40, "FR".to_string()),
        ]
    );
}

#[test]
fn parse_dbip_and_rir() {
    let csv = "8.8.8.0,8.8.8.255,US\n8.8.9.0,8.8.9.255,US\n1.1.1.0,1.1.1.255,AU\n\
               bad,row,XX\n\"2.2.2.0\",\"2.2.2.255\",\"DE\"\n\
               2606:4700::,2606:4700:ffff:ffff:ffff:ffff:ffff:ffff,US\n";
    let (v4, v6) = parse_dbip_country(&gz(csv.as_bytes())).unwrap();
    assert_eq!(
        v4,
        vec![
            (16843008, 16843263, "AU".to_string()),
            (33686016, 33686271, "DE".to_string()),
            (134744064, 134744575, "US".to_string()),
        ]
    );
    assert_eq!(v6.len(), 1);

    let csv2 = "8.8.8.0,8.8.8.255,15169,Google\n1.1.1.0,1.1.1.255,13335\nx,y,99999999999\n";
    let (v4a, v6a) = parse_dbip_asn(&gz(csv2.as_bytes())).unwrap();
    assert_eq!(
        v4a,
        vec![(16843008, 16843263, 13335), (134744064, 134744319, 15169)]
    );
    assert!(v6a.is_empty());

    let rir = "# comment\n\
               apnic|AU|ipv4|1.1.1.0|256|20200101|allocated\n\
               apnic|AU|ipv4|1.1.2.0|256|20200101|assigned\n\
               apnic|CN|ipv4|1.2.0.0|65536|20200101|available\n\
               ripencc|DE|ipv6|2001:db8::|32|20200101|allocated\n\
               ripencc|DE|ipv6|2001:db9::1|32|20200101|allocated\n\
               arin|US|asn|15169|1|20200101|allocated\n\
               arin|*|ipv4|3.0.0.0|256|20200101|allocated\n";
    let (v4, v6, asn) = parse_rir(rir);
    assert_eq!(v4, vec![(16843008, 16843519, "AU".to_string())]);
    assert_eq!(v6.len(), 1); // misaligned 2001:db9::1 dropped
    assert_eq!(asn, vec![(15169, 15169, "US".to_string())]);
    // /0 at :: is the full range
    let (_, v6, _) = parse_rir("lacnic|BR|ipv6|::|0|20200101|allocated\n");
    assert_eq!(v6, vec![(0, u128::MAX, "BR".to_string())]);
}

#[test]
fn geo_build_unpack_roundtrip_byte_compatible() {
    let v4c = vec![
        (0x0101_0100u128, 0x0101_01ff, "AU".to_string()),
        (0x0808_0800, 0x0808_08ff, "US".to_string()),
    ];
    let v6c = vec![(
        0x2606_4700_0000_0000_0000_0000_0000_0000u128,
        0x2606_4700_ffff_ffff_ffff_ffff_ffff_ffff,
        "US".to_string(),
    )];
    let v4a = vec![(0x0808_0800u128, 0x0808_08ff, 15169u32)];
    let raw = build_geo_bytes(
        &v4c,
        &v6c,
        &v4a,
        &[],
        "dbip",
        Some(1700000000),
        Some(1690000000),
        None,
    )
    .unwrap();
    // Python oracle golden bytes (sha256 e5ef48dcb230c9d5f469415e
    // a8d2638aefe2b4732f1c77ae3409428b17c5664f): full-byte assert,
    // not just length/header, so a symmetric payload corruption
    // cannot hide behind the self-decode below.
    let golden: Vec<u8> = (0..158)
        .map(|i| {
            u8::from_str_radix(
                &"4143484b47454f3100010000003e7b22736f75726365223a2264626970222c226275696c74223a313730303030303030302c2261736e5f6275696c745f7634223a313639303030303030307d000000020101010008080800010101ff080808ff41555553000000012606470000000000000000000000000026064700ffffffffffffffffffffffff55530000000108080800080808ff00003b4100000000"[i * 2..i * 2 + 2],
                16,
            )
            .unwrap()
        })
        .collect();
    assert_eq!(raw, golden);
    let db = GeoDb::from_bytes(&raw).unwrap();
    assert_eq!(db.meta["source"], "dbip");
    assert_eq!(db.country("8.8.8.8").as_deref(), Some("US"));
    assert_eq!(db.country("1.1.1.1").as_deref(), Some("AU"));
    assert_eq!(db.country("9.9.9.9"), None);
    assert_eq!(db.asn("8.8.8.8"), Some(15169));
    assert_eq!(db.country("2606:4700::1111").as_deref(), Some("US"));
    assert_eq!(db.country("not-an-ip"), None);
    // gzipped form loads too
    let db2 = GeoDb::from_gzip(&gz(&raw)).unwrap();
    assert_eq!(db, db2);
}

#[test]
fn geo_corruption_rejected() {
    let raw = build_geo_bytes(
        &[(0, 255, "US".to_string())],
        &[],
        &[],
        &[],
        "dbip",
        Some(1),
        None,
        None,
    )
    .unwrap();
    assert!(GeoDb::from_bytes(b"XXXXGEO1").is_err());
    let mut trailing = raw.clone();
    trailing.push(0);
    assert!(GeoDb::from_bytes(&trailing).is_err());
    let truncated = &raw[..raw.len() - 1];
    assert!(GeoDb::from_bytes(truncated).is_err());
    // ZZ sentinel payload loads but reads as miss
    let zz = build_geo_bytes(
        &[(0, 255, "ZZ".to_string())],
        &[],
        &[],
        &[],
        "dbip",
        Some(1),
        None,
        None,
    )
    .unwrap();
    assert_eq!(GeoDb::from_bytes(&zz).unwrap().country("0.0.0.1"), None);
    // Invalid CC payload rejected at WRITE time (writer must not
    // emit what the loader rejects); ZZ sentinel above still ok.
    assert!(
        build_geo_bytes(
            &[(0, 255, "XX".to_string())],
            &[],
            &[],
            &[],
            "dbip",
            Some(1),
            None,
            None,
        )
        .is_err()
    );
    // v4 address past u32::MAX must not silently truncate.
    assert!(
        build_geo_bytes(
            &[(0, 0x1_0000_0000, "US".to_string())],
            &[],
            &[],
            &[],
            "dbip",
            Some(1),
            None,
            None,
        )
        .is_err()
    );
    assert!(
        build_geo_bytes(
            &[],
            &[],
            &[(0x1_0000_0000, 0x1_0000_00ff, 15169)],
            &[],
            "dbip",
            Some(1),
            None,
            None,
        )
        .is_err()
    );
    // Inverted/overlapping ranges rejected at write time too.
    assert!(
        build_geo_bytes(
            &[(255, 0, "US".to_string())],
            &[],
            &[],
            &[],
            "dbip",
            Some(1),
            None,
            None,
        )
        .is_err()
    );
    // gunzip cap
    assert!(gunzip_limited(&gz(&vec![b'a'; 1000]), 100).is_err());
    assert_eq!(gunzip_limited(&gz(b"hello"), 100).unwrap(), b"hello");
}

#[test]
fn geodb_streaming_reader_equivalence() {
    struct Drip<'a>(&'a [u8]);
    impl std::io::Read for Drip<'_> {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            let n = buf.len().min(1).min(self.0.len());
            buf[..n].copy_from_slice(&self.0[..n]);
            self.0 = &self.0[n..];
            Ok(n)
        }
    }
    let v4c: Vec<_> = (0..5000u128)
        .map(|i| (i * 512, i * 512 + 255, "US".to_string()))
        .collect();
    let raw = build_geo_bytes(
        &v4c,
        &[],
        &[(0x0808_0800, 0x0808_08ff, 15169)],
        &[],
        "dbip",
        Some(1700000000),
        None,
        None,
    )
    .unwrap();
    let want = GeoDb::from_bytes(&raw).unwrap();
    assert_eq!(GeoDb::from_reader(Drip(&raw)).unwrap(), want);
    assert_eq!(GeoDb::from_gzip_reader(Drip(&gz(&raw))).unwrap(), want);
    let mut trailing = raw.clone();
    trailing.push(0);
    assert!(GeoDb::from_reader(&trailing[..]).is_err());
    assert!(GeoDb::from_reader(&raw[..raw.len() - 1]).is_err());
    assert!(GeoDb::from_reader(&b"XXXXGEO1xxxxxx"[..]).is_err());
    // huge section count rejected before allocation
    let mut evil = raw.clone();
    let off = 14 + u32::from_be_bytes(raw[10..14].try_into().unwrap()) as usize;
    evil[off..off + 4].copy_from_slice(&u32::MAX.to_be_bytes());
    assert!(GeoDb::from_reader(&evil[..]).is_err());
}

#[test]
fn self_audit_scoring_huge_counts_do_not_overflow() {
    // Provider JSON can carry i64::MAX counts; scoring must cap, not
    // panic (debug) or wrap negative (release).
    let s = json!({"stopforumspam": {"ok": true, "appears": 1, "frequency": i64::MAX}});
    let (pts, ev) = score_threat(&s);
    assert_eq!(pts, 25, "{ev:?}");
    let s = json!({"urlscan": {"ok": true, "total": i64::MAX}});
    let (pts, ev) = score_reputation(&s);
    assert_eq!(pts, 15, "{ev:?}");
    assert_eq!(calibrate_v6_dims(i64::MAX, i64::MAX), (100, 30));
}

#[test]
fn audit3_term_in_unicode_boundary() {
    // P-13: Unicode alphanumeric suffix must block the match.
    assert!(!term_in("cloud", "cloudé hosting"));
    assert!(!term_in("vps", "vpsß gmbh"));
    assert!(!term_in("cloud", "écloud hosting"));
    assert!(term_in("cloud", "cloud hosting"));
    assert!(term_in("cloud", "my-cloud.io"));
    assert!(term_in("lg u+", "lg u+"));
    assert!(term_in("lg u+", "isp lg u+ telecom"));
    assert!(!term_in("vps", "vpshost"));
}

#[test]
fn ip_adopt_blackbox_half_vote_x4bdc_certainty() {
    // 2026-12-14 adoption fixtures (mirror Python _residential_assessment).
    let prof = |s: &serde_json::Value| residential_assessment_parts(s, "", "", "US");
    // Blackbox hosting (1 half-vote) + X4B DC listed (2) -> datacenter 100%.
    let a = prof(
        &json!({"blackbox": {"ok": true, "classification": "hosting", "confidence": 0.889},
                         "x4bdc": {"ok": true, "listed": true}}),
    );
    assert_eq!(a.label, "datacenter");
    assert_eq!(a.certainty, Some(100));
    assert!(!a.uncertain);
    assert!(a.evidence.iter().any(|e| e == "blackbox=hosting(0.89)"));
    assert!(a.evidence.iter().any(|e| e == "x4b_dc=listed"));
    // Half-vote cannot overturn a full hosting vote: dc 2 vs res 1 -> 67%.
    let a = prof(
        &json!({"blackbox": {"ok": true, "classification": "residential", "confidence": 1.0},
                         "iplocate": {"ok": true, "asn_type": "hosting", "hosting": true}}),
    );
    assert_eq!(a.label, "datacenter");
    assert_eq!(a.certainty, Some(67));
    // Tie res 2 / dc 2 + dissenting hosting=false -> certainty 33%
    // (F-02 dissent in denominator) -> uncertain (?) label.
    let a = prof(
        &json!({"iplocate": {"ok": true, "asn_type": "isp", "hosting": false},
                         "x4bdc": {"ok": true, "listed": true}}),
    );
    assert_eq!(a.certainty, Some(33));
    assert!(a.uncertain);
    // Low-confidence Blackbox abstains; X4B DC miss abstains; no votes.
    let a = prof(
        &json!({"blackbox": {"ok": true, "classification": "hosting", "confidence": 0.5},
                         "x4bdc": {"ok": true, "listed": false}}),
    );
    assert_eq!(a.label, "unknown");
    assert_eq!(a.certainty, None);
    // Platform: X4B DC listed is a hosting-consensus vote (miss abstains).
    let (pts, _) = score_platform(&json!({"x4bdc": {"ok": true, "listed": true}}));
    assert_eq!(pts, 30);
    let (pts, _) = score_platform(&json!({"x4bdc": {"ok": true, "listed": false}}));
    assert_eq!(pts, 0);
}

#[test]
fn verdict_code_stable_enum() {
    // --json schema v1: agent-facing codes, never localized.
    assert_eq!(
        verdict_label(0, 0, 100, false, false).code(),
        "insufficient"
    );
    assert_eq!(
        verdict_label(10, 4, 100, false, true).code(),
        "strong_signal"
    );
    assert_eq!(verdict_label(10, 4, 100, false, false).code(), "clean");
    assert_eq!(verdict_label(30, 4, 100, false, false).code(), "low");
    assert_eq!(verdict_label(60, 4, 100, false, false).code(), "medium");
    assert_eq!(verdict_label(90, 4, 100, false, false).code(), "high");
}

#[test]
fn neon10_leg_a_assessment() {
    let prof = |s: &serde_json::Value| residential_assessment_parts(s, "Comcast", "", "US");
    // F-02: 10 residential half-votes, one hosting=true dissent ->
    // residential, certainty below 100 (dissent counted).
    let a = prof(&json!({
        "iplocate": {"ok": true, "asn_type": "isp", "hosting": true},
        "proxycheck": {"ok": true, "usage_type": "residential", "hosting": false},
        "peeringdb": {"ok": true, "info_types": ["Cable/DSL/ISP"]}}));
    assert_eq!(a.label, "residential");
    assert_eq!(a.certainty, Some(83)); // 10 / (10 + 2*1)
    // Weak residential (2) + hosting=true -> unknown, not residential.
    let a = residential_assessment_parts(
        &json!({"iplocate": {"ok": true, "asn_type": "isp", "hosting": true}}),
        "",
        "",
        "US",
    );
    assert_eq!(a.label, "unknown");
    // F-10: Blackbox vpn/tor abstains from DC vote; mobile votes res.
    let a = residential_assessment_parts(
        &json!({"blackbox": {"ok": true, "classification": "vpn", "confidence": 0.9}}),
        "",
        "",
        "US",
    );
    assert_eq!(a.label, "unknown");
    assert_eq!(a.certainty, None);
    let a = residential_assessment_parts(
        &json!({"blackbox": {"ok": true, "classification": "mobile", "confidence": 0.9}}),
        "",
        "",
        "US",
    );
    assert_eq!(a.label, "residential");
    // F-10: EU registry placeholder is not broadcast.
    let a = residential_assessment_parts(
        &json!({"rdap": {"ok": true, "country": "EU"}}),
        "",
        "",
        "DE",
    );
    assert_eq!(a.native, None);
    let a = residential_assessment_parts(
        &json!({"rdap": {"ok": true, "country": "AP"}}),
        "",
        "",
        "JP",
    );
    assert_eq!(a.native, None);
    // F-10: low risk requires all present scores low.
    let a = prof(&json!({"ipquery": {"ok": true, "risk_score": 0},
                          "scamalytics": {"ok": true, "fraud_score": 100}}));
    assert!(!a.evidence.iter().any(|e| e == "risk=low"));
    let a = prof(&json!({"ipquery": {"ok": true, "risk_score": 0}}));
    assert!(a.evidence.iter().any(|e| e == "risk=low"));
    // F-10 conflict auxiliary: residential + pc vpn flag, no operator.
    let a = prof(&json!({
        "iplocate": {"ok": true, "asn_type": "isp", "hosting": false},
        "proxycheck": {"ok": true, "usage_type": "residential", "hosting": false, "vpn": true},
        "peeringdb": {"ok": true, "info_types": ["Cable/DSL/ISP"]}}));
    assert_eq!(a.label, "residential");
    assert!(a.conflict);
    // Dissent denominator fixture (banker's rounding itself is
    // asserted on py_round in sweep_ds1_scoring).
    let a = residential_assessment_parts(
        &json!({
        "blackbox": {"ok": true, "classification": "residential", "confidence": 1.0},
        "iplocate": {"ok": true, "asn_type": "isp"},
        "x4bdc": {"ok": true, "listed": true},
        "proxycheck": {"ok": true, "usage_type": "hosting"},
        "twoip": {"ok": true, "hosting": false}}),
        "",
        "",
        "US",
    );
    // res=1+2=3 dc=2+2=4, dissent host_false=1 -> 4/(7+2)=44
    assert_eq!(a.certainty, Some(44));
}

#[test]
fn neon10_leg_a_keywords() {
    // F-09: transit/hosting brands are not residential evidence.
    for isp in ["CN2", "1&1 IONOS", "Lumen Technologies", "PCCW Global"] {
        assert!(!is_residential_isp(isp, ""), "{isp}");
    }
    // Bare "cloud" is weak DC: residential whitelist beats it.
    assert_eq!(is_datacenter_heuristic("Cloud Broadband", ""), (false, ""));
    assert_eq!(is_datacenter_heuristic("Acme Cloud", ""), (true, "cloud"));
}

#[test]
fn neon10_leg_a_profile() {
    // F-03: poisoned first source loses country majority; illegal
    // ASN head does not short-circuit; boundary coords cluster.
    let s = json!({
        "ipwhois": {"ok": true, "country": "Germany", "country_code": "DE",
                    "city": "Berlin", "latitude": 52.49, "longitude": 13.40,
                    "asn": "garbage"},
        "dbip": {"ok": true, "country": "United States", "country_code": "US",
                 "city": "Sedalia"},
        "ipinfo": {"ok": true, "country": "US", "city": "Sedalia", "asn": "AS12345"},
        "geojs": {"ok": true, "country": "United States", "country_code": "US",
                  "city": "Sedalia", "latitude": 37.51, "longitude": -93.22},
        "iplocate": {"ok": true, "country": "United States", "country_code": "US",
                     "city": "Sedalia", "latitude": 37.49, "longitude": -93.21}});
    let p = build_unified_profile(&s, None, None);
    assert_eq!(p.country, "United States");
    assert_eq!(p.country_code, "US");
    assert_eq!(p.city, "Sedalia");
    assert_eq!(p.asn, Some(12345));
    assert_eq!(p.latitude, Some(37.51));
    // Localized ipwhois city loses a 1-1 tie to the English form.
    let s = json!({
        "ipwhois": {"ok": true, "country": "美国", "country_code": "US", "city": "洛杉矶"},
        "ipinfo": {"ok": true, "country": "US", "city": "Los Angeles"}});
    let p = build_unified_profile(&s, None, None);
    assert_eq!(p.country_code, "US");
    assert_eq!(p.city, "Los Angeles");
    // ipapi.is platform votes (F-09).
    let (pts, _) = score_platform(&json!({
        "ipapiis": {"ok": true, "hosting": true, "proxy": true, "vpn": true, "tor": true}}));
    assert_eq!(pts, 100);
}

#[test]
fn neon10_resp_ip_keys_and_countryis_vote() {
    assert!(!resp_ip_ok(&json!({"ipAddress": "1.1.1.1"}), "8.8.8.8"));
    assert!(resp_ip_ok(&json!({"ipAddress": "8.8.8.8"}), "8.8.8.8"));
    assert!(!resp_ip_ok(&json!({"indicator": null}), "8.8.8.8"));
    assert!(resp_ip_ok(
        &json!({"indicator": "2001:db8::1"}),
        "2001:0db8:0:0:0:0:0:1"
    ));
    // N-10: country name without code + agreeing country.is code.
    let s = json!({
        "dbip": {"ok": true, "country": "Japan"},
        "countryis": {"ok": true, "country_code": "JP"}
    });
    let p = build_unified_profile(&s, None, None);
    assert_eq!(p.country_code, "JP");
    // Conflicting country.is must not override the selected name.
    let s2 = json!({
        "dbip": {"ok": true, "country": "Japan"},
        "countryis": {"ok": true, "country_code": "DE"}
    });
    assert_ne!(build_unified_profile(&s2, None, None).country_code, "DE");
}

#[test]
fn leg_a_audit_regressions_20261219() {
    use acheck_leg_scoring::profile::GeoLookup;
    struct Geo;
    impl GeoLookup for Geo {
        fn country(&self, _ip: &str) -> Option<String> {
            Some("US".into())
        }
        fn asn(&self, _ip: &str) -> Option<u32> {
            Some(15169)
        }
    }
    // M-3: illegal ASN head values are skipped; Geo fallback fires;
    // country_code is uppercase.
    for bad in [json!(-5), json!(4294967296u64)] {
        let s = json!({"ipwhois": {"ok": true, "asn": bad, "country_code": "us"}});
        let p = build_unified_profile(&s, Some("8.8.8.8"), Some(&Geo));
        assert_eq!(p.asn, Some(15169), "bad asn {bad}");
        assert_eq!(p.country_code, "US");
        assert_eq!(p.geo_source.as_deref(), Some("offline-geo"));
    }
    // M-3: a later valid source wins over an illegal head.
    let s = json!({
        "ipwhois": {"ok": true, "asn": -5},
        "ripestat": {"ok": true, "asn": 13335}
    });
    assert_eq!(build_unified_profile(&s, None, None).asn, Some(13335));
    // D-10: binary-search helper agrees with the table.
    assert!(acheck_leg_scoring::tables::GEO_CC_OK.is_sorted());
    assert!(acheck_leg_scoring::tables::geo_cc_ok("US"));
    assert!(!acheck_leg_scoring::tables::geo_cc_ok("XX"));
    assert!(!acheck_leg_scoring::tables::geo_cc_ok("us"));
}

#[test]
fn neon_b_profile_vote_code_and_rdap_not_geo() {
    // Winner derived from canonical name while its country_code
    // field is invalid: final code must be the voted win code.
    let s = json!({
        "ipwhois": {"ok": true, "country": "United States", "country_code": "ZZ", "city": "Ashburn"},
        "dbip": {"ok": true, "country": "United States", "country_code": "US", "city": "Ashburn"}
    });
    let p = build_unified_profile(&s, None, None);
    assert_eq!(p.country, "United States");
    assert_eq!(p.country_code, "US", "{p:?}");
    // RDAP registry country is not geo evidence: it must not
    // become country_code (and then filter city votes) alone.
    let s = json!({
        "rdap": {"ok": true, "org": "Example ISP", "country": "CN"},
        "ipwhois": {"ok": true, "city": "Ashburn", "region": "Virginia"}
    });
    let p = build_unified_profile(&s, None, None);
    assert_eq!(p.country_code, "", "{p:?}");
    assert_eq!(p.city, "Ashburn");
}

// ------------------------------------------------------------ neon-d (2026-12-24)
#[test]
fn neon_d_scoring_boundaries() {
    // Negative age_years is invalid data, not a newborn prefix:
    // coerce_score clamping -3 -> 0 must not earn the <1yr +10.
    assert_eq!(
        score_reputation(&json!({"ripestat": {"ok": true, "age_years": -3}})).0,
        0
    );
    // String "false" is not a Tor fact (strict_bool semantics,
    // same as score_platform): fraud risk stays halved, and the
    // threat Tor-exit +15 does not fire.
    let (pts, _) = score_fraud(&json!({"proxycheck": {"ok": true, "risk": 80, "tor": "false"}}));
    assert_eq!(pts.as_f64(), 40.0);
    assert_eq!(
        score_threat(&json!({"tor_exit": {"ok": true, "is_tor_exit": "false"}})).0,
        0
    );
    // No votes at all (only hosting flags): certainty is unknown,
    // not a displayed 0%.
    let s = json!({"ipwhois": {"ok": true, "hosting": true}});
    let prof = build_unified_profile(&s, None, None);
    let a = residential_assessment(&s, &prof);
    assert_eq!(a.label, "unknown");
    assert_eq!(a.certainty, None, "evidence: {:?}", a.evidence);
    // IPv4-mapped IPv6 echo is the same address.
    assert!(resp_ip_ok(&json!({"ip": "::ffff:1.2.3.4"}), "1.2.3.4"));
    assert!(resp_ip_ok(&json!({"ip": "1.2.3.4"}), "::ffff:102:304"));
    assert!(!resp_ip_ok(&json!({"ip": "::ffff:1.2.3.5"}), "1.2.3.4"));
}

#[test]
fn neon_d_profile_asn_and_same_country() {
    // Integral-float ASN from a JSON source is a valid ASN.
    let s = json!({"ipwhois": {"ok": true, "asn": 15169.0}});
    assert_eq!(build_unified_profile(&s, None, None).asn, Some(15169));
    // "AS" is a prefix, not a substring to delete anywhere:
    // "123AS456" is garbage and must not become AS123456; the
    // later valid source wins.
    let s = json!({
        "ipwhois": {"ok": true, "asn": "123AS456"},
        "ripestat": {"ok": true, "asn": 13335}
    });
    assert_eq!(build_unified_profile(&s, None, None).asn, Some(13335));
    // A source with no country fields at all is unknown-country,
    // not foreign: its city still votes (absence != mismatch,
    // same rule as resp_ip_ok). ipwhois pins US; geojs has only
    // a city.
    let s = json!({
        "ipwhois": {"ok": true, "country": "United States", "country_code": "US", "city": "Berkeley"},
        "geojs": {"ok": true, "city": "Berkeley"}
    });
    let p = build_unified_profile(&s, None, None);
    assert_eq!(p.city, "Berkeley");
    assert_eq!(p.city_votes, 2, "city {}/{}", p.city_votes, p.city_total);
}

#[test]
fn neon_d_csv_field_limit_early_and_rows() {
    // Oversized field errors (already did) — and a normal doc
    // still parses exactly.
    let big = "a".repeat(200_000);
    assert!(csv_rows(&format!("{big},x\n")).is_err());
    assert_eq!(
        csv_rows("1.0.0.0,1.0.0.255,AU\n\"a,b\",c,\"d\"\"e\"\n").unwrap(),
        vec![vec!["1.0.0.0", "1.0.0.255", "AU"], vec!["a,b", "c", "d\"e"]]
    );
}

#[test]
fn sweep_ds1_scoring() {
    // py_round banker's rounding at exact .5 (certainty 62.5 -> 62).
    assert_eq!(py_round(62.5), 62);
    assert_eq!(py_round(63.5), 64);
    assert_eq!(py_round(44.44), 44);
    // strong_signal: raw risk with every positive flag false (the
    // 8.8.8.8 anonymous shape) must not force Strong; a positive
    // flag or proxy+confidence still does.
    assert!(!strong_signal(
        &json!({"proxycheck": {"ok": true, "risk": 100,
        "proxy": false, "vpn": false, "tor": false, "hosting": false,
        "scraper": false, "compromised": false, "anonymous": true}})
    ));
    assert!(strong_signal(
        &json!({"proxycheck": {"ok": true, "risk": 100,
        "hosting": true}})
    ));
    assert!(strong_signal(&json!({"proxycheck": {"ok": true, "risk": 0,
        "proxy": true, "confidence": 95}})));
    // 192.88.99.0/24 deprecated relay: not public, not unicast.
    assert_eq!(validate_ip("192.88.99.1"), None);
    assert!(parse_any_ip("192.88.99.1").is_err());
    assert!(!is_public_unicast("192.88.99.1".parse::<IpAddr>().unwrap()));
    assert!(is_public_unicast("192.88.98.1".parse::<IpAddr>().unwrap()));
    // Profile: invalid code alone never survives as country_code.
    let p = build_unified_profile(
        &json!({"ipwhois": {"ok": true, "country": "", "country_code": "ZZ"}}),
        None,
        None,
    );
    assert_eq!(p.country_code, "", "{p:?}");
    // Ligature country_code must not become FI.
    let p = build_unified_profile(
        &json!({"ipwhois": {"ok": true, "country": "", "country_code": "\u{fb01}"}}),
        None,
        None,
    );
    assert_eq!(p.country_code, "", "{p:?}");
    // Winner name must agree with winning code (Canada/US tear).
    let p = build_unified_profile(
        &json!({
            "ipwhois": {"ok": true, "country": "Canada", "country_code": "US", "city": "Toronto"},
            "ipinfo": {"ok": true, "country": "United States", "country_code": "US", "city": "Sedalia"}
        }),
        None,
        None,
    );
    assert_eq!(p.country, "United States", "{p:?}");
    assert_eq!(p.country_code, "US");
    assert_eq!(p.city, "Sedalia", "{p:?}");
    // CSV: escaped-quote flood hits the field limit; tiny-row
    // flood hits the retained budget instead of OOMing; the
    // streaming parser skips tiny invalid rows without retaining.
    let esc = format!("\"{}\",x\n", "\"\"".repeat(200_000));
    assert!(csv_rows(&esc).is_err());
    let flood = ",\n".repeat(2_000_000);
    assert!(csv_rows(&flood).is_err());
    let (v4, v6) = parse_dbip_country(&gz(flood.as_bytes())).unwrap();
    assert!(v4.is_empty() && v6.is_empty());
    // na threat source excluded from confidence denominator:
    // feodo na + spamhaus ok => threat ratio 1/1, not 1/2.
    let avail = [
        ProviderRef {
            key: "ipwhois",
            name: "ipwho.is",
        },
        ProviderRef {
            key: "scamalytics",
            name: "Scamalytics",
        },
        ProviderRef {
            key: "proxycheck",
            name: "proxycheck",
        },
        ProviderRef {
            key: "ripestat",
            name: "RIPEstat",
        },
        ProviderRef {
            key: "feodo",
            name: "Feodo",
        },
        ProviderRef {
            key: "spamhaus",
            name: "Spamhaus",
        },
    ];
    let s = json!({
        "ipwhois": {"ok": true}, "scamalytics": {"ok": true, "fraud_score": 0},
        "proxycheck": {"ok": true, "risk": 0}, "ripestat": {"ok": true},
        "feodo": {"ok": false, "na": true}, "spamhaus": {"ok": true, "listed": false}
    });
    let r = score_all_v4(&s, &avail, &BTreeSet::new());
    assert_eq!(r.completeness.total, 5);
    assert!(r.completeness.failed.is_empty(), "{:?}", r.completeness);
    assert_eq!(r.completeness.confidence, 100, "{:?}", r.completeness);
}

#[test]
fn neon41710_leg_b_scoring_regressions() {
    // M21: a sole winner whose name conflicts with the voted code
    // must not display the foreign name beside that code.
    let s = json!({"ipwhois": {"ok": true, "country": "Canada", "country_code": "US"}});
    let p = build_unified_profile(&s, None, None);
    assert_eq!(p.country_code, "US", "{p:?}");
    assert_eq!(p.country, "US", "{p:?}");
    // M21: control chars cannot disguise a foreign country_code
    // from the city-vote same-country gate.
    let s = json!({
        "ipwhois": {"ok": true, "country": "United States", "country_code": "US", "city": "Berkeley"},
        "geojs": {"ok": true, "country": "Canada", "country_code": "C\u{0}A", "city": "Berkeley"}
    });
    let p = build_unified_profile(&s, None, None);
    assert_eq!(p.city_votes, 1, "{p:?}");
    // M22: mapped CGNAT is not global; translated prefix is not
    // public unicast (constant was shifted 16 bits short).
    assert!(!v6_is_global("::ffff:100.64.0.1".parse().unwrap()));
    assert!(v6_is_global("::ffff:8.8.8.8".parse().unwrap()));
    assert!(!is_public_unicast(
        "::ffff:0:808:808".parse::<IpAddr>().unwrap()
    ));
    // M24: RDAP EU placeholder falls back to ip.guide; ß must not
    // uppercase into the real SS country code.
    let s = json!({
        "ipwhois": {"ok": true, "country": "United States", "country_code": "US"},
        "rdap": {"ok": true, "country": "EU"},
        "ipguide": {"ok": true, "reg_country": "DE"}
    });
    let prof = build_unified_profile(&s, None, None);
    let a = residential_assessment(&s, &prof);
    assert_eq!(a.native, Some(false), "{:?}", a.evidence);
    assert!(
        a.evidence.iter().any(|e| e.contains("registry=DE")),
        "{:?}",
        a.evidence
    );
    let s = json!({
        "ipwhois": {"ok": true, "country": "South Sudan", "country_code": "SS"},
        "rdap": {"ok": true, "country": "ß"}
    });
    let prof = build_unified_profile(&s, None, None);
    assert_eq!(residential_assessment(&s, &prof).native, None);
    // M25: X4B miss abstains instead of cancelling 2-vs-1 VPN
    // consensus; a hit still votes.
    let s = json!({
        "proxycheck": {"ok": true, "vpn": true},
        "ipwhois": {"ok": true, "vpn": true},
        "iplocate": {"ok": true, "vpn": false},
        "x4bvpn": {"ok": true, "listed": false}
    });
    assert_eq!(proxy_vpn_consensus(&s).1, Some(true));
    let s = json!({"x4bvpn": {"ok": true, "listed": true}});
    assert_eq!(proxy_vpn_consensus(&s).1, Some(true));
    // Low value: -0.0 normalizes in coords and coerced scores.
    let c = clean_coord(Some(&json!(-0.0)), -90.0, 90.0).unwrap();
    assert_eq!(c, 0.0);
    assert!(!c.is_sign_negative());
    match coerce_score(Some(&json!(-0.0))) {
        Some(Score::Float(f)) => assert!(!f.is_sign_negative()),
        other => panic!("unexpected {other:?}"),
    }
    // M20: a 14-byte file claiming a 64MiB meta is rejected from
    // the bytes actually present (no claimed-size preallocation;
    // allocation behaviour itself is structural in Cap::vec).
    let mut evil = b"ACHKGEO1".to_vec();
    evil.extend_from_slice(&0u16.to_be_bytes());
    evil.extend_from_slice(&(64u32 * 1024 * 1024).to_be_bytes());
    assert_eq!(evil.len(), 14);
    assert!(GeoDb::from_reader(&evil[..]).is_err());
}

#[test]
fn geo_mirror_bloc_cannot_flip_city_or_keep_confidence() {
    // DeepSeek-4 regression: 8 of 15 city sources are mirrors of
    // one upstream payload (identical country/region/coords/tz/
    // ISP/ASN lineage) voting "Mirror City"; 7 independent
    // sources vote "Real City". Equal-weight voting flipped the
    // city 8/15 and confidence stayed 100. Lineage dedup counts
    // the mirror bloc once: Real City wins 7/8 and the geo
    // confidence cap drops below 100.
    let keys = [
        "ipwhois",
        "ipinfo",
        "dbip",
        "proxycheck",
        "freeipapi",
        "ipwhoisapp",
        "ipapiis",
        "iplocate",
        "ipquery",
        "ipapico",
        "twoip",
        "hackertarget",
        "ipguide",
        "geojs",
        "otx",
    ];
    let mut s = serde_json::Map::new();
    for (i, k) in keys.iter().enumerate() {
        let v = if i < 8 {
            json!({"ok": true, "country": "United States", "country_code": "US",
                   "region": "Mirror State", "state": "Mirror State",
                   "city": "Mirror City", "latitude": 10.0, "longitude": 20.0,
                   "timezone": "Mirror/Zone", "isp": "Mirror ISP", "asn": 64500})
        } else {
            json!({"ok": true, "country": "United States", "country_code": "US",
                   "region": "Real State", "state": "Real State",
                   "city": "Real City",
                   "latitude": 30.0 + i as f64, "longitude": 40.0 + i as f64,
                   "timezone": format!("Real/Zone{i}"),
                   "isp": format!("Real ISP {i}"), "asn": 64600 + i})
        };
        s.insert(k.to_string(), v);
    }
    let p = build_unified_profile(&Value::Object(s), None, None);
    assert_eq!(p.city, "Real City", "mirror bloc flipped city: {p:?}");
    assert_eq!((p.city_votes, p.city_total), (7, 8), "{p:?}");
    assert!(p.geo_confidence_cap < 100, "cap {}", p.geo_confidence_cap);
    // Unanimous independent sources keep cap 100.
    let s = json!({
        "ipwhois": {"ok": true, "country_code": "US", "region": "CA",
                    "city": "Berkeley", "latitude": 37.87, "longitude": -122.27,
                    "timezone": "America/Los_Angeles", "isp": "ISP A", "asn": 1},
        "geojs": {"ok": true, "country_code": "US", "region": "CA",
                  "city": "Berkeley", "latitude": 37.88, "longitude": -122.28,
                  "timezone": "America/Los_Angeles", "isp": "ISP B", "asn": 2}
    });
    let p = build_unified_profile(&s, None, None);
    assert_eq!(p.city, "Berkeley");
    assert_eq!(p.geo_confidence_cap, 100);
}

#[test]
fn geo_mirror_bloc_cannot_flip_coordinates() {
    // M8: coordinate clustering had no lineage dedup (country/
    // region/city already did), so three mirrors of one upstream
    // payload outvoted two independent sources 3-2 and flipped
    // the coordinates. Dedup counts the mirror bloc once: the
    // independent cluster wins 2-1, seed coords returned.
    let mirror = json!({"ok": true, "country": "United States",
        "country_code": "US", "region": "New York", "city": "New York",
        "latitude": 40.0, "longitude": -74.0,
        "timezone": "America/New_York", "isp": "Mirror ISP", "asn": 64500});
    let s = json!({
        "ipwhois": {"ok": true, "country": "United States",
            "country_code": "US", "region": "California", "city": "SF",
            "latitude": 37.0, "longitude": -122.0,
            "timezone": "America/Los_Angeles", "isp": "ISP A", "asn": 1},
        "ipwhoisapp": mirror.clone(),
        "ipapiis": mirror.clone(),
        "ipguide": mirror,
        "iplocate": {"ok": true, "country": "United States",
            "country_code": "US", "region": "California", "city": "Oakland",
            "latitude": 37.2, "longitude": -122.2,
            "timezone": "America/Los_Angeles", "isp": "ISP B", "asn": 2}
    });
    let p = build_unified_profile(&s, None, None);
    assert_eq!(
        (p.latitude, p.longitude),
        (Some(37.0), Some(-122.0)),
        "mirror bloc flipped coordinates: {p:?}"
    );
    // Mirrors alone still yield their coordinates (counted once,
    // not dropped): no independent source, no behaviour change.
    let s = json!({
        "ipwhoisapp": {"ok": true, "country": "United States",
            "country_code": "US", "region": "New York", "city": "New York",
            "latitude": 40.0, "longitude": -74.0,
            "timezone": "America/New_York", "isp": "Mirror ISP", "asn": 64500},
        "ipapiis": {"ok": true, "country": "United States",
            "country_code": "US", "region": "New York", "city": "New York",
            "latitude": 40.0, "longitude": -74.0,
            "timezone": "America/New_York", "isp": "Mirror ISP", "asn": 64500}
    });
    let p = build_unified_profile(&s, None, None);
    assert_eq!((p.latitude, p.longitude), (Some(40.0), Some(-74.0)));
    // Too little lineage evidence (<3 fingerprint components,
    // coords only) votes independently as before: two such
    // sources still outvote one independent source.
    let s = json!({
        "ipwhois": {"ok": true, "latitude": 40.0, "longitude": -74.0},
        "ipwhoisapp": {"ok": true, "latitude": 40.0, "longitude": -74.0},
        "iplocate": {"ok": true, "country": "United States",
            "country_code": "US", "region": "California", "city": "Oakland",
            "latitude": 37.0, "longitude": -122.0,
            "timezone": "America/Los_Angeles", "isp": "ISP B", "asn": 2}
    });
    let p = build_unified_profile(&s, None, None);
    assert_eq!((p.latitude, p.longitude), (Some(40.0), Some(-74.0)));
}
