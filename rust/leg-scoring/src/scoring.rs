//! Scoring ported from acheck.py L7195-L7716:
//! `_sfs_*`, `score_threat/fraud/reputation/platform`, `_calibrate_v6_dims`,
//! `_combined_score`, `_confidence`, `is_datacenter_heuristic`,
//! `is_residential_isp`, `_verdict_label`, plus the run_passive/run_passive6
//! aggregation tail (completeness/confidence/verdict, L8266-L8320 and
//! L9650-L9695) as pure functions.
//!
//! Evidence strings are byte-identical to the Python originals.

use crate::profile::build_unified_profile;
use crate::profile::Profile;
use crate::tables::{geo_cc_ok, DATACENTER_KEYWORDS, RESIDENTIAL_ISPS, STRONG_DC_KEYWORDS};
use crate::value::{
    clamp_score, clean_str, coerce_score, field, py_round, py_str, safe_nonneg_int, source, src_ok,
    strict_bool, truthy, Score,
};
use serde_json::Value;
use std::collections::BTreeSet;

pub type Src<'a> = Option<&'a serde_json::Map<String, Value>>;

fn get<'a>(s: &'a Value, key: &str) -> Src<'a> {
    source(s, key)
}

// ---------------------------------------------------------------- SFS helpers

/// `_sfs_num` (L7205): bool folds to 0/1, else safe_nonneg_int.
pub fn sfs_num(v: Option<&Value>) -> Option<i64> {
    match v {
        Some(Value::Bool(b)) => Some(*b as i64),
        _ => safe_nonneg_int(v),
    }
}

/// `_sfs_vote` (L7213): three-state. Missing vs present-but-invalid differ.
pub fn sfs_vote(sf: Src) -> Option<bool> {
    let mut votes: Vec<Option<bool>> = Vec::new();
    if let Some(v) = field(sf, "appears") {
        if !v.is_null() {
            votes.push(sfs_num(Some(v)).map(|a| a >= 1));
        }
    }
    if let Some(v) = field(sf, "frequency") {
        if !v.is_null() {
            votes.push(sfs_num(Some(v)).map(|f| f > 0));
        }
    }
    if votes.contains(&Some(true)) {
        return Some(true);
    }
    if votes.is_empty() || votes.iter().any(|v| v.is_none()) {
        return None;
    }
    Some(false)
}

/// `_sfs_effective_count` (L7230).
pub fn sfs_effective_count(sf: Src) -> i64 {
    let f = sfs_num(field(sf, "frequency"));
    if let Some(f) = f {
        if f != 0 {
            return f;
        }
    }
    let freq_present_invalid = matches!(field(sf, "frequency"), Some(v) if !v.is_null())
        && sfs_num(field(sf, "frequency")).is_none();
    if freq_present_invalid {
        return 0;
    }
    match sfs_num(field(sf, "appears")) {
        Some(a) if a >= 1 => 1,
        _ => 0,
    }
}

/// `_shodan_vuln_count` (L7246): only a list counts.
pub fn shodan_vuln_count(sh: Src) -> usize {
    match field(sh, "vulns") {
        Some(Value::Array(a)) => a.len(),
        _ => 0,
    }
}

/// `_sfs_hit` (L7252).
pub fn sfs_hit(sf: Src) -> bool {
    sfs_vote(sf) == Some(true)
}

// ---------------------------------------------------------------- dimensions

/// `score_threat` (L7259). Returns (points 0..=100, evidence).
pub fn score_threat(s: &Value) -> (i64, Vec<String>) {
    let (mut pts, mut ev) = (0i64, Vec::new());
    let f = get(s, "stopforumspam");
    let eff_freq = if src_ok(f) { sfs_effective_count(f) } else { 0 };
    if eff_freq != 0 {
        let add = eff_freq.max(0).saturating_mul(3).min(25);
        pts += add;
        ev.push(format!("SFS {} hits +{}", eff_freq, add));
    }
    let si = get(s, "sansisc");
    let cnt = if src_ok(si) {
        safe_nonneg_int(field(si, "attack_count"))
    } else {
        None
    };
    if let Some(cnt) = cnt {
        if cnt != 0 {
            let add = (5 + cnt / 5).min(25);
            pts += add;
            ev.push(format!("SANS {} attacks +{}", cnt, add));
        }
    }
    let sh = get(s, "shodan_idb");
    if src_ok(sh) {
        let n_vulns = shodan_vuln_count(sh);
        if n_vulns > 0 {
            let add = (n_vulns as i64).saturating_mul(5).min(20);
            pts += add;
            ev.push(format!("Shodan {} vulns +{}", n_vulns, add));
        }
        let bad: BTreeSet<String> = match field(sh, "tags") {
            Some(Value::Array(tags)) => tags
                .iter()
                .map(|t| py_str(t).to_lowercase())
                .filter(|t| {
                    matches!(
                        t.as_str(),
                        "compromised" | "malware" | "c2" | "botnet" | "scanner"
                    )
                })
                .collect(),
            _ => BTreeSet::new(),
        };
        if !bad.is_empty() {
            pts += 15;
            ev.push(format!(
                "Shodan tags({}) +15",
                bad.iter().cloned().collect::<Vec<_>>().join(",")
            ));
        }
    }
    let fe = get(s, "feodo");
    if src_ok(fe) && strict_bool(field(fe, "listed")) == Some(true) {
        pts += 30;
        ev.push("Feodo C2 listed +30".to_string());
    }
    let et = get(s, "et_compromised");
    if src_ok(et) && strict_bool(field(et, "listed")) == Some(true) {
        pts += 25;
        ev.push("EmergingThreats listed +25".to_string());
    }
    let sp = get(s, "spamhaus");
    if src_ok(sp) && strict_bool(field(sp, "listed")) == Some(true) {
        pts += 25;
        ev.push("Spamhaus DROP listed +25".to_string());
    }
    let te = get(s, "tor_exit");
    if src_ok(te) && strict_bool(field(te, "is_tor_exit")) == Some(true) {
        pts += 15;
        ev.push("Tor exit +15".to_string());
    }
    (pts.min(100), ev)
}

/// `score_fraud` (L7309): Scamalytics primary; proxycheck risk full for Tor,
/// halved (floor((r+1)/2), float-ness preserved) otherwise; take higher.
/// Evidence lists both sources whenever present, even if not the winner.
pub fn score_fraud(s: &Value) -> (Score, Vec<String>) {
    let (mut pts, mut ev) = (Score::Int(0), Vec::new());
    let sc = get(s, "scamalytics");
    let sc_score = if src_ok(sc) {
        coerce_score(field(sc, "fraud_score"))
    } else {
        None
    };
    if let Some(sc_score) = sc_score {
        pts = sc_score;
        ev.push(format!("Scamalytics {}/100", pts.py_format()));
    }
    let pc = get(s, "proxycheck");
    let r_score = if src_ok(pc) {
        coerce_score(field(pc, "risk"))
    } else {
        None
    };
    if let Some(r_score) = r_score {
        if r_score.as_f64() > 0.0 {
            // Python: pc.get("tor") or str(pc.get("type") or "").upper()=="TOR"
            let is_tor = strict_bool(field(pc, "tor")) == Some(true)
                || field(pc, "type")
                    .and_then(|v| v.as_str())
                    .map(|x| x.trim().eq_ignore_ascii_case("TOR"))
                    .unwrap_or(false);
            let eff = if is_tor {
                ev.push(format!("proxycheck risk {}/100 (Tor)", r_score.py_format()));
                r_score
            } else {
                // (r + 1) // 2 : Python floor division, float stays float
                let eff = match r_score {
                    Score::Int(i) => Score::Int((i + 1) / 2),
                    Score::Float(f) => Score::Float(((f + 1.0) / 2.0).floor()),
                };
                ev.push(format!(
                    "proxycheck risk {}/100 (halved {})",
                    r_score.py_format(),
                    eff.py_format()
                ));
                eff
            };
            if eff.as_f64() > pts.as_f64() {
                pts = eff;
            }
        }
    }
    (pts.min100(), ev)
}

/// `score_reputation` (L7336).
pub fn score_reputation(s: &Value) -> (i64, Vec<String>) {
    let (mut pts, mut ev) = (0i64, Vec::new());
    let u = get(s, "urlscan");
    let total = if src_ok(u) {
        safe_nonneg_int(field(u, "total"))
    } else {
        None
    };
    if let Some(total) = total {
        if total != 0 {
            let add = total.saturating_mul(5).min(15);
            pts += add;
            ev.push(format!("urlscan malicious {} +{}", total, add));
        }
    }
    let r = get(s, "ripestat");
    // Negative age is invalid data, not a newborn prefix:
    // coerce_score would clamp -3 to 0 and earn the <1yr +10.
    let age = if src_ok(r)
        && field(r, "age_years")
            .and_then(|v| v.as_f64())
            .map(|f| f >= 0.0)
            .unwrap_or(false)
    {
        coerce_score(field(r, "age_years"))
    } else {
        None
    };
    if let Some(age) = age {
        let a = age.as_f64();
        if (0.0..1.0).contains(&a) {
            pts += 10;
            ev.push(format!("BGP {}yr (<1yr) +10", age.py_format()));
        }
    }
    let p = get(s, "ptr");
    if src_ok(p) && !truthy(field(p, "ptr")) {
        pts += 5;
        ev.push("No PTR +5".to_string());
    }
    (pts.min(100), ev)
}

/// `_calibrate_v6_dims` (L7357): threat x5/3 (banker's round, cap 100),
/// reputation x2 (cap 30); negatives floor at 0.
pub fn calibrate_v6_dims(t_pts: i64, r_pts: i64) -> (i64, i64) {
    let t = py_round(t_pts.max(0) as f64 * 5.0 / 3.0).min(100);
    let r = r_pts.max(0).saturating_mul(2).min(30);
    (t, r)
}

/// `_combined_score` (L7370). Inputs may be float (fraud); Python compares
/// and weights them as numbers, result is `round(...)` int. F-10: the
/// severe-fraud floor (f>=90, r>=25, p>=30) beats the threat<=15 cap --
/// a Tor exit (threat 15) with fraud 100 must not cap at 49/Low. The cap
/// still beats the malicious-list floor (unreachable at threat<=15:
/// the cheapest list hit is Spamhaus +25).
pub fn combined_score(t: f64, f: f64, r: f64, p: f64, malicious_listed: bool) -> i64 {
    // Non-finite inputs fail closed (worst dimension), never clean:
    // NaN comparisons are all false and would otherwise score 0.
    let sane = |x: f64| if x.is_finite() { x } else { 100.0 };
    let (t, f, r, p) = (sane(t), sane(f), sane(r), sane(p));
    let combined = py_round(t * 0.4 + f * 0.3 + r * 0.15 + p * 0.15);
    if f >= 90.0 && r >= 25.0 && p >= 30.0 {
        return combined.max(50);
    }
    if t <= 15.0 {
        return combined.min(49);
    }
    if malicious_listed && (t >= 50.0 || (t >= 25.0 && f >= 85.0)) {
        return combined.max(50);
    }
    combined
}

/// `_confidence` (L7388).
pub fn confidence(
    completeness: i64,
    core_ok: i64,
    core_total: i64,
    threat_ok: i64,
    threat_total: i64,
) -> i64 {
    let core_ratio = if core_total != 0 {
        core_ok as f64 / core_total as f64
    } else {
        0.0
    };
    let conf = py_round(completeness as f64 * 0.7 + core_ratio * 30.0).clamp(0, 100);
    let q = if threat_total != 0 {
        threat_ok as f64 / threat_total as f64
    } else {
        1.0
    };
    conf.min(py_round(60.0 + 40.0 * q)).clamp(0, 100)
}

pub const THREAT_KEYS_V4: &[&str] = &[
    "stopforumspam",
    "sansisc",
    "shodan_idb",
    "feodo",
    "et_compromised",
    "spamhaus",
    "tor_exit",
];
pub const THREAT_KEYS_V6: &[&str] = &["shodan_idb", "spamhaus"];

// ---------------------------------------------------------------- platform

/// `_term_in` (L7452): ASCII terms match on non-alphanumeric boundaries
/// (lookaround semantics, so `lg u+` can match at end/space); non-ASCII
/// terms match as substrings. `text` must already be lowercased, terms in
/// the tables are lowercase.
pub fn term_in(term: &str, text: &str) -> bool {
    if !term.is_ascii() {
        return text.contains(term);
    }
    if term.is_empty() || term.len() > text.len() {
        return false;
    }
    // audit3 P-13: boundary is a Unicode alphanumeric, not just
    // ASCII -- `cloud` must not match inside `cloudé`, `vps` not
    // inside `vpsß` (datacenter heuristic false trigger). Terms
    // ending in punctuation (`lg u+`) keep lookaround semantics:
    // only the neighbouring char class matters.
    text.match_indices(term).any(|(i, _)| {
        let before_ok = text[..i]
            .chars()
            .next_back()
            .map(|c| !c.is_alphanumeric())
            .unwrap_or(true);
        let after_ok = text[i + term.len()..]
            .chars()
            .next()
            .map(|c| !c.is_alphanumeric())
            .unwrap_or(true);
        before_ok && after_ok
    })
}

/// D-7: one pass over the keyword tables returning
/// (is_dc, matched_keyword, is_residential). Strong DC words beat
/// the residential whitelist; weak DC words yield to it. The old
/// is_residential_isp re-ran the heuristic then rescanned the
/// residential table (assessment path: three full scans).
fn isp_class(isp: &str, org: &str) -> (bool, &'static str, bool) {
    // strip_cc first: control chars inside a keyword
    // ("Data\u{0}center") must not evade the heuristic.
    let text = crate::value::strip_cc(&format!("{} {}", isp, org)).to_lowercase();
    for pat in STRONG_DC_KEYWORDS {
        if term_in(pat, &text) {
            return (true, pat, false);
        }
    }
    if RESIDENTIAL_ISPS.iter().any(|w| term_in(w, &text)) {
        return (false, "", true);
    }
    for pat in DATACENTER_KEYWORDS {
        if term_in(pat, &text) {
            return (true, pat, false);
        }
    }
    (false, "", false)
}

/// `is_datacenter_heuristic` (L7474): (is_dc, matched_keyword).
pub fn is_datacenter_heuristic(isp: &str, org: &str) -> (bool, &'static str) {
    let (dc, pat, _) = isp_class(isp, org);
    (dc, pat)
}

/// `is_residential_isp` (L7491).
pub fn is_residential_isp(isp: &str, org: &str) -> bool {
    isp_class(isp, org).2
}

/// `_strong_signal`: any source risk>=90 (parsed/gated口径 — raw
/// proxycheck risk is 100 even for 8.8.8.8 via the anonymous flag,
/// measured 2026-12-14), or proxycheck proxy=true with
/// confidence>=90. Changes verdict wording only, never the score.
pub fn strong_signal(s: &Value) -> bool {
    let pc = get(s, "proxycheck");
    if src_ok(pc) {
        // Providers gate risk to 0 unless a positive flag fired
        // (anonymous alone, e.g. 8.8.8.8, stays 0); defence in
        // depth: if every positive flag is explicitly false, a
        // raw risk>=90 must not force Strong either.
        let flags = ["proxy", "vpn", "tor", "hosting", "scraper", "compromised"];
        let any_positive = flags
            .iter()
            .any(|f| strict_bool(field(pc, f)) == Some(true));
        let any_known = flags.iter().any(|f| strict_bool(field(pc, f)).is_some());
        if clamp_score(field(pc, "risk")).map(|r| r.as_f64() >= 90.0) == Some(true)
            && (any_positive || !any_known)
        {
            return true;
        }
        if strict_bool(field(pc, "proxy")) == Some(true)
            && clamp_score(field(pc, "confidence")).map(|c| c.as_f64() >= 90.0) == Some(true)
        {
            return true;
        }
    }
    let iq = get(s, "ipquery");
    if src_ok(iq) && clamp_score(field(iq, "risk_score")).map(|r| r.as_f64() >= 90.0) == Some(true)
    {
        return true;
    }
    let sc = get(s, "scamalytics");
    src_ok(sc) && clamp_score(field(sc, "fraud_score")).map(|r| r.as_f64() >= 90.0) == Some(true)
}

#[derive(Debug, Clone, PartialEq)]
pub struct Assessment {
    pub label: &'static str, // residential | datacenter | unknown
    pub native: Option<bool>,
    pub evidence: Vec<String>,
    pub conflict: bool,
    pub operator: String,
    pub certainty: Option<i64>,
    pub uncertain: bool,
}

/// `_residential_assessment`: multi-layer residential/native verdict
/// (ipmint five-layer + ipqc gates + IPure flag-agreement, adopted
/// after 2026-12-14 multi-sample measurement). Evidence tokens are
/// language-neutral source field names, byte-identical to Python.
pub fn residential_assessment(s: &Value, prof: &Profile) -> Assessment {
    residential_assessment_parts(s, &prof.isp, &prof.org, &prof.country_code)
}

/// Same, from loose profile fields (report rendering path).
pub fn residential_assessment_parts(
    s: &Value,
    isp: &str,
    org: &str,
    country_code: &str,
) -> Assessment {
    let mut ev: Vec<String> = Vec::new();
    let il = get(s, "iplocate");
    let iq = get(s, "ipquery");
    let pc = get(s, "proxycheck");
    let wi = get(s, "ipwhois");
    let ti = get(s, "twoip");
    let pdb = get(s, "peeringdb");
    let rd = get(s, "rdap");
    let (mut res_votes, mut dc_votes) = (0i64, 0i64);
    let at = if src_ok(il) {
        clean_str(field(il, "asn_type")).to_lowercase()
    } else {
        String::new()
    };
    if at == "isp" {
        res_votes += 2;
        ev.push("asn_type=isp".into());
    } else if at == "hosting" {
        dc_votes += 2;
        ev.push("asn_type=hosting".into());
    } else if !at.is_empty() {
        ev.push(format!("asn_type={at}"));
    }
    let ut = if src_ok(pc) {
        clean_str(field(pc, "usage_type")).to_lowercase()
    } else {
        String::new()
    };
    if ut == "residential" {
        res_votes += 2;
        ev.push("usage=residential".into());
    } else if ut.contains("hosting") {
        dc_votes += 2;
        ev.push("usage=hosting".into());
    } else if !ut.is_empty() {
        ev.push(format!("usage={ut}"));
    }
    if src_ok(pdb) {
        let types: Vec<String> = match field(pdb, "info_types") {
            Some(Value::Array(a)) => a
                .iter()
                .map(|t| clean_str(Some(t)))
                .filter(|t| !t.is_empty())
                .collect(),
            _ => Vec::new(),
        };
        let tl: Vec<String> = types.iter().map(|t| t.to_lowercase()).collect();
        if tl.iter().any(|t| t.contains("cable/dsl/isp")) {
            res_votes += 4;
            ev.push("peeringdb=Cable/DSL/ISP".into());
        } else if tl.iter().any(|t| t == "content") {
            dc_votes += 4;
            ev.push("peeringdb=Content".into());
        } else if !types.is_empty() {
            ev.push(format!(
                "peeringdb={}",
                types[..types.len().min(3)].join("/")
            ));
        }
    }
    // Blackbox beta 0.5 weight = 1 half-vote; confidence <0.6 or
    // neutral class abstains (evidence token only).
    let bb = get(s, "blackbox");
    let mut bb_anon = false;
    if src_ok(bb) {
        let cls = clean_str(field(bb, "classification")).to_lowercase();
        let conf = field(bb, "confidence")
            .and_then(|v| v.as_f64())
            .filter(|f| f.is_finite() && (0.0..=1.0).contains(f));
        if matches!(
            cls.as_str(),
            "residential" | "mobile" | "hosting" | "vpn" | "tor"
        ) {
            ev.push(match conf {
                Some(c) => format!("blackbox={cls}({c:.2})"),
                None => format!("blackbox={cls}"),
            });
            if conf.map(|c| c >= 0.6) == Some(true) {
                // F-10: vpn/tor is anonymity, not datacenter evidence --
                // a residential VPN exit must not vote DC. It only
                // feeds the conflict auxiliary judgement below.
                // mobile has no label class of its own; it votes
                // residential (evidence token keeps blackbox=mobile).
                if matches!(cls.as_str(), "residential" | "mobile") {
                    res_votes += 1;
                } else if cls == "hosting" {
                    dc_votes += 1;
                } else {
                    bb_anon = true;
                }
            }
        } else if !cls.is_empty() {
            ev.push(format!("blackbox={cls}"));
        }
    }
    // X4B datacenter list: hit = 1 vote, miss abstains (low recall).
    let xd = get(s, "x4bdc");
    if src_ok(xd) && strict_bool(field(xd, "listed")) == Some(true) {
        dc_votes += 2;
        ev.push("x4b_dc=listed".into());
    }
    let mut host: Vec<bool> = Vec::new();
    for (d, f) in [
        (wi, "hosting"),
        (il, "hosting"),
        (iq, "datacenter"),
        (pc, "hosting"),
        (ti, "hosting"),
        (get(s, "ipapiis"), "hosting"),
    ] {
        if src_ok(d) {
            if let Some(b) = strict_bool(field(d, f)) {
                host.push(b);
            }
        }
    }
    if !host.is_empty() {
        ev.push(format!(
            "hosting {}/{}",
            host.iter().filter(|b| **b).count(),
            host.len()
        ));
    }
    let (is_dc, _, is_res) = isp_class(isp, org);
    if is_dc {
        dc_votes += 2;
        ev.push("isp_keyword=datacenter".into());
    } else if is_res {
        res_votes += 2;
        ev.push("isp_keyword=residential".into());
    }
    // F-10: risk=low requires every present score low; one low source
    // must not whitewash another source's 100 (OR false positive).
    let mut risk_seen = false;
    let mut low_risk = true;
    for (d, f) in [(iq, "risk_score"), (get(s, "scamalytics"), "fraud_score")] {
        if src_ok(d) {
            if let Some(r) = clamp_score(field(d, f)) {
                risk_seen = true;
                if r.as_f64() >= 25.0 {
                    low_risk = false;
                }
            }
        }
    }
    let low_risk = risk_seen && low_risk;
    if low_risk {
        ev.push("risk=low".into());
    }
    // F-02: the old `host.len() >= 2` clause was dead (dc>=res already
    // claimed those cases) and a single hosting=true vetoed any
    // residential margin (10 votes -> unknown at certainty=100%).
    // Each dissenting hosting flag now weighs one full vote (2
    // half-votes) against the residential margin instead of vetoing.
    let host_true = host.iter().filter(|b| **b).count() as i64;
    let host_false = host.len() as i64 - host_true;
    let label = if dc_votes > 0 && dc_votes >= res_votes {
        "datacenter"
    } else if res_votes > dc_votes && 2 * host_true < res_votes - dc_votes {
        "residential"
    } else {
        "unknown"
    };
    // Certainty counts dissenting hosting flags in the denominator
    // (same 2-half-vote weight) and uses Python banker's rounding.
    let dissent = match label {
        "datacenter" => host_false,
        "residential" => host_true,
        _ if res_votes > dc_votes => host_true,
        _ if dc_votes > res_votes => host_false,
        _ => host_true.max(host_false),
    };
    let tot = res_votes + dc_votes + 2 * dissent;
    // Hosting flags alone (no votes) carry no certainty figure;
    // a displayed 0% reads as measured disagreement.
    let certainty = if tot > 0 && res_votes + dc_votes > 0 {
        Some(py_round(
            100.0 * res_votes.max(dc_votes) as f64 / tot as f64,
        ))
    } else {
        None
    };
    let uncertain = certainty.map(|c| c < 60) == Some(true);
    if let Some(c) = certainty {
        ev.push(format!("certainty={c}%"));
    }
    // M24: validate the ORIGINAL chars before uppercasing
    // ("ß".to_uppercase() == "SS", a real ISO code, must not
    // become South Sudan), and fall back whenever the RDAP
    // value is not a usable country -- EU/AP placeholders are
    // 2 chars, so the old len!=2 gate never reached ip.guide.
    fn norm_reg(v: &str) -> String {
        let t = v.trim();
        if t.len() == 2 && t.is_ascii() && t.chars().all(|c| c.is_ascii_alphabetic()) {
            t.to_ascii_uppercase()
        } else {
            String::new()
        }
    }
    let reg = if src_ok(rd) {
        norm_reg(&clean_str(field(rd, "country")))
    } else {
        String::new()
    };
    // 原生判定回退：ARIN RDAP 常无 country，用 ip.guide AS 注册国。
    let reg = if !geo_cc_ok(&reg) {
        let gu = get(s, "ipguide");
        if src_ok(gu) {
            norm_reg(&clean_str(field(gu, "reg_country")))
        } else {
            String::new()
        }
    } else {
        reg
    };
    let loc = norm_reg(country_code);
    // F-10: EU/AP/A1/A2/ZZ are RIR/geo placeholders, not countries --
    // registry=EU vs geo=DE is unknown, not broadcast.
    let native = if geo_cc_ok(&reg) && geo_cc_ok(&loc) {
        ev.push(format!("registry={reg} geo={loc}"));
        Some(reg == loc)
    } else {
        None
    };
    let mut operator = if src_ok(pc) {
        clean_str(field(pc, "operator"))
    } else {
        String::new()
    };
    // F-10 conflict auxiliary: residential label coexisting with a
    // proxy/VPN attribution (operator, proxycheck proxy/vpn flag, or
    // Blackbox vpn/tor class), not operator alone.
    let anon_signal = bb_anon
        || (src_ok(pc)
            && (strict_bool(field(pc, "proxy")) == Some(true)
                || strict_bool(field(pc, "vpn")) == Some(true)
                // Tor is anonymity too: residential + Tor exit
                // is the same conflict as residential + VPN.
                || strict_bool(field(pc, "tor")) == Some(true)
                || clean_str(field(pc, "type")).eq_ignore_ascii_case("tor")))
        || (src_ok(get(s, "tor_exit"))
            && strict_bool(field(get(s, "tor_exit"), "is_tor_exit")) == Some(true));
    let conflict = label == "residential" && (!operator.is_empty() || anon_signal);
    if conflict && operator.is_empty() {
        operator = "proxy/vpn".into();
    }
    Assessment {
        label,
        native,
        evidence: ev,
        conflict,
        operator,
        certainty,
        uncertain,
    }
}

/// Proxy/VPN consensus shared by score_platform and the report
/// inference signals (one source set, one口径; the report copy
/// had drifted on the X4B miss vote). Returns (proxy, vpn) as
/// Option: None = no votes at all. X4B hit votes VPN, miss
/// abstains (M25).
pub fn proxy_vpn_consensus(s: &Value) -> (Option<bool>, Option<bool>) {
    let opt = |vals: &[Option<bool>]| -> Option<bool> {
        let tt = vals.iter().filter(|v| **v == Some(true)).count();
        let ff = vals.iter().filter(|v| **v == Some(false)).count();
        if tt == 0 && ff == 0 {
            None
        } else {
            Some(tt > ff)
        }
    };
    let (pc, wi, fp, il, iq, ai, xv) = (
        get(s, "proxycheck"),
        get(s, "ipwhois"),
        get(s, "freeipapi"),
        get(s, "iplocate"),
        get(s, "ipquery"),
        get(s, "ipapiis"),
        get(s, "x4bvpn"),
    );
    (
        opt(&[
            vote(pc, "proxy"),
            vote(wi, "proxy"),
            vote(fp, "proxy"),
            vote(il, "proxy"),
            vote(iq, "proxy"),
            vote(ai, "proxy"),
        ]),
        opt(&[
            vote(pc, "vpn"),
            vote(wi, "vpn"),
            vote(il, "vpn"),
            vote(iq, "vpn"),
            if src_ok(xv) && strict_bool(field(xv, "listed")) == Some(true) {
                Some(true)
            } else {
                None
            },
            vote(ai, "vpn"),
        ]),
    )
}

fn consensus(vals: &[Option<bool>]) -> bool {
    vals.iter().filter(|v| **v == Some(true)).count()
        > vals.iter().filter(|v| **v == Some(false)).count()
}

fn vote(d: Src, key: &str) -> Option<bool> {
    if !src_ok(d) {
        return None;
    }
    strict_bool(field(d, key))
}

/// `score_platform` (L7502). DC keyword +30, else hosting consensus +30;
/// proxy consensus +40; VPN consensus +40; Tor (list fact or consensus) +30.
/// Abstentions: source not ok, field missing, or non-bool field.
pub fn score_platform(s: &Value) -> (i64, Vec<String>) {
    let (mut pts, mut ev) = (0i64, Vec::new());
    let prof = build_unified_profile(s, None, None);
    let wi = get(s, "ipwhois");
    let pc = get(s, "proxycheck");
    let il = get(s, "iplocate");
    let iq = get(s, "ipquery");
    let ti = get(s, "twoip");
    let xd = get(s, "x4bdc");
    let te = get(s, "tor_exit");
    let ai = get(s, "ipapiis");

    let (dc, pat) = is_datacenter_heuristic(&prof.isp, &prof.org);
    let pc_type = if src_ok(pc) {
        match field(pc, "type") {
            Some(Value::String(t)) => t.trim().to_lowercase(),
            _ => String::new(),
        }
    } else {
        String::new()
    };
    if dc {
        pts += 30;
        ev.push(format!("DC keyword '{}' +30", pat));
    } else {
        let mut il_host = None;
        if src_ok(il) {
            il_host = strict_bool(field(il, "hosting"));
            if il_host.is_none() {
                let at = match field(il, "asn_type") {
                    Some(Value::String(t)) => t.trim().to_lowercase(),
                    _ => String::new(),
                };
                if at == "hosting" {
                    il_host = Some(true);
                } else if matches!(
                    at.as_str(),
                    "isp" | "business" | "residential" | "mobile" | "education" | "government"
                ) {
                    il_host = Some(false);
                }
            }
        }
        let mut pc_host = None;
        if src_ok(pc) {
            pc_host = strict_bool(field(pc, "hosting"));
            if pc_host.is_none() && pc_type == "hosting" {
                pc_host = Some(true);
            }
            if pc_host.is_none() {
                let ut = match field(pc, "usage_type") {
                    Some(Value::String(t)) => t.trim().to_lowercase(),
                    _ => String::new(),
                };
                if ut.contains("hosting") {
                    pc_host = Some(true);
                } else if matches!(
                    ut.as_str(),
                    "residential" | "business" | "mobile" | "isp" | "education" | "government"
                ) {
                    pc_host = Some(false);
                }
            }
        }
        if consensus(&[
            vote(wi, "hosting"),
            pc_host,
            il_host,
            vote(iq, "datacenter"),
            vote(ti, "hosting"),
            vote(ai, "hosting"),
            // X4B DC hit = strong-signal vote; miss abstains.
            if src_ok(xd) && strict_bool(field(xd, "listed")) == Some(true) {
                Some(true)
            } else {
                None
            },
        ]) {
            pts += 30;
            ev.push("Hosting/DC trait +30".to_string());
        }
    }

    let (is_prx, is_vpn) = proxy_vpn_consensus(s);
    let (is_prx, is_vpn) = (is_prx == Some(true), is_vpn == Some(true));
    if is_prx {
        pts += 40;
        ev.push("Proxy detected +40".to_string());
    }
    if is_vpn {
        pts += 40;
        ev.push("VPN detected +40".to_string());
    }

    let mut pc_tor = None;
    if src_ok(pc) {
        let tor_bool = strict_bool(field(pc, "tor"));
        let type_is_tor = truthy(field(pc, "type"))
            && py_str(field(pc, "type").unwrap()).trim().to_uppercase() == "TOR";
        if tor_bool == Some(true) || type_is_tor {
            pc_tor = Some(true);
        } else if tor_bool == Some(false) {
            pc_tor = Some(false);
        }
    }
    if (src_ok(te) && strict_bool(field(te, "is_tor_exit")) == Some(true))
        || consensus(&[
            vote(wi, "tor"),
            pc_tor,
            vote(il, "tor"),
            vote(iq, "tor"),
            vote(ai, "tor"),
        ])
    {
        pts += 30;
        ev.push("Tor node +30".to_string());
    }
    (pts.min(100), ev)
}

// ---------------------------------------------------------------- verdict

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    Insufficient,
    Strong,
    Clean,
    Low,
    Medium,
    High,
}

impl Verdict {
    /// Stable machine-readable code for --json consumers (AI agents);
    /// never localized, unlike `key()`'s display text.
    pub fn code(self) -> &'static str {
        match self {
            Verdict::Insufficient => "insufficient",
            Verdict::Strong => "strong_signal",
            Verdict::Clean => "clean",
            Verdict::Low => "low",
            Verdict::Medium => "medium",
            Verdict::High => "high",
        }
    }
    pub fn key(self) -> &'static str {
        match self {
            Verdict::Insufficient => "verdict_insufficient",
            Verdict::Strong => "verdict_strong",
            Verdict::Clean => "verdict_clean",
            Verdict::Low => "verdict_low",
            Verdict::Medium => "verdict_medium",
            Verdict::High => "verdict_high",
        }
    }
}

/// `_verdict_label` (L7686), returning the enum instead of localized text.
pub fn verdict_label(
    combined: i64,
    core_ok: i64,
    completeness: i64,
    malicious_listed: bool,
    strong: bool,
) -> Verdict {
    if core_ok == 0 || completeness < 50 {
        return Verdict::Insufficient;
    }
    // Gold-set measurement 2026-12-24 (95 labelled IPs, previous release):
    // a strong signal in the low band (combined 25-49) used to be
    // masked as Low, so verdict_code-only consumers missed 5/13
    // flagged known-attacker IPs (recall 8/20 vs 13/20 for the
    // strong_signal flag, false positives 0/30 either way). Strong
    // therefore takes precedence over Clean/Low below Medium; the
    // score itself is unchanged.
    if combined < 50 && strong {
        return Verdict::Strong;
    }
    if combined < 25 && !malicious_listed {
        return Verdict::Clean;
    }
    if combined < 50 {
        return Verdict::Low;
    }
    if combined < 75 {
        return Verdict::Medium;
    }
    Verdict::High
}

// ---------------------------------------------------------------- aggregation

/// `_is_rate_limited_err` (L8133).
pub fn is_rate_limited_err(err: Option<&Value>) -> bool {
    // Boundary match (F-01): "HTTP 429" exactly or followed by :/space.
    matches!(err, Some(Value::String(s)) if s == "HTTP 429"
        || s.starts_with("HTTP 429:") || s.starts_with("HTTP 429 "))
}

/// One available provider: (key, display name).
#[derive(Debug, Clone, Copy)]
pub struct ProviderRef<'a> {
    pub key: &'a str,
    pub name: &'a str,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Completeness {
    pub pct: i64,
    pub ok: i64,
    pub total: i64,
    pub failed: Vec<String>,
    pub rate_limited: Vec<String>,
    pub skipped: Vec<String>,
    pub confidence: i64,
    pub core_ok: i64,
}

#[derive(Debug, Clone, PartialEq)]
pub struct ScoreReport {
    pub threat: (i64, Vec<String>),
    pub fraud: (Score, Vec<String>),
    pub reputation: (i64, Vec<String>),
    pub platform: (i64, Vec<String>),
    pub combined: i64,
    pub malicious_listed: bool,
    pub completeness: Completeness,
    pub verdict: Verdict,
    pub strong_signal: bool,
}

fn core_ok(s: &Value) -> i64 {
    let checks = [
        src_ok(get(s, "ipwhois")) || src_ok(get(s, "ipinfo")),
        src_ok(get(s, "scamalytics")),
        src_ok(get(s, "proxycheck")),
        src_ok(get(s, "ripestat")),
    ];
    checks.iter().filter(|c| **c).count() as i64
}

fn completeness(
    s: &Value,
    avail: &[ProviderRef],
    cancelled_keys: &BTreeSet<&str>,
    suppress_greynoise: bool,
    threat_keys: &[&str],
) -> Completeness {
    let is_na = |key: &str| truthy(field(get(s, key), "na"));
    let denom: Vec<&ProviderRef> = avail
        .iter()
        .filter(|p| !(suppress_greynoise && p.key == "greynoise") && !is_na(p.key))
        .collect();
    let total = denom.len() as i64;
    let ok_count = denom.iter().filter(|p| src_ok(get(s, p.key))).count() as i64;
    // failed/rate_limited/skipped/threat share the denom set:
    // suppressed GreyNoise and na sources are in neither the
    // total nor its breakdown/confidence denominator.
    let failed: Vec<String> = denom
        .iter()
        .filter(|p| !src_ok(get(s, p.key)))
        .map(|p| p.name.to_string())
        .collect();
    let rate_limited: Vec<String> = denom
        .iter()
        .filter(|p| !src_ok(get(s, p.key)) && is_rate_limited_err(field(get(s, p.key), "err")))
        .map(|p| p.name.to_string())
        .collect();
    let skipped: Vec<String> = denom
        .iter()
        .filter(|p| cancelled_keys.contains(p.key))
        .map(|p| p.name.to_string())
        .collect();
    // int(ok/total*100): float division then truncation, as Python.
    let pct = if total != 0 {
        (ok_count as f64 / total as f64 * 100.0) as i64
    } else {
        0
    };
    let core = core_ok(s);
    let avail_threat: Vec<&&str> = threat_keys
        .iter()
        .filter(|k| denom.iter().any(|p| p.key == **k))
        .collect();
    let threat_ok = avail_threat.iter().filter(|k| src_ok(get(s, k))).count() as i64;
    Completeness {
        pct,
        ok: ok_count,
        total,
        failed,
        rate_limited,
        skipped,
        confidence: confidence(pct, core, 4, threat_ok, avail_threat.len() as i64),
        core_ok: core,
    }
}

/// run_passive scoring tail (L8262-L8320) as a pure function.
pub fn score_all_v4(
    s: &Value,
    avail: &[ProviderRef],
    cancelled_keys: &BTreeSet<&str>,
) -> ScoreReport {
    let (t_pts, mut t_ev) = score_threat(s);
    let fraud = score_fraud(s);
    let reputation = score_reputation(s);
    let platform = score_platform(s);
    let malicious_listed = ["feodo", "et_compromised", "spamhaus"]
        .iter()
        .any(|k| src_ok(get(s, k)) && strict_bool(field(get(s, k), "listed")) == Some(true));
    let combined = combined_score(
        t_pts as f64,
        fraud.0.as_f64(),
        reputation.0 as f64,
        platform.0 as f64,
        malicious_listed,
    );
    let base = py_round(
        t_pts as f64 * 0.4
            + fraud.0.as_f64() * 0.3
            + reputation.0 as f64 * 0.15
            + platform.0 as f64 * 0.15,
    );
    if combined != base {
        t_ev.push(format!("Combined floor/cap: {} -> {}", base, combined));
    }
    let comp = completeness(s, avail, cancelled_keys, true, THREAT_KEYS_V4);
    let strong = strong_signal(s);
    let verdict = verdict_label(combined, comp.core_ok, comp.pct, malicious_listed, strong);
    ScoreReport {
        threat: (t_pts, t_ev),
        fraud,
        reputation,
        platform,
        combined,
        malicious_listed,
        completeness: comp,
        verdict,
        strong_signal: strong,
    }
}

/// run_passive6 scoring tail (L9662-L9695): v6 calibration evidence lines,
/// malicious = spamhaus only, no greynoise suppression.
pub fn score_all_v6(
    s: &Value,
    avail: &[ProviderRef],
    cancelled_keys: &BTreeSet<&str>,
) -> ScoreReport {
    let (t_raw, mut t_ev) = score_threat(s);
    let fraud = score_fraud(s);
    let (r_raw, mut r_ev) = score_reputation(s);
    let platform = score_platform(s);
    if t_raw > 0 {
        t_ev.push("IPv6 calibration: threat x5/3 (ceiling 60->100)".to_string());
    }
    if r_raw > 0 {
        r_ev.push("IPv6 calibration: reputation x2 (ceiling 15->30)".to_string());
    }
    let (t_pts, r_pts) = calibrate_v6_dims(t_raw, r_raw);
    let malicious_listed = src_ok(get(s, "spamhaus"))
        && strict_bool(field(get(s, "spamhaus"), "listed")) == Some(true);
    let combined = combined_score(
        t_pts as f64,
        fraud.0.as_f64(),
        r_pts as f64,
        platform.0 as f64,
        malicious_listed,
    );
    let base = py_round(
        t_pts as f64 * 0.4
            + fraud.0.as_f64() * 0.3
            + r_pts as f64 * 0.15
            + platform.0 as f64 * 0.15,
    );
    if combined != base {
        t_ev.push(format!("Combined floor/cap: {} -> {}", base, combined));
    }
    let comp = completeness(s, avail, cancelled_keys, false, THREAT_KEYS_V6);
    let strong = strong_signal(s);
    let verdict = verdict_label(combined, comp.core_ok, comp.pct, malicious_listed, strong);
    ScoreReport {
        threat: (t_pts, t_ev),
        fraud,
        reputation: (r_pts, r_ev),
        platform,
        combined,
        malicious_listed,
        completeness: comp,
        verdict,
        strong_signal: strong,
    }
}
