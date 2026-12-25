//! `_build_unified_profile` (acheck.py L6794-L6998), pure part.
//!
//! The offline-Geo fallback (only when `ip` is given and online fields are
//! empty) is injected via the [`GeoLookup`] trait so this leg stays I/O-free;
//! the GeoDB in `geo.rs` implements it. Passing `geo: None` reproduces the
//! Python `ip=None` path exactly (which is what `score_platform` uses).

use crate::tables::{geo_cc_ok, CC_EN};
use crate::value::{clean_coord, clean_str, field, parse_asn, py_str, source, truthy};
use serde_json::Value;
use std::collections::HashMap;
use std::sync::OnceLock;

pub trait GeoLookup {
    fn country(&self, ip: &str) -> Option<String>;
    fn asn(&self, ip: &str) -> Option<u32>;
    fn source_detail(&self) -> Option<String> {
        None
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct Profile {
    pub ok: bool,
    pub isp: String,
    pub org: String,
    pub asn: Option<u32>,
    pub country: String,
    pub country_code: String,
    pub region: String,
    pub city: String,
    pub city_votes: i64,
    pub city_total: i64,
    pub region_votes: i64,
    pub region_total: i64,
    pub latitude: Option<f64>,
    pub longitude: Option<f64>,
    pub timezone: String,
    pub geo_source: Option<String>,
    pub geo_source_detail: Option<String>,
}

type Src<'a> = Option<&'a serde_json::Map<String, Value>>;

fn ok_src<'a>(s: &'a Value, key: &str) -> Src<'a> {
    let src = source(s, key);
    if truthy(field(src, "ok")) {
        src
    } else {
        None
    }
}

fn cs(src: Src, key: &str) -> String {
    clean_str(field(src, key))
}

/// D-8: lazy — cs() runs only until the first non-empty value,
/// instead of clean_str-ing every candidate up front.
fn first_nonempty(pairs: &[(Src, &str)]) -> String {
    for (src, key) in pairs {
        let v = cs(*src, key);
        if !v.is_empty() {
            return v;
        }
    }
    String::new()
}

fn cc_en() -> &'static HashMap<&'static str, &'static str> {
    static MAP: OnceLock<HashMap<&'static str, &'static str>> = OnceLock::new();
    MAP.get_or_init(|| CC_EN.iter().copied().collect())
}

pub fn build_unified_profile(s: &Value, ip: Option<&str>, geo: Option<&dyn GeoLookup>) -> Profile {
    let wi = ok_src(s, "ipwhois");
    let ii = ok_src(s, "ipinfo");
    let pc = ok_src(s, "proxycheck");
    let db = ok_src(s, "dbip");
    let fp = ok_src(s, "freeipapi");
    let rs = ok_src(s, "ripestat");
    let wa = ok_src(s, "ipwhoisapp");
    let ai = ok_src(s, "ipapiis");
    let gu = ok_src(s, "ipguide");
    let gj = ok_src(s, "geojs");
    let il = ok_src(s, "iplocate");
    let iq = ok_src(s, "ipquery");
    let co = ok_src(s, "ipapico");
    let ti = ok_src(s, "twoip");
    let ox = ok_src(s, "otx");
    let ht = ok_src(s, "hackertarget");
    let ci = ok_src(s, "countryis");
    let rd = ok_src(s, "rdap");

    let isp = first_nonempty(&[
        (wi, "isp"),
        (pc, "provider"),
        (ii, "org"),
        (ai, "isp"),
        (il, "isp"),
        (iq, "isp"),
        (ti, "isp"),
        (ox, "isp"),
        (gu, "isp"),
        (gj, "isp"),
        (co, "isp"),
        (wa, "isp"),
    ]);
    let org = first_nonempty(&[
        (wi, "org"),
        (ii, "org"),
        (pc, "provider"),
        (ai, "org"),
        (gu, "org"),
        (gj, "org"),
        (il, "org"),
        (iq, "org"),
        (co, "org"),
        (rd, "org"),
        (rd, "netname"),
        (wa, "org"),
    ]);

    // _asn_raw: first truthy of the chain, then int(str.upper().replace("AS",""))
    let asn_chain = [
        field(wi, "asn"),
        field(rs, "asn"),
        field(ii, "asn"),
        field(pc, "asn"),
        field(fp, "asn"),
        field(wa, "asn"),
        field(ai, "asn"),
        field(gu, "asn"),
        field(gj, "asn"),
        field(il, "asn"),
        field(iq, "asn"),
        field(ti, "asn"),
        field(co, "asn"),
        field(ht, "asn"),
        field(ox, "asn"),
    ];
    // F-03: first *parseable* ASN wins; an illegal truthy head value
    // ("garbage", true, []) must not short-circuit valid later sources.
    let mut asn: Option<i64> = None;
    for v in asn_chain.into_iter().flatten() {
        if !truthy(Some(v)) {
            continue;
        }
        // Integral-float ASN (15169.0) is valid JSON-source shape;
        // py_str would render "15169.0" and fail the int parse.
        if v.is_number() {
            if let Some(n) = parse_asn(Some(v)).filter(|n| *n >= 1) {
                asn = Some(n as i64);
                break;
            }
            continue;
        }
        // "AS" is a prefix only: deleting it anywhere turned
        // garbage "123AS456" into AS123456.
        let upper = py_str(v).to_uppercase();
        let text = upper.trim();
        let text = text.strip_prefix("AS").unwrap_or(text).trim();
        if text.is_empty() {
            continue;
        }
        // Python int() accepts +/- and underscores between digits.
        // M-3: only a valid ASN (1..=u32::MAX) wins the chain; a
        // negative / over-range head value is skipped like garbage
        // instead of short-circuiting later sources and the offline
        // Geo fallback (asn_out None yet ok=true).
        if let Some(n) = parse_py_int(text).filter(|n| (1..=0xFFFF_FFFF).contains(n)) {
            asn = Some(n);
            break;
        }
    }

    // F-03 country majority vote: the old first-source-wins let one
    // poisoned ipwhois answer dictate same_country filtering, city/
    // coordinate votes and the native judgement. Sources vote by
    // normalized ISO code (country_code, else 2-letter country, else
    // CC_EN English name); ties break by chain priority. The display
    // name prefers a winning source whose name is canonical English
    // (in CC_EN), so a ?lang=-localized ipwhois name does not tear
    // the vote; country.is (code-only geo) votes last. RDAP registry
    // country is not geo evidence and never votes.
    let country_chain = [
        wi, db, fp, ii, pc, wa, ai, gu, gj, il, iq, co, ti, ht, ox, ci,
    ];
    let src_code = |src: Src| -> String {
        // Invalid codes (ZZ etc.) must not vote/filter: final
        // output clears them, derived fields must not survive.
        // Validate the ORIGINAL chars before uppercasing: "fi"
        // ligature U+FB01 uppercases to "FI" and must not vote.
        let raw_cc = cs(src, "country_code");
        let raw_cc = raw_cc.trim();
        if raw_cc.len() == 2 && raw_cc.is_ascii() && raw_cc.chars().all(|c| c.is_alphabetic()) {
            let cc = raw_cc.to_uppercase();
            if crate::tables::geo_cc_ok(&cc) {
                return cc;
            }
        }
        let name = cs(src, "country");
        let n = name.trim();
        if n.len() == 2 && n.is_ascii() && n.chars().all(|c| c.is_alphabetic()) {
            let up = n.to_uppercase();
            if crate::tables::geo_cc_ok(&up) {
                return up;
            }
        }
        cc_en()
            .get(n.to_lowercase().as_str())
            .map(|c| c.to_string())
            .unwrap_or_default()
    };
    let mut country = String::new();
    let mut country_src: Src = None;
    // The voted code itself: display-name source may carry an
    // invalid/conflicting country_code field (vote derived from
    // its canonical name), so win.0 is authoritative for output.
    let mut voted_code = String::new();
    {
        // groups: code -> (count, first_idx)
        let mut groups: Vec<(String, i64, usize)> = Vec::new();
        for (idx, src) in country_chain.iter().enumerate() {
            let code = src_code(*src);
            if code.is_empty() {
                continue;
            }
            if let Some(g) = groups.iter_mut().find(|g| g.0 == code) {
                g.1 += 1;
            } else {
                groups.push((code, 1, idx));
            }
        }
        if let Some(win) = groups
            .into_iter()
            .max_by(|a, b| (a.1, std::cmp::Reverse(a.2)).cmp(&(b.1, std::cmp::Reverse(b.2))))
        {
            let winners: Vec<Src> = country_chain
                .iter()
                .copied()
                .filter(|src| src_code(*src) == win.0)
                .collect();
            // Prefer canonical-English name, then any non-code name,
            // then the highest-priority winner (code-only).
            // Display name must agree with the winning code: a
            // source voting US via country_code but naming Canada
            // must not display Canada (same_country would then
            // admit both countries' cities/coords).
            let name_agrees = |src: Src| {
                let n = cs(src, "country");
                let n = n.trim().to_lowercase();
                match cc_en().get(n.as_str()) {
                    Some(code) => *code == win.0,
                    None => true, // localized/unknown name: no conflict
                }
            };
            country_src = winners
                .iter()
                .copied()
                .find(|src| {
                    cc_en().get(cs(*src, "country").trim().to_lowercase().as_str())
                        == Some(&win.0.as_str())
                })
                .or_else(|| {
                    winners.iter().copied().find(|src| {
                        let n = cs(*src, "country");
                        !n.is_empty() && n.trim().len() != 2 && name_agrees(*src)
                    })
                })
                .or_else(|| winners.first().copied())
                .flatten();
            voted_code = win.0.clone();
            if let Some(src) = country_src {
                country = cs(Some(src), "country");
                if country.is_empty() {
                    country = win.0.clone();
                }
            }
        }
    }
    if country.is_empty() {
        // No code derivable anywhere (unknown/localized names only):
        // fall back to first non-empty name in chain order.
        for src in country_chain {
            let c = cs(src, "country");
            if !c.is_empty() {
                country = c;
                country_src = src;
                break;
            }
        }
    }
    // Every country_code path goes through the same ISO gate as
    // src_code: an invalid code (ZZ, ligature FI) never survives
    // into the output via a fallback.
    let valid_cc = |v: &str| -> String {
        let t = v.trim();
        if t.len() == 2 && t.is_ascii() && t.chars().all(|c| c.is_alphabetic()) {
            let up = t.to_uppercase();
            if geo_cc_ok(&up) {
                return up;
            }
        }
        String::new()
    };
    let mut country_code = match country_src {
        Some(src) => valid_cc(&clean_str(field(Some(src), "country_code"))),
        None => String::new(),
    };
    if !voted_code.is_empty() {
        country_code = voted_code;
    }
    let ct = country.trim();
    if country_code.is_empty() {
        country_code = valid_cc(ct);
    }
    if country_code.is_empty() && !country.is_empty() {
        if let Some(code) = cc_en().get(country.trim().to_lowercase().as_str()) {
            country_code = code.to_string();
        }
    }
    if country_code.is_empty() && !country.is_empty() {
        let cn = country.trim().to_lowercase();
        for cand in [wi, db, fp, wa, gj, il, iq, co, ti] {
            if let Some(Value::String(name)) = field(cand, "country") {
                if name.trim().to_lowercase() == cn {
                    let code = valid_cc(&cs(cand, "country_code"));
                    if !code.is_empty() {
                        country_code = code;
                        break;
                    }
                }
            }
        }
    }
    // N-10: country.is joins code determination even when a
    // country name exists but no source supplied its code —
    // accepted only when it agrees with the selected name (or
    // there is no name), never overriding a conflicting name.
    if country_code.is_empty() {
        let ci_code = valid_cc(&cs(ci, "country_code"));
        if !ci_code.is_empty()
            && (country.is_empty()
                || cc_en().get(country.trim().to_lowercase().as_str()) == Some(&ci_code.as_str())
                || country.trim().eq_ignore_ascii_case(&ci_code))
        {
            country_code = ci_code;
        }
    }
    if country_code.is_empty() && country.is_empty() {
        country_code = valid_cc(&first_nonempty(&[
            (wi, "country_code"),
            (wa, "country_code"),
            (gj, "country_code"),
            (il, "country_code"),
            (iq, "country_code"),
            (co, "country_code"),
            (ti, "country_code"),
            (ai, "country_code"),
            (ci, "country_code"),
            // RDAP registry country deliberately absent: it is
            // registration data, not geo evidence (see vote note).
        ]));
    }

    // CONF-7.1 same-country filtering for region/city/coords/timezone.
    let sel_name = country.trim().to_lowercase();
    let sel_code = {
        let cc = country_code.trim().to_lowercase();
        if !cc.is_empty() {
            cc
        } else if let Some(code) = cc_en().get(sel_name.as_str()) {
            code.to_lowercase()
        } else if sel_name.len() == 2 {
            sel_name.clone()
        } else {
            String::new()
        }
    };
    let same_country = |src: Src| -> bool {
        if sel_name.is_empty() && sel_code.is_empty() {
            return true;
        }
        let sc = match field(src, "country") {
            Some(Value::String(v)) => v.trim().to_lowercase(),
            _ => String::new(),
        };
        let scc = match field(src, "country_code") {
            Some(Value::String(v)) => v.trim().to_lowercase(),
            _ => String::new(),
        };
        if sel_name.is_empty() {
            if !scc.is_empty() && scc != sel_code {
                return false;
            }
            if !sc.is_empty() && sc.len() == 2 && sc != sel_code {
                return false;
            }
            if !sc.is_empty() {
                if let Some(code) = cc_en().get(sc.as_str()) {
                    if code.to_lowercase() != sel_code {
                        return false;
                    }
                }
            }
            return true;
        }
        // Conflicting evidence inside one source (name maps to
        // Canada, code says US) is not same-country either way:
        // the OR below would admit both countries' cities.
        if !sel_code.is_empty() {
            if let Some(code) = cc_en().get(sc.as_str()) {
                if code.to_lowercase() != sel_code {
                    return false;
                }
            }
            let scc_up = scc.to_uppercase();
            if geo_cc_ok(&scc_up) && scc != sel_code {
                return false;
            }
            if sc.len() == 2 && geo_cc_ok(&sc.to_uppercase()) && sc != sel_code {
                return false;
            }
        }
        // No country evidence at all = unknown, not foreign
        // (absence != mismatch, cf. resp_ip_ok): the source's
        // city/coords/tz still vote.
        if sc.is_empty() && scc.is_empty() {
            return true;
        }
        if !sc.is_empty() && sc == sel_name {
            return true;
        }
        if !scc.is_empty() && !sel_code.is_empty() && scc == sel_code {
            return true;
        }
        if !sc.is_empty() && sc.len() == 2 && !sel_code.is_empty() && sc == sel_code {
            return true;
        }
        if !sc.is_empty() && !sel_code.is_empty() {
            if let Some(code) = cc_en().get(sc.as_str()) {
                if code.to_lowercase() == sel_code {
                    return true;
                }
            }
        }
        false
    };
    // D-8: pairs carry (src, key); cs() runs only for sources
    // actually examined (same-country, in order).
    let first_consistent = |pairs: &[(Src, &str)]| -> String {
        for (src, key) in pairs {
            if same_country(*src) {
                let v = cs(*src, key);
                if !v.is_empty() {
                    return v;
                }
            }
        }
        String::new()
    };

    // Location majority vote (2026-12-14 sample fix, mirrors Python
    // _vote): same-country sources vote; ties break by the original
    // priority chain; vote key lowercases, collapses whitespace and
    // strips a trailing parenthetical ("Berkeley (North Berkeley)").
    let vote_key = |v: &str| -> String {
        let mut k = v
            .trim()
            .to_lowercase()
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ");
        if k.ends_with(')') {
            if let Some(i) = k.rfind(" (") {
                k = k[..i].trim().to_string();
            }
        }
        k
    };
    let vote = |pairs: &[(Src, &str)]| -> (String, i64, i64) {
        // groups: key -> (count, first_idx, value)
        let mut groups: Vec<(String, i64, usize, String)> = Vec::new();
        let mut total = 0i64;
        for (idx, (src, key)) in pairs.iter().enumerate() {
            if !same_country(*src) {
                continue;
            }
            let v = cs(*src, key);
            if v.is_empty() {
                continue;
            }
            total += 1;
            let k = vote_key(&v);
            if let Some(g) = groups.iter_mut().find(|g| g.0 == k) {
                g.1 += 1;
            } else {
                groups.push((k, 1, idx, v));
            }
        }
        // F-03: on a count tie prefer the ASCII (unlocalized) value --
        // ipwhois ?lang= city/region must not win a 1-1 tie over the
        // English form other sources use; then chain priority.
        match groups.into_iter().max_by(|a, b| {
            (a.1, a.3.is_ascii(), std::cmp::Reverse(a.2)).cmp(&(
                b.1,
                b.3.is_ascii(),
                std::cmp::Reverse(b.2),
            ))
        }) {
            Some(g) => (g.3, g.1, total),
            None => (String::new(), 0, 0),
        }
    };

    let (region, region_votes, region_total) = vote(&[
        (wi, "region"),
        (ii, "region"),
        (db, "state"),
        (wa, "region"),
        (ai, "region"),
        (il, "region"),
        (iq, "region"),
        (co, "region"),
        (ti, "region"),
        (ht, "region"),
        (gj, "region"),
    ]);
    let (city, city_votes, city_total) = vote(&[
        (wi, "city"),
        (ii, "city"),
        (db, "city"),
        (pc, "city"),
        (fp, "city"),
        (wa, "city"),
        (ai, "city"),
        (gu, "city"),
        (gj, "city"),
        (il, "city"),
        (iq, "city"),
        (co, "city"),
        (ti, "city"),
        (ht, "city"),
        (ox, "city"),
    ]);
    // Coordinate vote (F-03): seed-anchored 1-degree clustering --
    // whole-degree buckets split same-city points straddling a .5
    // boundary (37.49 vs 37.51). A point joins the first cluster
    // whose seed (highest-priority member) is within 1 degree on
    // both axes; the winning cluster yields its seed's exact coords.
    let (mut latitude, mut longitude) = (None, None);
    {
        // cells: (seed_lat, seed_lon, count, first_idx)
        let mut cells: Vec<(f64, f64, i64, usize)> = Vec::new();
        for (idx, src) in [wi, wa, ai, gu, gj, il, iq, co, ti, ht]
            .into_iter()
            .enumerate()
        {
            let la = clean_coord(field(src, "latitude"), -90.0, 90.0);
            let lo = clean_coord(field(src, "longitude"), -180.0, 180.0);
            if let (Some(la), Some(lo)) = (la, lo) {
                if !same_country(src) {
                    continue;
                }
                if let Some(g) = cells.iter_mut().find(|g| {
                    (la - g.0).abs() <= 1.0
                        && ((lo - g.1 + 540.0).rem_euclid(360.0) - 180.0).abs() <= 1.0
                }) {
                    g.2 += 1;
                } else {
                    cells.push((la, lo, 1, idx));
                }
            }
        }
        if let Some(g) = cells
            .into_iter()
            .max_by(|a, b| (a.2, std::cmp::Reverse(a.3)).cmp(&(b.2, std::cmp::Reverse(b.3))))
        {
            latitude = Some(g.0);
            longitude = Some(g.1);
        }
    }
    let timezone = first_consistent(&[
        (wi, "timezone"),
        (wa, "timezone"),
        (ai, "timezone"),
        (gu, "timezone"),
        (gj, "timezone"),
        (il, "timezone"),
        (iq, "timezone"),
        (co, "timezone"),
        (ti, "timezone"),
    ]);

    // M-3: country_code output is uniformly uppercase ISO.
    country_code = country_code.trim().to_uppercase();
    // Offline Geo fallback: fill empties only, never overwrite online.
    if !country_code.is_empty() && !geo_cc_ok(&country_code) {
        country_code = String::new();
    }
    let mut geo_source = None;
    let mut geo_source_detail = None;
    if let (Some(ip), Some(geo)) = (ip, geo) {
        if country.is_empty() || country_code.is_empty() || asn.is_none() {
            if country.is_empty() {
                if let Some(occ) = geo.country(ip) {
                    if country_code.is_empty() || country_code.to_uppercase() == occ {
                        country = occ.clone();
                        if country_code.is_empty() {
                            country_code = occ;
                        }
                        geo_source = Some("offline-geo".to_string());
                    }
                }
            } else if country_code.is_empty() {
                if let Some(occ) = geo.country(ip) {
                    if cc_en().get(country.trim().to_lowercase().as_str()) == Some(&occ.as_str()) {
                        country_code = occ;
                        geo_source = Some("offline-geo".to_string());
                    }
                }
            }
            if asn.is_none() {
                if let Some(oasn) = geo.asn(ip).filter(|n| *n != 0) {
                    asn = Some(oasn as i64);
                    geo_source = Some("offline-geo".to_string());
                }
            }
            if geo_source.is_some() {
                geo_source_detail = geo.source_detail();
            }
        }
    }

    let asn_out = asn.and_then(|n| parse_asn(Some(&Value::from(n))));
    Profile {
        // Python ok uses the pre-_parse_asn asn (truthy int), not asn_out.
        ok: !(isp.is_empty()
            && org.is_empty()
            && country.is_empty()
            && asn.is_none()
            && country_code.is_empty()),
        isp,
        org,
        asn: asn_out,
        country,
        country_code,
        region,
        city,
        city_votes,
        city_total,
        region_votes,
        region_total,
        latitude,
        longitude,
        timezone,
        geo_source,
        geo_source_detail,
    }
}

fn parse_py_int(text: &str) -> Option<i64> {
    // Python int(str): sign, digits, single underscores between digits.
    let (sign, digits) = match text.strip_prefix('-') {
        Some(rest) => (-1i64, rest),
        None => (1i64, text.strip_prefix('+').unwrap_or(text)),
    };
    if digits.is_empty()
        || digits.starts_with('_')
        || digits.ends_with('_')
        || digits.contains("__")
        || !digits.chars().all(|c| c.is_ascii_digit() || c == '_')
    {
        return None;
    }
    digits
        .replace('_', "")
        .parse::<i64>()
        .ok()
        .map(|n| n * sign)
}
