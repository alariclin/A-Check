//! Geo localization (integration supplement to leg-i18n): country/region/city/
//! timezone tables extracted from baseline (geo_tables.rs, generated) +
//! _loc_country_name/_loc_region/_loc_city/_loc_tz/_loc_hub_name semantics.
//! Online Wikidata fallback (_resolve_geo_online/_wd_label) ported below:
//! same endpoint/trigger/timeout/budget; replay patches it out on the
//! Python side and the replay transport has no wikidata route, so the
//! offline diff stays honest (fetch fails => static/original).
use crate::geo_tables::*;
use acheck_i18n::Lang;
use std::collections::HashMap;
use std::sync::OnceLock;

fn table_get(tab: L10nTable, lang: Lang, key: &str) -> Option<&'static str> {
    tab.iter()
        .find(|(l, _)| *l == lang.code())
        .and_then(|(_, m)| m.iter().find(|(k, _)| *k == key).map(|(_, v)| *v))
}
/// any2en: localized/English name -> English key; ambiguous names dropped
/// (except " City" suffix pairs keep shorter), baseline _any2en.
fn any2en(tab: L10nTable) -> HashMap<String, String> {
    let mut m: HashMap<String, String> = HashMap::new();
    let mut owner: HashMap<String, Option<String>> = HashMap::new();
    for (_, per) in tab {
        for (en, name) in *per {
            m.insert(en.to_string(), en.to_string());
            match owner.get(*name) {
                None => {
                    owner.insert(name.to_string(), Some(en.to_string()));
                    m.insert(name.to_string(), en.to_string());
                }
                Some(Some(prev)) if prev != en => {
                    if *en == format!("{prev} City") || *prev == format!("{en} City") {
                        let keep = if prev.len() <= en.len() {
                            prev.clone()
                        } else {
                            en.to_string()
                        };
                        owner.insert(name.to_string(), Some(keep.clone()));
                        m.insert(name.to_string(), keep);
                    } else {
                        owner.insert(name.to_string(), None);
                        m.remove(*name);
                    }
                }
                _ => {}
            }
        }
    }
    m
}
fn region_any2en() -> &'static HashMap<String, String> {
    static M: OnceLock<HashMap<String, String>> = OnceLock::new();
    M.get_or_init(|| any2en(REGION_L10N))
}
fn city_any2en() -> &'static HashMap<String, String> {
    static M: OnceLock<HashMap<String, String>> = OnceLock::new();
    M.get_or_init(|| {
        let mut m = any2en(CITY_L10N);
        m.entry("مکزیکوسیتی".into())
            .or_insert_with(|| "Mexico City".into());
        m.entry("اکلاهماسیتی".into())
            .or_insert_with(|| "Oklahoma City".into());
        m
    })
}
/// _CC_LOCAL: localized country name (lower) -> ISO code, ambiguous dropped + aliases.
fn cc_local() -> &'static HashMap<String, String> {
    static M: OnceLock<HashMap<String, String>> = OnceLock::new();
    M.get_or_init(|| {
        let mut m: HashMap<String, String> = HashMap::new();
        let mut owner: HashMap<String, Option<String>> = HashMap::new();
        for (_, per) in COUNTRY_NAMES {
            for (code, name) in *per {
                let low = name.to_lowercase();
                match owner.get(&low) {
                    None => {
                        owner.insert(low.clone(), Some(code.to_string()));
                        m.insert(low, code.to_string());
                    }
                    Some(Some(prev)) if prev != code => {
                        owner.insert(low.clone(), None);
                        m.remove(&low);
                    }
                    _ => {}
                }
            }
        }
        for (alias, code) in [
            ("ایالات متحده", "US"),
            ("ایالات متحده آمریکا", "US"),
            ("格魯吉亞", "GE"),
            ("グルジア", "GE"),
            // NEW-03: provider localised full names (ipwho.is ja
            // returns アメリカ合衆国; COUNTRY_NAMES ja is アメリカ).
            ("アメリカ合衆国", "US"),
            ("グレートブリテン及び北アイルランド連合王国", "GB"),
            ("中華人民共和国", "CN"),
            ("大韓民国", "KR"),
            ("ロシア連邦", "RU"),
            ("美利坚合众国", "US"),
            ("大不列颠及北爱尔兰联合王国", "GB"),
            ("中华人民共和国", "CN"),
            ("大韩民国", "KR"),
            ("俄罗斯联邦", "RU"),
        ] {
            m.entry(alias.into()).or_insert_with(|| code.into());
        }
        m
    })
}
fn clean(s: &str) -> String {
    // H6: the old filter kept ANSI escapes (ESC is control, but
    // "[31m" residue stayed), bidi overrides and Cf format chars
    // in provider geo text that reaches the terminal and cache
    // keys. strip_cc removes whole escape sequences + bidi/Cf;
    // tab becomes space (word separation, single-line field).
    acheck_leg_scoring::value::strip_cc(&s.replace('\t', " "))
        .trim()
        .to_string()
}
/// _CC_EN is in scoring tables (name->code); reuse via tables module if exposed,
/// else fall back to cc_local + 2-letter shortcut. Scoring leg tables.rs holds
/// _CC_EN as CC_EN (checked at integration time).
fn cc_en_lookup(low: &str) -> Option<String> {
    acheck_leg_scoring::tables::CC_EN
        .iter()
        .find(|(k, _)| *k == low)
        .map(|(_, v)| v.to_string())
}
const CITY_CTX_ALIASES: &[(&str, &str)] = &[
    ("usa", "US"),
    ("us", "US"),
    ("u.s.", "US"),
    ("u.s.a.", "US"),
    ("america", "US"),
    ("uk", "GB"),
    ("united kingdom", "GB"),
    ("great britain", "GB"),
];

pub fn country_code_of(text: &str) -> Option<String> {
    let low = text.trim().to_lowercase();
    cc_en_lookup(&low)
        .or_else(|| {
            CITY_CTX_ALIASES
                .iter()
                .find(|(k, _)| *k == low)
                .map(|(_, v)| v.to_string())
        })
        .or_else(|| cc_local().get(&low).cloned())
        .or_else(|| {
            let t = text.trim();
            if t.len() == 2 && t.is_ascii() && t.chars().all(|c| c.is_ascii_alphabetic()) {
                Some(t.to_uppercase())
            } else {
                None
            }
        })
}
pub fn any2en_lookup(text: &str) -> Option<String> {
    let t = text.trim();
    region_any2en()
        .get(t)
        .cloned()
        .or_else(|| city_any2en().get(t).cloned())
}
pub fn loc_country_name(lang: Lang, text: &str) -> String {
    let text = clean(text);
    if lang == Lang::En || text.is_empty() {
        return text;
    }
    let t = text.trim();
    if lang == Lang::ZhTw {
        if let Some((_, zh)) = COUNTRY_NAMES.iter().find(|(l, _)| *l == "zh") {
            if let Some((code, _)) = zh.iter().find(|(_, n)| *n == t) {
                if let Some(v) = table_get(COUNTRY_NAMES, lang, code) {
                    return v.to_string();
                }
            }
        }
    }
    let low = t.to_lowercase();
    let mut code = cc_en_lookup(&low)
        .or_else(|| {
            CITY_CTX_ALIASES
                .iter()
                .find(|(k, _)| *k == low)
                .map(|(_, v)| v.to_string())
        })
        .or_else(|| cc_local().get(&low).cloned());
    if code.is_none() && t.len() == 2 && t.is_ascii() && t.chars().all(|c| c.is_ascii_alphabetic())
    {
        code = Some(t.to_uppercase());
    }
    if code.as_deref() == Some("UK") {
        code = Some("GB".into());
    }
    match code {
        Some(c) => table_get(COUNTRY_NAMES, lang, &c)
            .map(|s| s.to_string())
            .unwrap_or(text),
        None => text,
    }
}

/// Region: static table via any2en; Georgia/GE context guard (baseline C-01).
pub fn loc_region(lang: Lang, text: &str, ctx_country: Option<&str>) -> String {
    loc_region_ctx(lang, text, ctx_country, None)
}
fn loc_region_ctx(
    lang: Lang,
    text: &str,
    ctx_country: Option<&str>,
    full_ctx: Option<&str>,
) -> String {
    let text = clean(text);
    if lang == Lang::En || text.is_empty() {
        return text;
    }
    if text.eq_ignore_ascii_case("Georgia") {
        if let Some(ctx) = ctx_country {
            // Country context (not US state): ctx as code "GE",
            // English name, or localized name all resolve via
            // country_code_of; only then use the country name
            // instead of the US-state region translation.
            if country_code_of(ctx).as_deref() == Some("GE") {
                return loc_country_name(lang, "Georgia");
            }
        }
    }
    if let Some(v) = geo_extra_lookup(lang, "region", &text, ctx_country, full_ctx) {
        return v;
    }
    let key = if text.eq_ignore_ascii_case("Georgia") {
        "Georgia"
    } else {
        text.as_str()
    };
    match region_any2en().get(key) {
        Some(en) => table_get(REGION_L10N, lang, en)
            .map(|s| s.to_string())
            .unwrap_or(text),
        None => text,
    }
}
/// City: static table via any2en; Alexandria/Berlin context guards simplified:
/// if ctx country code is known and city is Alexandria(non-EG)/Berlin(non-DE)
/// return original (baseline B-06a-3/G-009).
pub fn loc_city(lang: Lang, text: &str, ctx_country: Option<&str>) -> String {
    loc_city_ctx(lang, text, ctx_country, None)
}
fn loc_city_ctx(
    lang: Lang,
    text: &str,
    ctx_country: Option<&str>,
    full_ctx: Option<&str>,
) -> String {
    let text = clean(text);
    if lang == Lang::En || text.is_empty() {
        return text;
    }
    // Country guard aligned with loc_region: ctx resolves through
    // country_code_of (CITY_CTX_ALIASES usa/uk/..., localized names,
    // case-insensitive codes); city name matched case-insensitively.
    let guarded = if text.eq_ignore_ascii_case("Alexandria") {
        Some("EG")
    } else if text.eq_ignore_ascii_case("Berlin") {
        Some("DE")
    } else {
        None
    };
    if let (Some(want), Some(ctx)) = (guarded, ctx_country) {
        if let Some(code) = country_code_of(ctx) {
            let code = if code == "UK" { "GB".to_string() } else { code };
            if code != want {
                return text;
            }
        }
    }
    if let Some(v) = geo_extra_lookup(lang, "city", &text, ctx_country, full_ctx) {
        return v;
    }
    let key = if text.eq_ignore_ascii_case("Alexandria") {
        "Alexandria"
    } else if text.eq_ignore_ascii_case("Berlin") {
        "Berlin"
    } else {
        text.as_str()
    };
    match city_any2en().get(key) {
        Some(en) => table_get(CITY_L10N, lang, en)
            .map(|s| s.to_string())
            .unwrap_or(text),
        None => text,
    }
}
pub fn loc_tz(lang: Lang, tz: &str) -> String {
    let tz = clean(tz);
    if lang == Lang::En || tz.is_empty() {
        return tz;
    }
    if tz == "UTC" {
        return UTC_NAMES
            .iter()
            .find(|(l, _)| *l == lang.code())
            .map(|(_, v)| v.to_string())
            .unwrap_or(tz);
    }
    let parts: Vec<&str> = tz.split('/').collect();
    let cont = table_get(TZ_CONT, lang, parts[0]);
    let city = table_get(TZ_CITY, lang, parts[parts.len() - 1]);
    match (cont, city) {
        (Some(c), Some(ci)) => format!("{c}/{ci}"),
        _ => tz,
    }
}
/// _loc_hub_name: "SG Singapore" -> code kept, city via CITY_L10N.
pub fn loc_hub_name(lang: Lang, name: &str) -> String {
    // H6: hub names come from provider/region strings; clean on
    // entry (every language, incl. the En passthrough) so ANSI /
    // bidi / Cf payloads cannot reach the report line.
    let name = clean(name);
    if lang == Lang::En || name.is_empty() {
        return name;
    }
    match name.split_once(' ') {
        Some((code, city)) => match table_get(CITY_L10N, lang, city) {
            Some(loc) => format!("{code} {loc}"),
            None => name,
        },
        None => name,
    }
}
/// _localize_profile_copy (static part): country/region/city localized in place copy.
pub fn localize_profile(lang: Lang, prof: &serde_json::Value) -> serde_json::Value {
    let mut out = prof.clone();
    // SUPP-11: clean() at entry so geo_extra cache keys here match
    // the keys localize_profile_online resolved under (control
    // chars / padding in provider text split the cache).
    let country = clean(prof.get("country").and_then(|v| v.as_str()).unwrap_or(""));
    let region = clean(prof.get("region").and_then(|v| v.as_str()).unwrap_or(""));
    let city = clean(prof.get("city").and_then(|v| v.as_str()).unwrap_or(""));
    // S09-01/05: cache lookup uses the same full context the
    // online job was keyed by ("city, region-en, country" /
    // "region, country"), so same-country other-region entries
    // cannot hit and region-only contexts can.
    let region_en = region_any2en()
        .get(region.trim())
        .cloned()
        .unwrap_or_else(|| region.clone());
    let join = |parts: &[&str]| {
        parts
            .iter()
            .map(|p| p.trim())
            .filter(|p| !p.is_empty())
            .collect::<Vec<_>>()
            .join(", ")
    };
    let city_ctx = join(&[&city, &region_en, &country]);
    let region_ctx = join(&[&region, &country]);
    if let Some(o) = out.as_object_mut() {
        // S09-04: only string values are localized; null (unknown)
        // and other types keep their JSON type.
        if matches!(o.get("country"), Some(serde_json::Value::String(_))) {
            o.insert("country".into(), loc_country_name(lang, &country).into());
        }
        if matches!(o.get("region"), Some(serde_json::Value::String(_))) {
            o.insert(
                "region".into(),
                loc_region_ctx(lang, &region, Some(&country), Some(&region_ctx)).into(),
            );
        }
        if matches!(o.get("city"), Some(serde_json::Value::String(_))) {
            o.insert(
                "city".into(),
                loc_city_ctx(lang, &city, Some(&country), Some(&city_ctx)).into(),
            );
        }
    }
    out
}

// ---------- Wikidata online fallback (baseline _wd_label/_resolve_geo_online) ----------
// Zero new egress: only https://www.wikidata.org/w/api.php wbsearchentities /
// wbgetentities, timeout 5s, retries=1 (single attempt), use_cache=False,
// per-lookup budget 20 calls, trigger: non-en lang, ASCII name len>=3, no
// digits, static table miss; todo capped 6, parallel 4 (here sequential
// per job list of <=2 from localize_profile; order preserved).
use std::collections::{BTreeSet, HashMap as StdHashMap};
use std::sync::Mutex;

#[derive(Default)]
struct GeoExtra {
    lang: Option<Lang>,
    city: StdHashMap<(String, String), String>,
    region: StdHashMap<(String, String), String>,
}
fn geo_extra() -> &'static Mutex<GeoExtra> {
    static M: OnceLock<Mutex<GeoExtra>> = OnceLock::new();
    M.get_or_init(|| Mutex::new(GeoExtra::default()))
}
const WD_ADMIN: &[&str] = &[
    "Q35657", "Q7275", "Q82794", "Q28575", "Q23058", "Q34876", "Q171308", "Q835714", "Q3348196",
    "Q6465", "Q86622", "Q1798622", "Q50337",
];
const WD_ADMIN_ROOT: &[&str] = &["Q10864048"];
const WD_PLACE: &[&str] = &[
    "Q515",
    "Q486972",
    "Q3957",
    "Q532",
    "Q15284",
    "Q1549591",
    "Q200250",
    "Q208511",
    "Q174844",
    "Q51929311",
    "Q1093829",
    "Q2264924",
    "Q15063611",
];
const WD_ALIASES: &[(&str, &str)] = &[
    ("us", "Q30"),
    ("usa", "Q30"),
    ("u.s.", "Q30"),
    ("u.s.a.", "Q30"),
    ("america", "Q30"),
    ("uk", "Q145"),
    ("great britain", "Q145"),
    ("britain", "Q145"),
    ("england", "Q21"),
    ("scotland", "Q22"),
    ("wales", "Q25"),
    ("northern ireland", "Q26"),
];
fn wd_langs(lang: Lang) -> &'static [&'static str] {
    match lang {
        Lang::Zh => &["zh-cn", "zh-hans", "zh"],
        Lang::ZhTw => &["zh-tw", "zh-hant", "zh"],
        Lang::Ja => &["ja"],
        Lang::Ru => &["ru"],
        Lang::Fa => &["fa"],
        Lang::En => &[],
    }
}
fn quote(s: &str) -> String {
    // urllib.parse.quote default safe='/'
    let mut out = String::new();
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'_' | b'.' | b'-' | b'~' | b'/' => {
                out.push(b as char)
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}
fn wd_claim_ids(ent: &serde_json::Value, prop: &str) -> Vec<String> {
    let mut out = Vec::new();
    let Some(stmts) = ent
        .get("claims")
        .and_then(|c| c.get(prop))
        .and_then(|v| v.as_array())
    else {
        return out;
    };
    for st in stmts {
        if st.get("rank").and_then(|v| v.as_str()) == Some("deprecated") {
            continue;
        }
        // Neon-C: P582 (end time) ended claims are stale for every
        // property (P31/P279/P131/P17), not just P31: an ended
        // located-in/country claim must not validate context.
        if st.get("qualifiers").and_then(|q| q.get("P582")).is_some() {
            continue;
        }
        if let Some(id) = st
            .pointer("/mainsnak/datavalue/value/id")
            .and_then(|v| v.as_str())
        {
            out.push(id.to_string());
        }
    }
    out
}
fn wd_pick_label(ent: &serde_json::Value, langs: &[&str]) -> Option<String> {
    let labels = ent.get("labels")?;
    for lg in langs {
        let Some(raw) = labels
            .get(lg)
            .and_then(|v| v.get("value"))
            .and_then(|v| v.as_str())
        else {
            continue;
        };
        let mut v = raw.trim().to_string();
        // strip trailing parenthetical annotation / known region/country name
        if let Some(open) = v.rfind(['(', '（']) {
            if v.ends_with(')') || v.ends_with('）') {
                let inner = v[open..]
                    .trim_matches(|c| c == '(' || c == '（' || c == ')' || c == '）')
                    .trim()
                    .to_lowercase();
                let ann = [
                    "city",
                    "town",
                    "village",
                    "municipality",
                    "settlement",
                    "commune",
                    "borough",
                    "district",
                    "county",
                    "locality",
                    "disambiguation",
                    "消歧",
                    "消歧义",
                ];
                if ann.contains(&inner.as_str())
                    || region_any2en().keys().any(|k| k.to_lowercase() == inner)
                    || cc_en_lookup(&inner).is_some()
                    || cc_local().contains_key(&inner)
                {
                    v = v[..open].trim().to_string();
                }
            }
        }
        let v = clean(&v);
        if !v.is_empty() {
            return Some(v);
        }
    }
    None
}
pub type WdFetch<'a> = &'a (dyn Fn(&str) -> Option<String> + Sync);
struct Wd<'a> {
    fetch: WdFetch<'a>,
    calls: usize,
    damaged: Vec<String>,
    deadline: Option<std::time::Instant>,
}
impl Wd<'_> {
    fn get(&mut self, url: &str) -> Option<String> {
        if self.calls >= 20
            || self
                .deadline
                .is_some_and(|d| std::time::Instant::now() >= d)
        {
            return None;
        }
        self.calls += 1;
        (self.fetch)(url)
    }
    fn search(&mut self, term: &str, name: &str) -> Option<Vec<String>> {
        let url = format!("https://www.wikidata.org/w/api.php?action=wbsearchentities&search={}&language=en&format=json&limit=5&type=item", quote(term));
        let raw = self.get(&url)?;
        let data: serde_json::Value = match serde_json::from_str(&raw) {
            Ok(v) => v,
            Err(_) => {
                self.damaged.push(term.to_string());
                return Some(Vec::new());
            }
        };
        let mut out = Vec::new();
        if let Some(items) = data.get("search").and_then(|v| v.as_array()) {
            for c in items {
                let label = c.get("label").and_then(|v| v.as_str()).unwrap_or("");
                let alias_hit = c
                    .get("aliases")
                    .and_then(|v| v.as_array())
                    .map(|a| {
                        a.iter().any(|al| {
                            let v = al
                                .as_str()
                                .or_else(|| al.get("value").and_then(|x| x.as_str()));
                            v.map(|v| v.to_lowercase() == name.to_lowercase())
                                .unwrap_or(false)
                        })
                    })
                    .unwrap_or(false);
                if label.to_lowercase() == name.to_lowercase()
                    || label.to_lowercase() == term.to_lowercase()
                    || alias_hit
                {
                    if let Some(id) = c.get("id").and_then(|v| v.as_str()) {
                        out.push(id.to_string());
                    }
                }
            }
        }
        Some(out)
    }
    fn resolve_qids(&mut self, term: &str) -> Vec<String> {
        let low = term.trim().to_lowercase();
        if low.is_empty() {
            return Vec::new();
        }
        if let Some((_, q)) = WD_ALIASES.iter().find(|(k, _)| *k == low) {
            return vec![q.to_string()];
        }
        let url = format!("https://www.wikidata.org/w/api.php?action=wbsearchentities&search={}&language=en&format=json&limit=5&type=item", quote(term.trim()));
        // DS2: query/parse failure is damaged, not "no match" —
        // wd_context_ok fails closed on it instead of letting a
        // country-only hit validate a wrong-region candidate.
        let Some(raw) = self.get(&url) else {
            self.damaged.push(term.trim().to_string());
            return Vec::new();
        };
        let Ok(data) = serde_json::from_str::<serde_json::Value>(&raw) else {
            self.damaged.push(term.trim().to_string());
            return Vec::new();
        };
        let mut out = Vec::new();
        if let Some(items) = data.get("search").and_then(|v| v.as_array()) {
            for c in items {
                let label = c.get("label").and_then(|v| v.as_str()).unwrap_or("");
                let alias_hit = c
                    .get("aliases")
                    .and_then(|v| v.as_array())
                    .map(|a| {
                        a.iter().any(|al| {
                            let v = al
                                .as_str()
                                .or_else(|| al.get("value").and_then(|x| x.as_str()));
                            v.map(|v| v.to_lowercase() == low).unwrap_or(false)
                        })
                    })
                    .unwrap_or(false);
                if label.to_lowercase() == low || alias_hit {
                    if let Some(id) = c.get("id").and_then(|v| v.as_str()) {
                        out.push(id.to_string());
                    }
                }
            }
        }
        out
    }
    fn entities(
        &mut self,
        ids: &[String],
        props: &str,
        langs: Option<&[&str]>,
    ) -> StdHashMap<String, serde_json::Value> {
        // Neon-C: wbgetentities caps ids at 50 per request; chunk
        // here so every caller (incl. the P131 frontier walk,
        // which can exceed 50) stays within the API limit instead
        // of silently getting an error/empty result.
        let mut out = StdHashMap::new();
        for chunk in ids.chunks(50) {
            let mut url = format!(
                "https://www.wikidata.org/w/api.php?action=wbgetentities&ids={}&props={}",
                chunk.join("|"),
                props
            );
            if let Some(l) = langs {
                url += &format!("&languages={}", l.join("|"));
            }
            url += "&format=json";
            let Some(raw) = self.get(&url) else {
                continue;
            };
            let Ok(data) = serde_json::from_str::<serde_json::Value>(&raw) else {
                continue;
            };
            if let Some(o) = data.get("entities").and_then(|v| v.as_object()) {
                out.extend(o.iter().map(|(k, v)| (k.clone(), v.clone())));
            }
        }
        out
    }
}
fn wd_label_deadline(
    lang: Lang,
    name: &str,
    kind: &str,
    context: &str,
    fetch: WdFetch,
    deadline: Option<std::time::Instant>,
) -> Option<String> {
    let langs = wd_langs(lang);
    if langs.is_empty() {
        return None;
    }
    let mut wd = Wd {
        fetch,
        calls: 0,
        damaged: Vec::new(),
        deadline,
    };
    let mut fallback = false;
    let mut fallback_damaged = false;
    let mut cands = wd.search(if context.is_empty() { name } else { context }, name)?;
    if cands.is_empty() && !context.is_empty() && context != name {
        fallback_damaged = !wd.damaged.is_empty();
        cands = wd.search(name, name)?;
        fallback = true;
    }
    if cands.is_empty() {
        return None;
    }
    let mut entities = wd.entities(&cands, "labels|claims", Some(langs));
    let want: &[&str] = if kind == "region" { WD_ADMIN } else { WD_PLACE };
    let roots: &[&str] = if kind == "region" { WD_ADMIN_ROOT } else { &[] };
    // eval closure as fn-like block (borrow rules): inline twice via macro-ish loop
    for round in 0..2 {
        let cur = if round == 0 {
            cands.clone()
        } else {
            if context.is_empty() || context == name || fallback {
                break;
            }
            let c2 = wd.search(name, name).unwrap_or_default();
            if c2.is_empty() {
                break;
            }
            let upd = wd.entities(&c2, "labels|claims", Some(langs));
            entities.extend(upd);
            c2
        };
        // context_ok + type check
        let mut p31_map: StdHashMap<String, Vec<String>> = StdHashMap::new();
        for id in &cur {
            let ent = entities.get(id).cloned().unwrap_or(serde_json::json!({}));
            let p31s = wd_claim_ids(&ent, "P31");
            p31_map.insert(id.clone(), p31s.clone());
            if p31s
                .iter()
                .any(|p| want.contains(&p.as_str()) || roots.contains(&p.as_str()))
                && wd_context_ok(&mut wd, &entities, id, name, context, fallback_damaged)
            {
                if let Some(v) = wd_pick_label(&ent, langs) {
                    return Some(v);
                }
            }
        }
        // P279 one hop, batches of 50
        let all_p31: BTreeSet<String> = p31_map.values().flatten().cloned().collect();
        let all_p31: Vec<String> = all_p31.into_iter().collect();
        let mut parents: StdHashMap<String, Vec<String>> = StdHashMap::new();
        for chunk in all_p31.chunks(50) {
            for (tid, tent) in wd.entities(chunk, "claims", None) {
                parents.insert(tid, wd_claim_ids(&tent, "P279"));
            }
        }
        for id in &cur {
            let ps: Vec<String> = p31_map
                .get(id)
                .cloned()
                .unwrap_or_default()
                .iter()
                .flat_map(|p| parents.get(p).cloned().unwrap_or_default())
                .collect();
            if ps
                .iter()
                .any(|p| want.contains(&p.as_str()) || roots.contains(&p.as_str()))
                && wd_context_ok(&mut wd, &entities, id, name, context, fallback_damaged)
            {
                let ent = entities.get(id).cloned().unwrap_or(serde_json::json!({}));
                if let Some(v) = wd_pick_label(&ent, langs) {
                    return Some(v);
                }
            }
        }
    }
    None
}
fn wd_context_ok(
    wd: &mut Wd,
    entities: &StdHashMap<String, serde_json::Value>,
    eid: &str,
    name: &str,
    context: &str,
    fallback_damaged: bool,
) -> bool {
    if context.is_empty() || context.trim().to_lowercase() == name.to_lowercase() {
        return true;
    }
    let ent = entities.get(eid).cloned().unwrap_or(serde_json::json!({}));
    let countries: BTreeSet<String> = wd_claim_ids(&ent, "P17").into_iter().collect();
    let mut placed: Vec<String> = wd_claim_ids(&ent, "P131");
    if !placed.is_empty() {
        let mut seen: BTreeSet<String> = placed.iter().cloned().collect();
        let mut frontier = placed.clone();
        for _ in 0..8 {
            if frontier.is_empty() {
                break;
            }
            let ents = wd.entities(&frontier, "claims", None);
            let mut nxt = Vec::new();
            for tent in ents.values() {
                for q in wd_claim_ids(tent, "P131") {
                    if seen.insert(q.clone()) {
                        nxt.push(q);
                    }
                }
            }
            placed.extend(nxt.clone());
            frontier = nxt;
        }
    }
    let placed_set: BTreeSet<String> = placed.into_iter().collect();
    if countries.is_empty() && placed_set.is_empty() {
        return false;
    }
    // Country names containing a comma ("Korea, Republic of")
    // must stay one token; naive comma splitting produced
    // unresolved fragments and failed context verification.
    const COMMA_COUNTRIES: &[&str] = &[
        "korea, republic of",
        "korea, north",
        "iran, islamic republic of",
        "moldova, republic of",
        "tanzania, united republic of",
        "venezuela, bolivarian republic of",
        "bolivia, plurinational state of",
        "micronesia, federated states of",
        "palestine, state of",
        "congo, democratic republic of the",
        "virgin islands, u.s.",
        "virgin islands, british",
        "saint helena, ascension and tristan da cunha",
        "bonaire, sint eustatius and saba",
    ];
    let raw_toks: Vec<&str> = context
        .split(',')
        .map(|t| t.trim())
        .filter(|t| !t.is_empty())
        .collect();
    let mut merged: Vec<String> = Vec::new();
    let mut i = 0;
    while i < raw_toks.len() {
        if i + 1 < raw_toks.len() {
            let joined = format!("{}, {}", raw_toks[i], raw_toks[i + 1]);
            if COMMA_COUNTRIES.contains(&joined.to_lowercase().as_str()) {
                merged.push(joined);
                i += 2;
                continue;
            }
        }
        merged.push(raw_toks[i].to_string());
        i += 1;
    }
    let toks: Vec<&str> = merged
        .iter()
        .map(|t| t.as_str())
        .filter(|t| t.to_lowercase() != name.to_lowercase())
        .collect();
    // S09-02: keep QIDs per context token. Merging region+country
    // into one set let a country hit mask a conflicting region
    // (Springfield@Missouri validated by United States alone).
    let damaged_before = wd.damaged.len();
    let mut token_qids: Vec<Vec<String>> = Vec::new();
    let mut unresolved = false;
    let mut unresolved_specific = false;
    for tok in toks {
        let qs = wd.resolve_qids(tok);
        if qs.is_empty() {
            unresolved = true;
            if !WD_ALIASES.iter().any(|(k, _)| *k == tok.to_lowercase()) {
                unresolved_specific = true;
            }
        }
        token_qids.push(qs);
    }
    if wd.damaged.len() > damaged_before {
        return false; // DS2: a context token could not be verified
    }
    if token_qids.iter().all(|qs| qs.is_empty()) {
        return false;
    }
    if unresolved && wd.calls >= 20 {
        return false;
    }
    wd_context_tokens_ok(
        &token_qids,
        &placed_set,
        &countries,
        fallback_damaged,
        unresolved_specific,
    )
}
/// Every resolved context token must be satisfied by the placed-in
/// chain or the country claim; one token's hit cannot cover
/// another token's conflict. Unresolved tokens are unverifiable
/// (ignored, except the damaged-fallback rule below).
fn wd_context_tokens_ok(
    token_qids: &[Vec<String>],
    placed_set: &BTreeSet<String>,
    countries: &BTreeSet<String>,
    fallback_damaged: bool,
    unresolved_specific: bool,
) -> bool {
    let resolved: Vec<&Vec<String>> = token_qids.iter().filter(|qs| !qs.is_empty()).collect();
    if resolved.is_empty() {
        return false;
    }
    if fallback_damaged && unresolved_specific {
        // Damaged fallback: require a non-country placed hit.
        return resolved.iter().any(|qs| {
            qs.iter()
                .filter(|q| !countries.contains(*q))
                .any(|q| placed_set.contains(q))
        });
    }
    resolved.iter().all(|qs| {
        qs.iter()
            .any(|q| placed_set.contains(q) || countries.contains(q))
    })
}
fn geo_extra_store(
    g: &mut GeoExtra,
    lang: Lang,
    kind: &str,
    name: String,
    ctx: String,
    v: String,
) -> bool {
    if g.lang != Some(lang) {
        return false;
    }
    // DS2: bounded process cache; at cap a new key resets the
    // map (labels re-resolve) instead of growing without limit
    // in long-lived menu/streaming sessions.
    const GEO_EXTRA_CAP: usize = 4096;
    let map = if kind == "city" {
        &mut g.city
    } else {
        &mut g.region
    };
    if map.len() >= GEO_EXTRA_CAP && !map.contains_key(&(name.clone(), ctx.clone())) {
        map.clear();
    }
    map.insert((name, ctx), v);
    true
}
/// Baseline _resolve_geo_online(jobs): jobs (kind,name,context).
pub fn resolve_geo_online(lang: Lang, jobs: &[(&str, &str, &str)], fetch: WdFetch) {
    if lang == Lang::En || jobs.is_empty() {
        return;
    }
    {
        let mut g = geo_extra().lock().unwrap_or_else(|e| e.into_inner());
        if g.lang != Some(lang) {
            g.lang = Some(lang);
            g.city.clear();
            g.region.clear();
        }
    }
    let mut todo: Vec<(String, String, String)> = Vec::new();
    let mut seen = BTreeSet::new();
    for (kind, name, ctx) in jobs {
        let name = name.trim();
        if name.len() < 3
            || name.chars().any(|c| c.is_ascii_digit())
            || name.to_lowercase() == "none"
            || !name.is_ascii()
        {
            continue;
        }
        {
            let g = geo_extra().lock().unwrap_or_else(|e| e.into_inner());
            // S09-03: a cache entry from another language must not
            // suppress resolving for this language.
            let map = if *kind == "city" { &g.city } else { &g.region };
            if g.lang == Some(lang) && map.contains_key(&(name.to_string(), ctx.to_string())) {
                continue;
            }
        }
        let table_hit = if *kind == "city" {
            city_any2en()
                .get(name)
                .and_then(|e| table_get(CITY_L10N, lang, e))
                .is_some()
        } else {
            region_any2en()
                .get(name)
                .and_then(|e| table_get(REGION_L10N, lang, e))
                .is_some()
        };
        if table_hit {
            continue;
        }
        if !seen.insert((kind.to_string(), name.to_string(), ctx.to_string())) {
            continue;
        }
        todo.push((kind.to_string(), name.to_string(), ctx.to_string()));
    }
    todo.truncate(6);
    // Parallel budget (baseline parallel=4): at most 4 jobs at once,
    // 20 calls per job (in Wd), and one total deadline for the batch
    // so 6 slow jobs cannot serialize into minutes. Late results are
    // dropped (static/original name kept), applied in todo order.
    let deadline = std::time::Instant::now() + WD_TOTAL_BUDGET;
    let results = wd_run_parallel(lang, &todo, fetch, deadline);
    for ((kind, name, ctx), v) in todo.into_iter().zip(results) {
        if let Some(v) = v {
            let mut g = geo_extra().lock().unwrap_or_else(|e| e.into_inner());
            // S09-03: a concurrent other-language batch may have
            // switched (and cleared) the cache while we resolved;
            // never write this language's labels into its cache.
            geo_extra_store(&mut g, lang, &kind, name, ctx, v);
        }
    }
}
pub(crate) const WD_TOTAL_BUDGET: std::time::Duration = std::time::Duration::from_secs(15);
pub(crate) const WD_PARALLEL: usize = 4;
fn wd_run_parallel(
    lang: Lang,
    todo: &[(String, String, String)],
    fetch: WdFetch,
    deadline: std::time::Instant,
) -> Vec<Option<String>> {
    let queue = std::sync::Arc::new(Mutex::new(
        todo.iter()
            .cloned()
            .enumerate()
            .collect::<std::collections::VecDeque<_>>(),
    ));
    let (tx, rx) = std::sync::mpsc::channel::<(usize, Option<String>)>();
    // Scoped workers; Wd::get refuses new calls past the deadline,
    // so a worker overshoots by at most one in-flight fetch (5s cap
    // in the real fetch leg).
    std::thread::scope(|scope| {
        for _ in 0..WD_PARALLEL.min(todo.len()) {
            let (queue, tx) = (queue.clone(), tx.clone());
            scope.spawn(move || loop {
                let item = queue.lock().unwrap_or_else(|e| e.into_inner()).pop_front();
                let Some((i, (kind, name, ctx))) = item else {
                    break;
                };
                let v = if std::time::Instant::now() >= deadline {
                    None
                } else {
                    wd_label_deadline(lang, &name, &kind, &ctx, fetch, Some(deadline))
                };
                let _ = tx.send((i, v));
            });
        }
        drop(tx);
        let mut out: Vec<Option<String>> = (0..todo.len()).map(|_| None).collect();
        let mut done = 0;
        while done < todo.len() {
            let Some(remain) = deadline.checked_duration_since(std::time::Instant::now()) else {
                break;
            };
            match rx.recv_timeout(remain) {
                Ok((i, v)) => {
                    out[i] = v;
                    done += 1;
                }
                Err(_) => break,
            }
        }
        out
    })
}
/// B-5: a cached online label is only valid for the context it was
/// resolved in. The old lookup ignored context and returned the
/// sole cached value for a name, so Springfield@Illinois could label
/// Springfield@Missouri. Cached contexts are "name, ..., country";
/// require the caller's country to be that trailing component
/// (case-insensitive), or a context-free entry (ctx == name).
/// No caller country => only context-free entries may hit.
/// S09-01/05: full-context callers require exact context match.
fn geo_extra_lookup(
    lang: Lang,
    kind: &str,
    name: &str,
    ctx_country: Option<&str>,
    full_ctx: Option<&str>,
) -> Option<String> {
    let g = geo_extra().lock().unwrap_or_else(|e| e.into_inner());
    if g.lang != Some(lang) {
        return None;
    }
    let map = if kind == "city" { &g.city } else { &g.region };
    let want = ctx_country.map(str::trim).filter(|c| !c.is_empty());
    let full = full_ctx.map(str::trim).filter(|c| !c.is_empty());
    // DS2 tiers: exact full-context > country-suffix >
    // context-free. A context-free entry must not shadow or
    // poison (ambiguity) a more specific match, and never hits
    // when the caller knows the full context. Country match is
    // a full suffix, so "Korea, Republic of" works (DS2).
    let mut tiers: [BTreeSet<&String>; 3] = Default::default();
    for ((n, ctx), v) in map.iter() {
        if n != name {
            continue;
        }
        if let Some(f) = full {
            if ctx.eq_ignore_ascii_case(f) {
                tiers[0].insert(v);
            }
            continue;
        }
        if ctx.eq_ignore_ascii_case(name) {
            tiers[2].insert(v);
        } else if want.is_some_and(|c| {
            // Suffix collision guard: the cached context must
            // actually start with this name ("name, ..., country"),
            // not merely end with the country.
            let ctx_l = ctx.to_lowercase();
            ctx_l.starts_with(&format!("{}, ", name.to_lowercase()))
                && ctx_l.ends_with(&format!(", {}", c.to_lowercase()))
        }) {
            tiers[1].insert(v);
        }
    }
    for tier in tiers {
        if tier.len() == 1 {
            return tier.into_iter().next().cloned();
        }
        if !tier.is_empty() {
            return None; // ambiguous at the best tier present
        }
    }
    None
}
/// _localize_profile_copy: online jobs (city ctx "city, region-en, country";
/// region ctx "region, country") then static/extra localization.
pub fn localize_profile_online(
    lang: Lang,
    prof: &serde_json::Value,
    fetch: WdFetch,
) -> serde_json::Value {
    // SUPP-11: clean() at entry (see localize_profile).
    let get = |k: &str| clean(prof.get(k).and_then(|v| v.as_str()).unwrap_or(""));
    let (city, region, country) = (get("city"), get("region"), get("country"));
    if !city.is_empty() || !region.is_empty() {
        let region_en = region_any2en()
            .get(region.trim())
            .cloned()
            .unwrap_or_else(|| region.clone());
        let join = |parts: &[&str]| {
            parts
                .iter()
                .map(|p| p.trim())
                .filter(|p| !p.is_empty())
                .collect::<Vec<_>>()
                .join(", ")
        };
        let city_ctx = join(&[&city, &region_en, &country]);
        let region_ctx = join(&[&region, &country]);
        let mut jobs: Vec<(&str, &str, &str)> = Vec::new();
        if !city.is_empty() {
            jobs.push(("city", &city, &city_ctx));
        }
        if !region.is_empty() {
            jobs.push(("region", &region, &region_ctx));
        }
        resolve_geo_online(lang, &jobs, fetch);
    }
    localize_profile(lang, prof)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn new03_localised_full_country_names_resolve() {
        assert_eq!(country_code_of("アメリカ合衆国").as_deref(), Some("US"));
        assert_eq!(country_code_of("中华人民共和国").as_deref(), Some("CN"));
        assert_eq!(loc_country_name(Lang::Zh, "アメリカ合衆国"), "美国");
    }
    #[test]
    fn georgia_region_country_context() {
        // US state context: region translation (佐治亚州)
        assert_eq!(loc_region(Lang::Zh, "Georgia", Some("US")), "佐治亚州");
        assert_eq!(loc_region(Lang::Zh, "Georgia", None), "佐治亚州");
        // Country context in code / name / localized forms: 格鲁吉亚
        assert_eq!(loc_region(Lang::Zh, "Georgia", Some("GE")), "格鲁吉亚");
        assert_eq!(loc_region(Lang::Zh, "Georgia", Some("Georgia")), "格鲁吉亚");
        assert_eq!(
            loc_region(Lang::Zh, "Georgia", Some("格鲁吉亚")),
            "格鲁吉亚"
        );
        // Case variants from providers must not flip country/state.
        assert_eq!(loc_region(Lang::Zh, "georgia", Some("GE")), "格鲁吉亚");
        assert_eq!(loc_region(Lang::Zh, "GEORGIA", Some("US")), "佐治亚州");
        assert_eq!(loc_region(Lang::Zh, "Georgia", Some("ge")), "格鲁吉亚");
        assert_eq!(loc_country_name(Lang::Zh, "georgia"), "格鲁吉亚");
    }

    #[test]
    fn wikidata_parallel_budget() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let cur = AtomicUsize::new(0);
        let peak = AtomicUsize::new(0);
        let fetch = |_url: &str| -> Option<String> {
            let n = cur.fetch_add(1, Ordering::SeqCst) + 1;
            peak.fetch_max(n, Ordering::SeqCst);
            std::thread::sleep(std::time::Duration::from_millis(200));
            cur.fetch_sub(1, Ordering::SeqCst);
            Some(r#"{"search":[]}"#.into())
        };
        let todo: Vec<_> = (0..4)
            .map(|i| ("city".into(), format!("Nowhere{i}"), String::new()))
            .collect();
        let t0 = std::time::Instant::now();
        let out = wd_run_parallel(
            Lang::Zh,
            &todo,
            &fetch,
            t0 + std::time::Duration::from_secs(5),
        );
        assert_eq!(out.len(), 4);
        assert!(peak.load(Ordering::SeqCst) >= 2, "not parallel");
        assert!(peak.load(Ordering::SeqCst) <= WD_PARALLEL);
        assert!(
            t0.elapsed() < std::time::Duration::from_millis(700),
            "4x200ms serial would be 800ms: {:?}",
            t0.elapsed()
        );
        // Expired budget: no fetch calls at all.
        let calls = AtomicUsize::new(0);
        let fetch2 = |_url: &str| -> Option<String> {
            calls.fetch_add(1, Ordering::SeqCst);
            Some(r#"{"search":[]}"#.into())
        };
        let out = wd_run_parallel(Lang::Zh, &todo, &fetch2, std::time::Instant::now());
        assert!(out.iter().all(|o| o.is_none()));
        assert_eq!(calls.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn neon4_loc_city_country_guard_aliases_case() {
        // Correct-country context translates.
        assert_eq!(loc_city(Lang::Zh, "Berlin", Some("DE")), "柏林");
        assert_eq!(loc_city(Lang::Zh, "Alexandria", Some("EG")), "亚历山大");
        assert_eq!(loc_city(Lang::Zh, "berlin", Some("de")), "柏林");
        // Alias contexts resolve like loc_region (CITY_CTX_ALIASES):
        // Alexandria in the USA / Berlin in the UK keep original.
        assert_eq!(loc_city(Lang::Zh, "Alexandria", Some("USA")), "Alexandria");
        assert_eq!(loc_city(Lang::Zh, "Alexandria", Some("us")), "Alexandria");
        assert_eq!(loc_city(Lang::Zh, "Berlin", Some("UK")), "Berlin");
        assert_eq!(
            loc_city(Lang::Zh, "Berlin", Some("United Kingdom")),
            "Berlin"
        );
        // City-name case variants still guarded.
        assert_eq!(loc_city(Lang::Zh, "ALEXANDRIA", Some("US")), "ALEXANDRIA");
        assert_eq!(loc_city(Lang::Zh, "berlin", Some("FR")), "berlin");
    }

    #[test]
    fn legb_geo_extra_lookup_requires_context() {
        // B-5: sole cached value must not label another country.
        {
            let mut g = geo_extra().lock().unwrap_or_else(|e| e.into_inner());
            g.lang = Some(Lang::Zh);
            g.city.insert(
                (
                    "Legbtown".to_string(),
                    "Legbtown, Illinois, United States".to_string(),
                ),
                "莱格镇".to_string(),
            );
        }
        assert_eq!(
            geo_extra_lookup(Lang::Zh, "city", "Legbtown", Some("United States"), None).as_deref(),
            Some("莱格镇")
        );
        assert_eq!(
            geo_extra_lookup(Lang::Zh, "city", "Legbtown", Some("united states"), None).as_deref(),
            Some("莱格镇")
        );
        assert_eq!(
            geo_extra_lookup(Lang::Zh, "city", "Legbtown", Some("Canada"), None),
            None
        );
        assert_eq!(
            geo_extra_lookup(Lang::Zh, "city", "Legbtown", None, None),
            None
        );
        assert_eq!(
            geo_extra_lookup(Lang::Zh, "city", "Legbtown", Some(""), None),
            None
        );
    }

    #[test]
    fn self_audit_geo_extra_survives_poison() {
        let _ = std::panic::catch_unwind(|| {
            let _g = geo_extra().lock().unwrap();
            panic!("poison geo_extra");
        });
        // Lookup must recover instead of panicking on every later call.
        let _ = geo_extra_lookup(Lang::Zh, "city", "Nowhereville", None, None);
    }

    #[test]
    fn s09_full_context_cache_and_null_preservation() {
        {
            let mut g = geo_extra().lock().unwrap_or_else(|e| e.into_inner());
            g.lang = Some(Lang::Zh);
            g.city.insert(
                (
                    "Springfield".to_string(),
                    "Springfield, Illinois, United States".to_string(),
                ),
                "斯普林菲尔德IL".to_string(),
            );
            g.city.insert(
                (
                    "Exampletown".to_string(),
                    "Exampletown, Illinois".to_string(),
                ),
                "示例镇".to_string(),
            );
        }
        // S09-01: same country, different region -> no hit.
        assert_eq!(
            geo_extra_lookup(
                Lang::Zh,
                "city",
                "Springfield",
                Some("United States"),
                Some("Springfield, Missouri, United States")
            ),
            None
        );
        assert_eq!(
            geo_extra_lookup(
                Lang::Zh,
                "city",
                "Springfield",
                Some("United States"),
                Some("springfield, illinois, united states")
            )
            .as_deref(),
            Some("斯普林菲尔德IL")
        );
        // S09-05: region-only context hits its own entry.
        assert_eq!(
            geo_extra_lookup(
                Lang::Zh,
                "city",
                "Exampletown",
                None,
                Some("Exampletown, Illinois")
            )
            .as_deref(),
            Some("示例镇")
        );
        // S09-04: null stays null in every language mode.
        let prof = serde_json::json!({"country": null, "region": null, "city": null});
        assert_eq!(localize_profile(Lang::Zh, &prof), prof);
        assert_eq!(localize_profile(Lang::En, &prof), prof);
    }

    #[test]
    fn ds2_lookup_tiers_and_country_suffix() {
        {
            let mut g = geo_extra().lock().unwrap_or_else(|e| e.into_inner());
            g.lang = Some(Lang::Zh);
            g.city
                .insert(("Ds2town".into(), "Ds2town".into()), "自由条目".into());
            g.city.insert(
                ("Ds2town".into(), "Ds2town, Missouri, United States".into()),
                "密苏里条目".into(),
            );
            g.city.insert(
                (
                    "Ds2seoul".into(),
                    "Ds2seoul, Seoul, Korea, Republic of".into(),
                ),
                "首尔条目".into(),
            );
        }
        // Exact full context wins over context-free (no ambiguity).
        assert_eq!(
            geo_extra_lookup(
                Lang::Zh,
                "city",
                "Ds2town",
                Some("United States"),
                Some("Ds2town, Missouri, United States")
            )
            .as_deref(),
            Some("密苏里条目")
        );
        // Full context with no exact entry: context-free must not hit.
        assert_eq!(
            geo_extra_lookup(
                Lang::Zh,
                "city",
                "Ds2town",
                Some("United States"),
                Some("Ds2town, Illinois, United States")
            ),
            None
        );
        // Country containing ", " matches as a full suffix.
        assert_eq!(
            geo_extra_lookup(
                Lang::Zh,
                "city",
                "Ds2seoul",
                Some("Korea, Republic of"),
                None
            )
            .as_deref(),
            Some("首尔条目")
        );
    }

    #[test]
    fn s09_03_store_rejects_other_language() {
        let mut g = GeoExtra {
            lang: Some(Lang::Ja),
            ..Default::default()
        };
        assert!(!geo_extra_store(
            &mut g,
            Lang::Zh,
            "city",
            "Xtown".into(),
            "Xtown, Y".into(),
            "译名".into()
        ));
        assert!(g.city.is_empty());
        assert!(geo_extra_store(
            &mut g,
            Lang::Ja,
            "city",
            "Xtown".into(),
            "Xtown, Y".into(),
            "訳名".into()
        ));
        assert_eq!(g.city.len(), 1);
    }

    #[test]
    fn s09_02_context_tokens_checked_independently() {
        let placed: BTreeSet<String> = ["Q1204".to_string(), "Q30".to_string()]
            .into_iter()
            .collect(); // Illinois chain incl. US
        let countries: BTreeSet<String> = ["Q30".to_string()].into_iter().collect();
        // Missouri + United States vs Illinois candidate: country
        // hit must not mask the region conflict.
        assert!(!wd_context_tokens_ok(
            &[vec!["Q508".into()], vec!["Q30".into()]],
            &placed,
            &countries,
            false,
            false
        ));
        // Illinois + United States: both satisfied.
        assert!(wd_context_tokens_ok(
            &[vec!["Q1204".into()], vec!["Q30".into()]],
            &placed,
            &countries,
            false,
            false
        ));
        // Country-only context via P17.
        assert!(wd_context_tokens_ok(
            &[vec!["Q30".into()]],
            &BTreeSet::new(),
            &countries,
            false,
            false
        ));
        // Ambiguous token: any candidate QID may satisfy it.
        assert!(wd_context_tokens_ok(
            &[vec!["Q508".into(), "Q1204".into()]],
            &placed,
            &countries,
            false,
            false
        ));
    }
}

#[cfg(test)]
mod neon_c_tests {
    use super::*;
    #[test]
    fn neon_c_p582_ended_claims_filtered_all_props() {
        let ent = serde_json::json!({"claims": {
            "P131": [
                {"mainsnak": {"datavalue": {"value": {"id": "Q1"}}},
                 "qualifiers": {"P582": [{"datavalue": {"value": {"time": "+2000-01-01T00:00:00Z"}}}]}},
                {"mainsnak": {"datavalue": {"value": {"id": "Q2"}}}}
            ],
            "P279": [
                {"mainsnak": {"datavalue": {"value": {"id": "Q3"}}},
                 "qualifiers": {"P582": [{"datavalue": {"value": {"time": "+2000-01-01T00:00:00Z"}}}]}}
            ]
        }});
        assert_eq!(wd_claim_ids(&ent, "P131"), vec!["Q2".to_string()]);
        assert!(wd_claim_ids(&ent, "P279").is_empty());
    }
    #[test]
    fn neon_c_entities_chunks_of_50() {
        // wbgetentities accepts at most 50 ids per request.
        let seen = std::sync::Mutex::new(Vec::new());
        let fetch = |url: &str| -> Option<String> {
            let ids = url
                .split("ids=")
                .nth(1)?
                .split('&')
                .next()?
                .split('|')
                .count();
            seen.lock().unwrap().push(ids);
            Some("{\"entities\":{}}".to_string())
        };
        let mut wd = Wd {
            fetch: &fetch,
            calls: 0,
            damaged: Vec::new(),
            deadline: None,
        };
        let ids: Vec<String> = (0..120).map(|i| format!("Q{i}")).collect();
        let _ = wd.entities(&ids, "claims", None);
        let seen = seen.lock().unwrap();
        assert!(seen.iter().all(|n| *n <= 50), "{seen:?}");
        assert_eq!(seen.iter().sum::<usize>(), 120);
    }
}

#[cfg(test)]
mod neon41710_a_tests {
    use super::*;
    #[test]
    fn h6_clean_strips_ansi_bidi_cf() {
        assert_eq!(clean("\u{1b}[31mParis\u{1b}[0m"), "Paris");
        assert_eq!(clean("Par\u{202e}is"), "Paris");
        assert_eq!(clean("Par\u{200b}is\u{feff}"), "Paris");
        assert_eq!(clean("  New\tYork  "), "New York");
        // loc_hub_name cleans even the En passthrough.
        assert_eq!(
            loc_hub_name(Lang::En, "\u{1b}[31mSG Singapore\u{202e}"),
            "SG Singapore"
        );
    }
}
