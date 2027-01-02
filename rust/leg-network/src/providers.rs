//! Passive providers: 35 registered, 34 enabled (ipapi disabled, zero egress
//! because its free endpoint is HTTP-only). 25 per-IP APIs disclose target IP;
//! 6 threat lists download whole and match locally (target IP never sent);
//! PTR/FCrDNS goes through DNS. URLs verbatim from baseline/egress contract.
use crate::transport::{HttpClient, HttpRequest, Transport, is_http_status, q_ip, ua_tool};
use serde_json::{Map, Value, json};
use std::net::IpAddr;
use std::time::{Duration, Instant};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kind {
    PerIpJson,
    PerIpText,
    ThreatList,
    Ptr,
    Disabled,
}

#[derive(Clone, Copy, Debug)]
pub struct ProviderDef {
    pub key: &'static str,
    pub name: &'static str,
    pub enabled: bool,
    pub kind: Kind,
    /// URL templates with {ip} / {v} (4|6) placeholders; empty for
    /// PTR/disabled. Registry metadata + threat-list fetch source
    /// (D-3): check_one branches own their request shape (extra
    /// params, language, second hops, per-branch cache choice), so
    /// this table is NOT a second copy of the fetch logic and the
    /// old unread `use_cache` field was deleted. A branch URL and
    /// its registry template must still name the same host.
    pub urls: &'static [&'static str],
}
const fn p(
    key: &'static str,
    name: &'static str,
    kind: Kind,
    urls: &'static [&'static str],
) -> ProviderDef {
    ProviderDef {
        key,
        name,
        enabled: true,
        kind,
        urls,
    }
}
pub const PROVIDERS: &[ProviderDef] = &[
    p(
        "scamalytics",
        "Scamalytics",
        Kind::PerIpText,
        &["https://scamalytics.com/ip/{ip}"],
    ),
    p(
        "stopforumspam",
        "StopForumSpam",
        Kind::PerIpJson,
        &["https://api.stopforumspam.org/api?ip={ip}&json"],
    ),
    p(
        "urlscan",
        "urlscan.io",
        Kind::PerIpJson,
        &["https://urlscan.io/api/v1/search/?q={urlscan_q}&size=10"],
    ),
    p(
        "ripestat",
        "RIPEstat",
        Kind::PerIpJson,
        &[
            "https://stat.ripe.net/data/prefix-overview/data.json?resource={ip}",
            "https://stat.ripe.net/data/routing-history/data.json?resource={ip}",
        ],
    ),
    p("ptr", "PTR/FCrDNS", Kind::Ptr, &[]),
    p(
        "ipwhois",
        "ipwho.is",
        Kind::PerIpJson,
        &["https://ipwho.is/{ip}"],
    ),
    p(
        "ipinfo",
        "ipinfo.io",
        Kind::PerIpJson,
        &["https://ipinfo.io/{ip}/json"],
    ),
    p(
        "sansisc",
        "SANS ISC",
        Kind::PerIpJson,
        &["https://isc.sans.edu/api/ip/{ip}?json"],
    ),
    ProviderDef {
        key: "greynoise",
        name: "GreyNoise",
        enabled: true,
        kind: Kind::PerIpJson,
        urls: &["https://api.greynoise.io/v3/community/{ip}"],
    },
    ProviderDef {
        key: "ipapi",
        name: "ip-api.com",
        enabled: false,
        kind: Kind::Disabled,
        urls: &[],
    },
    p(
        "proxycheck",
        "proxycheck.io",
        Kind::PerIpJson,
        &["https://proxycheck.io/v3/{ip}"],
    ),
    p(
        "dbip",
        "DB-IP",
        Kind::PerIpJson,
        &["https://api.db-ip.com/v2/free/{ip}"],
    ),
    p(
        "freeipapi",
        "freeipapi",
        Kind::PerIpJson,
        // Only the free host exists; freeipapi.com/api/v1/ 404s
        // (2026-12-24 probe) and masked the primary error.
        &["https://free.freeipapi.com/api/v1/json/{ip}"],
    ),
    p(
        "shodan_idb",
        "Shodan InternetDB",
        Kind::PerIpJson,
        &["https://internetdb.shodan.io/{ip}"],
    ),
    p(
        "feodo",
        "Feodo Tracker (abuse.ch)",
        Kind::ThreatList,
        &["https://feodotracker.abuse.ch/downloads/ipblocklist.json"],
    ),
    p(
        "et_compromised",
        "EmergingThreats",
        Kind::ThreatList,
        &["https://rules.emergingthreats.net/blockrules/compromised-ips.txt"],
    ),
    p(
        "tor_exit",
        "Tor Exit Nodes",
        Kind::ThreatList,
        &["https://check.torproject.org/torbulkexitlist"],
    ),
    p(
        "ipwhoisapp",
        "ipwhois.app",
        Kind::PerIpJson,
        &["https://ipwhois.app/json/{ip}"],
    ),
    p(
        "ipapiis",
        "ipapi.is",
        Kind::PerIpJson,
        &["https://api.ipapi.is/?ip={ip}"],
    ),
    p(
        "ipguide",
        "ip.guide",
        Kind::PerIpJson,
        &["https://ip.guide/{ip}"],
    ),
    p(
        "geojs",
        "GeoJS",
        Kind::PerIpJson,
        &["https://get.geojs.io/v1/ip/geo/{ip}.json"],
    ),
    p(
        "spamhaus",
        "Spamhaus DROP",
        Kind::ThreatList,
        &[
            "https://www.spamhaus.org/drop/drop.txt",
            "https://www.spamhaus.org/drop/dropv6.txt",
        ],
    ),
    p(
        "iplocate",
        "iplocate.io",
        Kind::PerIpJson,
        &["https://iplocate.io/api/lookup/{ip}"],
    ),
    p(
        "ipquery",
        "ipquery.io",
        Kind::PerIpJson,
        &["https://api.ipquery.io/{ip}"],
    ),
    // Blackbox v3beta: 13/14 exact on 2026-12-14 samples but beta
    // (GA turns paid, fields may drift) -> 0.5-weight assessment
    // vote only, silent abstain on failure/drift.
    p(
        "blackbox",
        "Blackbox (beta)",
        Kind::PerIpJson,
        &["https://blackbox.ipinfo.app/api/v3beta/{ip}"],
    ),
    p(
        "ipapico",
        "ipapi.co",
        Kind::PerIpJson,
        &["https://ipapi.co/{ip}/json/"],
    ),
    p(
        "twoip",
        "2ip.io",
        Kind::PerIpJson,
        &["https://api.2ip.io/{ip}"],
    ),
    p(
        "otx",
        "AlienVault OTX",
        Kind::PerIpJson,
        &["https://otx.alienvault.com/api/v1/indicators/IPv{v}/{ip}/general"],
    ),
    p(
        "blocklistde",
        "blocklist.de",
        Kind::PerIpText,
        &["https://api.blocklist.de/api.php?ip={ip}"],
    ),
    p(
        "rdap",
        "RDAP (RIR)",
        Kind::PerIpJson,
        // All five RIRs, matching rdap() below (the def listed
        // only ARIN/RIPE, so source listings under-reported).
        &[
            "https://rdap.arin.net/registry/ip/{ip}",
            "https://rdap.db.ripe.net/ip/{ip}",
            "https://rdap.apnic.net/ip/{ip}",
            "https://rdap.lacnic.net/rdap/ip/{ip}",
            "https://rdap.afrinic.net/rdap/ip/{ip}",
        ],
    ),
    p(
        "ipsum",
        "IPsum",
        Kind::ThreatList,
        &["https://raw.githubusercontent.com/stamparm/ipsum/master/ipsum.txt"],
    ),
    p(
        "x4bvpn",
        "X4BNet VPN Ranges",
        Kind::ThreatList,
        &["https://raw.githubusercontent.com/X4BNet/lists_vpn/main/output/vpn/ipv{v}.txt"],
    ),
    // 2026-12-14 adoption: datacenter ranges, same source/format;
    // hit = strong signal, miss = abstain (high precision, low recall).
    p(
        "x4bdc",
        "X4BNet Datacenter Ranges",
        Kind::ThreatList,
        &["https://raw.githubusercontent.com/X4BNet/lists_vpn/main/output/datacenter/ipv{v}.txt"],
    ),
    p(
        "hackertarget",
        "HackerTarget",
        Kind::PerIpText,
        &[
            "https://api.hackertarget.com/geoip/?q={ip}",
            "https://api.hackertarget.com/aslookup/?q={ip}",
        ],
    ),
    p(
        "countryis",
        "country.is",
        Kind::PerIpJson,
        &["https://api.country.is/{ip}"],
    ),
];
pub const V6_PROVIDER_KEYS: &[&str] = &[
    "ipwhois",
    "ipwhoisapp",
    "ipapiis",
    "ipinfo",
    "freeipapi",
    "dbip",
    "geojs",
    "ipguide",
    "ripestat",
    "scamalytics",
    "proxycheck",
    "spamhaus",
    "shodan_idb",
    "ptr",
    "iplocate",
    "ipquery",
    "ipapico",
    "twoip",
    "otx",
    "rdap",
    "hackertarget",
    "x4bvpn",
    "x4bdc",
    "blackbox",
    "countryis",
    "blocklistde",
];
pub fn enabled_providers() -> Vec<&'static ProviderDef> {
    PROVIDERS.iter().filter(|d| d.enabled).collect()
}
pub fn providers_for(ip: IpAddr) -> Vec<&'static ProviderDef> {
    enabled_providers()
        .into_iter()
        .filter(|d| ip.is_ipv4() || V6_PROVIDER_KEYS.contains(&d.key))
        .collect()
}
pub fn build_url(tpl: &str, ip: IpAddr) -> String {
    let v = if ip.is_ipv6() { "6" } else { "4" };
    // urlscan query: page.ip:"{ip}" AND (source/tag filters) — baseline builds
    // q then percent-encodes; keep the ip quoted and encoded, no new endpoint.
    let q = format!("%22{}%22", q_ip(&ip.to_string()));
    tpl.replace("{urlscan_q}", &format!("page.ip%3A{q}"))
        .replace("{ip}", &q_ip(&ip.to_string()))
        .replace("{v}", v)
}
use acheck_i18n::Lang;
use acheck_leg_scoring::value::*;
use std::time::{SystemTime, UNIX_EPOCH};

pub fn now_iso() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let (days, rem) = (secs.div_euclid(86400), secs.rem_euclid(86400));
    // civil from days (Howard Hinnant algorithm)
    let z = days + 719468;
    let era = z.div_euclid(146097);
    let doe = z.rem_euclid(146097);
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        y,
        m,
        d,
        rem / 3600,
        (rem % 3600) / 60,
        rem % 60
    )
}

fn py_json_err(text: &str, e: &serde_json::Error) -> String {
    let trimmed = text.trim_start();
    if !trimmed.starts_with('{') && !trimmed.starts_with('[') {
        "Expecting value: line 1 column 1 (char 0)".into()
    } else {
        trunc(&e.to_string(), 80)
    }
}
fn err(msg: impl Into<String>) -> Value {
    json!({"ok": false, "err": msg.into()})
}
fn trunc(s: &str, n: usize) -> String {
    s.chars().take(n).collect()
}
fn as_dict(v: Option<&Value>) -> Value {
    match v {
        Some(Value::Object(_)) => v.unwrap().clone(),
        _ => json!({}),
    }
}
fn cs(d: &Value, k: &str) -> String {
    clean_str(d.get(k))
}
fn sb(d: &Value, k: &str) -> Value {
    match strict_bool(d.get(k)) {
        Some(b) => json!(b),
        None => Value::Null,
    }
}
fn asn_v(v: Option<&Value>) -> Value {
    match parse_asn(v) {
        Some(a) => json!(a),
        None => Value::Null,
    }
}
fn coord(d: &Value, k: &str, lo: f64, hi: f64) -> Value {
    match clean_coord(d.get(k), lo, hi) {
        Some(x) => json!(x),
        None => Value::Null,
    }
}
fn score_v(v: Option<&Value>) -> Value {
    match clamp_score(v) {
        Some(Score::Int(i)) => json!(i),
        Some(Score::Float(f)) => json!(f),
        None => Value::Null,
    }
}

pub struct Ctx<'a, T: Transport> {
    pub client: &'a HttpClient<T>,
    pub lang: Lang,
    /// Overall collect deadline (passive 30s). Every fetch's
    /// per-attempt timeout is clamped so attempts x timeout fits
    /// the remaining budget; a provider that starts late cannot
    /// fire a second hop past the deadline.
    pub deadline: Option<Instant>,
}
impl<T: Transport> Ctx<'_, T> {
    fn clamp(&self, r: &mut HttpRequest) -> Result<(), String> {
        if let Some(d) = self.deadline {
            let remain = d
                .checked_duration_since(Instant::now())
                .filter(|x| !x.is_zero())
                .ok_or_else(|| "timeout".to_string())?;
            let attempts = r.attempts.max(1);
            // Retry sleeps between attempts come out of the same
            // budget: attempts x timeout + sleeps <= remain.
            let sleeps = self
                .client
                .retry_sleep
                .saturating_mul(attempts - 1)
                .min(remain);
            r.timeout = r.timeout.min((remain - sleeps) / attempts);
            if r.timeout.is_zero() {
                return Err("timeout".into());
            }
        }
        Ok(())
    }
    fn fetch(&self, url: &str, use_cache: bool) -> Result<String, String> {
        let mut r = HttpRequest::get(url.to_string());
        r.use_cache = use_cache;
        self.clamp(&mut r)?;
        self.client.get(&r).map(|resp| resp.text())
    }
    fn fetch_ua(&self, url: &str, ua: &str) -> Result<String, String> {
        let mut r = HttpRequest::get(url.to_string()).header("User-Agent", ua);
        r.use_cache = false;
        self.clamp(&mut r)?;
        self.client.get(&r).map(|resp| resp.text())
    }
    /// Returns (body text, cache_gen). OPT-15: the generation keys
    /// the parsed threat/ipsum index caches in O(1); hashing the
    /// 2-3 MiB list body on every check just to find the already
    /// parsed index cost milliseconds per list per repeat check.
    fn fetch_threat(&self, url: &str) -> Result<(String, u64), String> {
        let mut r = HttpRequest::get(url.to_string());
        r.timeout = Duration::from_secs(12);
        r.use_cache = true;
        r.cap_bytes = 16 * 1024 * 1024;
        self.clamp(&mut r)?;
        self.client
            .get(&r)
            .map(|resp| (resp.text(), resp.cache_gen))
    }
    fn json(&self, url: &str, use_cache: bool) -> Result<Value, Value> {
        match self.fetch(url, use_cache) {
            Ok(text) => serde_json::from_str(&text).map_err(|e| err(py_json_err(&text, &e))),
            Err(e) => Err(err(e)),
        }
    }
}

fn ipwho_lang(lang: Lang) -> Option<&'static str> {
    match lang {
        Lang::Zh | Lang::ZhTw => Some("zh-CN"),
        Lang::Ja => Some("ja"),
        Lang::Ru => Some("ru"),
        _ => None,
    }
}

/// One provider, baseline-shaped. PTR handled by caller (DNS).
pub fn check_one<T: Transport>(ctx: &Ctx<T>, def: &ProviderDef, ip: IpAddr) -> Value {
    let ips = ip.to_string();
    let q = q_ip(&ips);
    let ts = now_iso();
    match def.key {
        "scamalytics" => {
            let raw = match ctx.fetch(&format!("https://scamalytics.com/ip/{q}"), false) {
                Ok(r) => r,
                Err(e) => return err(e),
            };
            match scamalytics_score(&raw) {
                Some(score) => {
                    let risk = if score >= 75 {
                        "High"
                    } else if score >= 25 {
                        "Medium"
                    } else {
                        "Low"
                    };
                    json!({"ok":true,"fraud_score":score,"risk":risk,"ts":ts})
                }
                None => err("score parse failed (CF challenge or layout changed)"),
            }
        }
        "stopforumspam" => {
            let d = match ctx.json(
                &format!("https://api.stopforumspam.org/api?ip={q}&json"),
                false,
            ) {
                Ok(v) => v,
                Err(e) => return e,
            };
            if !truthy(d.get("success")) {
                return err("query unsuccessful");
            }
            let ipd = as_dict(d.get("ip"));
            // Nested record must be for the queried IP when it
            // carries a value field.
            if let Some(v) = ipd.get("value") {
                let vs = py_str(v);
                let ok = match (
                    vs.trim().parse::<std::net::IpAddr>(),
                    ip.to_string().parse::<std::net::IpAddr>(),
                ) {
                    (Ok(a), Ok(b)) => a == b,
                    _ => vs.trim() == ips,
                };
                if !ok {
                    return err("ip mismatch");
                }
            }
            if ipd.as_object().map(|o| o.is_empty()).unwrap_or(true) || ipd.get("appears").is_none()
            {
                return err("missing ip/appears field");
            }
            let app = ipd.get("appears").unwrap();
            let appears = match app {
                Value::Bool(_) | Value::Null => return err("invalid appears"),
                Value::Number(_) => match safe_nonneg_int(Some(app)) {
                    Some(v) => v,
                    None => return err("invalid appears"),
                },
                Value::String(s) => match s.trim().parse::<i64>() {
                    Ok(v) if v >= 0 => v,
                    _ => return err("invalid appears"),
                },
                _ => return err("invalid appears"),
            };
            let freq_raw = ipd.get("frequency").cloned().unwrap_or(Value::Null);
            let freq_v: Option<i64> = match &freq_raw {
                Value::Null => None,
                Value::String(s) if s.is_empty() => None,
                Value::Bool(_) => return err("invalid frequency"),
                Value::Number(_) => match safe_nonneg_int(Some(&freq_raw)) {
                    Some(v) => Some(v),
                    None => return err("invalid frequency"),
                },
                Value::String(s) => match s.trim().parse::<i64>() {
                    Ok(v) if v >= 0 => Some(v),
                    _ => return err("invalid frequency"),
                },
                _ => return err("invalid frequency"),
            };
            let freq: Value = if appears != 0 && freq_v.is_none() {
                Value::Null
            } else {
                json!(freq_v.unwrap_or(0))
            };
            let conf = ipd
                .get("confidence")
                .and_then(|v| match v {
                    Value::Number(n) => n.as_f64(),
                    Value::String(s) => s.parse().ok(),
                    _ => None,
                })
                .filter(|f| f.is_finite())
                .map(|f| f.clamp(0.0, 100.0))
                .unwrap_or(0.0);
            json!({"ok":true,"frequency":freq,"appears":appears,"confidence":conf,
                   "last_seen":cs(&ipd,"lastseen"),"ts":ts})
        }
        "urlscan" => {
            let query = format!(
                "page.ip:\"{}\" AND (task.source:urlhaus OR task.source:openphish OR task.source:phishtank OR task.tags:phishing OR task.tags:malware)",
                lucene_escape(&ips)
            );
            let url = format!(
                "https://urlscan.io/api/v1/search/?q={}&size=10",
                pct_encode(&query)
            );
            let d = match ctx.json(&url, false) {
                Ok(v) => v,
                Err(e) => return e,
            };
            if let Some(st) = d.get("status").and_then(|v| v.as_i64())
                && st >= 400
            {
                return err(d
                    .get("message")
                    .and_then(|v| v.as_str())
                    .unwrap_or("API error")
                    .to_string());
            }
            match d.get("total") {
                None => err("missing total"),
                Some(Value::Number(n)) if n.as_i64().map(|t| t >= 0).unwrap_or(false) => {
                    json!({"ok":true,"total":n.as_i64().unwrap(),"ts":ts})
                }
                _ => err("invalid total"),
            }
        }
        "ripestat" => ripestat(ctx, &q, &ts),
        "ipwhois" => {
            let url = match ipwho_lang(ctx.lang) {
                Some(l) => format!("https://ipwho.is/{q}?lang={l}"),
                None => format!("https://ipwho.is/{q}"),
            };
            let d = match ctx.json(&url, false) {
                Ok(v) => v,
                Err(e) => return e,
            };
            if !d.is_object() {
                return err("unexpected response");
            }
            if d.get("success").cloned().unwrap_or(json!(true)) != json!(true) {
                let m = cs(&d, "message");
                return err(if m.is_empty() {
                    "query failed".into()
                } else {
                    m
                });
            }
            let conn = as_dict(d.get("connection"));
            let sec = as_dict(d.get("security"));
            let b = |k: &str| -> Value {
                let v = if sec.get(k).is_some() {
                    sec.get(k)
                } else {
                    conn.get(k)
                };
                match v {
                    Some(Value::Bool(x)) => json!(x),
                    _ => Value::Null,
                }
            };
            let has_ev = ["proxy", "hosting", "vpn", "tor"]
                .iter()
                .any(|k| b(k) == json!(true))
                || parse_asn(conn.get("asn")).is_some()
                || !cs(&conn, "isp").is_empty()
                || !cs(&conn, "org").is_empty();
            if !valid_country(d.get("country")) && !has_ev {
                return err("empty country");
            }
            if !resp_ip_ok(&d, &ips) {
                return err("ip mismatch");
            }
            let tz = match d.get("timezone") {
                Some(Value::Object(_)) => cs(&as_dict(d.get("timezone")), "id"),
                _ => cs(&d, "timezone"),
            };
            json!({"ok":true,"isp":cs(&conn,"isp"),"org":cs(&conn,"org"),"asn":asn_v(conn.get("asn")),
                "country":cs(&d,"country"),"country_code":cs(&d,"country_code"),
                "region":cs(&d,"region"),"city":cs(&d,"city"),
                "latitude":coord(&d,"latitude",-90.0,90.0),"longitude":coord(&d,"longitude",-180.0,180.0),
                "timezone":tz,"proxy":b("proxy"),"hosting":b("hosting"),"vpn":b("vpn"),"tor":b("tor"),"ts":ts})
        }
        "ipinfo" => {
            let raw = match ctx.fetch_ua(&format!("https://ipinfo.io/{q}/json"), &ua_tool()) {
                Ok(r) => r,
                Err(e) => return err(e),
            };
            let d: Value = match serde_json::from_str(&raw) {
                Ok(v) => v,
                Err(e) => return err(py_json_err(&raw, &e)),
            };
            if !d.is_object() {
                return err("unexpected response");
            }
            if let Some(e) = d.get("error") {
                return err(trunc(&py_str(e), 80));
            }
            let org = d
                .get("org")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let asn = if org.starts_with("AS") {
                parse_asn(Some(&json!(org.split_whitespace().next().unwrap_or(""))))
            } else {
                None
            };
            if !valid_country(d.get("country")) && org.trim().is_empty() && asn.is_none() {
                return err("empty country");
            }
            if !resp_ip_ok(&d, &ips) {
                return err("ip mismatch");
            }
            json!({"ok":true,"org":clean_str(Some(&json!(org))),
                "asn":asn.map(|a| json!(a)).unwrap_or(Value::Null),
                "country":cs(&d,"country"),"region":cs(&d,"region"),"city":cs(&d,"city"),"ts":ts})
        }
        "sansisc" => {
            let d = match ctx.json(&format!("https://isc.sans.edu/api/ip/{q}?json"), false) {
                Ok(v) => v,
                Err(e) => return e,
            };
            if !d.is_object() {
                return err("unexpected response");
            }
            let ipinfo = as_dict(d.get("ip"));
            if ipinfo.as_object().map(|o| o.is_empty()).unwrap_or(true) {
                return err("missing ip field");
            }
            if ipinfo.get("count").is_none() {
                return err("missing count field");
            }
            // Nested record must be for the queried IP when it
            // carries a number field (resp_ip_ok shape).
            if let Some(v) = ipinfo.get("number") {
                let vs = py_str(v);
                let ok = match (
                    vs.trim().parse::<std::net::IpAddr>(),
                    ip.to_string().parse::<std::net::IpAddr>(),
                ) {
                    (Ok(a), Ok(b)) => a == b,
                    _ => vs.trim() == ips,
                };
                if !ok {
                    return err("ip mismatch");
                }
            }
            let count = safe_nonneg_int(ipinfo.get("count"));
            if !ipinfo.get("count").map(|v| v.is_null()).unwrap_or(false) && count.is_none() {
                return err("malformed count field");
            }
            json!({"ok":true,"attack_count":count.map(|c| json!(c)).unwrap_or(Value::Null),
                   "last_seen":cs(&ipinfo,"maxdate"),"ts":ts})
        }
        "greynoise" => {
            match ctx.fetch(&format!("https://api.greynoise.io/v3/community/{q}"), true) {
                Err(e) => {
                    if is_http_status(&e, 404) {
                        json!({"ok":true,"noise":null,"riot":null,"classification":"","unobserved":true,"ts":ts})
                    } else {
                        err(e)
                    }
                }
                Ok(raw) => {
                    let d: Value = match serde_json::from_str(&raw) {
                        Ok(v) => v,
                        Err(e) => return err(py_json_err(&raw, &e)),
                    };
                    if !d.is_object() || d.get("noise").is_none() || d.get("riot").is_none() {
                        return err("missing noise/riot field");
                    }
                    if !resp_ip_ok(&d, &ips) {
                        return err("ip mismatch");
                    }
                    if !d.get("noise").map(|v| v.is_boolean()).unwrap_or(false)
                        || !d.get("riot").map(|v| v.is_boolean()).unwrap_or(false)
                    {
                        return err("invalid noise/riot type");
                    }
                    json!({"ok":true,"noise":d["noise"],"riot":d["riot"],
                           "classification":cs(&d,"classification"),"ts":ts})
                }
            }
        }
        "proxycheck" => proxycheck(ctx, &q, &ips, &ts),
        "dbip" => {
            let d = match ctx.json(&format!("https://api.db-ip.com/v2/free/{q}"), false) {
                Ok(v) => v,
                Err(e) => return e,
            };
            if let Some(e) = d.get("error") {
                return err(trunc(&py_str(e), 80));
            }
            let cn = cs(&d, "countryName");
            if cn.is_empty() {
                return err("empty country");
            }
            if !resp_ip_ok(&d, &ips) {
                return err("ip mismatch");
            }
            json!({"ok":true,"country":cn,"country_code":cs(&d,"countryCode"),
                   "state":cs(&d,"stateProv"),"city":cs(&d,"city"),"ts":ts})
        }
        "freeipapi" => freeipapi(ctx, &q, &ips, &ts),
        "shodan_idb" => match ctx.fetch(&format!("https://internetdb.shodan.io/{q}"), false) {
            Err(e) => {
                if is_http_status(&e, 404) {
                    json!({"ok":true,"ports":[],"vulns":[],"tags":[],"hostnames":[],"cpes":[],"no_data":true,"ts":ts})
                } else {
                    err(e)
                }
            }
            Ok(raw) => {
                let d: Value = match serde_json::from_str(&raw) {
                    Ok(v) => v,
                    Err(e) => return err(py_json_err(&raw, &e)),
                };
                if !d.is_object() {
                    return err("unexpected response");
                }
                if let Some(e) = d.get("error") {
                    return err(trunc(&py_str(e), 80));
                }
                if !resp_ip_ok(&d, &ips) {
                    return err("ip mismatch");
                }
                let keys = ["ports", "vulns", "tags", "hostnames", "cpes"];
                if !keys
                    .iter()
                    .any(|k| d.get(k).map(|v| v.is_array()).unwrap_or(false))
                {
                    return err("unexpected response");
                }
                let mut o = Map::new();
                o.insert("ok".into(), json!(true));
                for k in keys {
                    o.insert(
                        k.into(),
                        if d.get(k).map(|v| v.is_array()).unwrap_or(false) {
                            d[k].clone()
                        } else {
                            Value::Null
                        },
                    );
                }
                o.insert("ts".into(), json!(ts));
                Value::Object(o)
            }
        },
        "feodo" | "et_compromised" | "tor_exit" | "spamhaus" | "ipsum" | "x4bvpn" | "x4bdc" => {
            threat(ctx, def, ip, &ts)
        }
        "ipwhoisapp" => {
            let d = match ctx.json(&format!("https://ipwhois.app/json/{q}"), false) {
                Ok(v) => v,
                Err(e) => return e,
            };
            if !d.is_object() {
                return err("unexpected response");
            }
            if d.get("success") != Some(&json!(true)) {
                return err("query unsuccessful");
            }
            if !valid_country(d.get("country")) {
                return err("empty country");
            }
            if !resp_ip_ok(&d, &ips) {
                return err("ip mismatch");
            }
            geo_std(
                &d,
                &ts,
                "isp",
                "org",
                "asn",
                "country",
                "country_code",
                "region",
                "city",
                "latitude",
                "longitude",
                "timezone",
            )
        }
        "ipapiis" => ipapiis(ctx, &q, &ips, &ts),
        "ipguide" => {
            let d = match ctx.json(&format!("https://ip.guide/{q}"), false) {
                Ok(v) => v,
                Err(e) => return e,
            };
            if !d.is_object() {
                return err("unexpected response");
            }
            let net = as_dict(d.get("network"));
            let asys = as_dict(net.get("autonomous_system"));
            let loc = as_dict(d.get("location"));
            if !valid_country(loc.get("country")) {
                return err("empty country");
            }
            if !resp_ip_ok(&d, &ips) {
                return err("ip mismatch");
            }
            let isp = {
                let a = cs(&asys, "organization");
                if a.is_empty() { cs(&asys, "name") } else { a }
            };
            json!({"ok":true,"isp":isp,"org":isp,"asn":asn_v(asys.get("asn")),
                "country":cs(&loc,"country"),"country_code":"","region":"","city":cs(&loc,"city"),
                "latitude":coord(&loc,"latitude",-90.0,90.0),"longitude":coord(&loc,"longitude",-180.0,180.0),
                "timezone":cs(&loc,"timezone"),"reg_country":cs(&asys,"country").to_uppercase(),
                "range":cs(&net,"cidr"),"ts":ts})
        }
        "geojs" => {
            let d = match ctx.json(&format!("https://get.geojs.io/v1/ip/geo/{q}.json"), false) {
                Ok(v) => v,
                Err(e) => return e,
            };
            if !d.is_object() {
                return err("unexpected response");
            }
            if let Some(e) = d.get("error")
                && truthy(Some(e))
            {
                return err(trunc(&py_str(e), 80));
            }
            if !valid_country(d.get("country")) {
                return err("empty country");
            }
            if !resp_ip_ok(&d, &ips) {
                return err("ip mismatch");
            }
            let org_name = cs(&d, "organization_name");
            let org = if org_name.is_empty() {
                cs(&d, "organization")
            } else {
                org_name.clone()
            };
            json!({"ok":true,"isp":org_name,"org":org,"asn":asn_v(d.get("asn")),
                "country":cs(&d,"country"),"country_code":cs(&d,"country_code"),
                "region":cs(&d,"region"),"city":cs(&d,"city"),
                "latitude":coord(&d,"latitude",-90.0,90.0),"longitude":coord(&d,"longitude",-180.0,180.0),
                "timezone":cs(&d,"timezone"),"ts":ts})
        }
        "iplocate" => {
            let d = match ctx.json(&format!("https://iplocate.io/api/lookup/{q}"), false) {
                Ok(v) => v,
                Err(e) => return e,
            };
            if !d.is_object() {
                return err("unexpected response");
            }
            let asn = as_dict(d.get("asn"));
            let pv = as_dict(d.get("privacy"));
            let ho = as_dict(d.get("hosting"));
            let flags = [
                "is_proxy",
                "is_vpn",
                "is_tor",
                "is_hosting",
                "is_abuser",
                "is_icloud_relay",
            ];
            if !valid_country(d.get("country"))
                && !flags.iter().any(|k| strict_bool(pv.get(k)) == Some(true))
            {
                return err("empty response");
            }
            if !resp_ip_ok(&d, &ips) {
                return err("ip mismatch");
            }
            let network = {
                let a = cs(&ho, "network");
                if a.is_empty() { cs(&asn, "route") } else { a }
            };
            json!({"ok":true,"country":cs(&d,"country"),"country_code":cs(&d,"country_code"),
                "region":cs(&d,"subdivision"),"city":cs(&d,"city"),
                "latitude":coord(&d,"latitude",-90.0,90.0),"longitude":coord(&d,"longitude",-180.0,180.0),
                "timezone":cs(&d,"time_zone"),"asn":asn_v(asn.get("asn")),"asn_type":cs(&asn,"type"),
                "isp":cs(&asn,"name"),"org":cs(&asn,"name"),
                "proxy":sb(&pv,"is_proxy"),"vpn":sb(&pv,"is_vpn"),"tor":sb(&pv,"is_tor"),
                "hosting":sb(&pv,"is_hosting"),"is_abuser":sb(&pv,"is_abuser"),
                "is_anycast":sb(&d,"is_anycast"),"is_satellite":sb(&d,"is_satellite"),
                "is_icloud_relay":sb(&pv,"is_icloud_relay"),
                "cloud_provider":cs(&ho,"provider"),"network":network,"ts":ts})
        }
        "ipquery" => {
            let d = match ctx.json(&format!("https://api.ipquery.io/{q}"), false) {
                Ok(v) => v,
                Err(e) => return e,
            };
            if !d.is_object() {
                return err("unexpected response");
            }
            let loc = as_dict(d.get("location"));
            let isp = as_dict(d.get("isp"));
            let risk = as_dict(d.get("risk"));
            let flags = ["is_proxy", "is_vpn", "is_tor", "is_datacenter", "is_mobile"];
            if !valid_country(loc.get("country"))
                && !flags.iter().any(|k| strict_bool(risk.get(k)) == Some(true))
            {
                return err("empty response");
            }
            if !resp_ip_ok(&d, &ips) {
                return err("ip mismatch");
            }
            json!({"ok":true,"country":cs(&loc,"country"),"country_code":cs(&loc,"country_code"),
                "region":cs(&loc,"state"),"city":cs(&loc,"city"),
                "latitude":coord(&loc,"latitude",-90.0,90.0),"longitude":coord(&loc,"longitude",-180.0,180.0),
                "timezone":cs(&loc,"timezone"),"asn":asn_v(isp.get("asn")),
                "isp":cs(&isp,"isp"),"org":cs(&isp,"org"),
                "proxy":sb(&risk,"is_proxy"),"vpn":sb(&risk,"is_vpn"),"tor":sb(&risk,"is_tor"),
                "datacenter":sb(&risk,"is_datacenter"),"mobile":sb(&risk,"is_mobile"),
                "risk_score":score_v(risk.get("risk_score")),"ts":ts})
        }
        "blackbox" => {
            let d = match ctx.json(
                &format!("https://blackbox.ipinfo.app/api/v3beta/{q}"),
                false,
            ) {
                Ok(v) => v,
                Err(e) => return e,
            };
            if !d.is_object() || truthy(d.get("error")) {
                return err("unexpected response");
            }
            if !resp_ip_ok(&d, &ips) {
                return err("ip mismatch");
            }
            let cls = cs(&d, "classification").to_lowercase();
            if !matches!(
                cls.as_str(),
                "residential"
                    | "mobile"
                    | "hosting"
                    | "vpn"
                    | "tor"
                    | "business"
                    | "privacy_relay"
                    | "bogon"
                    | "unknown"
            ) {
                return err("unexpected response");
            }
            let conf = d
                .get("confidence")
                .and_then(|v| v.as_f64())
                .filter(|f| f.is_finite() && (0.0..=1.0).contains(f));
            json!({"ok":true,"classification":cls,"confidence":conf,"ts":ts})
        }
        "ipapico" => {
            // Tool UA, not browser UA: ipapi.co sits behind Cloudflare
            // which 403-challenges browser UAs from datacenter egress
            // (measured 2026-12-21, same pattern as ipinfo above).
            let raw = match ctx.fetch_ua(&format!("https://ipapi.co/{q}/json/"), &ua_tool()) {
                Ok(r) => r,
                Err(e) => return err(e),
            };
            let d: Value = match serde_json::from_str(&raw) {
                Ok(v) => v,
                Err(e) => return err(py_json_err(&raw, &e)),
            };
            if !d.is_object() || truthy(d.get("error")) || !valid_country(d.get("country_name")) {
                let reason = if d.is_object() {
                    d.get("reason")
                        .map(py_str)
                        .unwrap_or_else(|| "error".into())
                } else {
                    "error".into()
                };
                return err(trunc(&reason, 60));
            }
            if !resp_ip_ok(&d, &ips) {
                return err("ip mismatch");
            }
            json!({"ok":true,"country":cs(&d,"country_name"),"country_code":cs(&d,"country_code"),
                "region":cs(&d,"region"),"city":cs(&d,"city"),
                "latitude":coord(&d,"latitude",-90.0,90.0),"longitude":coord(&d,"longitude",-180.0,180.0),
                "timezone":cs(&d,"timezone"),"asn":asn_v(d.get("asn")),
                "org":cs(&d,"org"),"isp":cs(&d,"org"),"ts":ts})
        }
        "twoip" => {
            let d = match ctx.json(&format!("https://api.2ip.io/{q}"), false) {
                Ok(v) => v,
                Err(e) => return e,
            };
            if !d.is_object() {
                return err("unexpected response");
            }
            let asn = as_dict(d.get("asn"));
            if !valid_country(d.get("country")) && strict_bool(asn.get("hosting")) != Some(true) {
                return err("empty response");
            }
            if !resp_ip_ok(&d, &ips) {
                return err("ip mismatch");
            }
            json!({"ok":true,"country":cs(&d,"country"),"country_code":cs(&d,"code"),
                "region":cs(&d,"region"),"city":cs(&d,"city"),
                "latitude":coord(&d,"lat",-90.0,90.0),"longitude":coord(&d,"lon",-180.0,180.0),
                "timezone":cs(&d,"timezone"),"asn":asn_v(asn.get("id")),"isp":cs(&asn,"name"),
                "hosting":sb(&asn,"hosting"),"ts":ts})
        }
        "otx" => {
            let ver = if ip.is_ipv6() { 6 } else { 4 };
            let d = match ctx.json(
                &format!("https://otx.alienvault.com/api/v1/indicators/IPv{ver}/{q}/general"),
                false,
            ) {
                Ok(v) => v,
                Err(e) => return e,
            };
            if !d.is_object() {
                return err("unexpected response");
            }
            if d.get("reputation").is_none() && d.get("pulse_info").is_none() {
                return err("unexpected response");
            }
            if !resp_ip_ok(&d, &ips) {
                return err("ip mismatch");
            }
            let mut cloud = String::new();
            if let Some(arr) = d.get("validation").and_then(|v| v.as_array()) {
                for v in arr {
                    if let Some(msg) = v.get("message").and_then(|x| x.as_str())
                        && let Some(pos) = msg.rfind("provider=")
                    {
                        let cand = clean_str(Some(&json!(msg[pos + 9..].trim())));
                        if !cand.is_empty() {
                            cloud = cand;
                        }
                    }
                }
            }
            let pi = as_dict(d.get("pulse_info"));
            let rep = if d.get("reputation").is_some() {
                safe_nonneg_int(d.get("reputation"))
            } else {
                None
            };
            let pul = if pi.get("count").is_some() {
                safe_nonneg_int(pi.get("count"))
            } else {
                None
            };
            let country = cs(&d, "country_name");
            let city = cs(&d, "city");
            let asn = parse_asn(d.get("asn"));
            if rep.is_none()
                && pul.is_none()
                && cloud.is_empty()
                && country.is_empty()
                && city.is_empty()
                && asn.is_none()
            {
                return err("unexpected response");
            }
            json!({"ok":true,"reputation":rep.map(|x| json!(x)).unwrap_or(Value::Null),
                "pulses":pul.map(|x| json!(x)).unwrap_or(Value::Null),
                "cloud_provider":cloud,"country":country,"city":city,
                "asn":asn.map(|a| json!(a)).unwrap_or(Value::Null),"ts":ts})
        }
        "blocklistde" => {
            let raw = match ctx.fetch(&format!("https://api.blocklist.de/api.php?ip={q}"), false) {
                Ok(r) => r,
                Err(e) => return err(e),
            };
            let (mut attacks, mut reports) = (None::<i64>, None::<i64>);
            // F-34: keys/tags are case-insensitive upstream
            // ("Attacks:", "<BR>"); values are numeric, so folding
            // the whole body loses nothing.
            let raw = raw.to_lowercase();
            for seg in raw.split(['\n', '\r']) {
                for seg in seg
                    .split("<br>")
                    .flat_map(|s| s.split("<br/>"))
                    .flat_map(|s| s.split("<br />"))
                {
                    let seg = seg.trim();
                    if let Some(v) = seg.strip_prefix("attacks:") {
                        if attacks.is_none() {
                            attacks = v.trim().parse::<i64>().ok().filter(|n| *n >= 0);
                        }
                    } else if let Some(v) = seg.strip_prefix("reports:")
                        && reports.is_none()
                    {
                        reports = v.trim().parse::<i64>().ok().filter(|n| *n >= 0);
                    }
                }
            }
            if attacks.is_none() && reports.is_none() {
                return err("unexpected response");
            }
            json!({"ok":true,"attacks":attacks.map(|x| json!(x)).unwrap_or(Value::Null),
                   "reports":reports.map(|x| json!(x)).unwrap_or(Value::Null),"ts":ts})
        }
        "rdap" => rdap(ctx, &q, ip, &ts),
        "hackertarget" => hackertarget(ctx, &q, &ts),
        "countryis" => {
            let d = match ctx.json(&format!("https://api.country.is/{q}"), false) {
                Ok(v) => v,
                Err(e) => return e,
            };
            if !d.is_object() {
                return err("unexpected response");
            }
            let cc = cs(&d, "country");
            if !valid_country(Some(&json!(cc.clone()))) {
                return err("empty response");
            }
            if !resp_ip_ok(&d, &ips) {
                return err("ip mismatch");
            }
            json!({"ok":true,"country_code":cc,"ts":ts})
        }
        _ => err("disabled: free endpoint does not support HTTPS"),
    }
}

#[allow(clippy::too_many_arguments)]
fn geo_std(
    d: &Value,
    ts: &str,
    isp: &str,
    org: &str,
    asn: &str,
    country: &str,
    cc: &str,
    region: &str,
    city: &str,
    lat: &str,
    lon: &str,
    tz: &str,
) -> Value {
    json!({"ok":true,"isp":cs(d,isp),"org":cs(d,org),"asn":asn_v(d.get(asn)),
        "country":cs(d,country),"country_code":cs(d,cc),"region":cs(d,region),"city":cs(d,city),
        "latitude":coord(d,lat,-90.0,90.0),"longitude":coord(d,lon,-180.0,180.0),
        "timezone":cs(d,tz),"ts":ts})
}

fn pct_encode(s: &str) -> String {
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

fn word_boundary_at(s: &str, start: usize, len: usize) -> bool {
    let b = s.as_bytes();
    let before = start == 0 || !(b[start - 1].is_ascii_alphanumeric() || b[start - 1] == b'_');
    let end = start + len;
    let after = end >= b.len() || !(b[end].is_ascii_alphanumeric() || b[end] == b'_');
    before && after
}
fn scamalytics_score(raw: &str) -> Option<i64> {
    let low = raw.to_lowercase();
    // "fraud_score": N spelling: the word-bounded "fraud" scan
    // and the bare "score" needle both miss it (underscore).
    for key in ["\"fraud_score\"", "\"fraudscore\""] {
        let mut i = 0;
        while let Some(pos) = low[i..].find(key) {
            let mut j = i + pos + key.len();
            let bytes = low.as_bytes();
            while j < bytes.len() && (bytes[j] as char).is_whitespace() {
                j += 1;
            }
            if j < bytes.len() && bytes[j] == b':' {
                j += 1;
                while j < bytes.len() && (bytes[j] as char).is_whitespace() {
                    j += 1;
                }
                if j < bytes.len() && bytes[j] == b'"' {
                    j += 1;
                }
                let start = j;
                while j < bytes.len() && bytes[j].is_ascii_digit() && j - start < 3 {
                    j += 1;
                }
                let boundary_ok =
                    j >= bytes.len() || !(bytes[j].is_ascii_alphanumeric() || bytes[j] == b'_');
                if j > start
                    && boundary_ok
                    && let Ok(v) = low[start..j].parse::<i64>()
                {
                    return Some(v.clamp(0, 100));
                }
            }
            i = i + pos + key.len();
        }
    }
    let fraud_pos: Vec<usize> = low
        .match_indices("fraud")
        .map(|(i, _)| i)
        .filter(|i| word_boundary_at(&low, *i, 5))
        .collect();
    // "score"\s*:\s*"?(\d{1,3}) with fraud within same {...} and |Δ|<=120
    // H-1: O(n) total. Collect score candidates in one pass, then
    // sweep braces once: the outermost enclosing brace pair of a
    // score contains every inner pair, so checking it alone decides
    // "some enclosing pair contains both fraud and score". (The old
    // per-score scan of all '{' positions was O(scores x opens):
    // a 220KB crafted page took 2.66s.)
    let bytes = low.as_bytes();
    let fraud_in = |lo: usize, hi: usize| {
        let idx = fraud_pos.partition_point(|fp| *fp < lo);
        fraud_pos.get(idx).map(|fp| *fp <= hi).unwrap_or(false)
    };
    // (score_pos, digit_start, digit_end)
    let mut candidates: Vec<(usize, usize, usize)> = Vec::new();
    let mut i = 0;
    while let Some(pos) = low[i..].find("\"score\"") {
        let sp = i + pos;
        let mut j = sp + 7;
        while j < bytes.len() && (bytes[j] as char).is_whitespace() {
            j += 1;
        }
        if j < bytes.len() && bytes[j] == b':' {
            j += 1;
            while j < bytes.len() && (bytes[j] as char).is_whitespace() {
                j += 1;
            }
            if j < bytes.len() && bytes[j] == b'"' {
                j += 1;
            }
            let start = j;
            while j < bytes.len() && bytes[j].is_ascii_digit() && j - start < 3 {
                j += 1;
            }
            let boundary_ok =
                j >= bytes.len() || !(bytes[j].is_ascii_alphanumeric() || bytes[j] == b'_');
            if j > start && boundary_ok {
                candidates.push((sp, start, j));
            }
        }
        i = sp + 7;
    }
    // Brace matching precomputed in one pass; then a second sweep
    // maintains the enclosing stack per candidate. Pairs are
    // properly nested, hence stack[0] is the outermost enclosing.
    // Braces inside quoted strings are not structural.
    let mut in_str = vec![false; bytes.len()];
    {
        let mut quoted = false;
        let mut esc = false;
        for (k, &b) in bytes.iter().enumerate() {
            // M7: this scans a whole HTML page, not pure JSON: a
            // stray unmatched quote in page text flipped in_str
            // for everything after it, hiding the real object's
            // braces. A JSON string cannot contain a literal
            // newline, so reset quote state at each line end —
            // damage from a stray quote is bounded to its line.
            if b == b'\n' {
                quoted = false;
                esc = false;
                continue;
            }
            if quoted {
                in_str[k] = true;
                if esc {
                    esc = false;
                } else if b == b'\\' {
                    esc = true;
                } else if b == b'"' {
                    quoted = false;
                }
            } else if b == b'"' {
                quoted = true;
                in_str[k] = true;
            }
        }
    }
    let mut brace_match: std::collections::HashMap<usize, usize> = std::collections::HashMap::new();
    {
        let mut st: Vec<usize> = Vec::new();
        for (k, &b) in bytes.iter().enumerate() {
            if in_str[k] {
                continue;
            }
            match b {
                b'{' => st.push(k),
                b'}' => {
                    if let Some(o) = st.pop() {
                        brace_match.insert(o, k);
                    }
                }
                _ => {}
            }
        }
    }
    let mut stack: Vec<usize> = Vec::new();
    let mut any_open_before = false;
    let mut k = 0usize;
    for (sp, start, end) in candidates {
        while k < sp {
            if in_str[k] {
                k += 1;
                continue;
            }
            match bytes[k] {
                b'{' => {
                    any_open_before = true;
                    stack.push(k);
                }
                b'}' => {
                    stack.pop();
                }
                _ => {}
            }
            k += 1;
        }
        // F-12: fraud may sit in an enclosing object while "score"
        // is nested deeper ({"fraud":..,"x":{"score":..}}).
        let ok = if let Some(&outer) = stack.first() {
            let close = brace_match.get(&outer).copied().unwrap_or(usize::MAX);
            fraud_in(outer.max(sp.saturating_sub(120)), close.min(sp + 120))
        } else if !any_open_before {
            fraud_in(sp.saturating_sub(120), sp)
        } else {
            false
        };
        if ok && let Ok(v) = low[start..end].parse::<i64>() {
            return Some(v.clamp(0, 100));
        }
    }
    // text fallback: fraud score (is)?[:=]? N
    let text = strip_tags(raw).to_lowercase();
    let mut idx = 0;
    while let Some(pos) = text[idx..].find("fraud") {
        let at = idx + pos;
        if !word_boundary_at(&text, at, 5) {
            idx = at + 5;
            continue;
        }
        let rest = &text[at + 5..];
        if !rest.starts_with(|c: char| c.is_whitespace()) {
            idx = at + 5;
            continue;
        }
        let rest = rest.trim_start();
        if let Some(rest) = rest.strip_prefix("score") {
            if rest.starts_with(|c: char| c.is_ascii_alphanumeric() || c == '_') {
                idx = at + 5;
                continue;
            }
            let mut rest = rest.trim_start();
            if let Some(r) = rest.strip_prefix("is") {
                rest = r.trim_start();
            }
            if let Some(r) = rest.strip_prefix(':').or_else(|| rest.strip_prefix('=')) {
                rest = r.trim_start();
            }
            let run: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
            let after_ok = rest[run.len()..]
                .chars()
                .next()
                .map(|c| !(c.is_ascii_alphanumeric() || c == '_'))
                .unwrap_or(true);
            let digits = if run.len() <= 3 && after_ok {
                run
            } else {
                String::new()
            };
            if !digits.is_empty()
                && let Ok(v) = digits.parse::<i64>()
            {
                return Some(v.clamp(0, 100));
            }
        }
        idx += pos + 5;
    }
    None
}
fn strip_tags(s: &str) -> String {
    let mut out = String::new();
    let mut in_tag = false;
    let chars: Vec<char> = s.chars().collect();
    // Last '>' position once: chars[i..].contains per '<' was
    // O(n^2) on "<a<a<a..." with no '>' at all.
    let last_gt = chars.iter().rposition(|c| *c == '>');
    for (i, &c) in chars.iter().enumerate() {
        match c {
            // Only a plausible tag opener starts tag-stripping;
            // a bare '<' in plain text must not eat the rest.
            '<' if !in_tag
                && chars
                    .get(i + 1)
                    .is_some_and(|n| n.is_ascii_alphabetic() || matches!(n, '/' | '!' | '?'))
                && last_gt.is_some_and(|g| i < g) =>
            {
                in_tag = true;
                out.push(' ');
            }
            '>' if in_tag => in_tag = false,
            _ if !in_tag => out.push(c),
            _ => {}
        }
    }
    // D-11: one unescape pass (shared with streaming) instead of
    // six whole-string replace copies. Single-decode semantics:
    // "&amp;lt;" -> "&lt;", not "<".
    crate::streaming::unescape_basic(&out)
}

fn ripestat<T: Transport>(ctx: &Ctx<T>, q: &str, ts: &str) -> Value {
    // PERF (2027-01-02 legA/C): prefix-overview and
    // routing-history have no data dependency; routing-history
    // is the passive critical path (S1 serial 3.53s, parallel
    // max ~2.69s, ~0.8s recovered). Fetch routing-history on a
    // scoped thread while prefix-overview runs here. Error
    // merge semantics below are unchanged: prefix failure still
    // reports partial from history, history failure still only
    // sets partial. Both fetches clamp against the same collect
    // deadline at start, so neither can overrun it.
    std::thread::scope(|scope| {
        let hist_fetch = scope.spawn(|| {
            ctx.fetch(
                &format!("https://stat.ripe.net/data/routing-history/data.json?resource={q}"),
                false,
            )
        });
        ripestat_merge(ctx, q, ts, hist_fetch)
    })
}

fn ripestat_merge<T: Transport>(
    ctx: &Ctx<T>,
    q: &str,
    ts: &str,
    hist_fetch: std::thread::ScopedJoinHandle<'_, Result<String, String>>,
) -> Value {
    let (mut asn, mut announced) = (Value::Null, Value::Null);
    let mut prefix_ok = true;
    let mut pre_err = String::new();
    match ctx.fetch(
        &format!("https://stat.ripe.net/data/prefix-overview/data.json?resource={q}"),
        false,
    ) {
        Err(e) => {
            prefix_ok = false;
            pre_err = e;
        }
        Ok(raw) => match serde_json::from_str::<Value>(&raw) {
            Ok(v) => {
                let d = as_dict(v.get("data"));
                if d.as_object().map(|o| o.is_empty()).unwrap_or(true) {
                    prefix_ok = false;
                    pre_err = "empty data".into();
                } else if !d.get("asns").map(|a| a.is_array()).unwrap_or(false)
                    && d.get("asns").is_some()
                {
                    prefix_ok = false;
                    pre_err = "invalid asns".into();
                } else {
                    // Borrow, never clone the parsed tree.
                    let asns: &[Value] = d
                        .get("asns")
                        .and_then(|a| a.as_array())
                        .map(|a| a.as_slice())
                        .unwrap_or(&[]);
                    if let Some(a0) = asns.first() {
                        if !a0.is_object() {
                            prefix_ok = false;
                            pre_err = "invalid asns[0]".into();
                        } else {
                            asn = asn_v(a0.get("asn"));
                        }
                    }
                    announced = match strict_bool(d.get("announced")) {
                        Some(b) => json!(b),
                        None => Value::Null,
                    };
                }
            }
            Err(e) => {
                prefix_ok = false;
                pre_err = py_json_err(&raw, &e);
            }
        },
    }
    let (mut age_years, mut first_seen, mut visibility) = (Value::Null, Value::Null, Value::Null);
    let mut hist_ok = true;
    // Join the parallel routing-history fetch; a panicked fetch
    // thread degrades exactly like a fetch error (hist_ok=false).
    let hist_raw = hist_fetch
        .join()
        .unwrap_or_else(|_| Err("routing-history fetch panicked".to_string()));
    match hist_raw {
        Err(_) => hist_ok = false,
        Ok(raw) => {
            let parsed = serde_json::from_str::<Value>(&raw).ok();
            match parsed.as_ref().and_then(|v| v.get("data")) {
                Some(h) if h.is_object() => {
                    let origins = h.get("by_origin").and_then(|a| a.as_array());
                    if h.get("by_origin").is_some() && origins.is_none() {
                        hist_ok = false;
                    }
                    let mut earliest: Option<String> = None;
                    let mut max_peers: i64 = 0;
                    let mut seen_fp = false;
                    for o in origins.map(|a| a.as_slice()).unwrap_or(&[]) {
                        let pfxs = match o.get("prefixes").and_then(|a| a.as_array()) {
                            Some(p) => p,
                            None => continue,
                        };
                        for pfx in pfxs {
                            let tls = match pfx.get("timelines").and_then(|a| a.as_array()) {
                                Some(t) => t,
                                None => continue,
                            };
                            for tl in tls {
                                if let Some(ds) = tl.get("starttime").and_then(ripestat_date_value)
                                    && earliest.as_deref().map(|e| ds.as_str() < e).unwrap_or(true)
                                {
                                    earliest = Some(ds);
                                }
                                if let Some(fpv) = tl.get("full_peers_seeing") {
                                    if fpv.is_null() || fpv.is_boolean() {
                                        continue;
                                    }
                                    let fp = match fpv {
                                        Value::Number(n) => n.as_i64(),
                                        Value::String(s) => s.trim().parse().ok(),
                                        _ => None,
                                    };
                                    if let Some(fp) = fp
                                        && fp >= 0
                                    {
                                        seen_fp = true;
                                        max_peers = max_peers.max(fp);
                                    }
                                }
                            }
                        }
                    }
                    if let Some(e) = &earliest {
                        first_seen = json!(e);
                        if let Some(days) = days_since(e) {
                            // Future first-seen is invalid data, not
                            // age 0. Keep 3dp: rounding to 0.1yr
                            // turned 364 days into 1.0 and dropped
                            // the <1yr reputation signal; the report
                            // formats to 1dp for display.
                            if days >= 0 {
                                age_years = json!((days as f64 / 365.25 * 1000.0).round() / 1000.0);
                            }
                        }
                    }
                    if seen_fp && (earliest.is_some() || max_peers > 0) {
                        visibility = json!(max_peers.to_string());
                    }
                }
                _ => {
                    hist_ok = false;
                }
            }
        }
    }
    if !prefix_ok {
        if first_seen.is_null() && visibility.is_null() {
            return err(pre_err);
        }
        return json!({"ok":true,"asn":null,"announced":null,"age_years":age_years,
            "first_seen":first_seen,"visibility":visibility,"partial":true,"ts":ts});
    }
    let mut o = Map::new();
    o.insert("ok".into(), json!(true));
    o.insert("asn".into(), asn.clone());
    o.insert("announced".into(), announced.clone());
    o.insert("age_years".into(), age_years);
    o.insert("first_seen".into(), first_seen.clone());
    o.insert("visibility".into(), visibility.clone());
    o.insert("ts".into(), json!(ts));
    if !hist_ok {
        // baseline inserts partial after ts
        o.insert("partial".into(), json!(true));
        if asn.is_null() && announced.is_null() && first_seen.is_null() && visibility.is_null() {
            return err("no usable RIPEstat signals");
        }
    }
    Value::Object(o)
}
fn valid_ymd(y: i64, m: i64, d: i64) -> bool {
    if !(1..=12).contains(&m) || d < 1 {
        return false;
    }
    let leap = (y % 4 == 0 && y % 100 != 0) || y % 400 == 0;
    let dim = [
        31,
        if leap { 29 } else { 28 },
        31,
        30,
        31,
        30,
        31,
        31,
        30,
        31,
        30,
        31,
    ][(m - 1) as usize];
    d <= dim
}
fn ripestat_date_value(v: &Value) -> Option<String> {
    match v {
        Value::Number(n) => {
            let f = n.as_f64()?;
            if !f.is_finite() || f.fract() != 0.0 {
                return None;
            }
            let s = format!("{}", f as i64);
            if s.len() != 8 || !s.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            let (y, m, d) = (
                s[..4].parse().ok()?,
                s[4..6].parse().ok()?,
                s[6..8].parse().ok()?,
            );
            if valid_ymd(y, m, d) {
                Some(format!("{}-{}-{}", &s[..4], &s[4..6], &s[6..8]))
            } else {
                None
            }
        }
        Value::String(s) => ripestat_date(s),
        _ => None,
    }
}
fn ripestat_date(s: &str) -> Option<String> {
    let s = s.trim();
    if s.len() < 10 {
        return None;
    }
    let d = s.get(..10)?;
    let b = d.as_bytes();
    if b[4] != b'-' || b[7] != b'-' || d.chars().filter(|c| c.is_ascii_digit()).count() != 8 {
        return None;
    }
    let (y, m, dd) = (
        d[..4].parse().ok()?,
        d[5..7].parse().ok()?,
        d[8..10].parse().ok()?,
    );
    if !valid_ymd(y, m, dd) {
        return None;
    }
    if s.len() > 10 {
        // suffix must be a complete time: [T ]HH:MM[:SS[.fff]][Z|+-HH:?MM]
        let suf = &s[10..];
        let bytes = suf.as_bytes();
        if !(bytes[0] == b'T' || bytes[0] == b' ') {
            return None;
        }
        let t = &suf[1..];
        let dig = |x: Option<&str>| {
            x.is_some_and(|x| x.len() == 2 && x.bytes().all(|c| c.is_ascii_digit()))
        };
        if t.len() < 5 || !dig(t.get(..2)) || t.get(2..3) != Some(":") || !dig(t.get(3..5)) {
            return None;
        }
        let (hh, mm) = (
            t.get(..2)?.parse::<i64>().ok()?,
            t.get(3..5)?.parse::<i64>().ok()?,
        );
        if hh > 23 || mm > 59 {
            return None;
        }
        let mut rest = &t[5..];
        if let Some(r) = rest.strip_prefix(':') {
            if r.len() < 2 || !dig(r.get(..2)) || r.get(..2)?.parse::<i64>().ok()? > 59 {
                return None;
            }
            rest = &r[2..];
            if let Some(r2) = rest.strip_prefix('.') {
                let n = r2.bytes().take_while(|c| c.is_ascii_digit()).count();
                if n == 0 {
                    return None;
                }
                rest = &r2[n..];
            }
        }
        if !rest.is_empty() {
            if rest == "Z" || rest == "z" {
                // ok
            } else if (rest.starts_with('+') || rest.starts_with('-'))
                && ((rest.len() == 6 && rest.get(3..4) == Some(":"))
                    || (rest.len() == 5 && rest[1..].bytes().all(|c| c.is_ascii_digit())))
            {
                let z = rest[1..].replace(':', "");
                if z.len() != 4
                    || !z.bytes().all(|c| c.is_ascii_digit())
                    || z.get(..2)
                        .and_then(|x| x.parse::<i64>().ok())
                        .is_none_or(|v| v > 23)
                    || z.get(2..)
                        .and_then(|x| x.parse::<i64>().ok())
                        .is_none_or(|v| v > 59)
                {
                    return None;
                }
            } else {
                return None;
            }
        }
    }
    Some(d.to_string())
}
fn days_since(ymd: &str) -> Option<i64> {
    let y: i64 = ymd.get(..4)?.parse().ok()?;
    let m: i64 = ymd.get(5..7)?.parse().ok()?;
    let d: i64 = ymd.get(8..10)?.parse().ok()?;
    // days from civil
    let yy = if m <= 2 { y - 1 } else { y };
    let era = yy.div_euclid(400);
    let yoe = yy.rem_euclid(400);
    let mp = if m > 2 { m - 3 } else { m + 9 };
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146097 + doe - 719468;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|x| x.as_secs() as i64 / 86400)
        .unwrap_or(0);
    Some(now - days)
}

fn proxycheck<T: Transport>(ctx: &Ctx<T>, q: &str, ips: &str, ts: &str) -> Value {
    let d = match ctx.json(&format!("https://proxycheck.io/v3/{q}"), false) {
        Ok(v) => v,
        Err(e) => return e,
    };
    let status = d.get("status").and_then(|v| v.as_str()).unwrap_or("");
    if status != "ok" && status != "warning" {
        return err(d.get("message").map(py_str).unwrap_or_else(|| {
            format!(
                "status: {}",
                py_str(d.get("status").unwrap_or(&Value::Null))
            )
        }));
    }
    let inner = as_dict(d.get(ips));
    if inner.as_object().map(|o| o.is_empty()).unwrap_or(true) {
        return err(d
            .get("message")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string())
            .unwrap_or_else(|| "empty ip object".into()));
    }
    let det = as_dict(inner.get("detections"));
    let net = as_dict(inner.get("network"));
    let loc = as_dict(inner.get("location"));
    let empty = |v: &Value| v.as_object().map(|o| o.is_empty()).unwrap_or(true);
    if empty(&det) && empty(&net) && empty(&loc) {
        return err("missing detections");
    }
    let yn = |k: &str| match det.get(k) {
        Some(Value::Bool(b)) => Some(*b),
        _ => None,
    };
    let (proxy, vpn, tor, hosting, scraper, compromised, anonymous) = (
        yn("proxy"),
        yn("vpn"),
        yn("tor"),
        yn("hosting"),
        yn("scraper"),
        yn("compromised"),
        yn("anonymous"),
    );
    let mut typ = "";
    for (flag, label) in [
        (tor, "TOR"),
        (vpn, "VPN"),
        (proxy, "Proxy"),
        (hosting, "Hosting"),
        (scraper, "Scraper"),
        (compromised, "Compromised"),
    ] {
        if flag == Some(true) {
            typ = label;
            break;
        }
    }
    let positive = [proxy, vpn, tor, hosting, scraper, compromised].contains(&Some(true));
    let risk = match det.get("risk") {
        Some(Value::Bool(_)) | None => Value::Null,
        Some(v) => match clamp_score(Some(v)) {
            Some(s) => {
                let r = (s.as_f64() as i64).clamp(0, 100);
                json!(if positive { r } else { 0 })
            }
            None => Value::Null,
        },
    };
    let bv = |x: Option<bool>| x.map(|b| json!(b)).unwrap_or(Value::Null);
    // Operator attribution layer (2026-12-14 sample fix, mirrors
    // Python): operator may be null; additional_operators is a
    // string array (object array with name also accepted).
    let op = as_dict(inner.get("operator"));
    let dev = as_dict(inner.get("device_estimate"));
    let op_names = |v: Option<&Value>, cap: usize| -> Vec<String> {
        let mut out = Vec::new();
        if let Some(Value::Array(a)) = v {
            for it in a.iter().take(cap) {
                let nm = match it {
                    Value::Object(_) => cs(&as_dict(Some(it)), "name"),
                    _ => clean_str(Some(it)),
                };
                if !nm.is_empty() {
                    out.push(nm);
                }
            }
        }
        out
    };
    let count = |v: Option<&Value>| -> Value {
        match v {
            Some(Value::Number(n)) => match n.as_f64() {
                Some(f) if f.is_finite() && f >= 0.0 => json!(f as i64),
                _ => Value::Null,
            },
            _ => Value::Null,
        }
    };
    let device_estimate = if dev.as_object().map(|o| !o.is_empty()).unwrap_or(false) {
        json!({"address": count(dev.get("address")),
               "subnet": count(dev.get("subnet"))})
    } else {
        Value::Null
    };
    json!({"ok":true,"proxy":bv(proxy),"vpn":bv(vpn),"type":typ,"tor":bv(tor),
        "hosting":bv(hosting),"scraper":bv(scraper),"compromised":bv(compromised),
        "anonymous":bv(anonymous),"risk":risk,
        "confidence":det.get("confidence").cloned().unwrap_or(Value::Null),
        "operator":cs(&op,"name"),
        "operator_services":op_names(op.get("services"),16),
        "additional_operators":op_names(op.get("additional_operators"),32),
        "times_seen":count(det.get("times_seen")),
        "first_seen":cs(&det,"first_seen"),"last_seen":cs(&det,"last_seen"),
        "device_estimate":device_estimate,
        "detection_history":inner.get("detection_history").cloned().unwrap_or(Value::Null),
        "attack_history":inner.get("attack_history").cloned().unwrap_or(Value::Null),
        "usage_type":cs(&net,"type"),"asn":asn_v(net.get("asn")),
        "provider":cs(&net,"provider"),"range":cs(&net,"range"),
        "city":cs(&loc,"city_name"),"country":cs(&loc,"country_name"),
        "country_code":cs(&loc,"country_code"),"ts":ts})
}

fn freeipapi<T: Transport>(ctx: &Ctx<T>, q: &str, ips: &str, ts: &str) -> Value {
    let fetch = |url: String| -> (Option<Value>, Option<String>) {
        match ctx.fetch(&url, false) {
            Err(e) => (None, Some(e)),
            Ok(raw) => match serde_json::from_str::<Value>(&raw) {
                Ok(d)
                    if d.is_object()
                        && !d.as_object().unwrap().is_empty()
                        && !truthy(d.get("error")) =>
                {
                    (Some(d), None)
                }
                _ => (None, None),
            },
        }
    };
    let (d, err1) = fetch(format!("https://free.freeipapi.com/api/v1/json/{q}"));
    let d = match d {
        Some(d) => d,
        None => {
            if let Some(e) = err1.filter(|e| e.starts_with("HTTP ")) {
                return err(trunc(&e, 80));
            }
            return err("unusable response");
        }
    };
    let asn_val = match d.get("asn") {
        Some(Value::Object(_)) => as_dict(d.get("asn"))
            .get("asn")
            .map(py_str)
            .unwrap_or_default(),
        Some(v) if !v.is_null() => py_str(v),
        _ => String::new(),
    };
    let proxy = strict_bool(d.get("isProxy"));
    if !valid_country(d.get("countryName")) && proxy != Some(true) {
        return err("empty country");
    }
    if !resp_ip_ok(&d, ips) {
        return err("ip mismatch");
    }
    // F-30: country goes through clean_str like every other
    // free-text field (control/bidi stripping), not a bare trim.
    let country = if valid_country(d.get("countryName")) {
        cs(&d, "countryName")
    } else {
        String::new()
    };
    json!({"ok":true,"proxy":proxy.map(|b| json!(b)).unwrap_or(Value::Null),
        "country":country,"country_code":cs(&d,"countryCode"),"city":cs(&d,"cityName"),
        "asn":asn_v(Some(&json!(asn_val))),"ts":ts})
}

fn ipapiis<T: Transport>(ctx: &Ctx<T>, q: &str, ips: &str, ts: &str) -> Value {
    let d = match ctx.json(&format!("https://api.ipapi.is/?ip={q}"), false) {
        Ok(v) => v,
        Err(e) => return e,
    };
    if !d.is_object() {
        return err("unexpected response");
    }
    if truthy(d.get("error")) {
        return err(trunc(&py_str(d.get("error").unwrap()), 80));
    }
    if !resp_ip_ok(&d, ips) {
        return err("ip mismatch");
    }
    let loc = as_dict(d.get("location"));
    let (country, cc_raw) = if valid_country(loc.get("country")) {
        (
            loc.get("country").cloned().unwrap_or(Value::Null),
            loc.get("country_code").cloned(),
        )
    } else {
        (
            d.get("country").cloned().unwrap_or(Value::Null),
            d.get("country_code").cloned(),
        )
    };
    let country_code = match &cc_raw {
        Some(Value::String(s)) if !s.trim().is_empty() => s.clone(),
        _ => match country.as_str() {
            Some(c) => acheck_leg_scoring::tables::CC_EN
                .iter()
                .find(|(k, _)| *k == c.trim().to_lowercase())
                .map(|(_, v)| v.to_string())
                .unwrap_or_default(),
            None => String::new(),
        },
    };
    if !valid_country(Some(&country)) {
        return err("empty country");
    }
    let mut asn_org_only = false;
    let asn_raw = match d.get("asn") {
        Some(Value::Object(_)) => {
            let a = as_dict(d.get("asn"));
            match a.get("asn") {
                Some(n) if !n.is_null() => format!(
                    "{} {}",
                    py_str(n),
                    a.get("org").map(py_str).unwrap_or_default()
                )
                .trim()
                .to_string(),
                _ => {
                    asn_org_only = true;
                    a.get("org")
                        .map(py_str)
                        .unwrap_or_default()
                        .trim()
                        .to_string()
                }
            }
        }
        Some(v) if !v.is_null() => py_str(v).trim().to_string(),
        _ => String::new(),
    };
    let company = match d.get("company") {
        Some(Value::Object(_)) => as_dict(d.get("company"))
            .get("name")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string(),
        Some(Value::String(s)) => s.clone(),
        _ => String::new(),
    };
    let org = if !company.is_empty() {
        company.clone()
    } else if asn_org_only {
        asn_raw.clone()
    } else if asn_raw.contains(' ') {
        asn_raw
            .split_once(' ')
            .map(|x| x.1)
            .unwrap_or("")
            .trim()
            .to_string()
    } else {
        String::new()
    };
    let asn = if asn_raw.is_empty() || asn_org_only {
        Value::Null
    } else {
        asn_v(Some(&json!(
            asn_raw.split_whitespace().next().unwrap_or("")
        )))
    };
    // Nested location first, flat fallback (baseline PR#50): key order
    // region/state, city, latitude/lat, longitude/lon/lng, timezone/tz.
    let pick = |keys: &[&str]| -> String {
        for src in [&loc, &d] {
            for k in keys {
                let v = cs(src, k);
                if !v.is_empty() {
                    return v;
                }
            }
        }
        String::new()
    };
    let pick_coord = |keys: &[&str], lo: f64, hi: f64| -> Value {
        for src in [&loc, &d] {
            for k in keys {
                let v = coord(src, k, lo, hi);
                if !v.is_null() {
                    return v;
                }
            }
        }
        Value::Null
    };
    let lat = pick_coord(&["latitude", "lat"], -90.0, 90.0);
    let lon = pick_coord(&["longitude", "lon", "lng"], -180.0, 180.0);
    let region = pick(&["region", "state"]);
    let city = pick(&["city"]);
    let timezone = pick(&["timezone", "tz"]);
    // F-09: ipapi.is detection flags were dropped. Keyless responses
    // may omit them (null = abstain downstream); when present they
    // feed platform consensus, assessment hosting votes, factor rows.
    json!({"ok":true,"isp":clean_str(Some(&json!(company))),"org":clean_str(Some(&json!(org))),"asn":asn,
        "country":clean_str(Some(&country)),"country_code":clean_str(Some(&json!(country_code))),
        "region":region,"city":city,
        "latitude":lat,"longitude":lon,
        "timezone":timezone,
        "hosting":sb(&d,"is_datacenter"),"proxy":sb(&d,"is_proxy"),
        "vpn":sb(&d,"is_vpn"),"tor":sb(&d,"is_tor"),
        "mobile":sb(&d,"is_mobile"),"is_abuser":sb(&d,"is_abuser"),
        "ts":ts})
}

fn threat<T: Transport>(ctx: &Ctx<T>, def: &ProviderDef, ip: IpAddr, ts: &str) -> Value {
    if def.key == "ipsum" && ip.is_ipv6() {
        return json!({"ok":false,"na":true,"err":"not applicable to IPv6"});
    }
    let tpl = if def.key == "spamhaus" && ip.is_ipv6() {
        def.urls[1]
    } else {
        def.urls[0]
    };
    let url = build_url(tpl, ip);
    let (text, cache_gen) = match ctx.fetch_threat(&url) {
        Ok(t) => t,
        Err(_) => return err("list download failed"),
    };
    // Baseline: empty parsed set -> None -> "list download failed".
    match def.key {
        "ipsum" => match ipsum_level(&text, ip, cache_gen) {
            Some(level) => json!({"ok":true,"listed":level>0,"level":level,"ts":ts}),
            None => {
                ctx.client.evict(&url);
                err("list download failed")
            }
        },
        "tor_exit" => match threat_listed(def.key, &text, ip, cache_gen) {
            Some(listed) => json!({"ok":true,"is_tor_exit":listed,"ts":ts}),
            None => {
                ctx.client.evict(&url);
                err("list download failed")
            }
        },
        _ => match threat_listed(def.key, &text, ip, cache_gen) {
            Some(listed) => json!({"ok":true,"listed":listed,"ts":ts}),
            None => {
                ctx.client.evict(&url);
                err("list download failed")
            }
        },
    }
}

/// IPsum parsed-index cache: parse the multi-MB list once per
/// content generation (OPT-15; content hash only as the gen==0
/// fallback for uncached bodies) instead of linear-scanning it on
/// every check. Last duplicate line wins (baseline dict
/// semantics); empty parse is a failure. The bool tag keeps the
/// gen and hash key spaces disjoint.
fn ipsum_level(text: &str, ip: IpAddr, cache_gen: u64) -> Option<i64> {
    use std::sync::{Mutex, OnceLock};
    type Cache = Mutex<
        std::collections::HashMap<
            (bool, u64, usize),
            std::sync::Arc<std::collections::HashMap<IpAddr, i64>>,
        >,
    >;
    static CACHE: OnceLock<Cache> = OnceLock::new();
    let key = content_key(cache_gen, text);
    let cache = CACHE.get_or_init(|| Mutex::new(Default::default()));
    if let Some(m) = cache.lock().unwrap_or_else(|e| e.into_inner()).get(&key) {
        return Some(m.get(&ip).copied().unwrap_or(0));
    }
    let mut map = std::collections::HashMap::new();
    let (mut content, mut valid) = (0usize, 0usize);
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        content += 1;
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() >= 2
            && let (Ok(addr), Ok(level)) = (parts[0].parse::<IpAddr>(), parts[1].parse::<i64>())
            && parts[1].bytes().all(|b| b.is_ascii_digit())
        {
            map.insert(addr, level);
            valid += 1;
        }
    }
    // Validity gate: a captive-portal/error page with one stray
    // IP line must not verdict "not listed". Real lists are ~100%
    // well-formed data lines.
    // audit3 P-11: truncated list (1 valid line) must not verdict
    // "not listed"; real IPsum has ~100k entries.
    if map.len() < 1000 || valid * 5 < content * 4 {
        return None;
    }
    let arc = std::sync::Arc::new(map);
    let mut c = cache.lock().unwrap_or_else(|e| e.into_inner());
    if c.len() > 4 {
        c.clear();
    }
    c.insert(key, arc.clone());
    Some(arc.get(&ip).copied().unwrap_or(0))
}
/// OPT-15 parsed-index cache key: (is_gen, gen_or_hash, len).
/// A nonzero cache_gen identifies the exact cached body in O(1);
/// gen 0 (uncached body) falls back to hashing the content, as
/// before. Length rides along in both spaces as a cheap guard.
fn content_key(cache_gen: u64, text: &str) -> (bool, u64, usize) {
    if cache_gen != 0 {
        (true, cache_gen, text.len())
    } else {
        use std::collections::hash_map::DefaultHasher;
        use std::hash::{Hash, Hasher};
        let mut h = DefaultHasher::new();
        text.hash(&mut h);
        (false, h.finish(), text.len())
    }
}

/// Threat-list index cache: parse once per (key, content
/// generation), keep sorted (start,end) ranges per family; lookup
/// is binary search instead of re-parsing + linear scan on every
/// check.
fn threat_index(
    key: &str,
    text: &str,
    cache_gen: u64,
) -> Option<std::sync::Arc<Vec<(u128, u128, bool)>>> {
    use std::sync::{Mutex, OnceLock};
    type ThreatCache = Mutex<
        std::collections::HashMap<
            (String, bool, u64, usize),
            std::sync::Arc<Vec<(u128, u128, bool)>>,
        >,
    >;
    static CACHE: OnceLock<ThreatCache> = OnceLock::new();
    let (is_gen, gen_or_hash, len) = content_key(cache_gen, text);
    let cache_key = (key.to_string(), is_gen, gen_or_hash, len);
    let cache = CACHE.get_or_init(|| Mutex::new(Default::default()));
    if let Some(v) = cache
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get(&cache_key)
    {
        return Some(v.clone());
    }
    let nets = parse_threat_list(key, text)?;
    if nets.is_empty() {
        return None;
    }
    let mut ranges: Vec<(u128, u128, bool)> = nets
        .iter()
        .map(|(ip, plen)| {
            let (v, bits, v6) = match ip {
                IpAddr::V4(a) => (u32::from(*a) as u128, 32u32, false),
                IpAddr::V6(a) => (u128::from(*a), 128u32, true),
            };
            let plen = (*plen as u32).min(bits);
            let host = bits - plen;
            let start = if host >= 128 { 0 } else { (v >> host) << host };
            let end = if host >= 128 {
                u128::MAX
            } else {
                start | ((1u128 << host) - 1)
            };
            (start, end, v6)
        })
        .collect();
    // Sort key must match threat_listed's binary-search key (family, start):
    // tuple order (start,end,family) interleaves v4/v6 and breaks lookup.
    ranges.sort_by_key(|r| (r.2, r.0, r.1));
    // merge overlaps per family for correct binary search
    let mut merged: Vec<(u128, u128, bool)> = Vec::new();
    for r in ranges {
        if let Some(last) = merged.last_mut()
            && last.2 == r.2
            && r.0 <= last.1.saturating_add(1)
        {
            last.1 = last.1.max(r.1);
            continue;
        }
        merged.push(r);
    }
    let arc = std::sync::Arc::new(merged);
    let mut map = cache.lock().unwrap_or_else(|e| e.into_inner());
    if map.len() > 32 {
        map.clear();
    }
    map.insert(cache_key, arc.clone());
    Some(arc)
}
fn threat_listed(key: &str, text: &str, ip: IpAddr, cache_gen: u64) -> Option<bool> {
    let idx = threat_index(key, text, cache_gen)?;
    let (v, v6) = match ip {
        IpAddr::V4(a) => (u32::from(a) as u128, false),
        IpAddr::V6(a) => (u128::from(a), true),
    };
    let pos = idx.partition_point(|r| (r.2, r.0) <= (v6, v));
    if pos == 0 {
        return Some(false);
    }
    let r = &idx[pos - 1];
    Some(r.2 == v6 && v >= r.0 && v <= r.1)
}

fn rdap<T: Transport>(ctx: &Ctx<T>, q: &str, ip: IpAddr, ts: &str) -> Value {
    let mut found: Option<Value> = None;
    let mut last_err: Option<String> = None;
    let mut saw_json = false;
    let mut saw_failure = false;
    let mut tries = 0;
    let mut http404s = 0;
    // All five RIRs (IANA bootstrap bases): ARIN usually
    // redirects foreign space, but when it 404s instead, APAC /
    // LatAm / Africa records were never queried at all. The
    // collect deadline clamp bounds the extra tries.
    for base in [
        "https://rdap.arin.net/registry/ip/",
        "https://rdap.db.ripe.net/ip/",
        "https://rdap.apnic.net/ip/",
        "https://rdap.lacnic.net/rdap/ip/",
        "https://rdap.afrinic.net/rdap/ip/",
    ] {
        tries += 1;
        let raw = match ctx.fetch(&format!("{base}{q}"), false) {
            Ok(r) => r,
            Err(e) => {
                if is_http_status(&e, 404) {
                    http404s += 1;
                } else {
                    saw_failure = true;
                }
                last_err = Some(e);
                continue;
            }
        };
        let cand: Value = match serde_json::from_str::<Value>(&raw) {
            Ok(v) if v.is_object() => v,
            _ => {
                saw_failure = true;
                last_err = Some("invalid response".into());
                continue;
            }
        };
        saw_json = true;
        if cand
            .get("entities")
            .map(|e| !e.is_null() && !e.is_array())
            .unwrap_or(false)
        {
            continue;
        }
        if cand
            .get("cidr0_cidrs")
            .map(|e| !e.is_null() && !e.is_array())
            .unwrap_or(false)
        {
            continue;
        }
        let has_range = match (
            cand.get("startAddress").and_then(|v| v.as_str()),
            cand.get("endAddress").and_then(|v| v.as_str()),
        ) {
            (Some(sa), Some(ea)) => match (sa.parse::<IpAddr>(), ea.parse::<IpAddr>()) {
                // Same family only: ip_key orders every v4 below
                // every v6, so 0.0.0.0..ffff:... would "cover"
                // any v4 query from a foreign record.
                (Ok(a), Ok(b)) => {
                    a.is_ipv4() == ip.is_ipv4()
                        && b.is_ipv4() == ip.is_ipv4()
                        && ip_key(a) <= ip_key(ip)
                        && ip_key(ip) <= ip_key(b)
                }
                _ => false,
            },
            _ => false,
        };
        // Acceptance requires the record to actually cover the
        // queried IP: start/end range containing it, or a
        // cidr0_cidrs entry containing it. A bare `name` from a
        // foreign RIR record must not claim org/country.
        let cidr_contains = cand
            .get("cidr0_cidrs")
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter().any(|c| {
                    // v4prefix:null must not shadow v6prefix
                    // (get() returns Some(Null), or_else never ran).
                    let pfx = c
                        .get("v4prefix")
                        .and_then(|v| v.as_str())
                        .or_else(|| c.get("v6prefix").and_then(|v| v.as_str()))
                        .unwrap_or("");
                    match (
                        pfx.parse::<IpAddr>(),
                        c.get("length").and_then(|v| v.as_u64()),
                    ) {
                        (Ok(net), Some(len)) => {
                            len <= if net.is_ipv4() { 32 } else { 128 }
                                && net_contains((net, len as u8), ip)
                        }
                        _ => false,
                    }
                })
            })
            .unwrap_or(false);
        if !has_range && !cidr_contains {
            continue;
        }
        found = Some(cand);
        break;
    }
    let d = match found {
        Some(d) => d,
        None => {
            if (saw_json && !saw_failure) || (tries > 0 && tries == http404s) {
                return err("no rdap record");
            }
            return err(match last_err {
                Some(e) => trunc(&format!("rdap lookup failed: {e}"), 80),
                None => "no rdap record".into(),
            });
        }
    };
    let mut cidr = String::new();
    if let Some(arr) = d.get("cidr0_cidrs").and_then(|v| v.as_array()) {
        for c in arr {
            let pfx = c
                .get("v4prefix")
                .and_then(|v| v.as_str())
                .or_else(|| c.get("v6prefix").and_then(|v| v.as_str()))
                .unwrap_or("");
            if pfx.is_empty() {
                continue;
            }
            if let (Ok(net_ip), Some(len)) = (
                pfx.parse::<IpAddr>(),
                c.get("length").and_then(|v| v.as_u64()),
            ) && len <= if net_ip.is_ipv4() { 32 } else { 128 }
                && net_contains((net_ip, len as u8), ip)
            {
                cidr = format!("{pfx}/{len}");
                break;
            }
        }
    }
    if cidr.is_empty()
        && let (Some(sa), Some(ea)) = (
            d.get("startAddress").and_then(|v| v.as_str()),
            d.get("endAddress").and_then(|v| v.as_str()),
        )
        && let (Ok(a), Ok(b)) = (sa.parse::<IpAddr>(), ea.parse::<IpAddr>())
    {
        cidr = summarize_containing(a, b, ip).unwrap_or_default();
    }
    let mut org = String::new();
    if let Some(ents) = d.get("entities").and_then(|v| v.as_array()) {
        for e in ents {
            let roles = e.get("roles").and_then(|v| v.as_array());
            if roles
                .map(|r| r.iter().any(|x| x.as_str() == Some("registrant")))
                .unwrap_or(false)
            {
                if let Some(vc) = e.get("vcardArray").and_then(|v| v.as_array())
                    && vc.len() == 2
                    && let Some(props) = vc[1].as_array()
                {
                    for prop in props {
                        if let Some(p) = prop.as_array()
                            && p.len() >= 4
                            && p[0].as_str() == Some("fn")
                            && let Some(s) = p[3].as_str()
                            && !s.trim().is_empty()
                        {
                            org = s.trim().to_string();
                            break;
                        }
                    }
                }
                if org.is_empty()
                    && let Some(h) = e.get("handle").and_then(|v| v.as_str())
                    && !h.is_empty()
                {
                    org = h.to_string();
                }
                if !org.is_empty() {
                    break;
                }
            }
        }
    }
    json!({"ok":true,"netname":cs(&d,"name"),"org":clean_str(Some(&json!(org))),
           "country":cs(&d,"country"),"cidr":cidr,"ts":ts})
}
fn ip_key(ip: IpAddr) -> (u8, u128) {
    match ip {
        IpAddr::V4(a) => (4, u32::from(a) as u128),
        IpAddr::V6(a) => (6, u128::from(a)),
    }
}
fn summarize_containing(a: IpAddr, b: IpAddr, ip: IpAddr) -> Option<String> {
    let (fam, mut lo, hi, target) = match (a, b, ip) {
        (IpAddr::V4(x), IpAddr::V4(y), IpAddr::V4(t)) => (
            4u8,
            u32::from(x) as u128,
            u32::from(y) as u128,
            u32::from(t) as u128,
        ),
        (IpAddr::V6(x), IpAddr::V6(y), IpAddr::V6(t)) => {
            (6u8, u128::from(x), u128::from(y), u128::from(t))
        }
        _ => return None,
    };
    if lo > hi || target < lo || target > hi {
        return None;
    }
    let bits: u32 = if fam == 4 { 32 } else { 128 };
    loop {
        // Largest aligned block at lo that fits in [lo, hi], by exponent
        // (size 2^128 for ::/0 has no u128 representation).
        let align_exp = if lo == 0 {
            bits
        } else {
            lo.trailing_zeros().min(bits)
        };
        let span = hi - lo; // remaining-1, never overflows
        let fit_exp = if span == u128::MAX {
            128
        } else {
            127 - (span + 1).leading_zeros()
        };
        let exp = align_exp.min(fit_exp).min(bits);
        let in_block = exp >= 128 || (target - lo) < (1u128 << exp);
        if in_block {
            let addr = if fam == 4 {
                IpAddr::V4(Ipv4Addr::from(lo as u32))
            } else {
                IpAddr::V6(std::net::Ipv6Addr::from(lo))
            };
            return Some(format!("{addr}/{}", bits - exp));
        }
        if exp >= 128 {
            return None;
        }
        lo = lo.checked_add(1u128 << exp)?;
        if lo > hi {
            return None;
        }
    }
}
use std::net::Ipv4Addr;

fn hackertarget<T: Transport>(ctx: &Ctx<T>, q: &str, ts: &str) -> Value {
    // PERF (2027-01-02 legA/C, optional item): geoip and
    // aslookup are independent; fetch aslookup on a scoped
    // thread in parallel (serial 1.25s -> max ~0.84s on S1;
    // 3 parallel probe pairs 2027-01-02 returned 200/200, no
    // 429). Output semantics unchanged: geoip error/invalid
    // still returns the same err and discards aslookup; the
    // only difference is aslookup fires even when geoip fails.
    let (raw, raw2) = std::thread::scope(|scope| {
        let aslookup = scope.spawn(|| {
            ctx.fetch(
                &format!("https://api.hackertarget.com/aslookup/?q={q}"),
                false,
            )
        });
        let raw = ctx.fetch(&format!("https://api.hackertarget.com/geoip/?q={q}"), false);
        let raw2 = aslookup
            .join()
            .unwrap_or_else(|_| Err("aslookup fetch panicked".to_string()));
        (raw, raw2)
    });
    let raw = match raw {
        Ok(r) => r,
        Err(e) => return err(e),
    };
    let mut kv: std::collections::HashMap<String, String> = Default::default();
    for line in raw.lines() {
        if let Some((k, v)) = line.split_once(':') {
            // F-34: first row wins; a later duplicate key (error
            // footer / injected row) must not overwrite geo data.
            kv.entry(k.trim().to_lowercase())
                .or_insert_with(|| v.trim().to_string());
        }
    }
    if !kv.contains_key("country") {
        return err("unexpected response");
    }
    let (mut asn, mut prefix, mut netname) = (String::new(), String::new(), String::new());
    if let Ok(raw2) = raw2 {
        // F-34: pick the row for the queried IP, not blindly the
        // first line (header/error/wrong-IP rows must not supply
        // another network's ASN/prefix).
        for line in raw2.lines() {
            let parts: Vec<String> = csv_first_row(line.trim())
                .iter()
                .map(|p| p.trim().trim_matches('"').to_string())
                .collect();
            if parts.len() >= 2
                && parts[0].parse::<IpAddr>().ok() == q.parse::<IpAddr>().ok()
                && parts[0].parse::<IpAddr>().is_ok()
            {
                asn = parts[1].clone();
                if parts.len() >= 3 {
                    prefix = parts[2].clone();
                }
                if parts.len() >= 4 {
                    netname = parts[3].clone();
                }
                break;
            }
        }
    }
    let s = |x: Option<&String>| match x.map(|v| v.as_str()) {
        Some("None") | Some("N/A") | None => String::new(),
        Some(v) => v.to_string(),
    };
    let country = s(kv.get("country"));
    let region = s(kv.get("state"));
    let city = s(kv.get("city"));
    let lat = kv.get("latitude").map(|v| json!(v));
    let lon = kv.get("longitude").map(|v| json!(v));
    let lat_v = clean_coord(lat.as_ref(), -90.0, 90.0);
    let lon_v = clean_coord(lon.as_ref(), -180.0, 180.0);
    let asn_v2 = parse_asn(Some(&json!(asn)));
    if country.is_empty()
        && region.is_empty()
        && city.is_empty()
        && lat_v.is_none()
        && lon_v.is_none()
        && asn_v2.is_none()
        && prefix.is_empty()
        && netname.is_empty()
    {
        return err("empty geo");
    }
    json!({"ok":true,"country":clean_str(Some(&json!(country))),
        "region":clean_str(Some(&json!(region))),"city":clean_str(Some(&json!(city))),
        "latitude":lat_v.map(|x| json!(x)).unwrap_or(Value::Null),
        "longitude":lon_v.map(|x| json!(x)).unwrap_or(Value::Null),
        "asn":asn_v2.map(|a| json!(a)).unwrap_or(Value::Null),
        "prefix":clean_str(Some(&json!(prefix))),"netname":clean_str(Some(&json!(netname))),"ts":ts})
}
fn csv_first_row(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_q = false;
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '"' if in_q && chars.peek() == Some(&'"') => {
                cur.push('"');
                chars.next();
            }
            '"' => in_q = !in_q,
            ',' if !in_q => {
                out.push(std::mem::take(&mut cur));
            }
            _ => cur.push(c),
        }
    }
    out.push(cur);
    out
}

/// audit3 P-11 minimum plausible list sizes: an upstream truncation
/// or error page carrying a handful of valid records must fail
/// closed (unknown), never verdict "not listed". Floors are far
/// below real list sizes (tor ~1k, spamhaus DROP ~1k v4 / ~100s
/// v6, ipsum ~100k) so normal shrinkage cannot trip them.
/// NOTE: replay fixtures carry 1-entry synthetic lists; Python
/// baseline must adopt the same floors for replay parity.
fn threat_min_entries(key: &str) -> usize {
    // F-13: feodo's recommended list is routinely single-digit
    // (often <10 active C2s) and spamhaus DROPv6 is far smaller
    // than DROPv4; hard floors of 10/50 rejected valid lists as
    // unknown. Keep a small anti-truncation floor; the >=80%
    // validity gate remains the main fail-closed check.
    match key {
        "spamhaus" => 5,
        "et_compromised" | "tor_exit" | "x4bvpn" | "x4bdc" => 10,
        _ => 1,
    }
}

pub fn parse_threat_list(key: &str, text: &str) -> Option<Vec<(IpAddr, u8)>> {
    let mut nets = Vec::new();
    if key == "feodo" {
        let v: Value = serde_json::from_str(text).ok()?;
        let arr = v.as_array()?;
        for item in arr {
            if let Some(ip) = item
                .get("ip_address")
                .and_then(|x| x.as_str())
                .and_then(|s| s.parse().ok())
            {
                nets.push((ip, if matches!(ip, IpAddr::V4(_)) { 32 } else { 128 }));
            }
        }
        // Same validity gate as text lists (see below), plus the
        // audit3 P-11 minimum-count gate.
        if nets.len() < threat_min_entries(key) || nets.len() * 5 < arr.len() * 4 {
            return None;
        }
        return Some(nets);
    }
    let (mut content, mut valid) = (0usize, 0usize);
    for line in text.lines() {
        let trimmed = line.trim();
        // Comment/header lines are not data (spamhaus ';', others '#').
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with(';') {
            continue;
        }
        let line = line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        content += 1;
        let tok = line.split_whitespace().next().unwrap_or("");
        let tok = tok.split(';').next().unwrap_or(tok);
        if let Some((ip, plen)) = parse_cidr(tok) {
            nets.push((ip, plen));
            valid += 1;
        }
    }
    // Validity gate: >=80% of content lines must parse as IP/CIDR.
    // One valid IP inside a captive-portal HTML page is not a list
    // and must not verdict "not listed" (fail-closed unknown).
    if valid < threat_min_entries(key) || valid * 5 < content * 4 {
        return None;
    }
    Some(nets)
}
pub fn parse_cidr(s: &str) -> Option<(IpAddr, u8)> {
    match s.split_once('/') {
        Some((ip, plen)) => {
            let ip: IpAddr = ip.parse().ok()?;
            let plen: u8 = plen.parse().ok()?;
            let max = if ip.is_ipv4() { 32 } else { 128 };
            if plen > max { None } else { Some((ip, plen)) }
        }
        None => {
            let ip: IpAddr = s.parse().ok()?;
            Some((ip, if ip.is_ipv4() { 32 } else { 128 }))
        }
    }
}
pub fn net_contains(net: (IpAddr, u8), ip: IpAddr) -> bool {
    if net.1 > if net.0.is_ipv4() { 32 } else { 128 } {
        return false;
    }
    match (net.0, ip) {
        (IpAddr::V4(n), IpAddr::V4(a)) => {
            let mask = if net.1 == 0 {
                0
            } else {
                u32::MAX << (32 - net.1)
            };
            u32::from(n) & mask == u32::from(a) & mask
        }
        (IpAddr::V6(n), IpAddr::V6(a)) => {
            let mask = if net.1 == 0 {
                0
            } else {
                u128::MAX << (128 - net.1)
            };
            u128::from(n) & mask == u128::from(a) & mask
        }
        _ => false,
    }
}

#[cfg(test)]
mod self_audit_tests {
    use super::*;
    #[test]
    fn audit3_ctx_clamp_accounts_retry_sleep() {
        // Per-attempt timeout x attempts + retry sleeps must fit
        // the collect deadline; clamping to remain/attempts alone
        // overshoots by the sleeps between attempts.
        let client = HttpClient::new(crate::transport::MockTransport::new());
        let ctx = Ctx {
            client: &client,
            lang: Lang::En,
            deadline: Some(Instant::now() + Duration::from_secs(1)),
        };
        let mut r = HttpRequest::get("https://example.com/");
        r.attempts = 2;
        ctx.clamp(&mut r).unwrap();
        let total = r.timeout * 2 + client.retry_sleep;
        assert!(
            total <= Duration::from_secs(1),
            "clamped total {total:?} exceeds deadline budget"
        );
    }
    #[test]
    fn threat_mixed_family_lookup() {
        // Mixed v4+v6 list: index sort key must match binary-search key.
        let text = "2001:db8::/32\n10.0.0.0/8\n192.168.0.0/16\n::1/128\n203.0.113.0/24\n198.51.100.0/24\n192.0.2.0/24\n198.18.0.0/15\n100.64.0.0/10\n169.254.0.0/16\n240.0.0.0/4\n2001:dc0::/32\n";
        assert_eq!(
            threat_listed("et_compromised", text, "10.1.2.3".parse().unwrap(), 0),
            Some(true)
        );
        assert_eq!(
            threat_listed("et_compromised", text, "192.168.1.1".parse().unwrap(), 0),
            Some(true)
        );
        assert_eq!(
            threat_listed("et_compromised", text, "2001:db8::1".parse().unwrap(), 0),
            Some(true)
        );
        assert_eq!(
            threat_listed("et_compromised", text, "::1".parse().unwrap(), 0),
            Some(true)
        );
        assert_eq!(
            threat_listed("et_compromised", text, "8.8.8.8".parse().unwrap(), 0),
            Some(false)
        );
        assert_eq!(
            threat_listed("et_compromised", text, "2001:db9::1".parse().unwrap(), 0),
            Some(false)
        );
    }
    #[test]
    fn opt15_cache_gen_keys_parsed_index() {
        // Gen and hash key spaces are disjoint even for equal
        // numeric values; gen keying never reads the body.
        assert_ne!(content_key(7, "abc"), content_key(0, "abc"));
        assert_eq!(content_key(7, "abc"), (true, 7, 3));
        assert_eq!(content_key(7, "xyz"), (true, 7, 3));
        // Same (key, gen) serves the parsed index without
        // re-reading the body; a new gen re-parses new content.
        // (In production a gen is issued once per stored body, so
        // same gen => same body; the differing text here proves
        // the lookup does not hash/scan it.)
        let ip: IpAddr = "192.0.2.7".parse().unwrap();
        let a = "192.0.2.0/24\n";
        let b = "198.51.1.0/24"; // same length as `a`
        assert_eq!(threat_listed("opt15_probe", a, ip, 9101), Some(true));
        assert_eq!(threat_listed("opt15_probe", b, ip, 9101), Some(true));
        assert_eq!(threat_listed("opt15_probe", b, ip, 9102), Some(false));
        // gen 0 keeps the content-hash behaviour.
        assert_eq!(threat_listed("opt15_probe", a, ip, 0), Some(true));
        assert_eq!(threat_listed("opt15_probe", b, ip, 0), Some(false));
    }
    #[test]
    fn neon10_scamalytics_nested_and_threat_floors() {
        // F-12: nested object between fraud and score.
        assert_eq!(
            scamalytics_score(r#"{"fraud":true,"x":{"score":42}}"#),
            Some(42)
        );
        assert_eq!(
            scamalytics_score(r#"{"x":{"score":42},"fraud":true}"#),
            Some(42)
        );
        assert_eq!(scamalytics_score(r#"{"x":{"score":42}}"#), None);
        // F-13: small valid lists accepted.
        assert_eq!(threat_min_entries("feodo"), 1);
        assert_eq!(threat_min_entries("spamhaus"), 5);
        assert_eq!(
            threat_listed(
                "feodo",
                r#"[{"ip_address":"203.0.113.9"}]"#,
                "203.0.113.9".parse().unwrap(),
                0
            ),
            Some(true)
        );
        let spam = "192.0.2.0/24\n198.51.100.0/24\n203.0.113.0/24\n198.18.0.0/15\n240.0.0.0/4\n";
        assert_eq!(
            threat_listed("spamhaus", spam, "192.0.2.7".parse().unwrap(), 0),
            Some(true)
        );
    }
}

#[cfg(test)]
mod neon41710_a_tests {
    use super::*;
    #[test]
    fn m7_stray_quote_does_not_flip_page() {
        // Prior object sets any_open_before; the stray unmatched
        // quote then hid the real object's braces from the stack
        // sweep (in_str flipped for the rest of the page).
        let page = "{\"a\":1}\n<p>he said \"hello</p>\n{\"fraud\":true,\"score\":42}";
        assert_eq!(scamalytics_score(page), Some(42));
    }
}

#[cfg(test)]
mod perf_ripestat_tests {
    use super::*;
    use crate::transport::HttpResponse;

    struct SlowRipestat;
    impl Transport for SlowRipestat {
        fn get(&self, req: &HttpRequest) -> Result<HttpResponse, String> {
            std::thread::sleep(Duration::from_millis(400));
            let body = if req.url.contains("prefix-overview") {
                r#"{"data":{"asns":[{"asn":15169}],"announced":true}}"#
            } else if req.url.contains("routing-history") {
                r#"{"data":{"by_origin":[{"prefixes":[{"timelines":[{"starttime":"2010-01-01T00:00:00","full_peers_seeing":42}]}]}]}}"#
            } else {
                return Err(format!("unexpected url {}", req.url));
            };
            Ok(HttpResponse {
                status: 200,
                final_url: req.url.clone(),
                headers: Vec::new(),
                body: body.as_bytes().into(),
                complete: true,
                cache_gen: 0,
            })
        }
    }

    #[test]
    fn ripestat_two_hops_run_in_parallel() {
        // Each hop sleeps 400ms: serial would take >=800ms,
        // parallel ~400ms. Merged output must be unchanged.
        let client = HttpClient::new(SlowRipestat);
        let ctx = Ctx {
            client: &client,
            lang: Lang::En,
            deadline: None,
        };
        let t0 = Instant::now();
        let v = ripestat(&ctx, "8.8.8.8", "2027-01-02T00:00:00Z");
        let elapsed = t0.elapsed();
        assert!(elapsed < Duration::from_millis(700), "{elapsed:?} serial?");
        assert_eq!(v["ok"], json!(true), "{v}");
        assert_eq!(v["asn"], json!(15169), "{v}");
        assert_eq!(v["announced"], json!(true), "{v}");
        assert_eq!(v["visibility"], json!("42"), "{v}");
        assert_eq!(v["first_seen"], json!("2010-01-01"), "{v}");
        assert!(v.get("partial").is_none(), "{v}");
    }
}
