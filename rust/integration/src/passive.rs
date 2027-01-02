//! Split from main.rs (Neon review: 9 modules).
use super::*;

/// OPT-11: progress redraws only on a real terminal; piped/
/// redirected stderr got \r spam (and a 40-space clear line).
fn progress_visible(json_mode: bool, stderr_is_terminal: bool) -> bool {
    !json_mode && stderr_is_terminal
}
pub(crate) fn system_nameservers() -> Vec<IpAddr> {
    system_nameservers_for(false)
}

#[cfg(not(windows))]
fn parse_resolv_conf(path: &str) -> Vec<IpAddr> {
    let mut out = Vec::new();
    if let Ok(text) = std::fs::read_to_string(path) {
        for line in text.lines() {
            let line = line.trim();
            // Keyword must be a whole word ("nameserverx" is not it);
            // dedup non-consecutive repeats too (dedup() only merges
            // adjacent), else unlock checks retry the same NS 3x.
            if let Some(rest) = line.strip_prefix("nameserver")
                && rest.starts_with([' ', '\t'])
                && let Some(tok) = rest.split_whitespace().next()
                && let Ok(ip) = tok.split('%').next().unwrap_or(tok).parse::<IpAddr>()
                && !out.contains(&ip)
            {
                out.push(ip);
            }
        }
    }
    out
}

#[cfg(all(test, not(windows)))]
fn ns_is_global(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            !v4.is_private()
                && !v4.is_loopback()
                && !v4.is_link_local()
                && !v4.is_unspecified()
                && !v4.is_multicast()
                && !v4.is_broadcast()
                && !v4.is_documentation()
                // H5: align with leg-scoring ip.rs strict global:
                // 100.64/10 CGNAT, 198.18/15 benchmark, 192.0.0/24,
                // 240/4 reserved are not global nameservers.
                && !(v4.octets()[0] == 100 && (64..128).contains(&v4.octets()[1]))
                && !(v4.octets()[0] == 198 && (18..20).contains(&v4.octets()[1]))
                && !(v4.octets()[0] == 192 && v4.octets()[1] == 0 && v4.octets()[2] == 0)
                && v4.octets()[0] < 240
        }
        // DS2: strict global via the shared registry table
        // (2001:db8::/32 documentation, 100::/64 discard,
        // 2001::/23 special, reserved space are not usable NS).
        IpAddr::V6(v6) => {
            acheck_leg_scoring::ip::v6_is_global(v6)
                && !acheck_leg_scoring::ip::v6_is_reserved(v6)
                && !acheck_leg_scoring::ip::v6_is_multicast(v6)
                && !acheck_leg_scoring::ip::v6_is_site_local(v6)
        }
    }
}

/// Route probe (ML-04, parity with Python _has_route_to): UDP
/// connect only does a routing lookup, sends nothing.
fn has_route_to(ip: IpAddr) -> bool {
    let bind: &str = if ip.is_ipv6() { "[::]:0" } else { "0.0.0.0:0" };
    std::net::UdpSocket::bind(bind)
        .and_then(|s| s.connect((ip, 53)))
        .is_ok()
}

/// H1 (Neon v4.17.16): classify a candidate nameserver.
/// The old `basic && (!ns_is_global || has_route)` inverted for
/// special ranges: ns_is_global excludes documentation / discard /
/// 2001::/23 / 192.0.2.0/24 / 198.18.0.0/15 / 240.0.0.0/4, so
/// `!ns_is_global` was true and they were waved through with no
/// route check at all. Only legitimate local ranges (RFC1918,
/// loopback, CGNAT, ULA) skip the route probe; documentation /
/// discard / reserved / benchmark / site-local / link-local /
/// multicast / unspecified / broadcast are rejected outright;
/// everything else must be public unicast AND routable.
#[derive(Debug, PartialEq, Eq)]
enum NsClass {
    Reject,
    Local,
    Global,
}
fn ns_class(ip: IpAddr) -> NsClass {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            if v4.is_unspecified()
                || v4.is_multicast()
                || v4.is_link_local()
                || v4.is_broadcast()
                || v4.is_documentation()
                || o[0] == 0 // 0.0.0.0/8 "this host"
                || (o[0] == 198 && (o[1] & 0xfe) == 18) // 198.18.0.0/15 benchmark
                || o[0] >= 240 // 240.0.0.0/4 reserved (incl. broadcast)
                || (o[0] == 192 && o[1] == 0 && o[2] == 0 && o[3] != 9 && o[3] != 10)
                || (o[0] == 192 && o[1] == 88 && o[2] == 99)
            // 192.88.99.0/24 deprecated
            {
                NsClass::Reject
            } else if v4.is_private()
                || v4.is_loopback()
                || (o[0] == 100 && (64..128).contains(&o[1]))
            // CGNAT 100.64.0.0/10
            {
                NsClass::Local
            } else if acheck_leg_scoring::ip::is_public_unicast(ip) {
                NsClass::Global
            } else {
                NsClass::Reject
            }
        }
        IpAddr::V6(v6) => {
            // v4-mapped: judge the embedded IPv4 address.
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return ns_class(IpAddr::V4(mapped));
            }
            let s = v6.segments();
            if v6.is_unspecified()
                || v6.is_multicast()
                || (s[0] & 0xffc0) == 0xfe80 // link-local (unscoped)
                || (s[0] & 0xffc0) == 0xfec0
            // site-local
            {
                NsClass::Reject
            } else if v6.is_loopback() || (s[0] & 0xfe00) == 0xfc00 {
                NsClass::Local // ::1, ULA fc00::/7
            } else if acheck_leg_scoring::ip::is_public_unicast(ip) {
                // is_public_unicast already excludes 2001:db8::/32,
                // 100::/64, 2001::/23 (minus its global exceptions),
                // 3fff::/20, reserved space outside 2000::/3, etc.
                NsClass::Global
            } else {
                NsClass::Reject
            }
        }
    }
}
fn ns_usable(ip: IpAddr) -> bool {
    match ns_class(ip) {
        NsClass::Reject => false,
        NsClass::Local => true,
        NsClass::Global => has_route_to(ip),
    }
}

pub(crate) fn system_nameservers_for(v6_mode: bool) -> Vec<IpAddr> {
    #[allow(unused_assignments)]
    let mut ns: Vec<IpAddr> = Vec::new();
    #[cfg(windows)]
    {
        // A2: absolute System32 path — bare "ipconfig" searches
        // the application/current directory first on Windows.
        let ipconfig = format!(
            "{}\\System32\\ipconfig.exe",
            std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".into())
        );
        if let Some(text) = run_cmd_timeout(&ipconfig, &["/all"], 4) {
            let mut in_dns = false;
            for line in text.lines() {
                if line.contains("DNS") {
                    in_dns = true;
                    if let Some((_, cand)) = line.split_once(':') {
                        let cand = cand.trim().split('%').next().unwrap_or("");
                        if let Ok(ip) = cand.parse::<IpAddr>() {
                            ns.push(ip);
                        }
                    }
                } else if in_dns {
                    let cand = line.trim();
                    if cand.is_empty() {
                        in_dns = false;
                        continue;
                    }
                    let tok = cand.split_whitespace().next().unwrap_or("");
                    if let Ok(ip) = tok.split('%').next().unwrap_or(tok).parse::<IpAddr>() {
                        ns.push(ip);
                    } else if line.contains(':') {
                        in_dns = false;
                    }
                }
            }
        }
    }
    #[cfg(not(windows))]
    {
        ns = parse_resolv_conf("/etc/resolv.conf");
        // systemd-resolved stub (F-34): splice real upstreams in
        // place of any 127.0.0.53 entry (not only the exact
        // [127.0.0.53] list — a stub plus a user NS still sent
        // unlock checks to the stub first). No upstream found:
        // keep the stub as fallback rather than dropping DNS.
        if ns.iter().any(|ip| ip.to_string() == "127.0.0.53") {
            let mut up: Vec<IpAddr> = Vec::new();
            for rp in [
                "/run/systemd/resolve/resolv.conf",
                "/run/systemd/resolve/stub-resolv.conf",
            ] {
                // S13-01: usability-filter upstreams before
                // deciding to replace the stub; all-unusable
                // upstreams keep the working stub fallback.
                up = parse_resolv_conf(rp)
                    .into_iter()
                    .filter(|ip| !ip.is_loopback() && ns_usable(*ip))
                    .collect();
                if !up.is_empty() {
                    break;
                }
            }
            if !up.is_empty() {
                let mut spliced: Vec<IpAddr> = Vec::new();
                for ip in ns {
                    if ip.to_string() == "127.0.0.53" {
                        for u in &up {
                            if !spliced.contains(u) {
                                spliced.push(*u);
                            }
                        }
                    } else if !spliced.contains(&ip) {
                        spliced.push(ip);
                    }
                }
                ns = spliced;
            }
        }
        // S13-04: fall back to scutil when no *usable* resolver
        // remains, not only when the raw list is empty.
        #[cfg(target_os = "macos")]
        if !ns.iter().any(|ip| ns_usable(*ip))
            && let Some(text) = run_cmd_timeout("/usr/sbin/scutil", &["--dns"], 4)
        {
            for line in text.lines() {
                let line = line.trim();
                if line.starts_with("nameserver[")
                    && let Some((_, cand)) = line.split_once(':')
                {
                    let cand = cand.trim().split('%').next().unwrap_or("");
                    if let Ok(ip) = cand.parse::<IpAddr>() {
                        ns.push(ip);
                    }
                }
            }
        }
    }
    ns.retain(|ip| ns_usable(*ip));
    {
        let mut seen = std::collections::HashSet::new();
        ns.retain(|ip| seen.insert(*ip));
    }
    if ns.is_empty() {
        // Pure-IPv6 host (no IPv4 route): IPv4 public DNS is
        // unreachable, fall back to IPv6 public DNS (ML-04).
        if v6_mode || !has_route_to("1.1.1.1".parse().unwrap()) {
            return vec![
                "2606:4700:4700::1111".parse().unwrap(),
                "2001:4860:4860::8888".parse().unwrap(),
            ];
        }
        return vec!["1.1.1.1".parse().unwrap(), "8.8.8.8".parse().unwrap()];
    }
    ns
}

/// S13-02: PTR honoring the shared collect deadline; no query is
/// started at/after it and the resolver timeout is clamped to it.
pub(crate) fn ptr_result_deadline(ip: IpAddr, deadline: std::time::Instant) -> Value {
    let remain = deadline.saturating_duration_since(std::time::Instant::now());
    if remain.is_zero() {
        return json!({"ok": false, "err": "PTR query timeout"});
    }
    ptr_result_timeout(
        ip,
        remain.min(Duration::from_millis(2500)),
        ptr_budget(remain),
    )
}

/// PERF (legD B2): the whole PTR+FCrDNS chain budget aligns to
/// the collect deadline (capped at the baseline 12s chain
/// budget). Before, ptr_check always granted itself 12s from
/// call time, so a PTR started with 2.5s of collect budget left
/// kept querying ~9.5s past the deadline in a detached worker.
fn ptr_budget(remain: Duration) -> Duration {
    remain.min(dns::PTR_CHECK_BUDGET)
}

fn ptr_result_timeout(ip: IpAddr, timeout: Duration, budget: Duration) -> Value {
    if let Some(doc) = replay_doc()
        && let Some(ptr) = doc.get("ptr")
    {
        let mut v = ptr.clone();
        if v.get("ok").and_then(|x| x.as_bool()) == Some(true)
            && v.get("ts").is_none()
            && let Some(o) = v.as_object_mut()
        {
            o.insert("ts".into(), json!(providers::now_iso()));
        }
        return v;
    }
    let resolver = dns::UdpResolver {
        // H4: an IPv6 PTR on a v6-only host must not fall back to
        // IPv4 public DNS (unreachable there).
        servers: system_nameservers_for(ip.is_ipv6()),
        timeout,
    };
    normalize_ptr_result(dns::ptr_check_budget(&resolver, ip, budget))
}

/// M5 (legA): keep the leg's original failure err. The old code
/// rewrote every PTR/FCrDNS failure to "PTR query timeout", so
/// NXDOMAIN/SERVFAIL/forward failures were indistinguishable from
/// a real timeout (and source-probe held them as transient).
/// Only a missing/empty err gets a generic failure label; the
/// deadline path in ptr_result_deadline still reports timeout.
fn normalize_ptr_result(mut v: Value) -> Value {
    if v.get("ok").and_then(|x| x.as_bool()) == Some(false) {
        let has_err = v
            .get("err")
            .and_then(|x| x.as_str())
            .is_some_and(|e| !e.trim().is_empty());
        if !has_err && let Some(o) = v.as_object_mut() {
            o.insert("err".into(), json!("PTR query failed"));
        }
    } else if let Some(o) = v.as_object_mut() {
        o.insert("ts".into(), json!(providers::now_iso()));
    }
    v
}

pub(crate) fn fetch_coordgeo(app: &App, lat: f64, lon: f64, timeout: Duration) -> Option<Value> {
    let lang_code = match app.lang {
        Lang::Zh => "zh-CN",
        Lang::ZhTw => "zh-TW",
        Lang::Ja => "ja",
        Lang::Ru => "ru",
        Lang::Fa => "fa",
        Lang::En => "en",
    };
    let url = format!(
        "https://nominatim.openstreetmap.org/reverse?lat={}&lon={}&format=json&zoom=3&accept-language={}",
        fmt_coord(lat),
        fmt_coord(lon),
        lang_code
    );
    let mut req =
        HttpRequest::get(url).header("User-Agent", &acheck_leg_network::transport::ua_tool());
    req.timeout = timeout;
    req.attempts = 1;
    let resp = app.client.get_raw(&req).ok()?;
    if resp.status != 200 || !resp.complete {
        return None;
    }
    let d: Value = serde_json::from_slice(&resp.body).ok()?;
    let addr = d.get("address")?;
    // F-15: upstream text through clean_str (terminal escapes /
    // bidi in a Nominatim answer must not reach the report).
    let country = acheck_leg_scoring::value::clean_str(addr.get("country"));
    if country.is_empty() {
        return None;
    }
    let country = country
        .replace(';', "；")
        .split('；')
        .next()
        .unwrap_or("")
        .trim()
        .to_string();
    let cc = acheck_leg_scoring::value::clean_str(addr.get("country_code")).to_uppercase();
    Some(json!({"ok": true, "country": country, "cc": cc}))
}
/// PeeringDB ASN-type supplement (ipmint five-layer borrowing,
/// 2026-12-14 measured: AS4581=Cable/DSL/ISP vs Content for
/// Google/Cloudflare). Coordgeo precedent: single post-profile
/// lookup, excluded from completeness, failure returns None.
/// Anonymous read-only single ASN per PeeringDB AUP.
pub(crate) fn fetch_peeringdb(app: &App, asn: u32, timeout: Duration) -> Option<Value> {
    let url = format!("https://www.peeringdb.com/api/net?asn={asn}");
    let mut req =
        HttpRequest::get(url).header("User-Agent", &acheck_leg_network::transport::ua_tool());
    req.timeout = timeout;
    req.attempts = 1;
    let resp = app.client.get_raw(&req).ok()?;
    if resp.status != 200 || !resp.complete {
        return None;
    }
    let d: Value = serde_json::from_slice(&resp.body).ok()?;
    parse_peeringdb(&d, asn)
}

/// M4 (legA): bind the row to the requested ASN. Taking data[0]
/// unchecked would attribute another ASN's info_types to this
/// profile if upstream ignored the query or returned a wrong
/// row. Mismatch or a missing/unparseable asn returns None.
fn parse_peeringdb(d: &Value, asn: u32) -> Option<Value> {
    let r = d.get("data")?.as_array()?.first()?;
    let row_asn = match r.get("asn") {
        Some(Value::Number(n)) => n.as_u64(),
        Some(Value::String(s)) => s.trim().parse::<u64>().ok(),
        _ => None,
    };
    if row_asn != Some(u64::from(asn)) {
        return None;
    }
    let mut types: Vec<String> = match r.get("info_types") {
        Some(Value::Array(a)) => a
            .iter()
            .take(8)
            .map(|t| acheck_leg_scoring::value::clean_str(Some(t)))
            .filter(|t| !t.is_empty())
            .collect(),
        _ => Vec::new(),
    };
    if types.is_empty() {
        let t = acheck_leg_scoring::value::clean_str(r.get("info_type"));
        if !t.is_empty() {
            types.push(t);
        }
    }
    if types.is_empty() {
        return None;
    }
    Some(json!({"ok": true,
        "name": acheck_leg_scoring::value::clean_str(r.get("name")),
        "info_types": types,
        "info_scope": acheck_leg_scoring::value::clean_str(r.get("info_scope")),
        "ts": providers::now_iso()}))
}

pub(crate) fn fmt_coord(x: f64) -> String {
    // Python str(float): scientific below 1e-4 / at 1e16+, with a
    // signed, at-least-two-digit exponent (S13-06).
    if x != 0.0 && (x.abs() < 1e-4 || x.abs() >= 1e16) {
        let s = format!("{x:e}");
        if let Some((mant, exp)) = s.split_once('e')
            && let Ok(e) = exp.parse::<i32>()
        {
            return format!("{mant}e{e:+03}");
        }
        return s;
    }
    if x == x.trunc() && x.abs() < 1e16 {
        format!("{x:.1}")
    } else {
        format!("{x}")
    }
}

/// M6 (legA): passive total budget. Collect keeps its baseline
/// 30s cap, but coordgeo/PeeringDB after it share whatever is
/// left of a 34s total instead of always adding ~4s on top
/// (34s was the old worst case; it is now the cap, and a caller
/// with a tighter total deadline — proxy diag — shrinks both
/// phases). Fast paths are unchanged: providers that finish
/// early leave the post phase its full 4s.
pub(crate) const PASSIVE_TOTAL_BUDGET: Duration = Duration::from_secs(34);
const PASSIVE_COLLECT_CAP: Duration = Duration::from_secs(30);
const PASSIVE_POST_CAP: Duration = Duration::from_secs(4);

/// Collect share of a passive total budget: reserve the post
/// phase min(4s, total/8) so a shortened total (proxy diag)
/// still leaves coordgeo/PeeringDB a slice, and never let
/// collect exceed its 30s baseline cap.
fn passive_collect_budget(total: Duration) -> Duration {
    let total = total.min(PASSIVE_TOTAL_BUDGET);
    let reserve = PASSIVE_POST_CAP.min(total / 8);
    total.saturating_sub(reserve).min(PASSIVE_COLLECT_CAP)
}

/// Post-collect fetch timeout from the time left to the total
/// deadline; None (skip the fetch) once the budget is spent.
fn passive_post_timeout(remain: Duration) -> Option<Duration> {
    if remain.is_zero() {
        None
    } else {
        Some(remain.min(PASSIVE_POST_CAP))
    }
}

/// M1 (legA): one provider's panic becomes its structured
/// failure; the shared worker survives to take the next job
/// (before, each panic permanently shrank the worker pool).
fn provider_result_or_panic(f: impl FnOnce() -> Value) -> Value {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(f))
        .unwrap_or_else(|_| json!({"ok": false, "err": "panic"}))
}

/// H1 (legA): passive is the main result — a panic anywhere in
/// it must surface as a structured error + caller failure, never
/// as an empty-but-successful report. Callers map None to their
/// non-zero exit / error line.
pub(crate) fn run_passive_guarded(app: &App, ip: IpAddr, json_mode: bool) -> Option<Value> {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        run_passive(app, ip, json_mode)
    }))
    .ok()
}

pub(crate) fn passive_panic_error() -> Value {
    json!({"error": "internal panic in passive section"})
}

/// Concurrent pool (collect timeout 30s). PERF (2027-01-02
/// legC Monte Carlo, 4000 rounds on S1-measured latencies):
/// 24 workers vs the baseline 14 — healthy makespan unchanged
/// (critical path is the slowest source), degraded scenarios
/// (15% hard failures) recover 0.8-2.6s of median makespan and
/// far fewer sources are skipped unstarted at the deadline.
/// Per-source concurrency stays 1; only more distinct sources
/// run at once, so no single upstream sees extra load.
/// Late results after deadline are dropped; unstarted -> skipped set.
pub(crate) fn run_passive(app: &App, ip: IpAddr, json_mode: bool) -> Value {
    run_passive_deadline(
        app,
        ip,
        json_mode,
        std::time::Instant::now() + PASSIVE_TOTAL_BUDGET,
    )
}

pub(crate) fn run_passive_deadline(
    app: &App,
    ip: IpAddr,
    json_mode: bool,
    total_deadline: std::time::Instant,
) -> Value {
    let start = std::time::Instant::now();
    // Never exceed the 34s single-stack cap even if a caller
    // hands over a later deadline.
    let total_deadline = total_deadline.min(start + PASSIVE_TOTAL_BUDGET);
    let defs = netprov::providers_for(ip);
    let total = defs.len();
    // S13-03: results carry their completion time so queued
    // pre-deadline results survive the collect loop exit.
    // DS2: payload+timestamp are recorded in a shared slot under
    // one lock (timestamp taken inside the lock); the channel is
    // only a wakeup. A worker preempted between finishing and
    // send() can no longer lose a pre-deadline result to the
    // collector dropping rx — the drain reads the slot.
    let slot: Arc<Mutex<std::collections::HashMap<String, (Value, std::time::Instant)>>> =
        Arc::new(Mutex::new(std::collections::HashMap::new()));
    let (tx, rx) = mpsc::channel::<String>();
    // baseline skipped semantics: only never-started (cancel() succeeded)
    // count as skipped; started-but-late = err "timeout", not skipped.
    let started: Arc<Mutex<BTreeSet<String>>> = Arc::new(Mutex::new(BTreeSet::new()));
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    // OPT-16: VecDeque pop_front is O(1); Vec::remove(0) memmoved
    // the remaining provider defs on every dispatch (same fix as
    // diag.rs S07-03). Order is unchanged (FIFO).
    let queue = Arc::new(Mutex::new(
        defs.iter()
            .copied()
            .collect::<std::collections::VecDeque<_>>(),
    ));
    // Collect deadline shared with every provider fetch: second
    // hops after it never fire (Ctx clamps per-attempt timeout).
    // M6: derived from the total budget, reserving the post
    // phase its slice (30s collect at the full 34s total).
    let collect_deadline =
        start + passive_collect_budget(total_deadline.saturating_duration_since(start));
    let workers = 24usize.min(total.max(1));
    let mut handles = Vec::new();
    for _ in 0..workers {
        let queue = queue.clone();
        let tx = tx.clone();
        let client = app.client.clone();
        let lang = app.lang;
        let started = started.clone();
        let stop = stop.clone();
        let slot = slot.clone();
        handles.push(std::thread::spawn(move || {
            loop {
                if stop.load(std::sync::atomic::Ordering::SeqCst) {
                    break;
                }
                let def = {
                    let mut q = queue.lock().unwrap_or_else(|e| e.into_inner());
                    q.pop_front()
                };
                let def = match def {
                    Some(d) => d,
                    None => break,
                };
                {
                    // Atomic vs the close-out clone: either this insert
                    // lands before it (started-but-late = timeout) or stop
                    // is already set and the job never starts (skipped).
                    // S13-02: also never start at/after the deadline,
                    // even before the collector sets stop.
                    let mut st = started.lock().unwrap_or_else(|e| e.into_inner());
                    if stop.load(std::sync::atomic::Ordering::SeqCst)
                        || std::time::Instant::now() >= collect_deadline
                    {
                        break;
                    }
                    st.insert(def.key.to_string());
                }
                // M1: catch per-provider panics so this worker
                // stays alive for the next queued provider.
                let res = provider_result_or_panic(|| {
                    if def.kind == netprov::Kind::Ptr {
                        ptr_result_deadline(ip, collect_deadline)
                    } else {
                        let ctx = providers::Ctx {
                            client: &client,
                            lang,
                            deadline: Some(collect_deadline),
                        };
                        providers::check_one(&ctx, def, ip)
                    }
                });
                {
                    let mut s = slot.lock().unwrap_or_else(|e| e.into_inner());
                    s.insert(def.key.to_string(), (res, std::time::Instant::now()));
                }
                let _ = tx.send(def.key.to_string());
            }
        }));
    }
    drop(tx);
    let deadline = collect_deadline;
    let mut sources_map: Map<String, Value> = Map::new();
    let mut done = 0usize;
    while done < total {
        let remain = deadline.saturating_duration_since(std::time::Instant::now());
        if remain.is_zero() {
            break;
        }
        match rx.recv_timeout(remain) {
            Ok(k) => {
                let got = slot.lock().unwrap_or_else(|e| e.into_inner()).remove(&k);
                if let Some((v, _done_at)) = got {
                    sources_map.insert(k, v);
                    done += 1;
                }
                if progress_visible(json_mode, std::io::stderr().is_terminal()) {
                    eprint!("\r{} {}/{}", t(app.lang, "checking"), done, total);
                    let _ = std::io::stderr().flush();
                }
            }
            Err(_) => break,
        }
    }
    // S13-03/DS2: drain the shared slot: completions recorded
    // at/before the deadline count even if their wakeup was
    // never received; later completions stay timeout.
    {
        let mut s = slot.lock().unwrap_or_else(|e| e.into_inner());
        for (k, (v, done_at)) in s.drain() {
            if done_at <= deadline && !sources_map.contains_key(&k) {
                sources_map.insert(k, v);
                done += 1;
            }
        }
    }
    let _ = done;
    if progress_visible(json_mode, std::io::stderr().is_terminal()) {
        eprint!("\r{}\r", " ".repeat(40));
    }
    // Drain: stop unstarted work and reap workers in a reaper thread
    // so timed-out providers cannot keep firing requests after return
    // or leak threads across menu rounds.
    stop.store(true, std::sync::atomic::Ordering::SeqCst);
    drop(rx);
    std::thread::spawn(move || {
        for h in handles {
            let _ = h.join();
        }
    });
    // Close-out (baseline _close_out_sources): sources_map already holds
    // completion-order insertions; missing keys append in submission
    // (registration) order. Never-started => skipped+cancelled set;
    // started-but-late => err "timeout" (not in skipped list).
    let started_set = started.lock().unwrap_or_else(|e| e.into_inner()).clone();
    let mut cancelled: BTreeSet<&str> = BTreeSet::new();
    for d in &defs {
        if !sources_map.contains_key(d.key) {
            if started_set.contains(d.key) {
                sources_map.insert(d.key.into(), json!({"ok": false, "err": "timeout"}));
            } else {
                cancelled.insert(d.key);
                sources_map.insert(d.key.into(), json!({"ok": false, "err": "skipped"}));
            }
        }
    }
    let sources_val = Value::Object(sources_map);
    let geo = geo_snapshot();
    let prof = build_unified_profile(
        &sources_val,
        Some(&ip.to_string()),
        geo.as_deref()
            .map(|g| g as &dyn acheck_leg_scoring::profile::GeoLookup),
    );
    let prof_j = profile_json(&prof);
    // M6: score before the post fetches (scoring does not depend
    // on coordgeo/PeeringDB) so its CPU time comes out of the
    // reserved slice instead of stacking after the total cap.
    let avail: Vec<ProviderRef> = defs
        .iter()
        .map(|d| ProviderRef {
            key: d.key,
            name: d.name,
        })
        .collect();
    let report = if ip.is_ipv6() {
        score_all_v6(&sources_val, &avail, &cancelled)
    } else {
        score_all_v4(&sources_val, &avail, &cancelled)
    };
    // coordgeo + PeeringDB in parallel (ML-09; Python submits both
    // to its pool). M6: both share the remaining total budget
    // (each capped at 4s as before); spent budget skips both.
    let post_timeout =
        passive_post_timeout(total_deadline.saturating_duration_since(std::time::Instant::now()));
    let (coordgeo, peeringdb) = match post_timeout {
        Some(timeout) => std::thread::scope(|s| {
            let cg = s.spawn(|| match (prof.latitude, prof.longitude) {
                (Some(lat), Some(lon)) => fetch_coordgeo(app, lat, lon, timeout),
                _ => None,
            });
            let pdb = s.spawn(|| prof.asn.and_then(|a| fetch_peeringdb(app, a, timeout)));
            (cg.join().unwrap_or(None), pdb.join().unwrap_or(None))
        }),
        None => (None, None),
    };
    let mut sources_final = sources_val;
    if let Some(cg) = coordgeo
        && let Some(o) = sources_final.as_object_mut()
    {
        o.insert("coordgeo".into(), cg);
    }
    if let Some(pdb) = peeringdb
        && let Some(o) = sources_final.as_object_mut()
    {
        o.insert("peeringdb".into(), pdb);
    }
    let assessment = acheck_leg_scoring::scoring::residential_assessment(&sources_final, &prof);
    let score_pair = |pts: Value, ev: &Vec<String>| json!([pts, ev]);
    let fraud_pts = match report.fraud.0 {
        Score::Int(i) => json!(i),
        Score::Float(f) => json!(f),
    };
    let comp = &report.completeness;
    // Geo dissent (after mirror-lineage dedup) caps confidence:
    // split city/region votes must not report confidence 100.
    let eff_confidence = comp.confidence.min(prof.geo_confidence_cap);
    // DeepSeek-1: insufficient data is unknown, not clean. Summary
    // consumers reading only cleanliness/combined_risk must see
    // null, never 100/0, when the verdict is insufficient.
    let insufficient = report.verdict == acheck_leg_scoring::scoring::Verdict::Insufficient;
    let summary_risk = if insufficient {
        Value::Null
    } else {
        json!(report.combined)
    };
    let summary_clean = if insufficient {
        Value::Null
    } else {
        json!(100 - report.combined)
    };
    let mut out = Map::new();
    out.insert("ip".into(), json!(ip.to_string()));
    // Schema symmetry: v6 reports always carried "ipv6": true and
    // v4 reports omitted the key. Emit it in both (false for v4)
    // instead of removing it, which would break schema-v1
    // consumers reading the key; ip_version remains authoritative.
    out.insert("ipv6".into(), json!(ip.is_ipv6()));
    out.insert("profile".into(), prof_j);
    out.insert("sources".into(), sources_final);
    out.insert(
        "scores".into(),
        json!({
            "threat": score_pair(json!(report.threat.0), &report.threat.1),
            "fraud": score_pair(fraud_pts, &report.fraud.1),
            "reputation": score_pair(json!(report.reputation.0), &report.reputation.1),
            "platform": score_pair(json!(report.platform.0), &report.platform.1),
            "combined": report.combined,
        }),
    );
    out.insert(
        "completeness".into(),
        json!({
            "pct": comp.pct, "ok": comp.ok, "total": comp.total,
            "failed": comp.failed, "rate_limited": comp.rate_limited,
            "skipped": comp.skipped, "confidence": eff_confidence,
        }),
    );
    out.insert("verdict".into(), json!(t(app.lang, report.verdict.key())));
    // Agent-facing structured summary (additive, schema v1): stable
    // enum codes instead of localized verdict text, so AI agents do
    // not parse display strings. Existing keys are unchanged.
    out.insert(
        "env_proxy_detected".into(),
        json!(crate::transport::env_proxy_detected()),
    );
    out.insert("schema_version".into(), json!(1));
    out.insert("tool_version".into(), json!(VERSION));
    out.insert("ip_version".into(), json!(if ip.is_ipv6() { 6 } else { 4 }));
    out.insert("verdict_code".into(), json!(report.verdict.code()));
    out.insert(
        "summary".into(),
        json!({
            "combined_risk": summary_risk,
            "cleanliness": summary_clean,
            "verdict_code": report.verdict.code(),
            "strong_signal": report.strong_signal,
            "ip_type": assessment.label,
            "native": assessment.native.map(|b| json!(b)).unwrap_or(Value::Null),
            "operator": assessment.operator.clone(),
            "attribution_conflict": assessment.conflict,
            "certainty": assessment.certainty,
            "confidence": eff_confidence,
            "completeness_pct": comp.pct,
            "sources_ok": comp.ok,
            "sources_total": comp.total,
        }),
    );
    out.insert("strong_signal".into(), json!(report.strong_signal));
    out.insert(
        "assessment".into(),
        json!({"label": assessment.label,
               "native": assessment.native.map(|b| json!(b)).unwrap_or(Value::Null),
               "evidence": assessment.evidence,
               "conflict": assessment.conflict,
               "operator": assessment.operator,
               "certainty": assessment.certainty,
               "uncertain": assessment.uncertain || insufficient
                   || assessment.label == "unknown"}),
    );
    out.insert("ts".into(), json!(providers::now_iso()));
    Value::Object(out)
}

// ---------- offline geo ----------

#[cfg(all(test, not(windows)))]
mod self_audit_tests {
    use super::*;
    #[test]
    fn resolv_conf_dedup_and_strict_keyword() {
        let dir = std::env::temp_dir().join(format!("acheck-resolv-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let f = dir.join("resolv.conf");
        std::fs::write(&f, "nameserver 1.1.1.1\nnameserver 8.8.8.8\nnameserver 1.1.1.1\nnameserverx 9.9.9.9\n# nameserver 9.9.9.9\n").unwrap();
        let ns = parse_resolv_conf(f.to_str().unwrap());
        assert_eq!(ns.len(), 2, "{ns:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }
    #[test]
    fn s13_05_broadcast_ns_not_usable() {
        assert!(!ns_usable("255.255.255.255".parse().unwrap()));
        assert!(!ns_usable("0.0.0.0".parse().unwrap()));
        assert!(ns_usable("127.0.0.53".parse().unwrap()));
    }
    #[test]
    fn h5_ns_is_global_excludes_special_ranges() {
        for ip in ["100.64.0.1", "198.18.0.1", "192.0.0.1", "240.0.0.1"] {
            assert!(!ns_is_global(ip.parse().unwrap()), "{ip}");
        }
        assert!(ns_is_global("8.8.8.8".parse().unwrap()));
    }
    #[test]
    fn s13_06_fmt_coord_python_float() {
        assert_eq!(fmt_coord(0.00001), "1e-05");
        assert_eq!(fmt_coord(0.000001), "1e-06");
        assert_eq!(fmt_coord(-0.00001), "-1e-05");
        assert_eq!(fmt_coord(0.0001), "0.0001");
        assert_eq!(fmt_coord(51.5074), "51.5074");
        assert_eq!(fmt_coord(180.0), "180.0");
        assert_eq!(fmt_coord(0.0), "0.0");
    }
    #[test]
    fn opt11_progress_only_on_terminal() {
        assert!(progress_visible(false, true));
        assert!(!progress_visible(false, false));
        assert!(!progress_visible(true, true));
        assert!(!progress_visible(true, false));
    }
    #[test]
    fn perf_ptr_budget_aligns_to_collect_deadline() {
        // Late start: chain budget is the remaining collect
        // budget, never the flat 12s (legD B2).
        assert_eq!(
            ptr_budget(Duration::from_millis(2500)),
            Duration::from_millis(2500)
        );
        assert_eq!(ptr_budget(Duration::ZERO), Duration::ZERO);
        // Early start: baseline 12s chain cap unchanged.
        assert_eq!(ptr_budget(Duration::from_secs(30)), dns::PTR_CHECK_BUDGET);
    }
    #[test]
    fn s13_02_ptr_past_deadline_starts_no_query() {
        let v = ptr_result_deadline(
            "8.8.8.8".parse().unwrap(),
            std::time::Instant::now() - Duration::from_secs(1),
        );
        assert_eq!(v.get("ok").and_then(|x| x.as_bool()), Some(false));
    }
}

#[cfg(test)]
mod neon41710_a_tests {
    use super::*;
    #[test]
    fn h1_special_ranges_rejected_local_exempt() {
        // Documentation / discard / special / benchmark / reserved:
        // rejected outright (old logic waved them through).
        for ip in [
            "192.0.2.1",
            "198.51.100.1",
            "203.0.113.1",
            "198.18.0.1",
            "198.19.255.1",
            "240.0.0.1",
            "192.0.0.1",
            "0.1.2.3",
            "169.254.1.1",
            "224.0.0.1",
            "2001:db8::1",
            "100::1",
            "2001::1",
            "2001:2::1",
            "3fff::1",
            "fe80::1",
            "fec0::1",
            "ff02::1",
            "::",
            "2002::1",
        ] {
            assert_eq!(ns_class(ip.parse().unwrap()), NsClass::Reject, "{ip}");
            assert!(!ns_usable(ip.parse().unwrap()), "{ip}");
        }
        // Legit local: no route probe needed.
        for ip in [
            "192.168.1.1",
            "10.0.0.1",
            "172.16.0.1",
            "127.0.0.53",
            "100.64.0.1",
            "100.127.255.1",
            "::1",
            "fd00::1",
            "fc12::1",
            "::ffff:192.168.1.1",
        ] {
            assert_eq!(ns_class(ip.parse().unwrap()), NsClass::Local, "{ip}");
            assert!(ns_usable(ip.parse().unwrap()), "{ip}");
        }
        // Global: route-checked class (usability depends on host).
        for ip in [
            "8.8.8.8",
            "1.1.1.1",
            "2606:4700:4700::1111",
            "2001:4860:4860::8888",
        ] {
            assert_eq!(ns_class(ip.parse().unwrap()), NsClass::Global, "{ip}");
        }
    }
}

#[cfg(test)]
mod lega_passive_tests {
    use super::*;

    #[test]
    fn lega_m1_provider_panic_becomes_structured_failure() {
        let v = provider_result_or_panic(|| panic!("provider boom"));
        assert_eq!(v, json!({"ok": false, "err": "panic"}));
        // Normal results pass through untouched (worker continues).
        let ok = provider_result_or_panic(|| json!({"ok": true}));
        assert_eq!(ok, json!({"ok": true}));
    }

    #[test]
    fn lega_m4_peeringdb_row_must_match_requested_asn() {
        let row = |asn: Value| {
            json!({"data": [{"asn": asn, "name": "Example",
                             "info_types": ["NSP"], "info_scope": "Global"}]})
        };
        let hit = parse_peeringdb(&row(json!(64500)), 64500).expect("matching asn");
        assert_eq!(hit["info_types"], json!(["NSP"]));
        assert!(parse_peeringdb(&row(json!("64500")), 64500).is_some());
        // Wrong row / missing asn / unparseable asn: no attribution.
        assert!(parse_peeringdb(&row(json!(64501)), 64500).is_none());
        assert!(parse_peeringdb(&json!({"data": [{"info_types": ["NSP"]}]}), 64500).is_none());
        assert!(parse_peeringdb(&row(json!("AS64500")), 64500).is_none());
        assert!(parse_peeringdb(&json!({"data": []}), 64500).is_none());
    }

    #[test]
    fn lega_m5_ptr_failure_err_preserved_not_timeout() {
        for err in ["PTR query failed", "FCrDNS forward query failed"] {
            let v = normalize_ptr_result(json!({"ok": false, "err": err}));
            assert_eq!(v["err"], json!(err), "{err}");
        }
        // Missing err gets a generic failure, never a fake timeout.
        let v = normalize_ptr_result(json!({"ok": false}));
        assert_eq!(v["err"], json!("PTR query failed"));
        let v = normalize_ptr_result(json!({"ok": true, "ptr": "host.example"}));
        assert_eq!(v["ok"], json!(true));
        assert!(v.get("ts").is_some());
    }

    #[test]
    fn lega_m6_passive_total_budget_caps_collect_and_post() {
        // Full budget: baseline 30s collect + 4s post = 34s cap.
        assert_eq!(
            passive_collect_budget(Duration::from_secs(34)),
            Duration::from_secs(30)
        );
        // A later caller deadline never widens the single-stack cap.
        assert_eq!(
            passive_collect_budget(Duration::from_secs(120)),
            Duration::from_secs(30)
        );
        // Shortened total: post keeps a slice, collect shrinks.
        let collect = passive_collect_budget(Duration::from_secs(16));
        assert_eq!(collect, Duration::from_secs(14));
        assert!(collect < Duration::from_secs(16));
        assert_eq!(passive_collect_budget(Duration::ZERO), Duration::ZERO);
        // Post phase: full 4s when budget remains, shrinks with
        // the remainder, skipped once spent.
        assert_eq!(
            passive_post_timeout(Duration::from_secs(30)),
            Some(Duration::from_secs(4))
        );
        assert_eq!(
            passive_post_timeout(Duration::from_millis(1500)),
            Some(Duration::from_millis(1500))
        );
        assert_eq!(passive_post_timeout(Duration::ZERO), None);
    }
}
