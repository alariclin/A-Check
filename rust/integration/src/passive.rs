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
            if let Some(rest) = line.strip_prefix("nameserver") {
                if rest.starts_with([' ', '\t']) {
                    if let Some(tok) = rest.split_whitespace().next() {
                        if let Ok(ip) = tok.split('%').next().unwrap_or(tok).parse::<IpAddr>() {
                            if !out.contains(&ip) {
                                out.push(ip);
                            }
                        }
                    }
                }
            }
        }
    }
    out
}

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

fn ns_usable(ip: IpAddr) -> bool {
    // Drop site-local / unscoped link-local / unspecified / multicast,
    // and global NS with no local route to that address itself.
    let basic = match ip {
        // S13-05: broadcast is not a usable DNS server.
        IpAddr::V4(v4) => {
            !v4.is_unspecified() && !v4.is_multicast() && !v4.is_link_local() && !v4.is_broadcast()
        }
        IpAddr::V6(v6) => {
            !v6.is_unspecified()
                && !v6.is_multicast()
                && (v6.segments()[0] & 0xffc0) != 0xfe80
                && (v6.segments()[0] & 0xffc0) != 0xfec0
        }
    };
    basic && (!ns_is_global(ip) || has_route_to(ip))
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
        if !ns.iter().any(|ip| ns_usable(*ip)) {
            if let Some(text) = run_cmd_timeout("/usr/sbin/scutil", &["--dns"], 4) {
                for line in text.lines() {
                    let line = line.trim();
                    if line.starts_with("nameserver[") {
                        if let Some((_, cand)) = line.split_once(':') {
                            let cand = cand.trim().split('%').next().unwrap_or("");
                            if let Ok(ip) = cand.parse::<IpAddr>() {
                                ns.push(ip);
                            }
                        }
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
    ptr_result_timeout(ip, remain.min(Duration::from_millis(2500)))
}

fn ptr_result_timeout(ip: IpAddr, timeout: Duration) -> Value {
    if let Some(doc) = replay_doc() {
        if let Some(ptr) = doc.get("ptr") {
            let mut v = ptr.clone();
            if v.get("ok").and_then(|x| x.as_bool()) == Some(true) && v.get("ts").is_none() {
                if let Some(o) = v.as_object_mut() {
                    o.insert("ts".into(), json!(providers::now_iso()));
                }
            }
            return v;
        }
    }
    let resolver = dns::UdpResolver {
        servers: system_nameservers(),
        timeout,
    };
    let mut v = dns::ptr_check(&resolver, ip);
    // baseline err text on timeout
    if v.get("ok").and_then(|x| x.as_bool()) == Some(false) {
        if let Some(o) = v.as_object_mut() {
            o.insert("err".into(), json!("PTR query timeout"));
        }
    } else if let Some(o) = v.as_object_mut() {
        o.insert("ts".into(), json!(providers::now_iso()));
    }
    v
}

pub(crate) fn fetch_coordgeo(app: &App, lat: f64, lon: f64) -> Option<Value> {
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
        fmt_coord(lat), fmt_coord(lon), lang_code);
    let mut req =
        HttpRequest::get(url).header("User-Agent", &acheck_leg_network::transport::ua_tool());
    req.timeout = Duration::from_secs(4);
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
pub(crate) fn fetch_peeringdb(app: &App, asn: u32) -> Option<Value> {
    let url = format!("https://www.peeringdb.com/api/net?asn={asn}");
    let mut req =
        HttpRequest::get(url).header("User-Agent", &acheck_leg_network::transport::ua_tool());
    req.timeout = Duration::from_secs(4);
    req.attempts = 1;
    let resp = app.client.get_raw(&req).ok()?;
    if resp.status != 200 || !resp.complete {
        return None;
    }
    let d: Value = serde_json::from_slice(&resp.body).ok()?;
    let r = d.get("data")?.as_array()?.first()?;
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
        if let Some((mant, exp)) = s.split_once('e') {
            if let Ok(e) = exp.parse::<i32>() {
                return format!("{mant}e{e:+03}");
            }
        }
        return s;
    }
    if x == x.trunc() && x.abs() < 1e16 {
        format!("{x:.1}")
    } else {
        format!("{x}")
    }
}

/// Concurrent pool (baseline passive max_workers=14, collect timeout 30s).
/// Late results after deadline are dropped; unstarted -> skipped set.
pub(crate) fn run_passive(app: &App, ip: IpAddr, json_mode: bool) -> Value {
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
    let collect_deadline = std::time::Instant::now() + Duration::from_secs(30);
    let workers = 14usize.min(total.max(1));
    let mut handles = Vec::new();
    for _ in 0..workers {
        let queue = queue.clone();
        let tx = tx.clone();
        let client = app.client.clone();
        let lang = app.lang;
        let started = started.clone();
        let stop = stop.clone();
        let slot = slot.clone();
        handles.push(std::thread::spawn(move || loop {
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
            let res = if def.kind == netprov::Kind::Ptr {
                ptr_result_deadline(ip, collect_deadline)
            } else {
                let ctx = providers::Ctx {
                    client: &client,
                    lang,
                    deadline: Some(collect_deadline),
                };
                providers::check_one(&ctx, def, ip)
            };
            {
                let mut s = slot.lock().unwrap_or_else(|e| e.into_inner());
                s.insert(def.key.to_string(), (res, std::time::Instant::now()));
            }
            let _ = tx.send(def.key.to_string());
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
    // coordgeo + PeeringDB in parallel (ML-09; Python submits both
    // to its pool). Each has its own 4s cap inside fetch.
    let (coordgeo, peeringdb) = std::thread::scope(|s| {
        let cg = s.spawn(|| match (prof.latitude, prof.longitude) {
            (Some(lat), Some(lon)) => fetch_coordgeo(app, lat, lon),
            _ => None,
        });
        let pdb = s.spawn(|| prof.asn.and_then(|a| fetch_peeringdb(app, a)));
        (cg.join().unwrap_or(None), pdb.join().unwrap_or(None))
    });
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
    let mut sources_final = sources_val;
    if let Some(cg) = coordgeo {
        if let Some(o) = sources_final.as_object_mut() {
            o.insert("coordgeo".into(), cg);
        }
    }
    if let Some(pdb) = peeringdb {
        if let Some(o) = sources_final.as_object_mut() {
            o.insert("peeringdb".into(), pdb);
        }
    }
    let assessment = acheck_leg_scoring::scoring::residential_assessment(&sources_final, &prof);
    let score_pair = |pts: Value, ev: &Vec<String>| json!([pts, ev]);
    let fraud_pts = match report.fraud.0 {
        Score::Int(i) => json!(i),
        Score::Float(f) => json!(f),
    };
    let comp = &report.completeness;
    let mut out = Map::new();
    out.insert("ip".into(), json!(ip.to_string()));
    if ip.is_ipv6() {
        out.insert("ipv6".into(), json!(true));
    }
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
            "skipped": comp.skipped, "confidence": comp.confidence,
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
            "combined_risk": report.combined,
            "cleanliness": 100 - report.combined,
            "verdict_code": report.verdict.code(),
            "strong_signal": report.strong_signal,
            "ip_type": assessment.label,
            "native": assessment.native.map(|b| json!(b)).unwrap_or(Value::Null),
            "operator": assessment.operator.clone(),
            "attribution_conflict": assessment.conflict,
            "certainty": assessment.certainty,
            "confidence": comp.confidence,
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
               "uncertain": assessment.uncertain}),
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
    fn s13_02_ptr_past_deadline_starts_no_query() {
        let v = ptr_result_deadline(
            "8.8.8.8".parse().unwrap(),
            std::time::Instant::now() - Duration::from_secs(1),
        );
        assert_eq!(v.get("ok").and_then(|x| x.as_bool()), Some(false));
    }
}
