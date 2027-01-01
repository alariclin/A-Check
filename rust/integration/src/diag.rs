//! Split from main.rs (Neon review: 9 modules).
use super::*;

pub(crate) fn resolver_ips_one(timeout: Duration) -> Vec<String> {
    // getaddrinfo("whoami.akamai.net",80,AF_INET) via system resolver,
    // bounded by timeout (thread + recv_timeout; late thread is detached).
    // Timed resolution; only public unicast answers count (Fake-IP
    // ranges such as 198.18.0.0/15 are not resolver egress evidence).
    match dns::resolve_timed("whoami.akamai.net", 80, timeout) {
        Ok(addrs) => addrs
            .into_iter()
            .filter(|a| a.is_ipv4() && egress::is_public_unicast(a.ip()))
            .take(1)
            .map(|a| a.ip().to_string())
            .collect(),
        Err(_) => Vec::new(),
    }
}
/// Neon-C: collect worker results under a hard deadline.
/// join() waited however long a wedged resolver thread took,
/// defeating dns_leak_check's 8s budget; late workers are
/// detached and their sends land in a dropped channel.
pub(crate) fn collect_bounded<T: Send + 'static>(
    jobs: Vec<Box<dyn FnOnce() -> T + Send>>,
    deadline: std::time::Instant,
) -> Vec<T> {
    let (tx, rx) = mpsc::channel::<T>();
    let n = jobs.len();
    for job in jobs {
        let tx = tx.clone();
        std::thread::spawn(move || {
            let _ = tx.send(job());
        });
    }
    drop(tx);
    let mut out = Vec::new();
    while out.len() < n {
        let Some(remain) = deadline.checked_duration_since(std::time::Instant::now()) else {
            break;
        };
        match rx.recv_timeout(remain) {
            Ok(v) => out.push(v),
            Err(_) => break,
        }
    }
    out
}
pub(crate) fn ip_asn_org(
    app: &App,
    ip: &str,
    timeout: Duration,
) -> (Option<Value>, Option<String>, Option<String>) {
    // Neon-C: an exhausted budget is unknown, never a zero
    // timeout handed to the transport (zero can mean unbounded
    // or an instant spurious failure depending on the leg).
    if timeout.is_zero() {
        return (None, None, None);
    }
    let mut req = HttpRequest::get(format!(
        "https://ipwho.is/{}?fields=ip,connection,country",
        ip.chars()
            .map(|c| match c {
                '%' => "%25".to_string(),
                '&' => "%26".into(),
                '#' => "%23".into(),
                '?' => "%3F".into(),
                '/' => "%2F".into(),
                _ => c.to_string(),
            })
            .collect::<String>()
    ));
    req.timeout = timeout;
    req.attempts = 1;
    req.use_cache = false;
    req.cap_bytes = 4096;
    let resp = match app.client.get_raw(&req) {
        Ok(r) if r.status == 200 => r,
        _ => return (None, None, None),
    };
    parse_ip_asn_org(resp.complete, &resp.body, ip)
}
/// A truncated (incomplete) body is never trusted, even if the
/// partial bytes happen to parse as JSON.
fn parse_ip_asn_org(
    complete: bool,
    body: &[u8],
    expect_ip: &str,
) -> (Option<Value>, Option<String>, Option<String>) {
    if !complete {
        return (None, None, None);
    }
    let d: Value = match serde_json::from_slice(body) {
        Ok(v) => v,
        Err(_) => return (None, None, None),
    };
    if d.get("success").and_then(|v| v.as_bool()) == Some(false) {
        return (None, None, None);
    }
    // SUPP-02: bind the answer to the queried IP. fields= now
    // requests ip, so a missing/null/mismatched echo is unknown,
    // never another address's ASN (resp_ip_ok alone passes on
    // absence, hence the explicit presence check).
    if d.get("ip").map(|v| v.is_null()).unwrap_or(true)
        || !acheck_leg_scoring::value::resp_ip_ok(&d, expect_ip)
    {
        return (None, None, None);
    }
    let conn = d.get("connection").cloned().unwrap_or(json!({}));
    (
        // S07-01/02: normalize ASN to a JSON number here so the
        // egress/resolver comparison never compares 64500 vs
        // "64500" as different, and bool/array/object/empty-string
        // values become None (unknown) instead of a fake ASN.
        conn.get("asn").and_then(normalize_asn).map(|n| json!(n)),
        conn.get("org")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string()),
        d.get("country")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string()),
    )
}
/// Valid ASN: integer 1..=4294967295, as JSON number or digit
/// string. Anything else (bool/array/object/float/empty/0) is None.
fn normalize_asn(v: &Value) -> Option<u64> {
    let n = match v {
        Value::Number(n) => n.as_u64()?,
        Value::String(s) => {
            let t = s.trim();
            if t.is_empty() || !t.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            t.parse::<u64>().ok()?
        }
        _ => return None,
    };
    (1..=4294967295).contains(&n).then_some(n)
}
pub(crate) fn dns_leak_check(app: &App, egress_ip: Option<IpAddr>) -> Value {
    dns_leak_check_deadline(
        app,
        egress_ip,
        std::time::Instant::now() + Duration::from_secs(8),
    )
}

/// M2 (legA): caller-bounded variant; proxy diag passes its
/// remaining total budget so this stage cannot stack a fresh
/// 8s on top of an already-spent diag.
pub(crate) fn dns_leak_check_deadline(
    app: &App,
    egress_ip: Option<IpAddr>,
    deadline: std::time::Instant,
) -> Value {
    let left = |d: std::time::Instant| d.saturating_duration_since(std::time::Instant::now());
    // N-06: callers already discovered egress; re-discovering it
    // here (and probing resolvers whose verdict cannot be judged
    // without egress) duplicated the whole egress round.
    let Some(egress_ip) = egress_ip else {
        return json!({"asn_mismatch": null, "verdict": "unknown",
            "detail": {"error": "egress unknown", "egress": null, "resolvers": []}});
    };
    let egress = egress_ip.to_string();
    // 3 concurrent probes
    let mut resolvers: Vec<String> = Vec::new();
    {
        let jobs: Vec<Box<dyn FnOnce() -> Vec<String> + Send>> = (0..3)
            .map(|_| {
                let t = left(deadline);
                Box::new(move || resolver_ips_one(t)) as Box<dyn FnOnce() -> Vec<String> + Send>
            })
            .collect();
        for ips in collect_bounded(jobs, deadline) {
            for ip in ips {
                if !resolvers.contains(&ip) {
                    resolvers.push(ip);
                }
            }
        }
    }
    let mut serial = 0;
    while resolvers.len() == 1 && serial < 2 && left(deadline) > Duration::from_secs(1) {
        serial += 1;
        for ip in resolver_ips_one(left(deadline)) {
            if !resolvers.contains(&ip) {
                resolvers.push(ip);
            }
        }
    }
    if resolvers.is_empty() {
        return json!({"asn_mismatch": null, "verdict": "unknown",
            "detail": {"error": "query failed", "egress": egress, "resolvers": resolvers}});
    }
    let (e_asn, e_org, e_cc) = ip_asn_org(app, &egress, left(deadline));
    // SUPP-02: without an egress ASN no resolver row can be judged
    // (mismatch needs both sides); the verdict was already
    // "unknown". Skip the N serial resolver lookups.
    if e_asn.is_none() {
        return json!({"asn_mismatch": null, "verdict": "unknown",
            "detail": {"egress": egress,
                "egress_asn": Value::Null,
                "egress_org": e_org.map(|v| json!(v)).unwrap_or(Value::Null),
                "egress_country": e_cc.map(|v| json!(v)).unwrap_or(Value::Null),
                "resolvers": []}});
    }
    let mut rows = Vec::new();
    let mut mismatch = false;
    let mut public_dns = false;
    let mut unknown = e_asn.is_none();
    for rip in &resolvers {
        let (r_asn, r_org, r_cc) = ip_asn_org(app, rip, left(deadline));
        let same: Option<bool> = match (&r_asn, &e_asn) {
            (Some(a), Some(b)) => {
                let mut same = a == b;
                let ec = e_cc.clone().unwrap_or_default().trim().to_lowercase();
                let rc = r_cc.clone().unwrap_or_default().trim().to_lowercase();
                if same && !ec.is_empty() && !rc.is_empty() && ec != rc {
                    same = false;
                }
                if !same {
                    // F-06 anycast: known public-DNS resolvers answer
                    // from many PoPs; the country ipwhois assigns the
                    // resolver IP is registration/anycast geography,
                    // not where the query was served. Requiring
                    // same-country misreported custom public DNS as a
                    // leak. Known public-DNS ASN alone = public_dns.
                    // Residual boundary (scope note): same-ASN/country
                    // cannot prove no leak (local ISP resolver under
                    // a same-ISP egress is indistinguishable), and
                    // probing is IPv4 system-resolver only.
                    let asn_num = a
                        .as_u64()
                        .or_else(|| a.as_str().and_then(|s| s.trim().parse::<u64>().ok()));
                    let is_public = matches!(asn_num, Some(13335 | 15169 | 19281 | 36692 | 209242));
                    if is_public {
                        public_dns = true;
                    } else {
                        mismatch = true;
                    }
                }
                Some(same)
            }
            _ => {
                unknown = true;
                None
            }
        };
        rows.push(json!({"resolver": rip,
            "asn": r_asn.unwrap_or(Value::Null),
            "org": r_org.map(|v| json!(v)).unwrap_or(Value::Null),
            "country": r_cc.map(|v| json!(v)).unwrap_or(Value::Null),
            "same_as_egress": same.map(|b| json!(b)).unwrap_or(Value::Null)}));
    }
    let asn_mismatch = if unknown && !mismatch {
        Value::Null
    } else {
        json!(mismatch)
    };
    let verdict = if mismatch {
        "mismatch"
    } else if unknown {
        "unknown"
    } else if public_dns {
        "public_dns"
    } else {
        "consistent"
    };
    json!({"asn_mismatch": asn_mismatch, "verdict": verdict,
        "detail": {"egress": egress,
            "egress_asn": e_asn.unwrap_or(Value::Null),
            "egress_org": e_org.map(|v| json!(v)).unwrap_or(Value::Null),
            "egress_country": e_cc.map(|v| json!(v)).unwrap_or(Value::Null),
            "resolvers": rows}})
}

pub(crate) fn tcp_ping_json(tcp: &tcp_ping::TcpPing) -> Value {
    let mut o = Map::new();
    o.insert("ok".into(), json!(tcp.ok));
    o.insert("sent".into(), json!(tcp.sent));
    o.insert("ok_count".into(), json!(tcp.ok_count));
    if let Some(e) = tcp.error_kind {
        o.insert("error_kind".into(), json!(e));
    }
    o.insert(
        "loss_pct".into(),
        tcp.loss_pct.map(|x| json!(x)).unwrap_or(Value::Null),
    );
    o.insert("total_ms".into(), json!(tcp.total_ms));
    o.insert(
        "min_ms".into(),
        tcp.min_ms.map(|x| json!(x)).unwrap_or(Value::Null),
    );
    o.insert(
        "avg_ms".into(),
        tcp.avg_ms.map(|x| json!(x)).unwrap_or(Value::Null),
    );
    o.insert(
        "max_ms".into(),
        tcp.max_ms.map(|x| json!(x)).unwrap_or(Value::Null),
    );
    o.insert(
        "jitter_ms".into(),
        tcp.jitter_ms.map(|x| json!(x)).unwrap_or(Value::Null),
    );
    o.insert("samples".into(), json!(tcp.samples));
    Value::Object(o)
}

// ---------- batch ----------
pub(crate) fn parse_batch_cli(spec: &str) -> (Vec<batch::Node>, Vec<Value>) {
    // Delegate to the leg parser: empty comma segments are skipped,
    // invalid line numbers keep their original 1-based positions.
    let (nodes, invalid) = batch::parse_batch(spec);
    (
        nodes,
        invalid
            .into_iter()
            .map(|(line, reason)| json!({"line": line, "reason": reason}))
            .collect(),
    )
}
pub(crate) fn batch_node_test_pool(nodes: &[batch::Node]) -> Vec<batch::BatchResult> {
    // pool=8 concurrent, rank usable-then-avg.
    // Total deadline: ceil(nodes/8) waves x 20s per-node worst case
    // (tcp resolve+5 pings, socks probe) + grace. Nodes not finished
    // by then report timeout instead of extending the run unbounded.
    let waves = nodes.len().div_ceil(8).max(1) as u64;
    let deadline = std::time::Instant::now() + Duration::from_secs(waves * 20 + 5);
    let (tx, rx) = mpsc::channel::<(usize, batch::BatchResult)>();
    // S07-03: VecDeque pop_front is O(1); Vec::remove(0) was O(n)
    // per dequeue inside the mutex (O(n^2) total).
    let queue = Arc::new(Mutex::new(
        nodes
            .iter()
            .cloned()
            .enumerate()
            .collect::<std::collections::VecDeque<_>>(),
    ));
    let mut handles = Vec::new();
    for _ in 0..8usize.min(nodes.len().max(1)) {
        let queue = queue.clone();
        let tx = tx.clone();
        handles.push(std::thread::spawn(move || {
            loop {
                if std::time::Instant::now() >= deadline {
                    break;
                }
                let node = {
                    let mut q = queue.lock().unwrap_or_else(|e| e.into_inner());
                    q.pop_front()
                };
                match node {
                    Some((i, n)) => {
                        let r = vec![batch::test_one_node(&n, 5)];
                        for x in r {
                            let _ = tx.send((i, x));
                        }
                    }
                    None => break,
                }
            }
        }));
    }
    drop(tx);
    let mut by_idx: std::collections::HashMap<usize, batch::BatchResult> =
        std::collections::HashMap::new();
    loop {
        if by_idx.len() >= nodes.len() {
            break;
        }
        let Some(remain) = deadline.checked_duration_since(std::time::Instant::now()) else {
            break;
        };
        match rx.recv_timeout(remain) {
            Ok((i, r)) => {
                by_idx.insert(i, r);
            }
            Err(_) => break,
        }
    }
    // Reap workers off-thread: a node mid-test at the deadline
    // finishes its bounded probe without blocking the report.
    std::thread::spawn(move || {
        for h in handles {
            let _ = h.join();
        }
    });
    let mut results: Vec<_> = nodes
        .iter()
        .enumerate()
        .map(|(i, n)| {
            by_idx.remove(&i).unwrap_or_else(|| batch::BatchResult {
                node: n.clone(),
                tcp: tcp_ping::stats_from_samples(&[], 5, 0, 0.0, Some("timeout")),
                socks5: None,
            })
        })
        .collect();
    results.sort_by(|a, b| {
        b.usable().cmp(&a.usable()).then(
            a.tcp
                .avg_ms
                .unwrap_or(1e9)
                .total_cmp(&b.tcp.avg_ms.unwrap_or(1e9)),
        )
    });
    results
}
/// Baseline `_sanitize_batch_results`: JSON node keeps host/port/proto
/// only (no label/user/pass/raw). The text table needs the label, so
/// callers pass `include_label=true` for display and false for JSON.
pub(crate) fn sanitize_batch(results: &[batch::BatchResult], include_label: bool) -> Vec<Value> {
    results
        .iter()
        .map(|r| {
            let mut o = Map::new();
            let mut node = batch::sanitized_node(&r.node);
            if !include_label && let Value::Object(ref mut m) = node {
                m.remove("label");
            }
            o.insert("node".into(), node);
            o.insert("tcp".into(), tcp_ping_json(&r.tcp));
            if let Some(p) = &r.socks5 {
                // Baseline batch socks5 order: ok/skipped/error/auth_unused/
                // latency/handshake/total for skipped+connect failures;
                // completed probes keep ok/latency/handshake/total/
                // auth_unused/error.
                let skipped = p.error.as_deref() == Some("tcp unreachable (probe skipped)");
                let err = p
                    .error
                    .as_deref()
                    .map(|e| json!(normalize_proxy_error(e)))
                    .unwrap_or(Value::Null);
                let lat = p.latency_ms.map(|x| json!(x)).unwrap_or(Value::Null);
                let hs = p.handshake_ms.map(|x| json!(x)).unwrap_or(Value::Null);
                let mut s = Map::new();
                s.insert("ok".into(), json!(p.ok));
                if skipped {
                    s.insert("skipped".into(), json!(true));
                }
                if skipped || p.latency_ms.is_none() {
                    s.insert("error".into(), err);
                    s.insert("auth_unused".into(), json!(p.auth_unused));
                    s.insert("latency_ms".into(), lat);
                    s.insert("handshake_ms".into(), hs);
                    s.insert("total_ms".into(), json!(p.total_ms));
                } else {
                    s.insert("latency_ms".into(), lat);
                    s.insert("handshake_ms".into(), hs);
                    s.insert("total_ms".into(), json!(p.total_ms));
                    s.insert("auth_unused".into(), json!(p.auth_unused));
                    s.insert("error".into(), err);
                }
                o.insert("socks5".into(), Value::Object(s));
            }
            Value::Object(o)
        })
        .collect()
}
pub(crate) fn batch_best_throughput(app: &App, results: &[batch::BatchResult]) {
    // baseline _batch_best_throughput: speed gate, first usable SOCKS5,
    // egress-family probe via proxy, proxy_speed_regions, text order
    // batch_tp_ok % (mbps, region); no usable => batch_tp_no_usable.
    // M17: find a usable SOCKS5 node BEFORE the speed-consent
    // prompt — asking (and caching consent) when nothing can be
    // tested wasted the prompt and, with the old shared decision,
    // pre-authorised later speed runs.
    let Some(r) = results
        .iter()
        .find(|r| r.usable() && r.node.proto == "socks5")
    else {
        println!("  {}", t(app.lang, "batch_tp_no_usable"));
        return;
    };
    if !speed_allowed_scenario(app, false, SPEED_PROXY) {
        println!("  {}", report::dim(t(app.lang, "speed_skipped")));
        return;
    }
    println!("{}", t(app.lang, "batch_tp_testing"));
    let mut efam: Option<u8> = None;
    for target in socks::PROXY_EGRESS_HOSTS {
        if let (Some(body), _, _) = tls_via_socks(
            &r.node.host,
            r.node.port,
            r.node.user.as_deref(),
            r.node.pass.as_deref(),
            target,
        ) && let Some(ip) = socks::parse_proxy_egress(&body)
        {
            efam = Some(if ip.is_ipv6() { 6 } else { 0 });
            break;
        }
    }
    let efam = efam.unwrap_or_else(|| {
        if r.node
            .host
            .parse::<IpAddr>()
            .map(|i| i.is_ipv6())
            .unwrap_or(false)
        {
            6
        } else {
            0
        }
    });
    let (_, tbest) = proxy_speed_regions(
        &r.node.host,
        r.node.port,
        r.node.user.as_deref(),
        r.node.pass.as_deref(),
        efam,
        &|_, _| {},
    );
    match tbest {
        Some((region, mbps)) => println!(
            "{}",
            report::green(&pct_format(
                t(app.lang, "batch_tp_ok"),
                &[
                    &format!("{mbps:.1}"),
                    &geo_l10n::loc_hub_name(app.lang, &region)
                ]
            ))
        ),
        None => println!("{}", report::red(t(app.lang, "batch_tp_fail"))),
    }
}

// ---------- shortcut / update ----------

#[cfg(test)]
mod neon5_tests {
    use super::*;
    #[test]
    fn parse_batch_cli_skips_empty_segments() {
        let (nodes, invalid) = parse_batch_cli("127.0.0.1:80,,127.0.0.1:81, ,");
        assert_eq!(nodes.len(), 2, "{nodes:?}");
        assert!(invalid.is_empty(), "{invalid:?}");
        let (nodes, invalid) = parse_batch_cli(",junk,");
        assert!(nodes.is_empty());
        assert_eq!(invalid.len(), 1, "{invalid:?}");
        assert_eq!(invalid[0]["line"], 2);
    }
    #[test]
    fn sanitize_batch_json_node_has_no_label() {
        let node = batch::parse_node_line("socks5://user:secret@127.0.0.1:1080").unwrap();
        let results = vec![batch::BatchResult {
            node,
            tcp: tcp_ping::TcpPing {
                ok: false,
                sent: 5,
                ok_count: 0,
                error_kind: Some("refused"),
                loss_pct: Some(100.0),
                total_ms: 1.0,
                min_ms: None,
                avg_ms: None,
                max_ms: None,
                jitter_ms: None,
                samples: Vec::new(),
            },
            socks5: None,
        }];
        let json_rows = sanitize_batch(&results, false);
        let node = &json_rows[0]["node"];
        assert!(node.get("label").is_none(), "{node}");
        assert!(node.get("user").is_none() && node.get("pass").is_none());
        let text_rows = sanitize_batch(&results, true);
        assert_eq!(text_rows[0]["node"]["label"], "socks5://***@127.0.0.1:1080");
    }
    #[test]
    fn ip_asn_org_rejects_incomplete_body() {
        let body = br#"{"success":true,"ip":"203.0.113.7","country":"US","connection":{"asn":64500,"org":"Example"}}"#;
        let (asn, org, cc) = parse_ip_asn_org(true, body, "203.0.113.7");
        assert_eq!(asn, Some(json!(64500)));
        assert_eq!(org.as_deref(), Some("Example"));
        assert_eq!(cc.as_deref(), Some("US"));
        assert_eq!(
            parse_ip_asn_org(false, body, "203.0.113.7"),
            (None, None, None)
        );
        // SUPP-02: mismatched or missing ip echo is unknown.
        assert_eq!(
            parse_ip_asn_org(true, body, "203.0.113.8"),
            (None, None, None)
        );
        let no_ip = br#"{"success":true,"country":"US","connection":{"asn":64500}}"#;
        assert_eq!(
            parse_ip_asn_org(true, no_ip, "203.0.113.7"),
            (None, None, None)
        );
    }

    #[test]
    fn s07_asn_normalization() {
        // Number and digit-string forms normalize identically.
        assert_eq!(normalize_asn(&json!(64500)), Some(64500));
        assert_eq!(normalize_asn(&json!("64500")), Some(64500));
        assert_eq!(normalize_asn(&json!(" 64500 ")), Some(64500));
        // Invalid shapes are unknown, never a comparable ASN.
        for v in [
            json!(true),
            json!([64500]),
            json!({"a": 1}),
            json!(""),
            json!("AS64500"),
            json!(0),
            json!(-1),
            json!(64500.5),
            json!(4294967296u64),
            Value::Null,
        ] {
            assert_eq!(normalize_asn(&v), None, "{v}");
        }
        // End-to-end parse: string ASN becomes numeric, bool -> None.
        let body =
            br#"{"success":true,"ip":"203.0.113.7","country":"US","connection":{"asn":"64500","org":"Example"}}"#;
        assert_eq!(
            parse_ip_asn_org(true, body, "203.0.113.7").0,
            Some(json!(64500))
        );
        let body = br#"{"success":true,"ip":"203.0.113.7","country":"US","connection":{"asn":true,"org":"Example"}}"#;
        assert_eq!(parse_ip_asn_org(true, body, "203.0.113.7").0, None);
    }
}

#[cfg(test)]
mod neon_c_tests {
    use super::*;
    #[test]
    fn neon_c_collect_bounded_hard_deadline() {
        let jobs: Vec<Box<dyn FnOnce() -> u8 + Send>> = vec![
            Box::new(|| 1),
            Box::new(|| {
                std::thread::sleep(Duration::from_secs(3));
                2
            }),
        ];
        let t0 = std::time::Instant::now();
        let out = collect_bounded(jobs, t0 + Duration::from_millis(300));
        assert!(t0.elapsed() < Duration::from_secs(2), "{:?}", t0.elapsed());
        assert_eq!(out, vec![1]);
    }
}
