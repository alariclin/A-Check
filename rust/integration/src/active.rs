//! Split from main.rs (Neon review: 9 modules).
use super::*;

pub(crate) fn orig_tag(lang: Lang) -> &'static str {
    inline_template(lang, "L0006").unwrap_or("Orig?")
}

pub(crate) fn streaming_json(app: &App, family: Family) -> Value {
    let client = app.client.clone();
    // N-09: resolve/order system nameservers once per table,
    // not once per unlocked service (resolv.conf re-read +
    // route probes per service before).
    let unlock_ns = Arc::new(unlock_nameservers(family == Family::V6));
    // Unlock-type check runs inside each service thread right after
    // classify (baseline pool behaviour). DS2: ONE table-wide 10s
    // deadline, initialized at the first callback (starting it
    // before run_table let the probing phase eat the whole budget;
    // per-service deadlines let staggered services each renew it).
    let unlock_deadline = Arc::new(std::sync::OnceLock::<std::time::Instant>::new());
    let results = streaming::run_table(
        Arc::new(TransportShim(client)),
        family,
        10.0,
        orig_tag(app.lang),
        move |host| {
            // N-08: memoize per (host, family) for 60s; dual-stack
            // tables and menu repeats otherwise redo identical
            // DNS unlock probes.
            use std::sync::OnceLock;
            type MemoMap = std::collections::HashMap<(String, u8), (std::time::Instant, bool)>;
            static MEMO: OnceLock<Mutex<MemoMap>> = OnceLock::new();
            let memo = MEMO.get_or_init(|| Mutex::new(std::collections::HashMap::new()));
            let key = (host.to_string(), family.code());
            if let Some((at, v)) = memo
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .get(&key)
                .copied()
                && at.elapsed() < Duration::from_secs(60)
            {
                return if v { Some("native".to_string()) } else { None };
            }
            // DS2: env-proxied HTTP + direct-UDP DNS would leak
            // and misjudge native vs unknown; fail closed.
            if crate::transport::env_proxy_detected_for(&format!("https://{host}/")) {
                return None;
            }
            let deadline =
                *unlock_deadline.get_or_init(|| std::time::Instant::now() + UNLOCK_TOTAL_DEADLINE);
            let v = get_unlock_type_deadline_ns(host, family, deadline, &unlock_ns) == Some(true);
            // M16: never memoise a negative verdict produced by an
            // exhausted table deadline — it poisoned the second
            // (dual-stack / menu-repeat) table for 60s with a
            // timeout dressed as "not native". Positive verdicts
            // and negatives reached inside the budget still cache.
            if v || std::time::Instant::now() < deadline {
                let mut m = memo.lock().unwrap_or_else(|e| e.into_inner());
                m.retain(|_, (at, _)| at.elapsed() < Duration::from_secs(60));
                m.insert(key, (std::time::Instant::now(), v));
            }
            if v { Some("native".to_string()) } else { None }
        },
    );
    // method native iff unlocked AND DNS unlock-type check passes.
    let cats: [(&str, &[&str]); 3] = [
        (
            "video",
            &[
                "TikTok", "Disney+", "Netflix", "YouTube", "AmazonPV", "AppleTV+",
            ],
        ),
        (
            "ai",
            &["ChatGPT", "Gemini", "Claude", "Grok", "DeepSeek", "GitHub"],
        ),
        (
            "social",
            &["Reddit", "Instagram", "Facebook", "X", "Line", "WhatsApp"],
        ),
    ];
    // Unlock-type checks for every unlocked service run in parallel
    // under one total deadline (baseline runs them inside its parallel
    // streaming pool). Serially they cost up to ~12.5s per service.
    let native: BTreeSet<String> = results
        .iter()
        .filter(|r| r.unlock_type.as_deref() == Some("native"))
        .map(|r| r.name.clone())
        .collect();
    let mut out = Map::new();
    for (cat, names) in cats {
        let mut m = Map::new();
        for name in names {
            if let Some(r) = results.iter().find(|r| r.name == *name) {
                let method = if native.contains(&r.name) {
                    "native"
                } else {
                    "unknown"
                };
                m.insert(
                    r.name.clone(),
                    json!({
                        "status": t(app.lang, r.status.key()),
                        "region": r.region.trim_matches(|c| c == '[' || c == ']'),
                        "method": method
                    }),
                );
            }
        }
        out.insert(cat.into(), Value::Object(m));
    }
    Value::Object(out)
}

/// Adapter so streaming::run_table can take Arc<dyn>-style transport.
pub(crate) struct TransportShim(pub Arc<HttpClient<AnyTransport>>);
impl acheck_leg_network::transport::Transport for TransportShim {
    fn get(
        &self,
        req: &HttpRequest,
    ) -> Result<acheck_leg_network::transport::HttpResponse, String> {
        self.0.get_raw(req)
    }
}

/// Total budget for all unlock-type checks in one streaming table:
/// baseline worst case per service is 3 system-NS tries x 2.5s + the
/// public pair in parallel x 2.5s = 10s; running services in parallel
/// under this single deadline preserves that worst case for the table
/// instead of multiplying it by the unlocked-service count.
pub(crate) const UNLOCK_TOTAL_DEADLINE: Duration = Duration::from_secs(10);

/// Baseline get_unlock_type: system NS (first 3 that respond) vs public pair
/// (1.1.1.1/8.8.8.8, v6 pair when family==6); prefix overlap v4 /24, v6 /64
/// (v4-mapped unwrapped) => Some(true), else None (never false).
/// Each query timeout is capped by the time left to `deadline`.
/// System nameservers ordered same-family first (IPv6 unlock checks
/// must not spend their 3 tries on IPv4-only resolvers / v4 fallback).
pub(crate) fn unlock_nameservers(v6: bool) -> Vec<IpAddr> {
    unlock_ns_order(system_nameservers_for(v6), v6)
}
pub(crate) fn unlock_ns_order(mut ns: Vec<IpAddr>, v6: bool) -> Vec<IpAddr> {
    ns.sort_by_key(|ip| ip.is_ipv6() != v6);
    ns
}
#[cfg(test)]
pub(crate) fn get_unlock_type_deadline(
    domain: &str,
    family: Family,
    deadline: std::time::Instant,
) -> Option<bool> {
    let ns = unlock_nameservers(family == Family::V6);
    get_unlock_type_deadline_ns(domain, family, deadline, &ns)
}
pub(crate) fn get_unlock_type_deadline_ns(
    domain: &str,
    family: Family,
    deadline: std::time::Instant,
    sys_ns_list: &[IpAddr],
) -> Option<bool> {
    let v6 = family == Family::V6;
    let qtype = if v6 { dns::QTYPE_AAAA } else { dns::QTYPE_A };
    let public: [IpAddr; 2] = if v6 {
        [
            "2606:4700:4700::1111".parse().unwrap(),
            "2001:4860:4860::8888".parse().unwrap(),
        ]
    } else {
        ["1.1.1.1".parse().unwrap(), "8.8.8.8".parse().unwrap()]
    };
    let query = |server: IpAddr| -> Option<Vec<String>> {
        let remain = deadline.checked_duration_since(std::time::Instant::now())?;
        if remain.is_zero() {
            return None;
        }
        let timeout = Duration::from_millis(2500).min(remain);
        let r = dns::query_udp(server, domain, qtype, timeout)?;
        // F-23: SERVFAIL/NXDOMAIN/other rcode and empty answers
        // are not a verdict — the caller keeps trying the next
        // nameserver instead of breaking on the first response
        // and reporting method=unknown for a native unlock.
        if r.rcode != 0 {
            return None;
        }
        let ips: Vec<String> = r
            .answers
            .iter()
            .filter(|a| a.qtype == qtype && !a.malformed)
            .filter_map(|a| a.text.clone())
            .filter(|t| t.parse::<IpAddr>().is_ok())
            .collect();
        if ips.is_empty() { None } else { Some(ips) }
    };
    let mut sys_ns = None;
    let mut sys_ips: Vec<String> = Vec::new();
    for cand in sys_ns_list.iter().copied().take(3) {
        if let Some(ips) = query(cand) {
            sys_ns = Some(cand);
            sys_ips = ips;
            break;
        }
    }
    let sys_ns = sys_ns?;
    // Public pair in parallel (baseline OPT-02), skipping the system NS
    // itself (self-compare guard: only the other public resolver counts).
    let targets: Vec<IpAddr> = public.into_iter().filter(|p| *p != sys_ns).collect();
    let mut pub_ips: Vec<String> = Vec::new();
    std::thread::scope(|scope| {
        let handles: Vec<_> = targets.iter().map(|p| scope.spawn(|| query(*p))).collect();
        for h in handles {
            if let Ok(Some(ips)) = h.join() {
                pub_ips.extend(ips);
            }
        }
    });
    if pub_ips.is_empty() {
        return None;
    }
    fn pfx(s: &str) -> String {
        match s.parse::<IpAddr>() {
            Ok(IpAddr::V4(a)) => {
                let o = a.octets();
                format!("{}.{}.{}.0", o[0], o[1], o[2])
            }
            Ok(IpAddr::V6(a)) => {
                if let Some(v4) = a.to_ipv4_mapped() {
                    let o = v4.octets();
                    return format!("{}.{}.{}.0", o[0], o[1], o[2]);
                }
                let seg = a.segments();
                format!("{:x}:{:x}:{:x}:{:x}::", seg[0], seg[1], seg[2], seg[3])
            }
            Err(_) => s.to_string(),
        }
    }
    let sys_p: BTreeSet<String> = sys_ips.iter().map(|i| pfx(i)).collect();
    if pub_ips.iter().any(|i| sys_p.contains(&pfx(i))) {
        Some(true)
    } else {
        None
    }
}

pub(crate) fn dns_rows_json(rows: &[dns::DnsTestRow]) -> Value {
    json!(
        rows.iter()
            .map(|r| json!({
                "name": r.name, "ip": r.endpoint, "proto": r.proto, "ok": r.ok,
                "rtt_ms": r.rtt_ms.map(|x| json!(x)).unwrap_or(Value::Null),
            }))
            .collect::<Vec<_>>()
    )
}
/// Collect DNS test rows under a hard deadline: rows not finished
/// in time come back as failed rows instead of joining forever
/// (plain providers probe 2 IPs serially, DoT/DoH one shot each).
type DnsJob = (
    String,
    String,
    &'static str,
    Box<dyn FnOnce() -> dns::DnsTestRow + Send>,
);
/// OPT (Neon v4.17.16): one shared pool for all DNS test
/// segments, reused across the dual-stack second table too.
/// PERF (2027-01-02 legD B1): sized to the largest concurrent
/// submission — v4 plain 26 + DoH 15 + DoT 12 = 53 jobs (v6:
/// 13+7+13=33). At 20 workers the plain segment (6s budget,
/// submitted first) could occupy every worker while DoH/DoT
/// jobs (3s budget) expired unstarted in the queue and were
/// reported as failures without ever being measured. With 53
/// every job starts immediately and each segment budget equals
/// one job's worst case, as designed. Idle pool threads cost
/// only untouched stack pages.
const DNS_POOL_WORKERS: usize = 53;
// Growing a DNS table past the pool reintroduces legD B1
// starvation; fail the build instead.
const _: () =
    assert!(DNS_POOL_WORKERS >= dns::DNS_PLAIN.len() + dns::DNS_DOH.len() + dns::DNS_DOT.len());
const _: () = assert!(DNS_POOL_WORKERS >= dns::DNS_V6.len() * 2 + dns::DNS_DOH6.len());
fn dns_job_pool() -> &'static mpsc::Sender<Box<dyn FnOnce() + Send>> {
    static POOL: OnceLock<mpsc::Sender<Box<dyn FnOnce() + Send>>> = OnceLock::new();
    POOL.get_or_init(|| {
        let (tx, rx) = mpsc::channel::<Box<dyn FnOnce() + Send>>();
        let rx = Arc::new(Mutex::new(rx));
        for _ in 0..DNS_POOL_WORKERS {
            let rx = rx.clone();
            std::thread::spawn(move || {
                loop {
                    let job = {
                        let guard = rx.lock().unwrap_or_else(|e| e.into_inner());
                        guard.recv()
                    };
                    match job {
                        Ok(job) => job(),
                        Err(_) => break,
                    }
                }
            });
        }
        tx
    })
}
fn collect_dns_rows(jobs: Vec<DnsJob>, budget: Duration) -> Vec<dns::DnsTestRow> {
    let deadline = std::time::Instant::now() + budget;
    let (tx, rx) = mpsc::channel::<(usize, dns::DnsTestRow)>();
    let mut meta: Vec<(String, String, &'static str)> = Vec::new();
    for (i, (name, ep, proto, job)) in jobs.into_iter().enumerate() {
        meta.push((name.clone(), ep.clone(), proto));
        let tx = tx.clone();
        let submitted = dns_job_pool().send(Box::new(move || {
            // Expired queued job: never runs late (Neon-C).
            if std::time::Instant::now() >= deadline {
                return;
            }
            // A panicking job must not kill a shared pool worker.
            let row = std::panic::catch_unwind(std::panic::AssertUnwindSafe(job)).unwrap_or(
                dns::DnsTestRow {
                    name,
                    endpoint: ep,
                    proto,
                    ok: false,
                    rtt_ms: None,
                },
            );
            let _ = tx.send((i, row));
        }));
        if submitted.is_err() {
            break; // pool gone: remaining rows come back failed
        }
    }
    drop(tx);
    let mut out: Vec<Option<dns::DnsTestRow>> = (0..meta.len()).map(|_| None).collect();
    loop {
        if out.iter().all(|o| o.is_some()) {
            break;
        }
        let Some(remain) = deadline.checked_duration_since(std::time::Instant::now()) else {
            break;
        };
        match rx.recv_timeout(remain) {
            Ok((i, row)) => out[i] = Some(row),
            Err(_) => break,
        }
    }
    let mut rows: Vec<dns::DnsTestRow> = out
        .into_iter()
        .zip(meta)
        .map(|(o, (name, ep, proto))| {
            o.unwrap_or(dns::DnsTestRow {
                name,
                endpoint: ep,
                proto,
                ok: false,
                rtt_ms: None,
            })
        })
        .collect();
    dns::sort_rows(&mut rows);
    rows
}

pub(crate) fn dns_test_json(app: &App, family: u8) -> Value {
    let timeout = Duration::from_secs(3);
    // Section budgets: plain = up to 2 serial IPs x timeout;
    // DoH/DoT = one timeout each (test_dot_one self-bounds).
    if family == 6 {
        // O-08: plain/DoH/DoT segments run concurrently
        // (worst case max(6s,3s,3s) instead of their sum).
        let (plain, doh, dot) = std::thread::scope(|s| {
            let h_plain = s.spawn(|| {
                collect_dns_rows(
                    dns::DNS_V6
                        .iter()
                        .map(|(n, ip, _)| {
                            let (n, ip) = (n.to_string(), ip.to_string());
                            let (n2, ip2) = (n.clone(), ip.clone());
                            (
                                n,
                                ip,
                                "UDP53",
                                Box::new(move || dns::test_plain_one(&n2, &ip2, timeout))
                                    as Box<dyn FnOnce() -> dns::DnsTestRow + Send>,
                            )
                        })
                        .collect(),
                    timeout * 2,
                )
            });
            let h_doh = s.spawn(|| {
                collect_dns_rows(
                    dns::DNS_DOH6
                        .iter()
                        .map(|(n, ip, host, path)| {
                            let (n, ip, url) = (
                                format!("{n}-DoH"),
                                ip.to_string(),
                                format!("https://{host}{path}"),
                            );
                            let client = app.client.clone();
                            let (n2, ip2) = (n.clone(), ip.clone());
                            (
                                n,
                                ip,
                                "DoH",
                                Box::new(move || {
                                    let mut row =
                                        dns::test_doh_one(&client, &n2, &url, Family::V6, timeout);
                                    row.endpoint = ip2;
                                    row
                                })
                                    as Box<dyn FnOnce() -> dns::DnsTestRow + Send>,
                            )
                        })
                        .collect(),
                    timeout,
                )
            });
            let h_dot = s.spawn(|| {
                collect_dns_rows(
                    dns::DNS_V6
                        .iter()
                        .map(|(n, ip, host)| {
                            let (n, host, ip) = (n.to_string(), host.to_string(), ip.to_string());
                            let (n2, ip2) = (n.clone(), ip.clone());
                            (
                                n,
                                ip,
                                "DoT853",
                                Box::new(move || test_dot_one(&n2, &host, &ip2, timeout))
                                    as Box<dyn FnOnce() -> dns::DnsTestRow + Send>,
                            )
                        })
                        .collect(),
                    timeout,
                )
            });
            (
                h_plain.join().unwrap_or_default(),
                h_doh.join().unwrap_or_default(),
                h_dot.join().unwrap_or_default(),
            )
        });
        return json!({"plain6": dns_rows_json(&plain), "doh6": dns_rows_json(&doh), "dot6": dns_rows_json(&dot)});
    }
    // Plain: probe every IP, aggregate one best row per provider (26 rows).
    // O-08: three segments concurrent, as the v6 path.
    let (plain, doh, dot) = std::thread::scope(|s| {
        let h_plain = s.spawn(|| {
            collect_dns_rows(
                dns::DNS_PLAIN
                    .iter()
                    .map(|(n, ips)| {
                        let n = n.to_string();
                        let ips: Vec<String> = ips.iter().map(|s| s.to_string()).collect();
                        let (n2, ep) = (n.clone(), ips.first().cloned().unwrap_or_default());
                        (
                            n,
                            ep,
                            "UDP53",
                            Box::new(move || {
                                let rows: Vec<_> = ips
                                    .iter()
                                    .map(|ip| dns::test_plain_one(&n2, ip, timeout))
                                    .collect();
                                let best = rows
                                    .iter()
                                    .filter(|r| r.ok)
                                    .min_by(|a, b| {
                                        a.rtt_ms
                                            .unwrap_or(f64::INFINITY)
                                            .total_cmp(&b.rtt_ms.unwrap_or(f64::INFINITY))
                                    })
                                    .cloned();
                                // audit3 core scan: never unwrap an empty
                                // provider IP list into a job panic.
                                best.or_else(|| rows.into_iter().next()).unwrap_or(
                                    dns::DnsTestRow {
                                        name: n2.clone(),
                                        endpoint: ips.first().cloned().unwrap_or_default(),
                                        proto: "UDP53",
                                        ok: false,
                                        rtt_ms: None,
                                    },
                                )
                            })
                                as Box<dyn FnOnce() -> dns::DnsTestRow + Send>,
                        )
                    })
                    .collect(),
                timeout * 2,
            )
        });
        let h_doh = s.spawn(|| {
            collect_dns_rows(
                dns::DNS_DOH
                    .iter()
                    .map(|(n, url)| {
                        let (n, url) = (n.to_string(), url.to_string());
                        let client = app.client.clone();
                        let (n2, ep) = (n.clone(), url.clone());
                        (
                            n,
                            ep,
                            "DoH",
                            Box::new(move || {
                                dns::test_doh_one(&client, &n2, &url, Family::V4, timeout)
                            })
                                as Box<dyn FnOnce() -> dns::DnsTestRow + Send>,
                        )
                    })
                    .collect(),
                timeout,
            )
        });
        let h_dot = s.spawn(|| {
            collect_dns_rows(
                dns::DNS_DOT
                    .iter()
                    .map(|(n, ip, host)| {
                        let (n, host, ip) = (n.to_string(), host.to_string(), ip.to_string());
                        let (n2, ip2) = (n.clone(), ip.clone());
                        (
                            n,
                            ip,
                            "DoT853",
                            Box::new(move || test_dot_one(&n2, &host, &ip2, timeout))
                                as Box<dyn FnOnce() -> dns::DnsTestRow + Send>,
                        )
                    })
                    .collect(),
                timeout,
            )
        });
        (
            h_plain.join().unwrap_or_default(),
            h_doh.join().unwrap_or_default(),
            h_dot.join().unwrap_or_default(),
        )
    });
    json!({"plain": dns_rows_json(&plain), "doh": dns_rows_json(&doh), "dot": dns_rows_json(&dot)})
}
pub(crate) fn test_dot_one(name: &str, host: &str, ip: &str, timeout: Duration) -> dns::DnsTestRow {
    let t0 = std::time::Instant::now();
    let deadline = t0 + timeout;
    let endpoint = ip.to_string();
    // OPT-14: run inline on the collect_dns_rows worker instead of
    // spawning a second thread per DoT row (12 rows: 24 -> 12
    // threads). Every blocking op is already deadline-bounded:
    // connect_timeout(remain) + DeadlineStream shrinking each
    // handshake/exchange read to the same total deadline, which
    // is exactly what the old recv_timeout(timeout) enforced.
    let ok = (|| -> Option<bool> {
        let addr: std::net::SocketAddr = format!(
            "{}:853",
            if ip.contains(':') {
                format!("[{ip}]")
            } else {
                ip.to_string()
            }
        )
        .parse()
        .ok()?;
        let remain = deadline.checked_duration_since(std::time::Instant::now())?;
        if remain.is_zero() {
            return None;
        }
        let sock = std::net::TcpStream::connect_timeout(&addr, remain).ok()?;
        let server_name = rustls::pki_types::ServerName::try_from(host.to_string()).ok()?;
        let conn =
            rustls::ClientConnection::new(transport::shared_client_config(), server_name).ok()?;
        let mut stream = rustls::StreamOwned::new(
            conn,
            acheck_leg_network::transport::DeadlineStream::new(sock, deadline),
        );
        let resp = dns::dot_exchange(&mut stream, "google.com", dns::QTYPE_A)?;
        Some(resp.rcode == 0 && dns::has_valid_a(&resp))
    })()
    .unwrap_or(false);
    dns::DnsTestRow {
        name: name.into(),
        endpoint,
        proto: "DoT853",
        ok,
        rtt_ms: if ok {
            Some(round1(t0.elapsed().as_secs_f64() * 1000.0))
        } else {
            None
        },
    }
}
pub(crate) fn mail_json(ip: IpAddr, family: u8) -> Value {
    let servers = system_nameservers();
    // M8: one section deadline for DNSBL (MX/port25 self-bound
    // ~4s); 10s still allows two 16-wide waves at 2.5s resolver
    // timeout with headroom, zones past it count unknown.
    let dnsbl_deadline = std::time::Instant::now() + Duration::from_secs(10);
    // DNSBL, port25 and the three MX checks all run concurrently.
    std::thread::scope(|sc| {
        let h_bl = sc.spawn(|| {
            let resolver = dns::UdpResolver {
                servers: servers.clone(),
                timeout: Duration::from_millis(2500),
            };
            mail::check_dnsbl_deadline(&resolver, ip, dnsbl_deadline)
        });
        let h_p25 = sc.spawn(|| mail::check_mail_port25(family));
        // H1: labels stay outside the threads so a panicking MX
        // check still emits its key (null) instead of vanishing.
        let mx_labels = ["Gmail", "Outlook", "QQ"];
        let mx_handles: Vec<_> = ["gmail.com", "outlook.com", "qq.com"]
            .into_iter()
            .map(|domain| {
                let servers = servers.clone();
                sc.spawn(move || {
                    let resolver = dns::UdpResolver {
                        servers,
                        timeout: Duration::from_millis(2500),
                    };
                    mail::check_mx_port25(&resolver, domain, Duration::from_secs(4), family)
                })
            })
            .collect();
        let bl = h_bl.join().unwrap_or(mail::DnsblResult {
            total: 0,
            clean: 0,
            marked: 0,
            listed: vec![],
            pbl: vec![],
        });
        let p25 = h_p25.join().unwrap_or(false);
        let mut mx = Map::new();
        for (label, h) in mx_labels.into_iter().zip(mx_handles) {
            let v = h.join().ok().flatten();
            mx.insert(label.into(), v.map(|b| json!(b)).unwrap_or(Value::Null));
        }
        json!({"outbound_port25": p25, "mx_port25": Value::Object(mx),
               "dnsbl": {"valid": bl.total, "clean": bl.clean, "listed": bl.marked,
                          "hit_lists": bl.listed, "policy_lists": bl.pbl}})
    })
}
pub(crate) const SPEED_ACTIVE: usize = 0;
pub(crate) const SPEED_PROXY: usize = 1;
pub(crate) fn speed_allowed(app: &App, json_mode: bool) -> bool {
    speed_allowed_scenario(app, json_mode, SPEED_ACTIVE)
}
pub(crate) fn speed_allowed_scenario(app: &App, json_mode: bool, scenario: usize) -> bool {
    // Asked at most once per scenario per run (M10 isolation;
    // baseline _SPEED_DECISION was a single session-wide cache).
    if let Some(v) = app.speed_decision.lock().unwrap_or_else(|e| e.into_inner())[scenario] {
        return v;
    }
    let v = if app.args.no_speed {
        false
    } else if app.args.with_speed {
        true
    } else if json_mode || !interactive_available() {
        false
    } else {
        print!(
            "\n  {}",
            report::speed_ask_text(
                app.lang,
                speed::SPEED_REGIONS.len(),
                speed::SPEED6_ENDPOINTS.len()
            )
        );
        let _ = std::io::stdout().flush();
        // read_line_prompt honours the /dev/tty fallback when stdin
        // is piped (interactive_available), EOF counts as no.
        match read_line_prompt("") {
            Some(line) => matches!(line.trim().to_lowercase().as_str(), "y" | "yes"),
            None => false,
        }
    };
    app.speed_decision.lock().unwrap_or_else(|e| e.into_inner())[scenario] = Some(v);
    v
}

pub(crate) fn speed_rows(app: &App, family: u8) -> Vec<Value> {
    let client = app.client.clone();
    let fam = if family == 6 {
        Family::V6
    } else if family == 4 {
        Family::V4
    } else {
        Family::Any
    };
    // Concurrent latency pre-probe of all targets first (baseline),
    // then sequential downloads in table order.
    let preprobe: std::collections::HashMap<String, Option<f64>> = {
        let targets: Vec<(String, String)> = if family == 6 {
            speed::SPEED6_ENDPOINTS
                .iter()
                .map(|(n, h, _)| (n.to_string(), h.to_string()))
                .collect()
        } else {
            speed::SPEED_REGIONS
                .iter()
                .map(|(n, h)| (n.to_string(), h.to_string()))
                .collect()
        };
        // N-04: 28 preprobe threads -> bounded 14 workers.
        acheck_leg_network::pool::map_scoped(targets, 14, move |(name, host)| {
            let lat =
                tcp_ping::tcp_ping_stats(&host, 443, 3, Duration::from_secs(2), family).avg_ms;
            (name, lat)
        })
        .into_iter()
        .flatten()
        .collect()
    };
    // Progress on stderr (stdout stays clean for --json): one
    // line per region before its ~5s measurement window.
    let rows = speed::regional_run_progress(
        family,
        |name, url, allot| {
            let latency = preprobe.get(name).copied().flatten();
            if allot == 0 || latency.is_none() {
                return (latency, 0, 0.0);
            }
            // measure_download_direct: 5s window, 3 streams, loop re-GET,
            // shared cap=allot; elapsed is actual (join overrun
            // must not inflate Mbps by pretending 5s).
            use std::sync::atomic::{AtomicU64, Ordering};
            let settled = Arc::new(AtomicU64::new(0));
            let budget = Arc::new(AtomicU64::new(allot));
            let t0 = std::time::Instant::now();
            let stop = t0 + Duration::from_secs(5);
            let mut handles = Vec::new();
            for _ in 0..3 {
                let client = client.clone();
                let url = url.to_string();
                let settled = settled.clone();
                let budget = budget.clone();
                handles.push(std::thread::spawn(move || {
                    let mut fails = 0;
                    while std::time::Instant::now() < stop && fails < 3 {
                        if budget.load(Ordering::Relaxed) == 0 {
                            break;
                        }
                        let remain = stop.saturating_duration_since(std::time::Instant::now());
                        if remain.is_zero() {
                            break;
                        }
                        let mut req = HttpRequest::direct(url.clone(), fam)
                            .header("User-Agent", &acheck_leg_network::transport::ua_tool());
                        req.timeout = remain;
                        req.cap_bytes = allot as usize;
                        let (bytes, ok2xx) =
                            acheck_leg_network::transport::Transport::download_count_shared(
                                &client.inner,
                                &req,
                                &budget,
                            );
                        if ok2xx && bytes > 0 {
                            fails = 0;
                            settled.fetch_add(bytes, Ordering::Relaxed);
                        } else {
                            fails += 1;
                            // F-34: never sleep past the window —
                            // a failure at the deadline used to add
                            // a dead 200ms per stream.
                            let nap = stop
                                .saturating_duration_since(std::time::Instant::now())
                                .min(Duration::from_millis(200));
                            if nap.is_zero() {
                                break;
                            }
                            std::thread::sleep(nap);
                        }
                    }
                }));
            }
            for h in handles {
                let _ = h.join();
            }
            let bytes = settled.load(Ordering::Relaxed).min(allot);
            (latency, bytes, t0.elapsed().as_secs_f64())
        },
        |i, n, name| eprintln!("  [speed {i}/{n}] {name}"),
    );
    rows.iter()
        .map(|r| {
            json!({
                "region": r.region, "host": r.host,
                "latency_ms": r.latency_ms.map(|x| json!(x)).unwrap_or(Value::Null),
                "down_mbps": r.down_mbps.map(|x| json!(x)).unwrap_or(Value::Null),
                "dl_bytes": r.bytes,
                "down_reason": r.down_reason.map(|x| json!(x)).unwrap_or(Value::Null),
            })
        })
        .collect()
}

// ---------- active ----------
fn asn_of(res: &Value) -> String {
    res.get("profile")
        .and_then(|p| p.get("asn"))
        .map(|v| match v {
            Value::String(s) => s.clone(),
            Value::Number(n) => n.to_string(),
            _ => String::new(),
        })
        .unwrap_or_default()
}

#[derive(Clone, Copy, PartialEq)]
enum StackChoice {
    Auto,
    V4,
    V6,
}
fn ask_stack(app: &App) -> Option<StackChoice> {
    // Baseline: auto + text + stdin TTY asks 1/2/3; Enter=auto,
    // b/0 cancels, invalid re-asks, EOF cancels (never auto).
    if app.args.json || app.args.ipv4_only || app.args.ipv6_only || !interactive_available() {
        return Some(if app.args.ipv6_only {
            StackChoice::V6
        } else if app.args.ipv4_only {
            StackChoice::V4
        } else {
            StackChoice::Auto
        });
    }
    loop {
        println!("\n  {}", t(app.lang, "stack_title"));
        println!("  [1] {}", t(app.lang, "stack_auto"));
        println!("  [2] {}", t(app.lang, "stack_v4"));
        println!("  [3] {}", t(app.lang, "stack_v6"));
        let v = read_line_prompt(t(app.lang, "stack_prompt"))?;
        match v.trim() {
            "" | "1" => return Some(StackChoice::Auto),
            "2" => return Some(StackChoice::V4),
            "3" => return Some(StackChoice::V6),
            "b" | "B" | "0" => return None,
            _ => println!("{}", t(app.lang, "invalid_input")),
        }
    }
}
/// H1 (legA): a degradable section thread that panicked yields
/// a structured error object, never a bare {} that looks like a
/// successful empty section. JSON shape stays an object.
fn section_or_error(joined: Result<Value, Box<dyn std::any::Any + Send>>, section: &str) -> Value {
    joined.unwrap_or_else(|_| json!({"error": format!("internal panic in {section} section")}))
}

/// H1: emit the passive-panic error in the caller's mode; the
/// caller then returns None so main exits non-zero.
fn emit_passive_panic(json_mode: bool) {
    if json_mode {
        println!("{}", py_dumps(&passive_panic_error()));
    } else {
        eprintln!(
            "{}",
            passive_panic_error()
                .get("error")
                .and_then(|v| v.as_str())
                .unwrap_or("internal panic in passive section")
        );
    }
}

pub(crate) fn run_active(app: &App) -> Option<Value> {
    let json_mode = app.args.json;
    if !json_mode {
        println!("\n{}", "=".repeat(60));
        println!(
            "  {} v{}  {}",
            t(app.lang, "title"),
            VERSION,
            t(app.lang, "active_mode")
        );
        println!("{}", "=".repeat(60));
    }
    // F-34: ask the stack question before announcing egress
    // detection (the prompt used to appear under a misleading
    // "detecting" line while nothing was running yet).
    let stack = ask_stack(app)?;
    if !json_mode {
        println!("  {}", t(app.lang, "detecting_egress"));
    }
    if stack == StackChoice::V6 {
        return run_active6(app, None);
    }
    let v4_only = stack == StackChoice::V4;
    let (egress4, egress6) = std::thread::scope(|s| {
        let h4 = s.spawn(|| egress::get_egress_ip(&app.client, None));
        let h6 = if v4_only {
            None
        } else {
            Some(s.spawn(|| egress::get_egress_ip6(&app.client, None)))
        };
        (
            h4.join().unwrap_or(None),
            h6.and_then(|h| h.join().ok()).flatten(),
        )
    });
    let egress_ip = match egress4 {
        Some(ip) => ip,
        None => {
            if let Some(ip6) = egress6 {
                return run_active6(app, Some(ip6));
            }
            if json_mode {
                println!(
                    "{}",
                    py_dumps(&json!({"error": t(app.lang, "egress_fail")}))
                );
            } else {
                eprintln!("{}", t(app.lang, "egress_fail"));
            }
            return None;
        }
    };
    if !json_mode {
        println!("  {}: {}", t(app.lang, "current_egress"), egress_ip);
        if let Some(ip6) = egress6 {
            println!("  {}: {}", t(app.lang, "current_egress6"), ip6);
        }
        println!("  {}\n", report::dim(t(app.lang, "egress_note")));
    }
    // O-07: system_info/disk run alongside passive instead of
    // serially after it (disk test alone can take seconds).
    let (res, si, io_res) = std::thread::scope(|s| {
        let h_res = s.spawn(|| run_passive(app, egress_ip, json_mode));
        let h_si = s.spawn(|| system_info(app.lang));
        let h_io = s.spawn(|| disk_io_test().unwrap_or(Value::Null));
        (
            // H1: passive panic is not degradable to {}.
            h_res.join().ok(),
            section_or_error(h_si.join(), "system"),
            h_io.join().unwrap_or(Value::Null),
        )
    });
    let Some(res) = res else {
        emit_passive_panic(json_mode);
        return None;
    };
    // Progressive text output: passive report prints while streaming/
    // DNS/mail run concurrently; sections print as they land, speed
    // is asked after DNS (not after a long silent block).
    let fetch = wd_fetch(app);
    if !json_mode {
        report::sec_begin();
        report::print_passive_opts(
            app.lang,
            &res,
            false,
            &report::ReportOpts {
                include_inference: false,
                tail_completeness: false,
                dns_rec: false,
                sysinfo: Some((&si, &io_res)),
                fetch: Some(&fetch),
                ..Default::default()
            },
        );
        report::sec_resume();
    }
    let (streaming_j, dns_j, mail_j, speed_j) = std::thread::scope(|s| {
        let hs = s.spawn(|| streaming_json(app, Family::V4));
        let hd = s.spawn(|| dns_test_json(app, 4));
        let hm = s.spawn(|| mail_json(egress_ip, 4));
        if !json_mode {
            report::section(t(app.lang, "sec_stream"));
        }
        let streaming_j = section_or_error(hs.join(), "streaming");
        if !json_mode {
            report::print_streaming(app.lang, &streaming_j);
            report::section(t(app.lang, "sec_dns"));
        }
        let dns_j = section_or_error(hd.join(), "dns");
        if !json_mode {
            report::print_dns(app.lang, &dns_j);
        }
        let speed_j: Vec<Value> = if speed_allowed(app, json_mode) {
            speed_rows(app, 4)
        } else {
            Vec::new()
        };
        if !json_mode {
            report::print_speed_family(app.lang, &speed_j, 4);
        }
        let mail_j = section_or_error(hm.join(), "mail");
        if !json_mode {
            report::section(t(app.lang, "sec_mail"));
            report::print_mail(app.lang, &mail_j);
        }
        (streaming_j, dns_j, mail_j, speed_j)
    });
    let mut active = Map::new();
    active.insert("system".into(), si.clone());
    active.insert("disk_io".into(), io_res.clone());
    active.insert("streaming".into(), streaming_j.clone());
    active.insert("dns".into(), dns_j.clone());
    active.insert("mail".into(), mail_j.clone());
    // S05-02 (F-14 contract): top-level dnsbl alias in every
    // family mode, matching IPv6-only; nested mail.dnsbl kept.
    active.insert(
        "dnsbl".into(),
        mail_j
            .get("dnsbl")
            .cloned()
            .unwrap_or_else(|| mail_j.clone()),
    );
    active.insert("speed".into(), json!(speed_j.clone()));
    let mut v6_parts = None;
    if let Some(ip6) = egress6 {
        // H1: same rule for the dual-stack IPv6 passive report.
        let Some(res6) = run_passive_guarded(app, ip6, json_mode) else {
            emit_passive_panic(json_mode);
            return None;
        };
        if !json_mode {
            report::section(t(app.lang, "sec_ipv6"));
            let (a4, a6) = (asn_of(&res), asn_of(&res6));
            if !a4.is_empty() && !a6.is_empty() && a4 != a6 {
                println!(
                    "  {}",
                    report::red(
                        &t(app.lang, "v6_leak_warn")
                            .replace("{a4}", &a4)
                            .replace("{a6}", &a6)
                    )
                );
            } else if !a4.is_empty() && !a6.is_empty() {
                println!(
                    "  {}",
                    report::green(&t(app.lang, "v6_same_exit").replace("{a}", &a4))
                );
            }
            // M16: fresh wd_fetch — the v4 closure's shared 6s
            // deadline is long expired by the IPv6 section, so
            // v6 localisation silently got no online data.
            let fetch6 = wd_fetch(app);
            report::print_passive_opts(
                app.lang,
                &res6,
                true,
                &report::ReportOpts {
                    include_inference: false,
                    tail_completeness: false,
                    dns_rec: false,
                    embedded: true,
                    fetch: Some(&fetch6),
                    ..Default::default()
                },
            );
            // embedded print no longer sec_ends; numbering continues
            // without a sec_resume workaround.
        }
        let (streaming6, dns6, mail6, speed6) = std::thread::scope(|s| {
            let hs = s.spawn(|| streaming_json(app, Family::V6));
            let hd = s.spawn(|| dns_test_json(app, 6));
            let hm = s.spawn(|| mail_json(ip6, 6));
            let streaming6 = section_or_error(hs.join(), "streaming");
            if !json_mode {
                report::section(&format!("{} (IPv6)", t(app.lang, "sec_stream")));
                report::print_streaming(app.lang, &streaming6);
                report::section(&format!("{} (IPv6)", t(app.lang, "sec_dns")));
            }
            let dns6 = section_or_error(hd.join(), "dns");
            if !json_mode {
                report::print_dns(app.lang, &dns6);
            }
            let speed6: Vec<Value> = if speed_allowed(app, json_mode) {
                speed_rows(app, 6)
            } else {
                Vec::new()
            };
            if !json_mode {
                report::print_speed_family(app.lang, &speed6, 6);
            }
            let mail6 = section_or_error(hm.join(), "mail");
            if !json_mode {
                report::section(&format!("{} (IPv6)", t(app.lang, "sec_mail")));
                report::print_mail_v(app.lang, &mail6, true);
            }
            (streaming6, dns6, mail6, speed6)
        });
        active.insert("egress_ipv6".into(), json!(ip6.to_string()));
        active.insert("ipv6_report".into(), res6.clone());
        active.insert("streaming_ipv6".into(), streaming6.clone());
        active.insert("speed_ipv6".into(), json!(speed6.clone()));
        active.insert("dns_ipv6".into(), dns6.clone());
        active.insert(
            "dnsbl_ipv6".into(),
            mail6.get("dnsbl").cloned().unwrap_or_else(|| mail6.clone()),
        );
        active.insert("mail_ipv6".into(), mail6.clone());
        v6_parts = Some((res6, streaming6, dns6, mail6, speed6));
    }
    let mut res = res;
    if let Some(o) = res.as_object_mut() {
        o.insert("active".into(), Value::Object(active));
    }
    if json_mode {
        let out = localize_report_profile(app, &res);
        println!("{}", serde_json::to_string_pretty(&out).unwrap());
    } else {
        report::print_completeness(app.lang, &res, false);
        if let Some((res6, ..)) = &v6_parts {
            report::print_completeness(app.lang, res6, true);
        }
        report::sec_end();
    }
    Some(res)
}

pub(crate) fn wd_fetch(app: &App) -> impl Fn(&str) -> Option<String> + Sync + '_ {
    // baseline http_get(timeout=5, retries=1, use_cache=False), UA_BROWSER
    // O-10: one shared 6s total deadline per fetch closure
    // (started lazily on first use so a closure created before
    // a long section does not arrive expired); each call gets
    // min(5s, remaining), exhausted budget returns None at once
    // instead of stacking 5s per localized field.
    let start: std::sync::Mutex<Option<std::time::Instant>> = std::sync::Mutex::new(None);
    move |url: &str| {
        let deadline = {
            let mut g = start.lock().unwrap_or_else(|e| e.into_inner());
            *g.get_or_insert_with(std::time::Instant::now) + Duration::from_secs(6)
        };
        let remain = deadline.checked_duration_since(std::time::Instant::now())?;
        if remain.is_zero() {
            return None;
        }
        let mut req = HttpRequest::get(url.to_string());
        req.timeout = Duration::from_secs(5).min(remain);
        req.attempts = 1;
        req.use_cache = false;
        match app.client.get(&req) {
            Ok(r) if r.status == 200 => Some(r.text()),
            _ => None,
        }
    }
}
/// Geo triple that drives profile localisation.
fn profile_geo_key(p: &Value) -> (String, String, String) {
    let g = |k: &str| {
        p.get(k)
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim()
            .to_string()
    };
    (g("city"), g("region"), g("country"))
}
/// Copy localised geo fields from an already-localised profile
/// into another profile with the same geo triple (OPT-13).
fn transplant_localized_geo(dst: &Value, localized: &Value) -> Value {
    let mut out = dst.clone();
    if let Some(o) = out.as_object_mut() {
        for k in ["city", "region", "country"] {
            if let Some(v) = localized.get(k) {
                o.insert(k.into(), v.clone());
            }
        }
    }
    out
}
pub(crate) fn localize_report_profile(app: &App, res: &Value) -> Value {
    let lang = app.lang;
    let mut out = res.clone();
    if let Some(o) = out.as_object_mut() {
        let prof = res.get("profile").cloned().unwrap_or(json!({}));
        // OPT-13: one online localisation, reused for the IPv6
        // profile when its geo triple matches (the common case:
        // same egress location). Previously a second
        // localize_profile_online + fresh wd_fetch deadline ran
        // the same Wikidata jobs again.
        let localized = geo_l10n::localize_profile_online(lang, &prof, &wd_fetch(app));
        o.insert("profile".into(), localized.clone());
        if let Some(active) = o.get_mut("active").and_then(|v| v.as_object_mut())
            && let Some(rep6) = active.get("ipv6_report").cloned()
        {
            let p6 = rep6.get("profile").cloned().unwrap_or(json!({}));
            let mut rep6 = rep6;
            if let Some(ro) = rep6.as_object_mut() {
                let loc6 = if profile_geo_key(&p6) == profile_geo_key(&prof) {
                    transplant_localized_geo(&p6, &localized)
                } else {
                    geo_l10n::localize_profile_online(lang, &p6, &wd_fetch(app))
                };
                ro.insert("profile".into(), loc6);
            }
            active.insert("ipv6_report".into(), rep6);
        }
    }
    out
}

pub(crate) fn run_active6(app: &App, known: Option<IpAddr>) -> Option<Value> {
    let json_mode = app.args.json;
    let egress6 = match known.or_else(|| egress::get_egress_ip6(&app.client, None)) {
        Some(ip) => ip,
        None => {
            if json_mode {
                println!(
                    "{}",
                    py_dumps(&json!({"error": t(app.lang, "egress6_fail")}))
                );
            } else {
                eprintln!("{}", t(app.lang, "egress6_fail"));
            }
            return None;
        }
    };
    if !json_mode {
        println!("  {}: {}", t(app.lang, "current_egress6"), egress6);
    }
    let (res, si, io_res) = std::thread::scope(|s| {
        let h_res = s.spawn(|| run_passive(app, egress6, json_mode));
        let h_si = s.spawn(|| system_info(app.lang));
        let h_io = s.spawn(|| disk_io_test().unwrap_or(Value::Null));
        (
            // H1: passive panic is not degradable to {}.
            h_res.join().ok(),
            section_or_error(h_si.join(), "system"),
            h_io.join().unwrap_or(Value::Null),
        )
    });
    let Some(res) = res else {
        emit_passive_panic(json_mode);
        return None;
    };
    let fetch = wd_fetch(app);
    if !json_mode {
        report::sec_begin();
        report::print_passive_opts(
            app.lang,
            &res,
            true,
            &report::ReportOpts {
                include_inference: false,
                tail_completeness: false,
                dns_rec: false,
                sysinfo: Some((&si, &io_res)),
                fetch: Some(&fetch),
                ..Default::default()
            },
        );
        report::sec_resume();
    }
    let (streaming6, dns6, mail6, speed6) = std::thread::scope(|s| {
        let hs = s.spawn(|| streaming_json(app, Family::V6));
        let hd = s.spawn(|| dns_test_json(app, 6));
        let hm = s.spawn(|| mail_json(egress6, 6));
        // F-14: same section order as the IPv4 path
        // (streaming -> DNS -> speed -> mail).
        let streaming6 = section_or_error(hs.join(), "streaming");
        if !json_mode {
            report::section(&format!("{} (IPv6)", t(app.lang, "sec_stream")));
            report::print_streaming(app.lang, &streaming6);
        }
        let dns6 = section_or_error(hd.join(), "dns");
        if !json_mode {
            report::section(&format!("{} (IPv6)", t(app.lang, "sec_dns")));
            report::print_dns(app.lang, &dns6);
        }
        let speed6: Vec<Value> = if speed_allowed(app, json_mode) {
            speed_rows(app, 6)
        } else {
            Vec::new()
        };
        if !json_mode {
            report::print_speed_family(app.lang, &speed6, 6);
        }
        let mail6 = section_or_error(hm.join(), "mail");
        if !json_mode {
            report::section(&format!("{} (IPv6)", t(app.lang, "sec_mail")));
            report::print_mail_v(app.lang, &mail6, true);
        }
        (streaming6, dns6, mail6, speed6)
    });
    let mut active = Map::new();
    // F-14: IPv6-only JSON carries the same top-level section
    // keys as IPv4 (streaming/dns/speed/mail/dnsbl) in addition
    // to the *_ipv6 aliases, so consumers need no family branch.
    active.insert("streaming".into(), streaming6.clone());
    active.insert("dns".into(), dns6.clone());
    active.insert("speed".into(), json!(speed6.clone()));
    active.insert(
        "dnsbl".into(),
        mail6.get("dnsbl").cloned().unwrap_or_else(|| mail6.clone()),
    );
    active.insert("egress_ipv6".into(), json!(egress6.to_string()));
    active.insert("ipv6_report".into(), res.clone());
    active.insert("streaming_ipv6".into(), streaming6.clone());
    active.insert("speed_ipv6".into(), json!(speed6.clone()));
    active.insert("dns_ipv6".into(), dns6.clone());
    active.insert("system".into(), si.clone());
    active.insert("disk_io".into(), io_res.clone());
    active.insert("mail".into(), mail6.clone());
    // S05-01: dual-stack carries mail_ipv6; IPv6-only must too.
    active.insert("mail_ipv6".into(), mail6.clone());
    active.insert(
        "dnsbl_ipv6".into(),
        mail6.get("dnsbl").cloned().unwrap_or_else(|| mail6.clone()),
    );
    let mut res = res;
    if let Some(o) = res.as_object_mut() {
        o.insert("active".into(), Value::Object(active));
    }
    if json_mode {
        let out = localize_report_profile(app, &res);
        println!("{}", serde_json::to_string_pretty(&out).unwrap());
    } else {
        report::print_completeness(app.lang, &res, true);
        report::sec_end();
    }
    Some(res)
}

/// Returns true when at least one node measured a download speed
/// (baseline self-audit2 P-4 exit-code rule).
pub(crate) fn run_speed_only(app: &App) -> bool {
    let family = if app.args.ipv4_only {
        4
    } else if app.args.ipv6_only {
        6
    } else {
        0
    };
    let rows = speed_rows(app, family);
    let any_down = rows
        .iter()
        .any(|r| r.get("down_mbps").map(|v| !v.is_null()).unwrap_or(false));
    if app.args.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({"regions": rows})).unwrap()
        );
    } else {
        report::print_speed(app.lang, &rows);
    }
    any_down
}

// ---------- proxy diag ----------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unlock_nameservers_same_family_first() {
        let ns: Vec<IpAddr> = [
            "1.1.1.1",
            "2606:4700:4700::1111",
            "8.8.8.8",
            "2001:4860:4860::8888",
        ]
        .iter()
        .map(|s| s.parse().unwrap())
        .collect();
        let v6 = unlock_ns_order(ns.clone(), true);
        assert!(v6[..2].iter().all(|ip| ip.is_ipv6()), "{v6:?}");
        let v4 = unlock_ns_order(ns, false);
        assert!(v4[..2].iter().all(|ip| ip.is_ipv4()), "{v4:?}");
    }
    #[test]
    fn opt13_localized_geo_reuse_equivalence() {
        let prof =
            json!({"city":"Shenzhen","region":"Guangdong","country":"China","ip":"203.0.113.7"});
        let localized = json!({"city":"深圳","region":"广东","country":"中国","ip":"203.0.113.7"});
        let p6 =
            json!({"city":"Shenzhen","region":"Guangdong","country":"China","ip":"2001:db8::1"});
        assert_eq!(profile_geo_key(&p6), profile_geo_key(&prof));
        let out = transplant_localized_geo(&p6, &localized);
        assert_eq!(out["city"], "深圳");
        assert_eq!(out["country"], "中国");
        // Non-geo fields stay the IPv6 profile's own.
        assert_eq!(out["ip"], "2001:db8::1");
        let other = json!({"city":"Osaka","region":"Osaka","country":"Japan"});
        assert_ne!(profile_geo_key(&other), profile_geo_key(&prof));
    }
    #[test]
    fn unlock_check_honours_expired_deadline() {
        let past = std::time::Instant::now() - Duration::from_secs(1);
        let t0 = std::time::Instant::now();
        assert_eq!(
            get_unlock_type_deadline("www.netflix.com", Family::V4, past),
            None
        );
        assert!(t0.elapsed() < Duration::from_secs(1));
    }
}

#[cfg(test)]
mod neon_c_tests {
    use super::*;
    #[test]
    fn neon_c_collect_dns_rows_hard_deadline() {
        // A hung job must not defeat the budget via scope join.
        let jobs: Vec<DnsJob> = vec![(
            "slow".into(),
            "127.0.0.1".into(),
            "plain",
            Box::new(|| {
                std::thread::sleep(Duration::from_secs(3));
                dns::DnsTestRow {
                    name: "slow".into(),
                    endpoint: "127.0.0.1".into(),
                    proto: "plain",
                    ok: true,
                    rtt_ms: Some(1.0),
                }
            }),
        )];
        let t0 = std::time::Instant::now();
        let rows = collect_dns_rows(jobs, Duration::from_millis(200));
        assert!(t0.elapsed() < Duration::from_secs(2), "{:?}", t0.elapsed());
        assert_eq!(rows.len(), 1);
        assert!(!rows[0].ok);
    }

    #[test]
    fn perf_dns_pool_no_segment_starvation() {
        // legD B1: plain segment (26 slow jobs, long budget)
        // submitted first must not starve DoH/DoT (15+12 fast
        // jobs, short budget) into queue expiry. At the old
        // 20-worker pool the DoH/DoT rows came back failed
        // without ever running.
        fn jobs(n: usize, proto: &'static str, sleep_ms: u64) -> Vec<DnsJob> {
            (0..n)
                .map(|i| {
                    let name = format!("{proto}-{i}");
                    let ep = name.clone();
                    (
                        name.clone(),
                        ep,
                        proto,
                        Box::new(move || {
                            std::thread::sleep(Duration::from_millis(sleep_ms));
                            dns::DnsTestRow {
                                name,
                                endpoint: String::new(),
                                proto,
                                ok: true,
                                rtt_ms: Some(1.0),
                            }
                        }) as Box<dyn FnOnce() -> dns::DnsTestRow + Send>,
                    )
                })
                .collect()
        }
        let plain =
            std::thread::spawn(|| collect_dns_rows(jobs(26, "UDP53", 800), Duration::from_secs(6)));
        // Let plain occupy the pool first (the starvation order).
        std::thread::sleep(Duration::from_millis(100));
        let doh = std::thread::spawn(|| {
            collect_dns_rows(jobs(15, "DoH", 10), Duration::from_millis(500))
        });
        let dot = std::thread::spawn(|| {
            collect_dns_rows(jobs(12, "DoT853", 10), Duration::from_millis(500))
        });
        let doh_rows = doh.join().unwrap();
        let dot_rows = dot.join().unwrap();
        assert_eq!(doh_rows.len(), 15);
        assert!(doh_rows.iter().all(|r| r.ok), "DoH starved: {doh_rows:?}");
        assert_eq!(dot_rows.len(), 12);
        assert!(dot_rows.iter().all(|r| r.ok), "DoT starved: {dot_rows:?}");
        let plain_rows = plain.join().unwrap();
        assert!(plain_rows.iter().all(|r| r.ok));
    }
}

#[cfg(test)]
mod lega_h1_tests {
    use super::*;

    #[test]
    fn lega_h1_section_panic_becomes_error_object_not_empty() {
        let h = std::thread::spawn(|| -> Value { panic!("section boom") });
        let v = section_or_error(h.join(), "streaming");
        assert_eq!(v, json!({"error": "internal panic in streaming section"}));
        // Normal section values pass through untouched.
        let h = std::thread::spawn(|| json!({"video": {}}));
        assert_eq!(
            section_or_error(h.join(), "streaming"),
            json!({"video": {}})
        );
    }

    #[test]
    fn lega_h1_passive_panic_is_structured_error() {
        // The shape main/active emit before returning None/rc=1.
        assert_eq!(
            passive_panic_error(),
            json!({"error": "internal panic in passive section"})
        );
        // A panicking passive thread joins to Err -> None upstream,
        // never to an empty object.
        let h = std::thread::spawn(|| -> Value { panic!("passive boom") });
        assert!(h.join().ok().is_none());
    }
}
