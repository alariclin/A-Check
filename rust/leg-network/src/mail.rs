//! Mail port-25 + DNSBL (29 zones). DNSBL: reversed qname A query via
//! resolver; 127.0.0.2-254 = listed, Spamhaus 127.0.0.10/11 = PBL,
//! 127.255.x = refused/unknown (never counted clean), empty = clean,
//! unrecognised non-empty = unknown. IPv6 only zen.spamhaus.org.
//! Zone code table: z.mailspike.net answers only 127.0.0.2 when
//! listed (official usage page); the .10-.20 reputation codes
//! belong to rep.mailspike.net, so on the z zone they are unknown,
//! never a listing.
use crate::dns::{QTYPE_MX, Resolver};
use std::net::{IpAddr, TcpStream};
use std::time::{Duration, Instant};

pub const DNSBL_LISTS: &[&str] = &[
    "zen.spamhaus.org",
    "bl.spamcop.net",
    "b.barracudacentral.org",
    "dnsbl-1.uceprotect.net",
    "dnsbl-2.uceprotect.net",
    "dnsbl-3.uceprotect.net",
    "bl.blocklist.de",
    "rbl.interserver.net",
    "psbl.surriel.com",
    "dyna.spamrats.com",
    "noptr.spamrats.com",
    "spam.spamrats.com",
    "dnsbl.dronebl.org",
    "dnsbl.proxybl.org",
    "all.s5h.net",
    "blackholes.five-ten-sg.com",
    "dnsbl.kempt.net",
    "blacklist.woody.ch",
    "bogons.cymru.com",
    "v4.fullbogons.cymru.com",
    "dnsbl.spfbl.net",
    "spamrbl.imp.ch",
    "wormrbl.imp.ch",
    "rbl.megarbl.net",
    "z.mailspike.net",
    "dnsbl.zapbl.net",
    "bl.nordspam.com",
    "spamsources.fabel.dk",
    "bl.0spam.org",
];
pub const MAIL_TARGETS: &[(&str, u16)] = &[("gmail-smtp-in.l.google.com", 25), ("mx1.qq.com", 25)];

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct DnsblFlags {
    pub listed: bool,
    pub pbl: bool,
    pub unknown: bool,
    pub clean: bool,
}
pub fn classify_dnsbl_flags(zone: &str, answers: Option<&[String]>) -> DnsblFlags {
    let Some(ans) = answers else {
        return DnsblFlags {
            unknown: true,
            ..Default::default()
        };
    };
    if ans.is_empty() {
        return DnsblFlags {
            clean: true,
            ..Default::default()
        };
    }
    let mut f = DnsblFlags::default();
    for a in ans {
        if zone == "zen.spamhaus.org" && (a == "127.0.0.10" || a == "127.0.0.11") {
            f.pbl = true;
        } else if zone == "z.mailspike.net" {
            if a == "127.0.0.2" {
                f.listed = true;
            } else {
                f.unknown = true;
            }
        } else if let Some(rest) = a.strip_prefix("127.0.0.") {
            match rest.parse::<u32>() {
                Ok(n) if (2..=254).contains(&n) => f.listed = true,
                _ => f.unknown = true,
            }
        } else {
            f.unknown = true;
        }
    }
    // A recognised listed/PBL record is usable evidence even if another
    // record is unrecognised; only a purely unrecognised answer is unknown.
    if f.listed || f.pbl {
        f.unknown = false;
    }
    f
}
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum DnsblVerdict {
    Clean,
    Listed,
    Pbl,
    Unknown,
}
pub fn classify_dnsbl(zone: &str, answers: Option<&[String]>) -> DnsblVerdict {
    let f = classify_dnsbl_flags(zone, answers);
    if f.listed {
        DnsblVerdict::Listed
    } else if f.pbl {
        DnsblVerdict::Pbl
    } else if f.clean {
        DnsblVerdict::Clean
    } else {
        DnsblVerdict::Unknown
    }
}
pub fn dnsbl_qname(ip: IpAddr, zone: &str) -> String {
    match ip {
        IpAddr::V4(a) => {
            let o = a.octets();
            format!("{}.{}.{}.{}.{}", o[3], o[2], o[1], o[0], zone)
        }
        IpAddr::V6(a) => {
            let hex: String = a.octets().iter().map(|b| format!("{b:02x}")).collect();
            let rev: Vec<String> = hex.chars().rev().map(|c| c.to_string()).collect();
            format!("{}.{}", rev.join("."), zone)
        }
    }
}
#[derive(Clone, Debug, Default)]
pub struct DnsblResult {
    pub total: usize,
    pub clean: usize,
    pub marked: usize,
    pub listed: Vec<String>,
    pub pbl: Vec<String>,
}
pub fn check_dnsbl<R: Resolver + Sync>(resolver: &R, ip: IpAddr) -> DnsblResult {
    check_dnsbl_deadline(resolver, ip, Instant::now() + Duration::from_secs(20))
}
/// M8: caller-supplied deadline. The hardcoded 20s was never
/// wired to the mail section's budget, so DNSBL alone could
/// overrun it by >50% while MX/port25 finished in ~4s.
pub fn check_dnsbl_deadline<R: Resolver + Sync>(
    resolver: &R,
    ip: IpAddr,
    deadline: Instant,
) -> DnsblResult {
    let zones: Vec<&str> = if ip.is_ipv6() {
        DNSBL_LISTS
            .iter()
            .cloned()
            .filter(|z| *z == "zen.spamhaus.org")
            .collect()
    } else {
        DNSBL_LISTS.to_vec()
    };
    let mut res = DnsblResult {
        total: zones.len(),
        ..Default::default()
    };
    // Bounded fan-out (16 workers for 29 zones), verdicts applied in
    // table order for deterministic output.
    // Total budget: two waves of 16 at the resolver's own bound,
    // hard-capped; zones not started by then are unknown, not clean.
    // H2: clamp each worker's query to the same deadline. The
    // scoped join must wait for started workers, so a query begun
    // just before the deadline previously ran its full 4x resolver
    // timeout past it; now it returns None (unknown, exactly as a
    // late result was already counted) by the deadline.
    let answers: Vec<Option<Vec<String>>> = crate::pool::map_scoped_deadline(
        zones.iter().map(|z| z.to_string()).collect(),
        16,
        Some(deadline),
        |zone| resolver.query_deadline(&dnsbl_qname(ip, &zone), crate::dns::QTYPE_A, deadline),
    )
    .into_iter()
    .map(|o| o.flatten())
    .collect();
    for (zone, ans) in zones.into_iter().zip(answers.iter()) {
        let f = classify_dnsbl_flags(zone, ans.as_deref());
        if f.unknown && !f.listed && !f.pbl {
            res.total -= 1;
            continue;
        }
        if f.listed {
            res.marked += 1;
            res.listed.push(zone.into());
        }
        if f.pbl {
            res.pbl.push(zone.into());
        }
        // M-4: PBL is a policy hit, not clean; count clean directly
        // so a zone both listed and PBL is excluded exactly once.
        if !f.listed && !f.pbl {
            res.clean += 1;
        }
    }
    res.listed.sort();
    res.pbl.sort();
    res
}
/// TCP connect to host:port, family-pinned when requested. Hostname
/// resolution here is for user/mail targets (baseline _connect_host).
/// TUN fake-IP ranges (mirrors integration transport): a hostname
/// resolving there is intercepted by the proxy core and mapped
/// back to the domain; refusing it breaks mail checks in exactly
/// the fake-IP environment this tool targets. A fake-IP *literal*
/// host is still refused (mappings are allocated per hostname).
fn is_fake_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(a) => {
            let o = a.octets();
            o[0] == 198 && (o[1] & 0xFE) == 18
        }
        IpAddr::V6(a) => {
            let s = a.segments();
            s[0] == 0xfdfe && s[1] == 0xdcba && s[2] == 0x9876 && s[3] == 0
        }
    }
}
pub fn connect_host(
    host: &str,
    port: u16,
    timeout: Duration,
    family: u8,
) -> std::io::Result<TcpStream> {
    let deadline = Instant::now() + timeout;
    // DNS failure is inconclusive, never a definitive TCP refusal:
    // kind InvalidData marks it for the MX tri-state caller (a
    // genuine TCP timeout keeps TimedOut).
    let addrs = crate::dns::resolve_timed(host, port, timeout)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    let dns_ate_budget = deadline.saturating_duration_since(Instant::now()) < timeout / 2;
    // SSRF guard: MX hostnames are resolver-controlled. Every
    // resolved address must be public unicast (or TUN fake-IP for
    // a hostname); one private answer poisons the name, exactly
    // like the HTTP validating resolver. Loopback/LAN/link-local/
    // metadata answers are never connected to.
    let literal = host
        .trim_start_matches('[')
        .trim_end_matches(']')
        .parse::<IpAddr>()
        .is_ok();
    if let Some(bad) = addrs.iter().find(|a| {
        !acheck_leg_scoring::ip::is_public_unicast(a.ip()) && (literal || !is_fake_ip(a.ip()))
    }) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!("refusing non-public address {}", bad.ip()),
        ));
    }
    let addrs: Vec<_> = addrs
        .into_iter()
        .filter(|a| family == 0 || (family == 4 && a.is_ipv4()) || (family == 6 && a.is_ipv6()))
        .collect();
    let mut last = None;
    for (i, addr) in addrs.iter().enumerate() {
        let remain = deadline.saturating_duration_since(Instant::now());
        if remain.is_zero() {
            break;
        }
        // Split the remaining budget across the addresses still to
        // try: a blackholed first address cannot starve the rest.
        let left = (addrs.len() - i) as u32;
        let slice = remain / left;
        match TcpStream::connect_timeout(addr, slice.max(Duration::from_millis(1))) {
            Ok(s) => return Ok(s),
            Err(e) => last = Some(e),
        }
    }
    match last {
        // DNS ate most of the budget and TCP then timed out on the
        // sliver left: inconclusive, not a full-budget refusal.
        // An explicit refusal stays definitive however fast.
        Some(e)
            if dns_ate_budget
                && matches!(
                    e.kind(),
                    std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
                ) =>
        {
            Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "dns resolution ate connect budget",
            ))
        }
        Some(e) => Err(e),
        None => Err(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            "no address for family",
        )),
    }
}
pub fn check_mail_port25(family: u8) -> bool {
    let (tx, rx) = std::sync::mpsc::channel::<bool>();
    for (h, p) in MAIL_TARGETS {
        let (h, p, tx) = (h.to_string(), *p, tx.clone());
        std::thread::spawn(move || {
            let _ = tx.send(connect_host(&h, p, Duration::from_secs(4), family).is_ok());
        });
    }
    drop(tx);
    // First success wins immediately; do not join a hung first target.
    for ok in rx {
        if ok {
            return true;
        }
    }
    false
}
/// MX lookup then TCP/25 to MX hosts (max 16, 8 concurrent), total
/// budget 3x `timeout` from before the MX query. None = unknown
/// (MX query failed or budget exhausted), never guessed.
pub fn check_mx_port25<R: Resolver>(
    resolver: &R,
    domain: &str,
    timeout: Duration,
    family: u8,
) -> Option<bool> {
    check_mx_core(
        resolver,
        domain,
        timeout,
        std::sync::Arc::new(move |host: &str, to: Duration| {
            match connect_host(host, 25, to, family) {
                Ok(_) => Some(true),
                // SSRF-refused / DNS-failed / DNS-starved is
                // unknown, not a definitive "port 25 blocked".
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::PermissionDenied | std::io::ErrorKind::InvalidData
                    ) =>
                {
                    None
                }
                Err(_) => Some(false),
            }
        }),
    )
}
pub type MxConnect = std::sync::Arc<dyn Fn(&str, Duration) -> bool + Send + Sync>;
type MxConnectTri = std::sync::Arc<dyn Fn(&str, Duration) -> Option<bool> + Send + Sync>;
pub fn check_mx_with<R: Resolver>(
    resolver: &R,
    domain: &str,
    timeout: Duration,
    _family: u8,
    connect: MxConnect,
) -> Option<bool> {
    check_mx_core(
        resolver,
        domain,
        timeout,
        std::sync::Arc::new(move |host: &str, to: Duration| Some(connect(host, to))),
    )
}
/// Tri-state core: connect None = attempt inconclusive (policy
/// refusal), counted like a truncated attempt, never as refused.
fn check_mx_core<R: Resolver>(
    resolver: &R,
    domain: &str,
    timeout: Duration,
    connect: MxConnectTri,
) -> Option<bool> {
    if timeout.is_zero() {
        return None; // no budget: unknown, never a definitive false
    }
    // Total budget is 3x the per-attempt timeout (mail_json passes
    // 4s -> the historical 12s), and it starts before the MX query,
    // not after it.
    let deadline = Instant::now() + timeout.saturating_mul(3);
    let mxs = resolver.query(domain, QTYPE_MX)?;
    // Null MX (RFC 7505): "." / "" / "0 ." target = no mail accepted;
    // never connect to it.
    // MX text may carry a preference prefix ("10 mx.example.");
    // strip it for both null detection and connection.
    let exchange = |m: &str| -> String {
        let t = m.trim();
        match t.split_once(char::is_whitespace) {
            Some((pref, host)) if pref.bytes().all(|b| b.is_ascii_digit()) && !pref.is_empty() => {
                host.trim().to_string()
            }
            _ => t.to_string(),
        }
    };
    let is_null = |m: &str| {
        let t = exchange(m);
        t.is_empty() || t == "."
    };
    if !mxs.is_empty() && mxs.iter().all(|m| is_null(m)) {
        return Some(false);
    }
    let mut mxs: Vec<String> = mxs
        .iter()
        .filter(|m| !is_null(m))
        .map(|m| exchange(m))
        .collect();
    if mxs.is_empty() {
        mxs = vec![domain.to_string()]; // implicit MX
    }
    // Fan-out cap: MX count is resolver-controlled (up to 256).
    // At most 16 hosts attempted, at most 8 concurrently.
    let discarded = mxs.len() > 16;
    mxs.truncate(16);
    let total = mxs.len();
    let queue = std::sync::Arc::new(std::sync::Mutex::new(
        mxs.into_iter().collect::<std::collections::VecDeque<_>>(),
    ));
    let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    // Detached workers + channel: first success returns immediately,
    // a hung MX never joins/blocks the verdict (scope would join all).
    let (tx, rx) = std::sync::mpsc::channel::<(Option<bool>, bool)>();
    for _ in 0..8usize.min(total) {
        let (tx, connect, queue, stop) = (tx.clone(), connect.clone(), queue.clone(), stop.clone());
        std::thread::spawn(move || {
            loop {
                if stop.load(std::sync::atomic::Ordering::SeqCst) || Instant::now() >= deadline {
                    return;
                }
                let host = {
                    let mut q = queue.lock().unwrap_or_else(|e| e.into_inner());
                    q.pop_front()
                };
                let Some(host) = host else { return };
                let remain = deadline.saturating_duration_since(Instant::now());
                if remain.is_zero() {
                    return;
                }
                let try_timeout = timeout.min(remain);
                let host = host.trim_end_matches('.').to_string();
                // Second flag: attempt got less than the full timeout,
                // so its failure is not definitive.
                if tx
                    .send((connect(&host, try_timeout), try_timeout < timeout))
                    .is_err()
                {
                    return;
                }
            }
        });
    }
    drop(tx);
    let mut done = 0usize;
    let mut any_truncated = false;
    loop {
        let remain = deadline.saturating_duration_since(Instant::now());
        if remain.is_zero() {
            stop.store(true, std::sync::atomic::Ordering::SeqCst);
            return None;
        }
        match rx.recv_timeout(remain) {
            Ok((Some(true), _)) => {
                stop.store(true, std::sync::atomic::Ordering::SeqCst);
                return Some(true);
            }
            Ok((attempt, truncated)) => {
                done += 1;
                // None (inconclusive/policy-refused) is not a
                // definitive refusal either.
                any_truncated |= truncated || attempt.is_none();
                if done >= total {
                    // All attempted hosts refused; definitive only
                    // if every attempt had its full timeout.
                    return if any_truncated || discarded {
                        None
                    } else {
                        Some(false)
                    };
                }
            }
            Err(_) => {
                stop.store(true, std::sync::atomic::Ordering::SeqCst);
                return None;
            }
        }
    }
}

#[cfg(test)]
mod neon41710_a_tests {
    use super::*;
    struct Slow;
    impl Resolver for Slow {
        fn query(&self, _d: &str, _q: u16) -> Option<Vec<String>> {
            std::thread::sleep(Duration::from_millis(300));
            Some(vec![])
        }
    }
    #[test]
    fn m8_deadline_bounds_dnsbl() {
        let t0 = Instant::now();
        let r = check_dnsbl_deadline(
            &Slow,
            "8.8.4.4".parse().unwrap(),
            Instant::now() + Duration::from_millis(150),
        );
        // Two waves would take ~600ms; deadline stops wave two starting.
        assert!(
            t0.elapsed() < Duration::from_millis(550),
            "{:?}",
            t0.elapsed()
        );
        assert!(r.total < 29, "unstarted zones unknown: {r:?}");
    }
}
