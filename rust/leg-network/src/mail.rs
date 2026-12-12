//! Mail port-25 + DNSBL (29 zones). DNSBL: reversed qname A query via
//! resolver; 127.0.0.2-254 = listed, Spamhaus 127.0.0.10/11 = PBL,
//! 127.255.x = refused/unknown (never counted clean), empty = clean,
//! unrecognised non-empty = unknown. IPv6 only zen.spamhaus.org.
use crate::dns::{Resolver, QTYPE_MX};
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
pub const MAIL_DOMAINS: &[&str] = &["gmail.com", "outlook.com", "qq.com"];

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
    let answers: Vec<Option<Vec<String>>> =
        crate::pool::map_scoped(zones.iter().map(|z| z.to_string()).collect(), 16, |zone| {
            resolver.query(&dnsbl_qname(ip, &zone), crate::dns::QTYPE_A)
        })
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
    }
    res.clean = res.total.saturating_sub(res.marked);
    res.listed.sort();
    res.pbl.sort();
    res
}
/// TCP connect to host:port, family-pinned when requested. Hostname
/// resolution here is for user/mail targets (baseline _connect_host).
pub fn connect_host(
    host: &str,
    port: u16,
    timeout: Duration,
    family: u8,
) -> std::io::Result<TcpStream> {
    let deadline = Instant::now() + timeout;
    let addrs = crate::dns::resolve_timed(host, port, timeout)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::TimedOut, e))?;
    let mut last = None;
    for addr in addrs
        .into_iter()
        .filter(|a| family == 0 || (family == 4 && a.is_ipv4()) || (family == 6 && a.is_ipv6()))
    {
        let remain = deadline.saturating_duration_since(Instant::now());
        if remain.is_zero() {
            break;
        }
        match TcpStream::connect_timeout(&addr, remain) {
            Ok(s) => return Ok(s),
            Err(e) => last = Some(e),
        }
    }
    Err(last.unwrap_or_else(|| {
        std::io::Error::new(std::io::ErrorKind::NotFound, "no address for family")
    }))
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
/// MX lookup then TCP/25 to every MX, 12s total budget. None = unknown
/// (MX query failed or budget-truncated last attempt), never guessed.
pub fn check_mx_port25<R: Resolver>(
    resolver: &R,
    domain: &str,
    timeout: Duration,
    family: u8,
) -> Option<bool> {
    check_mx_with(
        resolver,
        domain,
        timeout,
        family,
        std::sync::Arc::new(move |host: &str, to: Duration| {
            connect_host(host, 25, to, family).is_ok()
        }),
    )
}
pub type MxConnect = std::sync::Arc<dyn Fn(&str, Duration) -> bool + Send + Sync>;
pub fn check_mx_with<R: Resolver>(
    resolver: &R,
    domain: &str,
    timeout: Duration,
    _family: u8,
    connect: MxConnect,
) -> Option<bool> {
    if timeout.is_zero() {
        return None; // no budget: unknown, never a definitive false
    }
    let mxs = resolver.query(domain, QTYPE_MX)?;
    // Null MX (RFC 7505): "." / "" / "0 ." target = no mail accepted;
    // never connect to it.
    let is_null = |m: &str| {
        let t = m.trim();
        let t = t.strip_prefix("0 ").map(|x| x.trim()).unwrap_or(t);
        t.is_empty() || t == "."
    };
    if !mxs.is_empty() && mxs.iter().all(|m| is_null(m)) {
        return Some(false);
    }
    let mxs: Vec<String> = mxs.into_iter().filter(|m| !is_null(m)).collect();
    let mxs: Vec<String> = if mxs.is_empty() {
        vec![domain.to_string()]
    } else {
        mxs
    }; // implicit MX
    let deadline = Instant::now() + Duration::from_secs(12);
    let try_timeout = timeout.min(Duration::from_secs(12));
    // Detached workers + channel: first success returns immediately,
    // a hung MX never joins/blocks the verdict (scope would join all).
    let (tx, rx) = std::sync::mpsc::channel::<bool>();
    for mx in &mxs {
        let (tx, connect) = (tx.clone(), connect.clone());
        let host = mx.trim_end_matches('.').to_string();
        std::thread::spawn(move || {
            let _ = tx.send(connect(&host, try_timeout));
        });
    }
    drop(tx);
    let mut done = 0usize;
    loop {
        let remain = deadline.saturating_duration_since(Instant::now());
        if remain.is_zero() {
            return None;
        }
        match rx.recv_timeout(remain) {
            Ok(true) => return Some(true),
            Ok(false) => {
                done += 1;
                if done >= mxs.len() {
                    return if try_timeout + Duration::from_millis(100) < timeout {
                        None
                    } else {
                        Some(false)
                    };
                }
            }
            Err(_) => return None,
        }
    }
}
