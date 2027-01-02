//! DNS wire codec + plain UDP / DoH / DoT test tables and probes.
//! Tables verbatim from baseline: plain 26 providers/50 IPs, DoH v4 15,
//! DoT v4 12, v6 resolvers 13 (UDP+DoT), DoH v6 7. Query name google.com,
//! A record, RD set — same as baseline _bq().
use crate::transport::nonzero_timeout;
use crate::transport::{Family, HttpClient, HttpRequest, Transport};
use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, ToSocketAddrs, UdpSocket};
use std::time::{Duration, Instant};

/// Slot budget for `resolve_timed` workers (H1). A slot is held by a
/// waiting caller; when the caller times out the slot moves to the
/// abandoned list instead of being held by the (possibly hung)
/// worker thread forever. Abandoned slots are reclaimed early when
/// their worker eventually exits, or after `ABANDONED_TTL` if it
/// never does — so 64 hung getaddrinfo calls can no longer poison
/// resolution for the rest of the process lifetime. Thread growth
/// stays bounded: at most `MAX_WORKERS` live workers are admitted,
/// and under a permanently hung resolver at most `MAX_WORKERS` new
/// threads per TTL window can be spawned as expired slots recycle
/// (the hung threads themselves are unkillable; rate-limiting their
/// replacement is the strongest bound available).
struct SlotBudget {
    waiting: usize,
    abandoned: std::collections::VecDeque<Instant>,
}
const MAX_RESOLVE_WORKERS: usize = 64;
const ABANDONED_TTL: Duration = Duration::from_secs(60);
impl SlotBudget {
    fn prune(&mut self, now: Instant) {
        while self
            .abandoned
            .front()
            .is_some_and(|t| now.duration_since(*t) >= ABANDONED_TTL)
        {
            self.abandoned.pop_front();
        }
    }
    fn try_acquire(&mut self, now: Instant) -> bool {
        self.prune(now);
        if self.waiting + self.abandoned.len() >= MAX_RESOLVE_WORKERS {
            return false;
        }
        self.waiting += 1;
        true
    }
    /// Caller got a result (or spawn failed): slot freed at once.
    fn finish(&mut self) {
        self.waiting = self.waiting.saturating_sub(1);
    }
    /// Caller timed out: slot transfers to the abandoned list.
    fn abandon(&mut self, now: Instant) {
        self.waiting = self.waiting.saturating_sub(1);
        self.abandoned.push_back(now);
    }
    /// An abandoned worker finally exited: reclaim its slot early
    /// instead of waiting out the TTL.
    fn worker_done(&mut self) {
        self.abandoned.pop_front();
    }
}
fn resolve_budget() -> std::sync::MutexGuard<'static, SlotBudget> {
    static BUDGET: std::sync::Mutex<SlotBudget> = std::sync::Mutex::new(SlotBudget {
        waiting: 0,
        abandoned: std::collections::VecDeque::new(),
    });
    BUDGET.lock().unwrap_or_else(|e| e.into_inner())
}

/// Bounded getaddrinfo: worker thread + channel, fail-closed on timeout.
/// The abandoned worker is bounded by the OS resolver; callers pass only
/// their remaining deadline so a hung lookup cannot extend the operation.
pub fn resolve_timed(host: &str, port: u16, timeout: Duration) -> Result<Vec<SocketAddr>, String> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(vec![SocketAddr::new(ip, port)]);
    }
    if timeout.is_zero() {
        return Err("dns resolution timed out".into());
    }
    if !resolve_budget().try_acquire(Instant::now()) {
        return Err("too many concurrent dns resolutions".into());
    }
    // Per-call state: 0 = caller waiting, 1 = caller abandoned,
    // 2 = worker done. Whoever wins the CAS out of 0 owns the slot
    // accounting, so finish/abandon/worker_done fire exactly once.
    let state = std::sync::Arc::new(std::sync::atomic::AtomicU8::new(0));
    let worker_state = state.clone();
    let host = host.to_string();
    let (tx, rx) = std::sync::mpsc::channel();
    let spawned = std::thread::Builder::new().spawn(move || {
        let r = (host.as_str(), port)
            .to_socket_addrs()
            .map(|it| it.collect::<Vec<_>>())
            .map_err(|e| e.to_string());
        let _ = tx.send(r);
        // Exactly one side wins the transition out of 0: if we do,
        // the caller frees the slot; if the caller already moved
        // 0->1 (abandoned), we reclaim the abandoned slot now.
        if worker_state
            .compare_exchange(
                0,
                2,
                std::sync::atomic::Ordering::SeqCst,
                std::sync::atomic::Ordering::SeqCst,
            )
            .is_err()
        {
            resolve_budget().worker_done();
        }
    });
    if spawned.is_err() {
        resolve_budget().finish();
        return Err("dns resolution thread spawn failed".into());
    }
    match rx.recv_timeout(timeout) {
        Ok(r) => {
            resolve_budget().finish();
            r
        }
        Err(_) => {
            // Timeout (or worker died without sending): transfer
            // the slot to the abandoned list so a hung worker
            // cannot hold it forever. If the worker finished in
            // the same instant (CAS fails), just free the slot.
            if state
                .compare_exchange(
                    0,
                    1,
                    std::sync::atomic::Ordering::SeqCst,
                    std::sync::atomic::Ordering::SeqCst,
                )
                .is_ok()
            {
                resolve_budget().abandon(Instant::now());
            } else {
                resolve_budget().finish();
            }
            Err("dns resolution timed out".into())
        }
    }
}

pub const DNS_PLAIN: &[(&str, &[&str])] = &[
    ("Cloudflare", &["1.1.1.1", "1.0.0.1"]),
    ("Google", &["8.8.8.8", "8.8.4.4"]),
    ("Quad9", &["9.9.9.9", "149.112.112.112"]),
    ("OpenDNS", &["208.67.222.222", "208.67.220.220"]),
    ("AliDNS", &["223.5.5.5", "223.6.6.6"]),
    ("DNSPod", &["119.29.29.29", "182.254.116.116"]),
    ("114DNS", &["114.114.114.114", "114.114.115.115"]),
    ("Baidu", &["180.76.76.76"]),
    ("Yandex", &["77.88.8.8", "77.88.8.1"]),
    ("AdGuard", &["94.140.14.14", "94.140.15.15"]),
    ("Comodo", &["8.26.56.26", "8.20.247.20"]),
    ("Level3", &["4.2.2.1", "4.2.2.2"]),
    ("Verisign", &["64.6.64.6", "64.6.65.6"]),
    ("Shecan", &["178.22.122.100", "185.51.200.2"]),
    ("CleanBrowsing", &["185.228.168.9", "185.228.169.9"]),
    ("CZ.NIC", &["185.43.135.1", "217.31.204.1"]),
    ("DNS.SB", &["185.222.222.222", "45.11.45.11"]),
    ("Hurricane", &["74.82.42.42"]),
    ("HiNet", &["168.95.1.1", "168.95.192.1"]),
    ("SafeDNS", &["195.46.39.39", "195.46.39.40"]),
    ("Cloudflare Sec", &["1.1.1.2", "1.0.0.2"]),
    ("Cloudflare Fam", &["1.1.1.3", "1.0.0.3"]),
    ("Quad9 ECS", &["9.9.9.11", "149.112.112.11"]),
    ("NextDNS", &["45.90.28.0", "45.90.30.0"]),
    ("ControlD", &["76.76.2.0", "76.76.10.0"]),
    ("Mullvad", &["194.242.2.2", "194.242.2.3"]),
];
pub const DNS_DOH: &[(&str, &str)] = &[
    ("Cloudflare-DoH", "https://cloudflare-dns.com/dns-query"),
    ("Cloudflare-DoH-IP", "https://1.1.1.1/dns-query"),
    ("Google-DoH", "https://dns.google/dns-query"),
    ("AliDNS-DoH", "https://dns.alidns.com/dns-query"),
    ("DNSPod-DoH", "https://doh.pub/dns-query"),
    ("AdGuard-DoH", "https://dns.adguard-dns.com/dns-query"),
    ("Wikimedia-DoH", "https://wikimedia-dns.org/dns-query"),
    ("ControlD-DoH", "https://freedns.controld.com/p0"),
    (
        "CleanBrowsing-DoH",
        "https://doh.cleanbrowsing.org/doh/family-filter/",
    ),
    ("LibreDNS-DoH", "https://doh.libredns.gr/dns-query"),
    ("OpenDNS-DoH", "https://doh.opendns.com/dns-query"),
    ("DNS.SB-DoH", "https://doh.dns.sb/dns-query"),
    ("NextDNS-DoH", "https://dns.nextdns.io/dns-query"),
    (
        "Cloudflare Sec-DoH",
        "https://security.cloudflare-dns.com/dns-query",
    ),
    (
        "Cloudflare Fam-DoH",
        "https://family.cloudflare-dns.com/dns-query",
    ),
];
pub const DNS_DOT: &[(&str, &str, &str)] = &[
    ("Cloudflare-DoT", "1.1.1.1", "cloudflare-dns.com"),
    ("Google-DoT", "8.8.8.8", "dns.google"),
    ("Quad9-DoT", "9.9.9.9", "dns.quad9.net"),
    ("AliDNS-DoT", "223.5.5.5", "dns.alidns.com"),
    ("AdGuard-DoT", "94.140.14.14", "dns.adguard-dns.com"),
    ("Mullvad-DoT", "194.242.2.2", "dns.mullvad.net"),
    ("NextDNS-DoT", "45.90.28.0", "dns.nextdns.io"),
    ("Quad9 ECS-DoT", "9.9.9.11", "dns11.quad9.net"),
    (
        "Cloudflare Sec-DoT",
        "1.1.1.2",
        "security.cloudflare-dns.com",
    ),
    ("Cloudflare Fam-DoT", "1.1.1.3", "family.cloudflare-dns.com"),
    (
        "CleanBrowsing-DoT",
        "185.228.168.9",
        "doh.cleanbrowsing.org",
    ),
    ("CZ.NIC-DoT", "185.43.135.1", "odvr.nic.cz"),
];
pub const DNS_V6: &[(&str, &str, &str)] = &[
    ("Cloudflare", "2606:4700:4700::1111", "cloudflare-dns.com"),
    ("Google", "2001:4860:4860::8888", "dns.google"),
    ("Quad9", "2620:fe::fe", "dns.quad9.net"),
    ("AdGuard", "2a10:50c0::ad1:ff", "dns.adguard-dns.com"),
    ("OpenDNS", "2620:0:ccc::2", "dns.opendns.com"),
    ("AliDNS", "2400:3200::1", "dns.alidns.com"),
    ("DNSPod", "2402:4e00::", "dot.pub"),
    ("Mullvad", "2a07:e340::2", "dns.mullvad.net"),
    ("NextDNS", "2a07:a8c1::", "dns.nextdns.io"),
    ("CZ.NIC", "2001:148f:ffff::1", "odvr.nic.cz"),
    ("ControlD", "2606:1a40::22", "dns.controld.com"),
    ("DNS.SB", "2a09::", "doh.dns.sb"),
    ("Quad9 ECS", "2620:fe::11", "dns11.quad9.net"),
];
pub const DNS_DOH6: &[(&str, &str, &str, &str)] = &[
    (
        "Cloudflare",
        "2606:4700:4700::1111",
        "cloudflare-dns.com",
        "/dns-query",
    ),
    ("Google", "2001:4860:4860::8888", "dns.google", "/dns-query"),
    (
        "AdGuard",
        "2a10:50c0::ad1:ff",
        "dns.adguard-dns.com",
        "/dns-query",
    ),
    ("NextDNS", "2a07:a8c1::", "dns.nextdns.io", "/dns-query"),
    ("ControlD", "2606:1a40::22", "freedns.controld.com", "/p0"),
    ("DNS.SB", "2a09::", "doh.dns.sb", "/dns-query"),
    ("OpenDNS", "2620:0:ccc::2", "doh.opendns.com", "/dns-query"),
];

/// IDNA (punycode) encode a domain: non-ASCII labels become xn--…
/// (baseline domain.encode("idna")); ASCII labels pass through.
pub fn idna_encode(domain: &str) -> Result<String, String> {
    let trailing = domain.ends_with('.');
    let d = domain.trim_end_matches('.');
    if d.is_empty() {
        return Err("empty domain".into());
    }
    let mut out_labels = Vec::new();
    for label in d.split(['.', '\u{3002}', '\u{ff0e}', '\u{ff61}']) {
        if label.is_empty() {
            return Err("empty DNS label".into());
        }
        // Whitespace/control bytes are never valid in a wire label
        // (ASCII path passed them through; punycode would encode them).
        if label
            .chars()
            .any(|c| c.is_whitespace() || (c as u32) < 0x20 || c as u32 == 0x7f)
        {
            return Err("invalid DNS label".into());
        }
        // Nameprep mapping (L-01, parity with Python IDNA2003 for
        // the common cases): ß->ss, fullwidth forms, ligatures.
        let mapped: String = label
            .chars()
            .flat_map(|c| match c {
                'ß' | 'ẞ' => "ss".chars().collect::<Vec<_>>(),
                'ﬀ' => "ff".chars().collect(),
                'ﬁ' => "fi".chars().collect(),
                'ﬂ' => "fl".chars().collect(),
                'ﬃ' => "ffi".chars().collect(),
                'ﬄ' => "ffl".chars().collect(),
                'ﬅ' | 'ﬆ' => "st".chars().collect(),
                '\u{ff01}'..='\u{ff5e}' => {
                    vec![char::from_u32(c as u32 - 0xfee0).unwrap_or(c)]
                }
                _ => vec![c],
            })
            .collect();
        let orig_ascii = label.is_ascii();
        let label = mapped.as_str();
        if label.is_ascii() {
            if label.len() > 63 {
                return Err("DNS label too long".into());
            }
            out_labels.push(if orig_ascii {
                label.to_string()
            } else {
                label.to_lowercase()
            });
        } else {
            // Each codepoint emits >=1 punycode char, so >59 chars
            // cannot fit a 63-byte label; reject before the encoder
            // (also bounds its arithmetic).
            if label.chars().count() > 59 {
                return Err("DNS label too long".into());
            }
            let enc = format!(
                "xn--{}",
                punycode_encode(&label.to_lowercase()).ok_or("punycode overflow")?
            );
            if enc.len() > 63 {
                return Err("DNS label too long".into());
            }
            out_labels.push(enc);
        }
    }
    let mut out = out_labels.join(".");
    if trailing {
        out.push('.');
    }
    // 253 text chars without the root dot; a trailing dot is
    // the same wire name (255) and must not count against it.
    if out.len() > 253 + usize::from(trailing) {
        return Err("DNS name too long".into());
    }
    Ok(out)
}
fn punycode_encode(input: &str) -> Option<String> {
    // RFC 3492 punycode, base36 digits a-z0-9.
    let chars: Vec<char> = input.chars().collect();
    let mut out: String = chars.iter().filter(|c| c.is_ascii()).collect();
    let basic = out.len();
    if basic > 0 {
        out.push('-');
    }
    let (mut n, mut delta, mut bias) = (128u32, 0u32, 72u32);
    let mut handled = basic;
    let adapt = |mut d: u32, numpoints: u32, first: bool| -> u32 {
        d = if first { d / 700 } else { d / 2 };
        d += d / numpoints;
        let mut k = 0;
        while d > 455 {
            d /= 35;
            k += 36;
        }
        k + (36 * d) / (d + 38)
    };
    let digit = |d: u32| -> char {
        if d < 26 {
            (b'a' + d as u8) as char
        } else {
            (b'0' + (d - 26) as u8) as char
        }
    };
    while handled < chars.len() {
        let m = chars
            .iter()
            .map(|c| *c as u32)
            .filter(|c| *c >= n)
            .min()
            .unwrap();
        delta = delta.checked_add((m - n).checked_mul(handled as u32 + 1)?)?;
        n = m;
        for c in &chars {
            let cp = *c as u32;
            if cp < n {
                delta = delta.checked_add(1)?;
            }
            if cp == n {
                let mut q = delta;
                let mut k = 36u32;
                loop {
                    let t = if k <= bias {
                        1
                    } else if k >= bias + 26 {
                        26
                    } else {
                        k - bias
                    };
                    if q < t {
                        break;
                    }
                    out.push(digit(t + (q - t) % (36 - t)));
                    q = (q - t) / (36 - t);
                    k += 36;
                }
                out.push(digit(q));
                bias = adapt(delta, handled as u32 + 1, handled == basic);
                delta = 0;
                handled += 1;
            }
        }
        delta = delta.checked_add(1)?;
        n = n.checked_add(1)?;
        if out.len() > 63 {
            return None;
        }
    }
    Some(out)
}
pub fn encode_name(domain: &str) -> Result<Vec<u8>, String> {
    let d = domain.trim_end_matches('.');
    if d.is_empty() {
        return Ok(vec![0]);
    }
    let encoded = idna_encode(d)?;
    let mut out = Vec::new();
    for label in encoded.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(format!("invalid DNS label: {label}"));
        }
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
    if out.len() > 255 {
        return Err("DNS name too long".into());
    }
    Ok(out)
}
pub fn decode_name(pkt: &[u8], mut off: usize) -> Option<(String, usize)> {
    let mut labels: Vec<String> = Vec::new();
    let mut jumped = false;
    let mut next = 0usize;
    let mut hops = 0usize;
    let mut total_len = 1usize; // root terminator
    let mut visited: Vec<usize> = Vec::new();
    loop {
        if off >= pkt.len() || visited.contains(&off) {
            return None;
        }
        visited.push(off);
        let len = *pkt.get(off)? as usize;
        if len == 0 {
            if !jumped {
                next = off + 1;
            }
            break;
        }
        if len & 0xC0 == 0xC0 {
            let ptr = ((len & 0x3F) << 8) | *pkt.get(off + 1)? as usize;
            if ptr >= pkt.len() {
                return None;
            }
            if !jumped {
                next = off + 2;
            }
            jumped = true;
            off = ptr;
            hops += 1;
            if hops > 16 {
                return None;
            }
            continue;
        }
        if len & 0xC0 != 0 || len > 63 {
            return None;
        }
        let start = off + 1;
        let end = start.checked_add(len)?;
        let raw = pkt.get(start..end)?;
        // DNS labels in answers we surface must be printable ASCII-ish;
        // reject NUL/control bytes rather than lossy-decoding bombs.
        // Embedded '.' would conflate one wire label with several
        // when labels are joined; invalid UTF-8 must not collapse
        // distinct labels to U+FFFD and compare equal.
        if raw.iter().any(|b| *b < 0x21 || *b == 0x7f || *b == b'.') {
            return None;
        }
        total_len = total_len.checked_add(len + 1)?;
        if total_len > 255 || labels.len() >= 127 {
            return None;
        }
        labels.push(std::str::from_utf8(raw).ok()?.to_owned());
        off = end;
    }
    Some((labels.join("."), next))
}
pub const QTYPE_CNAME: u16 = 5;
pub const QTYPE_A: u16 = 1;
pub const QTYPE_PTR: u16 = 12;
pub const QTYPE_MX: u16 = 15;
pub const QTYPE_AAAA: u16 = 28;
pub fn build_query(id: u16, domain: &str, qtype: u16) -> Result<Vec<u8>, String> {
    let mut pkt = Vec::new();
    pkt.extend_from_slice(&id.to_be_bytes());
    pkt.extend_from_slice(&0x0100u16.to_be_bytes()); // RD
    pkt.extend_from_slice(&1u16.to_be_bytes());
    pkt.extend_from_slice(&[0; 6]);
    pkt.extend_from_slice(&encode_name(domain)?);
    pkt.extend_from_slice(&qtype.to_be_bytes());
    pkt.extend_from_slice(&1u16.to_be_bytes());
    Ok(pkt)
}
#[derive(Clone, Debug, PartialEq)]
pub struct DnsAnswer {
    pub name: String,
    pub qtype: u16,
    pub class: u16,
    pub ttl: u32,
    pub data: Vec<u8>,
    pub text: Option<String>,
    /// Rdata does not fit the record type (A rdlen!=4, AAAA !=16,
    /// MX too short / name spills, PTR/CNAME name undecodable).
    /// A malformed record is evidence of a broken/filtering
    /// resolver: callers must treat it as unknown, never as an
    /// empty (clean) answer.
    pub malformed: bool,
}
#[derive(Clone, Debug)]
pub struct DnsResponse {
    pub id: u16,
    pub rcode: u16,
    pub truncated: bool,
    pub answers: Vec<DnsAnswer>,
}
pub fn parse_response(pkt: &[u8]) -> Option<DnsResponse> {
    if pkt.len() < 12 {
        return None;
    }
    let u16at = |i: usize| u16::from_be_bytes([pkt[i], pkt[i + 1]]);
    let flags = u16at(2);
    if flags & 0x8000 == 0 {
        return None;
    } // QR must be set
    let (qd, an) = (u16at(4) as usize, u16at(6) as usize);
    if qd > 16 || an > 256 {
        return None;
    }
    let mut off = 12;
    for _ in 0..qd {
        let (_, n) = decode_name(pkt, off)?;
        off = n + 4;
        if off > pkt.len() {
            return None;
        }
    }
    let mut answers = Vec::new();
    for _ in 0..an {
        let (name, n) = decode_name(pkt, off)?;
        off = n;
        if off + 10 > pkt.len() {
            return None;
        }
        let qtype = u16at(off);
        let class = u16at(off + 2);
        let ttl = u32::from_be_bytes([pkt[off + 4], pkt[off + 5], pkt[off + 6], pkt[off + 7]]);
        let rdlen = u16at(off + 8) as usize;
        off += 10;
        let data = pkt.get(off..off + rdlen)?.to_vec();
        let text = match qtype {
            QTYPE_A if rdlen == 4 => {
                Some(IpAddr::from([data[0], data[1], data[2], data[3]]).to_string())
            }
            QTYPE_AAAA if rdlen == 16 => {
                let mut b = [0u8; 16];
                b.copy_from_slice(&data);
                Some(IpAddr::from(b).to_string())
            }
            // The name's inline portion must fit inside rdata; a
            // compression pointer may jump out, labels may not spill
            // into the next record.
            QTYPE_PTR | QTYPE_CNAME => decode_name(pkt, off)
                .filter(|(_, next)| *next == off + rdlen)
                .map(|(s, _)| s),
            QTYPE_MX if rdlen > 2 => decode_name(pkt, off + 2)
                .filter(|(_, next)| *next == off + rdlen)
                .map(|(s, _)| {
                    // Null MX root target decodes as "." (RFC 7505),
                    // not the empty string.
                    if s.is_empty() { ".".to_string() } else { s }
                }),
            _ => None,
        };
        let malformed = match qtype {
            QTYPE_A => rdlen != 4,
            QTYPE_AAAA => rdlen != 16,
            QTYPE_PTR | QTYPE_CNAME | QTYPE_MX => text.is_none(),
            _ => false,
        };
        answers.push(DnsAnswer {
            name,
            qtype,
            class,
            ttl,
            data,
            text,
            malformed,
        });
        off += rdlen;
    }
    Some(DnsResponse {
        id: u16at(0),
        rcode: flags & 0xF,
        truncated: flags & 0x0200 != 0,
        answers,
    })
}
/// Baseline _dns_test_ok core: id/QR/opcode/rcode/question match, not truncated,
/// at least one answer.
pub fn dns_test_ok(resp: &[u8], tid: u16, query: &[u8]) -> bool {
    match validate_response(resp, tid, query) {
        Some(r) => r.rcode == 0 && has_valid_a(&r),
        None => false,
    }
}
/// F-33: a DNS test (google.com A) only passes with at least one
/// well-formed A record; CNAME-only / TXT / malformed-A answers
/// from a filtering resolver are not a successful resolution.
pub fn has_valid_a(r: &DnsResponse) -> bool {
    r.answers.iter().any(|a| {
        a.qtype == QTYPE_A
            && !a.malformed
            && a.text
                .as_deref()
                .is_some_and(|t| t.parse::<std::net::Ipv4Addr>().is_ok())
    })
}
/// Cryptographically random transaction ID in 1..=65534 (baseline
/// secrets.randbelow(65534)+1). Fail-closed: no weak fallback.
fn rand_id() -> Option<u16> {
    // Rejection sampling: modulo would bias IDs 1 and 2 to 2x.
    loop {
        let mut b = [0u8; 2];
        getrandom::fill(&mut b).ok()?;
        let v = u16::from_be_bytes(b);
        if v < 65534 {
            return Some(v + 1);
        }
    }
}

/// Response must echo the question (name case-insensitive, qtype, qclass),
/// carry QR=1, opcode=0, TC=0 and the query ID. Rcode/answers are the
/// caller's call (NXDOMAIN is a valid answer for Resolver).
pub fn validate_response(resp: &[u8], tid: u16, query: &[u8]) -> Option<DnsResponse> {
    if resp.len() < 12 || query.len() < 12 {
        return None;
    }
    let flags = u16::from_be_bytes([resp[2], resp[3]]);
    if flags & 0x8000 == 0 || flags & 0x0200 != 0 || (flags >> 11) & 0xF != 0 {
        return None;
    }
    // qdcount must be exactly 1 (baseline): 0 or >1 means the
    // question echo below would parse answers as questions.
    if u16::from_be_bytes([resp[4], resp[5]]) != 1 {
        return None;
    }
    let r = parse_response(resp)?;
    if r.id != tid || r.truncated {
        return None;
    }
    let (qn, qn_end) = decode_name(query, 12)?;
    let (rn, rn_end) = decode_name(resp, 12)?;
    if !qn.eq_ignore_ascii_case(&rn) {
        return None;
    }
    // qtype+qclass echo
    if query.get(qn_end..qn_end + 4)? != resp.get(rn_end..rn_end + 4)? {
        return None;
    }
    let qclass = u16::from_be_bytes([query[qn_end + 2], query[qn_end + 3]]);
    // Owner/class binding: every answer must belong to the qname or
    // to a name reached through the answer section's own CNAME
    // chain, and carry the question class. An answer owned by an
    // unrelated name (evil.example answering for example.com) is a
    // spoofed/filtered response, not data.
    let mut allowed: Vec<String> = vec![qn.to_ascii_lowercase()];
    // Fixpoint over the CNAME chain (answer order is not guaranteed).
    loop {
        let mut grew = false;
        for a in &r.answers {
            if a.qtype == QTYPE_CNAME
                && allowed.iter().any(|n| n.eq_ignore_ascii_case(&a.name))
                && let Some(t) = &a.text
            {
                let t = t.trim_end_matches('.').to_ascii_lowercase();
                if !allowed.contains(&t) {
                    allowed.push(t);
                    grew = true;
                }
            }
        }
        if !grew {
            break;
        }
    }
    let qtype = u16::from_be_bytes([query[qn_end], query[qn_end + 1]]);
    for a in &r.answers {
        if a.class != qclass {
            return None;
        }
        if !allowed.iter().any(|n| n.eq_ignore_ascii_case(&a.name)) {
            return None;
        }
        // A CNAME owner must not also carry other data (RFC 1034
        // 3.6.2): accepting e.g. A at the CNAME owner lets a
        // filtering resolver pass dns_test_ok without the target.
        if qtype != QTYPE_CNAME
            && a.qtype != QTYPE_CNAME
            && r.answers
                .iter()
                .any(|c| c.qtype == QTYPE_CNAME && c.name.eq_ignore_ascii_case(&a.name))
        {
            return None;
        }
    }
    Some(r)
}
/// Plain UDP query to a literal-IP server (no local DNS for the server itself).
pub fn query_udp(
    server: IpAddr,
    domain: &str,
    qtype: u16,
    timeout: Duration,
) -> Option<DnsResponse> {
    query_udp_port(server, 53, domain, qtype, timeout)
}
fn query_udp_port(
    server: IpAddr,
    port: u16,
    domain: &str,
    qtype: u16,
    timeout: Duration,
) -> Option<DnsResponse> {
    let id = rand_id()?;
    let pkt = build_query(id, domain, qtype).ok()?;
    let bind: &str = if server.is_ipv6() {
        "[::]:0"
    } else {
        "0.0.0.0:0"
    };
    let sock = UdpSocket::bind(bind).ok()?;
    sock.set_read_timeout(Some(nonzero_timeout(timeout))).ok()?;
    sock.connect((server, port)).ok()?;
    // EINTR is not a failure: retry within the deadline.
    loop {
        match sock.send(&pkt) {
            Ok(_) => break,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => return None,
        }
    }
    let deadline = Instant::now() + timeout;
    let mut buf = [0u8; 4096];
    loop {
        // Shrink each recv to the remaining deadline: a drip of
        // invalid packets must not extend the total timeout.
        let remain = deadline.checked_duration_since(Instant::now())?;
        if remain.is_zero() {
            return None;
        }
        sock.set_read_timeout(Some(nonzero_timeout(remain))).ok()?;
        let (n, _) = match sock.recv_from(&mut buf) {
            Ok(v) => v,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => return None,
        };
        if let Some(r) = validate_response(&buf[..n], id, &pkt) {
            return Some(r);
        }
        // Truncated (TC) answer to our query: the query carries
        // no EDNS, so >512B answers truncate. Standard fallback
        // is the same query over TCP, inside the same deadline.
        if n >= 12
            && u16::from_be_bytes([buf[0], buf[1]]) == id
            && buf[2] & 0x80 != 0
            && buf[2] & 0x02 != 0
        {
            let remain = deadline.checked_duration_since(Instant::now())?;
            if remain.is_zero() {
                return None;
            }
            return query_tcp_same(server, port, &pkt, id, remain);
        }
        if Instant::now() >= deadline {
            return None;
        }
    }
}

/// Same wire query over TCP (TC fallback), deadline-bounded.
fn query_tcp_same(
    server: IpAddr,
    port: u16,
    pkt: &[u8],
    id: u16,
    timeout: Duration,
) -> Option<DnsResponse> {
    // Absolute deadline: `timeout` is the UDP call's remaining
    // budget, not a per-operation allowance. A fixed read_timeout
    // around read_exact re-arms on every drip byte (16384 bytes
    // at 1 byte/timeout = 16384x overrun); DeadlineStream shrinks
    // each op to the time left and errors once expired.
    let deadline = Instant::now() + timeout;
    let stream = std::net::TcpStream::connect_timeout(
        &SocketAddr::new(server, port),
        nonzero_timeout(timeout),
    )
    .ok()?;
    let mut stream = crate::transport::DeadlineStream::new(stream, deadline);
    stream.write_all(&(pkt.len() as u16).to_be_bytes()).ok()?;
    stream.write_all(pkt).ok()?;
    let mut len = [0u8; 2];
    stream.read_exact(&mut len).ok()?;
    let n = u16::from_be_bytes(len) as usize;
    if !(12..=16384).contains(&n) {
        return None;
    }
    let mut buf = vec![0u8; n];
    stream.read_exact(&mut buf).ok()?;
    validate_response(&buf, id, pkt)
}
/// Resolver abstraction so PTR/DNSBL/MX are mockable offline.
pub trait Resolver: Send + Sync {
    /// None = query failed/unknown; Some(vec![]) = NXDOMAIN/no records.
    fn query(&self, domain: &str, qtype: u16) -> Option<Vec<String>>;
    /// Query bounded by an outer total deadline (H2). The default
    /// can only refuse to start past the deadline — it cannot
    /// interrupt `query` — so real resolvers override it to clamp
    /// their internal budget to the remaining time.
    fn query_deadline(&self, domain: &str, qtype: u16, deadline: Instant) -> Option<Vec<String>> {
        if Instant::now() >= deadline {
            return None;
        }
        self.query(domain, qtype)
    }
}
pub struct UdpResolver {
    pub servers: Vec<IpAddr>,
    pub timeout: Duration,
}
impl UdpResolver {
    fn query_addrs(&self, servers: &[SocketAddr], domain: &str, qtype: u16) -> Option<Vec<String>> {
        self.query_addrs_deadline(servers, domain, qtype, None)
    }
    fn query_addrs_deadline(
        &self,
        servers: &[SocketAddr],
        domain: &str,
        qtype: u16,
        outer: Option<Instant>,
    ) -> Option<Vec<String>> {
        // Total budget across servers and CNAME hops, capped at
        // 4x per-query timeout regardless of server count: callers
        // budget around it (DNSBL 20s / MX 12s at timeout 2.5s),
        // and many silent nameservers must not stretch one call
        // linearly past those deadlines. An outer deadline (H2)
        // clamps this further: per-server timeouts below already
        // take min(self.timeout, remaining), so the whole query
        // returns by the outer deadline instead of overrunning it.
        let own = Instant::now() + self.timeout.saturating_mul(4);
        let deadline = outer.map_or(own, |d| d.min(own));
        let mut current = domain.trim_end_matches('.').to_string();
        let mut seen: Vec<String> = Vec::new();
        for _ in 0..=8 {
            if seen.iter().any(|x| x.eq_ignore_ascii_case(&current)) {
                return None;
            }
            seen.push(current.clone());
            let mut got: Option<DnsResponse> = None;
            // Neon final10 F-04: a dead backup nameserver must not
            // fail every DNSBL/PTR query when another server gave a
            // definitive NXDOMAIN/NODATA. Silence is no evidence
            // either way; SERVFAIL/malformed still veto the empty
            // verdict (they signal resolver trouble, not absence).
            let mut empty_votes = 0usize;
            let mut other_votes = 0usize;
            for srv in servers {
                let remain = deadline.checked_duration_since(Instant::now())?;
                if remain.is_zero() {
                    return None;
                }
                let Some(r) = query_udp_port(
                    srv.ip(),
                    srv.port(),
                    &current,
                    qtype,
                    self.timeout.min(remain),
                ) else {
                    continue; // silent server: no vote (F-04)
                };
                if r.rcode == 3 {
                    empty_votes += 1;
                    continue;
                }
                if r.rcode != 0 {
                    other_votes += 1;
                    continue;
                }
                // Malformed records of the asked type (or CNAME):
                // unknown, never clean. Try the next server first.
                if r.answers
                    .iter()
                    .any(|a| a.malformed && (a.qtype == qtype || a.qtype == QTYPE_CNAME))
                {
                    other_votes += 1;
                    continue;
                }
                let has_data = r
                    .answers
                    .iter()
                    .any(|a| a.qtype == qtype && a.text.is_some());
                let has_cname = r
                    .answers
                    .iter()
                    .any(|a| a.qtype == QTYPE_CNAME && a.text.is_some());
                if has_data || has_cname {
                    got = Some(r);
                    break;
                }
                empty_votes += 1; // NODATA
            }
            let r = match got {
                Some(r) => r,
                None if empty_votes > 0 && other_votes == 0 => return Some(vec![]),
                None => return None,
            };
            let direct: Vec<String> = r
                .answers
                .iter()
                .filter(|a| a.qtype == qtype)
                .filter_map(|a| a.text.clone())
                .collect();
            if !direct.is_empty() || qtype == QTYPE_CNAME {
                return Some(direct);
            }
            // CNAME chase: a CNAME-only answer is not an empty result.
            match r
                .answers
                .iter()
                .find(|a| a.qtype == QTYPE_CNAME)
                .and_then(|a| a.text.clone())
            {
                Some(target) if !target.trim_end_matches('.').is_empty() => {
                    current = target.trim_end_matches('.').to_string();
                }
                _ => return Some(vec![]),
            }
        }
        None
    }
}
impl Resolver for UdpResolver {
    fn query(&self, domain: &str, qtype: u16) -> Option<Vec<String>> {
        let addrs: Vec<SocketAddr> = self
            .servers
            .iter()
            .map(|ip| SocketAddr::new(*ip, 53))
            .collect();
        self.query_addrs(&addrs, domain, qtype)
    }
    fn query_deadline(&self, domain: &str, qtype: u16, deadline: Instant) -> Option<Vec<String>> {
        let addrs: Vec<SocketAddr> = self
            .servers
            .iter()
            .map(|ip| SocketAddr::new(*ip, 53))
            .collect();
        self.query_addrs_deadline(&addrs, domain, qtype, Some(deadline))
    }
}
pub fn reverse_name(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(a) => {
            let o = a.octets();
            format!("{}.{}.{}.{}.in-addr.arpa", o[3], o[2], o[1], o[0])
        }
        IpAddr::V6(a) => {
            let hex: String = a.octets().iter().map(|b| format!("{b:02x}")).collect();
            let rev: Vec<String> = hex.chars().rev().map(|c| c.to_string()).collect();
            format!("{}.ip6.arpa", rev.join("."))
        }
    }
}
/// TUN fake-IP ranges (mirrors integration transport / mail):
/// 198.18.0.0/15 and fdfe:dcba:9876::/64. A forward answer in
/// these ranges is a proxy-core mapping, not the host's real
/// address, so it can neither confirm nor refute FCrDNS.
/// H4: fake-IP6 pools are commonly carved from ULA space beyond
/// the mihomo default (e.g. fc00::/18-style allocations, Surge /
/// sing-box fd00::/8 pools): any ULA answer to a public PTR
/// host's AAAA is a mapping or a private answer, never the
/// host's public address, so it is unresolved, not refuted.
pub fn is_fake_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(a) => {
            let o = a.octets();
            o[0] == 198 && (o[1] & 0xFE) == 18
        }
        IpAddr::V6(a) => {
            let s = a.segments();
            (s[0] & 0xfe00) == 0xfc00 // ULA fc00::/7 (incl. fdfe:dcba:9876::/64)
        }
    }
}
/// Forward-answer verdict for one PTR host: Some(true) confirmed,
/// Some(false) definitively refuted (real answers, none matching,
/// or NXDOMAIN/NODATA), None unresolved (query failed, or every
/// answer is a TUN fake-IP mapping).
fn fwd_verdict(fwd: Option<&[String]>, ip: IpAddr) -> Option<bool> {
    // Fallback (public DNS) verdict: empty there is definitive.
    fwd_state_inner(fwd, ip, true).0
}
/// (verdict, saw_fake_ip): query failure is (None, false) and keeps
/// the legacy any_failed path; only fake-IP answers (None, true)
/// earn a public-DNS re-check, so a dead system resolver cannot
/// stack fallback latency onto the collect deadline.
fn fwd_state(fwd: Option<&[String]>, ip: IpAddr) -> (Option<bool>, bool) {
    fwd_state_inner(fwd, ip, false)
}
fn fwd_state_inner(
    fwd: Option<&[String]>,
    ip: IpAddr,
    definitive_empty: bool,
) -> (Option<bool>, bool) {
    let Some(fwd) = fwd else {
        return (None, false);
    };
    // Scan the whole answer set: round-robin A records may list
    // a non-matching address before the target, and a fake-IP
    // after a real mismatch still earns the public re-check.
    let mut fake = false;
    let mut real = false;
    for s in fwd {
        match s.parse::<IpAddr>() {
            Ok(a) if a == ip => return (Some(true), fake),
            Ok(a) if is_fake_ip(a) => fake = true,
            Ok(_) => real = true,
            Err(_) => {}
        }
    }
    if fake {
        (None, true)
    } else if real {
        (Some(false), false)
    } else if fwd.is_empty() {
        // H4: empty AAAA from the system resolver is NOT definitive
        // for an IPv6 PTR: TUN/fake-IP resolvers commonly answer
        // NODATA for AAAA while mapping A, which rendered a false
        // PTR[✗]. Earn the public-DNS re-check; empty there (or
        // empty A here) stays a definitive refutation.
        if ip.is_ipv6() && !definitive_empty {
            (None, true)
        } else {
            (Some(false), false)
        }
    } else {
        // Unparseable-only answers: unresolved, not fake.
        (None, false)
    }
}
/// PTR + FCrDNS: PTR lookup, then forward A/AAAA must contain the IP.
/// NEW-01: under TUN fake-IP the system resolver answers the PTR
/// host with a fake-IP mapping, which never equals the target and
/// used to render a false PTR[✗]. Fake-IP forward answers are
/// unresolved, not refuted: re-check those hosts against public
/// DNS (1.1.1.1/8.8.8.8) directly; if that is also fake/failed the
/// verdict is fcrdns:null (report renders yellow PTR[?]).
pub fn ptr_check<R: Resolver>(resolver: &R, ip: IpAddr) -> serde_json::Value {
    ptr_check_budget(resolver, ip, PTR_CHECK_BUDGET)
}
/// ptr_check with a caller-supplied total budget (PERF legD B2:
/// passive aligns this to the collect deadline instead of the
/// flat 12s, which let a late-started PTR chain overrun the
/// collect deadline by ~9.5s in a detached worker).
pub fn ptr_check_budget<R: Resolver>(
    resolver: &R,
    ip: IpAddr,
    budget: Duration,
) -> serde_json::Value {
    // H4: IPv6 PTR re-checks need IPv6 public DNS; on a v6-only
    // host the hardcoded 1.1.1.1/8.8.8.8 are unreachable and every
    // unresolved host stayed fcrdns:null.
    let public = UdpResolver {
        servers: if ip.is_ipv6() {
            vec![
                "2606:4700:4700::1111".parse().unwrap(),
                "2001:4860:4860::8888".parse().unwrap(),
            ]
        } else {
            vec![IpAddr::from([1, 1, 1, 1]), IpAddr::from([8, 8, 8, 8])]
        },
        timeout: Duration::from_millis(800),
    };
    ptr_check_with_fallback_budget(resolver, Some(&public), ip, budget)
}
/// Total budget for one PTR + FCrDNS check (H2). The serial chain
/// (1 PTR + up to 8 forward + up to 3 fallback queries, each up to
/// 4x resolver timeout) previously had no overall bound and could
/// run ~100s at timeout=2.5s, holding the caller's worker.
pub const PTR_CHECK_BUDGET: Duration = Duration::from_secs(12);
pub fn ptr_check_with_fallback<R: Resolver, F: Resolver>(
    resolver: &R,
    fallback: Option<&F>,
    ip: IpAddr,
) -> serde_json::Value {
    ptr_check_with_fallback_budget(resolver, fallback, ip, PTR_CHECK_BUDGET)
}
pub fn ptr_check_with_fallback_budget<R: Resolver, F: Resolver>(
    resolver: &R,
    fallback: Option<&F>,
    ip: IpAddr,
    budget: Duration,
) -> serde_json::Value {
    use serde_json::json;
    let deadline = Instant::now() + budget;
    let timed_out = |v: &Option<Vec<String>>| v.is_none() && Instant::now() >= deadline;
    let ptr = resolver.query_deadline(&reverse_name(ip), QTYPE_PTR, deadline);
    if timed_out(&ptr) {
        return json!({"ok":false,"err":"PTR check timed out"});
    }
    match ptr {
        None => json!({"ok":false,"err":"PTR query failed"}),
        Some(names) if names.is_empty() => json!({"ok":true,"ptr":null,"fcrdns":false}),
        Some(names) => {
            let qtype = if ip.is_ipv6() { QTYPE_AAAA } else { QTYPE_A };
            let mut any_failed = false;
            let mut first_host: Option<String> = None;
            let mut unresolved: Vec<String> = Vec::new();
            // Cap forward checks: PTR count is resolver-controlled
            // (up to 256); 8 names is ample for FCrDNS evidence.
            for name in names.iter().take(8) {
                // H2: stop the serial chain at the total deadline
                // with an explicit timeout instead of starting
                // another full-length query.
                if Instant::now() >= deadline {
                    return json!({"ok":false,"err":"PTR check timed out"});
                }
                let host = name.trim_end_matches('.');
                if host.is_empty() {
                    any_failed = true;
                    continue;
                }
                if first_host.is_none() {
                    first_host = Some(host.to_string());
                }
                let fwd = resolver.query_deadline(host, qtype, deadline);
                if timed_out(&fwd) {
                    return json!({"ok":false,"err":"PTR check timed out"});
                }
                match fwd_state(fwd.as_deref(), ip) {
                    // Hit returns immediately: a later PTR's forward
                    // failure must not veto a confirmed FCrDNS match.
                    (Some(true), _) => {
                        return json!({"ok":true,"ptr":host,"fcrdns":true});
                    }
                    (Some(false), _) => {}
                    (None, true) => unresolved.push(host.to_string()),
                    (None, false) => any_failed = true,
                }
            }
            if !unresolved.is_empty() {
                // Re-check unresolved (fake-IP / failed) hosts via
                // public DNS; a definitive answer there settles it.
                let mut still_unresolved = unresolved.len() > 3;
                if let Some(fb) = fallback {
                    for host in unresolved.iter().take(3) {
                        if Instant::now() >= deadline {
                            return json!({"ok":false,"err":"PTR check timed out"});
                        }
                        let fwd = fb.query_deadline(host, qtype, deadline);
                        if timed_out(&fwd) {
                            return json!({"ok":false,"err":"PTR check timed out"});
                        }
                        match fwd_verdict(fwd.as_deref(), ip) {
                            Some(true) => {
                                return json!({"ok":true,"ptr":host,"fcrdns":true});
                            }
                            Some(false) => {}
                            None => still_unresolved = true,
                        }
                    }
                } else {
                    still_unresolved = true;
                }
                if still_unresolved {
                    return json!({"ok":true,"ptr":first_host,"fcrdns":null});
                }
                // H4: fall through to any_failed instead of an
                // early fcrdns:false — another PTR host whose
                // forward query outright failed must not be
                // silently converted into a refutation.
            }
            if any_failed {
                return json!({"ok":false,"err":"FCrDNS forward query failed"});
            }
            json!({"ok":true,"ptr":first_host,"fcrdns":false})
        }
    }
}
#[cfg(test)]
mod ptr_fake_ip_tests {
    use super::*;
    #[test]
    fn fake_ip_ranges() {
        // H4: whole ULA fc00::/7 counts as fake-IP6 pool space.
        for s in [
            "198.18.0.1",
            "198.19.255.254",
            "fdfe:dcba:9876::1",
            "fd00::1",
            "fc00::1",
            "fd12:3456::9",
        ] {
            assert!(is_fake_ip(s.parse().unwrap()), "{s}");
        }
        for s in [
            "198.17.0.1",
            "198.20.0.1",
            "8.8.8.8",
            "fe80::1",
            "2001:4860:4860::8888",
        ] {
            assert!(!is_fake_ip(s.parse().unwrap()), "{s}");
        }
    }
    #[test]
    fn fwd_verdict_fake_is_unresolved_not_refuted() {
        let ip: IpAddr = "203.0.113.7".parse().unwrap();
        assert_eq!(fwd_verdict(Some(&["198.18.0.9".into()]), ip), None);
        assert_eq!(
            fwd_verdict(Some(&["198.18.0.9".into(), "203.0.113.7".into()]), ip),
            Some(true)
        );
        assert_eq!(fwd_verdict(Some(&["203.0.113.8".into()]), ip), Some(false));
        // Round-robin: mismatch before target still confirms;
        // mismatch before fake still earns the re-check.
        assert_eq!(
            fwd_verdict(Some(&["203.0.113.8".into(), "203.0.113.7".into()]), ip),
            Some(true)
        );
        assert_eq!(
            fwd_state(Some(&["203.0.113.8".into(), "198.18.0.9".into()]), ip),
            (None, true)
        );
        assert_eq!(fwd_verdict(Some(&[]), ip), Some(false));
        assert_eq!(fwd_verdict(None, ip), None);
    }
    struct FakeResolver;
    impl Resolver for FakeResolver {
        fn query(&self, _d: &str, q: u16) -> Option<Vec<String>> {
            if q == QTYPE_PTR {
                Some(vec!["host.example.".into()])
            } else {
                Some(vec!["198.18.0.9".into()])
            }
        }
    }
    struct RealResolver;
    impl Resolver for RealResolver {
        fn query(&self, _d: &str, _q: u16) -> Option<Vec<String>> {
            Some(vec!["203.0.113.7".into()])
        }
    }
    #[test]
    fn ptr_fake_forward_fallback_and_null() {
        let ip: IpAddr = "203.0.113.7".parse().unwrap();
        // Public fallback confirms.
        let v = ptr_check_with_fallback(&FakeResolver, Some(&RealResolver), ip);
        assert_eq!(v["fcrdns"], true, "{v}");
        // Fallback also fake -> null, never false.
        let v = ptr_check_with_fallback(&FakeResolver, Some(&FakeResolver), ip);
        assert!(v["fcrdns"].is_null(), "{v}");
        assert_eq!(v["ok"], true);
        // No fallback -> null.
        let v = ptr_check_with_fallback::<_, FakeResolver>(&FakeResolver, None, ip);
        assert!(v["fcrdns"].is_null(), "{v}");
    }
}
#[derive(Clone, Debug)]
pub struct DnsTestRow {
    pub name: String,
    pub endpoint: String,
    pub proto: &'static str,
    pub ok: bool,
    pub rtt_ms: Option<f64>,
}
fn row(name: &str, ep: &str, proto: &'static str, ok: bool, t0: Instant) -> DnsTestRow {
    DnsTestRow {
        name: name.into(),
        endpoint: ep.into(),
        proto,
        ok,
        rtt_ms: if ok {
            Some(((t0.elapsed().as_secs_f64() * 1000.0) * 10.0).round() / 10.0)
        } else {
            None
        },
    }
}
pub fn test_plain_one(name: &str, ip: &str, timeout: Duration) -> DnsTestRow {
    let t0 = Instant::now();
    let ok = ip
        .parse::<IpAddr>()
        .ok()
        .and_then(|srv| query_udp(srv, "google.com", QTYPE_A, timeout))
        // M-1: same F-33口径 as DoH/DoT dns_test_ok — CNAME-only /
        // malformed-A answers are not a successful resolution.
        .map(|r| r.rcode == 0 && has_valid_a(&r))
        .unwrap_or(false);
    row(name, ip, "UDP53", ok, t0)
}
pub fn b64url_nopad(data: &[u8]) -> String {
    const T: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = ((b[0] as u32) << 16) | ((b[1] as u32) << 8) | b[2] as u32;
        out.push(T[(n >> 18) as usize & 63] as char);
        out.push(T[(n >> 12) as usize & 63] as char);
        if chunk.len() > 1 {
            out.push(T[(n >> 6) as usize & 63] as char);
        }
        if chunk.len() > 2 {
            out.push(T[n as usize & 63] as char);
        }
    }
    out
}
/// DoH GET ?dns= (baseline v4 path), family-pinned, env proxy disabled.
pub fn test_doh_one<T: Transport>(
    client: &HttpClient<T>,
    name: &str,
    url: &str,
    family: Family,
    timeout: Duration,
) -> DnsTestRow {
    let t0 = Instant::now();
    let Some(id) = rand_id() else {
        return row(name, url, "DoH", false, t0);
    };
    let pkt = build_query(id, "google.com", QTYPE_A).unwrap_or_default();
    let mut req = HttpRequest::direct(format!("{url}?dns={}", b64url_nopad(&pkt)), family);
    req.timeout = timeout; // caller budget is the whole budget
    req = req.header("Accept", "application/dns-message");
    let ok = client
        .get_raw(&req)
        .map(|r| r.status == 200 && r.complete && dns_test_ok(&r.body, id, &pkt))
        .unwrap_or(false);
    row(name, url, "DoH", ok, t0)
}
/// DoT framing over an already-TLS-wrapped stream (integration supplies rustls
/// with SNI=host, strict verify; tests supply a loopback plain stream).
pub fn dot_exchange<S: Read + Write>(
    stream: &mut S,
    domain: &str,
    qtype: u16,
) -> Option<DnsResponse> {
    let id = rand_id()?;
    let pkt = build_query(id, domain, qtype).ok()?;
    stream.write_all(&(pkt.len() as u16).to_be_bytes()).ok()?;
    stream.write_all(&pkt).ok()?;
    let mut len = [0u8; 2];
    stream.read_exact(&mut len).ok()?;
    let n = u16::from_be_bytes(len) as usize;
    if !(12..=16384).contains(&n) {
        return None;
    }
    let mut buf = vec![0u8; n];
    stream.read_exact(&mut buf).ok()?;
    validate_response(&buf, id, &pkt)
}
pub fn sort_rows(rows: &mut [DnsTestRow]) {
    rows.sort_by(|a, b| {
        b.ok.cmp(&a.ok).then(
            a.rtt_ms
                .unwrap_or(f64::INFINITY)
                .total_cmp(&b.rtt_ms.unwrap_or(f64::INFINITY)),
        )
    });
}

#[cfg(test)]
mod neon5_tests {
    use super::*;
    #[test]
    fn query_udp_invalid_packets_do_not_extend_timeout() {
        // Server drips invalid (wrong-id) packets every 300ms; the
        // 500ms total timeout must still bound the call (per-recv
        // timeout must shrink to the remaining deadline).
        let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        let port = sock.local_addr().unwrap().port();
        let sent = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let sent2 = sent.clone();
        std::thread::spawn(move || {
            let mut buf = [0u8; 512];
            let Ok((_, peer)) = sock.recv_from(&mut buf) else {
                return;
            };
            // Connected send (unconnected sendto is refused in
            // some sandboxes, which made this test vacuous there).
            let _ = sock.connect(peer);
            for _ in 0..6 {
                if sock.send(&[0u8; 12]).is_ok() {
                    sent2.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                }
                std::thread::sleep(Duration::from_millis(300));
            }
        });
        let t0 = Instant::now();
        let r = query_udp_port(
            "127.0.0.1".parse().unwrap(),
            port,
            "example.com",
            1,
            Duration::from_millis(500),
        );
        assert!(r.is_none());
        // The drip really happened and the client waited out its
        // deadline (not an instant bind/connect failure).
        assert!(
            sent.load(std::sync::atomic::Ordering::SeqCst) >= 1,
            "server never sent an invalid packet: test vacuous"
        );
        assert!(
            t0.elapsed() >= Duration::from_millis(400),
            "returned before deadline: {:?}",
            t0.elapsed()
        );
        assert!(
            t0.elapsed() < Duration::from_millis(580),
            "invalid-packet drip extended timeout: {:?}",
            t0.elapsed()
        );
    }

    /// Mock UDP DNS server answering every query with the given
    /// rcode and zero answers. Returns its address.
    fn mock_dns(rcode: u16) -> SocketAddr {
        let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr = sock.local_addr().unwrap();
        std::thread::spawn(move || {
            let mut buf = [0u8; 2048];
            loop {
                let Ok((n, peer)) = sock.recv_from(&mut buf) else {
                    return;
                };
                let mut resp = buf[..n].to_vec();
                if resp.len() < 12 {
                    continue;
                }
                // QR+RA, rcode; qd=1, an=ns=ar=0.
                resp[2] = 0x81;
                resp[3] = 0x80 | (rcode as u8 & 0x0F);
                resp[6] = 0;
                resp[7] = 0;
                resp[8] = 0;
                resp[9] = 0;
                resp[10] = 0;
                resp[11] = 0;
                // Connected send: some sandboxes refuse unconnected
                // UDP sendto even on loopback (measured 2026-12-13).
                let _ = sock.connect(peer);
                let _ = sock.send(&resp);
            }
        });
        addr
    }
    fn silent_dns() -> SocketAddr {
        let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr = sock.local_addr().unwrap();
        std::thread::spawn(move || {
            let mut buf = [0u8; 512];
            loop {
                if sock.recv_from(&mut buf).is_err() {
                    return;
                }
            }
        });
        addr
    }

    #[test]
    fn audit3_empty_plus_silent_server_is_unknown_not_clean() {
        // Neon final10 F-04 supersedes audit3 unanimity: NXDOMAIN
        // from one server + a dead backup is a definitive empty
        // (otherwise one dead NS fails all DNSBL/PTR). SERVFAIL
        // still vetoes.
        let resolver = UdpResolver {
            servers: vec![],
            timeout: Duration::from_millis(300),
        };
        let addrs = vec![mock_dns(3), silent_dns()];
        assert_eq!(
            resolver.query_addrs(&addrs, "example.com", QTYPE_A),
            Some(vec![]),
            "NXDOMAIN + silent backup must be empty (F-04)"
        );
        // SERVFAIL + NXDOMAIN still vetoes the empty verdict.
        let addrs = vec![mock_dns(3), mock_dns(2)];
        assert_eq!(resolver.query_addrs(&addrs, "example.com", QTYPE_A), None);
        // Unanimous NXDOMAIN is a real empty answer.
        let addrs = vec![mock_dns(3), mock_dns(3)];
        assert_eq!(
            resolver.query_addrs(&addrs, "example.com", QTYPE_A),
            Some(vec![])
        );
        // Single server NXDOMAIN stays empty (no second opinion
        // exists to disagree).
        let addrs = vec![mock_dns(3)];
        assert_eq!(
            resolver.query_addrs(&addrs, "example.com", QTYPE_A),
            Some(vec![])
        );
    }

    #[test]
    fn audit3_resolver_total_budget_bounded() {
        // Many silent servers must not stretch one query() call
        // linearly: total budget is capped at 4x per-query timeout
        // (callers' deadlines: DNSBL 20s, MX 12s at timeout 2.5s).
        let resolver = UdpResolver {
            servers: vec![],
            timeout: Duration::from_millis(200),
        };
        let addrs: Vec<SocketAddr> = (0..8).map(|_| silent_dns()).collect();
        let t0 = Instant::now();
        assert_eq!(resolver.query_addrs(&addrs, "example.com", QTYPE_A), None);
        assert!(
            t0.elapsed() < Duration::from_millis(1100),
            "8 silent servers stretched query to {:?}",
            t0.elapsed()
        );
    }

    #[test]
    fn neon_d_truncated_udp_falls_back_to_tcp() {
        // No EDNS in the query: a >512B answer comes back TC=1.
        // Standard fallback is the same query over TCP; without
        // it the answer was dropped as invalid (unknown, never
        // clean — but also never data).
        // Windows may assign a UDP ephemeral port inside a TCP
        // excluded range: binding TCP on it fails WSAEACCES
        // (10013). Retry with a fresh ephemeral port instead of
        // failing the test (CI run 52379957748, 2026-12-28).
        let (udp, port, tcp) = (0..50)
            .find_map(|_| {
                let udp = UdpSocket::bind("127.0.0.1:0").ok()?;
                let port = udp.local_addr().ok()?.port();
                let tcp = std::net::TcpListener::bind(("127.0.0.1", port)).ok()?;
                Some((udp, port, tcp))
            })
            .expect("no usable UDP+TCP port pair in 50 tries");
        std::thread::spawn(move || {
            let mut buf = [0u8; 2048];
            let Ok((n, peer)) = udp.recv_from(&mut buf) else {
                return;
            };
            let mut resp = buf[..n].to_vec();
            resp[2] = 0x83; // QR+TC+RD
            resp[3] = 0x80;
            resp[6] = 0;
            resp[7] = 0;
            resp[8] = 0;
            resp[9] = 0;
            resp[10] = 0;
            resp[11] = 0;
            let _ = udp.connect(peer);
            let _ = udp.send(&resp);
        });
        std::thread::spawn(move || {
            let Ok((mut stream, _)) = tcp.accept() else {
                return;
            };
            let mut len = [0u8; 2];
            if stream.read_exact(&mut len).is_err() {
                return;
            }
            let n = u16::from_be_bytes(len) as usize;
            let mut q = vec![0u8; n];
            if stream.read_exact(&mut q).is_err() {
                return;
            }
            let mut resp = q.clone();
            resp[2] = 0x81;
            resp[3] = 0x80;
            resp[6] = 0;
            resp[7] = 1; // an=1
            resp[8] = 0;
            resp[9] = 0;
            resp[10] = 0;
            resp[11] = 0;
            // answer: ptr to qname, A, IN, ttl 60, 1.2.3.4
            resp.extend_from_slice(&[0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 1, 2, 3, 4]);
            let _ = stream.write_all(&(resp.len() as u16).to_be_bytes());
            let _ = stream.write_all(&resp);
        });
        let r = query_udp_port(
            "127.0.0.1".parse().unwrap(),
            port,
            "example.com",
            QTYPE_A,
            Duration::from_secs(2),
        )
        .expect("TC answer must fall back to TCP");
        assert!(has_valid_a(&r), "{r:?}");
    }
}

#[cfg(test)]
mod neon41710_a_tests {
    use super::*;
    struct SeqResolver {
        ptr: Vec<String>,
        fwd: Option<Vec<String>>,
    }
    impl Resolver for SeqResolver {
        fn query(&self, _d: &str, q: u16) -> Option<Vec<String>> {
            if q == QTYPE_PTR {
                Some(self.ptr.clone())
            } else {
                self.fwd.clone()
            }
        }
    }
    #[test]
    fn h4_empty_aaaa_rechecked_not_refuted() {
        let ip: IpAddr = "2606:4700:4700::1111".parse().unwrap();
        // System resolver: NODATA AAAA. Public fallback: match.
        let sys = SeqResolver {
            ptr: vec!["host.example.".into()],
            fwd: Some(vec![]),
        };
        let fb = SeqResolver {
            ptr: vec![],
            fwd: Some(vec!["2606:4700:4700::1111".into()]),
        };
        let v = ptr_check_with_fallback(&sys, Some(&fb), ip);
        assert_eq!(v["fcrdns"], serde_json::json!(true), "{v}");
        // Public fallback also NODATA: definitive false.
        let fb2 = SeqResolver {
            ptr: vec![],
            fwd: Some(vec![]),
        };
        let v = ptr_check_with_fallback(&sys, Some(&fb2), ip);
        assert_eq!(v["fcrdns"], serde_json::json!(false), "{v}");
        // ULA fake-IP6 answer: unresolved -> recheck -> match.
        let sys3 = SeqResolver {
            ptr: vec!["host.example.".into()],
            fwd: Some(vec!["fd12:3456::9".into()]),
        };
        let v = ptr_check_with_fallback(&sys3, Some(&fb), ip);
        assert_eq!(v["fcrdns"], serde_json::json!(true), "{v}");
    }
    #[test]
    fn h4_any_failed_not_bypassed_by_unresolved() {
        // Host A: fake-IP (unresolved, fallback refutes).
        // Host B: forward query fails outright.
        // Old code early-returned fcrdns:false, hiding B's failure.
        struct Two;
        impl Resolver for Two {
            fn query(&self, d: &str, q: u16) -> Option<Vec<String>> {
                if q == QTYPE_PTR {
                    Some(vec!["a.example.".into(), "b.example.".into()])
                } else if d.starts_with("a.") {
                    Some(vec!["198.18.0.9".into()])
                } else {
                    None
                }
            }
        }
        struct Fb;
        impl Resolver for Fb {
            fn query(&self, _d: &str, _q: u16) -> Option<Vec<String>> {
                Some(vec!["203.0.113.8".into()])
            }
        }
        let ip: IpAddr = "203.0.113.7".parse().unwrap();
        let v = ptr_check_with_fallback(&Two, Some(&Fb), ip);
        assert_eq!(v["ok"], serde_json::json!(false), "{v}");
    }
}

#[cfg(test)]
mod h1_h2_regression_tests {
    use super::*;

    // H1: 64 hung (abandoned) workers must not poison the budget
    // forever — slots recycle after the TTL, and early when a
    // worker finally exits.
    #[test]
    fn h1_abandoned_slots_recycle_after_ttl() {
        let t0 = Instant::now();
        let mut b = SlotBudget {
            waiting: 0,
            abandoned: std::collections::VecDeque::new(),
        };
        for _ in 0..MAX_RESOLVE_WORKERS {
            assert!(b.try_acquire(t0));
            b.abandon(t0); // caller timed out, worker hung
        }
        // Saturated: no new resolution admitted right now...
        assert!(!b.try_acquire(t0 + Duration::from_secs(1)));
        // ...but after the TTL the hung slots are reclaimed and
        // new resolutions proceed (previously: poisoned for life).
        assert!(b.try_acquire(t0 + ABANDONED_TTL));
        b.finish();
        // Early reclaim: a worker exiting frees its slot at once,
        // without waiting out the TTL.
        let mut b2 = SlotBudget {
            waiting: 0,
            abandoned: std::collections::VecDeque::new(),
        };
        for _ in 0..MAX_RESOLVE_WORKERS {
            assert!(b2.try_acquire(t0));
            b2.abandon(t0);
        }
        assert!(!b2.try_acquire(t0));
        b2.worker_done();
        assert!(b2.try_acquire(t0));
        // Normal path: finish frees immediately, cap unchanged.
        let mut b3 = SlotBudget {
            waiting: 0,
            abandoned: std::collections::VecDeque::new(),
        };
        for _ in 0..MAX_RESOLVE_WORKERS {
            assert!(b3.try_acquire(t0));
        }
        assert!(!b3.try_acquire(t0));
        b3.finish();
        assert!(b3.try_acquire(t0));
    }

    // H2: serial PTR+forward chain stops at the total budget with
    // an explicit timeout error instead of running every query.
    #[test]
    fn h2_ptr_chain_stops_at_total_budget() {
        struct Slow;
        impl Resolver for Slow {
            fn query(&self, _d: &str, q: u16) -> Option<Vec<String>> {
                std::thread::sleep(Duration::from_millis(200));
                if q == QTYPE_PTR {
                    Some((0..8).map(|i| format!("h{i}.example.")).collect())
                } else {
                    Some(vec!["203.0.113.8".into()]) // refuted, keep going
                }
            }
        }
        let ip: IpAddr = "203.0.113.7".parse().unwrap();
        let start = Instant::now();
        // Budget fits PTR + ~1 forward query, not all 8.
        let v =
            ptr_check_with_fallback_budget(&Slow, None::<&Slow>, ip, Duration::from_millis(350));
        assert_eq!(v["ok"], serde_json::json!(false), "{v}");
        assert_eq!(v["err"], serde_json::json!("PTR check timed out"), "{v}");
        assert!(
            start.elapsed() < Duration::from_millis(1200),
            "chain overran budget: {:?}",
            start.elapsed()
        );
        // Generous budget: normal result unchanged.
        let v = ptr_check_with_fallback_budget(&Slow, None::<&Slow>, ip, Duration::from_secs(30));
        assert_eq!(v["ok"], serde_json::json!(true), "{v}");
        assert_eq!(v["fcrdns"], serde_json::json!(false), "{v}");
    }

    // H2: UdpResolver clamps its internal 4x budget to an outer
    // deadline against a silent server.
    #[test]
    fn h2_udp_resolver_honours_outer_deadline() {
        let silent = UdpSocket::bind("127.0.0.1:0").unwrap();
        let port = silent.local_addr().unwrap().port();
        let resolver = UdpResolver {
            servers: vec![IpAddr::from([127, 0, 0, 1])],
            timeout: Duration::from_millis(400), // own budget 1.6s
        };
        let start = Instant::now();
        let r = resolver.query_addrs_deadline(
            &[SocketAddr::new(IpAddr::from([127, 0, 0, 1]), port)],
            "example.com",
            QTYPE_A,
            Some(start + Duration::from_millis(300)),
        );
        assert!(r.is_none());
        assert!(
            start.elapsed() < Duration::from_millis(1000),
            "outer deadline not honoured: {:?}",
            start.elapsed()
        );
    }
}
