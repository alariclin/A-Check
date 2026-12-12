//! Egress discovery dual-stack. v4: 5 sources sequential, 6s/source, 30s
//! total. v6: 3 sources, 6s/source, 18s total, family-pinned. Direct
//! (env proxy disabled). Late results past total budget are discarded.
use crate::transport::{ua_tool, Family, HttpClient, HttpRequest, Transport};
use std::net::IpAddr;
use std::time::{Duration, Instant};

pub const EGRESS_V4: &[&str] = &[
    "https://api4.ipify.org?format=json",
    "https://4.ipw.cn/api/ip/myip?json",
    "https://ipv4.icanhazip.com",
    "https://checkip.amazonaws.com",
    "https://ipinfo.io/json",
];
pub const EGRESS_V6: &[&str] = &[
    "https://api6.ipify.org/?format=json",
    "https://ipv6.icanhazip.com/",
    "https://6.ipw.cn/api/ip/myip?json",
];
pub use acheck_leg_scoring::ip::is_public_unicast;
pub fn parse_egress_body(body: &str, want_v6: bool) -> Option<IpAddr> {
    let raw = body.trim();
    let cand: String = if raw.starts_with('{') {
        let v: serde_json::Value = serde_json::from_str(raw).ok()?;
        ["ip", "IP", "ip_address"]
            .iter()
            .find_map(|k| v.get(k).and_then(|x| x.as_str()))
            .map(|s| s.to_string())?
    } else {
        raw.lines().next()?.trim().to_string()
    };
    if cand.contains('%') {
        return None;
    } // scope_id injection guard
    let ip: IpAddr = cand.parse().ok()?;
    if ip.is_ipv6() != want_v6 {
        return None;
    }
    if is_public_unicast(ip) {
        Some(ip)
    } else {
        None
    }
}
fn discover<T: Transport>(
    client: &HttpClient<T>,
    sources: &[&str],
    want_v6: bool,
    budget: Duration,
) -> Option<IpAddr> {
    let deadline = Instant::now() + budget;
    for url in sources {
        let remain = deadline.saturating_duration_since(Instant::now());
        if remain.is_zero() {
            break;
        }
        let mut req = HttpRequest::direct(*url, if want_v6 { Family::V6 } else { Family::V4 });
        req.timeout = remain.min(Duration::from_secs(6));
        req.cap_bytes = 8192;
        if url.contains("ipinfo.io") {
            req = req.header("User-Agent", &ua_tool());
        }
        if let Ok(r) = client.get(&req) {
            if Instant::now() >= deadline {
                break;
            } // discard late result
            if r.complete {
                if let Some(ip) = parse_egress_body(&r.text(), want_v6) {
                    return Some(ip);
                }
            }
        }
    }
    None
}
pub fn get_egress_ip<T: Transport>(
    client: &HttpClient<T>,
    budget: Option<Duration>,
) -> Option<IpAddr> {
    discover(
        client,
        EGRESS_V4,
        false,
        budget.unwrap_or(Duration::from_secs(30)),
    )
}
pub fn get_egress_ip6<T: Transport>(
    client: &HttpClient<T>,
    budget: Option<Duration>,
) -> Option<IpAddr> {
    discover(
        client,
        EGRESS_V6,
        true,
        budget.unwrap_or(Duration::from_secs(18)),
    )
}
#[derive(Clone, Debug, Default)]
pub struct DualStack {
    pub v4: Option<IpAddr>,
    pub v6: Option<IpAddr>,
}
pub fn get_dual_stack<T: Transport>(client: &HttpClient<T>) -> DualStack {
    DualStack {
        v4: get_egress_ip(client, None),
        v6: get_egress_ip6(client, None),
    }
}
