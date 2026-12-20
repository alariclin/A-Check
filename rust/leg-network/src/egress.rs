//! Egress discovery dual-stack. v4: 5 sources hedged (1.2s stagger),
//! 6s/source, 30s total. v6: 3 sources, 18s total, family-pinned. Direct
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
            .map(|s| s.trim().to_string())?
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
fn discover<T: Transport + 'static>(
    client: &std::sync::Arc<HttpClient<T>>,
    sources: &[&str],
    want_v6: bool,
    budget: Duration,
) -> Option<IpAddr> {
    // N-05 hedged discovery: sources start staggered by 1.2s
    // instead of serially waiting out each 6s timeout (worst
    // case was 5x6s of dead air before a working source was
    // even tried). First valid answer wins; losers are detached
    // but bounded by their own request timeout/deadline.
    let deadline = Instant::now() + budget;
    let (tx, rx) = std::sync::mpsc::channel::<Option<IpAddr>>();
    let mut spawned = 0usize;
    let mut finished = 0usize;
    // L-4: hedge launches are staggered from the previous launch;
    // a fast failure of one source must not pull the next launch
    // forward while others are still in flight. Only when every
    // launched source has failed is the next launched immediately.
    let mut next_spawn_at = Instant::now();
    loop {
        let now = Instant::now();
        if spawned < sources.len()
            && now < deadline
            && (spawned == 0 || finished >= spawned || now >= next_spawn_at)
        {
            let url = sources[spawned].to_string();
            spawned += 1;
            next_spawn_at = now + Duration::from_millis(1200);
            let client = client.clone();
            let tx = tx.clone();
            std::thread::spawn(move || {
                let remain = deadline.saturating_duration_since(Instant::now());
                let mut req =
                    HttpRequest::direct(url.clone(), if want_v6 { Family::V6 } else { Family::V4 });
                req.timeout = remain.min(Duration::from_secs(6));
                req.cap_bytes = 8192;
                if url.contains("ipinfo.io") {
                    req = req.header("User-Agent", &ua_tool());
                }
                let got = client.get(&req).ok().and_then(|r| {
                    if r.complete && (200..300).contains(&r.status) {
                        parse_egress_body(&r.text(), want_v6)
                    } else {
                        None
                    }
                });
                let _ = tx.send(got);
            });
        }
        if spawned == 0 {
            return None;
        }
        // Wait for a result, but wake to launch the next hedge.
        let hedge_at = if spawned < sources.len() {
            next_spawn_at
                .saturating_duration_since(Instant::now())
                .min(deadline.saturating_duration_since(Instant::now()))
        } else {
            deadline.saturating_duration_since(Instant::now())
        };
        match rx.recv_timeout(hedge_at) {
            Ok(Some(ip)) => {
                return if Instant::now() < deadline {
                    Some(ip)
                } else {
                    None
                };
            }
            Ok(None) => {
                finished += 1;
                if finished >= spawned && spawned >= sources.len() {
                    return None;
                }
                if finished >= spawned {
                    continue; // all launched failed: launch next now
                }
            }
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                if Instant::now() >= deadline {
                    return None;
                }
            }
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => return None,
        }
    }
}
pub fn get_egress_ip<T: Transport + 'static>(
    client: &std::sync::Arc<HttpClient<T>>,
    budget: Option<Duration>,
) -> Option<IpAddr> {
    discover(
        client,
        EGRESS_V4,
        false,
        budget.unwrap_or(Duration::from_secs(30)),
    )
}
pub fn get_egress_ip6<T: Transport + 'static>(
    client: &std::sync::Arc<HttpClient<T>>,
    budget: Option<Duration>,
) -> Option<IpAddr> {
    discover(
        client,
        EGRESS_V6,
        true,
        budget.unwrap_or(Duration::from_secs(18)),
    )
}

#[cfg(test)]
mod h6_tests {
    use super::*;
    #[test]
    fn json_ip_value_is_trimmed() {
        assert_eq!(
            parse_egress_body(r#"{"ip":" 8.8.8.8 "}"#, false),
            Some("8.8.8.8".parse().unwrap())
        );
    }
}
