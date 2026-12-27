//! SOCKS5 CONNECT (RFC1928/1929), socks5h by default: domain targets are
//! sent ATYP=3 for proxy-side resolution, never resolved locally.
//! One-sided auth is an error, never silently downgraded. REP retryable set
//! {0x01,0x03,0x04,0x05} (+0x08 only on local-resolution path) per baseline.
use crate::transport::nonzero_timeout;
use std::io::{Read, Write};
use std::net::{IpAddr, TcpStream};
use std::time::{Duration, Instant};

#[derive(Clone, Debug)]
pub struct SocksError {
    pub msg: String,
    pub rep: Option<u8>,
    pub retryable: bool,
    pub stage: bool,
}
impl std::fmt::Display for SocksError {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        write!(f, "{}", self.msg)
    }
}
impl std::error::Error for SocksError {}
fn se(msg: impl Into<String>) -> SocksError {
    SocksError {
        msg: msg.into(),
        rep: None,
        retryable: false,
        stage: true,
    }
}
pub fn rep_text(rep: u8) -> &'static str {
    match rep {
        0x01 => "general SOCKS server failure",
        0x02 => "connection not allowed by ruleset",
        0x03 => "network unreachable",
        0x04 => "host unreachable",
        0x05 => "connection refused",
        0x06 => "TTL expired",
        0x07 => "command not supported",
        0x08 => "address type not supported",
        _ => "unknown",
    }
}

/// audit3 E-11: baseline surfaces the CPython idna error for a
/// malformed hostname ("label too long" single-label,
/// "label empty or too long" dotted) instead of echoing the whole
/// (possibly 300-char) host back in a generic DNS failure.
fn dns_fail_msg(host: &str) -> String {
    if host.parse::<IpAddr>().is_err() {
        let d = host.trim_end_matches('.');
        let bad = d.is_empty()
            || d.split('.').any(|l| {
                l.is_empty()
                    || (l.is_ascii() && l.len() > 63)
                    || (!l.is_ascii() && l.chars().count() > 59)
            });
        if bad {
            return if host.contains('.') {
                "label empty or too long".into()
            } else {
                "label too long".into()
            };
        }
    }
    format!("DNS resolution failed: {host}")
}

pub fn build_connect_request(target_host: &str, target_port: u16) -> Result<Vec<u8>, SocksError> {
    let mut req = vec![0x05, 0x01, 0x00];
    match target_host.parse::<IpAddr>() {
        Ok(IpAddr::V4(a)) => {
            req.push(0x01);
            req.extend_from_slice(&a.octets());
        }
        Ok(IpAddr::V6(a)) => {
            req.push(0x04);
            req.extend_from_slice(&a.octets());
        }
        Err(_) => {
            // socks5h: IDNA-encoded domain on the wire.
            let encoded = crate::dns::idna_encode(target_host)
                .map_err(|e| se(format!("hostname idna encoding failed: {e}")))?;
            let h = encoded.as_bytes();
            if h.is_empty() || h.len() > 255 {
                return Err(se("hostname too long for SOCKS5"));
            }
            req.push(0x03);
            req.push(h.len() as u8);
            req.extend_from_slice(h);
        }
    }
    req.extend_from_slice(&target_port.to_be_bytes());
    Ok(req)
}
fn readn(s: &mut TcpStream, n: usize, deadline: Instant) -> Result<Vec<u8>, SocksError> {
    let mut buf = vec![0u8; n];
    let mut got = 0;
    while got < n {
        let remain = deadline.saturating_duration_since(Instant::now());
        if remain.is_zero() {
            return Err(se("SOCKS5 handshake deadline exceeded"));
        }
        s.set_read_timeout(Some(nonzero_timeout(remain)))
            .map_err(|e| se(e.to_string()))?;
        match s.read(&mut buf[got..]) {
            Ok(0) => return Err(se("SOCKS5 connection closed")),
            Ok(m) => got += m,
            // EINTR is not a handshake failure; retry within
            // the same deadline.
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(se(e.to_string())),
        }
    }
    Ok(buf)
}
pub struct SocksConn {
    pub stream: TcpStream,
    pub handshake_ms: f64,
    pub auth_method: u8,
}
/// Connect via proxy. `rdns=true` (default diag path) = socks5h.
/// Proxy host itself is resolved (it is user-configured); target is not.
#[allow(clippy::too_many_arguments)]
pub fn socks5_connect(
    proxy_host: &str,
    proxy_port: u16,
    target_host: &str,
    target_port: u16,
    username: Option<&str>,
    password: Option<&str>,
    timeout: Duration,
    rdns: bool,
) -> Result<SocksConn, SocksError> {
    let has_u = username.map(|s| !s.is_empty()).unwrap_or(false);
    let has_p = password.map(|s| !s.is_empty()).unwrap_or(false);
    if has_u != has_p {
        return Err(se(
            "proxy auth needs both username and password (one-sided auth is not silently downgraded)",
        ));
    }
    if target_host.is_empty() {
        return Err(se("empty target hostname"));
    }
    let t0 = Instant::now();
    let deadline = t0 + timeout;
    // Candidate target requests: IP literal or rdns domain = single attempt;
    // local-resolution path iterates resolved addresses (baseline F38).
    let mut requests: Vec<Vec<u8>> = Vec::new();
    if target_host.parse::<IpAddr>().is_ok() || rdns {
        requests.push(build_connect_request(target_host, target_port)?);
    } else {
        let remain = deadline.saturating_duration_since(Instant::now());
        let addrs = crate::dns::resolve_timed(target_host, target_port, remain)
            .map_err(|_| se(dns_fail_msg(target_host)))?;
        if addrs.is_empty() {
            return Err(se(dns_fail_msg(target_host)));
        }
        for a in addrs {
            requests.push(build_connect_request(&a.ip().to_string(), target_port)?);
        }
    }
    let mut last: Option<SocksError> = None;
    let mut rejected_atyp: Vec<u8> = Vec::new();
    for req in &requests {
        let atyp = req[3];
        if rejected_atyp.contains(&atyp) {
            continue;
        }
        match attempt(
            proxy_host, proxy_port, req, username, password, has_u, deadline,
        ) {
            Ok((stream, method)) => {
                return Ok(SocksConn {
                    stream,
                    handshake_ms: t0.elapsed().as_secs_f64() * 1000.0,
                    auth_method: method,
                });
            }
            Err(e) => {
                if e.rep == Some(0x08) && !rdns {
                    rejected_atyp.push(atyp);
                }
                let retry = e.retryable && requests.len() > 1;
                last = Some(e);
                if !retry {
                    break;
                }
            }
        }
    }
    Err(last.unwrap_or_else(|| se(format!("CONNECT failed for all addresses: {target_host}"))))
}
fn attempt(
    proxy_host: &str,
    proxy_port: u16,
    req: &[u8],
    username: Option<&str>,
    password: Option<&str>,
    has_auth: bool,
    deadline: Instant,
) -> Result<(TcpStream, u8), SocksError> {
    let remain = deadline.saturating_duration_since(Instant::now());
    if remain.is_zero() {
        return Err(se(format!("proxy connect deadline exceeded: {proxy_host}")));
    }
    let addrs = crate::dns::resolve_timed(proxy_host, proxy_port, remain)
        .map_err(|_| se(dns_fail_msg(proxy_host)))?;
    let mut stream = None;
    let mut last = None;
    for (i, addr) in addrs.iter().enumerate() {
        let remain = deadline.saturating_duration_since(Instant::now());
        if remain.is_zero() {
            break;
        }
        // Split remaining budget across addresses still to try
        // (mirrors mail::connect_host): a blackholed first proxy
        // address must not starve the rest of the deadline.
        let slice = remain / (addrs.len() - i) as u32;
        match TcpStream::connect_timeout(addr, nonzero_timeout(slice)) {
            Ok(s) => {
                stream = Some(s);
                break;
            }
            Err(e) => last = Some(e),
        }
    }
    let mut s = stream.ok_or_else(|| {
        se(format!(
            "proxy connect failed: {proxy_host}: {}",
            last.map(|e| e.to_string()).unwrap_or_default()
        ))
    })?;
    let method = handshake(&mut s, req, username, password, has_auth, deadline)?;
    Ok((s, method))
}
fn handshake(
    s: &mut TcpStream,
    req: &[u8],
    username: Option<&str>,
    password: Option<&str>,
    has_auth: bool,
    deadline: Instant,
) -> Result<u8, SocksError> {
    let greet: &[u8] = if has_auth {
        b"\x05\x02\x00\x02"
    } else {
        b"\x05\x01\x00"
    };
    let _ = s.set_write_timeout(Some(nonzero_timeout(
        deadline.saturating_duration_since(Instant::now()),
    )));
    s.write_all(greet).map_err(|e| se(e.to_string()))?;
    let r = readn(s, 2, deadline)?;
    if r[0] != 0x05 {
        return Err(se("invalid SOCKS version"));
    }
    let method = r[1];
    if method == 0xFF {
        return Err(se("proxy rejected all auth methods"));
    }
    let offered: &[u8] = if has_auth { &[0x00, 0x02] } else { &[0x00] };
    if !offered.contains(&method) {
        return Err(se(format!(
            "server selected unoffered auth method {method:#04x}"
        )));
    }
    if method == 0x02 {
        let (u, p) = (
            username.unwrap_or("").as_bytes(),
            password.unwrap_or("").as_bytes(),
        );
        if u.len() > 255 || p.len() > 255 {
            return Err(se("username/password too long for SOCKS5"));
        }
        if u.is_empty() || p.is_empty() {
            return Err(se("username/password empty for SOCKS5"));
        }
        let mut auth = vec![0x01, u.len() as u8];
        auth.extend_from_slice(u);
        auth.push(p.len() as u8);
        auth.extend_from_slice(p);
        let _ = s.set_write_timeout(Some(nonzero_timeout(
            deadline.saturating_duration_since(Instant::now()),
        )));
        let write_r = s.write_all(&auth);
        // Credential buffer cleared before any early return.
        auth.iter_mut().for_each(|b| *b = 0);
        write_r.map_err(|e| se(e.to_string()))?;
        let a = readn(s, 2, deadline)?;
        if a[0] != 0x01 {
            return Err(se("invalid SOCKS5 auth version"));
        }
        if a[1] != 0x00 {
            return Err(se("authentication failed"));
        }
    }
    let _ = s.set_write_timeout(Some(nonzero_timeout(
        deadline.saturating_duration_since(Instant::now()),
    )));
    s.write_all(req).map_err(|e| se(e.to_string()))?;
    let h = readn(s, 3, deadline)?;
    if h[0] != 0x05 {
        return Err(se("invalid SOCKS version"));
    }
    if h[2] != 0x00 {
        return Err(se(format!("invalid SOCKS5 RSV {:#04x}", h[2])));
    }
    let rep = h[1];
    if rep != 0x00 {
        // Drain nothing; baseline raises before reading BND on failure.
        return Err(SocksError {
            msg: format!("CONNECT failed: {} ({rep:#04x})", rep_text(rep)),
            rep: Some(rep),
            retryable: matches!(rep, 0x01 | 0x03 | 0x04 | 0x05 | 0x08),
            stage: false,
        });
    }
    let atyp = readn(s, 1, deadline)?[0];
    match atyp {
        0x01 => {
            readn(s, 6, deadline)?;
        }
        0x04 => {
            readn(s, 18, deadline)?;
        }
        0x03 => {
            let n = readn(s, 1, deadline)?[0] as usize;
            readn(s, n + 2, deadline)?;
        }
        _ => return Err(se(format!("invalid ATYP {atyp:#04x}"))),
    }
    Ok(method)
}
#[derive(Clone, Debug)]
pub struct ProbeResult {
    pub ok: bool,
    pub error: Option<String>,
    pub auth_unused: bool,
    pub latency_ms: Option<f64>,
    pub handshake_ms: Option<f64>,
    pub total_ms: f64,
    /// TCP connect to the proxy itself failed (refused/timeout/
    /// DNS): the endpoint is dead at transport level, so callers
    /// may shorten follow-up TCP pinging (OPT-14). Protocol/auth
    /// failures after a successful connect leave this false.
    pub tcp_dead: bool,
}
/// Connect-stage failure texts from attempt()/socks5_connect.
fn is_tcp_dead_msg(msg: &str) -> bool {
    msg.starts_with("proxy connect failed:")
        || msg.starts_with("proxy connect deadline exceeded:")
        || msg.starts_with("DNS resolution failed:")
        // dns_fail_msg's malformed-host forms are proxy DNS
        // failures too (empty / over-long label proxy host).
        || msg == "label too long"
        || msg == "label empty or too long"
}
/// Handshake smoke test: CONNECT clients3.google.com:80 (socks5h), plain
/// HTTP GET /generate_204 inside tunnel, 200/204 = usable. Only plaintext
/// HTTP in baseline, inside the tunnel.
pub fn socks5_probe(
    proxy_host: &str,
    proxy_port: u16,
    username: Option<&str>,
    password: Option<&str>,
    timeout: Duration,
) -> ProbeResult {
    let t0 = Instant::now();
    let total = |t0: Instant| ((t0.elapsed().as_secs_f64() * 1000.0) * 10.0).round() / 10.0;
    let mut conn = match socks5_connect(
        proxy_host,
        proxy_port,
        "clients3.google.com",
        80,
        username,
        password,
        timeout,
        true,
    ) {
        Ok(c) => c,
        Err(e) => {
            let tcp_dead = is_tcp_dead_msg(&e.msg);
            return ProbeResult {
                ok: false,
                error: Some(e.msg),
                auth_unused: false,
                latency_ms: None,
                handshake_ms: None,
                total_ms: total(t0),
                tcp_dead,
            };
        }
    };
    let hs = (conn.handshake_ms * 10.0).round() / 10.0;
    let req = format!(
        "GET /generate_204 HTTP/1.1\r\nHost: clients3.google.com\r\nUser-Agent: A-Check/{}\r\nConnection: close\r\n\r\n",
        crate::transport::VERSION
    );
    // Write shares the probe's overall deadline (t0 + timeout):
    // a slow handshake must not grant the write a fresh full timeout.
    let remain = (t0 + timeout).saturating_duration_since(Instant::now());
    let _ = conn.stream.set_read_timeout(Some(nonzero_timeout(remain)));
    let _ = conn.stream.set_write_timeout(Some(nonzero_timeout(remain)));
    if conn.stream.write_all(req.as_bytes()).is_err() {
        return ProbeResult {
            ok: false,
            error: Some("probe write failed".into()),
            auth_unused: false,
            latency_ms: Some(hs),
            handshake_ms: Some(hs),
            total_ms: total(t0),
            tcp_dead: false,
        };
    }
    let mut buf = Vec::new();
    let mut chunk = [0u8; 1024];
    let deadline = t0 + timeout;
    while Instant::now() < deadline && buf.len() < 65536 {
        let _ = conn.stream.set_read_timeout(Some(nonzero_timeout(
            deadline.saturating_duration_since(Instant::now()),
        )));
        if probe_http_complete(&buf) {
            break;
        }
        match conn.stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
            Err(_) => break,
        }
    }
    let code = probe_http_status(&buf).unwrap_or_default();
    let ok = code == "200" || code == "204";
    ProbeResult {
        ok,
        error: if ok {
            None
        } else if code.is_empty() {
            Some("unexpected response".into())
        } else {
            Some(format!("unexpected HTTP status {code}"))
        },
        auth_unused: ok
            && username.is_some_and(|u| !u.is_empty())
            && password.is_some_and(|p| !p.is_empty())
            && conn.auth_method == 0x00,
        latency_ms: Some(hs),
        handshake_ms: Some(hs),
        total_ms: total(t0),
        tcp_dead: false,
    }
}
/// Final HTTP status after skipping 1xx responses. Strict framing
/// (baseline generate_204 probe): status line HTTP/d.d NNN, <=32 header
/// lines, field lines only, 1xx <=8 and never 101; 204 needs a complete
/// head; 200 is accepted only with explicit Content-Length: 0 and no
/// Transfer-Encoding at all. Other final codes return the code so the
/// caller can report it without waiting for a body.
pub fn probe_http_status(raw: &[u8]) -> Option<String> {
    let mut rest = raw;
    let mut interim = 0usize;
    loop {
        let pos = rest.windows(4).position(|w| w == b"\r\n\r\n")?;
        let head = std::str::from_utf8(&rest[..pos]).ok()?;
        if rest[..pos]
            .iter()
            .enumerate()
            .any(|(i, b)| *b == b'\n' && (i == 0 || rest[i - 1] != b'\r'))
        {
            return None;
        }
        let mut lines = head.split("\r\n");
        let status_line = lines.next()?;
        let mut parts = status_line.split(' ');
        let ver = parts.next()?;
        let vb = ver.as_bytes();
        if vb.len() != 8
            || &vb[..5] != b"HTTP/"
            || !vb[5].is_ascii_digit()
            || vb[6] != b'.'
            || !vb[7].is_ascii_digit()
        {
            return None;
        }
        let code_s = parts.next()?;
        if code_s.len() != 3 || !code_s.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let code: u16 = code_s.parse().ok()?;
        let mut cls: Vec<String> = Vec::new();
        let mut has_te = false;
        let mut nlines = 0usize;
        for line in lines {
            nlines += 1;
            if nlines > 32 || line.is_empty() {
                return None;
            }
            if line.starts_with([' ', '\t']) {
                return None;
            }
            let (k, v) = line.split_once(':')?;
            if k.is_empty()
                || !k
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
            {
                return None;
            }
            let v = v.trim();
            if k.eq_ignore_ascii_case("content-length") {
                // comma-joined duplicates must all agree and be digits
                for part in v.split(',') {
                    let part = part.trim();
                    if part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()) {
                        return None;
                    }
                    cls.push(part.to_string());
                }
            } else if k.eq_ignore_ascii_case("transfer-encoding") {
                has_te = true;
            }
        }
        if cls.iter().any(|c| c != &cls[0]) {
            return None;
        }
        let body = &rest[pos + 4..];
        if (100..200).contains(&code) {
            if code == 101 {
                return None;
            }
            interim += 1;
            if interim > 8 {
                return None;
            }
            rest = body;
            continue;
        }
        if code == 204 {
            return Some(code.to_string());
        }
        if code == 200 {
            if has_te {
                return None;
            }
            return match cls.first().map(|c| c.as_str()) {
                Some("0") => Some(code.to_string()),
                _ => None,
            };
        }
        return Some(code.to_string());
    }
}
fn probe_http_complete(raw: &[u8]) -> bool {
    if probe_http_status(raw).is_some() {
        return true;
    }
    // F-26: a complete final head that probe_http_status rejects
    // (e.g. 200 with Content-Length > 0 / chunked, malformed
    // fields) is already decided — waiting for the body or the
    // 8s deadline cannot change the verdict. Interim 1xx heads
    // are not final: keep reading for the real status.
    let mut rest = raw;
    let mut interim = 0usize;
    loop {
        let Some(pos) = rest.windows(4).position(|w| w == b"\r\n\r\n") else {
            return false;
        };
        let head = &rest[..pos];
        let line_end = head
            .windows(2)
            .position(|w| w == b"\r\n")
            .unwrap_or(head.len());
        let status = std::str::from_utf8(&head[..line_end]).unwrap_or("");
        let mut parts = status.split(' ');
        let version_ok = parts.next().is_some_and(|v| v.starts_with("HTTP/"));
        let code: Option<u16> = parts.next().and_then(|c| c.parse().ok());
        match code {
            Some(c) if version_ok && (100..200).contains(&c) && c != 101 => {
                interim += 1;
                if interim > 8 {
                    return true; // excess interim: decided, stop reading
                }
                rest = &rest[pos + 4..];
            }
            _ => return true,
        }
    }
}
/// Proxy egress IP via ipify over SOCKS5+TLS. TLS leg is injected (integration
/// rustls, SNI=host); this builds the target list + parse, zero new endpoints.
pub const PROXY_EGRESS_HOSTS: &[&str] = &["api.ipify.org", "api64.ipify.org"];
pub fn parse_proxy_egress(body: &str) -> Option<IpAddr> {
    crate::egress::parse_egress_body(body, false)
        .or_else(|| crate::egress::parse_egress_body(body, true))
}
#[cfg(test)]
mod tcp_dead_tests {
    use super::*;
    #[test]
    fn opt14_tcp_dead_classification() {
        assert!(is_tcp_dead_msg(
            "proxy connect failed: h: Connection refused"
        ));
        assert!(is_tcp_dead_msg("proxy connect deadline exceeded: h"));
        assert!(is_tcp_dead_msg("DNS resolution failed: h"));
        assert!(!is_tcp_dead_msg("authentication failed"));
        assert!(!is_tcp_dead_msg(
            "CONNECT failed: connection refused (0x05)"
        ));
        assert!(!is_tcp_dead_msg("invalid SOCKS version"));
    }
}
