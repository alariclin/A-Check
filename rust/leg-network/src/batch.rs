//! Batch node test: parse host:port / [v6]:port / socks5://[user:pass@]host:port,
//! TCP ping (count 5, timeout 2s) + SOCKS5 probe, rank usable-then-avg.
//! Labels/sanitised JSON never echo credentials (baseline G-026).
use crate::socks::{socks5_probe, ProbeResult};
use crate::tcp_ping::{tcp_ping_stats, TcpPing};
use std::time::Duration;

#[derive(Clone, Debug, PartialEq)]
pub struct Node {
    pub host: String,
    pub port: u16,
    pub proto: &'static str,
    pub user: Option<String>,
    pub pass: Option<String>,
}
fn pct_decode_bytes(s: &str) -> Vec<u8> {
    let b = s.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            // Byte-slice only: i+1..i+3 may split a multibyte char.
            let hex = std::str::from_utf8(&b[i + 1..i + 3]).unwrap_or("");
            // from_str_radix accepts '+'; percent-encoding needs
            // exactly two hex digits (%+a is not %0A).
            if hex.len() == 2 && hex.bytes().all(|c| c.is_ascii_hexdigit()) {
                if let Ok(v) = u8::from_str_radix(hex, 16) {
                    out.push(v);
                    i += 3;
                    continue;
                }
            }
        }
        out.push(b[i]);
        i += 1;
    }
    out
}
fn host_bad(host: &str) -> bool {
    host.is_empty()
        || host.contains('@')
        || host.contains('/')
        || host.contains('?')
        || host.contains('#')
        || host.chars().any(|c| {
            // is_control covers C0, DEL and the 8-bit C1 range
            // U+0080..=U+009F (SUPP-01: CSI/OSC introducers).
            c.is_whitespace() || c.is_control() || host_char_bad(c)
        })
}
/// Chars never echoed in a node label / sanitised host: Cc
/// controls (incl. C1 U+0080..=U+009F) and bidi/zero-width marks.
fn host_char_bad(c: char) -> bool {
    // Unicode Cf format controls (bidi marks/overrides/isolates,
    // zero-width, interlinear annotation, tag chars): a label
    // carrying one can visually reorder in a bidi terminal.
    c.is_control()
        || matches!(c, '\u{00ad}' | '\u{061c}' | '\u{180e}'
            | '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}'
            | '\u{2060}'..='\u{2064}' | '\u{2066}'..='\u{206f}'
            | '\u{feff}' | '\u{fff9}'..='\u{fffb}'
            | '\u{110bd}' | '\u{110cd}' | '\u{13430}'..='\u{13438}'
            | '\u{1bca0}'..='\u{1bca3}' | '\u{1d173}'..='\u{1d182}'
            | '\u{e0001}' | '\u{e0020}'..='\u{e007f}')
}
fn split_host_port(rest: &str) -> Option<(String, u16)> {
    let (host, port_s) = if let Some(stripped) = rest.strip_prefix('[') {
        let end = stripped.find(']')?;
        let after = &stripped[end + 1..];
        // audit3 P-13: bracket form is an IP literal only;
        // [not-an-ip]:port must not pass as a hostname.
        // Neon-final: brackets are IPv6-literal syntax only
        // (RFC 3986 IP-literal); [1.2.3.4]:port is not a valid
        // authority and must be rejected, not silently unbracketed.
        if stripped[..end].parse::<std::net::Ipv6Addr>().is_err() {
            return None;
        }
        (
            stripped[..end].to_string(),
            after.strip_prefix(':')?.to_string(),
        )
    } else {
        let (h, p) = rest.rsplit_once(':')?;
        if h.contains(':') {
            return None;
        } // bare IPv6 must be [v6]:port
        (h.to_string(), p.to_string())
    };
    if port_s.is_empty() || !port_s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let port: u32 = port_s.parse().ok()?;
    if port == 0 || port >= 65536 || host_bad(&host) {
        return None;
    }
    Some((host, port as u16))
}
/// Display form of host:port: IPv6 hosts regain their brackets
/// (Neon-final: "[::1]:1080" parsed to host "::1" was echoed back
/// as the ambiguous, unparseable "::1:1080" in JSON/text).
pub fn host_port_display(host: &str, port: u16) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}
/// Strict host:port for --proxy (rejects @, /, whitespace, control).
pub fn parse_host_port_strict(spec: &str) -> Option<(String, u16)> {
    split_host_port(spec.trim())
}
pub fn parse_node_line(line: &str) -> Option<Node> {
    let s = line.trim();
    if s.is_empty() || s.starts_with('#') {
        return None;
    }
    let (proto, mut user, mut pass, rest) = if s
        .get(..9)
        .is_some_and(|p| p.eq_ignore_ascii_case("socks5://"))
    {
        let rest = &s[9..];
        if let Some(at) = rest.rfind('@') {
            let (auth, hostpart) = (&rest[..at], &rest[at + 1..]);
            // One-sided auth is rejected here (batch has no prompt);
            // both-empty (:@) stays no-credentials. Invalid UTF-8
            // after pct-decode is rejected, never lossy-mangled.
            let pct_try = |s: &str| String::from_utf8(pct_decode_bytes(s)).ok();
            let (u, p) = match auth.split_once(':') {
                Some(("", "")) => (None, None),
                Some((u, p)) if !u.is_empty() && !p.is_empty() => {
                    (Some(pct_try(u)?), Some(pct_try(p)?))
                }
                _ => return None,
            };
            ("socks5", u, p, hostpart.to_string())
        } else {
            ("socks5", None, None, rest.to_string())
        }
    } else {
        ("tcp", None, None, s.to_string())
    };
    if rest.contains("://") {
        return None;
    } // socks5h:// etc rejected
    let (host, port) = split_host_port(&rest)?;
    if proto == "tcp" {
        user = None;
        pass = None;
    }
    Some(Node {
        host,
        port,
        proto,
        user,
        pass,
    })
}
/// Sanitised failure reason — fixed text only, never the raw line.
pub fn node_line_reason(line: &str) -> &'static str {
    let s = line.trim();
    if s.contains("://")
        && !(s
            .get(..9)
            .is_some_and(|p| p.eq_ignore_ascii_case("socks5://")))
    {
        return "unsupported scheme";
    }
    let rest = if s
        .get(..9)
        .is_some_and(|p| p.eq_ignore_ascii_case("socks5://"))
    {
        &s[9..]
    } else {
        s
    };
    let rest = match rest.rfind('@') {
        Some(at) => &rest[at + 1..],
        None => rest,
    };
    let port_s: &str = if let Some(stripped) = rest.strip_prefix('[') {
        match stripped.find(']') {
            Some(end) if stripped[end + 1..].starts_with(':') => &stripped[end + 2..],
            _ => return "invalid node format",
        }
    } else if let Some((_, p)) = rest.rsplit_once(':') {
        p
    } else {
        return "missing port";
    };
    if port_s.is_empty() || !port_s.bytes().all(|b| b.is_ascii_digit()) {
        return "invalid port";
    }
    match port_s.parse::<u32>() {
        Ok(p) if p == 0 || p >= 65536 => "port out of range",
        Ok(_) => "invalid node format",
        Err(_) => "invalid port",
    }
}
pub fn node_label(nd: &Node) -> String {
    // Credential-like host: mask entirely, never echo the suffix
    // after '@'/'://' (matches sanitized_node).
    let raw_host = if nd.host.contains('@') || nd.host.contains("://") {
        "***"
    } else {
        &nd.host
    };
    let host: String = raw_host.chars().filter(|c| !host_char_bad(*c)).collect();
    let (open, close, addr) = if host.contains(':') && !host.starts_with('[') {
        ("[", "]", host.as_str())
    } else {
        ("", "", host.as_str())
    };
    let pre = if nd.proto == "socks5"
        && (nd.user.as_deref().is_some_and(|u| !u.is_empty())
            || nd.pass.as_deref().is_some_and(|p| !p.is_empty()))
    {
        "socks5://***@"
    } else if nd.proto == "socks5" {
        "socks5://"
    } else {
        ""
    };
    let suf = format!(":{}", nd.port);
    let budget = 38usize.saturating_sub(pre.len() + suf.len() + open.len() + close.len());
    let truncated: String = addr.chars().take(budget).collect();
    format!("{pre}{open}{truncated}{close}{suf}")
}
pub fn sanitized_node(nd: &Node) -> serde_json::Value {
    let host: String = if nd.host.contains('@') || nd.host.contains("://") {
        "***".into()
    } else {
        nd.host.chars().filter(|c| !host_char_bad(*c)).collect()
    };
    serde_json::json!({"host": host, "port": nd.port, "proto": nd.proto, "label": node_label(nd)})
}
#[derive(Clone, Debug)]
pub struct BatchResult {
    pub node: Node,
    pub tcp: TcpPing,
    pub socks5: Option<ProbeResult>,
}
impl BatchResult {
    pub fn usable(&self) -> bool {
        self.tcp.ok
            && (self.node.proto != "socks5" || self.socks5.as_ref().map(|s| s.ok).unwrap_or(false))
    }
}
/// Test one node (TCP ping + SOCKS5 probe). N-02: the old
/// sequential batch_node_test was only ever called with a
/// single-node slice by the integration pool, so its sort was
/// dead code; the pool owns concurrency and ranking.
pub fn test_one_node(nd: &Node, ping_count: usize) -> BatchResult {
    let tcp = tcp_ping_stats(&nd.host, nd.port, ping_count, Duration::from_secs(2), 0);
    let socks5 = if nd.proto != "socks5" {
        None
    } else if !tcp.ok && matches!(tcp.error_kind, Some("refused") | Some("dns")) {
        Some(ProbeResult {
            ok: false,
            error: Some("tcp unreachable (probe skipped)".into()),
            auth_unused: false,
            latency_ms: None,
            handshake_ms: None,
            total_ms: 0.0,
            tcp_dead: true,
        })
    } else {
        Some(socks5_probe(
            &nd.host,
            nd.port,
            nd.user.as_deref(),
            nd.pass.as_deref(),
            Duration::from_secs(8),
        ))
    };
    BatchResult {
        node: nd.clone(),
        tcp,
        socks5,
    }
}
/// Hard cap on batch size: per-node worst case is ~20s at 8
/// workers, so an unbounded list is an unbounded runtime.
pub const MAX_BATCH_NODES: usize = 256;
/// Parse a --batch comma list; returns (nodes, invalid (line_no, reason)).
/// Nodes past MAX_BATCH_NODES are reported invalid, never tested.
pub fn parse_batch(spec: &str) -> (Vec<Node>, Vec<(usize, &'static str)>) {
    let mut nodes = Vec::new();
    let mut invalid = Vec::new();
    for (i, part) in spec.split(',').enumerate() {
        if part.trim().is_empty() {
            continue;
        }
        match parse_node_line(part) {
            Some(n) if nodes.len() < MAX_BATCH_NODES => nodes.push(n),
            Some(_) => invalid.push((i + 1, "too many nodes (max 256)")),
            None => invalid.push((i + 1, node_line_reason(part))),
        }
    }
    (nodes, invalid)
}

#[cfg(test)]
mod c1_tests {
    use super::*;
    #[test]
    fn supp01_c1_controls_rejected_and_stripped() {
        for c in ['\u{80}', '\u{9b}', '\u{9d}', '\u{9f}'] {
            assert!(host_bad(&format!("a{c}b.example")), "{c:?}");
            assert!(parse_node_line(&format!("a{c}b.example:1080")).is_none());
            let nd = Node {
                host: format!("a{c}b.example"),
                port: 1080,
                proto: "tcp",
                user: None,
                pass: None,
            };
            assert!(!node_label(&nd).contains(c), "{}", node_label(&nd));
            assert!(!sanitized_node(&nd)["host"].as_str().unwrap().contains(c));
        }
        assert!(!host_bad("example.com"));
    }
}
