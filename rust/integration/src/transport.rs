//! reqwest+rustls Transport with SSRF defense (Neon Critical 1):
//! - Custom dns::Resolve validates EVERY resolved address (incl. hop 0)
//!   with is_public_unicast; any non-public address fails the request.
//!   Reqwest connects only to resolver-returned addresses (no TOCTOU).
//! - Redirects are manual (<=5), same-scheme only, cross-origin strips
//!   Authorization/Cookie; IP-literal hosts validated per hop (resolver
//!   is bypassed for literals). Shared deadline across hops.
//! - Env-proxy clients do NOT use the validating resolver for the proxy
//!   host (proxy may be local); redirect targets still get literal /
//!   resolution validation before following (baseline G3).
//! - Truncated body => complete=false (layered: sample_cap clean reach
//!   is complete; hard cap / CL shortfall / mid-body error is not).
use acheck_leg_network::transport::{Family, HttpRequest, HttpResponse, Transport};
use acheck_leg_scoring::ip::is_public_unicast;
use std::collections::HashMap;
use std::io::Read;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

pub fn shared_root_store() -> Arc<rustls::RootCertStore> {
    static ROOTS: OnceLock<Arc<rustls::RootCertStore>> = OnceLock::new();
    ROOTS
        .get_or_init(|| {
            let mut roots = rustls::RootCertStore::empty();
            let native = rustls_native_certs::load_native_certs();
            let mut added = 0usize;
            for cert in native.certs {
                if roots.add(cert).is_ok() {
                    added += 1;
                }
            }
            if added == 0 {
                roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            }
            Arc::new(roots)
        })
        .clone()
}

pub(crate) fn shared_client_config() -> Arc<rustls::ClientConfig> {
    static CFG: OnceLock<Arc<rustls::ClientConfig>> = OnceLock::new();
    CFG.get_or_init(|| {
        Arc::new(
            rustls::ClientConfig::builder()
                .with_root_certificates((*shared_root_store()).clone())
                .with_no_client_auth(),
        )
    })
    .clone()
}

/// Resolve with a hard timeout (musl getaddrinfo can hang): worker thread
/// + channel; on timeout the thread is abandoned, request fails closed.
fn resolve_timed(host: &str, timeout: Duration) -> Result<Vec<SocketAddr>, String> {
    let host = host.to_string();
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let r = (host.as_str(), 0u16)
            .to_socket_addrs()
            .map(|it| it.collect::<Vec<_>>())
            .map_err(|e| e.to_string());
        let _ = tx.send(r);
    });
    rx.recv_timeout(timeout)
        .map_err(|_| "dns resolution timed out".to_string())?
}

fn validate_addrs(addrs: Vec<SocketAddr>, family: Family) -> Result<Vec<SocketAddr>, String> {
    if addrs.is_empty() {
        return Err("dns resolution returned no addresses".into());
    }
    // ALL addresses must be public unicast (a single private answer
    // poisons the name), then family-filter for connection.
    if let Some(bad) = addrs.iter().find(|a| !is_public_unicast(a.ip())) {
        return Err(format!("refusing non-public address {}", bad.ip()));
    }
    let filtered: Vec<SocketAddr> = addrs
        .into_iter()
        .filter(|a| match family {
            Family::Any => true,
            Family::V4 => a.is_ipv4(),
            Family::V6 => a.is_ipv6(),
        })
        .collect();
    if filtered.is_empty() {
        return Err("no address in requested family".into());
    }
    Ok(filtered)
}

#[derive(Debug)]
struct ValidatingResolver {
    family: Family,
}
impl reqwest::dns::Resolve for ValidatingResolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let family = self.family;
        let host = name.as_str().to_string();
        Box::pin(async move {
            let addrs = resolve_timed(&host, Duration::from_secs(5))
                .and_then(|a| validate_addrs(a, family))
                .map_err(|e| -> Box<dyn std::error::Error + Send + Sync> { e.into() })?;
            Ok(Box::new(addrs.into_iter()) as reqwest::dns::Addrs)
        })
    }
}

fn build_client(
    family: Family,
    proxy_url: Option<&str>,
) -> Result<reqwest::blocking::Client, String> {
    let mut b = reqwest::blocking::Client::builder()
        .use_preconfigured_tls((*shared_client_config()).clone())
        .connect_timeout(Duration::from_secs(10))
        .redirect(reqwest::redirect::Policy::none());
    match family {
        Family::V4 => b = b.local_address(IpAddr::V4(Ipv4Addr::UNSPECIFIED)),
        Family::V6 => b = b.local_address(IpAddr::V6(Ipv6Addr::UNSPECIFIED)),
        Family::Any => {}
    }
    // Always disable reqwest's own environment-proxy reading: the
    // proxy (if any) is the exact URL we validated, bound explicitly.
    // An invalid env proxy therefore cannot silently degrade to a
    // direct connection that skipped the validating resolver.
    b = b.no_proxy();
    if let Some(px) = proxy_url {
        // Proxy host may be private/local: default resolver for the
        // proxy itself; the proxy resolves the target (trust boundary).
        let proxy = reqwest::Proxy::all(px).map_err(|e| e.to_string())?;
        b = b.proxy(proxy);
    } else {
        b = b.dns_resolver(Arc::new(ValidatingResolver { family }));
    }
    b.build().map_err(|e| e.to_string())
}

pub struct ReqwestTransport {
    clients: Mutex<HashMap<(u8, Option<String>), reqwest::blocking::Client>>,
}
impl ReqwestTransport {
    pub fn new() -> Self {
        Self {
            clients: Mutex::new(HashMap::new()),
        }
    }
    fn client(
        &self,
        family: Family,
        proxy_url: Option<&str>,
    ) -> Result<reqwest::blocking::Client, String> {
        let key = (family.code(), proxy_url.map(|s| s.to_string()));
        let mut map = self.clients.lock().unwrap();
        if let Some(c) = map.get(&key) {
            return Ok(c.clone());
        }
        let c = build_client(family, proxy_url)?;
        map.insert(key, c.clone());
        Ok(c)
    }
}
impl Default for ReqwestTransport {
    fn default() -> Self {
        Self::new()
    }
}

fn origin(url: &reqwest::Url) -> (String, String, u16) {
    (
        url.scheme().to_string(),
        url.host_str().unwrap_or("").to_ascii_lowercase(),
        url.port_or_known_default().unwrap_or(0),
    )
}

/// Is an environment proxy actually in effect for this URL? Only then
/// may the validating resolver be skipped (the proxy resolves the
/// target; hostname validation here would be a TOCTOU-prone second
/// resolution). No proxy / NO_PROXY hit => direct client with the
/// validating resolver, even when env_proxy_allowed is true.
fn env_proxy_url(url: &reqwest::Url) -> Result<Option<String>, String> {
    env_proxy_url_with(url, &|k| std::env::var(k).ok())
}
/// Select + validate the environment proxy for this URL. Returns the
/// exact proxy URL to bind, or None for a direct (validating-resolver)
/// connection. A present-but-invalid proxy URL is an error, never a
/// silent direct fallback: degrading would skip SSRF validation on a
/// connection the user believed was proxied.
fn env_proxy_url_with(
    url: &reqwest::Url,
    get: &dyn Fn(&str) -> Option<String>,
) -> Result<Option<String>, String> {
    let keys: &[&str] = if url.scheme() == "https" {
        &["HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy"]
    } else {
        &["HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy"]
    };
    let raw = keys
        .iter()
        .filter_map(|k| get(k))
        .map(|v| v.trim().to_string())
        .find(|v| !v.is_empty());
    let Some(raw) = raw else { return Ok(None) };
    let parsed =
        reqwest::Url::parse(&raw).map_err(|_| "invalid environment proxy URL".to_string())?;
    // socks5 (local target resolution) is refused: the resolved
    // addresses would bypass the validating resolver. socks5h lets
    // the trusted proxy resolve, like http CONNECT.
    if !matches!(parsed.scheme(), "http" | "https" | "socks5h")
        || parsed.host_str().map(|h| h.is_empty()).unwrap_or(true)
        || parsed.port().is_none() && parsed.port_or_known_default().is_none()
    {
        return Err("invalid environment proxy URL".into());
    }
    let no_proxy = get("NO_PROXY")
        .or_else(|| get("no_proxy"))
        .unwrap_or_default();
    let host = url
        .host_str()
        .unwrap_or("")
        .trim_matches(|c| c == '[' || c == ']')
        .to_ascii_lowercase();
    let port = url.port_or_known_default().unwrap_or(0);
    for entry in no_proxy.split(',') {
        let e = entry.trim().to_ascii_lowercase();
        if e.is_empty() {
            continue;
        }
        if e == "*" {
            return Ok(None);
        }
        let (eh, ep) = match e.rsplit_once(':') {
            Some((h, p))
                if p.bytes().all(|b| b.is_ascii_digit())
                    && !h.is_empty()
                    && h.matches(':').count() == 0 =>
            {
                (h, p.parse::<u16>().ok())
            }
            _ => (e.as_str(), None),
        };
        if let Some(ep) = ep {
            if ep != port {
                continue;
            }
        }
        let eh = eh.trim_start_matches('.');
        if host == eh || host.ends_with(&format!(".{eh}")) {
            return Ok(None);
        }
        if let Some((net, bits)) = eh.split_once('/') {
            if let (Ok(hip), Ok(nip), Ok(bits)) = (
                host.parse::<IpAddr>(),
                net.parse::<IpAddr>(),
                bits.parse::<u32>(),
            ) {
                let (h, n, max) = match (hip, nip) {
                    (IpAddr::V4(a), IpAddr::V4(b)) => {
                        (u32::from(a) as u128, u32::from(b) as u128, 32)
                    }
                    (IpAddr::V6(a), IpAddr::V6(b)) => (u128::from(a), u128::from(b), 128),
                    _ => continue,
                };
                if bits <= max {
                    let shift = max - bits;
                    if shift >= 128 || (h >> shift) == (n >> shift) {
                        return Ok(None);
                    }
                }
            }
        }
    }
    Ok(Some(raw))
}

/// Validate one hop target before sending: scheme http/https and
/// IP-literal hosts must be public. Hostnames are validated by the
/// validating resolver at connect time on the direct path (the exact
/// addresses connected to); on the proxy path the proxy resolves and
/// no local second resolution is done (no TOCTOU / DNS leak).
fn validate_hop(url: &reqwest::Url) -> Result<(), String> {
    if !matches!(url.scheme(), "http" | "https") {
        return Err(format!("refusing scheme {}", url.scheme()));
    }
    let host = url.host_str().ok_or("url has no host")?;
    if let Ok(ip) = host
        .trim_start_matches('[')
        .trim_end_matches(']')
        .parse::<IpAddr>()
    {
        if !is_public_unicast(ip) {
            return Err(format!("refusing non-public address {ip}"));
        }
    }
    Ok(())
}

enum Sink {
    Collect,
    Count(Option<std::sync::Arc<std::sync::atomic::AtomicU64>>),
}
struct FetchOut {
    status: u16,
    final_url: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
    counted: u64,
    complete: bool,
}
impl ReqwestTransport {
    fn fetch(&self, req: &HttpRequest, sink: Sink) -> Result<FetchOut, String> {
        let deadline = Instant::now() + req.timeout;
        let mut url = reqwest::Url::parse(&req.url).map_err(|e| e.to_string())?;
        let mut headers = req.headers.clone();
        if !headers
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case("accept-encoding"))
        {
            headers.push(("Accept-Encoding".into(), "gzip".into()));
        }
        let max_hops = if req.follow_redirects { 5 } else { 0 };
        for hop in 0..=max_hops {
            validate_hop(&url)?;
            let proxy_url = if req.env_proxy_allowed {
                env_proxy_url(&url)?
            } else {
                None
            };
            let client = self.client(req.family, proxy_url.as_deref())?;
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err("request deadline exceeded".into());
            }
            let mut rb = client.get(url.clone()).timeout(remaining);
            for (k, v) in &headers {
                rb = rb.header(k.as_str(), v.as_str());
            }
            let resp = rb.send().map_err(|e| {
                let s = e.to_string();
                s.chars().take(160).collect::<String>()
            })?;
            let status = resp.status().as_u16();
            if matches!(status, 301 | 302 | 303 | 307 | 308) && req.follow_redirects {
                if let Some(loc) = resp.headers().get(reqwest::header::LOCATION) {
                    if hop >= max_hops {
                        return Err("too many redirects".into());
                    }
                    let loc = loc
                        .to_str()
                        .map_err(|_| "bad redirect location".to_string())?;
                    let next = url.join(loc).map_err(|e| e.to_string())?;
                    if next.scheme() != url.scheme() {
                        return Err(format!(
                            "refusing cross-scheme redirect {} -> {}",
                            url.scheme(),
                            next.scheme()
                        ));
                    }
                    if origin(&next) != origin(&url) {
                        headers.retain(|(k, _)| {
                            !k.eq_ignore_ascii_case("authorization")
                                && !k.eq_ignore_ascii_case("cookie")
                        });
                    }
                    url = next;
                    continue;
                }
            }
            let final_url = resp.url().to_string();
            let resp_headers: Vec<(String, String)> = resp
                .headers()
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_str().unwrap_or("").to_string()))
                .collect();
            let content_length = resp.content_length();
            // Count sink: a non-2xx body is never counted; return
            // before reading it (no budget consumed, no slow-drip wait).
            if matches!(sink, Sink::Count(_)) && !(200..300).contains(&status) {
                return Ok(FetchOut {
                    status,
                    final_url,
                    headers: resp_headers,
                    body: Vec::new(),
                    counted: 0,
                    complete: false,
                });
            }
            // Content-Encoding: every header, every comma token.
            // Baseline semantics (GPT-arbitrated): identity is a
            // no-op; exactly one gzip/x-gzip (multi-member included)
            // or deflate coding decodes; stacked or unknown codings
            // make the body untrustworthy: cleared, incomplete,
            // never parsed as text for unlock judgement.
            let tokens: Vec<String> = resp_headers
                .iter()
                .filter(|(k, _)| k.eq_ignore_ascii_case("content-encoding"))
                .flat_map(|(_, v)| {
                    v.split(',')
                        .map(|t| t.trim().to_ascii_lowercase())
                        .collect::<Vec<_>>()
                })
                .filter(|t| !t.is_empty() && t != "identity")
                .collect();
            if tokens.len() > 1
                || tokens
                    .iter()
                    .any(|t| !matches!(t.as_str(), "gzip" | "x-gzip" | "deflate"))
            {
                return Ok(FetchOut {
                    status,
                    final_url,
                    headers: resp_headers,
                    body: Vec::new(),
                    counted: 0,
                    complete: false,
                });
            }
            let encoded = !tokens.is_empty();
            let cap = req.cap_bytes as u64;
            // Compressed-input cap (empty-block rotation / bomb guard):
            // at least the baseline 2 MiB stream cap, scaling with the
            // decompressed cap for large legitimate downloads.
            let comp_cap = cap.saturating_mul(4).max(2 * 1024 * 1024);
            let comp_read = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
            let counting = CountingReader {
                inner: resp,
                read: comp_read.clone(),
                cap: comp_cap,
            };
            let mut reader: Box<dyn Read> = Box::new(counting);
            if let Some(tok) = tokens.first() {
                reader = match tok.as_str() {
                    "gzip" | "x-gzip" => Box::new(flate2::read::MultiGzDecoder::new(reader)),
                    _ => deflate_reader(reader),
                };
            }
            let budget = match &sink {
                Sink::Count(b) => b.clone(),
                Sink::Collect => None,
            };
            let count_only = matches!(sink, Sink::Count(_));
            let (body, counted, mut complete) = read_capped(
                &mut reader,
                cap,
                req.sample_cap,
                count_only,
                budget.as_ref(),
                deadline,
            );
            let got = if count_only {
                counted
            } else {
                body.len() as u64
            };
            if complete {
                if let Some(cl) = content_length {
                    // CL is the transfer (compressed) length: compare
                    // against compressed bytes when encoded, else body.
                    let wire = if encoded {
                        comp_read.load(std::sync::atomic::Ordering::SeqCst)
                    } else {
                        got
                    };
                    if wire < cl && got < cap {
                        complete = false;
                    }
                }
            }
            return Ok(FetchOut {
                status,
                final_url,
                headers: resp_headers,
                body,
                counted,
                complete,
            });
        }
        Err("too many redirects".into())
    }
}

/// Counts compressed (wire) bytes and fails past the cap, so a stream
/// of empty deflate/gzip blocks cannot spin forever under the
/// decompressed cap.
struct CountingReader<R: Read> {
    inner: R,
    read: std::sync::Arc<std::sync::atomic::AtomicU64>,
    cap: u64,
}
impl<R: Read> Read for CountingReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.inner.read(buf)?;
        let total = self
            .read
            .fetch_add(n as u64, std::sync::atomic::Ordering::SeqCst)
            + n as u64;
        if total > self.cap {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "compressed body exceeds cap",
            ));
        }
        Ok(n)
    }
}

/// HTTP "deflate" is ambiguous: zlib-wrapped (RFC 1950) or raw
/// (RFC 1951). Sniff the 2-byte zlib header (CM=8, FCHECK %31==0),
/// matching the baseline; anything else is raw.
fn deflate_reader<R: Read + 'static>(inner: R) -> Box<dyn Read> {
    use std::io::BufRead as _;
    let mut br = std::io::BufReader::new(inner);
    let zlib = match br.fill_buf() {
        Ok(b) if b.len() >= 2 => {
            (b[0] & 0x0F) == 8 && (b[0] as u32 * 256 + b[1] as u32).is_multiple_of(31)
        }
        _ => false,
    };
    if zlib {
        Box::new(flate2::read::ZlibDecoder::new(br))
    } else {
        Box::new(flate2::read::DeflateDecoder::new(br))
    }
}

/// Streaming capped read shared by Collect/Count. Hard cap (not a
/// sample cap): reaching the cap probes one more byte — extra data
/// means truncated (complete=false), clean EOF at exactly the cap is
/// complete. Sample cap: reaching it is a complete sample, no probe.
fn read_capped<R: Read>(
    reader: &mut R,
    cap: u64,
    sample_cap: bool,
    count_only: bool,
    budget: Option<&std::sync::Arc<std::sync::atomic::AtomicU64>>,
    deadline: Instant,
) -> (Vec<u8>, u64, bool) {
    use std::sync::atomic::Ordering;
    let mut body: Vec<u8> = Vec::new();
    let mut counted: u64 = 0;
    let mut complete = true;
    loop {
        let done = if count_only {
            counted
        } else {
            body.len() as u64
        };
        if done >= cap {
            break;
        }
        let mut allowance: u64 = 16384;
        if let Some(b) = budget {
            let mut reserved: u64;
            loop {
                let avail = b.load(Ordering::SeqCst);
                reserved = avail.min(32768).min(cap - done);
                if b.compare_exchange(avail, avail - reserved, Ordering::SeqCst, Ordering::SeqCst)
                    .is_ok()
                {
                    break;
                }
            }
            if reserved == 0 {
                break;
            }
            allowance = reserved;
        }
        let want = allowance.min(cap - done).min(16384) as usize;
        let mut buf = [0u8; 16384];
        match reader.read(&mut buf[..want.max(1)]) {
            Ok(0) => {
                if let Some(b) = budget {
                    b.fetch_add(allowance, Ordering::SeqCst);
                }
                break;
            }
            Ok(n) => {
                if let Some(b) = budget {
                    if (n as u64) < allowance {
                        b.fetch_add(allowance - n as u64, Ordering::SeqCst);
                    }
                }
                if count_only {
                    counted += n as u64;
                } else {
                    body.extend_from_slice(&buf[..n]);
                }
                if Instant::now() >= deadline {
                    if !count_only {
                        complete = false;
                    }
                    break;
                }
            }
            Err(_) => {
                if let Some(b) = budget {
                    b.fetch_add(allowance, Ordering::SeqCst);
                }
                complete = false;
                break;
            }
        }
    }
    let got = if count_only {
        counted
    } else {
        body.len() as u64
    };
    if complete && got >= cap && !sample_cap && !count_only {
        // Hard-cap probe: one byte decides truncation vs exact fit.
        // (Count always runs as sample_cap via download_count.)
        let mut one = [0u8; 1];
        match reader.read(&mut one) {
            Ok(0) => {}
            Ok(_) => complete = false,
            Err(_) => complete = false,
        }
    }
    (body, counted, complete)
}
impl Transport for ReqwestTransport {
    fn get(&self, req: &HttpRequest) -> Result<HttpResponse, String> {
        let o = self.fetch(req, Sink::Collect)?;
        Ok(HttpResponse {
            status: o.status,
            final_url: o.final_url,
            headers: o.headers,
            body: o.body,
            complete: o.complete,
        })
    }
    fn download_count(&self, req: &HttpRequest) -> (u64, bool) {
        let mut r = req.clone();
        r.sample_cap = true;
        match self.fetch(&r, Sink::Count(None)) {
            Ok(o) if (200..300).contains(&o.status) => (o.counted, true),
            Ok(_) => (0, false),
            Err(_) => (0, false),
        }
    }
    fn download_count_shared(
        &self,
        req: &HttpRequest,
        budget: &std::sync::Arc<std::sync::atomic::AtomicU64>,
    ) -> (u64, bool) {
        let mut r = req.clone();
        r.sample_cap = true;
        match self.fetch(&r, Sink::Count(Some(budget.clone()))) {
            Ok(o) if (200..300).contains(&o.status) => (o.counted, true),
            _ => (0, false),
        }
    }
}
/// Offline replay transport: fixture JSON {routes:[{match,status,body|body_file,
/// final_url,error}], ptr:{...}, dns:{...}}. First substring match wins.
/// Compiled ONLY with `--features replay` (default off); a release build
/// contains no ACHECK_REPLAY_FILE switch at all. Records seen URLs.
#[cfg(feature = "replay")]
pub type ReplayRoute = (
    String,
    u16,
    Vec<u8>,
    Option<String>,
    Option<String>,
    bool,
    Vec<(String, String)>,
);
#[cfg(feature = "replay")]
pub struct ReplayTransport {
    pub routes: Vec<ReplayRoute>,
    pub seen: Mutex<Vec<String>>,
}
#[cfg(feature = "replay")]
impl ReplayTransport {
    pub fn from_file(path: &str) -> Result<(Self, serde_json::Value), String> {
        let text = std::fs::read_to_string(path).map_err(|e| e.to_string())?;
        let doc: serde_json::Value = serde_json::from_str(&text).map_err(|e| e.to_string())?;
        let base = std::path::Path::new(path)
            .parent()
            .map(|p| p.to_path_buf())
            .unwrap_or_default();
        let mut routes = Vec::new();
        for r in doc
            .get("routes")
            .and_then(|v| v.as_array())
            .cloned()
            .unwrap_or_default()
        {
            let m = r
                .get("match")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let status = r.get("status").and_then(|v| v.as_u64()).unwrap_or(200) as u16;
            let body = if let Some(b) = r.get("body") {
                match b {
                    serde_json::Value::String(s) => s.clone().into_bytes(),
                    other => serde_json::to_vec(other).unwrap_or_default(),
                }
            } else if let Some(f) = r.get("body_file").and_then(|v| v.as_str()) {
                std::fs::read(base.join(f)).map_err(|e| e.to_string())?
            } else {
                Vec::new()
            };
            let headers = r
                .get("headers")
                .and_then(|v| v.as_object())
                .map(|o| {
                    o.iter()
                        .filter_map(|(k, v)| v.as_str().map(|s| (k.clone(), s.to_string())))
                        .collect()
                })
                .unwrap_or_default();
            routes.push((
                m,
                status,
                body,
                r.get("final_url")
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_string()),
                r.get("error")
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_string()),
                r.get("complete").and_then(|v| v.as_bool()).unwrap_or(true),
                headers,
            ));
        }
        Ok((
            Self {
                routes,
                seen: Mutex::new(Vec::new()),
            },
            doc,
        ))
    }
}
#[cfg(feature = "replay")]
impl Transport for ReplayTransport {
    fn get(&self, req: &HttpRequest) -> Result<HttpResponse, String> {
        self.seen.lock().unwrap().push(req.url.clone());
        for (m, status, body, final_url, error, complete, headers) in &self.routes {
            if req.url.contains(m.as_str()) {
                if let Some(e) = error {
                    return Err(e.clone());
                }
                return Ok(HttpResponse {
                    status: *status,
                    final_url: final_url.clone().unwrap_or_else(|| req.url.clone()),
                    headers: headers.clone(),
                    body: body.clone(),
                    complete: *complete,
                });
            }
        }
        Err(format!("replay: no route for {}", req.url))
    }
}

/// The one transport for the process: reqwest; replay only in replay builds.
pub enum AnyTransport {
    Real(ReqwestTransport),
    #[cfg(feature = "replay")]
    Replay(ReplayTransport),
}
impl Transport for AnyTransport {
    fn get(&self, req: &HttpRequest) -> Result<HttpResponse, String> {
        match self {
            Self::Real(t) => t.get(req),
            #[cfg(feature = "replay")]
            Self::Replay(t) => t.get(req),
        }
    }
    fn download_count(&self, req: &HttpRequest) -> (u64, bool) {
        match self {
            Self::Real(t) => t.download_count(req),
            #[cfg(feature = "replay")]
            Self::Replay(t) => t.download_count(req),
        }
    }
    fn download_count_shared(
        &self,
        req: &HttpRequest,
        budget: &std::sync::Arc<std::sync::atomic::AtomicU64>,
    ) -> (u64, bool) {
        match self {
            Self::Real(t) => t.download_count_shared(req, budget),
            #[cfg(feature = "replay")]
            Self::Replay(t) => t.download_count_shared(req, budget),
        }
    }
}
#[cfg(feature = "replay")]
pub fn replay_doc() -> Option<&'static serde_json::Value> {
    static DOC: OnceLock<Option<serde_json::Value>> = OnceLock::new();
    DOC.get_or_init(|| {
        std::env::var("ACHECK_REPLAY_FILE")
            .ok()
            .and_then(|p| std::fs::read_to_string(p).ok())
            .and_then(|t| serde_json::from_str(&t).ok())
    })
    .as_ref()
}
#[cfg(not(feature = "replay"))]
pub fn replay_doc() -> Option<&'static serde_json::Value> {
    None
}
pub fn make_transport() -> AnyTransport {
    #[cfg(feature = "replay")]
    if let Ok(p) = std::env::var("ACHECK_REPLAY_FILE") {
        match ReplayTransport::from_file(&p) {
            Ok((t, _)) => return AnyTransport::Replay(t),
            Err(e) => eprintln!("[Error] replay fixture: {e}"),
        }
    }
    AnyTransport::Real(ReqwestTransport::new())
}

#[cfg(test)]
mod tests {
    use super::*;
    fn url(s: &str) -> reqwest::Url {
        reqwest::Url::parse(s).unwrap()
    }
    #[test]
    fn env_proxy_only_when_effective() {
        let none = |_: &str| None;
        assert_eq!(
            env_proxy_url_with(&url("https://example.com/"), &none).unwrap(),
            None
        );
        let proxy = |k: &str| match k {
            "HTTPS_PROXY" => Some("http://127.0.0.1:9".into()),
            _ => None,
        };
        assert_eq!(
            env_proxy_url_with(&url("https://example.com/"), &proxy)
                .unwrap()
                .as_deref(),
            Some("http://127.0.0.1:9")
        );
        assert_eq!(
            env_proxy_url_with(&url("http://example.com/"), &proxy).unwrap(),
            None
        );
        let np = |k: &str| match k {
            "HTTPS_PROXY" => Some("http://127.0.0.1:9".into()),
            "NO_PROXY" => Some(".example.com, other.test:8443".into()),
            _ => None,
        };
        assert_eq!(
            env_proxy_url_with(&url("https://www.example.com/"), &np).unwrap(),
            None
        );
        assert!(env_proxy_url_with(&url("https://other.test/"), &np)
            .unwrap()
            .is_some());
        assert_eq!(
            env_proxy_url_with(&url("https://other.test:8443/"), &np).unwrap(),
            None
        );
        let star = |k: &str| match k {
            "ALL_PROXY" => Some("socks5h://127.0.0.1:9".into()),
            "no_proxy" => Some("*".into()),
            _ => None,
        };
        assert_eq!(
            env_proxy_url_with(&url("https://example.com/"), &star).unwrap(),
            None
        );
        // Invalid proxy URL: error, never silent direct fallback.
        for bad in ["::::", "ftp://127.0.0.1:9", "http://", "not a url"] {
            let f = |k: &str| match k {
                "HTTPS_PROXY" => Some(bad.to_string()),
                _ => None,
            };
            assert!(
                env_proxy_url_with(&url("https://example.com/"), &f).is_err(),
                "{bad} must be rejected"
            );
        }
        // http/https proxies are distinct bindings (cache-key material).
        let both = |k: &str| match k {
            "HTTP_PROXY" => Some("http://127.0.0.1:8080".into()),
            "HTTPS_PROXY" => Some("http://127.0.0.1:8443".into()),
            _ => None,
        };
        assert_ne!(
            env_proxy_url_with(&url("http://example.com/"), &both).unwrap(),
            env_proxy_url_with(&url("https://example.com/"), &both).unwrap()
        );
    }
    #[test]
    fn hard_cap_probe_decides_truncation() {
        let dl = Instant::now() + Duration::from_secs(5);
        // Exact fit at cap: clean EOF on probe -> complete.
        let mut r = std::io::Cursor::new(b"12345".to_vec());
        let (b, _, c) = read_capped(&mut r, 5, false, false, None, dl);
        assert_eq!(b, b"12345");
        assert!(c, "exact-fit body must be complete");
        // One byte over: probe sees it -> truncated.
        let mut r = std::io::Cursor::new(b"123456".to_vec());
        let (b, _, c) = read_capped(&mut r, 5, false, false, None, dl);
        assert_eq!(b, b"12345");
        assert!(!c, "over-cap body must be incomplete");
        // Sample cap: reaching it is complete, no probe consumed.
        let mut r = std::io::Cursor::new(b"123456".to_vec());
        let (b, _, c) = read_capped(&mut r, 5, true, false, None, dl);
        assert_eq!(b.len(), 5);
        assert!(c);
        assert_eq!(r.position(), 5, "sample cap must not probe");
        // Under cap EOF: complete.
        let mut r = std::io::Cursor::new(b"12".to_vec());
        let (_, _, c) = read_capped(&mut r, 5, false, false, None, dl);
        assert!(c);
    }
    #[test]
    fn encoding_decoders_multi_gzip_deflate() {
        use std::io::Write as _;
        let gz = |data: &[u8]| {
            let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
            e.write_all(data).unwrap();
            e.finish().unwrap()
        };
        // Multi-member gzip: two members decode as one body.
        let mut multi = gz(b"hello ");
        multi.extend(gz(b"world"));
        let mut r = flate2::read::MultiGzDecoder::new(std::io::Cursor::new(multi));
        let mut out = String::new();
        r.read_to_string(&mut out).unwrap();
        assert_eq!(out, "hello world");
        // deflate zlib-wrapped and raw both sniffed.
        let zlib = {
            let mut e = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::fast());
            e.write_all(b"zlib-body").unwrap();
            e.finish().unwrap()
        };
        let raw = {
            let mut e = flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::fast());
            e.write_all(b"raw-body").unwrap();
            e.finish().unwrap()
        };
        for (wire, want) in [(zlib, "zlib-body"), (raw, "raw-body")] {
            let mut r = deflate_reader(std::io::Cursor::new(wire));
            let mut out = String::new();
            r.read_to_string(&mut out).unwrap();
            assert_eq!(out, want);
        }
        // Stacked codings are rejected at the token gate in fetch
        // (tokens.len() > 1 clears the body, baseline semantics);
        // decoder-level stacking is deliberately not used.
        // Compressed cap: counting reader errors past cap.
        let counter = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
        let mut cr = CountingReader {
            inner: std::io::Cursor::new(vec![7u8; 100]),
            read: counter.clone(),
            cap: 10,
        };
        let mut buf = [0u8; 64];
        assert!(cr.read(&mut buf).is_err());
    }
    #[test]
    fn fetch_private_literal_blocked_before_connect() {
        // Local mock listener: SSRF guard must refuse before any connect,
        // so the listener sees zero connections.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        listener.set_nonblocking(true).unwrap();
        let tr = ReqwestTransport::new();
        let mut req = HttpRequest::get(format!("http://127.0.0.1:{port}/"));
        req.env_proxy_allowed = false;
        req.attempts = 1;
        assert!(tr.fetch(&req, Sink::Collect).is_err());
        assert_eq!(tr.download_count(&req), (0, false));
        std::thread::sleep(std::time::Duration::from_millis(50));
        assert!(
            listener.accept().is_err(),
            "guard connected to private target"
        );
    }
    #[test]
    fn validate_hop_literal() {
        assert!(validate_hop(&url("http://127.0.0.1/")).is_err());
        assert!(validate_hop(&url("http://8.8.8.8/")).is_ok());
        assert!(validate_hop(&url("ftp://8.8.8.8/")).is_err());
    }
}
