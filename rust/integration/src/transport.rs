//! reqwest+rustls Transport with SSRF defense (Neon Critical 1):
//! - Custom dns::Resolve validates EVERY resolved address (incl. hop 0)
//!   with is_public_unicast; any non-public address fails the request,
//!   except TUN fake-IP ranges (198.18.0.0/15, fdfe:dcba:9876::/64)
//!   where the proxy core intercepts and maps back to the domain
//!   (see is_fake_ip threat model). Reqwest connects only to
//!   resolver-returned addresses (no TOCTOU).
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
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

pub fn shared_root_store() -> Arc<rustls::RootCertStore> {
    static ROOTS: OnceLock<Arc<rustls::RootCertStore>> = OnceLock::new();
    ROOTS
        .get_or_init(|| {
            let mut roots = rustls::RootCertStore::empty();
            let native = rustls_native_certs::load_native_certs();
            for cert in native.certs {
                let _ = roots.add(cert);
            }
            // Always supplement with webpki roots (L-07): a partial
            // or damaged native store must not strand HTTPS. Native
            // roots stay first, so enterprise/private CAs still work.
            roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            Arc::new(roots)
        })
        .clone()
}

// aws-lc-rs provider: X25519MLKEM768 post-quantum key exchange.
pub(crate) fn shared_client_config() -> Arc<rustls::ClientConfig> {
    static CFG: OnceLock<Arc<rustls::ClientConfig>> = OnceLock::new();
    CFG.get_or_init(|| {
        Arc::new(
            rustls::ClientConfig::builder_with_provider(Arc::new(
                rustls::crypto::aws_lc_rs::default_provider(),
            ))
            .with_safe_default_protocol_versions()
            .expect("aws-lc provider supports default protocol versions")
            .with_root_certificates((*shared_root_store()).clone())
            .with_no_client_auth(),
        )
    })
    .clone()
}

/// Resolve with a hard timeout. N-07: single implementation in
/// leg-network dns::resolve_timed (bounded abandoned workers).
fn resolve_timed(host: &str, timeout: Duration) -> Result<Vec<SocketAddr>, String> {
    acheck_leg_network::dns::resolve_timed(host, 0, timeout)
}

/// TUN fake-IP ranges: 198.18.0.0/15 (RFC 2544 benchmarking;
/// Clash/Surge/mihomo fake-ip default) and fdfe:dcba:9876::/64
/// (mihomo fake-ip6 default). In a fake-IP environment the system
/// resolver answers hostnames from these ranges and the TUN core
/// intercepts the connection and maps it back to the domain —
/// refusing them makes every direct measurement fail in exactly
/// the proxy environment this tool is built for (Python connects
/// and is intercepted). Threat model: an attacker-controlled DNS
/// answer or redirect can at most point a connection at the
/// benchmarking/ULA-fake ranges, never at loopback, LAN, link-
/// local or cloud-metadata addresses, which stay refused. A
/// fake-IP *literal* in a URL is still refused by validate_hop:
/// TUN mappings are allocated per hostname.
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

fn validate_addrs(addrs: Vec<SocketAddr>, family: Family) -> Result<Vec<SocketAddr>, String> {
    if addrs.is_empty() {
        return Err("dns resolution returned no addresses".into());
    }
    // ALL addresses must be public unicast or TUN fake-IP (a
    // single private answer poisons the name; fake+public is the
    // dual-stack TUN shape), then family-filter for connection.
    if let Some(bad) = addrs
        .iter()
        .find(|a| !is_public_unicast(a.ip()) && !is_fake_ip(a.ip()))
    {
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
    // F-16: DNS gets at most the request's own timeout (capped
    // 5s), not a flat 5s that overruns short-deadline callers.
    timeout: Duration,
}

/// PERF (2027-01-02 legC P0): true-async resolver future. The
/// blocking reqwest Client runs every concurrent request on ONE
/// current-thread tokio runtime; the old future called
/// resolve_timed synchronously inside poll, pinning that runtime
/// thread for the whole getaddrinfo wait — all DNS serialized
/// and every in-flight request's IO stalled behind it (measured
/// 10 concurrent x 300ms DNS: 3.03s serial vs 0.37s parallel).
/// Resolution now runs on its own thread (resolve_timed already
/// bounds abandoned workers at 64 slots) and the future only
/// registers a waker. An abandoned future is harmless: the
/// thread stores its result and wakes nobody. SSRF validation
/// (validate_addrs) runs on the resolver thread before the
/// result is published, unchanged.
struct ResolveFuture {
    state: Arc<Mutex<ResolveState>>,
}
struct ResolveState {
    result: Option<Result<Vec<SocketAddr>, String>>,
    waker: Option<std::task::Waker>,
}
impl std::future::Future for ResolveFuture {
    type Output = Result<Vec<SocketAddr>, String>;
    fn poll(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Self::Output> {
        // Check-and-register under one lock: the resolver thread
        // publishes under the same lock, so a result can never
        // land between the check and the waker store (lost wake).
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(r) = st.result.take() {
            return std::task::Poll::Ready(r);
        }
        st.waker = Some(cx.waker().clone());
        std::task::Poll::Pending
    }
}
fn spawn_resolve(
    work: impl FnOnce() -> Result<Vec<SocketAddr>, String> + Send + 'static,
) -> ResolveFuture {
    let state = Arc::new(Mutex::new(ResolveState {
        result: None,
        waker: None,
    }));
    let thread_state = state.clone();
    std::thread::spawn(move || {
        // A panic in resolution must still complete the future
        // (as an error), never leave the request hanging.
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(work))
            .unwrap_or_else(|_| Err("dns resolver panicked".to_string()));
        let waker = {
            let mut st = thread_state.lock().unwrap_or_else(|e| e.into_inner());
            st.result = Some(result);
            st.waker.take()
        };
        if let Some(w) = waker {
            w.wake();
        }
    });
    ResolveFuture { state }
}
impl reqwest::dns::Resolve for ValidatingResolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let family = self.family;
        let timeout = self.timeout;
        let host = name.as_str().to_string();
        let fut = spawn_resolve(move || {
            resolve_timed(&host, timeout).and_then(|a| validate_addrs(a, family))
        });
        Box::pin(async move {
            let addrs = fut
                .await
                .map_err(|e| -> Box<dyn std::error::Error + Send + Sync> { e.into() })?;
            Ok(Box::new(addrs.into_iter()) as reqwest::dns::Addrs)
        })
    }
}

fn build_client(
    family: Family,
    proxy_url: Option<&str>,
    dns_timeout: Duration,
) -> Result<reqwest::blocking::Client, String> {
    let mut b = reqwest::blocking::Client::builder()
        .use_preconfigured_tls((*shared_client_config()).clone())
        .connect_timeout(Duration::from_secs(10))
        .redirect(reqwest::redirect::Policy::none());
    // Family pinning via local_address only on the direct path: with a
    // proxy, the proxy connection itself may be the other family (e.g.
    // IPv4 proxy for an IPv6 target) and pinning breaks it.
    if proxy_url.is_none() {
        match family {
            Family::V4 => b = b.local_address(IpAddr::V4(Ipv4Addr::UNSPECIFIED)),
            Family::V6 => b = b.local_address(IpAddr::V6(Ipv6Addr::UNSPECIFIED)),
            Family::Any => {}
        }
    }
    // Always disable reqwest's own environment-proxy reading: the
    // proxy (if any) is the exact URL we validated, bound explicitly.
    // An invalid env proxy therefore cannot silently degrade to a
    // direct connection that skipped the validating resolver.
    b = b.no_proxy();
    if let Some(px) = proxy_url {
        // Proxy host may be private/local: default resolver for the
        // proxy itself; the proxy resolves the target (trust boundary).
        let proxy = reqwest::Proxy::all(px).map_err(|_| "invalid proxy URL".to_string())?;
        b = b.proxy(proxy);
    } else {
        b = b.dns_resolver(Arc::new(ValidatingResolver {
            family,
            timeout: dns_timeout.min(Duration::from_secs(5)),
        }));
    }
    b.build().map_err(|e| e.to_string())
}

// OPT (Neon v4.17.16): no DNS-timeout bucket in the client cache
// key (3 families x 5 buckets = up to 15 reqwest clients/pools
// per proxy). The resolver timeout is a flat 5s cap; reqwest's
// per-request timeout bounds the whole call including DNS, so a
// short request cannot overrun its budget through the resolver.

/// Strip userinfo (user:password@) from a URL string for
/// final_url / error reporting: credentials must not leak into
/// logs, JSON output or evidence strings.
fn redact_userinfo(raw: &str) -> String {
    match reqwest::Url::parse(raw) {
        Ok(mut u) if !u.username().is_empty() || u.password().is_some() => {
            let _ = u.set_username("");
            let _ = u.set_password(None);
            u.to_string()
        }
        _ => raw.to_string(),
    }
}

/// H3: strip userinfo from every URL occurrence in an assembled
/// error chain: the request URL and the proxy URL, in both their
/// raw and redacted spellings (reqwest may echo either).
fn redact_error_chain(chain: &str, url: &str, proxy_url: Option<&str>) -> String {
    let mut out = chain.to_string();
    for raw in [Some(url), proxy_url].into_iter().flatten() {
        out = out.replace(raw, &redact_userinfo(raw));
        // reqwest/hyper may echo a differently-normalized spelling
        // (path dropped, default port added): also scrub the bare
        // "user:password@" token wherever it appears.
        if let Ok(u) = reqwest::Url::parse(raw)
            && !u.username().is_empty()
        {
            if let Some(pw) = u.password() {
                out = out.replace(&format!("{}:{}@", u.username(), pw), "");
            }
            out = out.replace(&format!("{}@", u.username()), "");
        }
    }
    out
}

type ClientCache = HashMap<(u8, Option<String>), reqwest::blocking::Client>;

pub struct ReqwestTransport {
    clients: Mutex<ClientCache>,
    /// Test-only SSRF-guard relaxation for loopback mock servers.
    /// Never compiled into release builds.
    #[cfg(test)]
    allow_loopback_for_test: bool,
}
impl ReqwestTransport {
    pub fn new() -> Self {
        Self {
            clients: Mutex::new(HashMap::new()),
            #[cfg(test)]
            allow_loopback_for_test: false,
        }
    }
    fn client(
        &self,
        family: Family,
        proxy_url: Option<&str>,
        dns_timeout: Duration,
    ) -> Result<reqwest::blocking::Client, String> {
        let _ = dns_timeout; // flat resolver cap; see above
        let key = (family.code(), proxy_url.map(|s| s.to_string()));
        let mut map = self.clients.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(c) = map.get(&key) {
            return Ok(c.clone());
        }
        let c = build_client(family, proxy_url, Duration::from_secs(5))?;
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
/// True when an environment proxy would apply to HTTPS targets
/// (presence only; the URL, which may carry credentials, is never
/// echoed). Invalid-but-present also counts as detected.
pub(crate) fn env_proxy_detected() -> bool {
    // DS2: presence scan ignoring NO_PROXY — NO_PROXY=example.com
    // must not hide a proxy that applies to every other target.
    // Mirrors env_proxy_url_with selection (empty suppresses twin).
    let mut suppressed: Option<String> = None;
    for k in ["https_proxy", "HTTPS_PROXY", "all_proxy", "ALL_PROXY"] {
        if suppressed.as_deref() == Some(k) {
            continue;
        }
        if let Ok(v) = std::env::var(k) {
            if v.trim().is_empty() {
                if k.chars().all(|c| !c.is_ascii_uppercase()) {
                    suppressed = Some(k.to_ascii_uppercase());
                }
                continue;
            }
            return true;
        }
    }
    false
}
/// DS2: would an env proxy apply to this specific URL (NO_PROXY
/// honoured, invalid-but-present counts as detected)?
pub(crate) fn env_proxy_detected_for(url: &str) -> bool {
    match reqwest::Url::parse(url) {
        Ok(u) => !matches!(env_proxy_url(&u), Ok(None)),
        Err(_) => false,
    }
}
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
    // Priority measured against Python urllib (baseline ProxyHandler)
    // and curl 8.5 (2026-12-11), GPT-arbitrated: lowercase wins over
    // uppercase; a present-but-empty scheme key suppresses its
    // uppercase twin and falls through to all_proxy; uppercase
    // HTTP_PROXY is ignored only in CGI context (REQUEST_METHOD set,
    // Python rule — curl ignores it always, but silently going direct
    // when a user set only HTTP_PROXY would leak past their proxy);
    // schemeless host:port means http proxy. all_proxy fallback is
    // curl behavior (Python ProxyHandler does not fall back).
    let cgi = get("REQUEST_METHOD").is_some();
    let keys: &[&str] = if url.scheme() == "https" {
        &["https_proxy", "HTTPS_PROXY", "all_proxy", "ALL_PROXY"]
    } else if cgi {
        &["http_proxy", "all_proxy", "ALL_PROXY"]
    } else {
        &["http_proxy", "HTTP_PROXY", "all_proxy", "ALL_PROXY"]
    };
    let mut raw: Option<String> = None;
    let mut suppressed: Option<String> = None;
    for k in keys {
        if suppressed.as_deref() == Some(*k) {
            continue;
        }
        if let Some(v) = get(k) {
            let v = v.trim().to_string();
            if v.is_empty() {
                // Empty suppresses exactly its uppercase twin
                // (https_proxy->HTTPS_PROXY, all_proxy->ALL_PROXY);
                // other keys may still apply (measured).
                if k.chars().all(|c| !c.is_ascii_uppercase()) {
                    suppressed = Some(k.to_ascii_uppercase());
                }
                continue;
            }
            raw = Some(v);
            break;
        }
    }
    let Some(raw) = raw else { return Ok(None) };
    // NO_PROXY is checked before the proxy value is parsed or its
    // scheme refused: a bypassed target goes direct and an invalid
    // or socks5 proxy value that never applies must not error.
    if no_proxy_bypass(url, get) {
        return Ok(None);
    }
    // Schemeless (curl/Python both accept host:port): assume http.
    let normalized = if raw.contains("://") {
        raw.clone()
    } else if let Some(rest) = raw.strip_prefix("//") {
        format!("http://{rest}")
    } else {
        format!("http://{raw}")
    };
    let parsed = reqwest::Url::parse(&normalized)
        .map_err(|_| "invalid environment proxy URL".to_string())?;
    // socks5 (local target resolution) is refused: the resolved
    // addresses would bypass the validating resolver. socks5h lets
    // the trusted proxy resolve, like http CONNECT.
    if !matches!(parsed.scheme(), "http" | "https" | "socks5h")
        || parsed.host_str().map(|h| h.is_empty()).unwrap_or(true)
    {
        return Err("invalid environment proxy URL".into());
    }
    // socks5h without a port defaults to 1080 (curl semantics);
    // http/https proxies without a port use the scheme default
    // port 80/443 (port_or_known_default), like Python urllib.
    let normalized = if parsed.port().is_none() {
        if parsed.scheme() == "socks5h" {
            let mut u = parsed.clone();
            let _ = u.set_port(Some(1080));
            u.to_string()
        } else if parsed.port_or_known_default().is_none() {
            return Err("invalid environment proxy URL".into());
        } else {
            normalized
        }
    } else {
        normalized
    };
    Ok(Some(normalized))
}

fn no_proxy_bypass(url: &reqwest::Url, get: &dyn Fn(&str) -> Option<String>) -> bool {
    // NO_PROXY: lowercase presence (even empty) wins; no fallback to
    // the uppercase twin (Python getproxies + curl measured).
    let no_proxy = match get("no_proxy") {
        Some(v) => v,
        None => get("NO_PROXY").unwrap_or_default(),
    };
    // M6: "example.com." is the same host as "example.com";
    // strip the root dot on BOTH sides or '.'/'*.' entries miss
    // trailing-dot FQDNs (and vice versa).
    let host = url
        .host_str()
        .unwrap_or("")
        .trim_matches(|c| c == '[' || c == ']')
        .trim_end_matches('.')
        .to_ascii_lowercase();
    let port = url.port_or_known_default().unwrap_or(0);
    for entry in no_proxy.split(',') {
        let e = entry.trim().to_ascii_lowercase();
        if e.is_empty() {
            continue;
        }
        if e == "*" {
            return true;
        }
        // Split optional :port. Bracketed IPv6 may carry a port
        // ([::1]:8080); bare IPv6 (::1) has no port. An out-of-range
        // port makes the entry not match (Python proxy_bypass + curl
        // measured) — never widen it to all ports.
        // Neon-final: bracket form is IPv6-literal only; a
        // bracketed IPv4/hostname entry ([1.2.3.4]) is invalid and
        // must not match as if unbracketed.
        if let Some(rest) = e.strip_prefix('[') {
            match rest.split_once(']') {
                Some((h, _)) if h.parse::<std::net::Ipv6Addr>().is_err() => continue,
                _ => {}
            }
        }
        let (eh_raw, ep): (&str, Option<u16>) = if let Some(rest) = e.strip_prefix('[') {
            match rest.split_once(']') {
                Some((h, "")) => (h, None),
                Some((h, tail)) => match tail.strip_prefix(':') {
                    Some(p) if !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()) => {
                        match p.parse::<u16>() {
                            Ok(pn) => (h, Some(pn)),
                            Err(_) => continue,
                        }
                    }
                    _ => continue,
                },
                None => continue,
            }
        } else {
            match e.rsplit_once(':') {
                Some((h, p))
                    if !p.is_empty()
                        && p.bytes().all(|b| b.is_ascii_digit())
                        && !h.is_empty()
                        && !h.contains(':') =>
                {
                    match p.parse::<u16>() {
                        Ok(pn) => (h, Some(pn)),
                        Err(_) => continue,
                    }
                }
                _ => (e.as_str(), None),
            }
        };
        if let Some(ep) = ep
            && ep != port
        {
            continue;
        }
        // "*.example.com" is the common wildcard spelling of the
        // suffix rule (curl accepts it); treat like ".example.com".
        let eh = eh_raw
            .strip_prefix("*.")
            .unwrap_or(eh_raw)
            .trim_start_matches('.')
            .trim_end_matches('.');
        if host == eh || host.ends_with(&format!(".{eh}")) {
            return true;
        }
        // Non-canonical IP literal (2001:0db8::1 vs canonical host
        // 2001:db8::1): compare as addresses, not strings.
        if let (Ok(hip), Ok(eip)) = (host.parse::<IpAddr>(), eh.parse::<IpAddr>())
            && hip == eip
        {
            return true;
        }
        if let Some((net, bits)) = eh.split_once('/')
            && let (Ok(hip), Ok(nip), Ok(bits)) = (
                host.parse::<IpAddr>(),
                net.parse::<IpAddr>(),
                bits.parse::<u32>(),
            )
        {
            let (h, n, max) = match (hip, nip) {
                (IpAddr::V4(a), IpAddr::V4(b)) => (u32::from(a) as u128, u32::from(b) as u128, 32),
                (IpAddr::V6(a), IpAddr::V6(b)) => (u128::from(a), u128::from(b), 128),
                _ => continue,
            };
            if bits <= max {
                let shift = max - bits;
                if shift >= 128 || (h >> shift) == (n >> shift) {
                    return true;
                }
            }
        }
    }
    false
}

/// Validate one hop target before sending: scheme http/https and
/// IP-literal hosts must be public. Hostnames are validated by the
/// validating resolver at connect time on the direct path (the exact
/// addresses connected to); on the proxy path the proxy resolves and
/// no local second resolution is done (no TOCTOU / DNS leak).
fn validate_hop(url: &reqwest::Url, allow_loopback: bool) -> Result<(), String> {
    if !matches!(url.scheme(), "http" | "https") {
        return Err(format!("refusing scheme {}", url.scheme()));
    }
    let host = url.host_str().ok_or("url has no host")?;
    if let Ok(ip) = host
        .trim_start_matches('[')
        .trim_end_matches(']')
        .parse::<IpAddr>()
        && !is_public_unicast(ip)
        && !(allow_loopback && ip.is_loopback())
    {
        return Err(format!("refusing non-public address {ip}"));
    }
    Ok(())
}

/// DS2: cross-origin redirect hop that will go through an env
/// proxy: the proxy resolves the hostname, so validate_hop's
/// IP-literal check is not enough (localtest.me -> 127.0.0.1).
/// Resolve locally and require public addresses; resolution
/// failure fails closed for this hop only. Same-origin and
/// direct hops keep their existing validation. Residual: proxy
/// could still rebind differently (documented trust boundary).
fn proxy_redirect_guard(
    url: &reqwest::Url,
    prev_origin: Option<&(String, String, u16)>,
    via_proxy: bool,
    resolve: &dyn Fn(&str) -> Result<Vec<SocketAddr>, String>,
) -> Result<(), String> {
    if !via_proxy {
        return Ok(());
    }
    let Some(prev) = prev_origin else {
        return Ok(());
    };
    if origin(url) == *prev {
        return Ok(());
    }
    let host = url.host_str().ok_or("url has no host")?;
    if host
        .trim_start_matches('[')
        .trim_end_matches(']')
        .parse::<IpAddr>()
        .is_ok()
    {
        return Ok(()); // validate_hop already checked the literal
    }
    // M9 (evaluated): local resolution failure stays fail-closed.
    // Allowing the hop when local DNS is dead would let a redirect
    // reach internal names only the proxy/LAN resolves (SSRF via
    // proxy); the TUN fake-IP shape still passes validate_addrs.
    // The error is phrased as a redirect-policy refusal so
    // streaming reports Unknown, not a network Failed.
    let addrs = resolve(host).map_err(|e| {
        format!("refusing cross-origin redirect via proxy: local resolution failed: {e}")
    })?;
    validate_addrs(addrs, Family::Any).map(|_| ())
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
        // Speed counting measures wire bytes: ask for identity so
        // the counted stream is the transferred stream. Collect
        // keeps gzip (decoded before use).
        if matches!(sink, Sink::Count(_)) {
            headers.retain(|(k, _)| !k.eq_ignore_ascii_case("accept-encoding"));
            headers.push(("Accept-Encoding".into(), "identity".into()));
        } else if !headers
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case("accept-encoding"))
        {
            headers.push(("Accept-Encoding".into(), "gzip".into()));
        }
        let max_hops = if req.follow_redirects { 5 } else { 0 };
        let mut prev_origin: Option<(String, String, u16)> = None;
        for hop in 0..=max_hops {
            #[cfg(test)]
            let allow_loopback = self.allow_loopback_for_test;
            #[cfg(not(test))]
            let allow_loopback = false;
            validate_hop(&url, allow_loopback)?;
            let proxy_url = if req.env_proxy_allowed {
                env_proxy_url(&url)?
            } else {
                None
            };
            {
                let remain = deadline.saturating_duration_since(Instant::now());
                proxy_redirect_guard(&url, prev_origin.as_ref(), proxy_url.is_some(), &|host| {
                    resolve_timed(host, remain.min(Duration::from_secs(5)))
                })?;
            }
            prev_origin = Some(origin(&url));
            let client = self.client(
                req.family,
                proxy_url.as_deref(),
                deadline.saturating_duration_since(Instant::now()),
            )?;
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err("request deadline exceeded".into());
            }
            let mut rb = client.get(url.clone()).timeout(remaining);
            for (k, v) in &headers {
                rb = rb.header(k.as_str(), v.as_str());
            }
            let resp = rb.send().map_err(|e| {
                // F-28: reqwest's top Display hides the cause
                // ("error sending request"); the source chain
                // carries dns/connect/timeout detail callers
                // classify on. Join the whole chain.
                // reqwest errors embed the request URL verbatim,
                // userinfo included: redact before it can reach
                // logs/JSON.
                // H3: build the FULL source chain first, then
                // redact: inner causes embed the request URL (and
                // proxy errors embed the proxy URL) verbatim,
                // userinfo included — redacting only the top
                // Display leaked credentials from the chain.
                let mut s = e.to_string();
                let mut src = std::error::Error::source(&e);
                while let Some(inner) = src {
                    s.push_str(": ");
                    s.push_str(&inner.to_string());
                    src = inner.source();
                }
                s = redact_error_chain(&s, url.as_str(), proxy_url.as_deref());
                s.chars().take(240).collect::<String>()
            })?;
            let status = resp.status().as_u16();
            if matches!(status, 301 | 302 | 303 | 307 | 308) && req.follow_redirects {
                if resp.headers().get(reqwest::header::LOCATION).is_none() {
                    // Redirect with nowhere to go: the body is not
                    // the target resource. Never success/cache.
                    return Err(format!("HTTP {status}: redirect without Location"));
                }
                if let Some(loc) = resp.headers().get(reqwest::header::LOCATION) {
                    if hop >= max_hops {
                        return Err("too many redirects".into());
                    }
                    let loc = loc
                        .to_str()
                        .map_err(|_| "bad redirect location".to_string())?;
                    // H5: unify malformed-Location errors under the
                    // redirect-policy prefix streaming classifies on;
                    // a bare url::ParseError text classified Failed.
                    let next = url
                        .join(loc)
                        .map_err(|_| "bad redirect location".to_string())?;
                    if next.scheme() != url.scheme() {
                        return Err(format!(
                            "refusing cross-scheme redirect {} -> {}",
                            url.scheme(),
                            next.scheme()
                        ));
                    }
                    if origin(&next) != origin(&url) {
                        headers.retain(|(k, _)| {
                            let lk = k.to_ascii_lowercase();
                            !matches!(
                                lk.as_str(),
                                "authorization"
                                    | "proxy-authorization"
                                    | "cookie"
                                    | "x-api-key"
                                    | "api-key"
                                    | "x-auth-token"
                                    | "x-access-token"
                            )
                        });
                    }
                    // F-34: redirect userinfo never becomes Basic
                    // auth, same-origin included (a Location of
                    // https://user:pass@same-host/ must not mint
                    // credentials the caller never supplied).
                    let mut next = next;
                    let _ = next.set_username("");
                    let _ = next.set_password(None);
                    url = next;
                    continue;
                }
            }
            let final_url = redact_userinfo(resp.url().as_str());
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
            // DS2: non-ASCII/obs-text Content-Encoding became ""
            // via to_str().unwrap_or("") and was read as identity;
            // unknown coding must clear + incomplete instead.
            let ce_bad = resp
                .headers()
                .get_all(reqwest::header::CONTENT_ENCODING)
                .iter()
                .any(|v| {
                    v.to_str().is_err()
                        || !v
                            .as_bytes()
                            .iter()
                            .all(|b| b.is_ascii_graphic() || *b == b' ' || *b == b'\t')
                });
            if ce_bad {
                return Ok(FetchOut {
                    status,
                    final_url,
                    headers: resp_headers,
                    body: Vec::new(),
                    counted: 0,
                    complete: false,
                });
            }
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
            let budget = match &sink {
                Sink::Count(b) => b.clone(),
                Sink::Collect => None,
            };
            let count_only = matches!(sink, Sink::Count(_));
            let mut reader: Box<dyn Read> = Box::new(counting);
            if !count_only && let Some(tok) = tokens.first() {
                reader = match tok.as_str() {
                    "gzip" | "x-gzip" => Box::new(flate2::read::MultiGzDecoder::new(reader)),
                    _ => deflate_reader(reader),
                };
            }
            let (body, counted, mut complete, eof) = read_capped(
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
            if complete && let Some(cl) = content_length {
                // CL is the transfer (compressed) length: compare
                // against compressed bytes when encoded, else body.
                let wire = if encoded {
                    comp_read.load(std::sync::atomic::Ordering::SeqCst)
                } else {
                    got
                };
                // Count sink: deadline/budget/cap stops are
                // expected partials, not truncation; only an
                // early EOF short of CL is incomplete.
                if wire < cl && (!req.sample_cap || got < cap) && (!count_only || eof) {
                    complete = false;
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
/// matching the baseline; anything else is raw. F-16: if the
/// sniffed decoder errors before producing any output (raw
/// stream whose first bytes coincidentally pass the zlib sniff,
/// or vice versa), fall back to the other decoder replaying the
/// teed input, mirroring Python's _deflate_retry.
fn deflate_reader<R: Read + 'static>(inner: R) -> Box<dyn Read> {
    let mut inner = inner;
    let mut prefix = [0u8; 2];
    let mut got = 0usize;
    while got < 2 {
        match inner.read(&mut prefix[got..]) {
            Ok(0) => break,
            Ok(n) => got += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Box::new(FailedReader(Some(e))),
        }
    }
    let zlib = got == 2
        && (prefix[0] & 0x0F) == 8
        && (prefix[0] as u32 * 256 + prefix[1] as u32).is_multiple_of(31);
    Box::new(DeflateFallback::new(
        prefix[..got].to_vec(),
        Box::new(inner),
        zlib,
    ))
}

type RestCell = std::rc::Rc<std::cell::RefCell<Option<Box<dyn Read>>>>;

struct DeflateFallback {
    decoder: Option<Box<dyn Read>>,
    // S21-03: None once output was produced (fallback can no
    // longer trigger) or after the retry replay took the bytes;
    // the compressed copy is freed instead of growing with input.
    tee: std::rc::Rc<std::cell::RefCell<Option<Vec<u8>>>>,
    rest_cell: Option<RestCell>,
    zlib_first: bool,
    produced: bool,
    retried: bool,
}
impl DeflateFallback {
    fn new(prefix: Vec<u8>, inner: Box<dyn Read>, zlib_first: bool) -> Self {
        let tee = std::rc::Rc::new(std::cell::RefCell::new(Some(prefix.clone())));
        // The decoder reads prefix from a cursor, then the tee'd
        // remainder; `rest` is only reachable via the tee reader,
        // so on retry we replay tee + whatever the tee reader had
        // not yet consumed is unavailable — instead the tee reader
        // owns inner and we keep a handle through the Arc tee plus
        // a shared rest cell.
        let rest_cell: RestCell = std::rc::Rc::new(std::cell::RefCell::new(Some(inner)));
        let tee_reader = SharedRestReader {
            rest: rest_cell.clone(),
            tee: tee.clone(),
        };
        let chained = std::io::Cursor::new(prefix).chain(tee_reader);
        let decoder: Box<dyn Read> = if zlib_first {
            Box::new(flate2::read::ZlibDecoder::new(chained))
        } else {
            Box::new(flate2::read::DeflateDecoder::new(chained))
        };
        Self {
            decoder: Some(decoder),
            tee,
            rest_cell: None,
            zlib_first,
            produced: false,
            retried: false,
        }
        .with_rest(rest_cell)
    }
    fn with_rest(mut self, cell: RestCell) -> Self {
        self.rest_cell = Some(cell);
        self
    }
}

impl Read for DeflateFallback {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        loop {
            let dec = self.decoder.as_mut().expect("decoder present");
            match dec.read(buf) {
                Ok(n) => {
                    if n > 0 && !self.produced {
                        self.produced = true;
                        // S21-03: fallback is now impossible; free
                        // the tee and stop copying compressed input.
                        *self.tee.borrow_mut() = None;
                    }
                    return Ok(n);
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => {
                    if self.produced || self.retried {
                        return Err(e);
                    }
                    // Sniff was wrong: replay teed bytes + the
                    // unconsumed remainder through the other
                    // decoder.
                    self.retried = true;
                    self.decoder = None;
                    let replay = self.tee.borrow_mut().take().unwrap_or_default();
                    let rest = self.rest_cell.as_ref().and_then(|c| c.borrow_mut().take());
                    let chained: Box<dyn Read> = match rest {
                        Some(r) => Box::new(std::io::Cursor::new(replay).chain(r)),
                        None => Box::new(std::io::Cursor::new(replay)),
                    };
                    self.decoder = Some(if self.zlib_first {
                        Box::new(flate2::read::DeflateDecoder::new(chained))
                    } else {
                        Box::new(flate2::read::ZlibDecoder::new(chained))
                    });
                }
            }
        }
    }
}

struct SharedRestReader {
    rest: RestCell,
    tee: std::rc::Rc<std::cell::RefCell<Option<Vec<u8>>>>,
}
impl Read for SharedRestReader {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let mut guard = self.rest.borrow_mut();
        match guard.as_mut() {
            Some(r) => {
                let n = r.read(buf)?;
                if n > 0
                    && let Some(tee) = self.tee.borrow_mut().as_mut()
                {
                    tee.extend_from_slice(&buf[..n]);
                }
                Ok(n)
            }
            None => Ok(0),
        }
    }
}

/// Reader that yields one stored error, then EOF.
struct FailedReader(Option<std::io::Error>);
impl Read for FailedReader {
    fn read(&mut self, _buf: &mut [u8]) -> std::io::Result<usize> {
        match self.0.take() {
            Some(e) => Err(e),
            None => Ok(0),
        }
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
) -> (Vec<u8>, u64, bool, bool) {
    use std::sync::atomic::Ordering;
    let mut body: Vec<u8> = Vec::new();
    let mut counted: u64 = 0;
    let mut complete = true;
    let mut eof = false;
    // OPT: one stack buffer for the whole loop; re-declaring
    // [0u8; 16384] per read memset 16KiB every chunk.
    let mut buf = [0u8; 16384];
    loop {
        let done = if count_only {
            counted
        } else {
            body.len() as u64
        };
        if done >= cap {
            break;
        }
        if Instant::now() >= deadline {
            // Do not start another blocking read past the total
            // deadline (the underlying reqwest timeout is the
            // backstop, not the primary bound).
            if !count_only {
                complete = false;
            }
            break;
        }
        let mut allowance: u64 = 16384;
        if let Some(b) = budget {
            let mut reserved: u64;
            loop {
                let avail = b.load(Ordering::SeqCst);
                reserved = avail.min(16384).min(cap - done);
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
        match reader.read(&mut buf[..want.max(1)]) {
            Ok(0) => {
                eof = true;
                if let Some(b) = budget {
                    b.fetch_add(allowance, Ordering::SeqCst);
                }
                break;
            }
            Ok(n) => {
                if let Some(b) = budget
                    && (n as u64) < allowance
                {
                    b.fetch_add(allowance - n as u64, Ordering::SeqCst);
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
            // F-16: EINTR is not truncation; retry the read.
            // B-3: refund this round's budget reservation first —
            // the loop top reserves afresh, so keeping it leaked
            // shared budget on every EINTR.
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {
                if let Some(b) = budget {
                    b.fetch_add(allowance, Ordering::SeqCst);
                }
                continue;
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
    if complete && got >= cap && (!sample_cap || cap == 0) && !count_only {
        // Hard-cap probe: one byte decides truncation vs exact fit.
        // (Count always runs as sample_cap via download_count.)
        // Past the deadline the probe read itself would block
        // beyond it: unverified exact-fit is incomplete.
        // S21-04: EINTR on the probe is not truncation (the main
        // loop already retries it); only an extra byte, a real
        // error, or the deadline makes exact-fit incomplete.
        loop {
            if Instant::now() >= deadline {
                complete = false;
                break;
            }
            let mut one = [0u8; 1];
            match reader.read(&mut one) {
                Ok(0) => break,
                Ok(_) => {
                    complete = false;
                    break;
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => {
                    complete = false;
                    break;
                }
            }
        }
    }
    (body, counted, complete, eof)
}
impl Transport for ReqwestTransport {
    fn get(&self, req: &HttpRequest) -> Result<HttpResponse, String> {
        let o = self.fetch(req, Sink::Collect)?;
        Ok(HttpResponse {
            status: o.status,
            final_url: o.final_url,
            headers: o.headers,
            body: o.body.into(),
            complete: o.complete,
            cache_gen: 0,
        })
    }
    fn download_count(&self, req: &HttpRequest) -> (u64, bool) {
        if req.cap_bytes == 0 {
            return (0, false); // no budget: do not even connect
        }
        let mut r = req.clone();
        r.sample_cap = true;
        match self.fetch(&r, Sink::Count(None)) {
            // ok = usable 2xx stream: complete (EOF, cap, or the
            // caller's deadline with partial bytes) and non-empty.
            // Encoding rejection / read error / CL shortfall is
            // complete=false and never ok.
            Ok(o) if (200..300).contains(&o.status) => (o.counted, o.complete && o.counted > 0),
            Ok(_) => (0, false),
            Err(_) => (0, false),
        }
    }
    fn download_count_shared(
        &self,
        req: &HttpRequest,
        budget: &std::sync::Arc<std::sync::atomic::AtomicU64>,
    ) -> (u64, bool) {
        if req.cap_bytes == 0 || budget.load(std::sync::atomic::Ordering::SeqCst) == 0 {
            return (0, false); // no budget: do not even connect
        }
        let mut r = req.clone();
        r.sample_cap = true;
        match self.fetch(&r, Sink::Count(Some(budget.clone()))) {
            Ok(o) if (200..300).contains(&o.status) => (o.counted, o.complete && o.counted > 0),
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
        // DS2: bare "fixture.json" has parent Some("") whose
        // canonicalize() fails ENOENT; normalize to ".".
        let base = std::path::Path::new(path)
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .map(|p| p.to_path_buf())
            .unwrap_or_else(|| std::path::PathBuf::from("."));
        // routes, when present, must be an array: a typo'd
        // object used to silently become zero routes.
        let route_rows = match doc.get("routes") {
            None => Vec::new(),
            Some(v) => v
                .as_array()
                .cloned()
                .ok_or_else(|| "replay routes must be an array".to_string())?,
        };
        let mut routes = Vec::new();
        for (idx, r) in route_rows.iter().enumerate() {
            // S21-05: match must be an explicit string; a missing
            // or non-string match used to become "" and silently
            // match every URL (first route wins). An explicit ""
            // remains the deliberate wildcard.
            let m = r
                .get("match")
                .and_then(|v| v.as_str())
                .ok_or_else(|| format!("replay route {idx}: match must be a string"))?
                .to_string();
            // S21-06: status, when present, must be a valid HTTP
            // status integer; 65736 used to wrap to 200 and
            // "500"/-1 silently became 200.
            let status = match r.get("status") {
                None => 200,
                Some(v) => v
                    .as_u64()
                    .filter(|n| (100..=599).contains(n))
                    .ok_or_else(|| {
                        format!("replay route {idx}: status must be an integer in 100..=599")
                    })? as u16,
            };
            let body = if let Some(b) = r.get("body") {
                match b {
                    serde_json::Value::String(s) => s.clone().into_bytes(),
                    other => serde_json::to_vec(other).unwrap_or_default(),
                }
            } else if r.get("body_file").is_some() {
                let f = r
                    .get("body_file")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| format!("replay route {idx}: body_file must be a string"))?;
                // H3: replay fixtures must stay under base; reject
                // absolute paths and .. components.
                let rel = std::path::Path::new(f);
                if rel.is_absolute()
                    || rel
                        .components()
                        .any(|c| matches!(c, std::path::Component::ParentDir))
                {
                    return Err(format!("replay route {idx}: body_file escapes fixture dir"));
                }
                // Symlink escape: canonical target must stay
                // under the canonical fixture dir.
                let canon_base = base.canonicalize().map_err(|e| e.to_string())?;
                let canon = base.join(rel).canonicalize().map_err(|e| e.to_string())?;
                if !canon.starts_with(&canon_base) {
                    return Err(format!("replay route {idx}: body_file escapes fixture dir"));
                }
                std::fs::read(canon).map_err(|e| e.to_string())?
            } else {
                Vec::new()
            };
            // Wrong-typed optional fields fail closed instead of
            // silently dropping (complete:"yes" used to mean true).
            let opt_str = |key: &str| -> Result<Option<String>, String> {
                match r.get(key) {
                    None => Ok(None),
                    Some(v) => v
                        .as_str()
                        .map(|s| Some(s.to_string()))
                        .ok_or_else(|| format!("replay route {idx}: {key} must be a string")),
                }
            };
            let headers = match r.get("headers") {
                None => Vec::new(),
                Some(v) => {
                    let o = v
                        .as_object()
                        .ok_or_else(|| format!("replay route {idx}: headers must be an object"))?;
                    let mut out = Vec::new();
                    for (k, val) in o {
                        out.push((
                            k.clone(),
                            val.as_str()
                                .ok_or_else(|| {
                                    format!("replay route {idx}: header {k} must be a string")
                                })?
                                .to_string(),
                        ));
                    }
                    out
                }
            };
            let complete = match r.get("complete") {
                None => true,
                Some(v) => v
                    .as_bool()
                    .ok_or_else(|| format!("replay route {idx}: complete must be a boolean"))?,
            };
            routes.push((
                m,
                status,
                body,
                opt_str("final_url")?,
                opt_str("error")?,
                complete,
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
        self.seen
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(req.url.clone());
        for (m, status, body, final_url, error, complete, headers) in &self.routes {
            if req.url.contains(m.as_str()) {
                if let Some(e) = error {
                    return Err(e.clone());
                }
                // S21-02: apply the same cap/sample semantics as
                // the real transport instead of returning the
                // whole fixture body marked complete.
                let cap = req.cap_bytes;
                let over = body.len() > cap;
                let mut out = body.clone();
                out.truncate(cap);
                let complete = *complete && (!over || req.sample_cap);
                return Ok(HttpResponse {
                    status: *status,
                    final_url: final_url.clone().unwrap_or_else(|| req.url.clone()),
                    headers: headers.clone(),
                    body: out.into(),
                    complete,
                    cache_gen: 0,
                });
            }
        }
        Err(format!("replay: no route for {}", req.url))
    }
    fn download_count(&self, req: &HttpRequest) -> (u64, bool) {
        // S21-02: mirror ReqwestTransport — counting is a sample
        // cap, so reaching the cap is a usable stream, not
        // truncation (the trait default would report !complete).
        if req.cap_bytes == 0 {
            return (0, false);
        }
        let mut r = req.clone();
        r.sample_cap = true;
        match self.get(&r) {
            // DS2: mirror real transport — non-2xx counts 0.
            Ok(resp) if !(200..300).contains(&resp.status) => (0, false),
            Ok(resp) => (
                resp.body.len() as u64,
                resp.complete && !resp.body.is_empty(),
            ),
            Err(_) => (0, false),
        }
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
            // S21-01: an explicitly configured replay fixture that
            // fails to load must never fall back to the real
            // network — offline tests would silently go online.
            Err(e) => {
                eprintln!("[Error] replay fixture: {e}");
                std::process::exit(2);
            }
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
        assert!(
            env_proxy_url_with(&url("https://other.test/"), &np)
                .unwrap()
                .is_some()
        );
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
        let (b, _, c, _) = read_capped(&mut r, 5, false, false, None, dl);
        assert_eq!(b, b"12345");
        assert!(c, "exact-fit body must be complete");
        // One byte over: probe sees it -> truncated.
        let mut r = std::io::Cursor::new(b"123456".to_vec());
        let (b, _, c, _) = read_capped(&mut r, 5, false, false, None, dl);
        assert_eq!(b, b"12345");
        assert!(!c, "over-cap body must be incomplete");
        // Sample cap: reaching it is complete, no probe consumed.
        let mut r = std::io::Cursor::new(b"123456".to_vec());
        let (b, _, c, _) = read_capped(&mut r, 5, true, false, None, dl);
        assert_eq!(b.len(), 5);
        assert!(c);
        assert_eq!(r.position(), 5, "sample cap must not probe");
        // Under cap EOF: complete.
        let mut r = std::io::Cursor::new(b"12".to_vec());
        let (_, _, c, _) = read_capped(&mut r, 5, false, false, None, dl);
        assert!(c);
    }
    #[test]
    fn neon10_read_capped_budget_reserve_aligned() {
        // F-27: reserve == read chunk (16KiB); a 20KiB budget
        // must not be drained by a 32KiB reservation for a
        // 16KiB read (other streams starved).
        let dl = Instant::now() + Duration::from_secs(5);
        let budget = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(20 * 1024));
        // S22-01: observe the budget DURING the first read. A
        // 32KiB over-reservation (capped at the 20KiB available)
        // would show 0 here and starve concurrent streams, yet
        // still satisfy the old final counted/budget assertions.
        struct Probe {
            inner: std::io::Cursor<Vec<u8>>,
            budget: std::sync::Arc<std::sync::atomic::AtomicU64>,
            seen_first: std::rc::Rc<std::cell::Cell<Option<u64>>>,
        }
        impl Read for Probe {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                if self.seen_first.get().is_none() {
                    self.seen_first
                        .set(Some(self.budget.load(std::sync::atomic::Ordering::SeqCst)));
                }
                self.inner.read(buf)
            }
        }
        let seen_first = std::rc::Rc::new(std::cell::Cell::new(None));
        let mut r = Probe {
            inner: std::io::Cursor::new(vec![b'x'; 64 * 1024]),
            budget: budget.clone(),
            seen_first: seen_first.clone(),
        };
        let (_, counted, _, _) = read_capped(&mut r, 1 << 20, false, true, Some(&budget), dl);
        assert_eq!(
            seen_first.get(),
            Some(4 * 1024),
            "first read must reserve only 16KiB, leaving 4KiB for other streams"
        );
        assert_eq!(counted, 20 * 1024);
        assert_eq!(budget.load(std::sync::atomic::Ordering::SeqCst), 0);
    }
    #[test]
    fn legb_read_capped_eintr_refunds_budget() {
        // B-3: EINTR retries must refund the round's reservation;
        // leaking it drained the shared budget to zero.
        struct Flaky {
            eintr_left: usize,
            data: std::io::Cursor<Vec<u8>>,
        }
        impl std::io::Read for Flaky {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                if self.eintr_left > 0 {
                    self.eintr_left -= 1;
                    return Err(std::io::Error::from(std::io::ErrorKind::Interrupted));
                }
                self.data.read(buf)
            }
        }
        let dl = Instant::now() + Duration::from_secs(5);
        let budget = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(100));
        let mut r = Flaky {
            eintr_left: 3,
            data: std::io::Cursor::new(b"12345".to_vec()),
        };
        let (_, counted, complete, _) =
            read_capped(&mut r, 1 << 20, false, true, Some(&budget), dl);
        assert_eq!(counted, 5);
        assert!(complete);
        assert_eq!(
            budget.load(std::sync::atomic::Ordering::SeqCst),
            95,
            "only consumed bytes stay reserved"
        );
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
        assert!(validate_hop(&url("http://127.0.0.1/"), false).is_err());
        assert!(validate_hop(&url("http://8.8.8.8/"), false).is_ok());
        assert!(validate_hop(&url("ftp://8.8.8.8/"), false).is_err());
        // A fake-IP *literal* in a URL stays refused: TUN mappings
        // are allocated per hostname, a literal is attack-shaped
        // (Python redirect guard refuses it too).
        assert!(validate_hop(&url("http://198.18.0.5/"), false).is_err());
    }
    #[test]
    fn ds2_proxy_redirect_guard() {
        let prev = origin(&url("https://provider.example/"));
        let priv_res = |_: &str| Ok(vec!["127.0.0.1:80".parse().unwrap()]);
        let pub_res = |_: &str| Ok(vec!["8.8.8.8:80".parse().unwrap()]);
        let fail_res = |_: &str| Err("nxdomain".to_string());
        // Cross-origin via proxy resolving private: refused.
        assert!(
            proxy_redirect_guard(
                &url("http://localtest.example/"),
                Some(&prev),
                true,
                &priv_res
            )
            .is_err()
        );
        // Cross-origin via proxy resolving public: allowed.
        assert!(
            proxy_redirect_guard(&url("https://cdn.example/"), Some(&prev), true, &pub_res).is_ok()
        );
        // Resolution failure fails closed on this hop.
        assert!(
            proxy_redirect_guard(&url("https://cdn.example/"), Some(&prev), true, &fail_res)
                .is_err()
        );
        // Same-origin / direct / first hop: existing validation.
        assert!(
            proxy_redirect_guard(
                &url("https://provider.example/x"),
                Some(&prev),
                true,
                &priv_res
            )
            .is_ok()
        );
        assert!(
            proxy_redirect_guard(
                &url("http://localtest.example/"),
                Some(&prev),
                false,
                &priv_res
            )
            .is_ok()
        );
        assert!(
            proxy_redirect_guard(&url("http://localtest.example/"), None, true, &priv_res).is_ok()
        );
    }

    #[test]
    fn audit3_fake_ip_pure_answer_allowed_mixed_poison_refused() {
        let sa = |s: &str| s.parse::<SocketAddr>().unwrap();
        // TUN fake-IP (Clash/Surge/mihomo): the system resolver
        // answers every hostname from 198.18.0.0/15 and the TUN
        // core maps the connection back to the domain. A pure
        // fake-IP answer must be connectable or the whole tool is
        // dead in its target environment (Python connects).
        let out = validate_addrs(vec![sa("198.18.52.204:443")], Family::Any)
            .expect("pure fake-IP answer must be allowed");
        assert_eq!(out, vec![sa("198.18.52.204:443")]);
        // mihomo fake-ip6 default range, same pure-answer rule.
        assert!(validate_addrs(vec![sa("[fdfe:dcba:9876::1]:443")], Family::Any).is_ok());
        // Mixed answers are poisoning, never a TUN mapping: any
        // non-fake non-public address, or fake+public together,
        // refuses the whole name (SSRF guard does not regress).
        assert!(
            validate_addrs(vec![sa("198.18.0.5:443"), sa("127.0.0.1:443")], Family::Any).is_err()
        );
        // Fake v4 + real public v6 is a real dual-stack TUN shape
        // (fake-ip6 off): every address is individually an
        // acceptable destination class, so it connects.
        assert!(
            validate_addrs(
                vec![sa("198.18.0.5:443"), sa("[2606:4700:4700::1111]:443")],
                Family::Any
            )
            .is_ok()
        );
        assert!(validate_addrs(vec![sa("10.0.0.5:443")], Family::Any).is_err());
        assert!(validate_addrs(vec![sa("[fd00::1]:443")], Family::Any).is_err());
        // Family filter still applies after the fake-IP allowance.
        assert!(validate_addrs(vec![sa("198.18.0.5:443")], Family::V6).is_err());
        assert!(validate_addrs(vec![sa("[fdfe:dcba:9876::1]:443")], Family::V4).is_err());
    }

    // ---- Neon4 A4/A8 end-to-end loopback fixtures ----
    /// S22-03: dropping the guard stops and joins the server
    /// thread, so unconsumed responses (redirect overflow test)
    /// cannot leak a blocked accept thread/socket to process exit.
    struct ServeGuard {
        stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
        handle: Option<std::thread::JoinHandle<()>>,
    }
    impl Drop for ServeGuard {
        fn drop(&mut self) {
            self.stop.store(true, std::sync::atomic::Ordering::SeqCst);
            if let Some(h) = self.handle.take() {
                let _ = h.join();
            }
        }
    }
    fn serve_once(resp: Vec<u8>) -> (u16, std::sync::mpsc::Receiver<String>, ServeGuard) {
        serve_seq(vec![resp])
    }
    fn serve_seq(resps: Vec<Vec<u8>>) -> (u16, std::sync::mpsc::Receiver<String>, ServeGuard) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        listener.set_nonblocking(true).unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let stop_thread = stop.clone();
        let handle = std::thread::spawn(move || {
            let deadline = Instant::now() + Duration::from_secs(30);
            for resp in resps {
                // Cancellable accept: poll so ServeGuard::drop (or
                // the safety deadline) reclaims the thread.
                let mut sock = loop {
                    if stop_thread.load(std::sync::atomic::Ordering::SeqCst)
                        || Instant::now() >= deadline
                    {
                        return;
                    }
                    match listener.accept() {
                        Ok((sock, _)) => break sock,
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                            std::thread::sleep(Duration::from_millis(5));
                        }
                        Err(_) => return,
                    }
                };
                use std::io::{Read as _, Write as _};
                let mut head = Vec::new();
                let mut buf = [0u8; 4096];
                sock.set_read_timeout(Some(Duration::from_secs(5))).ok();
                while !head.windows(4).any(|w| w == b"\r\n\r\n") {
                    match sock.read(&mut buf) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => head.extend_from_slice(&buf[..n]),
                    }
                }
                let _ = tx.send(String::from_utf8_lossy(&head).into_owned());
                // S22-02: split after the FIRST BODY byte (headers
                // + 1 byte, sleep, rest) so a 2-byte zlib header
                // really is fragmented across writes; splitting at
                // resp[..1] only split the HTTP status line.
                let split = resp
                    .windows(4)
                    .position(|w| w == b"\r\n\r\n")
                    .map(|i| (i + 5).min(resp.len()))
                    .unwrap_or_else(|| 1.min(resp.len()));
                if split > 0 {
                    let _ = sock.write_all(&resp[..split]);
                    let _ = sock.flush();
                    std::thread::sleep(Duration::from_millis(30));
                    let _ = sock.write_all(&resp[split..]);
                }
                let _ = sock.flush();
                let _ = sock.shutdown(std::net::Shutdown::Both);
            }
        });
        (
            port,
            rx,
            ServeGuard {
                stop,
                handle: Some(handle),
            },
        )
    }
    fn loopback_transport() -> ReqwestTransport {
        let mut tr = ReqwestTransport::new();
        tr.allow_loopback_for_test = true;
        tr
    }
    fn loopback_req(port: u16, path: &str) -> HttpRequest {
        let mut req = HttpRequest::get(format!("http://127.0.0.1:{port}{path}"));
        req.env_proxy_allowed = false;
        req.attempts = 1;
        req.timeout = Duration::from_secs(5);
        req
    }
    fn http_resp(status: &str, headers: &[(&str, &str)], body: &[u8]) -> Vec<u8> {
        let mut out = format!("HTTP/1.1 {status}\r\nConnection: close\r\n").into_bytes();
        for (k, v) in headers {
            out.extend(format!("{k}: {v}\r\n").as_bytes());
        }
        out.extend(b"\r\n");
        out.extend(body);
        out
    }
    #[test]
    fn neon4_e2e_truncated_chunked_identity_encoding_reject() {
        use std::io::Write as _;
        // Truncated Content-Length: declared 10, sent 3, close.
        let (port, _, _srv) = serve_once(http_resp("200 OK", &[("Content-Length", "10")], b"abc"));
        let o = loopback_transport()
            .fetch(&loopback_req(port, "/"), Sink::Collect)
            .unwrap();
        assert!(!o.complete, "truncated CL must be incomplete");
        // Chunked complete.
        let (port, _, _srv) = serve_once(http_resp(
            "200 OK",
            &[("Transfer-Encoding", "chunked")],
            b"5\r\nhello\r\n0\r\n\r\n",
        ));
        let o = loopback_transport()
            .fetch(&loopback_req(port, "/"), Sink::Collect)
            .unwrap();
        assert_eq!(&*o.body, b"hello");
        assert!(o.complete);
        // identity encoding is a no-op.
        let (port, _, _srv) = serve_once(http_resp(
            "200 OK",
            &[("Content-Encoding", "identity"), ("Content-Length", "2")],
            b"ok",
        ));
        let o = loopback_transport()
            .fetch(&loopback_req(port, "/"), Sink::Collect)
            .unwrap();
        assert_eq!(&*o.body, b"ok");
        assert!(o.complete);
        // Stacked / unknown Content-Encoding: body cleared, incomplete.
        for ce in ["gzip, gzip", "br", "gzip, identity, deflate"] {
            let (port, _, _srv) = serve_once(http_resp(
                "200 OK",
                &[("Content-Encoding", ce), ("Content-Length", "2")],
                b"ok",
            ));
            let o = loopback_transport()
                .fetch(&loopback_req(port, "/"), Sink::Collect)
                .unwrap();
            assert!(o.body.is_empty() && !o.complete, "{ce} must be rejected");
        }
        // gzip multi-member end to end.
        let gz = |data: &[u8]| {
            let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
            e.write_all(data).unwrap();
            e.finish().unwrap()
        };
        let mut multi = gz(b"hello ");
        multi.extend(gz(b"world"));
        let cl = multi.len().to_string();
        let (port, _, _srv) = serve_once(http_resp(
            "200 OK",
            &[("Content-Encoding", "gzip"), ("Content-Length", &cl)],
            &multi,
        ));
        let o = loopback_transport()
            .fetch(&loopback_req(port, "/"), Sink::Collect)
            .unwrap();
        assert_eq!(&*o.body, b"hello world");
        assert!(o.complete);
        // Count sink: non-2xx never counted.
        let (port, _, _srv) = serve_once(http_resp(
            "404 Not Found",
            &[("Content-Length", "5")],
            b"hello",
        ));
        assert_eq!(
            loopback_transport().download_count(&loopback_req(port, "/")),
            (0, false)
        );
        let (port, _, _srv) = serve_once(http_resp("200 OK", &[("Content-Length", "5")], b"hello"));
        assert_eq!(
            loopback_transport().download_count(&loopback_req(port, "/")),
            (5, true)
        );
    }
    #[test]
    fn neon4_e2e_deflate_fragmented_and_hard_cap_wire_shortfall() {
        use std::io::Write as _;
        // zlib deflate delivered with the 2-byte header split across writes
        // (serve_seq sends headers + first body byte, sleeps, then rest).
        let zlib = {
            let mut e = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::fast());
            e.write_all(b"zlib-body").unwrap();
            e.finish().unwrap()
        };
        let cl = zlib.len().to_string();
        let (port, _, _srv) = serve_once(http_resp(
            "200 OK",
            &[("Content-Encoding", "deflate"), ("Content-Length", &cl)],
            &zlib,
        ));
        let o = loopback_transport()
            .fetch(&loopback_req(port, "/"), Sink::Collect)
            .unwrap();
        assert_eq!(&*o.body, b"zlib-body");
        assert!(o.complete);
        // Unit: reader that yields 1 byte at a time (sniff must loop).
        struct Drip(std::io::Cursor<Vec<u8>>);
        impl Read for Drip {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                let n = buf.len().min(1);
                self.0.read(&mut buf[..n])
            }
        }
        let mut r = deflate_reader(Drip(std::io::Cursor::new(zlib.clone())));
        let mut out = String::new();
        r.read_to_string(&mut out).unwrap();
        assert_eq!(out, "zlib-body");
        // Hard cap exactly reached but wire shorter than CL: incomplete.
        // Sample cap same wire: complete sample.
        let gz = {
            let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
            e.write_all(b"12345").unwrap();
            e.finish().unwrap()
        };
        for (sample, want_complete) in [(false, false), (true, true)] {
            let cl = (gz.len() + 100).to_string();
            let (port, _, _srv) = serve_once(http_resp(
                "200 OK",
                &[("Content-Encoding", "gzip"), ("Content-Length", &cl)],
                &gz,
            ));
            let mut req = loopback_req(port, "/");
            req.cap_bytes = 5;
            req.sample_cap = sample;
            let o = loopback_transport().fetch(&req, Sink::Collect).unwrap();
            assert_eq!(&*o.body, b"12345");
            assert_eq!(o.complete, want_complete, "sample={sample}");
        }
    }
    #[test]
    fn neon4_e2e_cross_origin_redirect_strips_auth_cookie() {
        let (port_b, rx_b, _srv_b) =
            serve_once(http_resp("200 OK", &[("Content-Length", "2")], b"ok"));
        let loc = format!("http://127.0.0.1:{port_b}/landing");
        let (port_a, _rx_a, _srv_a) = serve_once(http_resp(
            "302 Found",
            &[("Location", &loc), ("Content-Length", "0")],
            b"",
        ));
        let mut req = loopback_req(port_a, "/start");
        req.headers
            .push(("Authorization".into(), "Bearer secret".into()));
        req.headers.push(("Cookie".into(), "sid=1".into()));
        req.headers.push(("X-Keep".into(), "yes".into()));
        let o = loopback_transport().fetch(&req, Sink::Collect).unwrap();
        assert_eq!(&*o.body, b"ok");
        let head_b = rx_b
            .recv_timeout(Duration::from_secs(5))
            .unwrap()
            .to_ascii_lowercase();
        assert!(
            !head_b.contains("authorization"),
            "auth leaked cross-origin: {head_b}"
        );
        assert!(
            !head_b.contains("cookie"),
            "cookie leaked cross-origin: {head_b}"
        );
        assert!(
            head_b.contains("x-keep"),
            "non-sensitive header dropped: {head_b}"
        );
    }
    #[test]
    fn neon4_env_proxy_priority_schemeless_no_proxy_ipv6() {
        // Python urllib + curl measured: lowercase wins; empty lowercase
        // suppresses uppercase (falls through to all_proxy); uppercase
        // HTTP_PROXY ignored for http (curl CGI rule, security), honored
        // for https; schemeless host:port is an http proxy.
        let both = |k: &str| match k {
            "http_proxy" => Some("127.0.0.1:18082".into()),
            "HTTP_PROXY" => Some("http://127.0.0.1:18081".into()),
            _ => None,
        };
        assert_eq!(
            env_proxy_url_with(&url("http://example.com/"), &both)
                .unwrap()
                .as_deref(),
            Some("http://127.0.0.1:18082")
        );
        let upper_only = |k: &str| match k {
            "HTTP_PROXY" => Some("http://127.0.0.1:18081".into()),
            "HTTPS_PROXY" => Some("http://127.0.0.1:18084".into()),
            _ => None,
        };
        assert_eq!(
            env_proxy_url_with(&url("http://example.com/"), &upper_only)
                .unwrap()
                .as_deref(),
            Some("http://127.0.0.1:18081"),
            "HTTP_PROXY honored outside CGI (Python baseline)"
        );
        let cgi = |k: &str| match k {
            "REQUEST_METHOD" => Some("GET".into()),
            _ => upper_only(k),
        };
        assert_eq!(
            env_proxy_url_with(&url("http://example.com/"), &cgi).unwrap(),
            None,
            "HTTP_PROXY ignored in CGI context"
        );
        assert_eq!(
            env_proxy_url_with(&url("https://example.com/"), &upper_only)
                .unwrap()
                .as_deref(),
            Some("http://127.0.0.1:18084")
        );
        let empty_lower = |k: &str| match k {
            "https_proxy" => Some("".into()),
            "HTTPS_PROXY" => Some("http://127.0.0.1:18084".into()),
            "all_proxy" => Some("http://127.0.0.1:18085".into()),
            _ => None,
        };
        assert_eq!(
            env_proxy_url_with(&url("https://example.com/"), &empty_lower)
                .unwrap()
                .as_deref(),
            Some("http://127.0.0.1:18085")
        );
        // NO_PROXY: lowercase presence (even empty) wins, no uppercase fallback.
        let np_empty = |k: &str| match k {
            "http_proxy" => Some("http://127.0.0.1:18080".into()),
            "no_proxy" => Some("".into()),
            "NO_PROXY" => Some("example.com".into()),
            _ => None,
        };
        assert!(
            env_proxy_url_with(&url("http://example.com/"), &np_empty)
                .unwrap()
                .is_some()
        );
        // NO_PROXY IPv6 bracket / bare / bracket+port / CIDR forms bypass.
        for np in ["[::1]", "::1", "[::1]:80", "::1/128"] {
            let f = |k: &str| match k {
                "http_proxy" => Some("http://127.0.0.1:18080".into()),
                "no_proxy" => Some(np.to_string()),
                _ => None,
            };
            assert_eq!(
                env_proxy_url_with(&url("http://[::1]/"), &f).unwrap(),
                None,
                "no_proxy={np} must bypass"
            );
        }
        // Out-of-range port entry: Python/curl do not bypass (entry ignored),
        // never silently widen to all ports.
        let bad_port = |k: &str| match k {
            "http_proxy" => Some("http://127.0.0.1:18080".into()),
            "no_proxy" => Some("example.com:99999".into()),
            _ => None,
        };
        assert!(
            env_proxy_url_with(&url("http://example.com/"), &bad_port)
                .unwrap()
                .is_some()
        );
    }

    #[test]
    fn neon5_env_proxy_all_empty_suppresses_twin() {
        // all_proxy="" must suppress ALL_PROXY (same rule as scheme keys).
        let f = |k: &str| match k {
            "all_proxy" => Some("".into()),
            "ALL_PROXY" => Some("http://127.0.0.1:18081".into()),
            _ => None,
        };
        assert_eq!(
            env_proxy_url_with(&url("https://example.com/"), &f).unwrap(),
            None
        );
        assert_eq!(
            env_proxy_url_with(&url("http://example.com/"), &f).unwrap(),
            None
        );
        // scheme empty + all empty: nothing applies.
        let g = |k: &str| match k {
            "https_proxy" => Some("".into()),
            "HTTPS_PROXY" => Some("http://127.0.0.1:18082".into()),
            "all_proxy" => Some("".into()),
            "ALL_PROXY" => Some("http://127.0.0.1:18081".into()),
            _ => None,
        };
        assert_eq!(
            env_proxy_url_with(&url("https://example.com/"), &g).unwrap(),
            None
        );
    }
    #[test]
    fn neon5_no_proxy_hit_skips_proxy_validation() {
        // NO_PROXY hit: direct, even if the proxy value is socks5
        // (refused scheme) or outright invalid — it never applies.
        for bad in ["socks5://127.0.0.1:1080", "::::", "ftp://127.0.0.1:9"] {
            let f = |k: &str| match k {
                "https_proxy" => Some(bad.to_string()),
                "no_proxy" => Some("example.com".into()),
                _ => None,
            };
            assert_eq!(
                env_proxy_url_with(&url("https://example.com/"), &f).unwrap(),
                None,
                "{bad} with NO_PROXY hit must go direct, not error"
            );
            // Without the hit the same value still errors.
            let g = |k: &str| match k {
                "https_proxy" => Some(bad.to_string()),
                _ => None,
            };
            assert!(env_proxy_url_with(&url("https://example.com/"), &g).is_err());
        }
    }
    #[test]
    fn neon5_no_proxy_ipv6_noncanonical() {
        for np in [
            "2001:0db8::1",
            "[2001:0db8:0000:0000:0000:0000:0000:0001]",
            "[2001:0db8::1]:80",
            "2001:db8:0:0:0:0:0:1",
        ] {
            let f = |k: &str| match k {
                "http_proxy" => Some("http://127.0.0.1:18080".into()),
                "no_proxy" => Some(np.to_string()),
                _ => None,
            };
            assert_eq!(
                env_proxy_url_with(&url("http://[2001:db8::1]/"), &f).unwrap(),
                None,
                "no_proxy={np} must bypass canonical host"
            );
        }
        // Different address must not bypass.
        let f = |k: &str| match k {
            "http_proxy" => Some("http://127.0.0.1:18080".into()),
            "no_proxy" => Some("2001:0db8::2".into()),
            _ => None,
        };
        assert!(
            env_proxy_url_with(&url("http://[2001:db8::1]/"), &f)
                .unwrap()
                .is_some()
        );
    }

    #[test]
    fn neon5_a4_truncated_chunked_and_codings() {
        use std::io::Write as _;
        // Chunked missing terminal 0-chunk, and half a chunk.
        for body in [&b"5\r\nhello\r\n"[..], b"5\r\nhel", b"5\r\nhello"] {
            let (port, _, _srv) = serve_once(http_resp(
                "200 OK",
                &[("Transfer-Encoding", "chunked")],
                body,
            ));
            let o = loopback_transport()
                .fetch(&loopback_req(port, "/"), Sink::Collect)
                .unwrap();
            assert!(!o.complete, "truncated chunked {body:?} must be incomplete");
        }
        let gz = |data: &[u8]| {
            let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
            e.write_all(data).unwrap();
            e.finish().unwrap()
        };
        let zlib = |data: &[u8]| {
            let mut e = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::fast());
            e.write_all(data).unwrap();
            e.finish().unwrap()
        };
        let raw_def = |data: &[u8]| {
            let mut e = flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::fast());
            e.write_all(data).unwrap();
            e.finish().unwrap()
        };
        // Raw RFC1951 deflate end to end.
        let wire = raw_def(b"raw-body");
        let cl = wire.len().to_string();
        let (port, _, _srv) = serve_once(http_resp(
            "200 OK",
            &[("Content-Encoding", "deflate"), ("Content-Length", &cl)],
            &wire,
        ));
        let o = loopback_transport()
            .fetch(&loopback_req(port, "/"), Sink::Collect)
            .unwrap();
        assert_eq!(&*o.body, b"raw-body");
        assert!(o.complete);
        // Truncated / corrupt gzip and deflate: incomplete, never
        // silently complete with partial text.
        let mut corrupt_gz = gz(b"hello world hello world");
        let mid = corrupt_gz.len() / 2;
        corrupt_gz[mid] ^= 0xFF;
        let mut corrupt_z = zlib(b"hello world hello world");
        let mid = corrupt_z.len() / 2;
        corrupt_z[mid] ^= 0xFF;
        let full_gz = gz(b"hello world");
        let full_z = zlib(b"hello world");
        let cases: Vec<(&str, Vec<u8>)> = vec![
            ("gzip", full_gz[..full_gz.len() - 8].to_vec()),
            ("gzip", corrupt_gz),
            ("deflate", full_z[..full_z.len() - 4].to_vec()),
            ("deflate", corrupt_z),
            ("deflate", raw_def(b"hello world")[..3].to_vec()),
        ];
        for (ce, wire) in cases {
            let cl = wire.len().to_string();
            let (port, _, _srv) = serve_once(http_resp(
                "200 OK",
                &[("Content-Encoding", ce), ("Content-Length", &cl)],
                &wire,
            ));
            let o = loopback_transport()
                .fetch(&loopback_req(port, "/"), Sink::Collect)
                .unwrap();
            assert!(!o.complete, "{ce} truncated/corrupt must be incomplete");
        }
    }
    #[test]
    fn neon5_a4_deflate_reader_eintr_and_first_error() {
        use std::io::Write as _;
        let zlib = {
            let mut e = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::fast());
            e.write_all(b"zlib-body").unwrap();
            e.finish().unwrap()
        };
        // EINTR on the sniff reads must retry, not mis-sniff as raw.
        struct Eintr {
            inner: std::io::Cursor<Vec<u8>>,
            left: usize,
        }
        impl Read for Eintr {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                if self.left > 0 {
                    self.left -= 1;
                    return Err(std::io::Error::from(std::io::ErrorKind::Interrupted));
                }
                self.inner.read(buf)
            }
        }
        let mut r = deflate_reader(Eintr {
            inner: std::io::Cursor::new(zlib.clone()),
            left: 3,
        });
        let mut out = String::new();
        r.read_to_string(&mut out).unwrap();
        assert_eq!(out, "zlib-body");
        // A hard error on the first sniff byte must surface, not be
        // swallowed into a clean empty body.
        struct FailOnce(bool);
        impl Read for FailOnce {
            fn read(&mut self, _buf: &mut [u8]) -> std::io::Result<usize> {
                if self.0 {
                    self.0 = false;
                    Err(std::io::Error::from(std::io::ErrorKind::ConnectionReset))
                } else {
                    Ok(0)
                }
            }
        }
        let mut r = deflate_reader(FailOnce(true));
        let mut out = Vec::new();
        assert!(
            r.read_to_end(&mut out).is_err(),
            "first-byte error must not be swallowed"
        );
    }
    #[test]
    fn neon5_a4_redirect_ssrf_same_origin_hops() {
        // Second hop to a private literal: refused before connect.
        let (port, _, _srv) = serve_once(http_resp(
            "302 Found",
            &[
                ("Location", "http://10.0.0.1/admin"),
                ("Content-Length", "0"),
            ],
            b"",
        ));
        let e = loopback_transport()
            .fetch(&loopback_req(port, "/"), Sink::Collect)
            .err()
            .expect("must error");
        assert!(e.contains("non-public"), "{e}");
        // Second hop to ftp: refused (cross-scheme gate fires first).
        let (port, _, _srv) = serve_once(http_resp(
            "302 Found",
            &[("Location", "ftp://127.0.0.1/x"), ("Content-Length", "0")],
            b"",
        ));
        assert!(
            loopback_transport()
                .fetch(&loopback_req(port, "/"), Sink::Collect)
                .is_err()
        );
        // Cross-scheme (incl. https->http downgrade direction) is
        // refused outright, stronger than strip-auth-and-follow.
        let (port, _, _srv) = serve_once(http_resp(
            "302 Found",
            &[("Location", "https://127.0.0.1/x"), ("Content-Length", "0")],
            b"",
        ));
        let e = loopback_transport()
            .fetch(&loopback_req(port, "/"), Sink::Collect)
            .err()
            .expect("must error");
        assert!(e.contains("cross-scheme"), "{e}");
        // Same-origin redirect retains Authorization/Cookie.
        let (port, rx, _srv) = serve_seq(vec![
            http_resp(
                "302 Found",
                &[("Location", "/landing"), ("Content-Length", "0")],
                b"",
            ),
            http_resp("200 OK", &[("Content-Length", "2")], b"ok"),
        ]);
        let mut req = loopback_req(port, "/start");
        req.headers
            .push(("Authorization".into(), "Bearer <redacted>".into()));
        req.headers.push(("Cookie".into(), "sid=1".into()));
        let o = loopback_transport().fetch(&req, Sink::Collect).unwrap();
        assert_eq!(&*o.body, b"ok");
        let _first = rx.recv_timeout(Duration::from_secs(5)).unwrap();
        let second = rx
            .recv_timeout(Duration::from_secs(5))
            .unwrap()
            .to_ascii_lowercase();
        assert!(
            second.contains("authorization"),
            "same-origin auth dropped: {second}"
        );
        assert!(
            second.contains("cookie"),
            "same-origin cookie dropped: {second}"
        );
        // More than 5 hops: refused.
        let redir = http_resp(
            "302 Found",
            &[("Location", "/next"), ("Content-Length", "0")],
            b"",
        );
        let (port, _rx, _srv) = serve_seq(vec![redir; 8]);
        let e = loopback_transport()
            .fetch(&loopback_req(port, "/start"), Sink::Collect)
            .err()
            .expect("must error");
        assert!(e.contains("too many redirects"), "{e}");
    }
    #[test]
    fn neon5_a4_download_count_shared_budget() {
        use std::sync::atomic::{AtomicU64, Ordering};
        let budget = std::sync::Arc::new(AtomicU64::new(3));
        let (port, _, _srv) = serve_once(http_resp(
            "200 OK",
            &[("Content-Length", "10")],
            b"0123456789",
        ));
        let (n, ok) = loopback_transport().download_count_shared(&loopback_req(port, "/"), &budget);
        assert!(ok);
        assert_eq!(n, 3, "shared budget caps counted bytes");
        assert_eq!(budget.load(Ordering::SeqCst), 0);
        // Exhausted budget: second stream counts nothing more.
        let (port, _, _srv) = serve_once(http_resp(
            "200 OK",
            &[("Content-Length", "10")],
            b"0123456789",
        ));
        let (n, ok) = loopback_transport().download_count_shared(&loopback_req(port, "/"), &budget);
        // self-audit2 M4: exhausted budget is not a successful stream.
        assert!(!ok);
        assert_eq!(n, 0);
    }

    #[test]
    fn self_audit_redirect_strips_proxy_authorization() {
        let (port2, rx2, _srv2) =
            serve_once(http_resp("200 OK", &[("Content-Length", "2")], b"ok"));
        let loc = format!("http://127.0.0.1:{port2}/next");
        let (port, _rx, _srv) = serve_once(http_resp(
            "302 Found",
            &[("Location", &loc), ("Content-Length", "0")],
            b"",
        ));
        let mut req = loopback_req(port, "/start");
        req.headers
            .push(("Proxy-Authorization".into(), "Basic secret".into()));
        req.headers
            .push(("Authorization".into(), "Bearer secret".into()));
        req.headers.push(("Cookie".into(), "a=b".into()));
        let o = loopback_transport().fetch(&req, Sink::Collect).unwrap();
        assert_eq!(o.status, 200);
        let _first = rx2.recv_timeout(Duration::from_secs(5)).unwrap();
        // rx2 only receives the target request head
        let head = _first.to_ascii_lowercase();
        assert!(
            !head.contains("proxy-authorization"),
            "proxy-auth leaked cross-origin: {head}"
        );
        assert!(!head.contains("authorization"), "auth leaked: {head}");
        assert!(!head.contains("cookie"), "cookie leaked: {head}");
    }

    #[test]
    fn self_audit2_wire_bytes_and_redirect_residue() {
        use std::io::Write as _;
        // H3: gzip body counted at wire size, not decompressed size.
        let raw = vec![0u8; 1_000_000];
        let gz = {
            let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
            e.write_all(&raw).unwrap();
            e.finish().unwrap()
        };
        let wire = gz.len() as u64;
        assert!(wire < 10_000, "fixture must compress: {wire}");
        let cl = gz.len().to_string();
        let (port, rx, _srv) = serve_once(http_resp(
            "200 OK",
            &[("Content-Encoding", "gzip"), ("Content-Length", &cl)],
            &gz,
        ));
        let (n, ok) = loopback_transport().download_count(&loopback_req(port, "/"));
        assert!(ok);
        assert_eq!(n, wire, "counted must be wire bytes");
        // Count sink asks identity.
        let head = rx
            .recv_timeout(Duration::from_secs(5))
            .unwrap()
            .to_ascii_lowercase();
        assert!(head.contains("accept-encoding: identity"), "{head}");
        // M4: unknown Content-Encoding is not ok.
        let (port, _, _srv) = serve_once(http_resp(
            "200 OK",
            &[("Content-Encoding", "br"), ("Content-Length", "2")],
            b"ok",
        ));
        assert_eq!(
            loopback_transport().download_count(&loopback_req(port, "/")),
            (0, false)
        );
        // M4: budget 0 does not connect.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        listener.set_nonblocking(true).unwrap();
        let budget = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
        assert_eq!(
            loopback_transport().download_count_shared(&loopback_req(port, "/"), &budget),
            (0, false)
        );
        std::thread::sleep(Duration::from_millis(50));
        assert!(listener.accept().is_err(), "budget-0 must not connect");
        // H2: 302 without Location is an error, body never returned.
        let (port, _, _srv) = serve_once(http_resp(
            "302 Found",
            &[("Content-Length", "15")],
            br#"{"ip":"8.8.8.8"}"#,
        ));
        assert!(
            loopback_transport()
                .fetch(&loopback_req(port, "/"), Sink::Collect)
                .is_err(),
            "302 without Location must error"
        );
    }
    #[test]
    fn astra_s21_hard_cap_probe_eintr() {
        // S21-04: EINTR at the exact-cap probe must retry, not
        // report truncation; EINTR then an extra byte still does.
        struct ProbeFlaky {
            data: std::io::Cursor<Vec<u8>>,
            eintr_at_eof: usize,
        }
        impl Read for ProbeFlaky {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                if self.data.position() as usize >= self.data.get_ref().len()
                    && self.eintr_at_eof > 0
                {
                    self.eintr_at_eof -= 1;
                    return Err(std::io::Error::from(std::io::ErrorKind::Interrupted));
                }
                self.data.read(buf)
            }
        }
        let dl = Instant::now() + Duration::from_secs(5);
        let mut r = ProbeFlaky {
            data: std::io::Cursor::new(b"12345".to_vec()),
            eintr_at_eof: 3,
        };
        let (b, _, c, _) = read_capped(&mut r, 5, false, false, None, dl);
        assert_eq!(b, b"12345");
        assert!(c, "EINTR on probe must not mark truncation");
        // Extra byte after EINTR: still truncated.
        struct EintrOnce {
            data: std::io::Cursor<Vec<u8>>,
            left: usize,
        }
        impl Read for EintrOnce {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                // Fire only on the 1-byte probe read.
                if buf.len() == 1 && self.left > 0 {
                    self.left -= 1;
                    return Err(std::io::Error::from(std::io::ErrorKind::Interrupted));
                }
                self.data.read(buf)
            }
        }
        let mut r = EintrOnce {
            data: std::io::Cursor::new(b"123456".to_vec()),
            left: 2,
        };
        let (_, _, c, _) = read_capped(&mut r, 5, false, false, None, dl);
        assert!(!c, "extra byte after EINTR is still truncation");
    }
    #[test]
    fn astra_s21_deflate_tee_freed_after_produced() {
        use std::io::Write as _;
        // S21-03: once output is produced the tee copy is freed
        // and stops growing with the compressed input.
        let payload = vec![b'a'; 200_000];
        let zlib = {
            let mut e = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::fast());
            e.write_all(&payload).unwrap();
            e.finish().unwrap()
        };
        let mut fb = DeflateFallback::new(
            zlib[..2].to_vec(),
            Box::new(std::io::Cursor::new(zlib[2..].to_vec())),
            true,
        );
        // DS2: prove the tee was installed before proving release.
        assert!(fb.tee.borrow().is_some(), "tee must start installed");
        let mut buf = [0u8; 16];
        let n = fb.read(&mut buf).unwrap();
        assert!(n > 0);
        assert!(
            fb.tee.borrow().is_none(),
            "tee must be freed after first produced byte"
        );
        let mut rest = Vec::new();
        fb.read_to_end(&mut rest).unwrap();
        assert_eq!(n + rest.len(), payload.len());
        assert!(fb.tee.borrow().is_none());
    }
    #[cfg(feature = "replay")]
    fn replay_fixture(tag: &str, json: &str) -> String {
        let path =
            std::env::temp_dir().join(format!("acheck-replay-{}-{tag}.json", std::process::id()));
        std::fs::write(&path, json).unwrap();
        path.to_string_lossy().into_owned()
    }
    #[cfg(feature = "replay")]
    #[test]
    fn astra_s21_replay_route_validation() {
        // S21-05: missing / non-string match rejected with index.
        for json in [
            r#"{"routes":[{"status":200,"body":"A"}]}"#,
            r#"{"routes":[{"match":42,"body":"A"}]}"#,
            r#"{"routes":[{"match":"ok","body":"A"},{"body":"B"}]}"#,
        ] {
            let f = replay_fixture("match", json);
            let e = ReplayTransport::from_file(&f).err().expect("must reject");
            assert!(e.contains("match must be a string"), "{e}");
            let _ = std::fs::remove_file(&f);
        }
        // Explicit "" is the deliberate wildcard.
        let f = replay_fixture("wild", r#"{"routes":[{"match":"","body":"A"}]}"#);
        assert!(ReplayTransport::from_file(&f).is_ok());
        let _ = std::fs::remove_file(&f);
        // S21-06: invalid status rejected; absent defaults 200.
        for bad in ["65736", "65536", "-1", "\"500\"", "99", "600", "200.5"] {
            let json = format!(r#"{{"routes":[{{"match":"x","status":{bad},"body":"A"}}]}}"#);
            let f = replay_fixture("status", &json);
            let e = ReplayTransport::from_file(&f).err().expect("must reject");
            assert!(e.contains("status must be"), "{bad}: {e}");
            let _ = std::fs::remove_file(&f);
        }
        let f = replay_fixture("status-ok", r#"{"routes":[{"match":"x","body":"A"}]}"#);
        let (t, _) = ReplayTransport::from_file(&f).unwrap();
        assert_eq!(t.routes[0].1, 200);
        let _ = std::fs::remove_file(&f);
    }
    #[cfg(feature = "replay")]
    #[test]
    fn astra_s21_replay_cap_and_sample() {
        // S21-02: 2048-byte fixture, cap 1024.
        let body = "x".repeat(2048);
        let json = format!(
            r#"{{"routes":[{{"match":"example.com","status":200,"body":"{body}","complete":true}}]}}"#
        );
        let f = replay_fixture("cap", &json);
        let (t, _) = ReplayTransport::from_file(&f).unwrap();
        let _ = std::fs::remove_file(&f);
        let mut req = HttpRequest::get("https://example.com/".to_string());
        req.cap_bytes = 1024;
        req.sample_cap = false;
        let r = t.get(&req).unwrap();
        assert_eq!(r.body.len(), 1024);
        assert!(!r.complete, "hard cap over fixture body is truncated");
        req.sample_cap = true;
        let r = t.get(&req).unwrap();
        assert_eq!(r.body.len(), 1024);
        assert!(r.complete, "sample cap reaching cap is complete");
        // download_count is a sample: capped count, usable stream.
        req.sample_cap = false;
        assert_eq!(t.download_count(&req), (1024, true));
        // Fixture-declared incompleteness is preserved.
        let f = replay_fixture(
            "incomplete",
            r#"{"routes":[{"match":"example.com","body":"abc","complete":false}]}"#,
        );
        let (t, _) = ReplayTransport::from_file(&f).unwrap();
        let _ = std::fs::remove_file(&f);
        let r = t.get(&req).unwrap();
        assert!(!r.complete);
    }
    #[cfg(feature = "replay")]
    #[test]
    fn astra_s21_replay_load_failure_exits_nonzero() {
        // S21-01: child process with an explicit but missing
        // fixture must exit nonzero, never fall back to real.
        if std::env::var_os("ACHECK_TEST_REPLAY_EXIT_CHILD").is_some() {
            let _ = make_transport();
            panic!("make_transport returned despite bad fixture");
        }
        let out = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "transport::tests::astra_s21_replay_load_failure_exits_nonzero",
                "--nocapture",
            ])
            .env("ACHECK_TEST_REPLAY_EXIT_CHILD", "1")
            .env(
                "ACHECK_REPLAY_FILE",
                "/nonexistent/acheck-replay-fixture.json",
            )
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(2), "{out:?}");
    }

    #[test]
    fn neon_d_redact_userinfo_and_timeout_bucket() {
        // Credentials in a URL must not survive into final_url /
        // error strings.
        assert_eq!(
            redact_userinfo("https://user:secret@example.com/x?y=1"),
            "https://example.com/x?y=1"
        );
        assert_eq!(
            redact_userinfo("https://example.com/x"),
            "https://example.com/x"
        );
        // H3: inner-chain / proxy-URL userinfo is redacted too.
        let chain = "error sending request for url (https://user:secret@example.com/x): \
                     client error (Connect): proxy https://pxuser:pxsecret@proxy.example:8080 refused";
        let red = redact_error_chain(
            chain,
            "https://user:secret@example.com/x",
            Some("https://pxuser:pxsecret@proxy.example:8080"),
        );
        assert!(!red.contains("secret"), "{red}");
        assert!(red.contains("https://example.com/x"), "{red}");
        assert!(red.contains("https://proxy.example:8080"), "{red}");
    }

    #[cfg(feature = "replay")]
    #[test]
    fn neon_d_replay_fixture_type_validation() {
        let dir = std::env::temp_dir().join(format!("acheck-replay-neon-d-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let write = |name: &str, body: &str| -> String {
            let p = dir.join(name);
            std::fs::write(&p, body).unwrap();
            p.to_string_lossy().into_owned()
        };
        // routes not an array must not silently become zero routes
        let f = write("a.json", r#"{"routes": {"match": "x"}}"#);
        assert!(ReplayTransport::from_file(&f).is_err());
        // complete/final_url/error/headers wrong types fail closed
        for (name, body) in [
            ("b.json", r#"{"routes":[{"match":"x","complete":"yes"}]}"#),
            ("c.json", r#"{"routes":[{"match":"x","final_url":42}]}"#),
            ("d.json", r#"{"routes":[{"match":"x","error":42}]}"#),
            ("e.json", r#"{"routes":[{"match":"x","headers":{"A":42}}]}"#),
            ("f.json", r#"{"routes":[{"match":"x","body_file":42}]}"#),
        ] {
            let f = write(name, body);
            assert!(ReplayTransport::from_file(&f).is_err(), "{name}");
        }
        // body_file symlink escaping the fixture dir is rejected
        #[cfg(unix)]
        {
            let outside_path = std::env::temp_dir()
                .join(format!("acheck-replay-outside-{}.txt", std::process::id()));
            std::fs::write(&outside_path, "secret").unwrap();
            let outside = outside_path.to_string_lossy().into_owned();
            let link = dir.join("link.txt");
            let _ = std::fs::remove_file(&link);
            // link inside a subdir pointing at ../outside.txt
            let sub = dir.join("sub");
            let _ = std::fs::create_dir_all(&sub);
            let link2 = sub.join("link.txt");
            let _ = std::fs::remove_file(&link2);
            std::os::unix::fs::symlink(&outside_path, &link2).unwrap();
            let f = write(
                "g.json",
                r#"{"routes":[{"match":"x","body_file":"sub/link.txt"}]}"#,
            );
            assert!(ReplayTransport::from_file(&f).is_err(), "symlink escape");
            let _ = outside;
            let _ = link;
        }
        // Well-formed fixture still loads.
        let f = write(
            "ok.json",
            r#"{"routes":[{"match":"x","status":200,"body":"hi","complete":true,"headers":{"A":"b"}}]}"#,
        );
        assert!(ReplayTransport::from_file(&f).is_ok());
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod neon41710_a_tests {
    use super::*;
    #[test]
    fn m6_no_proxy_trailing_dot() {
        let url = reqwest::Url::parse("https://example.com./x").unwrap();
        for np in [
            ".example.com",
            "*.example.com",
            "example.com",
            ".example.com.",
            "*.example.com.",
        ] {
            let get = |k: &str| {
                if k == "no_proxy" {
                    Some(np.to_string())
                } else {
                    None
                }
            };
            assert!(no_proxy_bypass(&url, &get), "no_proxy={np}");
        }
        let url2 = reqwest::Url::parse("https://sub.example.com/x").unwrap();
        let get = |k: &str| {
            if k == "no_proxy" {
                Some(".example.com.".to_string())
            } else {
                None
            }
        };
        assert!(no_proxy_bypass(&url2, &get));
        // Non-matching still proxied.
        let get = |k: &str| {
            if k == "no_proxy" {
                Some(".other.example".to_string())
            } else {
                None
            }
        };
        assert!(!no_proxy_bypass(&url, &get));
    }
    #[test]
    fn m9_guard_failure_is_policy_phrased() {
        let prev = origin(&reqwest::Url::parse("https://provider.example/").unwrap());
        let fail = |_: &str| Err("nxdomain".to_string());
        let e = proxy_redirect_guard(
            &reqwest::Url::parse("https://cdn.example/").unwrap(),
            Some(&prev),
            true,
            &fail,
        )
        .unwrap_err();
        assert!(
            e.contains("refusing cross-origin redirect via proxy"),
            "{e}"
        );
        assert!(
            acheck_leg_network::streaming::is_redirect_policy_error(&e),
            "{e}"
        );
    }
}

#[cfg(test)]
mod neon_final_tests {
    use super::*;
    #[test]
    fn no_proxy_bracket_ipv4_does_not_bypass() {
        let url = reqwest::Url::parse("http://1.2.3.4/x").unwrap();
        let get = |k: &str| {
            if k == "no_proxy" {
                Some("[1.2.3.4]".to_string())
            } else {
                None
            }
        };
        assert!(!no_proxy_bypass(&url, &get));
        // Bracketed IPv6 still bypasses its own address.
        let url6 = reqwest::Url::parse("http://[::1]/x").unwrap();
        let get6 = |k: &str| {
            if k == "no_proxy" {
                Some("[::1]".to_string())
            } else {
                None
            }
        };
        assert!(no_proxy_bypass(&url6, &get6));
    }
}

#[cfg(test)]
mod perf_resolver_tests {
    use super::*;
    use std::future::Future;
    use std::pin::Pin;
    use std::task::{Context, Poll};

    fn poll_once(fut: &mut ResolveFuture) -> Poll<Result<Vec<SocketAddr>, String>> {
        Pin::new(fut).poll(&mut Context::from_waker(std::task::Waker::noop()))
    }

    #[test]
    fn resolve_future_poll_never_blocks_on_resolution() {
        // legC P0 regression: poll must return Pending at once
        // while resolution (300ms here) runs on its own thread;
        // the old future blocked the runtime thread in poll.
        let mut fut = spawn_resolve(|| {
            std::thread::sleep(Duration::from_millis(300));
            Ok(vec!["8.8.8.8:443".parse().unwrap()])
        });
        let t0 = Instant::now();
        assert!(matches!(poll_once(&mut fut), Poll::Pending));
        assert!(
            t0.elapsed() < Duration::from_millis(100),
            "{:?}",
            t0.elapsed()
        );
        // Result arrives without further blocking polls.
        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            match poll_once(&mut fut) {
                Poll::Ready(Ok(addrs)) => {
                    assert_eq!(addrs.len(), 1);
                    break;
                }
                Poll::Ready(Err(e)) => panic!("unexpected err {e}"),
                Poll::Pending => {
                    assert!(Instant::now() < deadline, "result never arrived");
                    std::thread::sleep(Duration::from_millis(10));
                }
            }
        }
    }

    #[test]
    fn resolve_future_parallel_and_panic_safe() {
        // 10 concurrent 300ms resolutions finish in ~300ms, not
        // 3s serial (legC reproduction: 3.03s -> 0.37s).
        let t0 = Instant::now();
        let mut futs: Vec<_> = (0..10)
            .map(|_| {
                spawn_resolve(|| {
                    std::thread::sleep(Duration::from_millis(300));
                    Ok(vec!["8.8.8.8:443".parse().unwrap()])
                })
            })
            .collect();
        let mut done = vec![false; futs.len()];
        while done.iter().any(|d| !d) {
            for (f, d) in futs.iter_mut().zip(done.iter_mut()) {
                if !*d && matches!(poll_once(f), Poll::Ready(Ok(_))) {
                    *d = true;
                }
            }
            if done.iter().any(|d| !d) {
                std::thread::sleep(Duration::from_millis(5));
            }
            assert!(t0.elapsed() < Duration::from_secs(2), "serialized?");
        }
        assert!(
            t0.elapsed() < Duration::from_millis(900),
            "{:?}",
            t0.elapsed()
        );
        // Panicking work completes as Err, never hangs.
        let mut fut = spawn_resolve(|| panic!("boom"));
        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            match poll_once(&mut fut) {
                Poll::Ready(Err(e)) => {
                    assert!(e.contains("panicked"), "{e}");
                    break;
                }
                Poll::Ready(Ok(_)) => panic!("panic became Ok"),
                Poll::Pending => {
                    assert!(Instant::now() < deadline);
                    std::thread::sleep(Duration::from_millis(5));
                }
            }
        }
    }
}
