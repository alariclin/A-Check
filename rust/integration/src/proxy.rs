//! Split from main.rs (Neon review: 9 modules).
use super::*;
use std::io::Read;

/// Empty user/pass count as missing (never a real empty credential).
pub(crate) fn auth_pair<'a>(
    user: Option<&'a str>,
    pass: Option<&'a str>,
) -> (Option<&'a str>, Option<&'a str>) {
    (
        user.map(|u| u.trim()).filter(|u| !u.is_empty()),
        pass.filter(|p| !p.is_empty()),
    )
}
/// B-4: --proxy-pass and --proxy-pass-env together is an error,
/// never a silent win for the plaintext flag (the named env var
/// was not even checked, against F-22's no-silent-downgrade rule).
fn pick_proxy_pass(
    pass: Option<&str>,
    env_var: Option<&str>,
    env_val: Option<String>,
) -> Result<Option<String>, ()> {
    match (pass, env_var) {
        (Some(_), Some(_)) => Err(()),
        (Some(p), None) => Ok(Some(p.to_string())),
        (None, Some(_)) => match env_val.filter(|v| !v.is_empty()) {
            Some(v) => Ok(Some(v)),
            None => Err(()),
        },
        (None, None) => Ok(None),
    }
}
/// Neon-C: --json never prompts. The prompt goes to stdout and
/// would corrupt the JSON document (and block a scripted caller
/// that happens to have a tty); one-sided auth in JSON mode is
/// the plain error the caller already formats as JSON.
pub(crate) fn auth_prompt_allowed(json_mode: bool, interactive: bool) -> bool {
    interactive && !json_mode
}
pub(crate) fn resolve_proxy_auth(app: &App) -> Result<(Option<String>, Option<String>), ()> {
    // F-22: an explicitly named env var that is unset/empty is
    // an error, never a silent downgrade to no-auth (or to an
    // interactive prompt the user did not ask for).
    let env_val = app
        .args
        .proxy_pass_env
        .as_deref()
        .and_then(|var| std::env::var(var).ok());
    let picked = pick_proxy_pass(
        app.args.proxy_pass.as_deref(),
        app.args.proxy_pass_env.as_deref(),
        env_val,
    )?;
    let pass_ref = picked.as_deref();
    let (user, pass) = auth_pair(app.args.proxy_user.as_deref(), pass_ref);
    match (user, pass) {
        (Some(u), Some(p)) => Ok((Some(u.to_string()), Some(p.to_string()))),
        (None, None) => Ok((None, None)),
        (Some(u), None) if auth_prompt_allowed(app.args.json, interactive_available()) => {
            let line = read_password_prompt(t(app.lang, "prompt_proxy_pass")).ok_or(())?;
            if line.is_empty() {
                return Err(());
            }
            Ok((Some(u.to_string()), Some(line)))
        }
        (None, Some(p)) if auth_prompt_allowed(app.args.json, interactive_available()) => {
            let line = read_line_prompt(t(app.lang, "prompt_proxy_user")).ok_or(())?;
            let line = line.trim();
            if line.is_empty() {
                return Err(());
            }
            Ok((Some(line.to_string()), Some(p.to_string())))
        }
        _ => Err(()),
    }
}

/// TLS handshake + request write under a hard deadline. rustls
/// drives the handshake inside write_all with per-read socket
/// timeouts, so a slow-drip peer can stretch it past the deadline;
/// running it on a worker with recv_timeout bounds the caller,
/// and DeadlineStream bounds the worker itself (each socket op
/// shrinks to the remaining time, so the drip cannot reset it).
/// Error text is
/// normalized to the Python baseline wording (merge of the two
/// self-audit2 legs: deadline bound + specific error).
fn tls_write_deadline(
    stream: rustls::StreamOwned<rustls::ClientConnection, std::net::TcpStream>,
    req: String,
    deadline: std::time::Instant,
) -> Result<
    rustls::StreamOwned<rustls::ClientConnection, acheck_leg_network::transport::DeadlineStream>,
    String,
> {
    use std::io::Write as _;
    let remain = deadline
        .checked_duration_since(std::time::Instant::now())
        .filter(|d| !d.is_zero())
        .ok_or_else(|| "timed out".to_string())?;
    // Wrap the socket so the worker itself dies at the deadline:
    // recv_timeout alone bounds the caller but a slow-drip peer
    // resets the worker's per-read socket timeout forever.
    let rustls::StreamOwned { conn, sock } = stream;
    let stream = rustls::StreamOwned::new(
        conn,
        acheck_leg_network::transport::DeadlineStream::new(sock, deadline),
    );
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut stream = stream;
        let r = stream
            .write_all(req.as_bytes())
            .map(|()| stream)
            .map_err(|e| normalize_proxy_error(&e.to_string()));
        let _ = tx.send(r);
    });
    match rx.recv_timeout(remain) {
        Ok(r) => r,
        Err(_) => Err("timed out".to_string()),
    }
}

/// Normalize Rust io/SOCKS error text to the Python baseline wording:
/// drop `(os error N)`, map would-block/timeout phrasing to `timed out`,
/// and drop the io suffix after `proxy connect failed: <host>:` (the
/// baseline raises exactly `proxy connect failed: <host>`).
pub(crate) fn normalize_proxy_error(raw: &str) -> String {
    let mut s = raw.trim().to_string();
    while let Some(start) = s.find(" (os error ") {
        let rest = &s[start + " (os error ".len()..];
        let digits: usize = rest.chars().take_while(|c| c.is_ascii_digit()).count();
        if digits == 0 || !rest[digits..].starts_with(')') {
            break;
        }
        s.replace_range(start..start + " (os error ".len() + digits + 1, "");
    }
    for (from, to) in [
        ("Resource temporarily unavailable", "timed out"),
        ("resource temporarily unavailable", "timed out"),
        ("Connection timed out", "timed out"),
        ("connection timed out", "timed out"),
        ("deadline has elapsed", "timed out"),
    ] {
        s = s.replace(from, to);
    }
    if let Some(rest) = s.strip_prefix("proxy connect failed: ")
        && let Some((host, tail)) = rest.rsplit_once(": ")
    {
        let tail_l = tail.to_ascii_lowercase();
        if [
            "connection",
            "timed out",
            "network",
            "host",
            "permission",
            "operation",
            "no route",
            "address",
            "broken",
            "invalid",
            "name or service",
            "temporary failure",
        ]
        .iter()
        .any(|p| tail_l.starts_with(p))
        {
            s = format!("proxy connect failed: {host}");
        }
    }
    // S14-06: strip a single separator colon only; a trailing
    // "::" is part of a valid IPv6 address, never strip it.
    let s = s.trim();
    let s = if s.ends_with(':') && !s.ends_with("::") {
        s[..s.len() - 1].trim_end()
    } else {
        s
    };
    s.to_string()
}

pub(crate) fn tls_via_socks(
    host: &str,
    port: u16,
    user: Option<&str>,
    pass: Option<&str>,
    target: &str,
) -> (Option<String>, bool, Option<String>) {
    tls_via_socks_timeout(host, port, user, pass, target, Duration::from_secs(8))
}

/// M2 (legA): caller-bounded variant; proxy diag passes its
/// remaining total budget per egress target.
pub(crate) fn tls_via_socks_timeout(
    host: &str,
    port: u16,
    user: Option<&str>,
    pass: Option<&str>,
    target: &str,
    timeout: Duration,
) -> (Option<String>, bool, Option<String>) {
    let deadline = std::time::Instant::now() + timeout;
    let conn = match socks::socks5_connect(host, port, target, 443, user, pass, timeout, true) {
        Ok(c) => c,
        Err(e) => return (None, e.stage, Some(normalize_proxy_error(&e.msg))),
    };
    let remain = deadline.saturating_duration_since(std::time::Instant::now());
    let _ = conn.stream.set_read_timeout(Some(nonzero_timeout(remain)));
    let _ = conn.stream.set_write_timeout(Some(nonzero_timeout(remain)));
    let server_name = match rustls::pki_types::ServerName::try_from(target.to_string()) {
        Ok(v) => v,
        Err(e) => return (None, false, Some(format!("invalid server name: {e}"))),
    };
    let tls = match rustls::ClientConnection::new(transport::shared_client_config(), server_name) {
        Ok(v) => v,
        Err(e) => return (None, false, Some(normalize_proxy_error(&e.to_string()))),
    };
    let stream = rustls::StreamOwned::new(tls, conn.stream);
    let req = format!(
        "GET / HTTP/1.1\r\nHost: {target}\r\nUser-Agent: A-Check/{VERSION}\r\nConnection: close\r\n\r\n"
    );
    let mut stream = match tls_write_deadline(stream, req, deadline) {
        Ok(v) => v,
        Err(e) => return (None, false, Some(e)),
    };
    let mut body = Vec::new();
    let mut buf = [0u8; 8192];
    let mut read_err: Option<String> = None;
    let mut capped = false;
    loop {
        if std::time::Instant::now() >= deadline {
            read_err.get_or_insert_with(|| "timed out".to_string());
            break;
        }
        let _ = stream.sock.set_read_timeout(Some(nonzero_timeout(
            deadline.saturating_duration_since(std::time::Instant::now()),
        )));
        match stream.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                body.extend_from_slice(&buf[..n]);
                if body.len() > 65536 {
                    capped = true;
                    break;
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => {
                read_err = Some(normalize_proxy_error(&e.to_string()));
                break;
            }
        }
    }
    // F-11: a close-delimited body (no Content-Length/chunked
    // framing to verify against) that ended via read error,
    // timeout or the 64KiB cap is truncated, not egress proof.
    // Framing-verified bodies stay valid even if the peer then
    // RSTs without close_notify.
    match parse_http_body_framed(&body) {
        Some((text, true)) => (Some(text), false, None),
        Some((text, false)) if read_err.is_none() && !capped => (Some(text), false, None),
        _ => (
            None,
            false,
            Some(read_err.unwrap_or_else(|| {
                if capped {
                    "response too large".to_string()
                } else {
                    "invalid response".to_string()
                }
            })),
        ),
    }
}
/// Transfer-Encoding token verdict: only identity/chunked are
/// countable here, and chunked must be the final coding
/// (RFC 9112) — "chunked, identity" is not a plain body, and a
/// gzip transfer coding must not be counted as raw body bytes.
fn te_chunked(tokens: &[String]) -> Option<bool> {
    if tokens.iter().any(|t| t != "identity" && t != "chunked") {
        return None;
    }
    let chunked_at: Vec<usize> = tokens
        .iter()
        .enumerate()
        .filter(|(_, t)| *t == "chunked")
        .map(|(i, _)| i)
        .collect();
    match chunked_at.as_slice() {
        [] => Some(false),
        [i] if *i == tokens.len() - 1 => Some(true),
        _ => None,
    }
}
/// Validate an HTTP/1.x response (skipping 1xx), require 2xx, decode
/// chunked transfer-encoding, and verify Content-Length when present.
/// Returns the decoded body text; any malformed/truncated framing is
/// None (fail-closed — a tunnel that returns garbage is not egress).
#[cfg(test)]
pub(crate) fn parse_http_body(raw: &[u8]) -> Option<String> {
    parse_http_body_framed(raw).map(|(t, _)| t)
}
/// (body, framing_verified): framing_verified is true only when
/// Content-Length or chunked terminal chunk proved completeness.
pub(crate) fn parse_http_body_framed(raw: &[u8]) -> Option<(String, bool)> {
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
        let mut parts = status_line.splitn(3, ' ');
        let ver = parts.next()?;
        if !matches!(ver, "HTTP/1.0" | "HTTP/1.1") {
            return None;
        }
        let code_s = parts.next()?;
        if code_s.len() != 3 || !code_s.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let code: u16 = code_s.parse().ok()?;
        let mut te_tokens: Vec<String> = Vec::new();
        let mut has_te = false;
        let mut content_length: Option<usize> = None;
        let mut nlines = 0usize;
        for line in lines {
            nlines += 1;
            if nlines > 64 || line.is_empty() || line.starts_with([' ', '\t']) {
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
            if k.eq_ignore_ascii_case("transfer-encoding") {
                has_te = true;
                // Multiple TE lines combine in order (RFC 9110).
                te_tokens.extend(
                    v.split(',')
                        .map(|x| x.trim().to_ascii_lowercase())
                        .filter(|x| !x.is_empty()),
                );
            } else if k.eq_ignore_ascii_case("content-length") {
                for part in v.split(',') {
                    // M4: digits only — parse::<usize> accepts "+5".
                    let part = part.trim();
                    if part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()) {
                        return None;
                    }
                    let n: usize = part.parse().ok()?;
                    if content_length.is_some_and(|prev| prev != n) {
                        return None;
                    }
                    content_length = Some(n);
                }
            }
        }
        let body = &rest[pos + 4..];
        if (100..200).contains(&code) {
            // M4: an interim response has no body; CL/TE on 1xx
            // would make the next response parse start mid-body.
            if code == 101 || has_te || content_length.is_some() {
                return None;
            }
            interim += 1;
            if interim > 8 {
                return None;
            }
            rest = body;
            continue;
        }
        if !(200..300).contains(&code) {
            return None;
        }
        if has_te && content_length.is_some() {
            return None;
        }
        let chunked = te_chunked(&te_tokens)?;
        if chunked {
            let mut out = Vec::new();
            let mut cur = body;
            loop {
                let eol = cur.windows(2).position(|w| w == b"\r\n")?;
                let size_str = std::str::from_utf8(&cur[..eol]).ok()?;
                // M4: hex digits only (from_str_radix accepts a
                // leading '+', trim accepted embedded bare-\n).
                let size_tok = size_str.split(';').next()?.trim();
                if size_tok.is_empty()
                    || !size_tok.bytes().all(|b| b.is_ascii_hexdigit())
                    || size_str.bytes().any(|b| b == b'\n' || b == b'\r')
                {
                    return None;
                }
                let size = usize::from_str_radix(size_tok, 16).ok()?;
                cur = &cur[eol + 2..];
                if size == 0 {
                    // trailer: field lines then empty line, must be complete
                    loop {
                        let eol = cur.windows(2).position(|w| w == b"\r\n")?;
                        if eol == 0 {
                            break;
                        }
                        let line = std::str::from_utf8(&cur[..eol]).ok()?;
                        // M4: no bare LF/CR inside a trailer line,
                        // and it must be a header field, not junk.
                        if line.bytes().any(|b| b == b'\n' || b == b'\r')
                            || !line.contains(':')
                            || line.starts_with([' ', '\t'])
                        {
                            return None;
                        }
                        cur = &cur[eol + 2..];
                    }
                    break;
                }
                if size > 65536 || cur.len() < size + 2 || &cur[size..size + 2] != b"\r\n" {
                    return None;
                }
                out.extend_from_slice(&cur[..size]);
                cur = &cur[size + 2..];
                if out.len() > 65536 {
                    return None;
                }
            }
            return Some((String::from_utf8(out).ok()?.trim().to_string(), true));
        }
        if let Some(n) = content_length {
            if body.len() < n {
                return None;
            }
            return Some((
                std::str::from_utf8(&body[..n]).ok()?.trim().to_string(),
                true,
            ));
        }
        return Some((std::str::from_utf8(body).ok()?.trim().to_string(), false));
    }
}

/// Incremental chunked-body counter: feed raw bytes, returns data
/// bytes counted (chunk framing excluded), across arbitrary splits.
pub(crate) struct ChunkCounter {
    state: u8, // 0=size line, 1=data, 2=data CRLF, 3=trailer
    line: Vec<u8>,
    remaining: usize,
    pub done: bool,
    pub bad: bool,
}
impl ChunkCounter {
    pub(crate) fn new() -> Self {
        Self {
            state: 0,
            line: Vec::new(),
            remaining: 0,
            done: false,
            bad: false,
        }
    }
    pub(crate) fn feed(&mut self, mut data: &[u8]) -> u64 {
        let mut counted = 0u64;
        while !data.is_empty() && !self.done && !self.bad {
            match self.state {
                0 | 3 => match data.iter().position(|b| *b == b'\n') {
                    Some(i) => {
                        self.line.extend_from_slice(&data[..=i]);
                        data = &data[i + 1..];
                        let line = std::mem::take(&mut self.line);
                        if !line.ends_with(b"\r\n") {
                            self.bad = true;
                            break;
                        }
                        // M4: strict ASCII, no lossy conversion.
                        let Ok(text) = std::str::from_utf8(&line[..line.len() - 2]) else {
                            self.bad = true;
                            break;
                        };
                        let text = text.to_string();
                        if self.state == 3 {
                            if text.is_empty() {
                                self.done = true;
                            } else if !text.contains(':')
                                || text.starts_with([' ', '\t'])
                                || text.bytes().any(|b| b == b'\n' || b == b'\r')
                            {
                                self.bad = true;
                            }
                        } else {
                            let size_tok = text.split(';').next().unwrap_or("").trim();
                            let parsed = if !size_tok.is_empty()
                                && size_tok.bytes().all(|b| b.is_ascii_hexdigit())
                                && !text.bytes().any(|b| b == b'\n' || b == b'\r')
                            {
                                usize::from_str_radix(size_tok, 16).ok()
                            } else {
                                None
                            };
                            match parsed {
                                Some(0) => self.state = 3,
                                Some(n) => {
                                    self.remaining = n;
                                    self.state = 1;
                                }
                                None => self.bad = true,
                            }
                        }
                    }
                    None => {
                        self.line.extend_from_slice(data);
                        if self.line.len() > 8192 {
                            self.bad = true;
                        }
                        data = &[];
                    }
                },
                1 => {
                    let take = self.remaining.min(data.len());
                    counted += take as u64;
                    self.remaining -= take;
                    data = &data[take..];
                    if self.remaining == 0 {
                        self.state = 2;
                        self.line.clear();
                    }
                }
                _ => {
                    // expect CRLF
                    let need = 2 - self.line.len();
                    let take = need.min(data.len());
                    self.line.extend_from_slice(&data[..take]);
                    data = &data[take..];
                    if self.line.len() == 2 {
                        if self.line != b"\r\n" {
                            self.bad = true;
                        }
                        self.line.clear();
                        self.state = 0;
                    }
                }
            }
        }
        counted
    }
}
/// One SOCKS5+TLS download stream. Returns (bytes, tunnel_ok):
/// tunnel_ok=false only on SOCKS stage failure (proxy itself dead);
/// target CONNECT/TLS/HTTP failures keep the tunnel verdict so other
/// hubs still get tried. Body counting is chunked-aware and bounded
/// by a budget shared across streams (reserve before read).
/// S14-02: one reservation never exceeds one read buffer.
pub(crate) fn budget_allowance(avail: u64, buf_len: usize) -> u64 {
    avail.min(buf_len as u64)
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn proxy_dl_once(
    host: &str,
    port: u16,
    user: Option<&str>,
    pass: Option<&str>,
    target: &str,
    path: &str,
    stop: std::time::Instant,
    budget: &std::sync::Arc<std::sync::atomic::AtomicU64>,
    reserved: &std::sync::Arc<std::sync::atomic::AtomicU64>,
) -> (u64, bool) {
    use std::sync::atomic::Ordering;
    let remain = stop.saturating_duration_since(std::time::Instant::now());
    if remain.is_zero() || budget.load(Ordering::Relaxed) == 0 {
        return (0, true);
    }
    let conn = match socks::socks5_connect(
        host,
        port,
        target,
        443,
        user,
        pass,
        remain.min(Duration::from_secs(10)),
        true,
    ) {
        Ok(c) => c,
        Err(e) => return (0, !e.stage),
    };
    // Recompute remaining after the SOCKS stage; stale remain
    // would grant the TLS stage a fresh full window.
    let remain = stop.saturating_duration_since(std::time::Instant::now());
    if remain.is_zero() {
        return (0, true);
    }
    let _ = conn
        .stream
        .set_read_timeout(Some(nonzero_timeout(remain.min(Duration::from_secs(10)))));
    let _ = conn
        .stream
        .set_write_timeout(Some(nonzero_timeout(remain.min(Duration::from_secs(10)))));
    let Ok(server_name) = rustls::pki_types::ServerName::try_from(target.to_string()) else {
        return (0, true);
    };
    let Ok(tls) = rustls::ClientConnection::new(transport::shared_client_config(), server_name)
    else {
        return (0, true);
    };
    let stream = rustls::StreamOwned::new(tls, conn.stream);
    // Identity encoding: counted bytes are wire bytes, same
    //口径 as the direct speed path.
    let req = format!(
        "GET {path} HTTP/1.1\r\nHost: {target}\r\nUser-Agent: A-Check/{VERSION} (+https://github.com/alariclin/A-Check)\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n"
    );
    let Ok(mut stream) = tls_write_deadline(stream, req, stop) else {
        return (0, true);
    };
    let mut head = Vec::new();
    let mut buf = [0u8; 16384];
    let mut body_bytes: u64 = 0;
    let mut counter: Option<ChunkCounter> = None;
    let mut cl_left: Option<u64> = None;
    let mut in_body = false;
    let mut interim = 0usize;
    loop {
        if std::time::Instant::now() >= stop {
            break;
        }
        // Reserve shared budget before reading (S14-02: at most
        // one buffer per reservation; a zero budget with other
        // reservations outstanding is temporary, so wait for the
        // uncounted remainder to come back instead of exiting).
        let mut allowance: u64;
        loop {
            let avail = budget.load(Ordering::SeqCst);
            allowance = budget_allowance(avail, buf.len());
            if allowance == 0 {
                if std::time::Instant::now() >= stop {
                    break;
                }
                if reserved.load(Ordering::SeqCst) == 0 {
                    // Neon-C TOCTOU: avail was sampled before the
                    // last reservation settled; if that settle
                    // refunded budget, avail is stale-zero while
                    // reserved is now 0. Re-sample budget before
                    // giving up, or this stream exits with budget
                    // still available.
                    if budget.load(Ordering::SeqCst) == 0 {
                        break;
                    }
                    continue;
                }
                std::thread::sleep(Duration::from_millis(5));
                continue;
            }
            // DS2: count the reservation BEFORE deducting budget
            // (roll back on CAS failure) so no observer can see
            // the false-exhausted (budget==0 && reserved==0) pair
            // mid-reservation. Settle order is the mirror:
            // refund budget before dropping reserved.
            reserved.fetch_add(allowance, Ordering::SeqCst);
            if budget
                .compare_exchange(avail, avail - allowance, Ordering::SeqCst, Ordering::SeqCst)
                .is_ok()
            {
                break;
            }
            reserved.fetch_sub(allowance, Ordering::SeqCst);
        }
        if allowance == 0 {
            break;
        }
        let want = allowance as usize;
        let _ = stream.sock.set_read_timeout(Some(nonzero_timeout(
            stop.saturating_duration_since(std::time::Instant::now()),
        )));
        match stream.read(&mut buf[..want]) {
            Ok(0) => {
                budget.fetch_add(allowance, Ordering::SeqCst);
                reserved.fetch_sub(allowance, Ordering::SeqCst);
                break;
            }
            Ok(n) => {
                let mut counted = 0u64;
                if in_body {
                    counted = feed_body(&buf[..n], &mut counter, &mut cl_left);
                } else {
                    head.extend_from_slice(&buf[..n]);
                    while let Some(pos) = head.windows(4).position(|w| w == b"\r\n\r\n") {
                        // M4: strict UTF-8 head (lossy conversion
                        // let non-UTF8 garbage parse as a head) and
                        // a strict status line (split_whitespace +
                        // parse accepted "+100" / any version).
                        let Ok(head_text) = std::str::from_utf8(&head[..pos]) else {
                            budget.fetch_add(allowance, Ordering::SeqCst);
                            reserved.fetch_sub(allowance, Ordering::SeqCst);
                            return (0, true);
                        };
                        let head_text = head_text.to_string();
                        let code = parse_status_code(&head_text).unwrap_or(0);
                        let interim_framed = head_text.lines().skip(1).any(|l| {
                            l.split_once(':').is_some_and(|(k, _)| {
                                k.eq_ignore_ascii_case("content-length")
                                    || k.eq_ignore_ascii_case("transfer-encoding")
                            })
                        });
                        if (100..200).contains(&code) && code != 101 && !interim_framed {
                            interim += 1;
                            if interim > 8 {
                                budget.fetch_add(allowance, Ordering::SeqCst);
                                reserved.fetch_sub(allowance, Ordering::SeqCst);
                                return (0, true);
                            }
                            head.drain(..pos + 4);
                            continue;
                        }
                        if !(200..300).contains(&code) {
                            budget.fetch_add(allowance, Ordering::SeqCst);
                            reserved.fetch_sub(allowance, Ordering::SeqCst);
                            return (0, true);
                        }
                        // Strict head: garbage status/conflicting CL/
                        // non-chunked TE must not count as download.
                        match parse_dl_head(&head_text) {
                            Some((true, _)) => counter = Some(ChunkCounter::new()),
                            Some((false, cl)) => cl_left = cl,
                            None => {
                                budget.fetch_add(allowance, Ordering::SeqCst);
                                reserved.fetch_sub(allowance, Ordering::SeqCst);
                                return (0, true);
                            }
                        }
                        in_body = true;
                        let rest: Vec<u8> = head.drain(pos + 4..).collect();
                        head.clear();
                        counted = feed_body(&rest, &mut counter, &mut cl_left);
                        break;
                    }
                    if !in_body && head.len() > 65536 {
                        budget.fetch_add(allowance, Ordering::SeqCst);
                        reserved.fetch_sub(allowance, Ordering::SeqCst);
                        return (0, true);
                    }
                }
                body_bytes += counted;
                if counted < allowance {
                    budget.fetch_add(allowance - counted, Ordering::SeqCst);
                }
                reserved.fetch_sub(allowance, Ordering::SeqCst);
                if counter.as_ref().map(|c| c.done || c.bad).unwrap_or(false) || cl_left == Some(0)
                {
                    break;
                }
            }
            Err(_) => {
                budget.fetch_add(allowance, Ordering::SeqCst);
                reserved.fetch_sub(allowance, Ordering::SeqCst);
                break;
            }
        }
    }
    (body_bytes, true)
}
/// Strict HTTP/1.x status line -> code (3 digits, no '+').
pub(crate) fn parse_status_code(head: &str) -> Option<u16> {
    let status = head.lines().next()?;
    let mut parts = status.splitn(3, ' ');
    if !matches!(parts.next()?, "HTTP/1.0" | "HTTP/1.1") {
        return None;
    }
    let code_s = parts.next()?;
    if code_s.len() != 3 || !code_s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    code_s.parse().ok()
}
/// Strict download-response head: HTTP/1.x 2xx status line, valid
/// header lines, Content-Length duplicates must agree (digits only),
/// Transfer-Encoding only chunked/identity (other codings would be
/// counted as raw body bytes), TE+CL together rejected (smuggling
/// shape). Returns (chunked, content_length).
pub(crate) fn parse_dl_head(head: &str) -> Option<(bool, Option<u64>)> {
    // M4: lines() silently accepts bare-\n line endings; the
    // download head must be CRLF-framed like parse_http_body.
    let hb = head.as_bytes();
    if hb.iter().enumerate().any(|(i, b)| {
        (*b == b'\n' && (i == 0 || hb[i - 1] != b'\r'))
            || (*b == b'\r' && hb.get(i + 1) != Some(&b'\n'))
    }) {
        return None;
    }
    let mut lines = head.lines();
    let status = lines.next()?;
    let mut parts = status.splitn(3, ' ');
    let ver = parts.next()?;
    if !matches!(ver, "HTTP/1.0" | "HTTP/1.1") {
        return None;
    }
    let code_s = parts.next()?;
    if code_s.len() != 3 || !code_s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let code: u16 = code_s.parse().ok()?;
    if !(200..300).contains(&code) {
        return None;
    }
    let mut te_tokens: Vec<String> = Vec::new();
    let mut has_te = false;
    let mut cl: Option<u64> = None;
    let mut ce_tokens: Vec<String> = Vec::new();
    let mut nlines = 0usize;
    for line in lines {
        nlines += 1;
        if nlines > 64 || line.is_empty() || line.starts_with([' ', '\t']) {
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
        if k.eq_ignore_ascii_case("transfer-encoding") {
            has_te = true;
            te_tokens.extend(
                v.split(',')
                    .map(|t| t.trim().to_ascii_lowercase())
                    .filter(|t| !t.is_empty()),
            );
        } else if k.eq_ignore_ascii_case("content-encoding") {
            for tok in v.split(',').map(|t| t.trim().to_ascii_lowercase()) {
                if !tok.is_empty() && tok != "identity" {
                    ce_tokens.push(tok);
                }
            }
        } else if k.eq_ignore_ascii_case("content-length") {
            for part in v.split(',') {
                let part = part.trim();
                if part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()) {
                    return None;
                }
                let n: u64 = part.parse().ok()?;
                if cl.is_some_and(|prev| prev != n) {
                    return None;
                }
                cl = Some(n);
            }
        }
    }
    if has_te && cl.is_some() {
        return None;
    }
    // Content-Encoding: identity was requested. A single
    // gzip/deflate body is counted at wire size (consistent with
    // direct); stacked/unknown codings are not a countable stream.
    if ce_tokens.len() > 1
        || ce_tokens
            .iter()
            .any(|t| !matches!(t.as_str(), "gzip" | "x-gzip" | "deflate"))
    {
        return None;
    }
    Some((te_chunked(&te_tokens)?, cl))
}
fn feed_body(data: &[u8], counter: &mut Option<ChunkCounter>, cl_left: &mut Option<u64>) -> u64 {
    if let Some(c) = counter {
        return c.feed(data);
    }
    match cl_left {
        Some(left) => {
            let n = (*left).min(data.len() as u64);
            *left -= n;
            n
        }
        None => data.len() as u64,
    }
}
/// Baseline measure_download_proxy: 3 streams, duration window, loop
/// re-GET on EOF, 3 consecutive failures exit, DL_CAP cap, settled<=1 or
/// round2==0 => None. Returns (mbps, stage_dead).
pub(crate) fn measure_download_proxy(
    host: &str,
    port: u16,
    user: Option<&str>,
    pass: Option<&str>,
    target: &str,
    path: &str,
    duration: Duration,
) -> (Option<f64>, bool) {
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    let settled = Arc::new(AtomicU64::new(0));
    let budget = Arc::new(AtomicU64::new(speed::DL_CAP_BYTES));
    let reserved = Arc::new(AtomicU64::new(0)); // S14-02 outstanding reservations
    let stage_fail = Arc::new(AtomicU64::new(0));
    let tunnel_ok = Arc::new(AtomicBool::new(false));
    let t0 = std::time::Instant::now();
    let stop = t0 + duration;
    let mut handles = Vec::new();
    for _ in 0..3 {
        let (host, target, path) = (host.to_string(), target.to_string(), path.to_string());
        let (user, pass) = (user.map(|s| s.to_string()), pass.map(|s| s.to_string()));
        let settled = settled.clone();
        let budget = budget.clone();
        let reserved = reserved.clone();
        let stage_fail = stage_fail.clone();
        let tunnel_ok = tunnel_ok.clone();
        handles.push(std::thread::spawn(move || {
            let mut fails = 0;
            while std::time::Instant::now() < stop && fails < 3 {
                if budget.load(Ordering::SeqCst) == 0 {
                    // S14-02: temporary reservation vs true cap.
                    // M3: same TOCTOU as proxy_dl_once's Neon-C fix,
                    // which this loop missed: budget sampled 0, then
                    // the last reservation settled (refunding budget,
                    // reserved -> 0); breaking on the stale pair
                    // exits with budget still available. Re-sample.
                    if reserved.load(Ordering::SeqCst) == 0 && budget.load(Ordering::SeqCst) == 0 {
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(5));
                    continue;
                }
                let (n, tok) = proxy_dl_once(
                    &host,
                    port,
                    user.as_deref(),
                    pass.as_deref(),
                    &target,
                    &path,
                    stop,
                    &budget,
                    &reserved,
                );
                if !tok {
                    stage_fail.fetch_add(1, Ordering::Relaxed);
                    return;
                }
                tunnel_ok.store(true, Ordering::Relaxed);
                if n == 0 {
                    fails += 1;
                    // S14-01: never sleep past the window or after
                    // the final failure; the sleep inflated the
                    // elapsed denominator and understated Mbps.
                    if fails < 3 {
                        let remain = stop.saturating_duration_since(std::time::Instant::now());
                        if !remain.is_zero() {
                            std::thread::sleep(Duration::from_millis(200).min(remain));
                        }
                    }
                } else {
                    fails = 0;
                    settled.fetch_add(n, Ordering::Relaxed);
                }
            }
        }));
    }
    for h in handles {
        let _ = h.join();
    }
    let bytes = settled.load(Ordering::Relaxed).min(speed::DL_CAP_BYTES);
    // Actual elapsed: join overrun past the window must not
    // inflate Mbps by pretending the window was the duration.
    let _ = duration;
    let elapsed = t0.elapsed().as_secs_f64().max(1e-6);
    let stage_dead = stage_fail.load(Ordering::Relaxed) > 0 && !tunnel_ok.load(Ordering::Relaxed);
    if bytes < speed::SPEED_MIN_SAMPLE_BYTES {
        return (None, stage_dead);
    }
    let mbps = ((bytes as f64 * 8.0 / 1e6) / elapsed * 100.0).round() / 100.0;
    (if mbps == 0.0 { None } else { Some(mbps) }, stage_dead)
}
/// Baseline proxy_speed_regions: 5 hubs sequential, stage-dead short-circuit
/// fills remaining rows None; rows {region, down_mbps}; best = max non-null.
pub(crate) fn proxy_speed_regions(
    host: &str,
    port: u16,
    user: Option<&str>,
    pass: Option<&str>,
    family: u8,
    on_row: &dyn Fn(&str, Option<f64>),
) -> (Vec<Value>, Option<(String, f64)>) {
    let (rows, best, _) =
        proxy_speed_regions_deadline(host, port, user, pass, family, on_row, None);
    (rows, best)
}

/// M2 (legA): deadline variant for proxy diag's total budget.
/// Each hub gets min(4s, remaining); once under 1s remains the
/// rest fill None (same row shape as stage-dead) and the third
/// return value reports the budget skip for annotation.
#[allow(clippy::too_many_arguments)]
pub(crate) fn proxy_speed_regions_deadline(
    host: &str,
    port: u16,
    user: Option<&str>,
    pass: Option<&str>,
    family: u8,
    on_row: &dyn Fn(&str, Option<f64>),
    deadline: Option<std::time::Instant>,
) -> (Vec<Value>, Option<(String, f64)>, bool) {
    let mut rows = Vec::new();
    let mut stage_dead = false;
    let mut budget_skipped = false;
    for (name, hub_host, path) in speed::proxy_hubs(family) {
        let hub_budget = deadline.map(|d| d.saturating_duration_since(std::time::Instant::now()));
        let mbps = if stage_dead {
            None
        } else if hub_budget.is_some_and(|b| b < Duration::from_secs(1)) {
            budget_skipped = true;
            None
        } else {
            let window = hub_budget
                .map(|b| b.min(Duration::from_secs(4)))
                .unwrap_or(Duration::from_secs(4));
            let (m, dead) =
                measure_download_proxy(host, port, user, pass, &hub_host, &path, window);
            if dead {
                stage_dead = true;
            }
            m
        };
        on_row(&name, mbps);
        rows.push(
            json!({"region": name, "down_mbps": mbps.map(|x| json!(x)).unwrap_or(Value::Null)}),
        );
    }
    let best = rows
        .iter()
        .filter_map(|r| {
            Some((
                r.get("region")?.as_str()?.to_string(),
                r.get("down_mbps")?.as_f64()?,
            ))
        })
        .max_by(|a, b| a.1.total_cmp(&b.1));
    (rows, best, budget_skipped)
}

/// Throughput stage runs only when the speed gate allowed it AND
/// the SOCKS probe proved the proxy alive (Neon-final).
pub(crate) fn speed_should_run(spd_ok: bool, probe_ok: bool) -> bool {
    spd_ok && probe_ok
}

/// M2 (legA): proxy diag total budget. Stage caps used to stack
/// to ~106s worst case (probe 8 + egress 2x8 + reputation ~34 +
/// DNS leak 8 + ping ~22 + throughput 5x4). One 60s deadline now
/// bounds the whole diag: each stage gets min(its cap, remaining
/// minus a reserve for later stages), and a stage with too
/// little left is skipped and annotated in `budget_skipped`
/// (key only present when a skip actually happened, so the
/// normal fast path output is unchanged).
const PROXY_DIAG_BUDGET: Duration = Duration::from_secs(60);

/// Stage share of the remaining diag budget: cap, minus the
/// reserve held back for later stages; None when what is left
/// is below the stage's useful minimum (skip + annotate).
fn diag_stage_budget(
    remain: Duration,
    cap: Duration,
    reserve: Duration,
    min: Duration,
) -> Option<Duration> {
    let share = remain.saturating_sub(reserve).min(cap);
    if share < min { None } else { Some(share) }
}

/// TCP ping plan inside a budget: baseline 10x2s (3x1s when the
/// probe already proved TCP dead); tcp_ping_stats' own total is
/// timeout*(count+1) including resolve, so plan against that.
/// Shrinks count first, then per-attempt timeout (floor 200ms).
fn diag_ping_plan(budget: Duration, tcp_dead: bool) -> Option<(usize, Duration)> {
    let (count, timeout) = if tcp_dead {
        (3usize, Duration::from_secs(1))
    } else {
        (10usize, Duration::from_secs(2))
    };
    if budget >= timeout * (count as u32 + 1) {
        return Some((count, timeout));
    }
    if budget < Duration::from_millis(400) {
        return None;
    }
    // Drop attempts before shrinking slices below ~1s (a 200ms
    // connect timeout would misjudge a merely slow proxy).
    let mut n = count;
    while n > 1 && budget / (n as u32 + 1) < Duration::from_secs(1) {
        n -= 1;
    }
    let slice = (budget / (n as u32 + 1)).min(timeout);
    if slice < Duration::from_millis(200) {
        None
    } else {
        Some((n, slice))
    }
}

type WdFetch<'a> = &'a (dyn Fn(&str) -> Option<String> + Sync);

pub(crate) fn run_proxy_diag(
    app: &App,
    host: &str,
    port: u16,
    user: Option<&str>,
    pass: Option<&str>,
    json_mode: bool,
) -> Value {
    let lang = app.lang;
    if user.map(|u| !u.is_empty()).unwrap_or(false) != pass.map(|p| !p.is_empty()).unwrap_or(false)
    {
        let out = json!({"proxy": batch::host_port_display(host, port),
            "socks5": {"ok": false, "error": t(lang, "proxy_auth_one_sided")},
            "egress": Value::Null, "egress_ip": Value::Null,
            "egress_error": Value::Null,
            "egress_reputation": Value::Null, "dns_leak": Value::Null,
            "tcp_ping": Value::Null,
            // S14-04: throughput key always present.
            "throughput": {"regions": [], "best_mbps": Value::Null,
                           "best_region": Value::Null}});
        if json_mode {
            println!("{}", serde_json::to_string_pretty(&out).unwrap());
        } else {
            println!("  {}", report::red(t(lang, "proxy_auth_one_sided")));
        }
        return out;
    }
    // Speed gate decided at entry (baseline), before any probing.
    let spd_ok = speed_allowed_scenario(app, json_mode, SPEED_PROXY);
    // Baseline _note(): every diagnostic line carries a 2-space prefix.
    let note = |msg: String| {
        if !json_mode {
            println!("  {msg}");
        }
    };
    // Neon-final: bracket IPv6 hosts in host:port display.
    let disp_host = if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]")
    } else {
        host.to_string()
    };
    // M2: one total deadline for the whole diag (started after
    // the speed-consent prompt so user think time is not billed).
    let diag_deadline = std::time::Instant::now() + PROXY_DIAG_BUDGET;
    let remain = || diag_deadline.saturating_duration_since(std::time::Instant::now());
    let mut budget_skipped: Vec<&str> = Vec::new();
    note(pct_format(
        t(lang, "diag_socks5_testing"),
        &[&disp_host, &port.to_string()],
    ));
    let probe_timeout = diag_stage_budget(
        remain(),
        Duration::from_secs(8),
        Duration::ZERO,
        Duration::from_secs(1),
    )
    .unwrap_or(Duration::from_secs(8));
    let probe = socks::socks5_probe(host, port, user, pass, probe_timeout);
    let probe_error = probe.error.as_deref().map(normalize_proxy_error);
    let socks_j = {
        // Baseline key order: completed probe ok/latency/handshake/total/
        // auth_unused/error; connect-stage failure ok/error/auth_unused/
        // latency/handshake/total (latency keys present, null).
        let mut o = Map::new();
        o.insert("ok".into(), json!(probe.ok));
        let lat = probe.latency_ms.map(|x| json!(x)).unwrap_or(Value::Null);
        let hs = probe.handshake_ms.map(|x| json!(x)).unwrap_or(Value::Null);
        let err = probe_error
            .as_ref()
            .map(|e| json!(e))
            .unwrap_or(Value::Null);
        if probe.latency_ms.is_some() {
            o.insert("latency_ms".into(), lat);
            o.insert("handshake_ms".into(), hs);
            o.insert("total_ms".into(), json!(probe.total_ms));
            o.insert("auth_unused".into(), json!(probe.auth_unused));
            o.insert("error".into(), err);
        } else {
            o.insert("error".into(), err);
            o.insert("auth_unused".into(), json!(probe.auth_unused));
            o.insert("latency_ms".into(), lat);
            o.insert("handshake_ms".into(), hs);
            o.insert("total_ms".into(), json!(probe.total_ms));
        }
        Value::Object(o)
    };
    if probe.ok {
        note(report::green(&pct_format(
            t(lang, "diag_socks5_ok"),
            &[&format!("{:.1}", probe.latency_ms.unwrap_or(0.0))],
        )));
        if probe.auth_unused {
            note(report::yellow(t(lang, "diag_socks5_auth_unused")));
        }
    } else {
        note(report::red(&pct_format(
            t(lang, "diag_socks5_fail"),
            &[probe_error.as_deref().unwrap_or("?")],
        )));
    }
    // egress via proxy
    let mut egress_ip: Option<IpAddr> = None;
    let mut egress_err: Option<String> = None;
    {
        // Egress is checked even when the probe failed (baseline).
        note(t(lang, "diag_egress_testing").to_string());
        for target in socks::PROXY_EGRESS_HOSTS {
            // M2: per-target share of the remaining diag budget.
            let Some(egress_timeout) = diag_stage_budget(
                remain(),
                Duration::from_secs(8),
                Duration::from_secs(12),
                Duration::from_secs(1),
            ) else {
                budget_skipped.push("egress");
                egress_err = Some("proxy diag budget exceeded".to_string());
                break;
            };
            let (body, stage_dead, err) =
                tls_via_socks_timeout(host, port, user, pass, target, egress_timeout);
            if let Some(body) = body {
                if let Some(ip) = socks::parse_proxy_egress(&body) {
                    egress_ip = Some(ip);
                    break;
                }
                egress_err = Some(format!(
                    "invalid response: {:?}",
                    body.chars().take(60).collect::<String>()
                ));
            } else if err.is_some() {
                egress_err = err;
            }
            if stage_dead {
                break;
            }
        }
        match egress_ip {
            Some(ip) => note(report::cyan(&pct_format(
                t(lang, "diag_egress_ok"),
                &[&ip.to_string()],
            ))),
            None => note(report::red(&pct_format(
                t(lang, "diag_egress_fail"),
                &[egress_err.as_deref().unwrap_or("?")],
            ))),
        }
    }
    // reputation of egress (passive scores condensed)
    let mut reputation = Value::Null;
    if let Some(ip) = egress_ip.filter(|ip| egress::is_public_unicast(*ip)) {
        note(t(lang, "diag_reputation_testing").to_string());
        // M2/M6: reputation passive gets its 34s cap or whatever
        // the diag budget leaves after reserving later stages.
        let passive_share = diag_stage_budget(
            remain(),
            PASSIVE_TOTAL_BUDGET,
            Duration::from_secs(14),
            Duration::from_secs(3),
        );
        match passive_share {
            None => {
                budget_skipped.push("egress_reputation");
                note(report::dim(
                    "egress reputation skipped: diag budget exceeded",
                ));
            }
            Some(share) => {
                // H1: a passive panic degrades this section only.
                let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    run_passive_deadline(app, ip, true, std::time::Instant::now() + share)
                }))
                .ok();
                match res {
                    None => {
                        reputation = passive_panic_error();
                        note(report::red("internal panic in passive section"));
                    }
                    Some(res) => {
                        let threat = res.pointer("/scores/threat/0").cloned().unwrap_or(json!(0));
                        let fraud = res.pointer("/scores/fraud/0").cloned().unwrap_or(json!(0));
                        reputation = json!({"risk_level": res.get("verdict").cloned().unwrap_or(Value::Null),
                            "threat_score": threat, "fraud_score": fraud});
                        if !json_mode {
                            let fetch = wd_fetch(app);
                            // M2: no online localisation fetch once
                            // the diag budget is nearly spent.
                            let fetch_ref: Option<WdFetch> = if remain() >= Duration::from_secs(3) {
                                Some(&fetch)
                            } else {
                                None
                            };
                            report::print_passive_opts(
                                lang,
                                &res,
                                ip.is_ipv6(),
                                &report::ReportOpts {
                                    footnote_proxy_diag: true,
                                    dns_rec: false,
                                    fetch: fetch_ref,
                                    ..Default::default()
                                },
                            );
                        }
                    }
                }
            }
        }
    }
    // DNS leak: system resolver egress vs proxy egress ASN/country (condensed:
    // resolver IPs via whoami-style PTR-free check — compare resolver country
    // by passive profile of resolver IP when public).
    note(t(lang, "diag_dns_testing").to_string());
    note(report::dim(t(lang, "diag_dns_scope")));
    // M2: DNS leak share of the remaining diag budget.
    let dns_leak = match diag_stage_budget(
        remain(),
        Duration::from_secs(8),
        Duration::from_secs(10),
        Duration::from_secs(1),
    ) {
        Some(share) => dns_leak_check_deadline(app, egress_ip, std::time::Instant::now() + share),
        None => {
            budget_skipped.push("dns_leak");
            json!({"asn_mismatch": null, "verdict": "unknown",
                "detail": {"error": "proxy diag budget exceeded",
                           "egress": egress_ip.map(|ip| json!(ip.to_string())).unwrap_or(Value::Null),
                           "resolvers": []}})
        }
    };
    match dns_leak.get("verdict").and_then(|v| v.as_str()) {
        Some("public_dns") => note(report::dim(t(lang, "diag_dns_public"))),
        _ => match dns_leak.get("asn_mismatch").and_then(|v| v.as_bool()) {
            Some(true) => {
                note(report::red(t(lang, "diag_dns_leaked")));
                if let Some(rows) = dns_leak
                    .pointer("/detail/resolvers")
                    .and_then(|v| v.as_array())
                {
                    for r in rows {
                        // Upstream text: strip_cc against terminal injection.
                        let resolver = r.get("resolver").and_then(|v| v.as_str()).unwrap_or("?");
                        let org = r.get("org").and_then(|v| v.as_str()).unwrap_or("?");
                        let asn = r
                            .get("asn")
                            .map(|v| match v {
                                Value::String(s) => s.clone(),
                                Value::Null => "?".to_string(),
                                other => other.to_string(),
                            })
                            .unwrap_or_else(|| "?".to_string());
                        note(format!(
                            "    {} ({}, AS{})",
                            report::strip_cc(resolver),
                            report::strip_cc(org),
                            report::strip_cc(&asn)
                        ));
                    }
                }
            }
            Some(false) => note(report::green(t(lang, "diag_dns_clean"))),
            None => note(report::dim(t(lang, "diag_dns_unknown"))),
        },
    }
    // S14-05: stage note before the synchronous test.
    note(pct_format(
        t(lang, "diag_tcp_testing"),
        &[&disp_host, &port.to_string()],
    ));
    // OPT-14: proxy already dead at TCP level (socks5_probe could
    // not even connect): 10x2s of pinging a blackhole only repeats
    // that verdict. Shorten to 3x1s — same ok/fail judgement, a
    // transiently-recovering endpoint still gets 3 chances, and
    // the worst case drops 20s -> 3s.
    // M2: plan inside the remaining diag budget, reserving a
    // slice for throughput when that stage will run.
    let ping_reserve = if speed_should_run(spd_ok, probe.ok) {
        Duration::from_secs(6)
    } else {
        Duration::ZERO
    };
    let ping_budget = remain().saturating_sub(ping_reserve);
    let (tcp_ok, tcp_avg, tcp_jitter, tcp_loss, tcp_j) =
        match diag_ping_plan(ping_budget, probe.tcp_dead) {
            Some((ping_count, ping_timeout)) => {
                let tcp = tcp_ping::tcp_ping_stats(host, port, ping_count, ping_timeout, 0);
                (
                    tcp.ok,
                    tcp.avg_ms,
                    tcp.jitter_ms,
                    tcp.loss_pct,
                    tcp_ping_json(&tcp),
                )
            }
            None => {
                budget_skipped.push("tcp_ping");
                (
                    false,
                    None,
                    None,
                    None,
                    json!({"ok": false, "sent": 0, "ok_count": 0,
                           "error_kind": "budget_exceeded",
                           "loss_pct": Value::Null, "total_ms": 0.0,
                           "min_ms": Value::Null, "avg_ms": Value::Null,
                           "max_ms": Value::Null, "jitter_ms": Value::Null,
                           "samples": []}),
                )
            }
        };
    if tcp_ok {
        note(pct_format(
            t(lang, "diag_tcp_ok"),
            &[
                &format!("{:.1}", tcp_avg.unwrap_or(0.0)),
                &format!("{:.1}", tcp_jitter.unwrap_or(0.0)),
                &format!("{:.1}", tcp_loss.unwrap_or(0.0)),
            ],
        ));
    } else {
        note(report::red(t(lang, "diag_tcp_fail")));
    }
    let mut out = Map::new();
    out.insert("proxy".into(), json!(batch::host_port_display(host, port)));
    out.insert("socks5".into(), socks_j);
    out.insert(
        "egress".into(),
        egress_ip
            .map(|ip| json!({"ip": ip.to_string()}))
            .unwrap_or(Value::Null),
    );
    out.insert(
        "egress_ip".into(),
        egress_ip
            .map(|ip| json!(ip.to_string()))
            .unwrap_or(Value::Null),
    );
    // S14-03: failure reason in JSON too (null on success).
    out.insert(
        "egress_error".into(),
        if egress_ip.is_some() {
            Value::Null
        } else {
            egress_err.map(|e| json!(e)).unwrap_or(Value::Null)
        },
    );
    out.insert("egress_reputation".into(), reputation);
    out.insert("dns_leak".into(), dns_leak);
    out.insert("tcp_ping".into(), tcp_j);
    // throughput: baseline speed gate first (json/non-tty default off,
    // --with-speed on); rows/best via proxy_speed_regions (family 6 iff
    // egress v6 else 0). throughput key always present.
    // Neon-final: a dead proxy (SOCKS probe failed) must not be
    // force-run through the throughput stage -- every region can
    // only fail the same way, burning the stage budget. Skip it
    // exactly like a declined speed gate (empty rows, best null).
    let spd_run = speed_should_run(spd_ok, probe.ok);
    note(
        if spd_run {
            t(lang, "diag_speed_testing")
        } else {
            t(lang, "speed_skipped")
        }
        .to_string(),
    );
    let (trows, tbest, tput_skipped) = if spd_run {
        let family = if egress_ip.map(|i| i.is_ipv6()).unwrap_or(false) {
            6
        } else {
            0
        };
        // M2: hubs share whatever diag budget is left.
        proxy_speed_regions_deadline(
            host,
            port,
            user,
            pass,
            family,
            &|name, mbps| {
                if !json_mode {
                    let dl = mbps
                        .map(|m| format!("{m:.1} Mbps"))
                        .unwrap_or_else(|| "-".into());
                    let line = format!(
                        "    {} {}",
                        report::pad(&geo_l10n::loc_hub_name(lang, name), 22),
                        dl
                    );
                    if mbps.is_some() {
                        println!("{}", report::green(&line));
                    } else {
                        println!("{}", report::dim(&line));
                    }
                }
            },
            Some(diag_deadline),
        )
    } else {
        (Vec::new(), None, false)
    };
    if tput_skipped {
        budget_skipped.push("throughput");
    }
    if spd_run {
        match &tbest {
            Some((region, mbps)) => note(report::green(&pct_format(
                t(lang, "diag_speed_ok"),
                &[&geo_l10n::loc_hub_name(lang, region), &format!("{mbps:.1}")],
            ))),
            None => note(report::dim(t(lang, "diag_speed_fail"))),
        }
    }
    out.insert(
        "throughput".into(),
        json!({"regions": trows,
            "best_mbps": tbest.as_ref().map(|b| json!(b.1)).unwrap_or(Value::Null),
            "best_region": tbest.as_ref().map(|b| json!(b.0)).unwrap_or(Value::Null)}),
    );
    // M2: annotate budget skips only when one happened (normal
    // fast-path JSON gains no new key).
    if !budget_skipped.is_empty() {
        note(report::dim(&format!(
            "diag budget exceeded, skipped: {}",
            budget_skipped.join(", ")
        )));
        out.insert("budget_skipped".into(), json!(budget_skipped));
    }
    let out = Value::Object(out);
    if json_mode {
        println!("{}", serde_json::to_string_pretty(&out).unwrap());
    } else {
        note(report::green(t(lang, "done")));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn legb_proxy_pass_and_env_conflict() {
        // B-4: both flags => error, env never silently ignored.
        assert!(pick_proxy_pass(Some("p"), Some("VAR"), Some("v".into())).is_err());
        assert!(pick_proxy_pass(Some("p"), Some("VAR"), None).is_err());
        assert_eq!(
            pick_proxy_pass(Some("p"), None, None).unwrap().as_deref(),
            Some("p")
        );
        assert_eq!(
            pick_proxy_pass(None, Some("VAR"), Some("v".into()))
                .unwrap()
                .as_deref(),
            Some("v")
        );
        assert!(pick_proxy_pass(None, Some("VAR"), None).is_err());
        assert!(pick_proxy_pass(None, Some("VAR"), Some(String::new())).is_err());
        assert_eq!(pick_proxy_pass(None, None, None).unwrap(), None);
    }
    #[test]
    fn audit3_tls_slow_drip_worker_dies_at_deadline() {
        // Server drips a TLS record header+payload 1 byte/150ms.
        // The caller must time out at the deadline AND the
        // abandoned worker must close its socket then too: with a
        // fixed per-read socket timeout the drip resets the timer
        // forever, leaking a thread+socket per probe.
        use std::io::{Read as _, Write as _};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let (tx, rx) = std::sync::mpsc::channel::<std::time::Instant>();
        std::thread::spawn(move || {
            let Ok((mut sock, _)) = listener.accept() else {
                return;
            };
            let t0 = std::time::Instant::now();
            sock.set_read_timeout(Some(Duration::from_millis(100))).ok();
            sock.set_write_timeout(Some(Duration::from_secs(2))).ok();
            // Drain the ClientHello without blocking the drip.
            let mut buf = [0u8; 4096];
            let _ = sock.read(&mut buf);
            let record: [u8; 69] = {
                let mut r = [0u8; 69];
                r[0] = 0x16;
                r[1] = 0x03;
                r[2] = 0x03;
                r[3] = 0x00;
                r[4] = 64;
                r
            };
            for b in record {
                if sock.write_all(&[b]).is_err() {
                    break;
                }
                // Peer closed? A non-blocking-ish probe read:
                // EOF/error means the client socket is gone.
                match sock.read(&mut buf) {
                    Ok(0) => break,
                    Ok(_) => {}
                    Err(e)
                        if e.kind() == std::io::ErrorKind::WouldBlock
                            || e.kind() == std::io::ErrorKind::TimedOut => {}
                    Err(_) => break,
                }
                if t0.elapsed() > Duration::from_secs(4) {
                    break;
                }
                std::thread::sleep(Duration::from_millis(150));
            }
            // S15-01: report the loop END time, not start.
            let _ = tx.send(std::time::Instant::now());
        });
        let sock = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
        sock.set_read_timeout(Some(Duration::from_millis(600))).ok();
        sock.set_write_timeout(Some(Duration::from_millis(600)))
            .ok();
        let server_name =
            rustls::pki_types::ServerName::try_from("example.com".to_string()).unwrap();
        let tls =
            rustls::ClientConnection::new(transport::shared_client_config(), server_name).unwrap();
        let stream = rustls::StreamOwned::new(tls, sock);
        let t0 = std::time::Instant::now();
        let deadline = t0 + Duration::from_millis(600);
        let r = tls_write_deadline(stream, "GET / HTTP/1.1\r\n\r\n".into(), deadline);
        // rustls may report the queued write as Ok once the
        // deadline read times out (handshake still incomplete);
        // callers re-check their deadline before reading. Either
        // way no worker may keep the socket afterwards.
        if let Ok(s) = r {
            drop(s);
        }
        assert!(
            t0.elapsed() < Duration::from_millis(1200),
            "caller blocked past deadline: {:?}",
            t0.elapsed()
        );
        // The worker socket must be closed shortly after the
        // deadline, not drip-fed indefinitely. Server reports when
        // its drip loop ended (peer close or 4s cap).
        let server_end = rx
            .recv_timeout(Duration::from_secs(5))
            .expect("server thread must report");
        assert!(
            server_end.duration_since(t0) < Duration::from_millis(2500),
            "abandoned TLS worker kept socket open past deadline: {:?}",
            t0.elapsed()
        );
    }
    #[test]
    fn normalize_proxy_error_matches_baseline() {
        assert_eq!(
            normalize_proxy_error(
                "proxy connect failed: 127.0.0.1: Connection refused (os error 111)"
            ),
            "proxy connect failed: 127.0.0.1"
        );
        assert_eq!(
            normalize_proxy_error("Resource temporarily unavailable (os error 11)"),
            "timed out"
        );
        assert_eq!(
            normalize_proxy_error("proxy connect failed: ::1: Connection timed out (os error 110)"),
            "proxy connect failed: ::1"
        );
        assert_eq!(
            normalize_proxy_error("authentication failed"),
            "authentication failed"
        );
        // S14-06: trailing :: is a valid IPv6 tail, keep it.
        assert_eq!(normalize_proxy_error("2001:db8::"), "2001:db8::");
        assert_eq!(normalize_proxy_error("fe80::"), "fe80::");
        assert_eq!(normalize_proxy_error("::"), "::");
        assert_eq!(normalize_proxy_error("error:"), "error");
    }
    #[test]
    fn chunk_counter_split_feeds() {
        let mut c = ChunkCounter::new();
        let mut total = 0u64;
        for part in [
            &b"5;ext=1\r"[..],
            b"\nhel",
            b"lo\r",
            b"\n0\r\nX-T: 1\r\n\r\n",
        ] {
            total += c.feed(part);
        }
        assert_eq!(total, 5);
        assert!(c.done && !c.bad);
        let mut bad = ChunkCounter::new();
        bad.feed(b"zz\r\n");
        assert!(bad.bad);
    }
    #[test]
    fn parse_body_strict() {
        assert_eq!(
            parse_http_body(
                b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
            )
            .as_deref(),
            Some("ok")
        );
        assert!(
            parse_http_body(
                b"HTTP/1.1 101 Switching\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"
            )
            .is_none()
        );
        assert!(
            parse_http_body(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Length: 3\r\n\r\nok")
                .is_none()
        );
        assert!(parse_http_body(
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 2\r\n\r\n0\r\n\r\n"
        )
        .is_none());
        assert_eq!(
            parse_http_body(
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nok\r\n0\r\n\r\n"
            )
            .as_deref(),
            Some("ok")
        );
        // chunked must be the final transfer coding (RFC 9112):
        // "chunked, identity" framing is not a plain body.
        assert!(parse_http_body(
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked, identity\r\n\r\n2\r\nok\r\n0\r\n\r\n"
        )
        .is_none());
        assert_eq!(
            parse_dl_head("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked, identity"),
            None
        );
        assert_eq!(
            parse_dl_head("HTTP/1.1 200 OK\r\nTransfer-Encoding: identity, chunked"),
            Some((true, None))
        );
    }
    #[test]
    fn chunked_truncated_and_overflow_rejected() {
        let h = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n";
        for body in [
            &b"5\r\nhel"[..],                           // truncated data
            b"5\r\nhello\r",                            // truncated CRLF
            b"5\r\nhello\r\n0\r\n",                     // missing final empty line
            b"5\r\nhello\r\n0\r\nX-T: 1\r\n",           // trailer not terminated
            b"ffffffffffffffff\r\nhello\r\n0\r\n\r\n",  // size > 65536 cap (u64::MAX parses)
            b"fffffffffffffffff\r\nhello\r\n0\r\n\r\n", // S15-02: true integer overflow (>u64)
            b"5\r\nhelloXX0\r\n\r\n",                   // bad data CRLF
        ] {
            let mut raw = h.to_vec();
            raw.extend_from_slice(body);
            assert_eq!(parse_http_body(&raw), None, "{body:?}");
        }
        // ChunkCounter truncated stream: not done, not counted complete
        let mut c = ChunkCounter::new();
        assert_eq!(c.feed(b"5\r\nhel"), 3);
        assert!(!c.done && !c.bad);
    }
    #[test]
    fn empty_auth_is_missing() {
        assert_eq!(auth_pair(Some(""), Some("x")), (None, Some("x")));
        assert_eq!(auth_pair(Some("u"), Some("")), (Some("u"), None));
        assert_eq!(auth_pair(None, None), (None, None));
        assert_eq!(auth_pair(Some(" u "), Some("p")), (Some("u"), Some("p")));
    }

    #[test]
    fn neon5_te_multiline_last_token_wins() {
        // RFC 9110: multiple TE field lines combine in order.
        // Audit3 supersedes the old "last token wins" rule:
        // chunked must be the final coding and non-identity
        // transfer codings are not countable as raw body, so
        // both orders below are rejected instead of miscounted.
        let raw = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: gzip\r\n\r\nhello";
        assert_eq!(parse_http_body(raw), None);
        let raw2 = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n";
        assert_eq!(parse_http_body(raw2), None);
        // identity is a no-op coding: identity,chunked decodes.
        let raw3 = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: identity\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n";
        assert_eq!(parse_http_body(raw3).as_deref(), Some("hello"));
        // Download head: chunked framing + CE gate.
        assert_eq!(
            parse_dl_head("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked"),
            Some((true, None))
        );
        assert_eq!(
            parse_dl_head("HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Encoding: br"),
            None
        );
        assert_eq!(
            parse_dl_head("HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Encoding: gzip"),
            Some((false, Some(5)))
        );
    }

    #[test]
    fn self_audit_dl_head_strict() {
        // Valid head
        assert_eq!(
            parse_dl_head("HTTP/1.1 200 OK\r\nContent-Length: 5"),
            Some((false, Some(5)))
        );
        assert_eq!(
            parse_dl_head("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked"),
            Some((true, None))
        );
        // Garbage status line / conflicting CL / non-chunked TE / bad CL: reject
        assert_eq!(parse_dl_head("garbage 200 ok\r\nContent-Length: 5"), None);
        assert_eq!(
            parse_dl_head("HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Length: 6"),
            None
        );
        assert_eq!(
            parse_dl_head("HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip"),
            None
        );
        assert_eq!(parse_dl_head("HTTP/1.1 200 OK\r\nContent-Length: +5"), None);
        assert_eq!(
            parse_dl_head("HTTP/1.1 200 OK\r\nContent-Length: 5\r\nTransfer-Encoding: chunked"),
            None
        );
        assert_eq!(
            parse_dl_head("HTTP/1.1 404 Nope\r\nContent-Length: 5"),
            None
        );
    }
    #[test]
    fn s14_02_budget_allowance_never_exceeds_buffer() {
        assert_eq!(budget_allowance(32768, 16384), 16384);
        assert_eq!(budget_allowance(100, 16384), 100);
        assert_eq!(budget_allowance(0, 16384), 0);
    }
}

#[cfg(test)]
mod neon_c_tests {
    use super::*;
    #[test]
    fn neon_c_json_never_prompts_for_password() {
        assert!(!auth_prompt_allowed(true, true));
        assert!(!auth_prompt_allowed(true, false));
        assert!(auth_prompt_allowed(false, true));
        assert!(!auth_prompt_allowed(false, false));
    }
}

#[cfg(test)]
mod neon41710_a_tests {
    use super::*;
    #[test]
    fn m4_http_strictness() {
        // +5 Content-Length rejected (parse::<usize> accepted it).
        assert!(parse_http_body(b"HTTP/1.1 200 OK\r\nContent-Length: +5\r\n\r\nhello").is_none());
        // Bare-LF head rejected.
        assert!(parse_http_body(b"HTTP/1.1 200 OK\nContent-Length: 2\n\nok").is_none());
        // Non-UTF8 body rejected, not lossy-decoded.
        assert!(parse_http_body(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n\xff\xfe").is_none());
        // 1xx carrying Content-Length rejected.
        assert!(parse_http_body(
            b"HTTP/1.1 100 Continue\r\nContent-Length: 5\r\n\r\nhelloHTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
        )
        .is_none());
        // Clean 1xx still skipped.
        assert_eq!(
            parse_http_body(
                b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
            )
            .as_deref(),
            Some("ok")
        );
        // Chunk size "+2" rejected; clean chunked ok.
        assert!(
            parse_http_body(
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n+2\r\nok\r\n0\r\n\r\n"
            )
            .is_none()
        );
        assert_eq!(
            parse_http_body(
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nok\r\n0\r\n\r\n"
            )
            .as_deref(),
            Some("ok")
        );
        // Download head: bare LF rejected, CRLF ok.
        assert!(parse_dl_head("HTTP/1.1 200 OK\nContent-Length: 5").is_none());
        assert!(parse_dl_head("HTTP/1.1 200 OK\r\nContent-Length: 5").is_some());
        assert_eq!(parse_status_code("HTTP/1.1 +100 Continue"), None);
        assert_eq!(parse_status_code("HTTP/1.1 100 Continue"), Some(100));
        assert_eq!(parse_status_code("ICY 200 OK"), None);
        // ChunkCounter: +size is bad.
        let mut c = ChunkCounter::new();
        c.feed(b"+2\r\nok\r\n0\r\n\r\n");
        assert!(c.bad);
        let mut c = ChunkCounter::new();
        assert_eq!(c.feed(b"2\r\nok\r\n0\r\n\r\n"), 2);
        assert!(c.done && !c.bad);
    }
}

#[cfg(test)]
mod neon_final_tests {
    use super::*;
    #[test]
    fn dead_proxy_speed_skipped() {
        assert!(speed_should_run(true, true));
        assert!(!speed_should_run(true, false));
        assert!(!speed_should_run(false, true));
        assert!(!speed_should_run(false, false));
    }
}

#[cfg(test)]
mod lega_m2_tests {
    use super::*;

    #[test]
    fn lega_m2_stage_budget_caps_reserves_and_skips() {
        let s = Duration::from_secs;
        // Fast path: full stage cap, reserve does not bite.
        assert_eq!(diag_stage_budget(s(60), s(8), s(12), s(1)), Some(s(8)));
        assert_eq!(
            diag_stage_budget(s(50), PASSIVE_TOTAL_BUDGET, s(14), s(3)),
            Some(PASSIVE_TOTAL_BUDGET)
        );
        // Slow path: share shrinks to remaining minus reserve.
        assert_eq!(diag_stage_budget(s(20), s(8), s(10), s(1)), Some(s(8)));
        assert_eq!(diag_stage_budget(s(15), s(8), s(10), s(1)), Some(s(5)));
        // Too little left: skip (caller annotates budget_skipped).
        assert_eq!(diag_stage_budget(s(10), s(8), s(10), s(1)), None);
        assert_eq!(
            diag_stage_budget(s(16), PASSIVE_TOTAL_BUDGET, s(14), s(3)),
            None
        );
        assert_eq!(
            diag_stage_budget(Duration::ZERO, s(8), Duration::ZERO, s(1)),
            None
        );
    }

    #[test]
    fn lega_m2_ping_plan_fits_budget() {
        let s = Duration::from_secs;
        // Baseline plans unchanged when the budget allows.
        assert_eq!(diag_ping_plan(s(60), false), Some((10, s(2))));
        assert_eq!(diag_ping_plan(s(60), true), Some((3, s(1))));
        // Shrunk budget: fewer attempts, slices stay >= ~1s, and
        // timeout*(count+1) never exceeds the budget.
        for budget in [s(12), s(6), s(3), Duration::from_millis(1500)] {
            let (n, slice) = diag_ping_plan(budget, false).expect("plan");
            assert!(
                slice * (n as u32 + 1) <= budget,
                "{budget:?} -> {n}x{slice:?}"
            );
            assert!((1..=10).contains(&n));
        }
        assert_eq!(diag_ping_plan(Duration::from_millis(100), false), None);
        assert_eq!(diag_ping_plan(Duration::ZERO, true), None);
    }
}
