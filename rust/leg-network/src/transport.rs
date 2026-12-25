//! HTTP transport abstraction. Baseline splits routing: `http_get` path may
//! use environment proxy; direct-measurement path (`_active_get`, egress,
//! speed, DoH) must disable env proxy and may pin address family.
//! Integration wires reqwest(rustls) from the Phase1 stack behind this trait;
//! tests inject an offline mock. No endpoint is invented here.
use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

pub const VERSION: &str = "4.17.10";
pub const UA_BROWSER: &str = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";
pub fn ua_tool() -> String {
    format!("A-Check/{VERSION} (+https://github.com/alariclin/A-Check)")
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Family {
    Any,
    V4,
    V6,
}
impl Family {
    pub fn code(self) -> u8 {
        match self {
            Family::Any => 0,
            Family::V4 => 4,
            Family::V6 => 6,
        }
    }
}

#[derive(Clone, Debug)]
pub struct HttpRequest {
    pub url: String,
    pub headers: Vec<(String, String)>,
    pub timeout: Duration,
    /// Baseline `retries` is total attempts (range(retries)), default 2.
    pub attempts: u32,
    pub use_cache: bool,
    pub cap_bytes: usize,
    pub family: Family,
    pub env_proxy_allowed: bool,
    pub follow_redirects: bool,
    /// Streaming-style sampling cap: reaching cap cleanly is a complete
    /// sample (baseline _active_get H-01); otherwise cap is a hard limit
    /// and exceeding it makes the body incomplete (baseline _read_limited).
    pub sample_cap: bool,
}
impl HttpRequest {
    pub fn get(url: impl Into<String>) -> Self {
        Self {
            url: url.into(),
            headers: vec![("User-Agent".into(), UA_BROWSER.into())],
            timeout: Duration::from_secs(10),
            attempts: 2,
            use_cache: true,
            cap_bytes: 1024 * 1024,
            family: Family::Any,
            env_proxy_allowed: true,
            follow_redirects: true,
            sample_cap: false,
        }
    }
    /// Direct-measurement request: env proxy disabled (baseline ProxyHandler({})).
    pub fn direct(url: impl Into<String>, family: Family) -> Self {
        let mut r = Self::get(url);
        r.env_proxy_allowed = false;
        r.family = family;
        r.use_cache = false;
        r.attempts = 1;
        r
    }
    pub fn header(mut self, k: &str, v: &str) -> Self {
        self.headers.retain(|(ek, _)| !ek.eq_ignore_ascii_case(k));
        self.headers.push((k.into(), v.into()));
        self
    }
}

#[derive(Clone, Debug)]
pub struct HttpResponse {
    pub status: u16,
    pub final_url: String,
    pub headers: Vec<(String, String)>,
    pub body: std::sync::Arc<[u8]>,
    /// False when body was truncated by cap/deadline (baseline `complete`).
    pub complete: bool,
    /// OPT-15: content generation assigned by `HttpClient` when this
    /// response is stored in its cache (process-global monotonic,
    /// never reused for different content, so it can key the
    /// process-global parsed-index caches). 0 = not from the cache
    /// (uncached fetch or a transport-constructed response). Lets
    /// consumers key parsed-index caches on (url, cache_gen) in O(1)
    /// instead of re-hashing a multi-MB body on every lookup.
    pub cache_gen: u64,
}
impl HttpResponse {
    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }
    /// Baseline _active_get/_decode_body: decode by Content-Type
    /// charset (lock-region phrases must survive non-UTF-8 pages);
    /// unknown charset falls back to UTF-8 replace. http_get paths
    /// keep plain UTF-8 via text().
    pub fn text_charset(&self) -> String {
        decode_body(&self.body, self.header("content-type").unwrap_or(""))
    }
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

pub trait Transport: Send + Sync {
    fn get(&self, req: &HttpRequest) -> Result<HttpResponse, String>;
    /// Speed download: count body bytes until deadline/cap, partial bytes on
    /// timeout count (baseline streaming workers). Returns (bytes, ok_2xx).
    fn download_count(&self, req: &HttpRequest) -> (u64, bool) {
        if req.cap_bytes == 0 {
            return (0, false); // no budget: never a successful stream
        }
        match self.get(req) {
            // ok means a usable 2xx stream: complete body, some bytes.
            // A truncated/empty 2xx is not a success.
            Ok(r) => (
                r.body.len() as u64,
                (200..300).contains(&r.status) && r.complete && !r.body.is_empty(),
            ),
            Err(_) => (0, false),
        }
    }
    /// Count against a budget shared by concurrent streams: the budget
    /// is the remaining byte allowance; implementations must reserve
    /// before reading so the aggregate never exceeds it.
    fn download_count_shared(
        &self,
        req: &HttpRequest,
        budget: &std::sync::Arc<std::sync::atomic::AtomicU64>,
    ) -> (u64, bool) {
        use std::sync::atomic::Ordering;
        // Reserve before reading (contract above): concurrent streams
        // must not each spend the full remaining budget.
        let reserved = loop {
            let avail = budget.load(Ordering::SeqCst);
            if avail == 0 {
                return (0, false); // budget exhausted: not a success
            }
            let want = avail.min(req.cap_bytes as u64);
            if budget
                .compare_exchange(avail, avail - want, Ordering::SeqCst, Ordering::SeqCst)
                .is_ok()
            {
                break want;
            }
        };
        let mut r = req.clone();
        r.cap_bytes = reserved as usize;
        let (n, ok) = self.download_count(&r);
        let n = n.min(reserved);
        if reserved > n {
            budget.fetch_add(reserved - n, Ordering::SeqCst);
        }
        (n, ok)
    }
}

/// One in-flight singleflight fetch: waiters block on the condvar
/// until the leader finishes or their own deadline passes.
struct Flight {
    // None = leader running; Some(None) = leader succeeded (result
    // in cache); Some(Some(err)) = leader failed with this error.
    // M-2: the failure is shared with this round's waiters instead
    // of each waiter re-running the full attempt chain as the next
    // leader (serial retry amplification past their own budgets).
    done: Mutex<Option<Option<String>>>,
    cv: std::sync::Condvar,
}
impl Flight {
    fn new() -> Self {
        Self {
            done: Mutex::new(None),
            cv: std::sync::Condvar::new(),
        }
    }
    fn finish(&self, err: Option<String>) {
        let mut done = self.done.lock().unwrap_or_else(|e| e.into_inner());
        if done.is_none() {
            *done = Some(err);
        }
        drop(done);
        self.cv.notify_all();
    }
    /// Some(err) if the leader finished (err = shared failure),
    /// None on waiter timeout.
    fn wait_until(&self, deadline: Instant) -> Option<Option<String>> {
        let mut done = self.done.lock().unwrap_or_else(|e| e.into_inner());
        loop {
            if let Some(err) = &*done {
                return Some(err.clone());
            }
            let remain = deadline.checked_duration_since(Instant::now())?;
            let (guard, timeout) = self
                .cv
                .wait_timeout(done, remain)
                .unwrap_or_else(|e| e.into_inner());
            done = guard;
            if timeout.timed_out() && done.is_none() {
                return None;
            }
        }
    }
}

/// Baseline http_get semantics on top of a Transport: retry on 429/5xx and
/// transport errors (0.5s/0.3s sleeps in baseline; injectable here, default
/// real), other HTTP errors fail immediately, body cap enforced, optional
/// TTL-300s / 256-entry FIFO cache keyed by (url, sorted headers, cap).
/// (key -> (url, expiry, response), FIFO insertion order)
type HttpCache = (
    HashMap<String, (String, Instant, HttpResponse)>,
    std::collections::VecDeque<String>,
    // Earliest expiry watermark (N-03): prune is O(1) until it passes.
    Option<Instant>,
);
/// OPT-15: process-global cache_gen source. Global (not per-client)
/// because the parsed threat/ipsum index caches it keys are
/// process-global statics; per-client counters would collide
/// across clients. Starts at 1; 0 stays "not cached".
static NEXT_CACHE_GEN: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
pub struct HttpClient<T: Transport> {
    pub inner: T,
    pub retry_sleep: Duration,
    cache: Mutex<HttpCache>,
    /// _per_key_lock singleflight registry: same-key concurrent
    /// cached fetches serialize on one leader; waiters re-check the
    /// cache instead of duplicating the download. Waiters honour
    /// their own request budget (timeout x attempts + retry sleeps)
    /// instead of blocking for the leader's full retry chain, and
    /// the entry is pruned when the leader finishes.
    inflight: Mutex<HashMap<String, std::sync::Arc<Flight>>>,
}
/// Attempts are caller-set pub fields; cap them so a bogus huge
/// value cannot turn the retry loop into an unbounded amplifier
/// (in-tree callers use 1-2). Deadline arithmetic is checked: a
/// saturating budget must not panic Instant addition.
fn capped_attempts(req: &HttpRequest) -> u32 {
    req.attempts.clamp(1, 10)
}
fn budget_deadline(timeout: Duration, attempts: u32, sleep: Duration) -> Instant {
    let budget = timeout
        .saturating_mul(attempts)
        .saturating_add(sleep.saturating_mul(attempts - 1));
    Instant::now()
        .checked_add(budget)
        .unwrap_or_else(|| Instant::now() + Duration::from_secs(86400))
}
/// SHA-256 hex (FIPS 180-4), for sensitive-header cache-key
/// digests: a 64-bit FNV-1a digest is collision-constructible
/// offline, so two different credentials could share a cache
/// entry. No new dependency for one digest.
fn sha256_hex(data: &[u8]) -> String {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    let bitlen = (data.len() as u64).wrapping_mul(8);
    let mut msg = data.to_vec();
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bitlen.to_be_bytes());
    for chunk in msg.as_chunks::<64>().0 {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes(chunk[i * 4..i * 4 + 4].try_into().unwrap());
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let (mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh) =
            (h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7]);
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ (!e & g);
            let t1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        for (hi, v) in h.iter_mut().zip([a, b, c, d, e, f, g, hh]) {
            *hi = hi.wrapping_add(v);
        }
    }
    h.iter().map(|x| format!("{x:08x}")).collect()
}
impl<T: Transport> HttpClient<T> {
    pub fn new(inner: T) -> Self {
        Self {
            inner,
            retry_sleep: Duration::from_millis(300),
            cache: Mutex::new((HashMap::new(), std::collections::VecDeque::new(), None)),
            inflight: Mutex::new(HashMap::new()),
        }
    }
    fn cache_key(req: &HttpRequest) -> String {
        // Sensitive header values enter the key only as a SHA-256
        // digest (length-prefixed, domain-separated): the key
        // string lives in the cache/inflight maps and must not
        // carry credentials in plaintext, while different
        // credentials still isolate cache entries.
        let mut h: Vec<(String, String)> = req
            .headers
            .iter()
            .map(|(k, v)| {
                let lk = k.to_ascii_lowercase();
                if matches!(
                    lk.as_str(),
                    "authorization"
                        | "proxy-authorization"
                        | "cookie"
                        | "x-api-key"
                        | "api-key"
                        | "x-auth-token"
                        | "x-access-token"
                ) {
                    // Header names are case-insensitive (SUPP-11):
                    // the lowercased name is the key material, or
                    // "Cookie" vs "cookie" split the cache.
                    let digest =
                        sha256_hex(format!("acheck-cache-key\0{lk}\0{}\0{v}", v.len()).as_bytes());
                    (lk, format!("sha256:{digest}"))
                } else {
                    (lk, v.clone())
                }
            })
            .collect();
        h.sort();
        format!(
            "{}|{:?}|{}|{}|{}|{}|{}",
            req.url,
            h,
            req.cap_bytes,
            req.family.code(),
            req.env_proxy_allowed,
            req.follow_redirects,
            req.sample_cap
        )
    }
    pub fn get(&self, req: &HttpRequest) -> Result<HttpResponse, String> {
        if !req.use_cache {
            return self.get_inner(req, None);
        }
        let key = Self::cache_key(req);
        // The waiter's own total budget: per-attempt timeout x
        // attempts plus the retry sleeps between them.
        let attempts = capped_attempts(req);
        let wait_deadline = budget_deadline(req.timeout, attempts, self.retry_sleep);
        loop {
            // Fast path: a previous leader already cached it.
            if let Some(r) = self.cache_get(&key) {
                return Ok(r);
            }
            let (flight, leader) = {
                let mut map = self.inflight.lock().unwrap_or_else(|e| e.into_inner());
                match map.get(&key) {
                    Some(f) => (f.clone(), false),
                    None => {
                        let f = std::sync::Arc::new(Flight::new());
                        map.insert(key.clone(), f.clone());
                        (f, true)
                    }
                }
            };
            if leader {
                // Guard prunes + finishes on Drop, including panic
                // unwind: a panicking leader must not poison the
                // key forever (waiters timing out on a flight that
                // never finishes, no new leader ever elected).
                struct LeaderGuard<'a> {
                    inflight: &'a Mutex<HashMap<String, std::sync::Arc<Flight>>>,
                    key: String,
                    flight: std::sync::Arc<Flight>,
                    // Leader's error, shared with waiters on drop.
                    // None on success — and on panic unwind, where
                    // waiters fall through to elect a new leader.
                    err: Option<String>,
                }
                impl Drop for LeaderGuard<'_> {
                    fn drop(&mut self) {
                        // Prune before waking waiters so a waiter
                        // that finds no cache entry can elect
                        // itself the next leader.
                        {
                            let mut map = self.inflight.lock().unwrap_or_else(|e| e.into_inner());
                            if map
                                .get(&self.key)
                                .is_some_and(|f| std::sync::Arc::ptr_eq(f, &self.flight))
                            {
                                map.remove(&self.key);
                            }
                        }
                        self.flight.finish(self.err.clone());
                    }
                }
                let mut guard = LeaderGuard {
                    inflight: &self.inflight,
                    key: key.clone(),
                    flight: flight.clone(),
                    err: None,
                };
                // The waiter's absolute deadline bounds even a
                // re-elected leader attempt: get_inner must not
                // re-arm a fresh full budget after a panic/evict.
                let result = self.get_inner(req, Some(wait_deadline));
                if let Err(e) = &result {
                    guard.err = Some(e.clone());
                }
                drop(guard);
                return result;
            }
            match flight.wait_until(wait_deadline) {
                None => return Err("singleflight wait timed out".into()),
                // M-2: share the leader's failure; do not re-run
                // the attempt chain as a new leader.
                Some(Some(err)) => return Err(err),
                Some(None) => {}
            }
            // Leader succeeded: loop to read the cache (or become
            // the next leader if the entry was already evicted).
            if Instant::now() >= wait_deadline {
                if let Some(r) = self.cache_get(&key) {
                    return Ok(r);
                }
                return Err("singleflight wait timed out".into());
            }
        }
    }
    fn cache_prune(c: &mut HttpCache) {
        // N-03: full retain+HashSet rebuild on every call held the
        // cache lock O(n) even when nothing expired. Skip the scan
        // while the earliest expiry is still in the future.
        let now = Instant::now();
        if c.2.is_some_and(|next| next > now) {
            return;
        }
        c.0.retain(|_, (_, exp, _)| *exp > now);
        let keys: std::collections::HashSet<String> = c.0.keys().cloned().collect();
        c.1.retain(|k| keys.contains(k));
        c.2 = c.0.values().map(|(_, exp, _)| *exp).min();
    }
    fn cache_get(&self, key: &str) -> Option<HttpResponse> {
        let mut c = self.cache.lock().unwrap_or_else(|e| e.into_inner());
        Self::cache_prune(&mut c);
        c.0.get(key).map(|(_, _, r)| r.clone())
    }
    fn get_inner(
        &self,
        req: &HttpRequest,
        outer_deadline: Option<Instant>,
    ) -> Result<HttpResponse, String> {
        let key = Self::cache_key(req);
        if req.use_cache {
            if let Some(r) = self.cache_get(&key) {
                return Ok(r);
            }
        }
        let mut last = String::new();
        let mut retry_after: Option<Duration> = None;
        // F-16: total budget for this call. A Retry-After wait
        // must not push the call past attempts*timeout + normal
        // backoffs (callers budget around that); a wait that
        // would overrun the remaining budget ends the call.
        let attempts = capped_attempts(req);
        let deadline = budget_deadline(req.timeout, attempts, self.retry_sleep);
        let deadline = outer_deadline.map_or(deadline, |d| d.min(deadline));
        for attempt in 0..attempts {
            if attempt > 0 {
                // ML-06: honor Retry-After over the fixed backoff.
                // A timed-out attempt consumes its full timeout
                // (plus scheduling slack), so requiring wait +
                // full timeout to fit made timeout retries never
                // fire. Instead the wait must leave some budget,
                // and the next attempt's timeout is capped to
                // what remains: total stays inside the budget.
                let wait = retry_after.take().unwrap_or(self.retry_sleep);
                let remain = deadline.saturating_duration_since(Instant::now());
                if wait >= remain {
                    break;
                }
                if !wait.is_zero() {
                    std::thread::sleep(wait);
                }
            }
            let remain = deadline.saturating_duration_since(Instant::now());
            if remain.is_zero() {
                // Low: attempt 0 with an already-expired outer
                // deadline (or zero timeout) ran a full attempt
                // past the deadline; the cap below was skipped
                // exactly when remain was zero.
                if last.is_empty() {
                    last = "timeout".into();
                }
                break;
            }
            let mut attempt_req = req.clone();
            attempt_req.timeout = req.timeout.min(remain);
            match self.inner.get(&attempt_req) {
                Ok(mut r) => {
                    if r.body.len() > req.cap_bytes {
                        r.body = r.body[..req.cap_bytes].into();
                        if !req.sample_cap {
                            r.complete = false;
                        }
                    }
                    if (400..500).contains(&r.status) && r.status != 429 {
                        // Terminal status wins over truncation:
                        // retrying a truncated 404 loses HTTP 404.
                        return Err(format!("HTTP {}", r.status));
                    }
                    if !r.complete {
                        // Truncated body is never a success (fail-closed):
                        // retry like a transport error, never cache/return.
                        last = "incomplete response body".into();
                        continue;
                    }
                    if r.status < 200 {
                        // L-2: 1xx residue (100/101) or a bogus 0
                        // is not the target resource: retry like a
                        // transport error, never cache/return.
                        last = format!("HTTP {}", r.status);
                        continue;
                    }
                    if r.status == 429 || r.status >= 500 {
                        // L-09: upstream body never enters the error
                        // string (JSON err / terminal noise).
                        last = format!("HTTP {}", r.status);
                        if let Some(secs) = r.header("retry-after").and_then(|v| {
                            let v = v.trim();
                            v.parse::<u64>().ok().or_else(|| retry_after_date_secs(v))
                        }) {
                            if secs > 10 {
                                // Respect a long Retry-After by not
                                // retrying inside this call at all.
                                return Err(last);
                            }
                            retry_after = Some(Duration::from_secs(secs));
                        }
                        continue;
                    }
                    if r.status >= 400 {
                        return Err(format!("HTTP {}", r.status));
                    }
                    if (300..400).contains(&r.status) {
                        // Redirect residue (3xx without a followed
                        // Location): never a success, never cached.
                        // The body is not the target resource.
                        last = format!("HTTP {}: redirect not followed", r.status);
                        continue;
                    }
                    if req.use_cache {
                        let mut c = self.cache.lock().unwrap_or_else(|e| e.into_inner());
                        if !c.0.contains_key(&key) {
                            while c.0.len() >= 256 {
                                match c.1.pop_front() {
                                    Some(old) => {
                                        c.0.remove(&old);
                                    }
                                    None => break,
                                }
                            }
                            c.1.push_back(key.clone());
                        }
                        let exp = Instant::now() + Duration::from_secs(300);
                        c.2 = Some(c.2.map_or(exp, |n| n.min(exp)));
                        // OPT-15: every store is a new content
                        // generation, even if the bytes happen to
                        // be identical to the evicted entry's.
                        r.cache_gen = NEXT_CACHE_GEN
                            .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
                            .max(1);
                        c.0.insert(key, (req.url.clone(), exp, r.clone()));
                    }
                    return Ok(r);
                }
                Err(e) => last = truncate(&e, 120),
            }
        }
        Err(last)
    }
    /// Raw status passthrough for _active_get-style callers (streaming/DoH):
    /// HTTP error codes are data, not transport failure.
    pub fn get_raw(&self, req: &HttpRequest) -> Result<HttpResponse, String> {
        self.inner.get(req)
    }
    pub fn evict(&self, url: &str) {
        let mut c = self.cache.lock().unwrap_or_else(|e| e.into_inner());
        // Exact URL match: prefix matching evicted ".../a|b" on evict(".../a").
        let now = Instant::now();
        c.0.retain(|_, (u, exp, _)| *exp > now && u != url);
        let keys: std::collections::HashSet<String> = c.0.keys().cloned().collect();
        c.1.retain(|k| keys.contains(k));
        c.2 = c.0.values().map(|(_, exp, _)| *exp).min();
    }
    pub fn cache_len(&self) -> usize {
        let mut c = self.cache.lock().unwrap_or_else(|e| e.into_inner());
        Self::cache_prune(&mut c);
        c.0.len()
    }
}
/// Retry-After HTTP-date (IMF-fixdate) -> seconds from now.
fn retry_after_date_secs(v: &str) -> Option<u64> {
    // "Wed, 25 Dec 2026 00:00:00 GMT" (IMF-fixdate). Every field
    // is range-checked before arithmetic: an unbounded year
    // overflowed days*86400 (panic in debug, wrap in release,
    // turning a far-future Retry-After into an immediate retry).
    let mut it = v.split_whitespace();
    match it.next()? {
        "Mon," | "Tue," | "Wed," | "Thu," | "Fri," | "Sat," | "Sun," => {}
        _ => return None,
    }
    let day_s = it.next()?;
    let day: i64 = day_s.parse().ok()?;
    let mon = match it.next()? {
        "Jan" => 1,
        "Feb" => 2,
        "Mar" => 3,
        "Apr" => 4,
        "May" => 5,
        "Jun" => 6,
        "Jul" => 7,
        "Aug" => 8,
        "Sep" => 9,
        "Oct" => 10,
        "Nov" => 11,
        "Dec" => 12,
        _ => return None,
    };
    let year_s = it.next()?;
    if year_s.len() != 4 || !year_s.bytes().all(|b| b.is_ascii_digit()) {
        // A far-future date in any other shape still means
        // "do not retry soon" if it parses as a huge year.
        if year_s.bytes().all(|b| b.is_ascii_digit()) && year_s.len() > 4 {
            return Some(u64::MAX);
        }
        return None;
    }
    let year: i64 = year_s.parse().ok()?;
    let hms: Vec<&str> = it.next()?.split(':').collect();
    if hms.len() != 3
        || hms
            .iter()
            .any(|x| x.len() != 2 || !x.bytes().all(|b| b.is_ascii_digit()))
    {
        return None;
    }
    let (h, mi, sec): (i64, i64, i64) = (
        hms[0].parse().ok()?,
        hms[1].parse().ok()?,
        hms[2].parse().ok()?,
    );
    if it.next()? != "GMT" || it.next().is_some() {
        return None;
    }
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let dim = [
        31,
        if leap { 29 } else { 28 },
        31,
        30,
        31,
        30,
        31,
        31,
        30,
        31,
        30,
        31,
    ][(mon - 1) as usize];
    if !(1..=dim).contains(&day) || h > 23 || mi > 59 || sec > 60 {
        return None;
    }
    // days-from-civil (Howard Hinnant algorithm); year is
    // 4-digit so every product is far inside i64.
    let y = if mon <= 2 { year - 1 } else { year };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = (mon + 9) % 12;
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146097 + doe - 719468;
    let target = days * 86400 + h * 3600 + mi * 60 + sec;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()?
        .as_secs() as i64;
    Some(target.saturating_sub(now).max(0) as u64)
}
/// _decode_body: charset parameter must start at a parameter
/// boundary (x-charset must not match); quoted values allowed.
/// encoding_rs (WHATWG) covers the common labels; iso-8859-1 and
/// utf-32 are patched to Python codec semantics (WHATWG maps
/// iso-8859-1 to windows-1252 and lacks utf-32).
/// windows-1252 byte -> char (Python cp1252 semantics:
/// undefined slots 81/8D/8F/90/9D -> U+FFFD).
fn cp1252_char(b: u8) -> char {
    match b {
        0x80 => '\u{20ac}',
        0x81 | 0x8d | 0x8f | 0x90 | 0x9d => '\u{fffd}',
        0x82 => '\u{201a}',
        0x83 => '\u{0192}',
        0x84 => '\u{201e}',
        0x85 => '\u{2026}',
        0x86 => '\u{2020}',
        0x87 => '\u{2021}',
        0x88 => '\u{02c6}',
        0x89 => '\u{2030}',
        0x8a => '\u{0160}',
        0x8b => '\u{2039}',
        0x8c => '\u{0152}',
        0x8e => '\u{017d}',
        0x91 => '\u{2018}',
        0x92 => '\u{2019}',
        0x93 => '\u{201c}',
        0x94 => '\u{201d}',
        0x95 => '\u{2022}',
        0x96 => '\u{2013}',
        0x97 => '\u{2014}',
        0x98 => '\u{02dc}',
        0x99 => '\u{2122}',
        0x9a => '\u{0161}',
        0x9b => '\u{203a}',
        0x9c => '\u{0153}',
        0x9e => '\u{017e}',
        0x9f => '\u{0178}',
        _ => b as char,
    }
}
pub fn decode_body(raw: &[u8], content_type: &str) -> String {
    let lower = content_type.to_ascii_lowercase();
    let mut charset: Option<String> = None;
    // Quote-aware ';' split: a quoted note="x;charset=..." must
    // not be misread as a charset parameter.
    let mut parts: Vec<String> = Vec::new();
    let mut cur = String::new();
    let mut in_q = false;
    let mut chars = lower.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            // Quoted-pair: \" inside quotes is not a boundary, so
            // note="a\";charset=..." cannot smuggle a charset.
            '\\' if in_q => {
                cur.push(c);
                if let Some(n) = chars.next() {
                    cur.push(n);
                }
            }
            '"' => {
                in_q = !in_q;
                cur.push(c);
            }
            ';' if !in_q => {
                parts.push(std::mem::take(&mut cur));
            }
            _ => cur.push(c),
        }
    }
    parts.push(cur);
    for (i, part) in parts.iter().enumerate() {
        let part = part.trim();
        if i == 0 && !part.starts_with("charset") {
            continue;
        }
        if let Some(v) = part.strip_prefix("charset") {
            if let Some(v) = v.trim_start().strip_prefix('=') {
                charset = Some(
                    v.trim()
                        .trim_matches('"')
                        .split_whitespace()
                        .next()
                        .unwrap_or("")
                        .to_string(),
                );
            }
        }
    }
    // Python codec semantics (baseline raw.decode(cs, "replace")):
    // WHATWG/encoding_rs diverges for ascii (->windows-1252),
    // iso-8859-1 (->windows-1252), utf-16/32 BOM handling, and lacks
    // utf-32, so those families are decoded manually. Alias matching
    // is separator-insensitive like Python's codec lookup.
    let norm: String = charset
        .as_deref()
        .unwrap_or("")
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .collect();
    match norm.as_str() {
        "" | "utf8" => String::from_utf8_lossy(raw).into_owned(),
        // Python utf-8-sig: strip one leading BOM, keep inner BOMs.
        "utf8sig" => String::from_utf8_lossy(raw.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(raw))
            .into_owned(),
        "ascii" | "usascii" | "646" | "isoir6" | "csascii" | "cp367" | "ibm367" | "ansix341968"
        | "ansix341986" | "iso646us" | "iso646irv1991" | "us" => raw
            .iter()
            .map(|b| if *b < 0x80 { *b as char } else { '\u{fffd}' })
            .collect(),
        "iso88591" | "iso8859" | "latin1" | "latin" | "l1" | "8859" | "cp819" | "ibm819"
        | "csisolatin1" | "iso885911987" | "isoir100" => raw.iter().map(|b| *b as char).collect(),
        "utf32" | "u32" => decode_utf32(raw, None),
        "utf32le" => decode_utf32(raw, Some(true)),
        "utf32be" => decode_utf32(raw, Some(false)),
        "utf16" | "u16" => decode_utf16(raw, None),
        "utf16le" => decode_utf16(raw, Some(true)),
        "utf16be" => decode_utf16(raw, Some(false)),
        "windows1252" | "cp1252" | "xcp1252" => {
            // Python cp1252: undefined bytes -> U+FFFD (WHATWG
            // maps them to C1 controls instead). OPT: static
            // mapping for the 0x80..0xA0 window (identity
            // elsewhere) instead of one encoding_rs decode call
            // per byte (millions on a large body).
            raw.iter().map(|b| cp1252_char(*b)).collect()
        }
        _ => match charset
            .as_deref()
            .and_then(|cs| encoding_rs::Encoding::for_label(cs.as_bytes()))
        {
            // decode_without_bom_handling: Python keeps a BOM as
            // U+FEFF for explicit encodings; encoding_rs decode()
            // would strip it and hide lock-region text differences.
            Some(enc) => enc.decode_without_bom_handling(raw).0.into_owned(),
            None => String::from_utf8_lossy(raw).into_owned(),
        },
    }
}

/// Python utf-32/utf-32le/utf-32be with errors="replace": generic
/// form sniffs+strips BOM (default LE), explicit endian keeps BOM as
/// U+FEFF; residual partial unit and invalid scalars -> one U+FFFD.
fn decode_utf32(raw: &[u8], endian: Option<bool>) -> String {
    let (le, body) = match endian {
        Some(le) => (le, raw),
        None if raw.starts_with(&[0xFF, 0xFE, 0, 0]) => (true, &raw[4..]),
        None if raw.starts_with(&[0, 0, 0xFE, 0xFF]) => (false, &raw[4..]),
        None => (true, raw),
    };
    let mut out = String::new();
    let (chunks, residual) = body.as_chunks::<4>();
    for c in chunks {
        let v = if le {
            u32::from_le_bytes(*c)
        } else {
            u32::from_be_bytes(*c)
        };
        out.push(char::from_u32(v).unwrap_or('\u{fffd}'));
    }
    if !residual.is_empty() {
        out.push('\u{fffd}');
    }
    out
}

/// Python utf-16/utf-16le/utf-16be with errors="replace" (same BOM
/// rules as utf-32; surrogate pairs combine, lone surrogates and a
/// residual byte become U+FFFD).
fn decode_utf16(raw: &[u8], endian: Option<bool>) -> String {
    let (le, body) = match endian {
        Some(le) => (le, raw),
        None if raw.starts_with(&[0xFF, 0xFE]) => (true, &raw[2..]),
        None if raw.starts_with(&[0xFE, 0xFF]) => (false, &raw[2..]),
        None => (true, raw),
    };
    let unit = |c: &[u8; 2]| {
        if le {
            u16::from_le_bytes(*c)
        } else {
            u16::from_be_bytes(*c)
        }
    };
    let (chunks, residual) = body.as_chunks::<2>();
    let units: Vec<u16> = chunks.iter().map(unit).collect();
    let mut out = String::new();
    let mut i = 0;
    while i < units.len() {
        let u = units[i];
        if (0xD800..0xDC00).contains(&u) {
            if i + 1 < units.len() && (0xDC00..0xE000).contains(&units[i + 1]) {
                let v = 0x10000 + (((u as u32 - 0xD800) << 10) | (units[i + 1] as u32 - 0xDC00));
                out.push(char::from_u32(v).unwrap_or('\u{fffd}'));
                i += 2;
            } else {
                out.push('\u{fffd}');
                i += 1;
            }
        } else if (0xDC00..0xE000).contains(&u) {
            out.push('\u{fffd}');
            i += 1;
        } else {
            out.push(char::from_u32(u as u32).unwrap_or('\u{fffd}'));
            i += 1;
        }
    }
    if !residual.is_empty() {
        out.push('\u{fffd}');
    }
    out
}
/// Socket timeouts must never be ZERO: set_read_timeout(ZERO) errors
/// (ignored at most call sites) and leaves the previous/blocking
/// timeout in place, hanging past the deadline. Clamp to 1ms; the
/// caller's deadline check then fires.
pub fn nonzero_timeout(d: Duration) -> Duration {
    d.max(Duration::from_millis(1))
}

/// TcpStream wrapper enforcing a total deadline on every read and
/// write: each operation shrinks the socket timeout to the time
/// remaining, and an expired deadline errors immediately. A fixed
/// per-read socket timeout is NOT a total deadline — a slow-drip
/// peer (1 byte per timeout/2) resets it forever, which leaked
/// abandoned TLS-handshake workers past their caller's deadline
/// (measured 2026-12-13: socket still open 3.3s after a 600ms
/// deadline). Wrap the socket before handing it to rustls or any
/// read_exact loop.
pub struct DeadlineStream {
    sock: std::net::TcpStream,
    deadline: Instant,
}
impl DeadlineStream {
    pub fn new(sock: std::net::TcpStream, deadline: Instant) -> Self {
        Self { sock, deadline }
    }
    pub fn set_read_timeout(&self, t: Option<Duration>) -> std::io::Result<()> {
        self.sock.set_read_timeout(t)
    }
    pub fn set_write_timeout(&self, t: Option<Duration>) -> std::io::Result<()> {
        self.sock.set_write_timeout(t)
    }
    fn arm(&self) -> std::io::Result<()> {
        let remain = self
            .deadline
            .checked_duration_since(Instant::now())
            .filter(|d| !d.is_zero())
            .ok_or_else(|| {
                std::io::Error::new(std::io::ErrorKind::TimedOut, "deadline exceeded")
            })?;
        let t = nonzero_timeout(remain);
        self.sock.set_read_timeout(Some(t))?;
        self.sock.set_write_timeout(Some(t))
    }
}
impl std::io::Read for DeadlineStream {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.arm()?;
        self.sock.read(buf)
    }
}
impl std::io::Write for DeadlineStream {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.arm()?;
        self.sock.write(buf)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.sock.flush()
    }
}
/// F-01: HttpClient error strings are exactly `HTTP {code}` (no colon);
/// consumers must match the code on a boundary, never `HTTP {code}:`
/// (that prefix never occurs and clean-IP 404s read as failures).
/// A trailing `: detail` / ` detail` from other producers is accepted.
pub fn is_http_status(err: &str, code: u16) -> bool {
    let Some(rest) = err.strip_prefix("HTTP ") else {
        return false;
    };
    let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
    if digits.parse::<u16>() != Ok(code) {
        return false;
    }
    matches!(
        rest[digits.len()..].chars().next(),
        None | Some(':') | Some(' ')
    )
}

pub fn truncate(s: &str, n: usize) -> String {
    s.chars().take(n).collect()
}

/// Offline mock transport for tests / replay: exact-URL canned responses,
/// records every request so tests can assert zero new endpoints.
pub struct MockTransport {
    pub routes: HashMap<String, Result<HttpResponse, String>>,
    pub seen: Mutex<Vec<HttpRequest>>,
}
impl MockTransport {
    pub fn new() -> Self {
        Self {
            routes: HashMap::new(),
            seen: Mutex::new(Vec::new()),
        }
    }
    pub fn route(mut self, url: &str, status: u16, body: &str) -> Self {
        self.routes.insert(
            url.into(),
            Ok(HttpResponse {
                status,
                final_url: url.into(),
                headers: vec![],
                body: body.as_bytes().to_vec().into(),
                complete: true,
                cache_gen: 0,
            }),
        );
        self
    }
    pub fn seen_urls(&self) -> Vec<String> {
        // Sweep-A A10: same poison tolerance as get() below.
        self.seen
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .map(|r| r.url.clone())
            .collect()
    }
}
impl Default for MockTransport {
    fn default() -> Self {
        Self::new()
    }
}
impl Transport for MockTransport {
    fn get(&self, req: &HttpRequest) -> Result<HttpResponse, String> {
        self.seen
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(req.clone());
        self.routes
            .get(&req.url)
            .cloned()
            .unwrap_or_else(|| Err(format!("mock: no route for {}", req.url)))
    }
}

/// `_q_ip`: single implementation in leg-scoring (D-4).
pub use acheck_leg_scoring::ip::q_ip;
// D-1: transport::parse_asn deleted (no callers; diverged from
// value::parse_asn on integral floats and As/aS prefixes).

#[cfg(test)]
mod opt15_cache_gen_tests {
    use super::*;
    #[test]
    fn cache_gen_stable_on_hit_new_after_evict_zero_uncached() {
        let mock = MockTransport::new().route("https://example.invalid/list", 200, "body");
        let client = HttpClient::new(mock);
        let req = HttpRequest::get("https://example.invalid/list");
        let first = client.get(&req).unwrap();
        assert_ne!(first.cache_gen, 0, "stored response carries a gen");
        let hit = client.get(&req).unwrap();
        assert_eq!(hit.cache_gen, first.cache_gen, "cache hit keeps gen");
        assert_eq!(client.inner.seen_urls().len(), 1, "second get was a hit");
        client.evict("https://example.invalid/list");
        let refetched = client.get(&req).unwrap();
        assert_ne!(refetched.cache_gen, 0);
        assert_ne!(
            refetched.cache_gen, first.cache_gen,
            "re-store after evict is a new generation"
        );
        let mut uncached = HttpRequest::get("https://example.invalid/list");
        uncached.use_cache = false;
        assert_eq!(client.get(&uncached).unwrap().cache_gen, 0);
    }
}

#[cfg(test)]
mod decode_neon4_tests {
    use super::decode_body;
    fn ct(cs: &str) -> String {
        format!("text/html; charset={cs}")
    }
    #[test]
    fn ascii_and_latin1_aliases_match_python() {
        for cs in ["ascii", "us-ascii", "US-ASCII", "iso-ir-6"] {
            assert_eq!(
                decode_body(&[0x41, 0x80, 0xFF], &ct(cs)),
                "A\u{fffd}\u{fffd}",
                "{cs}"
            );
        }
        for cs in [
            "iso-8859-1",
            "iso8859-1",
            "iso8859",
            "iso_8859-1",
            "iso_8859_1",
            "latin1",
            "latin-1",
            "l1",
            "8859",
            "cp819",
        ] {
            assert_eq!(decode_body(&[0x80, 0xE9], &ct(cs)), "\u{80}\u{e9}", "{cs}");
        }
    }
    #[test]
    fn utf32_bom_residual_aliases_match_python() {
        let a_le = [0x41, 0, 0, 0];
        assert_eq!(decode_body(&a_le, &ct("utf-32")), "A");
        assert_eq!(decode_body(&a_le, &ct("utf32")), "A");
        assert_eq!(decode_body(&a_le, &ct("utf_32")), "A");
        // generic utf-32: BOM selects endian and is stripped
        assert_eq!(
            decode_body(&[0xFF, 0xFE, 0, 0, 0x41, 0, 0, 0], &ct("utf-32")),
            "A"
        );
        assert_eq!(
            decode_body(&[0, 0, 0xFE, 0xFF, 0, 0, 0, 0x41], &ct("utf-32")),
            "A"
        );
        // explicit endian: BOM is a real U+FEFF (Python semantics)
        assert_eq!(
            decode_body(&[0xFF, 0xFE, 0, 0, 0x41, 0, 0, 0], &ct("utf-32le")),
            "\u{feff}A"
        );
        assert_eq!(
            decode_body(&[0, 0, 0xFE, 0xFF, 0, 0, 0, 0x41], &ct("utf-32be")),
            "\u{feff}A"
        );
        // residual partial unit -> one replacement char
        assert_eq!(
            decode_body(&[0x41, 0, 0, 0, 0x42], &ct("utf-32")),
            "A\u{fffd}"
        );
        assert_eq!(decode_body(&[0x41, 0, 0], &ct("utf-32")), "\u{fffd}");
        // invalid scalar (surrogate / >10FFFF) -> replacement
        assert_eq!(
            decode_body(&[0x00, 0xD8, 0, 0], &ct("utf-32le")),
            "\u{fffd}"
        );
        assert_eq!(
            decode_body(&[0xFF, 0xFF, 0x11, 0x00], &ct("utf-32le")),
            "\u{fffd}"
        );
    }
    #[test]
    fn bom_handling_matches_python() {
        // utf-8 BOM preserved; utf-16 generic BOM stripped+endian;
        // explicit utf-16le BOM preserved; residual/surrogates replaced.
        assert_eq!(
            decode_body(&[0xEF, 0xBB, 0xBF, 0x41], &ct("utf-8")),
            "\u{feff}A"
        );
        assert_eq!(decode_body(&[0xFF, 0xFE, 0x41, 0], &ct("utf-16")), "A");
        assert_eq!(decode_body(&[0xFE, 0xFF, 0, 0x41], &ct("utf-16")), "A");
        assert_eq!(
            decode_body(&[0xFF, 0xFE, 0x41, 0], &ct("utf-16le")),
            "\u{feff}A"
        );
        assert_eq!(decode_body(&[0x41, 0, 0x42], &ct("utf-16")), "A\u{fffd}");
        assert_eq!(
            decode_body(&[0x3D, 0xD8, 0x00, 0xDE], &ct("utf-16le")),
            "\u{1f600}"
        );
        assert_eq!(
            decode_body(&[0x3D, 0xD8, 0x41, 0], &ct("utf-16le")),
            "\u{fffd}A"
        );
    }

    #[test]
    fn neon5_utf8sig_and_python_aliases() {
        // Python: utf-8-sig strips a leading BOM only.
        assert_eq!(
            decode_body(&[0xEF, 0xBB, 0xBF, 0x41], &ct("utf-8-sig")),
            "A"
        );
        assert_eq!(decode_body(b"A", &ct("utf-8-sig")), "A");
        assert_eq!(
            decode_body(&[0x41, 0xEF, 0xBB, 0xBF, 0x42], &ct("utf-8-sig")),
            "A\u{feff}B"
        );
        // Python codecs.lookup: latin/ibm819/csisolatin1 -> iso8859-1;
        // csascii/cp367 -> ascii (measured 2026-12-11).
        for cs in ["latin", "ibm819", "csisolatin1"] {
            assert_eq!(decode_body(&[0x80, 0xE9], &ct(cs)), "\u{80}\u{e9}", "{cs}");
        }
        for cs in ["csascii", "cp367"] {
            assert_eq!(decode_body(&[0x41, 0x80], &ct(cs)), "A\u{fffd}", "{cs}");
        }
    }
    #[test]
    fn neon5_multibyte_malformed_counts_match_python() {
        // WHATWG (encoding_rs) vs Python replace counts, measured
        // 2026-12-11 on truncated/invalid sequences: identical.
        let cases: &[(&str, &[u8], &str)] = &[
            ("gbk", &[0x81, 0x40, 0x81], "\u{4e02}\u{fffd}"),
            ("gbk", &[0x81, 0x3F, 0x81, 0x40], "\u{fffd}?\u{4e02}"),
            ("gb18030", &[0x81, 0x30, 0x81], "\u{fffd}"),
            ("big5", &[0xA4, 0x40, 0xA4], "\u{4e00}\u{fffd}"),
            ("shift_jis", &[0x82, 0xA0, 0x82], "\u{3042}\u{fffd}"),
            ("shift_jis", &[0x82, 0x20], "\u{fffd} "),
            ("euc-jp", &[0xA4, 0xA2, 0xA4], "\u{3042}\u{fffd}"),
            ("euc-kr", &[0xB0, 0xA1, 0xB0], "\u{ac00}\u{fffd}"),
            ("euc-kr", &[0xB0, 0x20], "\u{fffd} "),
        ];
        for (cs, raw, want) in cases {
            assert_eq!(decode_body(raw, &ct(cs)), *want, "{cs} {raw:02x?}");
        }
    }
    #[test]
    fn neon5_utf8_malformed_counts_match_python() {
        // Python utf-8 replace counts (measured): maximal-subpart style.
        let cases: &[(&[u8], &str)] = &[
            (&[0xE2, 0x82], "\u{fffd}"),
            (&[0xF0, 0x9F, 0x92], "\u{fffd}"),
            (&[0xE2, 0x61], "\u{fffd}a"),
            (&[0xED, 0xA0, 0x80], "\u{fffd}\u{fffd}\u{fffd}"),
            (&[0xC0, 0xAF], "\u{fffd}\u{fffd}"),
            (&[0xF0, 0x28, 0x8C, 0x28], "\u{fffd}(\u{fffd}("),
        ];
        for (raw, want) in cases {
            assert_eq!(decode_body(raw, &ct("utf-8")), *want, "{raw:02x?}");
        }
    }
}

#[cfg(test)]
mod audit3_singleflight_tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct PanicOnce {
        calls: AtomicUsize,
    }
    impl Transport for PanicOnce {
        fn get(&self, req: &HttpRequest) -> Result<HttpResponse, String> {
            if self.calls.fetch_add(1, Ordering::SeqCst) == 0 {
                panic!("transport boom");
            }
            Ok(HttpResponse {
                status: 200,
                final_url: req.url.clone(),
                headers: vec![],
                body: b"ok".to_vec().into(),
                complete: true,
                cache_gen: 0,
            })
        }
    }

    #[test]
    fn leader_panic_does_not_poison_key_forever() {
        let client = HttpClient::new(PanicOnce {
            calls: AtomicUsize::new(0),
        });
        let mut req = HttpRequest::get("https://example.com/");
        req.timeout = Duration::from_millis(300);
        req.attempts = 1;
        // First call: leader panics inside the transport.
        let first = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| client.get(&req)));
        assert!(first.is_err(), "first call should surface the panic");
        // Second call on the same key must elect a fresh leader and
        // succeed, not wait out its budget on a flight that will
        // never finish (permanent per-key poison).
        let t0 = Instant::now();
        let r = client
            .get(&req)
            .expect("same key must recover after leader panic");
        assert_eq!(&*r.body, b"ok");
        assert!(
            t0.elapsed() < Duration::from_millis(300),
            "recovery waited out the waiter budget: {:?}",
            t0.elapsed()
        );
    }
}

#[cfg(test)]
mod cache_key_tests {
    use super::*;
    struct Dummy;
    impl Transport for Dummy {
        fn get(&self, _req: &HttpRequest) -> Result<HttpResponse, String> {
            Err("unused".into())
        }
    }
    #[test]
    fn sha256_known_vectors() {
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        // Multi-block (>64B) vector.
        assert_eq!(
            sha256_hex(&[b'a'; 1000]),
            "41edece42d63e8d9bf515a9ba6932e1c20cbc9f5a5d134645adb5db1b9737ea3"
        );
    }
    #[test]
    fn supp11_cache_key_header_name_case_insensitive() {
        let mut a = HttpRequest::get("https://example.com/");
        a.headers = vec![
            ("Cookie".into(), "sid=1".into()),
            ("X-Keep".into(), "yes".into()),
        ];
        let mut b = HttpRequest::get("https://example.com/");
        b.headers = vec![
            ("cookie".into(), "sid=1".into()),
            ("x-keep".into(), "yes".into()),
        ];
        assert_eq!(
            HttpClient::<Dummy>::cache_key(&a),
            HttpClient::<Dummy>::cache_key(&b)
        );
        // Different credential value still isolates.
        b.headers[0].1 = "sid=2".into();
        assert_ne!(
            HttpClient::<Dummy>::cache_key(&a),
            HttpClient::<Dummy>::cache_key(&b)
        );
    }
}

#[cfg(test)]
mod neon41710_a_tests {
    use super::*;
    #[test]
    fn opt_cp1252_static_matches_encoding_rs() {
        for b in 0u16..=255 {
            let b = b as u8;
            let want = match b {
                0x81 | 0x8d | 0x8f | 0x90 | 0x9d => '\u{fffd}',
                _ => encoding_rs::WINDOWS_1252
                    .decode_without_bom_handling(&[b])
                    .0
                    .chars()
                    .next()
                    .unwrap(),
            };
            assert_eq!(cp1252_char(b), want, "byte {b:#04x}");
        }
        assert_eq!(
            decode_body(&[0x93, b'a', 0x94], "text/html; charset=windows-1252"),
            "\u{201c}a\u{201d}"
        );
    }
}
