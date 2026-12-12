//! HTTP cache layer ported from acheck.py L1921-L1930, L2470-L2585
//! (`http_get` cache semantics, `_http_cache_evict`, `_per_key_lock`,
//! `_get_threat_list`, `_threat_net_index_for`, `_net_index_lookup`).
//!
//! The network fetch itself belongs to the network leg; this module owns
//! the cache state machine with an injectable monotonic clock (seconds,
//! f64 — same domain as Python `time.monotonic()`) so TTL/eviction are
//! unit-testable without sleeping.

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex};

pub const CACHE_TTL_SECS: f64 = 300.0;
pub const CACHE_MAX_ENTRIES: usize = 256;
pub const THREAT_LIST_CAP: usize = 16 * 1024 * 1024;
pub const UA_BROWSER: &str = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) \
AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";

/// Cache key: (url, sorted merged headers, cap). `cap=None` and an explicit
/// cap are distinct keys (S6-N1).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct CacheKey {
    pub url: String,
    pub headers: Vec<(String, String)>,
    pub cap: Option<usize>,
}

/// Header merge exactly as http_get: default UA, caller headers override,
/// then `tuple(sorted(h.items()))` (lexicographic by name, then value).
pub fn merge_headers(headers: Option<&[(String, String)]>) -> Vec<(String, String)> {
    let mut map: Vec<(String, String)> = vec![("User-Agent".to_string(), UA_BROWSER.to_string())];
    if let Some(hs) = headers {
        for (k, v) in hs {
            if let Some(slot) = map.iter_mut().find(|(ek, _)| ek == k) {
                slot.1 = v.clone();
            } else {
                map.push((k.clone(), v.clone()));
            }
        }
    }
    map.sort();
    map
}

pub fn cache_key(url: &str, headers: Option<&[(String, String)]>, cap: Option<usize>) -> CacheKey {
    CacheKey {
        url: url.to_string(),
        headers: merge_headers(headers),
        cap,
    }
}

/// FIFO cache: insertion-ordered, TTL per entry. Re-inserting an existing
/// key keeps its original position (Python dict assignment semantics).
#[derive(Debug, Default)]
pub struct HttpCache {
    entries: HashMap<CacheKey, (f64, String)>, // key -> (expires_at, data)
    order: VecDeque<CacheKey>,
}

impl HttpCache {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// http_get cache probe: hit iff present and `now < expires_at`;
    /// an expired entry is deleted on probe.
    pub fn get(&mut self, key: &CacheKey, now: f64) -> Option<String> {
        match self.entries.get(key) {
            Some((expires, data)) if now < *expires => Some(data.clone()),
            Some(_) => {
                self.remove(key);
                None
            }
            None => None,
        }
    }

    /// Insert after a successful fetch, with http_get's exact eviction
    /// loop: while non-empty, look at the oldest entry; stop only if it is
    /// unexpired AND len < MAX; otherwise evict it and repeat. (So expired
    /// entries behind an unexpired head survive until they reach the head,
    /// and a full cache evicts down to MAX-1 before inserting.)
    pub fn put(&mut self, key: CacheKey, data: String, now: f64) {
        while let Some(oldest) = self.order.front().cloned() {
            let expires = self.entries[&oldest].0;
            if expires > now && self.entries.len() < CACHE_MAX_ENTRIES {
                break;
            }
            self.remove(&oldest);
        }
        if !self.entries.contains_key(&key) {
            self.order.push_back(key.clone());
        }
        self.entries.insert(key, (now + CACHE_TTL_SECS, data));
    }

    fn remove(&mut self, key: &CacheKey) {
        self.entries.remove(key);
        if let Some(pos) = self.order.iter().position(|k| k == key) {
            self.order.remove(pos);
        }
    }

    /// `_http_cache_evict`: drop every cap variant for (url, merged headers).
    pub fn evict(&mut self, url: &str, headers: Option<&[(String, String)]>) {
        let merged = merge_headers(headers);
        let doomed: Vec<CacheKey> = self
            .entries
            .keys()
            .filter(|k| k.url == url && k.headers == merged)
            .cloned()
            .collect();
        for k in doomed {
            self.remove(&k);
        }
    }

    /// Keys in FIFO (insertion) order — for tests/diagnostics.
    pub fn keys_in_order(&self) -> Vec<CacheKey> {
        self.order.iter().cloned().collect()
    }
}

/// `_per_key_lock` singleflight registry: one lock per key, never pruned
/// (deleting a waited-on lock would break singleflight; bounded by the
/// distinct URLs/threat names one CLI process touches). Keys are strings;
/// callers namespace them ("threat\0name" vs cache-key debug form) the way
/// Python distinguishes ("threat", name) from (url, headers, cap).
#[derive(Debug, Default)]
pub struct PerKeyLocks {
    locks: Mutex<HashMap<String, Arc<Mutex<()>>>>,
}

impl PerKeyLocks {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn lock_for(&self, key: &str) -> Arc<Mutex<()>> {
        let mut map = self.locks.lock().unwrap_or_else(|e| e.into_inner());
        map.entry(key.to_string())
            .or_insert_with(|| Arc::new(Mutex::new(())))
            .clone()
    }

    pub fn registered(&self) -> usize {
        self.locks.lock().unwrap_or_else(|e| e.into_inner()).len()
    }
}

/// `_get_threat_list` state: parsed lists cached by name for the process
/// lifetime (no TTL). Empty parsed set is a valid cached value; parse
/// failure (None/exception in Python -> Err/None here) evicts the raw HTTP
/// cache entry and caches nothing.
#[derive(Debug)]
pub struct ThreatLists<T> {
    lists: HashMap<String, T>,
}

impl<T> Default for ThreatLists<T> {
    fn default() -> Self {
        ThreatLists {
            lists: HashMap::new(),
        }
    }
}

impl<T: Clone> ThreatLists<T> {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn get(&self, name: &str) -> Option<T> {
        self.lists.get(name).cloned()
    }

    /// Returns the cached list, or runs `fetch_parse` once. `fetch_parse`
    /// returns None for fetch failure (raw cache untouched, Python returns
    /// None before parsing) — model parse failure as
    /// `ThreatFetch::ParseFailed` to trigger HTTP-cache eviction.
    pub fn get_or_fetch(
        &mut self,
        name: &str,
        http_cache: &mut HttpCache,
        url: &str,
        fetch_parse: impl FnOnce() -> ThreatFetch<T>,
    ) -> Option<T> {
        if let Some(v) = self.lists.get(name) {
            return Some(v.clone());
        }
        match fetch_parse() {
            ThreatFetch::Parsed(v) => {
                self.lists.insert(name.to_string(), v.clone());
                Some(v)
            }
            ThreatFetch::FetchFailed => None,
            ThreatFetch::ParseFailed => {
                http_cache.evict(url, None);
                None
            }
        }
    }
}

pub enum ThreatFetch<T> {
    Parsed(T),
    FetchFailed,
    ParseFailed,
}

/// `_threat_net_index_for` + `_net_index_lookup`: collapse ranges
/// (overlapping AND adjacent merge, like `ipaddress.collapse_addresses`)
/// into sorted disjoint (starts, ends); lookup is bisect_right - 1.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetIndex {
    pub starts: Vec<u128>,
    pub ends: Vec<u128>,
}

pub fn build_net_index(mut nets: Vec<(u128, u128)>) -> NetIndex {
    // collapse_addresses sorts by network address then prefix length
    // (wider first for same start); with (start,end) ranges that is
    // start asc, end desc. Inverted ranges cannot come from ip_network.
    nets.retain(|(s, e)| s <= e);
    nets.sort_by(|a, b| a.0.cmp(&b.0).then(b.1.cmp(&a.1)));
    let mut starts: Vec<u128> = Vec::new();
    let mut ends: Vec<u128> = Vec::new();
    for (s, e) in nets {
        match ends.last_mut() {
            // overlap or adjacency (s == last_end + 1) merges
            Some(last_end) if s <= last_end.saturating_add(1) => {
                if e > *last_end {
                    *last_end = e;
                }
            }
            _ => {
                starts.push(s);
                ends.push(e);
            }
        }
    }
    NetIndex { starts, ends }
}

pub fn net_index_lookup(idx: &NetIndex, addr: u128) -> bool {
    let i = idx.starts.partition_point(|s| *s <= addr);
    i > 0 && addr <= idx.ends[i - 1]
}

/// Named net-index cache (`_threat_net_index`): built once per list name.
#[derive(Debug, Default)]
pub struct ThreatNetIndexes {
    map: HashMap<String, NetIndex>,
}

impl ThreatNetIndexes {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn get_or_build(&mut self, name: &str, nets: Vec<(u128, u128)>) -> &NetIndex {
        self.map
            .entry(name.to_string())
            .or_insert_with(|| build_net_index(nets))
    }
}

#[cfg(test)]
mod self_audit_tests {
    use super::*;
    #[test]
    fn per_key_locks_survive_registry_poison() {
        let locks = PerKeyLocks::new();
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _g = locks.locks.lock().unwrap();
            panic!("poison registry");
        }));
        // Must recover, not panic forever after one poisoned holder.
        let _l = locks.lock_for("k");
        assert_eq!(locks.registered(), 1);
    }
}
