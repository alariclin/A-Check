//! Split from main.rs (Neon review: 9 modules).
use super::*;

pub(crate) fn geo_dirs() -> Vec<std::path::PathBuf> {
    let mut out: Vec<std::path::PathBuf> = Vec::new();
    let mut push = |p: std::path::PathBuf| {
        if !out.contains(&p) {
            out.push(p);
        }
    };
    if let Ok(x) = std::env::var("XDG_CACHE_HOME") {
        if std::path::Path::new(&x).is_absolute() {
            push(std::path::Path::new(&x).join("acheck/geo"));
        }
    }
    // F-20: LOCALAPPDATA/APPDATA are Windows locations; honoring
    // them on Unix let a stray env var redirect the cache.
    #[cfg(windows)]
    for var in ["LOCALAPPDATA", "APPDATA"] {
        if let Ok(x) = std::env::var(var) {
            if std::path::Path::new(&x).is_absolute() {
                push(std::path::Path::new(&x).join("acheck").join("geo"));
            }
        }
    }
    let home = std::env::var("HOME")
        .ok()
        .filter(|h| std::path::Path::new(h).is_absolute())
        .map(std::path::PathBuf::from)
        .or_else(passwd_home);
    if let Some(h) = home {
        push(h.join(".cache/acheck/geo"));
    }
    out
}
/// F-20: HOME unset/relative (sudo, cron, service) fell through
/// to no cache dir at all; Python expanduser falls back to the
/// passwd entry, and so do we.
#[cfg(unix)]
fn passwd_home() -> Option<std::path::PathBuf> {
    // getpwuid_r, not getpwuid: the latter returns a pointer to a
    // static buffer another thread's lookup can overwrite between
    // the null check and the pw_dir copy (geo_dirs runs on worker
    // threads). Grow the scratch buffer on ERANGE, bounded.
    unsafe {
        let mut pwd: libc::passwd = std::mem::zeroed();
        let mut buf = vec![0u8; 1024];
        loop {
            let mut result: *mut libc::passwd = std::ptr::null_mut();
            let rc = libc::getpwuid_r(
                libc::getuid(),
                &mut pwd,
                buf.as_mut_ptr() as *mut libc::c_char,
                buf.len(),
                &mut result,
            );
            if rc == libc::ERANGE && buf.len() < 64 * 1024 {
                buf.resize(buf.len() * 2, 0);
                continue;
            }
            if rc != 0 || result.is_null() || pwd.pw_dir.is_null() {
                return None;
            }
            // Byte-exact: a non-UTF8 home must not be
            // lossy-mangled into a different directory.
            use std::os::unix::ffi::OsStrExt as _;
            let dir = std::ffi::CStr::from_ptr(pwd.pw_dir).to_bytes();
            let p = std::path::PathBuf::from(std::ffi::OsStr::from_bytes(dir));
            return if p.is_absolute() { Some(p) } else { None };
        }
    }
}
#[cfg(not(unix))]
fn passwd_home() -> Option<std::path::PathBuf> {
    std::env::var("USERPROFILE")
        .ok()
        .filter(|h| std::path::Path::new(h).is_absolute())
        .map(std::path::PathBuf::from)
}
pub(crate) fn geo_path() -> Option<std::path::PathBuf> {
    // Read path: first candidate that actually has a cache file.
    let dirs = geo_dirs();
    for d in &dirs {
        let p = d.join("geo-v1.bin.gz");
        if p.is_file() {
            return Some(p);
        }
    }
    // DS2: never fall back to an existing non-regular entry
    // (FIFO/device): opening it can block forever. First absent
    // candidate is the publish target; none absent => None.
    dirs.into_iter()
        .map(|d| d.join("geo-v1.bin.gz"))
        .find(|p| std::fs::symlink_metadata(p).is_err())
}
/// DS2: open only regular files without blocking on FIFOs
/// (O_NONBLOCK + fstat on Unix; metadata gate elsewhere).
fn open_regular_file(path: &std::path::Path) -> Option<std::fs::File> {
    #[cfg(unix)]
    let f = {
        use std::os::unix::fs::OpenOptionsExt as _;
        std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NONBLOCK)
            .open(path)
            .ok()?
    };
    #[cfg(not(unix))]
    let f = {
        if !path.is_file() {
            return None;
        }
        std::fs::File::open(path).ok()?
    };
    if f.metadata().map(|m| m.is_file()).unwrap_or(false) {
        Some(f)
    } else {
        None
    }
}
/// B-1: publish candidates. An existing cache file pins publishing
/// to its own directory (the read path); with no file yet, any
/// candidate is visible once published, so keep the full order.
fn geo_publish_dirs(
    dirs: Vec<std::path::PathBuf>,
    read_path: Option<&std::path::Path>,
) -> Vec<std::path::PathBuf> {
    if let Some(p) = read_path.filter(|p| p.is_file()) {
        if let Some(parent) = p.parent() {
            return vec![parent.to_path_buf()];
        }
    }
    dirs
}
/// Deterministic FNV-1a 64 (DefaultHasher is randomly seeded per
/// instance and must never name cross-process objects or fingerprints).
#[cfg(test)]
pub(crate) fn fnv1a64(data: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in data {
        h ^= *b as u64;
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    h
}
/// Fingerprint cap: the gz cache is ~7MiB; anything past 16MiB is
/// corrupt/misplaced and must not be fully read+hashed per query.
const GEO_FP_MAX_BYTES: u64 = 16 * 1024 * 1024;
fn geo_fp_reader(f: &mut std::fs::File) -> Option<(u64, u64)> {
    // Streamed FNV-1a in 64 KiB chunks: never buffer the whole file.
    use std::io::Read as _;
    if f.metadata().map(|m| m.len()).unwrap_or(0) > GEO_FP_MAX_BYTES {
        return None;
    }
    let (mut len, mut h) = (0u64, 0xcbf2_9ce4_8422_2325u64);
    let mut buf = [0u8; 65536];
    loop {
        let n = f.read(&mut buf).ok()?;
        if n == 0 {
            break;
        }
        len += n as u64;
        if len > GEO_FP_MAX_BYTES {
            return None;
        }
        for b in &buf[..n] {
            h ^= *b as u64;
            h = h.wrapping_mul(0x0000_0100_0000_01b3);
        }
    }
    Some((len, h))
}
fn geo_fp_of(path: &std::path::Path) -> Option<(u64, u64)> {
    geo_fp_reader(&mut open_regular_file(path)?)
}
type GeoSnapCell = Mutex<Option<(std::path::PathBuf, (u64, u64), Arc<GeoDb>)>>;
fn geo_snap_cell() -> &'static GeoSnapCell {
    static SNAP: OnceLock<GeoSnapCell> = OnceLock::new();
    SNAP.get_or_init(|| Mutex::new(None))
}
/// Poison-recovering lock: a panic while holding the snapshot cell
/// must not wedge every later geo_snapshot() into panicking too.
type GeoSnapGuard =
    std::sync::MutexGuard<'static, Option<(std::path::PathBuf, (u64, u64), Arc<GeoDb>)>>;
fn lock_snap() -> GeoSnapGuard {
    geo_snap_cell().lock().unwrap_or_else(|e| e.into_inner())
}
pub(crate) fn geo_snapshot() -> Option<Arc<GeoDb>> {
    // Content-hash-checked cache: a refresh landing mid-process (or a
    // corrupt file being replaced) is picked up, not pinned forever.
    // The hash is computed on every call (streamed, ~7 MiB): a stat
    // fingerprint (dev/ino/mtime/size) cannot see a same-size
    // replacement inside one mtime tick, and that stale-DB failure is
    // worse than the read. Unchanged content returns the cached DB
    // without reparsing.
    if replay_doc().is_some() {
        return None;
    }
    let path = geo_path()?;
    // Single handle for hash + parse (Neon5 A5 TOCTOU): hashing one
    // open and parsing a second could cache (old hash, new DB) when
    // a refresh rename lands between them. One handle pins the
    // inode, so the hash always describes the bytes parsed.
    use std::io::{Seek as _, SeekFrom};
    let mut file = open_regular_file(&path)?;
    let hash = geo_fp_reader(&mut file)?;
    {
        let g = lock_snap();
        if let Some((p, h, db)) = &*g {
            if *p == path && *h == hash {
                return Some(db.clone());
            }
        }
    }
    file.seek(SeekFrom::Start(0)).ok()?;
    let db = Arc::new(GeoDb::from_gzip_reader(std::io::BufReader::new(file)).ok()?);
    *lock_snap() = Some((path, hash, db.clone()));
    Some(db)
}
pub(crate) fn geo_stale() -> bool {
    let Some(path) = geo_path() else { return true };
    if !path.is_file() {
        return true;
    }
    if geo_snapshot().is_none() {
        return true;
    } // fresh but corrupt
    match std::fs::metadata(&path).and_then(|m| m.modified()) {
        Ok(t) => match t.elapsed() {
            Ok(e) => e.as_secs() > acheck_leg_scoring::geo::STALE_AFTER_SECONDS,
            // Future mtime: small clock skew counts as fresh; a
            // far-future stamp is corrupt and must not suppress
            // updates until that date arrives.
            Err(e) => e.duration().as_secs() > 24 * 3600,
        },
        Err(_) => true,
    }
}
pub(crate) fn geo_maybe_update(client: &HttpClient<AnyTransport>) {
    if geo_stale() {
        let _ = geo_update_sync(client);
    }
}
fn geo_fingerprint(path: &std::path::Path) -> Option<(u64, u64)> {
    geo_fp_of(path)
}
/// S08-02: another process refreshed iff the target now holds a
/// DIFFERENT, parseable DB. A deleted/corrupt target (fingerprint
/// None or unparseable) is not a refresh and must not report Ok.
fn geo_refreshed_by_other(target: &std::path::Path, before: &Option<(u64, u64)>) -> bool {
    match geo_fingerprint(target) {
        Some(fp) if Some(fp) != *before => open_regular_file(target)
            .map(|f| GeoDb::from_gzip_reader(std::io::BufReader::new(f)).is_ok())
            .unwrap_or(false),
        _ => false,
    }
}
/// S08-01: publish-side size cap mirrors the read-side fingerprint
/// cap; an oversized gz would be unreadable by geo_snapshot().
fn geo_gz_publishable(len: usize) -> bool {
    (len as u64) <= GEO_FP_MAX_BYTES
}

/// Synchronous refresh (baseline update_geo_file): DB-IP (month, prev only
/// on 404) else whole-source RIR fallback; sort+merge; per-family ASN
/// inheritance from old DB; real gzip; random temp + fsync + publish lock
/// + fingerprint recheck. Failure keeps old cache.
///
/// audit3 E-11: failure carries the per-source reason
/// ("dbip: ...; rir: ...", baseline update_geo_file shape)
/// instead of a generic unreachable/not-writable guess.
pub(crate) fn geo_update_sync(client: &HttpClient<AnyTransport>) -> Result<(), String> {
    use acheck_leg_scoring::geo::*;
    // Create the cache dir up front (baseline side effect): even a
    // failed refresh leaves the directory, so users can see where
    // the offline data lives.
    for dir in geo_dirs() {
        if std::fs::create_dir_all(&dir).is_ok() {
            break;
        }
    }
    let read_path = geo_path();
    let before = read_path.as_deref().and_then(geo_fingerprint);
    // Downloads happen outside the publish lock; the lock only covers
    // fingerprint recheck + inherit + build + publish (baseline).
    // Whole-update budget 120s (baseline UPDATE_TOTAL_BUDGET); each
    // fetch is direct (no env proxy, baseline ProxyHandler({})) and
    // bounded by min(60s, remaining budget).
    let deadline = std::time::Instant::now() + Duration::from_secs(UPDATE_TOTAL_BUDGET);
    let fetch = |url: &str| -> Result<(u16, Vec<u8>), String> {
        let remaining = deadline.saturating_duration_since(std::time::Instant::now());
        if remaining.is_zero() {
            return Err("geo update budget exhausted".into());
        }
        let mut r = HttpRequest::direct(url.to_string(), Family::Any);
        r.timeout = Duration::from_secs(60).min(remaining);
        r.cap_bytes = FETCH_MAX_BYTES;
        r.attempts = 1;
        // L-05: direct first; on failure retry via environment
        // proxy (proxy-only networks could never update geo data).
        let resp = match client.get_raw(&r) {
            Ok(resp) => resp,
            Err(e) => {
                if !crate::transport::env_proxy_detected_for(url) {
                    return Err(e);
                }
                let mut r2 = r.clone();
                r2.env_proxy_allowed = true;
                // F-20: proxy retry gets only the remaining
                // budget, not a fresh 60s past the deadline.
                let remain = deadline.saturating_duration_since(std::time::Instant::now());
                if remain.is_zero() {
                    return Err("geo update budget exhausted".into());
                }
                r2.timeout = Duration::from_secs(60).min(remain);
                client.get_raw(&r2)?
            }
        };
        if !resp.complete {
            return Err(format!("incomplete response from {url}"));
        }
        if std::time::Instant::now() > deadline {
            return Err("geo update budget exhausted".into());
        }
        Ok((resp.status, resp.body.to_vec()))
    };
    let (year, month) = current_ym();
    // DB-IP attempt: 404 -> previous month; other failure aborts DB-IP.
    // F-20: country and ASN must come from the same month;
    // mixing country@M with ASN@M-1 mislabels the source and
    // pairs ranges from different snapshots. DS2: the month loop
    // wraps BOTH endpoints — ASN 404 at month M (country already
    // published) retries country+ASN at M-1 instead of failing
    // the whole DB-IP source into the RIR fallback.
    let try_dbip_at = |tpl: &str, off: i32| -> Result<Option<Vec<u8>>, String> {
        let url = tpl.replace("{ym}", &ym(off, year, month));
        match fetch(&url) {
            Ok((200, body)) => Ok(Some(body)),
            Ok((404, _)) => Ok(None),
            Ok((status, _)) => Err(format!("HTTP {status} {url}")),
            Err(e) => Err(e),
        }
    };
    let dbip = (|| -> Result<(CcRanges, CcRanges, AsnRanges, AsnRanges, String), String> {
        let mut last_404 = String::new();
        for off in [0, 1] {
            let Some(country_raw) = try_dbip_at(DBIP_COUNTRY_URL, off)? else {
                last_404 = format!("HTTP 404 dbip country {}", ym(off, year, month));
                continue;
            };
            let Some(asn_raw) = try_dbip_at(DBIP_ASN_URL, off)? else {
                last_404 = format!("HTTP 404 dbip asn {}", ym(off, year, month));
                continue;
            };
            let (v4c, v6c) =
                parse_dbip_country(&country_raw).map_err(|e| format!("dbip country parse: {e}"))?;
            if v4c.is_empty() || v6c.is_empty() {
                return Err("dbip country ranges empty".into());
            }
            let (v4a, v6a) =
                parse_dbip_asn(&asn_raw).map_err(|e| format!("dbip asn parse: {e}"))?;
            if v4a.is_empty() && v6a.is_empty() {
                return Err("dbip asn ranges empty".into());
            }
            return Ok((
                v4c,
                v6c,
                v4a,
                v6a,
                format!("dbip-lite-{}", ym(off, year, month)),
            ));
        }
        Err(last_404)
    })();
    let from_dbip = dbip.is_ok();
    let (mut v4c, mut v6c, mut v4a, mut v6a, source) = match dbip {
        Ok((a, b, c, d, src)) => (a, b, c, d, src),
        Err(dbip_err) => {
            // RIR whole-source fallback: all five concurrently
            // (baseline _try_rir), any failure aborts the round.
            let fetched: Vec<Result<(u16, Vec<u8>), String>> = std::thread::scope(|sc| {
                let handles: Vec<_> = RIR_URLS
                    .iter()
                    .map(|(_, url)| sc.spawn(|| fetch(url)))
                    .collect();
                handles
                    .into_iter()
                    .map(|h| {
                        h.join()
                            .unwrap_or_else(|_| Err("rir fetch thread panicked".into()))
                    })
                    .collect()
            });
            let mut all4: CcRanges = Vec::new();
            let mut all6: CcRanges = Vec::new();
            for item in fetched {
                let raw = match item {
                    Ok((200, raw)) => raw,
                    Ok((status, _)) => return Err(format!("dbip: {dbip_err}; rir: HTTP {status}")),
                    Err(e) => return Err(format!("dbip: {dbip_err}; rir: {e}")),
                };
                let text = String::from_utf8_lossy(&raw);
                let (r4, r6, _) = parse_rir(&text);
                if r4.is_empty() && r6.is_empty() {
                    return Err(format!("dbip: {dbip_err}; rir: empty delegated ranges"));
                }
                all4.extend(r4);
                all6.extend(r6);
            }
            if all4.is_empty() || all6.is_empty() {
                return Err(format!("dbip: {dbip_err}; rir: empty delegated ranges"));
            }
            (
                all4,
                all6,
                Vec::new(),
                Vec::new(),
                format!("rir-delegated-{}", &providers::now_iso()[..10]),
            )
        }
    };
    // merge() requires sorted input; concatenated RIR files are not.
    v4c.sort();
    v6c.sort();
    v4a.sort();
    v6a.sort();
    v4c = merge(v4c);
    v6c = merge(v6c);
    v4a = merge(v4a);
    v6a = merge(v6a);
    // S08-04: the 120s budget bounds the whole round, not only
    // downloads: re-check after parse/sort/merge before locking.
    if std::time::Instant::now() >= deadline {
        return Err("geo update budget exhausted".into());
    }
    // Choose a writable publish dir + take its lock (critical section).
    // B-1: when a cache file already exists, publish ONLY into its
    // directory. Falling through to a later candidate (lock held /
    // probe failed) landed the update where geo_path() never looks,
    // so every round re-downloaded and the update stayed invisible.
    // Fail this round instead; the next round retries the same dir.
    let mut chosen: Option<(std::path::PathBuf, ReentrantFileLock)> = None;
    // S08-05: track WHY no dir was chosen; lock contention on a
    // writable dir is not "cache dir not writable".
    let mut lock_contended = false;
    for dir in geo_publish_dirs(geo_dirs(), read_path.as_deref()) {
        if std::fs::create_dir_all(&dir).is_err() {
            continue;
        }
        let probe = create_random_temp(&dir, ".geo-probe-", ".tmp");
        match probe {
            Some((pp, pf)) => {
                drop(pf);
                let _ = std::fs::remove_file(pp);
            }
            None => continue,
        }
        if let Some(lock) = acquire_file_lock(&dir.join("geo-v1.bin.gz.lock")) {
            chosen = Some((dir, lock));
            break;
        }
        lock_contended = true;
    }
    let Some((dir, _lock)) = chosen else {
        return Err(if lock_contended {
            "geo update lock held by another process".into()
        } else {
            "cache dir not writable".into()
        });
    };
    // S08-04: lock wait (Windows polls up to 10s) may cross the
    // budget; do not start publishing past it.
    if std::time::Instant::now() >= deadline {
        return Err("geo update budget exhausted".into());
    }
    let target = dir.join("geo-v1.bin.gz");
    cleanup_stale_geo_temps(&dir);
    // Someone else refreshed while we downloaded: keep theirs.
    // S08-02: only a valid, changed DB counts (deletion does not).
    if geo_refreshed_by_other(&target, &before) {
        return Ok(());
    }
    // H7: RAII guard on a counter, not a bare bool store pair:
    // a panic inside publish left the flag set forever (every
    // later join burned the 60s publish budget), and one
    // publisher finishing cleared the flag while another was
    // still publishing.
    let _publishing = GeoPublishingGuard::new();
    let published = geo_publish_locked(
        &dir, &target, &read_path, &before, from_dbip, v4c, v6c, v4a, v6a, source,
    );
    drop(_publishing);
    if published && geo_path().as_deref() == Some(target.as_path()) {
        Ok(())
    } else if published {
        // B-1 belt: never report success for an invisible publish.
        Err("geo publish landed outside the read path".into())
    } else {
        Err("geo publish failed".into())
    }
}

/// Publish phase under the geo lock (split so GEO_PUBLISHING can be
/// reset on every exit path). Returns true iff a fresh DB landed
/// (or another process already landed one).
#[allow(clippy::too_many_arguments)]
fn geo_publish_locked(
    dir: &std::path::Path,
    target: &std::path::Path,
    read_path: &Option<std::path::PathBuf>,
    before: &Option<(u64, u64)>,
    from_dbip: bool,
    v4c: acheck_leg_scoring::geo::CcRanges,
    v6c: acheck_leg_scoring::geo::CcRanges,
    mut v4a: acheck_leg_scoring::geo::AsnRanges,
    mut v6a: acheck_leg_scoring::geo::AsnRanges,
    mut source: String,
) -> bool {
    use acheck_leg_scoring::geo::*;
    // Per-family ASN inheritance from the old DB when new source lacks it.
    let mut asn_built_v4 = None;
    let mut asn_built_v6 = None;
    if v4a.is_empty() || v6a.is_empty() {
        // M23: open_regular_file, not bare File::open -- a FIFO
        // planted at the cache path blocked publish forever.
        if let Some(file) = open_regular_file(read_path.as_deref().unwrap_or(target)) {
            if let Ok(old) = GeoDb::from_gzip_reader(std::io::BufReader::new(file)) {
                let built = old.meta.get("built").and_then(|v| v.as_i64());
                if v4a.is_empty() {
                    if let Payload::Asn(vals) = &old.v4a.payloads {
                        v4a = old
                            .v4a
                            .starts
                            .iter()
                            .zip(old.v4a.ends.iter())
                            .zip(vals.iter())
                            .map(|((s, e), a)| (*s, *e, *a))
                            .collect();
                        asn_built_v4 = old
                            .meta
                            .get("asn_built_v4")
                            .and_then(|v| v.as_i64())
                            .or(built);
                    }
                }
                if v6a.is_empty() {
                    if let Payload::Asn(vals) = &old.v6a.payloads {
                        v6a = old
                            .v6a
                            .starts
                            .iter()
                            .zip(old.v6a.ends.iter())
                            .zip(vals.iter())
                            .map(|((s, e), a)| (*s, *e, *a))
                            .collect();
                        asn_built_v6 = old
                            .meta
                            .get("asn_built_v6")
                            .and_then(|v| v.as_i64())
                            .or(built);
                    }
                }
            }
        }
    }
    // No re-sort/merge: caller sorted+merged both families and
    // inherited sections are validated sorted/non-overlapping
    // on load, so both are already in pack order.
    if let Some(oldest) = [asn_built_v4, asn_built_v6].into_iter().flatten().min() {
        source = format!("{source}+asn-{}", epoch_date(oldest));
    }
    // DB-IP ASN single-family empty after inheritance: publishing
    // would refresh mtime and suppress ASN retry for 7 days.
    if from_dbip && (v4a.is_empty() || v6a.is_empty()) {
        return false;
    }
    let bytes = match build_geo_bytes(
        &v4c,
        &v6c,
        &v4a,
        &v6a,
        &source,
        None,
        asn_built_v4,
        asn_built_v6,
    ) {
        Ok(b) => b,
        Err(_) => return false,
    };
    if Some(target) == read_path.as_deref() && geo_refreshed_by_other(target, before) {
        return true;
    }
    let Some(gz) = gzip_bytes(&bytes) else {
        return false;
    };
    if !geo_gz_publishable(gz.len()) {
        return false; // S08-01: keep old cache, never publish unreadable gz
    }
    let Some((tmp, mut f)) = create_random_temp(dir, ".geo-v1-", ".tmp") else {
        return false;
    };
    use std::io::Write as _;
    let ok = f.write_all(&gz).is_ok() && f.sync_all().is_ok();
    drop(f);
    if !ok || std::fs::rename(&tmp, target).is_err() {
        let _ = std::fs::remove_file(&tmp);
        return false;
    }
    if let Ok(d) = std::fs::File::open(dir) {
        let _ = d.sync_all();
    }
    true
}

#[cfg(test)]
pub(crate) fn random_suffix() -> String {
    random_hex(8).unwrap_or_default()
}
pub(crate) fn random_hex(n: usize) -> Option<String> {
    let mut b = vec![0u8; n];
    getrandom::getrandom(&mut b).ok()?;
    Some(b.iter().map(|x| format!("{x:02x}")).collect())
}
pub(crate) fn random_bytes(buf: &mut [u8]) -> bool {
    getrandom::getrandom(buf).is_ok()
}
fn epoch_date(ts: i64) -> String {
    // civil-from-days (Howard Hinnant algorithm), UTC
    let days = ts.div_euclid(86400);
    let z = days + 719468;
    let era = z.div_euclid(146097);
    let doe = z.rem_euclid(146097);
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!("{y:04}-{m:02}-{d:02}")
}

/// Random-named temp file with create_new (never follows a planted symlink).
pub(crate) fn create_random_temp(
    dir: &std::path::Path,
    prefix: &str,
    suffix: &str,
) -> Option<(std::path::PathBuf, std::fs::File)> {
    for _ in 0..16 {
        let suffix_rand = random_hex(8)?;
        let path = dir.join(format!("{prefix}{suffix_rand}{suffix}"));
        let mut opts = std::fs::OpenOptions::new();
        opts.read(true).write(true).create_new(true); // disk_io re-reads same handle
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        if let Ok(f) = opts.open(&path) {
            return Some((path, f));
        }
    }
    None
}

pub(crate) struct FileLock {
    #[allow(dead_code)]
    file: std::fs::File,
    #[cfg(windows)]
    win_locked: bool,
    // Only the create_new fallback (neither unix nor windows) unlinks on
    // drop. flock/LockFileEx locks must NOT unlink: removing the path
    // while holding the lock lets a second process create+lock a fresh
    // inode/handle, defeating mutual exclusion. The file staying behind
    // is harmless — the OS lock, not existence, is the lock — and a
    // legacy stale sentinel from the old windows create_new scheme is
    // simply opened and LockFileEx'd, reclaiming it.
    #[cfg(not(any(unix, windows)))]
    path: std::path::PathBuf,
}
#[cfg(not(any(unix, windows)))]
impl Drop for FileLock {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

fn acquire_file_lock_os(path: &std::path::Path) -> Option<FileLock> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        use std::os::unix::io::AsRawFd;
        let f = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o660)
            .custom_flags(libc::O_NOFOLLOW)
            .open(path)
            .ok()?;
        let md = f.metadata().ok()?;
        if !md.is_file() {
            return None;
        }
        {
            use std::os::unix::fs::{MetadataExt, PermissionsExt};
            if md.uid() == unsafe { libc::getuid() } {
                let _ = f.set_permissions(std::fs::Permissions::from_mode(0o660));
            }
        }
        let rc = unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        if rc != 0 {
            return None;
        }
        Some(FileLock { file: f })
    }
    #[cfg(windows)]
    {
        acquire_file_lock_windows(path)
    }
    #[cfg(not(any(unix, windows)))]
    {
        // Fallback sentinel with stale reclaim: a lock file older than
        // 15 min cannot belong to a live update (bounded downloads),
        // so remove it and retry once instead of blocking forever.
        for attempt in 0..2 {
            match std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(path)
            {
                Ok(f) => {
                    return Some(FileLock {
                        file: f,
                        path: path.to_path_buf(),
                    })
                }
                Err(_) if attempt == 0 && file_age_secs(path) > Some(15 * 60) => {
                    let _ = std::fs::remove_file(path);
                }
                Err(_) => return None,
            }
        }
        None
    }
}

/// Thread-reentrant wrapper over the OS lock. LockFileEx/flock are not
/// reentrant: a nested acquire on the same thread (Windows: second
/// handle, same byte) would spin the full bounded wait and fail even
/// though this thread already holds the lock. Registry keyed by
/// canonical lock path; only the owning thread may re-enter (counted),
/// other threads/processes still contend on the OS lock as before.
pub(crate) struct ReentrantFileLock {
    key: std::path::PathBuf,
}
#[allow(dead_code)] // Held's FileLock is RAII-only
enum LockSlot {
    /// OS acquire in flight (windows polls up to 10s): the registry
    /// mutex must NOT be held across it, or every other lock/drop in
    /// the process stalls behind one contended acquire.
    Acquiring(std::thread::ThreadId),
    Held(std::thread::ThreadId, usize, FileLock),
}
type LockRegistry = Mutex<std::collections::HashMap<std::path::PathBuf, LockSlot>>;
fn lock_registry() -> &'static LockRegistry {
    static REG: OnceLock<LockRegistry> = OnceLock::new();
    REG.get_or_init(|| Mutex::new(std::collections::HashMap::new()))
}
fn lock_key(path: &std::path::Path) -> std::path::PathBuf {
    // Canonicalize the longest EXISTING ancestor and append the
    // not-yet-created remainder lexically (Neon5 A5): canonicalizing
    // only the parent made the key change once the lock dir was
    // created under a symlinked ancestor (before: .../link/sub/x,
    // after: .../real/sub/x), splitting the reentrancy registry.
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir().unwrap_or_default().join(path)
    };
    let mut ancestor = abs.as_path();
    let mut rest: Vec<std::ffi::OsString> = Vec::new();
    loop {
        if let Ok(canon) = std::fs::canonicalize(ancestor) {
            let mut key = canon;
            for part in rest.iter().rev() {
                key.push(part);
            }
            return key;
        }
        match (ancestor.parent(), ancestor.file_name()) {
            (Some(parent), Some(name)) => {
                rest.push(name.to_os_string());
                ancestor = parent;
            }
            _ => return abs,
        }
    }
}
/// RAII cleanup for an in-flight Acquiring slot (Neon5 A5): if the
/// OS acquire panics, Drop removes our Acquiring entry instead of
/// wedging every later acquire on this path at None forever.
/// Disarmed once the slot becomes Held (or is removed on failure).
struct AcquiringGuard {
    key: std::path::PathBuf,
    owner: std::thread::ThreadId,
    armed: bool,
}
impl Drop for AcquiringGuard {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        let mut reg = lock_registry().lock().unwrap_or_else(|e| e.into_inner());
        if matches!(reg.get(&self.key), Some(LockSlot::Acquiring(o)) if *o == self.owner) {
            reg.remove(&self.key);
        }
    }
}

pub(crate) fn acquire_file_lock(path: &std::path::Path) -> Option<ReentrantFileLock> {
    let key = lock_key(path);
    let me = std::thread::current().id();
    {
        let mut reg = lock_registry().lock().unwrap_or_else(|e| e.into_inner());
        match reg.get_mut(&key) {
            Some(LockSlot::Held(owner, count, _)) => {
                if *owner == me {
                    *count += 1;
                    return Some(ReentrantFileLock { key });
                }
                return None; // held by another thread in this process
            }
            Some(LockSlot::Acquiring(_)) => return None,
            None => {
                reg.insert(key.clone(), LockSlot::Acquiring(me));
            }
        }
    }
    // Registry mutex released: OS wait (unix NB / windows 10s poll)
    // blocks only this thread, never other locks or drops. The
    // guard cleans the Acquiring slot if the OS acquire panics.
    let mut guard = AcquiringGuard {
        key: key.clone(),
        owner: me,
        armed: true,
    };
    let os = acquire_file_lock_os(path)?;
    let mut reg = lock_registry().lock().unwrap_or_else(|e| e.into_inner());
    reg.insert(key.clone(), LockSlot::Held(me, 1, os));
    guard.armed = false;
    Some(ReentrantFileLock { key })
}
impl Drop for ReentrantFileLock {
    fn drop(&mut self) {
        let mut reg = lock_registry().lock().unwrap_or_else(|e| e.into_inner());
        if let Some(LockSlot::Held(_, count, _)) = reg.get_mut(&self.key) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                reg.remove(&self.key); // drops OS FileLock: unlock+close
            }
        }
    }
}

#[cfg(not(any(unix, windows)))]
fn file_age_secs(path: &std::path::Path) -> Option<u64> {
    std::fs::metadata(path)
        .ok()?
        .modified()
        .ok()?
        .elapsed()
        .ok()
        .map(|e| e.as_secs())
}

/// Windows: LockFileEx byte lock on the same lock file the Python
/// baseline locks via msvcrt (geo-v1.bin.gz.lock, first byte), so
/// Python and Rust publishers exclude each other. Bounded wait
/// (10s, baseline); RAII unlock+close on drop, including every
/// early-return path. The OS releases the lock if the process dies.
#[cfg(windows)]
#[repr(C)]
struct Overlapped {
    internal: usize,
    internal_high: usize,
    offset: u32,
    offset_high: u32,
    event: *mut std::ffi::c_void,
}
#[cfg(windows)]
impl Overlapped {
    fn zeroed() -> Self {
        Self {
            internal: 0,
            internal_high: 0,
            offset: 0,
            offset_high: 0,
            event: std::ptr::null_mut(),
        }
    }
}
#[cfg(windows)]
#[link(name = "kernel32")]
extern "system" {
    fn LockFileEx(
        h: *mut std::ffi::c_void,
        flags: u32,
        reserved: u32,
        low: u32,
        high: u32,
        overlapped: *mut Overlapped,
    ) -> i32;
    fn UnlockFileEx(
        h: *mut std::ffi::c_void,
        reserved: u32,
        low: u32,
        high: u32,
        overlapped: *mut Overlapped,
    ) -> i32;
}
#[cfg(windows)]
impl Drop for FileLock {
    fn drop(&mut self) {
        if self.win_locked {
            use std::os::windows::io::AsRawHandle;
            let mut ov = Overlapped::zeroed();
            unsafe {
                UnlockFileEx(
                    self.file.as_raw_handle() as *mut std::ffi::c_void,
                    0,
                    1,
                    0,
                    &mut ov,
                );
            }
        }
    }
}
#[cfg(windows)]
fn acquire_file_lock_windows(path: &std::path::Path) -> Option<FileLock> {
    use std::os::windows::fs::OpenOptionsExt;
    use std::os::windows::io::AsRawHandle;
    const LOCKFILE_EXCLUSIVE_LOCK: u32 = 0x2;
    const LOCKFILE_FAIL_IMMEDIATELY: u32 = 0x1;
    // FILE_FLAG_OPEN_REPARSE_POINT: open the reparse point itself, not
    // its target, so a planted symlink/junction at the lock path is
    // detected and refused instead of redirecting the lock.
    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    let f = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)
        .ok()?;
    let md = f.metadata().ok()?;
    if !md.is_file() || md.file_type().is_symlink() {
        return None;
    }
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    loop {
        let mut ov = Overlapped::zeroed();
        let rc = unsafe {
            LockFileEx(
                f.as_raw_handle() as *mut std::ffi::c_void,
                LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY,
                0,
                1,
                0,
                &mut ov,
            )
        };
        if rc != 0 {
            return Some(FileLock {
                file: f,
                win_locked: true,
            });
        }
        if std::time::Instant::now() >= deadline {
            return None;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}
/// Remove orphaned publish temps (`.geo-v1-*.tmp`) left by an update
/// thread killed at process exit. Called only while holding the publish
/// lock; the 1h age guard also protects a concurrent old-version
/// updater that does not take this lock.
pub(crate) fn cleanup_stale_geo_temps(dir: &std::path::Path) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for e in entries.flatten() {
        let name = e.file_name();
        let name = name.to_string_lossy();
        if !(name.starts_with(".geo-v1-") && name.ends_with(".tmp")) {
            continue;
        }
        let stale = e
            .metadata()
            .ok()
            .and_then(|m| m.modified().ok())
            .and_then(|t| t.elapsed().ok())
            .map(|age| age.as_secs() > 3600)
            .unwrap_or(false);
        if stale {
            let _ = std::fs::remove_file(e.path());
        }
    }
}

/// B-6: a gzip failure must abort the publish, never land an
/// empty/corrupt file reported as success.
pub(crate) fn gzip_bytes(data: &[u8]) -> Option<Vec<u8>> {
    use std::io::Write as _;
    let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::best());
    enc.write_all(data).ok()?;
    enc.finish().ok()
}
pub(crate) fn current_ym() -> (i32, i32) {
    let iso = providers::now_iso();
    (
        iso[..4].parse().unwrap_or(2026),
        iso[5..7].parse().unwrap_or(1),
    )
}

/// Process-level registry of background geo threads, joined (bounded)
/// at exit so main returning cannot hard-kill a publish mid-flight.
pub(crate) fn geo_register_handle(h: std::thread::JoinHandle<()>) {
    geo_registry()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .push(h);
}
pub(crate) fn geo_join_registered() {
    geo_join_impl();
}
fn geo_registry() -> &'static Mutex<Vec<std::thread::JoinHandle<()>>> {
    static REG: OnceLock<Mutex<Vec<std::thread::JoinHandle<()>>>> = OnceLock::new();
    REG.get_or_init(|| Mutex::new(Vec::new()))
}
static GEO_PUBLISHING: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
struct GeoPublishingGuard;
impl GeoPublishingGuard {
    fn new() -> Self {
        GEO_PUBLISHING.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Self
    }
}
impl Drop for GeoPublishingGuard {
    fn drop(&mut self) {
        GEO_PUBLISHING.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
    }
}
fn geo_publishing() -> bool {
    GEO_PUBLISHING.load(std::sync::atomic::Ordering::SeqCst) > 0
}
fn geo_join_impl() {
    geo_join_impl_with(Duration::from_secs(5), Duration::from_secs(60));
}
fn geo_join_impl_with(download_budget: Duration, publish_budget: Duration) {
    let handles: Vec<_> =
        std::mem::take(&mut *geo_registry().lock().unwrap_or_else(|e| e.into_inner()));
    // Download phase: detach after 5s (process exit kills it; the
    // publish rename is atomic and stale temps are cleaned next
    // run). Publish phase: wait for it to finish (bounded 60s) so
    // exit cannot kill a half-written publish.
    // S08-03: if publishing STARTS during the download wait, the
    // deadline extends to the publish budget from first sighting;
    // sampling GEO_PUBLISHING once at entry killed live publishes.
    // H7: single load — the old pair could disagree (deadline
    // from the download budget, extended=true from a publish
    // that started between the loads, so the extension below
    // never fired and the join detached mid-publish).
    let publishing_at_entry = geo_publishing();
    let mut deadline = std::time::Instant::now()
        + if publishing_at_entry {
            publish_budget
        } else {
            download_budget
        };
    let mut extended = publishing_at_entry;
    for h in handles {
        while !h.is_finished() {
            if !extended && geo_publishing() {
                extended = true;
                deadline = deadline.max(std::time::Instant::now() + publish_budget);
            }
            if std::time::Instant::now() >= deadline {
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        if h.is_finished() {
            let _ = h.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn neon_b_passwd_home_concurrent_consistent() {
        let want = passwd_home();
        let got: Vec<_> = (0..8)
            .map(|_| std::thread::spawn(passwd_home))
            .collect::<Vec<_>>()
            .into_iter()
            .map(|h| h.join().unwrap())
            .collect();
        assert!(got.iter().all(|g| *g == want), "{got:?} vs {want:?}");
        if let Some(p) = &want {
            assert!(p.is_absolute());
        }
    }
    #[test]
    fn self_audit_epoch_date_huge_ts_no_overflow() {
        // asn_built comes from old-cache meta (attacker/corrupt file):
        // i64::MAX must not overflow the civil-date conversion.
        let _ = epoch_date(i64::MAX);
        let _ = epoch_date(i64::MIN);
        assert_eq!(epoch_date(0), "1970-01-01");
    }

    fn tmpdir(tag: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!(
            "acheck-geo-lock-test-{}-{}-{tag}",
            std::process::id(),
            random_suffix()
        ));
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    /// Post-drop re-acquire with a bounded retry: a parallel test that
    /// fork()s a child (cross-process lock test) briefly duplicates our
    /// flock fd in the child until exec closes it (CLOEXEC), so a single
    /// LOCK_NB attempt right after drop can spuriously fail under load
    /// (observed: msrv CI run 48927473654). Negative assertions stay
    /// single-shot; only the "released" direction retries.
    fn acquire_eventually(path: &std::path::Path) -> Option<ReentrantFileLock> {
        for _ in 0..500 {
            if let Some(l) = acquire_file_lock(path) {
                return Some(l);
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        None
    }

    #[test]
    fn legb_publish_dirs_pin_to_existing_read_file() {
        // B-1: existing cache in dir1 pins publishing there even
        // though dir2 is also a candidate; no file -> full order.
        let d1 = tmpdir("pin1");
        let d2 = tmpdir("pin2");
        let read = d1.join("geo-v1.bin.gz");
        std::fs::write(&read, b"old").unwrap();
        assert_eq!(
            geo_publish_dirs(vec![d1.clone(), d2.clone()], Some(&read)),
            vec![d1.clone()]
        );
        let missing = d1.join("nope.bin.gz");
        assert_eq!(
            geo_publish_dirs(vec![d1.clone(), d2.clone()], Some(&missing)),
            vec![d1.clone(), d2.clone()]
        );
        assert_eq!(geo_publish_dirs(vec![d2.clone()], None), vec![d2.clone()]);
        // B-6: gzip success is Some(non-empty) and round-trips.
        let gz = gzip_bytes(b"hello geo").expect("gzip ok");
        assert!(!gz.is_empty());
        use std::io::Read as _;
        let mut out = String::new();
        flate2::read::GzDecoder::new(&gz[..])
            .read_to_string(&mut out)
            .unwrap();
        assert_eq!(out, "hello geo");
        // S08-06: do not leak the temp dirs.
        let _ = std::fs::remove_dir_all(&d1);
        let _ = std::fs::remove_dir_all(&d2);
    }

    #[test]
    fn lock_is_exclusive_and_released_on_drop() {
        let dir = tmpdir("excl");
        let path = dir.join(".geo-update.lock");
        let first = acquire_file_lock(&path).expect("first lock");
        // Same thread re-enters (counted); another thread is excluded.
        let nested = acquire_file_lock(&path).expect("same-thread reentrant");
        let p2 = path.clone();
        let other = std::thread::spawn(move || acquire_file_lock(&p2).is_none())
            .join()
            .unwrap();
        assert!(other, "other thread must fail while held");
        drop(nested);
        let p3 = path.clone();
        assert!(
            std::thread::spawn(move || acquire_file_lock(&p3).is_none())
                .join()
                .unwrap(),
            "still held after nested drop"
        );
        drop(first);
        assert!(
            acquire_eventually(&path).is_some(),
            "lock must be re-acquirable after drop (file may remain)"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn legacy_stale_lock_file_does_not_block() {
        // Old windows scheme: create_new sentinel unlinked only in Drop;
        // a killed process left the file and every later update failed.
        // OS-held lock must reclaim a pre-existing lock file.
        let dir = tmpdir("stale");
        let path = dir.join(".geo-update.lock");
        std::fs::write(&path, b"").unwrap();
        assert!(acquire_file_lock(&path).is_some());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn fnv_and_content_fingerprint_are_deterministic() {
        // FNV-1a 64 known vectors; same input, same name across processes.
        assert_eq!(fnv1a64(b""), 0xcbf2_9ce4_8422_2325);
        assert_eq!(fnv1a64(b"a"), 0xaf63_dc4c_8601_ec8c);
        assert_eq!(fnv1a64(b"foobar"), 0x8594_4171_f739_67e8);
        let dir = tmpdir("fp");
        let path = dir.join("geo-v1.bin.gz");
        std::fs::write(&path, b"same-size-AAAA").unwrap();
        let fp1 = geo_fingerprint(&path).unwrap();
        // Same length, same mtime tick: content hash must differ.
        std::fs::write(&path, b"same-size-BBBB").unwrap();
        let fp2 = geo_fingerprint(&path).unwrap();
        assert_eq!(fp1.0, fp2.0);
        assert_ne!(fp1, fp2, "same-size replacement must change fingerprint");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn stale_temp_cleanup_keeps_fresh_and_foreign_files() {
        let dir = tmpdir("temps");
        let fresh = dir.join(".geo-v1-abc.tmp");
        let foreign = dir.join("geo-v1.bin.gz");
        std::fs::write(&fresh, b"x").unwrap();
        std::fs::write(&foreign, b"x").unwrap();
        cleanup_stale_geo_temps(&dir);
        assert!(fresh.exists(), "fresh temp must survive");
        assert!(foreign.exists(), "non-temp file must survive");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn neon3b_lock_reentrant_same_thread_only() {
        let dir = tmpdir("reentrant");
        let path = dir.join(".geo-update.lock");
        let outer = acquire_file_lock(&path).expect("outer");
        let inner = acquire_file_lock(&path).expect("same-thread reentry must succeed");
        // Other thread still excluded while both held.
        let p2 = path.clone();
        let other = std::thread::spawn(move || acquire_file_lock(&p2).is_some());
        assert!(!other.join().unwrap(), "other thread must be excluded");
        drop(inner);
        let p3 = path.clone();
        let other = std::thread::spawn(move || acquire_file_lock(&p3).is_some());
        assert!(!other.join().unwrap(), "still held after inner drop");
        drop(outer);
        assert!(acquire_eventually(&path).is_some());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn neon3b_create_random_temp_is_readable() {
        // disk_io_test writes then re-reads the same handle.
        use std::io::{Read as _, Seek, SeekFrom, Write as _};
        let dir = tmpdir("rwtemp");
        let (path, mut f) = create_random_temp(&dir, "io-", ".bin").expect("temp");
        f.write_all(b"hello-disk").unwrap();
        f.seek(SeekFrom::Start(0)).unwrap();
        let mut buf = String::new();
        f.read_to_string(&mut buf).expect("handle must be readable");
        assert_eq!(buf, "hello-disk");
        drop(f);
        let _ = std::fs::remove_file(path);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Serializes tests that mutate process-global env (XDG) and
    /// restores the old value on drop, panic included (Neon5 A5).
    struct EnvGuard {
        _lock: std::sync::MutexGuard<'static, ()>,
        key: &'static str,
        old: Option<std::ffi::OsString>,
    }
    impl EnvGuard {
        fn set(key: &'static str, val: &std::path::Path) -> Self {
            static ENV_LOCK: OnceLock<Mutex<()>> = OnceLock::new();
            let lock = ENV_LOCK
                .get_or_init(|| Mutex::new(()))
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let old = std::env::var_os(key);
            std::env::set_var(key, val);
            Self {
                _lock: lock,
                key,
                old,
            }
        }
    }
    impl Drop for EnvGuard {
        fn drop(&mut self) {
            match &self.old {
                Some(v) => std::env::set_var(self.key, v),
                None => std::env::remove_var(self.key),
            }
        }
    }

    #[test]
    fn neon5_acquiring_guard_clears_slot_on_panic() {
        // A panic during the OS acquire must not leave Acquiring
        // wedged: later acquires on the path must still work.
        let dir = tmpdir("acqpanic");
        let path = dir.join("geo-v1.bin.gz.lock");
        let key = lock_key(&path);
        let me = std::thread::current().id();
        let r = std::panic::catch_unwind(|| {
            lock_registry()
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert(key.clone(), LockSlot::Acquiring(me));
            let _guard = AcquiringGuard {
                key: key.clone(),
                owner: me,
                armed: true,
            };
            panic!("simulated OS acquire panic");
        });
        assert!(r.is_err());
        assert!(
            acquire_eventually(&path).is_some(),
            "Acquiring slot wedged after panic"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn neon5_geo_snapshot_recovers_poisoned_cell() {
        // Poison the snapshot cell, then snapshot must still work
        // (recover via into_inner, not panic forever).
        let dir = tmpdir("snap-poison");
        let cache = dir.join("acheck").join("geo");
        std::fs::create_dir_all(&cache).unwrap();
        use acheck_leg_scoring::geo::build_geo_bytes;
        let bytes = build_geo_bytes(
            &[(0x0101_0100, 0x0101_01FF, "US".to_string())],
            &[],
            &[],
            &[],
            "src-poison",
            Some(1_700_000_000),
            None,
            None,
        )
        .unwrap();
        std::fs::write(cache.join("geo-v1.bin.gz"), gzip_bytes(&bytes).unwrap()).unwrap();
        let _env = EnvGuard::set("XDG_CACHE_HOME", &dir);
        let _ = std::panic::catch_unwind(|| {
            let _g = geo_snap_cell().lock().unwrap();
            panic!("poison snapshot cell");
        });
        let snap = geo_snapshot().expect("snapshot after poison");
        assert_eq!(
            snap.meta.get("source").and_then(|v| v.as_str()),
            Some("src-poison")
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn neon4_geo_snapshot_same_tick_same_size_reloads() {
        use acheck_leg_scoring::geo::build_geo_bytes;
        let dir = tmpdir("snap");
        let cache = dir.join("acheck").join("geo");
        std::fs::create_dir_all(&cache).unwrap();
        let mk = |src: &str| {
            let bytes = build_geo_bytes(
                &[(0x0101_0100, 0x0101_01FF, "US".to_string())],
                &[],
                &[],
                &[],
                src,
                Some(1_700_000_000),
                None,
                None,
            )
            .unwrap();
            gzip_bytes(&bytes).unwrap()
        };
        let a = mk("src-aaaa");
        let b = mk("src-bbbb");
        assert_eq!(a.len(), b.len(), "fixture must be same-size");
        let path = cache.join("geo-v1.bin.gz");
        std::fs::write(&path, &a).unwrap();
        let _env = EnvGuard::set("XDG_CACHE_HOME", &dir);
        let snap1 = geo_snapshot().expect("first snapshot");
        assert_eq!(
            snap1.meta.get("source").and_then(|v| v.as_str()),
            Some("src-aaaa")
        );
        let mtime = std::fs::metadata(&path).unwrap().modified().unwrap();
        std::fs::write(&path, &b).unwrap();
        // Restore identical mtime (same tick) + same size + same inode:
        // only a content check can see the replacement.
        // Cross-platform mtime restore (unix + windows): File::set_times.
        {
            let f = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
            f.set_times(std::fs::FileTimes::new().set_modified(mtime))
                .unwrap();
        }
        let snap2 = geo_snapshot().expect("second snapshot");
        assert_eq!(
            snap2.meta.get("source").and_then(|v| v.as_str()),
            Some("src-bbbb"),
            "same-tick same-size replacement must reload"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn neon4_geo_lock_cross_process() {
        // Child mode: hold the OS lock until the release file appears.
        if let Ok(lock_path) = std::env::var("ACHECK_GEO_LOCK_CHILD") {
            let ready = std::env::var("ACHECK_GEO_LOCK_READY").unwrap();
            let release = std::env::var("ACHECK_GEO_LOCK_RELEASE").unwrap();
            let _lock = acquire_file_lock(std::path::Path::new(&lock_path)).expect("child lock");
            std::fs::write(&ready, b"1").unwrap();
            for _ in 0..600 {
                if std::path::Path::new(&release).exists() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(50));
            }
            return;
        }
        let dir = tmpdir("xproc");
        let path = dir.join("geo-v1.bin.gz.lock");
        let ready = dir.join("ready");
        let release = dir.join("release");
        let mut child = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "geo::tests::neon4_geo_lock_cross_process",
                "--nocapture",
            ])
            .env("ACHECK_GEO_LOCK_CHILD", &path)
            .env("ACHECK_GEO_LOCK_READY", &ready)
            .env("ACHECK_GEO_LOCK_RELEASE", &release)
            .spawn()
            .unwrap();
        for _ in 0..200 {
            if ready.exists() {
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        assert!(ready.exists(), "child never acquired");
        // Parent must not acquire while child holds (windows polls up to
        // 10s inside acquire, so attempt on a thread with a deadline).
        let p2 = path.clone();
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let got = acquire_file_lock(&p2);
            let _ = tx.send(got.is_some());
            drop(got);
        });
        // DS2: Disconnected (thread panic) must fail, not pass
        // as "not acquired" via unwrap_or(false).
        match rx.recv_timeout(Duration::from_millis(700)) {
            Ok(false) | Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
            other => panic!("parent acquired while child held the lock: {other:?}"),
        }
        std::fs::write(&release, b"1").unwrap();
        let _ = child.wait();
        // After release the lock is acquirable (thread attempt may have
        // taken it on windows; wait for it to drop first).
        let _ = rx.recv_timeout(Duration::from_secs(12));
        std::thread::sleep(Duration::from_millis(100));
        assert!(
            acquire_eventually(&path).is_some(),
            "lock not released by child exit"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn neon5_lock_key_stable_before_and_after_dir_creation() {
        // Key must not change when the lock dir is created between
        // acquires (symlinked ancestor canonicalizes only once the
        // parent exists), or reentrancy/registry splits in two.
        let dir = tmpdir("keystable");
        let real = dir.join("real");
        std::fs::create_dir_all(&real).unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(&real, dir.join("link")).unwrap();
        #[cfg(not(unix))]
        std::fs::create_dir_all(dir.join("link")).unwrap();
        let lock = dir.join("link").join("sub").join("geo-v1.bin.gz.lock");
        let before = lock_key(&lock);
        std::fs::create_dir_all(lock.parent().unwrap()).unwrap();
        let after = lock_key(&lock);
        assert_eq!(before, after, "lock_key changed after dir creation");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(windows)]
    #[test]
    fn neon4_geo_lock_python_msvcrt_interlock() {
        // Bidirectional (Neon5 A5): Python msvcrt byte-0 lock must
        // exclude Rust LockFileEx AND Rust-held lock must exclude
        // Python; after each release the other side re-acquires.
        // No Python: hard fail in CI (never a silent green skip);
        // local non-CI may skip loudly.
        let py = ["python", "py", "python3"].into_iter().find(|c| {
            std::process::Command::new(c)
                .arg("--version")
                .output()
                .map(|o| o.status.success())
                .unwrap_or(false)
        });
        let Some(py) = py else {
            assert!(
                std::env::var_os("CI").is_none(),
                "CI must provide python for the msvcrt interlock test"
            );
            eprintln!("no python on PATH; msvcrt interlock test skipped (non-CI)");
            return;
        };
        // S09-06: create the temp dir only once Python is known
        // present, so the skip path leaks nothing.
        let dir = tmpdir("msvcrt");
        let path = dir.join("geo-v1.bin.gz.lock");
        // Direction 1: Python holds -> Rust blocked -> release -> Rust gets it.
        let ready = dir.join("ready");
        let release = dir.join("release");
        let script = format!(
            "import msvcrt,os,time\n\
             fd=os.open(r'{}',os.O_RDWR|os.O_CREAT)\n\
             os.lseek(fd,0,os.SEEK_SET)\n\
             msvcrt.locking(fd,msvcrt.LK_NBLCK,1)\n\
             open(r'{}','w').write('1')\n\
             [time.sleep(0.05) for _ in range(600) if not os.path.exists(r'{}')]\n",
            path.display(),
            ready.display(),
            release.display()
        );
        let mut child = std::process::Command::new(py)
            .args(["-c", &script])
            .spawn()
            .unwrap();
        for _ in 0..200 {
            if ready.exists() {
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        assert!(ready.exists(), "python never locked");
        let p2 = path.clone();
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let got = acquire_file_lock(&p2);
            let _ = tx.send(got.is_some());
            drop(got);
        });
        // DS2: Disconnected (thread panic) must fail, not pass
        // as "not acquired" via unwrap_or(false).
        match rx.recv_timeout(Duration::from_millis(700)) {
            Ok(false) | Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
            other => panic!("rust acquired while python msvcrt held byte 0: {other:?}"),
        }
        std::fs::write(&release, b"1").unwrap();
        let _ = child.wait();
        // Release -> re-acquire: the polling thread (or we) gets it.
        let _ = rx.recv_timeout(Duration::from_secs(12));
        std::thread::sleep(Duration::from_millis(100));
        let rust_lock = acquire_eventually(&path).expect("rust re-acquire after python release");
        // Direction 2: Rust holds -> Python LK_NBLCK must fail.
        let try_script = format!(
            "import msvcrt,os,sys\n\
             fd=os.open(r'{}',os.O_RDWR|os.O_CREAT)\n\
             os.lseek(fd,0,os.SEEK_SET)\n\
             try:\n\
             \x20   msvcrt.locking(fd,msvcrt.LK_NBLCK,1)\n\
             except OSError:\n\
             \x20   sys.exit(3)\n\
             sys.exit(0)\n",
            path.display()
        );
        let st = std::process::Command::new(py)
            .args(["-c", &try_script])
            .status()
            .unwrap();
        assert_eq!(st.code(), Some(3), "python acquired while rust held byte 0");
        drop(rust_lock);
        // Release -> Python re-acquires.
        let st = std::process::Command::new(py)
            .args(["-c", &try_script])
            .status()
            .unwrap();
        assert_eq!(st.code(), Some(0), "python re-acquire after rust release");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn s08_geo_publish_guards() {
        // S08-01 size cap mirrors read cap.
        assert!(geo_gz_publishable(GEO_FP_MAX_BYTES as usize));
        assert!(!geo_gz_publishable(GEO_FP_MAX_BYTES as usize + 1));
        // S08-02: deleted target is not a refresh; valid changed
        // DB is; corrupt changed file is not.
        let dir = tmpdir("s08");
        let target = dir.join("geo-v1.bin.gz");
        let before = Some((3u64, 42u64));
        assert!(!geo_refreshed_by_other(&target, &before), "deleted");
        std::fs::write(&target, b"not gzip").unwrap();
        assert!(!geo_refreshed_by_other(&target, &before), "corrupt");
        assert!(
            !geo_refreshed_by_other(&target, &geo_fingerprint(&target)),
            "unchanged"
        );
        // DS2: valid changed DB must report refreshed (a constant
        // false passed every branch above).
        let old_fp = geo_fingerprint(&target);
        let bytes = acheck_leg_scoring::geo::build_geo_bytes(
            &[(0x0101_0100, 0x0101_01FF, "US".to_string())],
            &[],
            &[],
            &[],
            "src-s08",
            Some(1_700_000_000),
            None,
            None,
        )
        .unwrap();
        std::fs::write(&target, gzip_bytes(&bytes).unwrap()).unwrap();
        assert!(geo_refreshed_by_other(&target, &old_fp), "valid changed DB");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn s08_03_join_extends_when_publishing_starts() {
        use std::sync::atomic::Ordering::SeqCst;
        GEO_PUBLISHING.store(0, SeqCst);
        // DS2: handshake that publishing is set before joining and
        // a completion flag after, so scheduling delay cannot
        // fake-pass (elapsed alone) or fake-fail this test.
        let done = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let done2 = done.clone();
        let (tx, rx) = std::sync::mpsc::channel();
        let h = std::thread::spawn(move || {
            GEO_PUBLISHING.store(1, SeqCst);
            let _ = tx.send(());
            std::thread::sleep(Duration::from_millis(400));
            done2.store(true, SeqCst);
            GEO_PUBLISHING.store(0, SeqCst);
        });
        geo_register_handle(h);
        rx.recv_timeout(Duration::from_secs(5))
            .expect("worker never set publishing");
        let t0 = std::time::Instant::now();
        // Download budget 150ms alone would detach at ~150ms; the
        // publishing state must extend the wait to completion.
        geo_join_impl_with(Duration::from_millis(150), Duration::from_secs(5));
        assert!(done.load(SeqCst), "detached during publish");
        assert!(
            t0.elapsed() >= Duration::from_millis(350),
            "detached during publish: {:?}",
            t0.elapsed()
        );
        GEO_PUBLISHING.store(0, SeqCst);
    }
}

#[cfg(test)]
mod neon41710_a_tests {
    use super::*;
    #[test]
    fn h7_publishing_guard_counter_and_panic() {
        assert!(!geo_publishing());
        {
            let _g1 = GeoPublishingGuard::new();
            assert!(geo_publishing());
            {
                let _g2 = GeoPublishingGuard::new();
                assert!(geo_publishing());
            }
            // Inner guard dropped: still publishing (counter, not bool).
            assert!(geo_publishing());
        }
        assert!(!geo_publishing());
        // Panic inside the guard still clears it (RAII).
        let r = std::panic::catch_unwind(|| {
            let _g = GeoPublishingGuard::new();
            panic!("publish boom");
        });
        assert!(r.is_err());
        assert!(!geo_publishing());
    }
}
