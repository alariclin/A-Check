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
    for var in ["LOCALAPPDATA", "APPDATA"] {
        if let Ok(x) = std::env::var(var) {
            if std::path::Path::new(&x).is_absolute() {
                push(std::path::Path::new(&x).join("acheck").join("geo"));
            }
        }
    }
    if let Ok(h) = std::env::var("HOME") {
        if std::path::Path::new(&h).is_absolute() {
            push(std::path::Path::new(&h).join(".cache/acheck/geo"));
        }
    }
    out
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
    dirs.into_iter().next().map(|d| d.join("geo-v1.bin.gz"))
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
/// Content fingerprint: (len, FNV-1a of contents). len+mtime missed
/// same-size replacements inside one mtime tick (and ino is 0 on
/// Windows); the file is read for parsing anyway.
fn geo_quick_fp(path: &std::path::Path) -> Option<(u64, u64, i128, u64)> {
    let md = std::fs::metadata(path).ok()?;
    let mtime_ns = md
        .modified()
        .ok()?
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() as i128)
        .unwrap_or(0);
    #[cfg(unix)]
    let (dev, ino) = {
        use std::os::unix::fs::MetadataExt;
        (md.dev(), md.ino())
    };
    #[cfg(not(unix))]
    let (dev, ino) = (0u64, 0u64);
    Some((dev, ino, mtime_ns, md.len()))
}
fn geo_fp_of(path: &std::path::Path) -> Option<(u64, u64)> {
    // Streamed FNV-1a in 64 KiB chunks: never buffer the whole file.
    use std::io::Read as _;
    let mut f = std::fs::File::open(path).ok()?;
    let (mut len, mut h) = (0u64, 0xcbf2_9ce4_8422_2325u64);
    let mut buf = [0u8; 65536];
    loop {
        let n = f.read(&mut buf).ok()?;
        if n == 0 {
            break;
        }
        len += n as u64;
        for b in &buf[..n] {
            h ^= *b as u64;
            h = h.wrapping_mul(0x0000_0100_0000_01b3);
        }
    }
    Some((len, h))
}
pub(crate) fn geo_snapshot() -> Option<Arc<GeoDb>> {
    // Fingerprint-checked cache: a refresh landing mid-process (or a
    // corrupt file being replaced) is picked up, not pinned forever.
    type Snap = Mutex<
        Option<(
            std::path::PathBuf,
            ((u64, u64, i128, u64), (u64, u64)),
            Arc<GeoDb>,
        )>,
    >;
    static SNAP: OnceLock<Snap> = OnceLock::new();
    if replay_doc().is_some() {
        return None;
    }
    let path = geo_path()?;
    // Quick stat fingerprint first (dev/ino/mtime_ns/size, baseline
    // _file_fingerprint): cache hits do not re-read the ~7 MiB file.
    // On stat change, read once and compare the content hash: a
    // same-size replacement inside one mtime tick still reloads,
    // a touch with identical content does not reparse.
    let quick = geo_quick_fp(&path)?;
    let cell = SNAP.get_or_init(|| Mutex::new(None));
    {
        let g = cell.lock().unwrap();
        if let Some((p, f, db)) = &*g {
            if *p == path && f.0 == quick {
                return Some(db.clone());
            }
        }
    }
    let hash = geo_fp_of(&path)?;
    {
        let mut g = cell.lock().unwrap();
        if let Some((p, f, db)) = &mut *g {
            if *p == path && f.1 == hash {
                f.0 = quick;
                return Some(db.clone());
            }
        }
    }
    let file = std::fs::File::open(&path).ok()?;
    let db = Arc::new(GeoDb::from_gzip_reader(std::io::BufReader::new(file)).ok()?);
    *cell.lock().unwrap() = Some((path, (quick, hash), db.clone()));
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
        Ok(t) => t
            .elapsed()
            .map(|e| e.as_secs() > 7 * 24 * 3600)
            .unwrap_or(true),
        Err(_) => true,
    }
}
pub(crate) fn geo_maybe_update(client: &HttpClient<AnyTransport>) {
    if geo_stale() {
        geo_update_sync(client);
    }
}
fn geo_fingerprint(path: &std::path::Path) -> Option<(u64, u64)> {
    geo_fp_of(path)
}

/// Synchronous refresh (baseline update_geo_file): DB-IP (month, prev only
/// on 404) else whole-source RIR fallback; sort+merge; per-family ASN
/// inheritance from old DB; real gzip; random temp + fsync + publish lock
/// + fingerprint recheck. Failure keeps old cache.
pub(crate) fn geo_update_sync(client: &HttpClient<AnyTransport>) {
    use acheck_leg_scoring::geo::*;
    let read_path = geo_path();
    let before = read_path.as_deref().and_then(geo_fingerprint);
    // Downloads happen outside the publish lock; the lock only covers
    // fingerprint recheck + inherit + build + publish (baseline).
    // Whole-update budget 120s (baseline UPDATE_TOTAL_BUDGET); each
    // fetch is direct (no env proxy, baseline ProxyHandler({})) and
    // bounded by min(60s, remaining budget).
    let deadline = std::time::Instant::now() + Duration::from_secs(UPDATE_TOTAL_BUDGET);
    let fetch = |url: &str| -> Option<(u16, Vec<u8>)> {
        let remaining = deadline.saturating_duration_since(std::time::Instant::now());
        if remaining.is_zero() {
            return None;
        }
        let mut r = HttpRequest::direct(url.to_string(), Family::Any);
        r.timeout = Duration::from_secs(60).min(remaining);
        r.cap_bytes = FETCH_MAX_BYTES;
        r.attempts = 1;
        let resp = client.get_raw(&r).ok()?;
        if !resp.complete || std::time::Instant::now() > deadline {
            return None;
        }
        Some((resp.status, resp.body))
    };
    let (year, month) = current_ym();
    // DB-IP attempt: 404 -> previous month; other failure aborts DB-IP.
    let try_dbip = |tpl: &str| -> Option<(Vec<u8>, i32)> {
        for off in [0, 1] {
            let url = tpl.replace("{ym}", &ym(off, year, month));
            match fetch(&url) {
                Some((200, body)) => return Some((body, off)),
                Some((404, _)) => continue,
                _ => return None,
            }
        }
        None
    };
    let dbip = (|| -> Option<(CcRanges, CcRanges, AsnRanges, AsnRanges, String)> {
        let (country_raw, off) = try_dbip(DBIP_COUNTRY_URL)?;
        let (v4c, v6c) = parse_dbip_country(&country_raw).ok()?;
        if v4c.is_empty() || v6c.is_empty() {
            return None;
        }
        let (asn_raw, _) = try_dbip(DBIP_ASN_URL)?;
        let (v4a, v6a) = parse_dbip_asn(&asn_raw).ok()?;
        if v4a.is_empty() && v6a.is_empty() {
            return None;
        }
        Some((
            v4c,
            v6c,
            v4a,
            v6a,
            format!("dbip-lite-{}", ym(off, year, month)),
        ))
    })();
    let (mut v4c, mut v6c, mut v4a, mut v6a, mut source) = match dbip {
        Some((a, b, c, d, src)) => (a, b, c, d, src),
        None => {
            // RIR whole-source fallback: all five concurrently
            // (baseline _try_rir), any failure aborts the round.
            let fetched: Vec<Option<(u16, Vec<u8>)>> = std::thread::scope(|sc| {
                let handles: Vec<_> = RIR_URLS
                    .iter()
                    .map(|(_, url)| sc.spawn(|| fetch(url)))
                    .collect();
                handles
                    .into_iter()
                    .map(|h| h.join().unwrap_or(None))
                    .collect()
            });
            let mut all4: CcRanges = Vec::new();
            let mut all6: CcRanges = Vec::new();
            for item in fetched {
                let Some((200, raw)) = item else { return };
                let text = String::from_utf8_lossy(&raw);
                let (r4, r6, _) = parse_rir(&text);
                if r4.is_empty() && r6.is_empty() {
                    return;
                }
                all4.extend(r4);
                all6.extend(r6);
            }
            if all4.is_empty() || all6.is_empty() {
                return;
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
    // Choose a writable publish dir + take its lock (critical section).
    let mut chosen: Option<(std::path::PathBuf, ReentrantFileLock)> = None;
    for dir in geo_dirs() {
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
    }
    let Some((dir, _lock)) = chosen else { return };
    let target = dir.join("geo-v1.bin.gz");
    cleanup_stale_geo_temps(&dir);
    // Someone else refreshed while we downloaded: keep theirs.
    if read_path.as_deref().and_then(geo_fingerprint) != before
        && geo_fingerprint(&target) != before
    {
        return;
    }
    // Per-family ASN inheritance from the old DB when new source lacks it.
    let mut asn_built_v4 = None;
    let mut asn_built_v6 = None;
    if v4a.is_empty() || v6a.is_empty() {
        if let Ok(file) = std::fs::File::open(read_path.as_deref().unwrap_or(&target)) {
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
    v4a.sort();
    v6a.sort();
    v4a = merge(v4a);
    v6a = merge(v6a);
    if let Some(oldest) = [asn_built_v4, asn_built_v6].into_iter().flatten().min() {
        source = format!("{source}+asn-{}", epoch_date(oldest));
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
        Err(_) => return,
    };
    if geo_fingerprint(&target) != before && Some(&target) == read_path.as_ref() {
        return;
    }
    let gz = gzip_bytes(&bytes);
    let Some((tmp, mut f)) = create_random_temp(&dir, ".geo-v1-", ".tmp") else {
        return;
    };
    use std::io::Write as _;
    let ok = f.write_all(&gz).is_ok() && f.sync_all().is_ok();
    drop(f);
    if !ok || std::fs::rename(&tmp, &target).is_err() {
        let _ = std::fs::remove_file(&tmp);
        return;
    }
    if let Ok(d) = std::fs::File::open(&dir) {
        let _ = d.sync_all();
    }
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
type LockRegistry =
    Mutex<std::collections::HashMap<std::path::PathBuf, (std::thread::ThreadId, usize, FileLock)>>;
fn lock_registry() -> &'static LockRegistry {
    static REG: OnceLock<LockRegistry> = OnceLock::new();
    REG.get_or_init(|| Mutex::new(std::collections::HashMap::new()))
}
fn lock_key(path: &std::path::Path) -> std::path::PathBuf {
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir().unwrap_or_default().join(path)
    };
    match (
        abs.parent().and_then(|d| std::fs::canonicalize(d).ok()),
        abs.file_name(),
    ) {
        (Some(dir), Some(name)) => dir.join(name),
        _ => abs,
    }
}
pub(crate) fn acquire_file_lock(path: &std::path::Path) -> Option<ReentrantFileLock> {
    let key = lock_key(path);
    let me = std::thread::current().id();
    let mut reg = lock_registry().lock().unwrap_or_else(|e| e.into_inner());
    if let Some((owner, count, _)) = reg.get_mut(&key) {
        if *owner == me {
            *count += 1;
            return Some(ReentrantFileLock { key });
        }
        return None; // held by another thread in this process
    }
    // Hold registry across OS acquire so two threads cannot both pass
    // the registry check; OS wait is bounded (unix NB / windows 10s).
    let os = acquire_file_lock_os(path)?;
    reg.insert(key.clone(), (me, 1, os));
    Some(ReentrantFileLock { key })
}
impl Drop for ReentrantFileLock {
    fn drop(&mut self) {
        let mut reg = lock_registry().lock().unwrap_or_else(|e| e.into_inner());
        if let Some((_, count, _)) = reg.get_mut(&self.key) {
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

/// Windows: named mutex derived from the canonical lock path, so a
/// planted symlink/reparse point at the lock path cannot redirect the
/// lock. Wait is bounded (10s, baseline); abandoned mutex counts as
/// acquired. Drop releases + closes.
/// Windows: LockFileEx byte lock on the same lock file the Python
/// baseline locks via msvcrt (geo-v1.bin.gz.lock, first byte), so
/// Python and Rust publishers exclude each other. Bounded wait
/// (10s, baseline); RAII unlock+close on drop, including every
/// early-return path. The OS releases the lock if the process dies.
#[cfg(windows)]
impl Drop for FileLock {
    fn drop(&mut self) {
        if self.win_locked {
            use std::os::windows::io::AsRawHandle;
            extern "system" {
                fn UnlockFileEx(
                    h: *mut std::ffi::c_void,
                    reserved: u32,
                    low: u32,
                    high: u32,
                    overlapped: *mut std::ffi::c_void,
                ) -> i32;
            }
            let mut ov = [0u8; 32];
            unsafe {
                UnlockFileEx(
                    self.file.as_raw_handle() as *mut std::ffi::c_void,
                    0,
                    1,
                    0,
                    ov.as_mut_ptr() as *mut std::ffi::c_void,
                );
            }
        }
    }
}
#[cfg(windows)]
fn acquire_file_lock_windows(path: &std::path::Path) -> Option<FileLock> {
    use std::os::windows::io::AsRawHandle;
    extern "system" {
        fn LockFileEx(
            h: *mut std::ffi::c_void,
            flags: u32,
            reserved: u32,
            low: u32,
            high: u32,
            overlapped: *mut std::ffi::c_void,
        ) -> i32;
    }
    const LOCKFILE_EXCLUSIVE_LOCK: u32 = 0x2;
    const LOCKFILE_FAIL_IMMEDIATELY: u32 = 0x1;
    let f = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(path)
        .ok()?;
    if !f.metadata().map(|m| m.is_file()).unwrap_or(false) {
        return None;
    }
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    loop {
        let mut ov = [0u8; 32];
        let rc = unsafe {
            LockFileEx(
                f.as_raw_handle() as *mut std::ffi::c_void,
                LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY,
                0,
                1,
                0,
                ov.as_mut_ptr() as *mut std::ffi::c_void,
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

pub(crate) fn gzip_bytes(data: &[u8]) -> Vec<u8> {
    use std::io::Write as _;
    let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::best());
    let _ = enc.write_all(data);
    enc.finish().unwrap_or_default()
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
    geo_registry().lock().unwrap().push(h);
}
pub(crate) fn geo_join_registered() {
    geo_join_impl();
}
fn geo_registry() -> &'static Mutex<Vec<std::thread::JoinHandle<()>>> {
    static REG: OnceLock<Mutex<Vec<std::thread::JoinHandle<()>>>> = OnceLock::new();
    REG.get_or_init(|| Mutex::new(Vec::new()))
}
fn geo_join_impl() {
    let handles: Vec<_> = std::mem::take(&mut *geo_registry().lock().unwrap());
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    for h in handles {
        while !h.is_finished() && std::time::Instant::now() < deadline {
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

    fn tmpdir(tag: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!(
            "acheck-geo-lock-test-{}-{}-{tag}",
            std::process::id(),
            random_suffix()
        ));
        std::fs::create_dir_all(&d).unwrap();
        d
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
            acquire_file_lock(&path).is_some(),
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
        assert!(acquire_file_lock(&path).is_some());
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
}
