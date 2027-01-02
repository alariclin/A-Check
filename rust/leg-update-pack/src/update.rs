//! Update check + signed-manifest verification.
//!
//! Baseline (acheck.py `check_update` L17995, menu 6 only, manual):
//! GET https://api.github.com/repos/alariclin/A-Check/releases/latest,
//! UA `acheck/{VERSION}`, shared 8s deadline, compare `tag_name`
//! (strip exactly one leading `v`) against local VERSION. No signature,
//! no anti-rollback, no expiry — this module keeps that classification
//! byte-compatible (`classify_github_latest`) and adds the signed layer
//! the rewrite requires before any downloaded asset may be trusted:
//!
//! * STATUS: signed-manifest verification is implemented and unit-
//!   tested but NOT ENABLED in the integration binary (no production
//!   keyring compiled in, check_update only classifies GitHub latest).
//!   Do not claim signed updates are live until a keyring is provisioned.
//! * Manifest = exact JSON bytes, detached Ed25519 signature (base64 of
//!   raw 64 bytes, same wire form as A-Box SIGNING) over those bytes.
//!   Verification never re-serializes: sign/verify the fetched bytes.
//! * `seq` strictly monotonic: persisted highest accepted seq; a lower
//!   seq is rollback and is refused even with a valid signature. Equal
//!   seq is accepted only for the identical manifest hash (idempotent
//!   re-check); equal seq with different bytes is refused.
//! * `expires_at` (unix seconds) must be in the future; `issued_at`
//!   must not be beyond a small clock-skew allowance. Expired manifests
//!   are refused even if seq is newer (stale-mirror replay).
//! * Keyring is compiled in by the caller (trust root never fetched);
//!   revoked keys are refused by sha256 fingerprint of the raw pubkey,
//!   mirroring A-Box `ABOX_REVOKED_PUBKEY_FPS`.
//! * Every asset carries sha256+size; bytes are verified before use.
//! * Persisted seq state is fail-closed: a corrupt/unreadable state
//!   file refuses the update instead of resetting seq to 0.
//!
//! Fetching is injected: integration wires reqwest/rustls with
//! `GITHUB_LATEST_URL` / `user_agent()` / `DEADLINE_SECS` and maps
//! transport errors onto `Cause` (same strings baseline prints).

use aws_lc_rs::digest::{SHA256, digest};
#[cfg(any(feature = "signed-update", test))]
use aws_lc_rs::signature::{ED25519, UnparsedPublicKey};
use serde_json::Value;
#[cfg(any(feature = "signed-update", test))]
use std::fs;
#[cfg(any(feature = "signed-update", test))]
use std::io::Write;
#[cfg(any(feature = "signed-update", test))]
use std::path::{Path, PathBuf};

pub const GITHUB_LATEST_URL: &str =
    "https://api.github.com/repos/alariclin/A-Check/releases/latest";
pub const DEADLINE_SECS: u64 = 8;
#[cfg(any(feature = "signed-update", test))]
pub const MAX_MANIFEST_BYTES: usize = 256 * 1024;
#[cfg(any(feature = "signed-update", test))]
pub const CLOCK_SKEW_SECS: i64 = 300;

pub fn user_agent(version: &str) -> String {
    format!("acheck/{version}")
}

/// Baseline `_parse_version`: 1-4 dot pieces, ASCII digits, each <=10
/// chars. Anything else is None (response-side error upstream).
pub fn parse_version(v: &str) -> Option<Vec<u64>> {
    let pieces: Vec<&str> = v.trim().split('.').collect();
    if pieces.is_empty() || pieces.len() > 4 {
        return None;
    }
    let mut out = Vec::new();
    for p in pieces {
        // F-34: leading zeros ("04.16", "00") are not a canonical
        // version — reject instead of silently equating with 4.16.
        if p.is_empty()
            || p.len() > 10
            || !p.bytes().all(|b| b.is_ascii_digit())
            || (p.len() > 1 && p.starts_with('0'))
        {
            return None;
        }
        out.push(p.parse::<u64>().ok()?);
    }
    Some(out)
}

fn cmp_version(a: &[u64], b: &[u64]) -> std::cmp::Ordering {
    let n = a.len().max(b.len());
    for i in 0..n {
        let x = a.get(i).copied().unwrap_or(0);
        let y = b.get(i).copied().unwrap_or(0);
        match x.cmp(&y) {
            std::cmp::Ordering::Equal => continue,
            o => return o,
        }
    }
    std::cmp::Ordering::Equal
}

/// Baseline failure causes, printed as `[cause: %s]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Cause {
    Timeout,
    Dns,
    Connection,
    Http(u16),
    Response,
    Unknown,
}
impl Cause {
    pub fn as_str(&self) -> String {
        match self {
            Cause::Timeout => "timeout".into(),
            Cause::Dns => "dns".into(),
            Cause::Connection => "connection".into(),
            Cause::Http(c) => format!("http_{c}"),
            Cause::Response => "response".into(),
            Cause::Unknown => "unknown".into(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpdateStatus {
    Available { latest: String },
    Latest,
    Ahead { latest: String },
    Failed { cause: Cause },
}

/// Classify a fetched GitHub `releases/latest` body exactly as baseline:
/// non-object JSON / missing, empty or unparseable tag -> response;
/// strip exactly one leading `v` (`vv4.17.16` stays invalid).
pub fn classify_github_latest(body: &[u8], current: &str) -> UpdateStatus {
    let parsed: Result<Value, _> = serde_json::from_slice(body);
    let tag = match parsed {
        Ok(Value::Object(m)) => match m.get("tag_name") {
            Some(Value::String(s)) => s.clone(),
            _ => String::new(),
        },
        _ => {
            return UpdateStatus::Failed {
                cause: Cause::Response,
            };
        }
    };
    let latest = tag.strip_prefix('v').unwrap_or(&tag).to_string();
    let (lv, cv) = match (parse_version(&latest), parse_version(current)) {
        (Some(l), Some(c)) if !latest.is_empty() => (l, c),
        _ => {
            return UpdateStatus::Failed {
                cause: Cause::Response,
            };
        }
    };
    match cmp_version(&lv, &cv) {
        std::cmp::Ordering::Greater => UpdateStatus::Available { latest },
        std::cmp::Ordering::Equal => UpdateStatus::Latest,
        std::cmp::Ordering::Less => UpdateStatus::Ahead { latest },
    }
}

// ---------------------------------------------------------------------
// Signed manifest: NOT ENABLED in production (ML-02). Compiled only
// under the `signed-update` feature (or in this crate's own tests);
// the shipped binary carries no dead verification layer and no
// keyring. Enable only together with a provisioned production
// keyring and a caller that verifies before trusting any asset.
// ---------------------------------------------------------------------
/// Lowercase hex via lookup table (OPT-16): one allocation, no
/// per-byte format!. A/B (rustc -O, 200k x 32 B): ~1.5-2.4 s for
/// format!-collect vs ~74 ms table, byte-identical output.
pub fn hex_encode(data: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(data.len() * 2);
    for &b in data {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0x0f) as usize] as char);
    }
    s
}

pub fn sha256_hex(data: &[u8]) -> String {
    hex_encode(digest(&SHA256, data).as_ref())
}

#[cfg(any(feature = "signed-update", test))]
mod signed {
    use super::*;

    pub fn pubkey_fingerprint(pubkey: &[u8; 32]) -> String {
        sha256_hex(pubkey)
    }

    #[derive(Debug, Clone)]
    pub struct TrustedKey {
        pub key_id: String,
        /// Raw 32-byte Ed25519 public key.
        pub pubkey: [u8; 32],
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Asset {
        pub name: String,
        pub sha256_hex: String,
        pub size: u64,
        pub url: String,
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Manifest {
        pub seq: u64,
        pub version: String,
        pub issued_at: i64,
        pub expires_at: i64,
        pub key_id: String,
        pub assets: Vec<Asset>,
        /// sha256 hex of the exact signed bytes.
        pub manifest_sha256_hex: String,
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Reject {
        TooLarge,
        BadJson,
        BadField(&'static str),
        UnknownKey,
        RevokedKey,
        BadSignature,
        Expired,
        IssuedInFuture,
        Rollback { offered: u64, accepted: u64 },
        SeqReuse { seq: u64 },
        NotNewer { offered: String },
        StateCorrupt,
        StateIo(String),
    }
    impl std::fmt::Display for Reject {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            write!(f, "{self:?}")
        }
    }
    impl std::error::Error for Reject {}

    /// Minimal strict base64 (standard alphabet, padding required) so the
    /// .sig wire form matches A-Box without another dependency.
    pub fn b64_decode(s: &str) -> Option<Vec<u8>> {
        fn val(c: u8) -> Option<u32> {
            match c {
                b'A'..=b'Z' => Some((c - b'A') as u32),
                b'a'..=b'z' => Some((c - b'a' + 26) as u32),
                b'0'..=b'9' => Some((c - b'0' + 52) as u32),
                b'+' => Some(62),
                b'/' => Some(63),
                _ => None,
            }
        }
        let b = s.trim().as_bytes();
        if b.is_empty() || !b.len().is_multiple_of(4) {
            return None;
        }
        let pad = b.iter().rev().take_while(|&&c| c == b'=').count();
        if pad > 2 {
            return None;
        }
        // Padding only at the very end: any interior '=' is rejected
        // (e.g. "QQ==QQ==" must not decode as two padded groups).
        if b[..b.len() - pad].contains(&b'=') {
            return None;
        }
        // Canonical pad bits: the bits discarded by padding must be zero,
        // else two encodings decode to the same signature bytes
        // ("QR==" vs "QQ==").
        if pad == 2 && val(b[b.len() - 3])? & 0x0f != 0 {
            return None;
        }
        if pad == 1 && val(b[b.len() - 2])? & 0x03 != 0 {
            return None;
        }
        let mut out = Vec::with_capacity(b.len() / 4 * 3);
        for chunk in b.chunks(4) {
            let mut acc: u32 = 0;
            for (i, &c) in chunk.iter().enumerate() {
                acc <<= 6;
                if c == b'=' {
                    if i < 2 {
                        return None;
                    }
                } else {
                    acc |= val(c)?;
                }
            }
            out.push((acc >> 16) as u8);
            out.push((acc >> 8) as u8);
            out.push(acc as u8);
        }
        out.truncate(out.len() - pad);
        Some(out)
    }

    pub fn b64_encode(data: &[u8]) -> String {
        const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = String::new();
        for chunk in data.chunks(3) {
            let mut acc: u32 = 0;
            for i in 0..3 {
                acc = (acc << 8) | chunk.get(i).copied().unwrap_or(0) as u32;
            }
            for i in 0..4 {
                if i < chunk.len() + 1 {
                    out.push(T[((acc >> (18 - 6 * i)) & 63) as usize] as char);
                } else {
                    out.push('=');
                }
            }
        }
        out
    }

    /// M27: asset URL gate. Authority is the segment up to the
    /// first '/', '?' or '#': the old split('/')-only check let
    /// "https:///path" (empty host) through and rejected a legal
    /// "https://host?x=@y" (query '@' read as userinfo). Empty
    /// host (incl. ":443" port-only) and userinfo are refused;
    /// fragment/whitespace/control stay refused.
    fn valid_asset_url(s: &str) -> bool {
        let Some(rest) = s.strip_prefix("https://") else {
            return false;
        };
        if s.len() > 2048
            || s.contains('#')
            || s.chars().any(|c| c.is_whitespace() || (c as u32) < 0x20)
        {
            return false;
        }
        let authority = rest.split(['/', '?']).next().unwrap_or("");
        if authority.is_empty() || authority.contains('@') {
            return false;
        }
        // Host part: bracketed IPv6 literal or reg-name, optional
        // :port (digits only). Host must be non-empty.
        let (host, port) = if let Some(end) = authority
            .strip_prefix('[')
            .and_then(|r| r.find(']').map(|i| (i, &r[i + 1..])))
        {
            let (i, tail) = end;
            let host = &authority[..i + 2];
            if tail.is_empty() {
                (host, None)
            } else if let Some(p) = tail.strip_prefix(':') {
                (host, Some(p))
            } else {
                return false;
            }
        } else {
            match authority.rsplit_once(':') {
                Some((h, p)) => (h, Some(p)),
                None => (authority, None),
            }
        };
        // Neon-final: a bracketed host must be an IPv6 literal
        // ([::1] yes; [1.2.3.4] / [junk] no), and a reg-name host
        // carries no brackets or colons at all.
        let host_ok = if host.starts_with('[') {
            host.strip_prefix('[')
                .and_then(|r| r.strip_suffix(']'))
                .is_some_and(|inner| inner.parse::<std::net::Ipv6Addr>().is_ok())
        } else {
            !host.is_empty()
                && host
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-'))
        };
        if !host_ok {
            return false;
        }
        match port {
            None => true,
            Some(p) => {
                !p.is_empty()
                    && p.bytes().all(|b| b.is_ascii_digit())
                    && p.parse::<u32>().map(|v| v <= 65535).unwrap_or(false)
            }
        }
    }

    fn parse_manifest(bytes: &[u8]) -> Result<Manifest, Reject> {
        if bytes.len() > MAX_MANIFEST_BYTES {
            return Err(Reject::TooLarge);
        }
        let v: Value = serde_json::from_slice(bytes).map_err(|_| Reject::BadJson)?;
        let o = v.as_object().ok_or(Reject::BadJson)?;
        // F-34 manifest校验: unknown top-level fields are refused
        // (a future/foreign field must not ride a valid signature
        // into semantics this verifier does not understand).
        if o.keys().any(|k| {
            !matches!(
                k.as_str(),
                "format_version"
                    | "seq"
                    | "version"
                    | "issued_at"
                    | "expires_at"
                    | "key_id"
                    | "assets"
            )
        }) {
            return Err(Reject::BadField("manifest"));
        }
        if o.get("format_version").and_then(Value::as_u64) != Some(1) {
            return Err(Reject::BadField("format_version"));
        }
        let seq = o
            .get("seq")
            .and_then(Value::as_u64)
            .filter(|&s| s > 0)
            .ok_or(Reject::BadField("seq"))?;
        let version = o
            .get("version")
            .and_then(Value::as_str)
            .filter(|s| parse_version(s).is_some())
            .ok_or(Reject::BadField("version"))?
            .to_string();
        let issued_at = o
            .get("issued_at")
            .and_then(Value::as_i64)
            .ok_or(Reject::BadField("issued_at"))?;
        let expires_at = o
            .get("expires_at")
            .and_then(Value::as_i64)
            .filter(|&e| e > issued_at)
            .ok_or(Reject::BadField("expires_at"))?;
        let key_id = o
            .get("key_id")
            .and_then(Value::as_str)
            .filter(|s| {
                !s.is_empty()
                    && s.len() <= 64
                    && s.bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
            })
            .ok_or(Reject::BadField("key_id"))?
            .to_string();
        let raw_assets = o
            .get("assets")
            .and_then(Value::as_array)
            .filter(|a| !a.is_empty() && a.len() <= 64)
            .ok_or(Reject::BadField("assets"))?;
        let mut assets = Vec::new();
        for a in raw_assets {
            let a = a.as_object().ok_or(Reject::BadField("assets[]"))?;
            if a.keys()
                .any(|k| !matches!(k.as_str(), "name" | "sha256" | "size" | "url"))
            {
                return Err(Reject::BadField("assets[]"));
            }
            let name = a
                .get("name")
                .and_then(Value::as_str)
                .filter(|s| {
                    !s.is_empty()
                        && s.len() <= 128
                        && s.is_ascii()
                        && !s.contains(['/', '\\', ':', '<', '>', '"', '|', '?', '*'])
                        && !s.contains("..")
                        && *s != "."
                        && !s.ends_with('.')
                        && !s.ends_with(' ')
                        && !s.chars().any(|c| (c as u32) < 0x20 || c as u32 == 0x7f)
                        && !matches!(
                            s.split('.')
                                .next()
                                .unwrap_or("")
                                .to_ascii_uppercase()
                                .as_str(),
                            "CON"
                                | "PRN"
                                | "AUX"
                                | "NUL"
                                | "COM1"
                                | "COM2"
                                | "COM3"
                                | "COM4"
                                | "COM5"
                                | "COM6"
                                | "COM7"
                                | "COM8"
                                | "COM9"
                                | "LPT1"
                                | "LPT2"
                                | "LPT3"
                                | "LPT4"
                                | "LPT5"
                                | "LPT6"
                                | "LPT7"
                                | "LPT8"
                                | "LPT9"
                        )
                })
                .ok_or(Reject::BadField("assets[].name"))?
                .to_string();
            let sha = a
                .get("sha256")
                .and_then(Value::as_str)
                .filter(|s| {
                    s.len() == 64
                        && s.bytes()
                            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
                })
                .ok_or(Reject::BadField("assets[].sha256"))?
                .to_string();
            let size = a
                .get("size")
                .and_then(Value::as_u64)
                .filter(|&s| s > 0)
                .ok_or(Reject::BadField("assets[].size"))?;
            let url = a
                .get("url")
                .and_then(Value::as_str)
                .filter(|s| valid_asset_url(s))
                .ok_or(Reject::BadField("assets[].url"))?
                .to_string();
            // Duplicate asset names (case-insensitive: Windows/
            // macOS filesystems) would make install pick one
            // nondeterministically.
            if assets
                .iter()
                .any(|x: &Asset| x.name.eq_ignore_ascii_case(&name))
            {
                return Err(Reject::BadField("assets[].name"));
            }
            assets.push(Asset {
                name,
                sha256_hex: sha,
                size,
                url,
            });
        }
        Ok(Manifest {
            seq,
            version,
            issued_at,
            expires_at,
            key_id,
            assets,
            manifest_sha256_hex: sha256_hex(bytes),
        })
    }

    /// Verify signature + freshness only (no seq/version policy). Split out
    /// so status tooling can inspect a manifest without accepting it.
    pub fn verify_manifest_signature(
        bytes: &[u8],
        sig_b64: &str,
        keyring: &[TrustedKey],
        revoked_fps: &[String],
        now_unix: i64,
    ) -> Result<Manifest, Reject> {
        let m = parse_manifest(bytes)?;
        let key = keyring
            .iter()
            .find(|k| k.key_id == m.key_id)
            .ok_or(Reject::UnknownKey)?;
        // H10: fingerprints are hex; a revocation list written in
        // uppercase must still revoke (case-sensitive contains
        // silently un-revoked the key).
        let fp = pubkey_fingerprint(&key.pubkey);
        if revoked_fps.iter().any(|r| r.eq_ignore_ascii_case(&fp)) {
            return Err(Reject::RevokedKey);
        }
        if sig_b64.trim().len() != 88 {
            return Err(Reject::BadSignature);
        }
        let sig = b64_decode(sig_b64).ok_or(Reject::BadSignature)?;
        if sig.len() != 64 {
            return Err(Reject::BadSignature);
        }
        UnparsedPublicKey::new(&ED25519, &key.pubkey)
            .verify(bytes, &sig)
            .map_err(|_| Reject::BadSignature)?;
        if now_unix >= m.expires_at {
            return Err(Reject::Expired);
        }
        if m.issued_at > now_unix.saturating_add(CLOCK_SKEW_SECS) {
            return Err(Reject::IssuedInFuture);
        }
        Ok(m)
    }

    /// Persisted anti-rollback state: highest accepted seq + its manifest
    /// hash. Missing file = nothing accepted yet (seq 0). Corrupt file =
    /// fail-closed `StateCorrupt`, never a silent reset.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct SeqState {
        pub accepted_seq: u64,
        pub manifest_sha256_hex: String,
    }

    pub fn load_seq_state(path: &Path) -> Result<Option<SeqState>, Reject> {
        // Bounded read: a replaced state path (symlink to /dev/zero, huge
        // file) must fail closed, not buffer unboundedly before the cap.
        use std::io::Read as _;
        // F-34: O_NOFOLLOW|O_NONBLOCK + regular-file check — a
        // planted symlink must not redirect seq state, and a
        // FIFO must fail closed instead of blocking open()
        // forever. Windows opens the reparse point itself.
        let mut opts = fs::OpenOptions::new();
        opts.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
            opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
        }
        let mut f = match opts.open(path) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            // ELOOP (symlink under O_NOFOLLOW) is corrupt state,
            // not a transient IO failure.
            #[cfg(unix)]
            Err(e) if e.raw_os_error() == Some(libc::ELOOP) => return Err(Reject::StateCorrupt),
            Err(e) => return Err(Reject::StateIo(e.to_string())),
        };
        match f.metadata() {
            Ok(m) if m.is_file() && !m.file_type().is_symlink() => {}
            _ => return Err(Reject::StateCorrupt),
        }
        let mut raw = Vec::new();
        std::io::Read::take(&mut f, 64 * 1024 + 1)
            .read_to_end(&mut raw)
            .map_err(|e| Reject::StateIo(e.to_string()))?;
        if raw.len() > 64 * 1024 {
            return Err(Reject::StateCorrupt);
        }
        let v: Value = serde_json::from_slice(&raw).map_err(|_| Reject::StateCorrupt)?;
        let seq = v
            .get("accepted_seq")
            .and_then(Value::as_u64)
            .filter(|&s| s > 0)
            .ok_or(Reject::StateCorrupt)?;
        let hash = v
            .get("manifest_sha256")
            .and_then(Value::as_str)
            .filter(|s| {
                s.len() == 64
                    && s.bytes()
                        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            })
            .ok_or(Reject::StateCorrupt)?
            .to_string();
        Ok(Some(SeqState {
            accepted_seq: seq,
            manifest_sha256_hex: hash,
        }))
    }

    /// Atomic save under the seq-state lock (public entry; cannot
    /// bypass the lock). accept_and_persist holds the lock across
    /// load/check/save and calls the unlocked inner save.
    pub fn save_seq_state(path: &Path, state: &SeqState) -> Result<(), Reject> {
        let _lock = SeqStateLock::acquire(path)?;
        // Anti-rollback is enforced here, not just in accept_and_persist:
        // a direct save must never lower the accepted seq or reuse it
        // for a different manifest (equal seq + same hash is idempotent).
        if let Some(existing) = load_seq_state(path)? {
            if state.accepted_seq < existing.accepted_seq {
                return Err(Reject::Rollback {
                    offered: state.accepted_seq,
                    accepted: existing.accepted_seq,
                });
            }
            if state.accepted_seq == existing.accepted_seq
                && state.manifest_sha256_hex != existing.manifest_sha256_hex
            {
                return Err(Reject::SeqReuse {
                    seq: state.accepted_seq,
                });
            }
        }
        save_seq_state_locked(path, state)
    }

    fn save_seq_state_locked(path: &Path, state: &SeqState) -> Result<(), Reject> {
        // Never write a state load_seq_state would refuse (seq 0 or a
        // non-lowercase-hex hash): that bricks future updates fail-closed.
        if state.accepted_seq == 0
            || state.manifest_sha256_hex.len() != 64
            || !state
                .manifest_sha256_hex
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err(Reject::StateCorrupt);
        }
        let dir = match path.parent() {
            Some(d) if !d.as_os_str().is_empty() => d,
            _ => Path::new("."),
        };
        fs::create_dir_all(dir).map_err(|e| Reject::StateIo(e.to_string()))?;
        // Random O_EXCL temp (never follow a pre-planted symlink).
        let mut tmp = PathBuf::new();
        let mut tmp_file = None;
        for _ in 0..64 {
            let mut buf = [0u8; 12];
            if getrandom::fill(&mut buf).is_err() {
                return Err(Reject::StateIo("no strong randomness".into()));
            }
            let suffix: String = hex_encode(&buf);
            tmp = dir.join(format!(".update-state-{suffix}.tmp"));
            match fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&tmp)
            {
                Ok(f) => {
                    tmp_file = Some(f);
                    break;
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(Reject::StateIo(e.to_string())),
            }
        }
        let tmp_file = match tmp_file {
            Some(f) => f,
            None => return Err(Reject::StateIo("temp collisions".into())),
        };
        let body = serde_json::json!({
            "accepted_seq": state.accepted_seq,
            "manifest_sha256": state.manifest_sha256_hex,
        })
        .to_string();
        let mut tmp_file = Some(tmp_file);
        let write = (|| -> std::io::Result<()> {
            let mut f = tmp_file.take().expect("tmp file present");
            f.write_all(body.as_bytes())?;
            f.write_all(b"\n")?;
            f.sync_all()?;
            drop(f);
            fs::rename(&tmp, path)?;
            // M27: rename is the commit point (same rule as
            // shortcut save_state). A dir-sync failure after it
            // must not report the already-persisted seq as
            // unsaved -- the caller would treat the manifest as
            // unaccepted while anti-rollback state has moved.
            #[cfg(unix)]
            if let Ok(d) = fs::File::open(dir) {
                let _ = d.sync_all();
            }
            Ok(())
        })();
        if write.is_err() {
            let _ = fs::remove_file(&tmp);
        }
        write.map_err(|e| Reject::StateIo(e.to_string()))
    }

    /// Full acceptance policy. On success the caller must persist the new
    /// seq (via `accept_and_persist`) before trusting/downloading assets;
    /// this function alone does not mutate state.
    pub fn check_acceptance(
        m: &Manifest,
        current_version: &str,
        state: Option<&SeqState>,
    ) -> Result<(), Reject> {
        if let Some(s) = state {
            if m.seq < s.accepted_seq {
                return Err(Reject::Rollback {
                    offered: m.seq,
                    accepted: s.accepted_seq,
                });
            }
            if m.seq == s.accepted_seq {
                if m.manifest_sha256_hex != s.manifest_sha256_hex {
                    return Err(Reject::SeqReuse { seq: m.seq });
                }
                // Idempotent re-check of the already-accepted manifest:
                // its version may now equal the running version (we
                // installed it), so equal must pass -- but a running
                // version NEWER than the offered one (manual upgrade
                // after a failed download) must not let the replayed
                // manifest install a downgrade.
                let offered = parse_version(&m.version).ok_or(Reject::BadField("version"))?;
                let current = parse_version(current_version).ok_or(Reject::BadField("current"))?;
                if cmp_version(&offered, &current) == std::cmp::Ordering::Less {
                    return Err(Reject::NotNewer {
                        offered: m.version.clone(),
                    });
                }
                return Ok(());
            }
        }
        let offered = parse_version(&m.version).ok_or(Reject::BadField("version"))?;
        let current = parse_version(current_version).ok_or(Reject::BadField("current"))?;
        if cmp_version(&offered, &current) != std::cmp::Ordering::Greater {
            return Err(Reject::NotNewer {
                offered: m.version.clone(),
            });
        }
        Ok(())
    }

    /// Verify + accept + persist seq, in that order. Persisting before the
    /// download is deliberate: a crash mid-download must not reopen the
    /// rollback window for an older signed manifest.
    pub fn accept_and_persist(
        bytes: &[u8],
        sig_b64: &str,
        keyring: &[TrustedKey],
        revoked_fps: &[String],
        now_unix: i64,
        current_version: &str,
        state_path: &Path,
    ) -> Result<Manifest, Reject> {
        let m = verify_manifest_signature(bytes, sig_b64, keyring, revoked_fps, now_unix)?;
        // Serialize load -> check -> save across processes: without the
        // lock two concurrent accepts could both pass the seq check
        // (equal seq, different manifest) and the later save would
        // silently bless a reuse.
        let _lock = SeqStateLock::acquire(state_path)?;
        let state = load_seq_state(state_path)?;
        check_acceptance(&m, current_version, state.as_ref())?;
        save_seq_state_locked(
            state_path,
            &SeqState {
                accepted_seq: m.seq,
                manifest_sha256_hex: m.manifest_sha256_hex.clone(),
            },
        )?;
        Ok(m)
    }

    /// Cross-process lock for the seq-state critical section (Neon5
    /// Supp6). OS-held lock on `<state>.lock` everywhere: unix flock,
    /// windows LockFileEx byte 0 (same scheme as the geo publish lock).
    /// The old windows O_EXCL sentinel wedged forever when a crash left
    /// the .lock file behind; an OS lock is released by the kernel on
    /// process death and a pre-existing file is simply re-locked.
    /// Bounded wait ~5s, then fail closed (never steal). The lock file
    /// itself is never unlinked while held (unlink+recreate would split
    /// the lock across inodes/handles).
    pub struct SeqStateLock {
        #[cfg(any(unix, windows))]
        _file: fs::File,
        #[cfg(windows)]
        _win_locked: bool,
        #[cfg(not(any(unix, windows)))]
        path: PathBuf,
    }
    #[cfg(windows)]
    #[repr(C)]
    struct SeqOverlapped {
        internal: usize,
        internal_high: usize,
        offset: u32,
        offset_high: u32,
        event: *mut std::ffi::c_void,
    }
    #[cfg(windows)]
    impl SeqOverlapped {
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
    unsafe extern "system" {
        fn LockFileEx(
            h: *mut std::ffi::c_void,
            flags: u32,
            reserved: u32,
            low: u32,
            high: u32,
            overlapped: *mut SeqOverlapped,
        ) -> i32;
        fn UnlockFileEx(
            h: *mut std::ffi::c_void,
            reserved: u32,
            low: u32,
            high: u32,
            overlapped: *mut SeqOverlapped,
        ) -> i32;
    }
    #[cfg(windows)]
    impl Drop for SeqStateLock {
        fn drop(&mut self) {
            if self._win_locked {
                use std::os::windows::io::AsRawHandle;
                let mut ov = SeqOverlapped::zeroed();
                unsafe {
                    UnlockFileEx(self._file.as_raw_handle(), 0, 1, 0, &mut ov);
                }
            }
        }
    }
    impl SeqStateLock {
        pub fn acquire(state_path: &Path) -> Result<Self, Reject> {
            let dir = match state_path.parent() {
                Some(d) if !d.as_os_str().is_empty() => d,
                _ => Path::new("."),
            };
            fs::create_dir_all(dir).map_err(|e| Reject::StateIo(e.to_string()))?;
            // M27: append ".lock" to the OsStr, never via display()
            // (lossy: a non-UTF8 state path locked a different,
            // replacement-char path than the state it guards).
            let lock_path = {
                let mut os = state_path.as_os_str().to_os_string();
                os.push(".lock");
                PathBuf::from(os)
            };
            #[cfg(unix)]
            {
                use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
                use std::os::unix::io::AsRawFd;
                // Bounded wait ~5s (same as windows), then fail closed;
                // re-verify the path still names the held inode after the
                // wait (an unlink+recreate while waiting would otherwise
                // split the lock across inodes).
                let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
                loop {
                    let f = fs::OpenOptions::new()
                        .read(true)
                        .write(true)
                        .create(true)
                        .truncate(false)
                        .custom_flags(libc::O_NOFOLLOW)
                        .open(&lock_path)
                        .map_err(|e| Reject::StateIo(e.to_string()))?;
                    if !f.metadata().map(|m| m.is_file()).unwrap_or(false) {
                        return Err(Reject::StateIo("seq state lock not a file".into()));
                    }
                    if unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
                        let same = match (fs::symlink_metadata(&lock_path), f.metadata()) {
                            (Ok(a), Ok(b)) => a.ino() == b.ino() && a.dev() == b.dev(),
                            _ => false,
                        };
                        if same {
                            return Ok(Self { _file: f });
                        }
                        unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_UN) };
                    }
                    if std::time::Instant::now() >= deadline {
                        return Err(Reject::StateIo("seq state lock timeout".into()));
                    }
                    std::thread::sleep(std::time::Duration::from_millis(10));
                }
            }
            #[cfg(windows)]
            {
                use std::os::windows::fs::OpenOptionsExt;
                use std::os::windows::io::AsRawHandle;
                const LOCKFILE_EXCLUSIVE_LOCK: u32 = 0x2;
                const LOCKFILE_FAIL_IMMEDIATELY: u32 = 0x1;
                // Open the reparse point itself: a planted symlink/
                // junction at the lock path is refused, not followed.
                const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
                let f = fs::OpenOptions::new()
                    .read(true)
                    .write(true)
                    .create(true)
                    .truncate(false)
                    .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
                    .open(&lock_path)
                    .map_err(|e| Reject::StateIo(e.to_string()))?;
                let md = f.metadata().map_err(|e| Reject::StateIo(e.to_string()))?;
                if !md.is_file() || md.file_type().is_symlink() {
                    return Err(Reject::StateIo("seq state lock not a file".into()));
                }
                let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
                loop {
                    let mut ov = SeqOverlapped::zeroed();
                    let rc = unsafe {
                        LockFileEx(
                            f.as_raw_handle(),
                            LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY,
                            0,
                            1,
                            0,
                            &mut ov,
                        )
                    };
                    if rc != 0 {
                        return Ok(Self {
                            _file: f,
                            _win_locked: true,
                        });
                    }
                    if std::time::Instant::now() >= deadline {
                        return Err(Reject::StateIo("seq state lock timeout".into()));
                    }
                    std::thread::sleep(std::time::Duration::from_millis(10));
                }
            }
            #[cfg(not(any(unix, windows)))]
            {
                for _ in 0..500 {
                    match fs::OpenOptions::new()
                        .write(true)
                        .create_new(true)
                        .open(&lock_path)
                    {
                        Ok(_) => return Ok(Self { path: lock_path }),
                        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                            std::thread::sleep(std::time::Duration::from_millis(10));
                        }
                        Err(e) => return Err(Reject::StateIo(e.to_string())),
                    }
                }
                Err(Reject::StateIo("seq state lock timeout".into()))
            }
        }
    }
    #[cfg(not(any(unix, windows)))]
    impl Drop for SeqStateLock {
        fn drop(&mut self) {
            let _ = fs::remove_file(&self.path);
        }
    }

    /// Asset bytes must match manifest size+sha256 before any use.
    pub fn verify_asset(asset: &Asset, bytes: &[u8]) -> bool {
        bytes.len() as u64 == asset.size && sha256_hex(bytes) == asset.sha256_hex
    }
}
#[cfg(any(feature = "signed-update", test))]
pub use signed::*;

#[cfg(test)]
mod seq_lock_tests {
    use super::*;

    fn tmp_state(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("acheck-seq-lock-{}-{tag}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d.join("update-state.json")
    }

    #[test]
    fn neon5_stale_lock_file_does_not_wedge() {
        // Crash residual: a pre-existing .lock file (old windows
        // sentinel) must not block save on any OS-lock platform.
        let state = tmp_state("stale");
        fs::write(format!("{}.lock", state.display()), b"").unwrap();
        let st = SeqState {
            accepted_seq: 7,
            manifest_sha256_hex: "a".repeat(64),
        };
        save_seq_state(&state, &st).expect("stale .lock must not wedge");
        assert_eq!(load_seq_state(&state).unwrap(), Some(st));
        let _ = fs::remove_dir_all(state.parent().unwrap());
    }

    #[test]
    fn neon5_concurrent_saves_serialize() {
        // Threads contending on the OS lock: every save succeeds,
        // final state is one writer's complete record (no torn mix).
        let state = tmp_state("conc");
        let mut handles = Vec::new();
        for i in 1..=8u64 {
            let p = state.clone();
            handles.push(std::thread::spawn(move || {
                save_seq_state(
                    &p,
                    &SeqState {
                        accepted_seq: i,
                        manifest_sha256_hex: format!("{i:064x}"),
                    },
                )
            }));
        }
        for h in handles {
            // Monotonic guard: a writer whose seq was overtaken by a
            // higher concurrent save is refused (Rollback), never a
            // silent downgrade; at least the max writer succeeds.
            match h.join().unwrap() {
                Ok(()) | Err(Reject::Rollback { .. }) => {}
                other => panic!("concurrent save: {other:?}"),
            }
        }
        let fin = load_seq_state(&state).unwrap().expect("final state");
        assert_eq!(fin.accepted_seq, 8, "highest seq must win: {fin:?}");
        assert_eq!(
            fin.manifest_sha256_hex,
            format!("{:064x}", fin.accepted_seq),
            "seq/hash pair torn across writers: {fin:?}"
        );
        // Direct downgrade / seq-reuse saves are refused.
        assert!(matches!(
            save_seq_state(
                &state,
                &SeqState {
                    accepted_seq: 1,
                    manifest_sha256_hex: "b".repeat(64),
                }
            ),
            Err(Reject::Rollback { .. })
        ));
        assert!(matches!(
            save_seq_state(
                &state,
                &SeqState {
                    accepted_seq: 8,
                    manifest_sha256_hex: "b".repeat(64),
                }
            ),
            Err(Reject::SeqReuse { .. })
        ));
        let _ = fs::remove_dir_all(state.parent().unwrap());
    }

    #[test]
    fn neon5_lock_excludes_second_holder_until_release() {
        let state = tmp_state("excl");
        let first = SeqStateLock::acquire(&state).expect("first");
        let p2 = state.clone();
        let (tx, rx) = std::sync::mpsc::channel();
        let (ready_tx, ready_rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            // Signal immediately before acquire: without this, a
            // thread not yet scheduled within the probe window made
            // the test pass even with no mutual exclusion at all.
            let _ = ready_tx.send(());
            let got = SeqStateLock::acquire(&p2);
            let _ = tx.send(got.is_ok());
            drop(got);
        });
        ready_rx
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("second holder thread never started");
        // Unix flock blocks, windows polls: either way no acquire
        // while held (bounded wait exceeds this probe window).
        // Timeout = still blocked (pass); a value or a disconnect
        // (thread panic) must fail, not read as blocked.
        match rx.recv_timeout(std::time::Duration::from_millis(500)) {
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
            other => panic!("second holder acquired while first held: {other:?}"),
        }
        drop(first);
        assert!(
            rx.recv_timeout(std::time::Duration::from_secs(6))
                .unwrap_or(false),
            "second holder never acquired after release"
        );
        let _ = fs::remove_dir_all(state.parent().unwrap());
    }
}
