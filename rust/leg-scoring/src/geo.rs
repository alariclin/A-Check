//! Offline GeoDB ported from acheck.py L22079-L22500: `_norm_cc`,
//! `_ipv4int/_ipv6int/_ipint`, `_ym`, `_merge`, `_gunzip_limited`,
//! `parse_dbip_country/asn`, `_rir_uint`, `parse_rir`, `_pack_section`,
//! `build_geo_bytes`, `_unpack_section`, `GeoDB`.
//!
//! Binary format `ACHKGEO1` v1: magic(8) + version u16 BE + meta_len u32 BE
//! plus meta JSON + 4 sections (v4 country, v6 country, v4 ASN, v6 ASN).
//! Section: count u32 BE + starts + ends + payloads (2-byte CC or u32 ASN),
//! addresses 4 bytes (v4) / 16 bytes (v6), all big-endian. The on-disk
//! file is this buffer gzipped. Byte-compatible with the Python build.

use crate::profile::GeoLookup;
use crate::tables::geo_cc_ok;
use std::io::Read;
use std::net::Ipv6Addr;

pub const GEO_MAGIC: &[u8; 8] = b"ACHKGEO1";
pub const GEO_FORMAT_VERSION: u16 = 1;
pub const STALE_AFTER_SECONDS: u64 = 7 * 24 * 3600;
pub const UPDATE_TOTAL_BUDGET: u64 = 120;
pub const GEO_MAX_DECOMPRESSED_BYTES: usize = 64 * 1024 * 1024;
pub const FETCH_MAX_BYTES: usize = 64 * 1024 * 1024;
pub const ENV_NO_UPDATE: &str = "ACHECK_NO_GEO_UPDATE";
pub const DBIP_COUNTRY_URL: &str = "https://download.db-ip.com/free/dbip-country-lite-{ym}.csv.gz";
pub const DBIP_ASN_URL: &str = "https://download.db-ip.com/free/dbip-asn-lite-{ym}.csv.gz";
pub const RIR_URLS: &[(&str, &str)] = &[
    (
        "apnic",
        "https://ftp.apnic.net/pub/stats/apnic/delegated-apnic-extended-latest",
    ),
    (
        "ripencc",
        "https://ftp.ripe.net/ripe/stats/delegated-ripencc-extended-latest",
    ),
    (
        "arin",
        "https://ftp.arin.net/pub/stats/arin/delegated-arin-extended-latest",
    ),
    (
        "afrinic",
        "https://ftp.afrinic.net/pub/stats/afrinic/delegated-afrinic-extended-latest",
    ),
    (
        "lacnic",
        "https://ftp.lacnic.net/pub/stats/lacnic/delegated-lacnic-extended-latest",
    ),
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GeoError(pub String);

impl std::fmt::Display for GeoError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}
impl std::error::Error for GeoError {}

pub type CcRanges = Vec<(u128, u128, String)>;
pub type AsnRanges = Vec<(u128, u128, u32)>;

fn err<T>(msg: impl Into<String>) -> Result<T, GeoError> {
    Err(GeoError(msg.into()))
}

/// `_norm_cc` (L22111): strip, then validate the ORIGINAL chars (length 2,
/// ASCII, alphabetic) before uppercasing — "ß".upper()=="SS" must not
/// become a valid code. Must be in the ISO set (250 codes; no XX/ZZ/EU/AP).
pub fn norm_cc(cc: &str) -> Option<String> {
    let cc = cc.trim();
    if cc.chars().count() != 2 || !cc.is_ascii() || !cc.chars().all(|c| c.is_alphabetic()) {
        return None;
    }
    let up = cc.to_uppercase();
    if geo_cc_ok(&up) {
        Some(up)
    } else {
        None
    }
}

/// `_ipv4int` (L22125): strict — 4 ASCII-digit octets, no leading zeros,
/// 0..=255. Rejects "1_0", " 1", "+1".
pub fn ipv4int(s: &str) -> Result<u32, GeoError> {
    let parts: Vec<&str> = s.split('.').collect();
    if parts.len() != 4 {
        return err(format!("bad ipv4: {:?}", s));
    }
    let mut n: u32 = 0;
    for p in parts {
        if p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()) {
            return err(format!("bad ipv4 octet: {:?}", p));
        }
        if p.len() > 1 && p.starts_with('0') {
            return err(format!("leading zero octet: {:?}", p));
        }
        let v: u32 = p
            .parse()
            .map_err(|_| GeoError(format!("bad ipv4 octet: {:?}", p)))?;
        if v > 255 {
            return err(format!("ipv4 octet out of range: {:?}", p));
        }
        n = (n << 8) | v;
    }
    Ok(n)
}

/// `_ipv6int` (L22144): inet_pton semantics via std parser.
pub fn ipv6int(s: &str) -> Result<u128, GeoError> {
    s.parse::<Ipv6Addr>()
        .map(u128::from)
        .map_err(|_| GeoError(format!("bad ipv6: {:?}", s)))
}

/// `_ipint` (L22148): (1, v4) or (2, v6) by ':' presence.
pub fn ipint(s: &str) -> Result<(u8, u128), GeoError> {
    if s.contains(':') {
        Ok((2, ipv6int(s)?))
    } else {
        Ok((1, ipv4int(s)? as u128))
    }
}

/// `_ym` (L22154): 'YYYY-MM' for base (year, month) minus offset months.
pub fn ym(offset_months: i32, base_year: i32, base_month: i32) -> String {
    let total = base_year as i64 * 12 + (base_month as i64 - 1) - offset_months as i64;
    let (y, m) = (total.div_euclid(12), total.rem_euclid(12) + 1);
    format!("{:04}-{:02}", y, m)
}

/// `_merge` (L22166): input sorted (start asc, end asc for ties). Adjacent
/// same-payload ranges merge; overlaps are first-wins (later range clipped
/// to prev_end+1, dropped if emptied); inverted ranges dropped.
pub fn merge<P: Clone + PartialEq>(ranges: Vec<(u128, u128, P)>) -> Vec<(u128, u128, P)> {
    let mut out: Vec<(u128, u128, P)> = Vec::new();
    for (mut s, e, p) in ranges {
        if s > e {
            continue;
        }
        if let Some(last) = out.last() {
            if s <= last.1 {
                if last.1 == u128::MAX {
                    continue;
                }
                s = last.1 + 1;
                if s > e {
                    continue;
                }
            }
        }
        match out.last_mut() {
            Some(last) if s <= last.1 + 1 && last.2 == p => {
                if e > last.1 {
                    last.1 = e;
                }
            }
            _ => out.push((s, e, p)),
        }
    }
    out
}

/// `_gunzip_limited` (L22189): multi-member gzip, hard decompressed cap —
/// reads limit+1 and fails rather than allocating past the cap.
pub fn gunzip_limited(raw: &[u8], limit: usize) -> Result<Vec<u8>, GeoError> {
    let mut dec = flate2::read::MultiGzDecoder::new(raw);
    let mut buf = Vec::new();
    dec.by_ref()
        .take((limit as u64).saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|e| GeoError(format!("gzip: {}", e)))?;
    if buf.len() > limit {
        return err(format!("decompressed data too large (>{} bytes)", limit));
    }
    Ok(buf)
}

/// Python csv.reader (default dialect) over text. Returns rows; a field
/// over the 128 KiB csv limit or a NUL byte is a hard error for the whole
/// input (csv.Error fail-closed, G-R7-8) — never a partial prefix.
#[allow(unused_assignments)] // macro end_row resets flags read next loop
pub fn csv_rows(text: &str) -> Result<Vec<Vec<String>>, GeoError> {
    // Collecting wrapper retains every row: charge each row/field
    // its heap overhead against a budget so a tiny-field flood
    // (",\n" x 4M = 8 MiB in, ~500 MiB of Vec/String shells out)
    // errors instead of OOMing. Internal parsers stream via
    // csv_rows_each and never retain rows.
    const RETAIN_BUDGET: usize = 128 * 1024 * 1024;
    let mut rows = Vec::new();
    let mut retained = 0usize;
    let mut over = false;
    csv_rows_each(text, &mut |row| {
        retained += 128 + row.iter().map(|f| 32 + f.len()).sum::<usize>();
        if retained > RETAIN_BUDGET {
            over = true;
        } else if !over {
            rows.push(row);
        }
    })?;
    if over {
        return err("csv: retained rows exceed budget");
    }
    Ok(rows)
}

/// Streaming csv_rows: each row is handed to `f` and dropped, so
/// peak memory is one row regardless of row count.
#[allow(unused_assignments)] // macro end_row resets flags read next loop
pub fn csv_rows_each(text: &str, f: &mut dyn FnMut(Vec<String>)) -> Result<(), GeoError> {
    const FIELD_LIMIT: usize = 131072;
    // Total materialization cap: tiny-field floods must not OOM.
    const MAX_ROWS: usize = 4_000_000;
    const MAX_FIELDS: usize = 8_000_000;
    let mut total_fields = 0usize;
    if text.contains('\0') {
        return err("csv: line contains NUL");
    }
    // Pre-size from the newline count (capped: a hostile
    // ",\n" flood must not preallocate the full row cap).
    let mut n_rows = 0usize;
    let mut row: Vec<String> = Vec::with_capacity(4);
    let mut field = String::new();
    let mut chars = text.chars().peekable();
    let mut in_quotes = false;
    let mut field_started = false; // any char/quote seen for current field
    let mut row_started = false;
    macro_rules! end_field {
        () => {{
            if field.len() > FIELD_LIMIT {
                return err("csv: field larger than field limit");
            }
            total_fields += 1;
            if total_fields > MAX_FIELDS {
                return err("csv: too many fields");
            }
            row.push(std::mem::take(&mut field));
            field_started = false;
        }};
    }
    macro_rules! end_row {
        () => {{
            // Python csv: blank line = zero-field row.
            if row_started || field_started || !row.is_empty() {
                end_field!();
            }
            if n_rows >= MAX_ROWS {
                return err("csv: too many rows");
            }
            n_rows += 1;
            f(std::mem::take(&mut row));
            row_started = false;
        }};
    }
    while let Some(c) = chars.next() {
        if in_quotes {
            if c == '"' {
                if chars.peek() == Some(&'"') {
                    chars.next();
                    field.push('"');
                    if field.len() > FIELD_LIMIT {
                        return err("csv: field larger than field limit");
                    }
                } else {
                    in_quotes = false;
                }
            } else {
                field.push(c);
                if field.len() > FIELD_LIMIT {
                    return err("csv: field larger than field limit");
                }
            }
            continue;
        }
        match c {
            '"' if !field_started => {
                in_quotes = true;
                field_started = true;
                row_started = true;
            }
            ',' => {
                end_field!();
                row_started = true;
            }
            '\r' => {
                if chars.peek() == Some(&'\n') {
                    chars.next();
                }
                end_row!();
            }
            '\n' => end_row!(),
            _ => {
                field.push(c);
                if field.len() > FIELD_LIMIT {
                    return err("csv: field larger than field limit");
                }
                field_started = true;
                row_started = true;
            }
        }
    }
    // Unterminated quote: Python csv (strict=False) yields the field as-is.
    if row_started || field_started || !row.is_empty() {
        end_row!();
    }
    Ok(())
}

fn sort_ranges<P: Ord>(v: &mut [(u128, u128, P)]) {
    v.sort();
}

/// `parse_dbip_country` (L22198): rows of exactly 3 fields; bad rows
/// skipped individually; csv-level corruption fails the whole parse.
pub fn parse_dbip_country(raw_gz: &[u8]) -> Result<(CcRanges, CcRanges), GeoError> {
    let text =
        String::from_utf8_lossy(&gunzip_limited(raw_gz, GEO_MAX_DECOMPRESSED_BYTES)?).into_owned();
    let (mut v4, mut v6) = (Vec::new(), Vec::new());
    csv_rows_each(&text, &mut |row| {
        if row.len() != 3 {
            return;
        }
        let (a, b, cc) = (&row[0], &row[1], &row[2]);
        let cc = match norm_cc(cc) {
            Some(cc) => cc,
            None => return,
        };
        if a.contains(':') {
            if let (Ok(s), Ok(e)) = (ipv6int(a), ipv6int(b)) {
                v6.push((s, e, cc));
            }
        } else if let (Ok(s), Ok(e)) = (ipv4int(a), ipv4int(b)) {
            v4.push((s as u128, e as u128, cc));
        }
    })?;
    sort_ranges(&mut v4);
    sort_ranges(&mut v6);
    Ok((merge(v4), merge(v6)))
}

/// `parse_dbip_asn` (L22225): >=3 fields, ASN ASCII decimal 1-10 chars,
/// <= 0xFFFFFFFF; extra fields ignored.
pub fn parse_dbip_asn(raw_gz: &[u8]) -> Result<(AsnRanges, AsnRanges), GeoError> {
    let text =
        String::from_utf8_lossy(&gunzip_limited(raw_gz, GEO_MAX_DECOMPRESSED_BYTES)?).into_owned();
    let (mut v4, mut v6) = (Vec::new(), Vec::new());
    csv_rows_each(&text, &mut |row| {
        if row.len() < 3 {
            return;
        }
        let sn = row[2].trim();
        if sn.is_empty() || sn.len() > 10 || !sn.bytes().all(|b| b.is_ascii_digit()) {
            return;
        }
        let n: u64 = match sn.parse() {
            Ok(n) => n,
            Err(_) => return,
        };
        if n > 0xFFFF_FFFF {
            return;
        }
        let (a, b) = (&row[0], &row[1]);
        if a.contains(':') {
            if let (Ok(s), Ok(e)) = (ipv6int(a), ipv6int(b)) {
                v6.push((s, e, n as u32));
            }
        } else if let (Ok(s), Ok(e)) = (ipv4int(a), ipv4int(b)) {
            v4.push((s as u128, e as u128, n as u32));
        }
    })?;
    sort_ranges(&mut v4);
    sort_ranges(&mut v6);
    Ok((merge(v4), merge(v6)))
}

/// `_rir_uint` (L22255): ASCII digits only (empty rejected).
pub fn rir_uint(s: &str) -> Result<u128, GeoError> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return err(format!("bad rir number: {:?}", s));
    }
    s.parse::<u128>()
        .map_err(|_| GeoError(format!("bad rir number: {:?}", s)))
}

/// `parse_rir` (L22262): delegated-extended text -> (v4, v6, asn_reg).
/// Only allocated/assigned rows; cc="*" and unknown CC skipped.
pub fn parse_rir(text: &str) -> (CcRanges, CcRanges, CcRanges) {
    let (mut v4, mut v6, mut asn) = (Vec::new(), Vec::new(), Vec::new());
    for line in text.lines() {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let p: Vec<&str> = line.split('|').collect();
        if p.len() < 7 || p[1] == "*" {
            continue;
        }
        let status = p[6].trim().to_lowercase();
        if status != "allocated" && status != "assigned" {
            continue;
        }
        let cc = match norm_cc(p[1]) {
            Some(cc) => cc,
            None => continue,
        };
        match p[2] {
            "ipv4" => {
                if let (Ok(s), Ok(cnt)) = (ipv4int(p[3]), rir_uint(p[4])) {
                    if cnt >= 1 {
                        if let Some(e) = (s as u128).checked_add(cnt - 1) {
                            if e <= 0xFFFF_FFFF {
                                v4.push((s as u128, e, cc));
                            }
                        }
                    }
                }
            }
            "ipv6" => {
                if let (Ok(s), Ok(pre)) = (ipv6int(p[3]), rir_uint(p[4])) {
                    if pre == 0 {
                        // step=2^128: only s=0 is aligned, e=2^128-1 passes
                        if s == 0 {
                            v6.push((0, u128::MAX, cc));
                        }
                    } else if pre <= 128 {
                        let step: u128 = 1u128 << (128 - pre as u32);
                        if s % step == 0 {
                            // s + (step - 1), checked: s + step
                            // overflows at the top aligned range.
                            if let Some(e) = s.checked_add(step - 1) {
                                v6.push((s, e, cc));
                            }
                        }
                    }
                }
            }
            "asn" => {
                if let (Ok(s), Ok(cnt)) = (rir_uint(p[3]), rir_uint(p[4])) {
                    if cnt >= 1 {
                        if let Some(e) = s.checked_add(cnt - 1) {
                            if e <= 0xFFFF_FFFF {
                                asn.push((s, e, cc));
                            }
                        }
                    }
                }
            }
            _ => {}
        }
    }
    sort_ranges(&mut v4);
    sort_ranges(&mut v6);
    sort_ranges(&mut asn);
    (merge(v4), merge(v6), merge(asn))
}

// ---------------------------------------------------------------- pack/unpack

#[derive(Debug, Clone, PartialEq)]
pub enum Payload {
    Cc(Vec<u8>), // concatenated 2-byte codes, as Python keeps bytes
    Asn(Vec<u32>),
}

#[derive(Debug, Clone, PartialEq)]
pub struct Section {
    pub starts: Vec<u128>,
    pub ends: Vec<u128>,
    pub payloads: Payload,
}

/// OPT-12: append directly into the caller's preallocated `out`
/// instead of building a temporary Vec per section (4 temp
/// buffers, each copied once). Validation still runs before any
/// byte of
/// this section is written, so an error leaves `out` untouched
/// for this section (the caller drops `out` on error regardless).
fn pack_section_cc(
    out: &mut Vec<u8>,
    ranges: &[(u128, u128, String)],
    v6: bool,
) -> Result<(), GeoError> {
    // Writer must not emit what the loader rejects (XX payload,
    // inverted/overlapping ranges, v4 addr past u32::MAX silently
    // truncated by push_addr): validate with the load-side rules
    // before writing any byte of this section. ZZ sentinel stays
    // allowed, exactly as validate_cc_payload allows it.
    for (s, e, p) in ranges {
        if p.len() != 2 || !p.is_ascii() || (p != "ZZ" && !geo_cc_ok(p)) {
            return err(format!("bad 2s payload: {:?}", p));
        }
        if !v6 && (*s > u32::MAX as u128 || *e > u32::MAX as u128) {
            return err("v4 range address exceeds u32::MAX");
        }
    }
    validate_range_pairs(ranges)?;
    out.extend_from_slice(&(ranges.len() as u32).to_be_bytes());
    for (s, _, _) in ranges {
        push_addr(out, *s, v6);
    }
    for (_, e, _) in ranges {
        push_addr(out, *e, v6);
    }
    for (_, _, p) in ranges {
        out.extend_from_slice(p.as_bytes());
    }
    Ok(())
}

fn pack_section_asn(
    out: &mut Vec<u8>,
    ranges: &[(u128, u128, u32)],
    v6: bool,
) -> Result<(), GeoError> {
    if !v6
        && ranges
            .iter()
            .any(|(s, e, _)| *s > u32::MAX as u128 || *e > u32::MAX as u128)
    {
        return err("v4 range address exceeds u32::MAX");
    }
    validate_range_pairs(ranges)?;
    out.extend_from_slice(&(ranges.len() as u32).to_be_bytes());
    for (s, _, _) in ranges {
        push_addr(out, *s, v6);
    }
    for (_, e, _) in ranges {
        push_addr(out, *e, v6);
    }
    for (_, _, p) in ranges {
        out.extend_from_slice(&p.to_be_bytes());
    }
    Ok(())
}

fn push_addr(buf: &mut Vec<u8>, v: u128, v6: bool) {
    if v6 {
        buf.extend_from_slice(&v.to_be_bytes());
    } else {
        buf.extend_from_slice(&(v as u32).to_be_bytes());
    }
}

/// `build_geo_bytes` (L22344). Meta JSON with compact separators, keys in
/// insertion order (source, built, asn_built_v4?, asn_built_v6?) — matching
/// Python json.dumps. `built_ts` 0/None means "now" in Python
/// (`int(built_ts or time.time())`); here None -> caller passes now via
/// `built_ts`; pass Some(0) is treated as now=0? No: to stay pure, None
/// uses SystemTime now, Some(t) uses t verbatim (documented divergence
/// only for the never-used t=0 case).
#[allow(clippy::too_many_arguments)]
pub fn build_geo_bytes(
    v4c: &[(u128, u128, String)],
    v6c: &[(u128, u128, String)],
    v4a: &[(u128, u128, u32)],
    v6a: &[(u128, u128, u32)],
    source: &str,
    built_ts: Option<i64>,
    asn_built_v4: Option<i64>,
    asn_built_v6: Option<i64>,
) -> Result<Vec<u8>, GeoError> {
    let built = built_ts.unwrap_or_else(|| {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0)
    });
    // Manual serialization: serde_json::Map sorts keys (BTreeMap) unless
    // preserve_order is enabled; Python dict order is insertion order.
    let mut meta = format!(
        "{{\"source\":{},\"built\":{}",
        serde_json::Value::String(source.into()),
        built
    );
    if let Some(t) = asn_built_v4 {
        meta.push_str(&format!(",\"asn_built_v4\":{}", t));
    }
    if let Some(t) = asn_built_v6 {
        meta.push_str(&format!(",\"asn_built_v6\":{}", t));
    }
    meta.push('}');
    let total =
        14 + meta.len() + 16 + 10 * v4c.len() + 34 * v6c.len() + 12 * v4a.len() + 36 * v6a.len();
    if total > GEO_MAX_DECOMPRESSED_BYTES {
        return err(format!(
            "geo file too large (>{} bytes)",
            GEO_MAX_DECOMPRESSED_BYTES
        ));
    }
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(GEO_MAGIC);
    out.extend_from_slice(&GEO_FORMAT_VERSION.to_be_bytes());
    out.extend_from_slice(&(meta.len() as u32).to_be_bytes());
    out.extend_from_slice(meta.as_bytes());
    pack_section_cc(&mut out, v4c, false)?;
    pack_section_cc(&mut out, v6c, true)?;
    pack_section_asn(&mut out, v4a, false)?;
    pack_section_asn(&mut out, v6a, true)?;
    Ok(out)
}

/// D-5: section validation shared by unpack_section (slice) and
/// GeoDb::from_reader (streaming) — one copy of the rules.
fn validate_cc_payload(raw: &[u8]) -> Result<(), GeoError> {
    if !raw.is_ascii() {
        return err("non-ascii country payload");
    }
    for i in 0..raw.len() / 2 {
        let code = std::str::from_utf8(&raw[i * 2..i * 2 + 2]).unwrap();
        if code != "ZZ" && !geo_cc_ok(code) {
            return err("invalid country payload");
        }
    }
    Ok(())
}
fn validate_range_pairs<P>(ranges: &[(u128, u128, P)]) -> Result<(), GeoError> {
    for i in 0..ranges.len() {
        let (s, e) = (ranges[i].0, ranges[i].1);
        if e < s {
            return err(format!("inverted range at {i}"));
        }
        if i > 0 && s <= ranges[i - 1].0 {
            return err(format!("starts not strictly increasing at {i}"));
        }
        if i > 0 && s <= ranges[i - 1].1 {
            return err(format!("overlapping ranges at {i}"));
        }
    }
    Ok(())
}
fn validate_ranges(starts: &[u128], ends: &[u128]) -> Result<(), GeoError> {
    for i in 0..starts.len() {
        if ends[i] < starts[i] {
            return err(format!("inverted range at {i}"));
        }
        if i > 0 && starts[i] <= starts[i - 1] {
            return err(format!("starts not strictly increasing at {i}"));
        }
        if i > 0 && starts[i] <= ends[i - 1] {
            return err(format!("overlapping ranges at {i}"));
        }
    }
    Ok(())
}

/// `_unpack_section` (L22372) with all integrity checks: length pre-check
/// before allocation, ASCII + ISO validation of CC payloads (ZZ sentinel
/// allowed), starts strictly increasing, no inverted/overlapping ranges.
pub fn unpack_section(
    buf: &[u8],
    off: usize,
    v6: bool,
    cc_payload: bool,
) -> Result<(Section, usize), GeoError> {
    if off.checked_add(4).map(|e| e > buf.len()).unwrap_or(true) {
        return err("section header truncated");
    }
    let n = u32::from_be_bytes(buf[off..off + 4].try_into().unwrap()) as usize;
    let mut off = off + 4;
    let width = if v6 { 16 } else { 4 };
    let pwidth = if cc_payload { 2 } else { 4 };
    // checked_mul: on 32-bit targets n * (width*2+pwidth) overflows
    // usize for a hostile count and would wrap past the length check.
    let Some(need) = n.checked_mul(width * 2 + pwidth) else {
        return err("section truncated: count overflow");
    };
    if need > buf.len() - off {
        return err(format!(
            "section truncated: need {} bytes, have {}",
            need,
            buf.len() - off
        ));
    }
    let read_addrs = |raw: &[u8]| -> Vec<u128> {
        (0..n)
            .map(|i| {
                let chunk = &raw[i * width..(i + 1) * width];
                if v6 {
                    u128::from_be_bytes(chunk.try_into().unwrap())
                } else {
                    u32::from_be_bytes(chunk.try_into().unwrap()) as u128
                }
            })
            .collect()
    };
    let starts = read_addrs(&buf[off..off + n * width]);
    off += n * width;
    let ends = read_addrs(&buf[off..off + n * width]);
    off += n * width;
    let payloads = if cc_payload {
        let raw = buf[off..off + n * 2].to_vec();
        off += n * 2;
        validate_cc_payload(&raw)?;
        Payload::Cc(raw)
    } else {
        let raw = &buf[off..off + n * 4];
        off += n * 4;
        Payload::Asn(
            (0..n)
                .map(|i| u32::from_be_bytes(raw[i * 4..i * 4 + 4].try_into().unwrap()))
                .collect(),
        )
    };
    validate_ranges(&starts, &ends)?;
    Ok((
        Section {
            starts,
            ends,
            payloads,
        },
        off,
    ))
}

/// `GeoDB` (L22439): read-only offline DB from the gzipped file bytes
/// (`from_gzip`) or the raw decompressed buffer (`from_bytes`).
#[derive(Debug, Clone, PartialEq)]
pub struct GeoDb {
    pub meta: serde_json::Value,
    pub v4c: Section,
    pub v6c: Section,
    pub v4a: Section,
    pub v6a: Section,
}

impl GeoDb {
    pub fn from_gzip(gz: &[u8]) -> Result<Self, GeoError> {
        Self::from_gzip_reader(gz)
    }

    /// Streaming load: decompress+parse incrementally, never holding
    /// the compressed file and the whole decompressed buffer at once
    /// (peak = parsed sections + one 64 KiB chunk). Same validation
    /// and 64 MiB decompressed cap as `from_bytes`.
    pub fn from_gzip_reader<R: Read>(gz: R) -> Result<Self, GeoError> {
        Self::from_reader(flate2::read::MultiGzDecoder::new(gz))
    }

    pub fn from_reader<R: Read>(raw: R) -> Result<Self, GeoError> {
        struct Cap<R> {
            inner: R,
            seen: usize,
        }
        impl<R: Read> Cap<R> {
            fn exact(&mut self, buf: &mut [u8]) -> Result<(), GeoError> {
                self.seen = self
                    .seen
                    .checked_add(buf.len())
                    .filter(|n| *n <= GEO_MAX_DECOMPRESSED_BYTES)
                    .ok_or_else(|| {
                        GeoError(format!(
                            "decompressed geo file too large (>{} bytes)",
                            GEO_MAX_DECOMPRESSED_BYTES
                        ))
                    })?;
                self.inner
                    .read_exact(buf)
                    .map_err(|e| GeoError(format!("geo truncated: {e}")))
            }
            fn vec(&mut self, n: usize) -> Result<Vec<u8>, GeoError> {
                // M20: grow only as bytes actually arrive. The
                // old vec![0; n] preallocated the claimed length:
                // a 14-byte file claiming a 64MiB meta (or a
                // section claiming the cap) allocated it all
                // before the first read failed.
                let mut v = Vec::with_capacity(n.min(64 * 1024));
                let mut chunk = [0u8; 64 * 1024];
                let mut left = n;
                while left > 0 {
                    let take = left.min(chunk.len());
                    self.exact(&mut chunk[..take])?;
                    v.extend_from_slice(&chunk[..take]);
                    left -= take;
                }
                Ok(v)
            }
        }
        fn section<R: Read>(r: &mut Cap<R>, v6: bool, cc: bool) -> Result<Section, GeoError> {
            let mut hdr = [0u8; 4];
            r.exact(&mut hdr)?;
            let n = u32::from_be_bytes(hdr) as usize;
            let width = if v6 { 16 } else { 4 };
            let pwidth = if cc { 2 } else { 4 };
            // Reject before allocating: section bytes must fit the cap.
            let need = n
                .checked_mul(width * 2 + pwidth)
                .filter(|need| {
                    r.seen
                        .checked_add(*need)
                        .is_some_and(|t| t <= GEO_MAX_DECOMPRESSED_BYTES)
                })
                .ok_or_else(|| GeoError("section truncated".into()))?;
            let _ = need;
            let addrs = |r: &mut Cap<R>| -> Result<Vec<u128>, GeoError> {
                // M20: no with_capacity(n) -- n is attacker-claimed
                // (v4/cc n=6.7M within the byte cap meant 107MiB
                // of u128 capacity per address array from a
                // header-only file). Grow as chunks are read.
                let mut out = Vec::with_capacity(n.min(4096));
                let mut chunk = vec![0u8; width * 4096];
                let mut left = n;
                while left > 0 {
                    let take = left.min(4096);
                    r.exact(&mut chunk[..take * width])?;
                    for i in 0..take {
                        let c = &chunk[i * width..(i + 1) * width];
                        out.push(if v6 {
                            u128::from_be_bytes(c.try_into().unwrap())
                        } else {
                            u32::from_be_bytes(c.try_into().unwrap()) as u128
                        });
                    }
                    left -= take;
                }
                Ok(out)
            };
            let starts = addrs(r)?;
            let ends = addrs(r)?;
            let payloads = if cc {
                let raw = r.vec(n * 2)?;
                validate_cc_payload(&raw)?;
                Payload::Cc(raw)
            } else {
                // Chunked like addrs: never materialize the raw
                // n*4 buffer plus the u32 Vec at claimed size.
                let mut vals = Vec::with_capacity(n.min(4096));
                let mut chunk = vec![0u8; 4 * 4096];
                let mut left = n;
                while left > 0 {
                    let take = left.min(4096);
                    r.exact(&mut chunk[..take * 4])?;
                    for i in 0..take {
                        vals.push(u32::from_be_bytes(
                            chunk[i * 4..i * 4 + 4].try_into().unwrap(),
                        ));
                    }
                    left -= take;
                }
                Payload::Asn(vals)
            };
            validate_ranges(&starts, &ends)?;
            Ok(Section {
                starts,
                ends,
                payloads,
            })
        }
        let mut r = Cap {
            inner: raw,
            seen: 0,
        };
        let head = r.vec(14)?;
        if &head[..8] != GEO_MAGIC {
            return err("bad magic");
        }
        let ver = u16::from_be_bytes(head[8..10].try_into().unwrap());
        if ver != GEO_FORMAT_VERSION {
            return err(format!("unsupported version {ver}"));
        }
        let meta_len = u32::from_be_bytes(head[10..14].try_into().unwrap()) as usize;
        if meta_len > GEO_MAX_DECOMPRESSED_BYTES - 14 {
            return err("geo meta truncated");
        }
        let meta_raw = r.vec(meta_len)?;
        let meta: serde_json::Value = serde_json::from_slice(&meta_raw)
            .map_err(|e| GeoError(format!("geo meta json: {e}")))?;
        if !meta.is_object() {
            return err("geo meta is not an object");
        }
        let v4c = section(&mut r, false, true)?;
        let v6c = section(&mut r, true, true)?;
        let v4a = section(&mut r, false, false)?;
        let v6a = section(&mut r, true, false)?;
        // Trailing garbage check without buffering it.
        let mut extra = [0u8; 1];
        match r.inner.read(&mut extra) {
            Ok(0) => {}
            Ok(_) => return err("geo file has trailing garbage"),
            Err(e) => return err(format!("geo truncated: {e}")),
        }
        Ok(GeoDb {
            meta,
            v4c,
            v6c,
            v4a,
            v6a,
        })
    }

    pub fn from_bytes(buf: &[u8]) -> Result<Self, GeoError> {
        if buf.len() > GEO_MAX_DECOMPRESSED_BYTES {
            return err(format!(
                "decompressed geo file too large (>{} bytes)",
                GEO_MAX_DECOMPRESSED_BYTES
            ));
        }
        if buf.len() < 8 || &buf[..8] != GEO_MAGIC {
            return err("bad magic");
        }
        if buf.len() < 14 {
            return err("section header truncated");
        }
        let ver = u16::from_be_bytes(buf[8..10].try_into().unwrap());
        if ver != GEO_FORMAT_VERSION {
            return err(format!("unsupported version {}", ver));
        }
        let meta_len = u32::from_be_bytes(buf[10..14].try_into().unwrap()) as usize;
        if meta_len > buf.len().saturating_sub(14) {
            return err("geo meta truncated");
        }
        let meta: serde_json::Value = serde_json::from_slice(&buf[14..14 + meta_len])
            .map_err(|e| GeoError(format!("geo meta json: {}", e)))?;
        if !meta.is_object() {
            return err("geo meta is not an object");
        }
        let off = 14 + meta_len;
        let (v4c, off) = unpack_section(buf, off, false, true)?;
        let (v6c, off) = unpack_section(buf, off, true, true)?;
        let (v4a, off) = unpack_section(buf, off, false, false)?;
        let (v6a, off) = unpack_section(buf, off, true, false)?;
        if off != buf.len() {
            return err("geo file has trailing garbage");
        }
        Ok(GeoDb {
            meta,
            v4c,
            v6c,
            v4a,
            v6a,
        })
    }

    fn lookup_cc(section: &Section, ip: u128) -> Option<String> {
        let i = section.starts.partition_point(|s| *s <= ip);
        if i == 0 {
            return None;
        }
        let i = i - 1;
        if section.starts[i] <= ip && ip <= section.ends[i] {
            match &section.payloads {
                Payload::Cc(raw) => {
                    Some(String::from_utf8_lossy(&raw[i * 2..i * 2 + 2]).into_owned())
                }
                Payload::Asn(_) => None,
            }
        } else {
            None
        }
    }

    fn lookup_asn(section: &Section, ip: u128) -> Option<u32> {
        let i = section.starts.partition_point(|s| *s <= ip);
        if i == 0 {
            return None;
        }
        let i = i - 1;
        if section.starts[i] <= ip && ip <= section.ends[i] {
            match &section.payloads {
                Payload::Asn(v) => Some(v[i]),
                Payload::Cc(_) => None,
            }
        } else {
            None
        }
    }

    /// `GeoDB.country`: ZZ sentinel counts as miss; bad IP -> None.
    pub fn country(&self, ip_str: &str) -> Option<String> {
        let (ver, ip) = ipint(ip_str.trim()).ok()?;
        let v = Self::lookup_cc(if ver == 2 { &self.v6c } else { &self.v4c }, ip);
        match v.as_deref() {
            Some("ZZ") | None => None,
            Some(_) => v,
        }
    }

    pub fn asn(&self, ip_str: &str) -> Option<u32> {
        let (ver, ip) = ipint(ip_str.trim()).ok()?;
        Self::lookup_asn(if ver == 2 { &self.v6a } else { &self.v4a }, ip)
    }
}

impl GeoLookup for GeoDb {
    fn country(&self, ip: &str) -> Option<String> {
        GeoDb::country(self, ip)
    }
    fn asn(&self, ip: &str) -> Option<u32> {
        GeoDb::asn(self, ip)
    }
    fn source_detail(&self) -> Option<String> {
        self.meta
            .get("source")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string())
    }
}

#[cfg(test)]
mod neon4_tests {
    use super::*;
    #[test]
    fn parse_rir_ipv6_top_range_no_overflow() {
        // s aligned at top of space: s + step - 1 must not overflow.
        let text = "ripencc|DE|ipv6|ffff:ffff:ffff:ffff:ffff:ffff:ffff:ff00|120|1|allocated\n\
                    ripencc|DE|ipv6|8000::|1|1|allocated\n\
                    ripencc|DE|asn|4294967295|18446744073709551616|1|allocated\n";
        let (_v4, v6, asn) = parse_rir(text);
        assert!(v6.iter().any(|(_, e, _)| *e == u128::MAX), "{v6:?}");
        assert!(
            asn.is_empty(),
            "overflowing asn range must be dropped: {asn:?}"
        );
    }
    #[test]
    fn opt12_build_geo_bytes_golden_layout() {
        // Byte-exact golden layout (OPT-12 in-place packing must
        // not change a single output byte vs the temp-Vec form):
        // magic | version u16 | meta_len u32 | meta | 4 sections,
        // each count u32 | starts | ends | payloads, all BE.
        let v4c = vec![(0x01020304u128, 0x010203ff, "US".to_string())];
        let v6c = vec![(1u128, 2u128, "CN".to_string())];
        let v4a = vec![(0x0a000000u128, 0x0a0000ff, 15169u32)];
        let v6a: Vec<(u128, u128, u32)> = vec![];
        let bytes = build_geo_bytes(&v4c, &v6c, &v4a, &v6a, "t", Some(7), None, None).unwrap();
        let meta = br#"{"source":"t","built":7}"#;
        let mut want = Vec::new();
        want.extend_from_slice(GEO_MAGIC);
        want.extend_from_slice(&GEO_FORMAT_VERSION.to_be_bytes());
        want.extend_from_slice(&(meta.len() as u32).to_be_bytes());
        want.extend_from_slice(meta);
        want.extend_from_slice(&1u32.to_be_bytes());
        want.extend_from_slice(&0x01020304u32.to_be_bytes());
        want.extend_from_slice(&0x010203ffu32.to_be_bytes());
        want.extend_from_slice(b"US");
        want.extend_from_slice(&1u32.to_be_bytes());
        want.extend_from_slice(&1u128.to_be_bytes());
        want.extend_from_slice(&2u128.to_be_bytes());
        want.extend_from_slice(b"CN");
        want.extend_from_slice(&1u32.to_be_bytes());
        want.extend_from_slice(&0x0a000000u32.to_be_bytes());
        want.extend_from_slice(&0x0a0000ffu32.to_be_bytes());
        want.extend_from_slice(&15169u32.to_be_bytes());
        want.extend_from_slice(&0u32.to_be_bytes());
        assert_eq!(bytes, want);
        // Bad payload in the second section still errors.
        let bad = vec![(0u128, 1u128, "USA".to_string())];
        assert!(build_geo_bytes(&v4c, &bad, &v4a, &v6a, "t", Some(7), None, None).is_err());
    }
    #[test]
    fn unpack_section_huge_count_rejected() {
        let mut buf = u32::MAX.to_be_bytes().to_vec();
        buf.extend([0u8; 64]);
        assert!(unpack_section(&buf, 0, true, true).is_err());
        assert!(unpack_section(&buf, 0, false, false).is_err());
    }
}
