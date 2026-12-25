//! Value-cleaning helpers ported from acheck.py L1572-L1761.
//!
//! Sources arrive as JSON (`serde_json::Value`), which preserves the exact
//! type distinctions the Python code relies on: bool vs number vs string vs
//! null vs missing key. Every helper below mirrors the Python original's
//! accept/reject semantics, including its deliberate strictness (numeric
//! strings are NOT scores, `"false"` is NOT a bool, bool is NOT 1).

use serde_json::Value;
use std::net::IpAddr;

/// Python truthiness for JSON-shaped values: `bool(v)` / `if d.get("ok")`.
/// False only for null, false, numeric zero, "", [] and {}.
pub fn truthy(v: Option<&Value>) -> bool {
    match v {
        None | Some(Value::Null) => false,
        Some(Value::Bool(b)) => *b,
        Some(Value::Number(n)) => n.as_f64().map(|f| f != 0.0).unwrap_or(false),
        Some(Value::String(s)) => !s.is_empty(),
        Some(Value::Array(a)) => !a.is_empty(),
        Some(Value::Object(o)) => !o.is_empty(),
    }
}

/// Bidi controls incl. LRM/RLM (F-15: marks can reorder a
/// displayed org/hostname just like overrides). ZWNJ/ZWJ kept:
/// legitimate in Persian/Arabic text.
pub fn is_bidi_ctrl(ch: char) -> bool {
    matches!(
        ch,
        '\u{202a}'..='\u{202e}'
            | '\u{2066}'..='\u{2069}'
            | '\u{061c}'
            | '\u{200e}'
            | '\u{200f}'
    )
}

/// Strip terminal escape sequences and controls from untrusted
/// text (F-15): CSI (ESC[ and C1 U+009B, complete or truncated),
/// OSC/DCS/APC/PM/SOS string sequences (ESC ] P X ^ _ and C1
/// equivalents, through BEL or ST), other ESC sequences, Cc
/// controls incl. DEL and C1, and bidi controls above.
pub fn strip_cc(s: &str) -> String {
    // D-9: single pass over chars with one-char lookahead; no
    // Vec<char> copy of the whole string.
    let mut out = String::with_capacity(s.len());
    let mut it = s.chars().peekable();
    while let Some(c) = it.next() {
        // String sequences: consume through BEL or ST (ESC\\ / U+009C).
        let string_seq = (c == '\u{1b}' && matches!(it.peek(), Some(']' | 'P' | 'X' | '^' | '_')))
            || matches!(c, '\u{9d}' | '\u{90}' | '\u{98}' | '\u{9e}' | '\u{9f}');
        if string_seq {
            if c == '\u{1b}' {
                it.next();
            }
            while let Some(d) = it.next() {
                if d == '\u{7}' || d == '\u{9c}' {
                    break;
                }
                if d == '\u{1b}' && it.peek() == Some(&'\\') {
                    it.next();
                    break;
                }
            }
            continue;
        }
        // CSI: ESC[ or C1 U+009B, params/intermediates/final.
        // Truncated CSI at end-of-string is dropped whole, not
        // left as visible "[31" residue.
        let csi = (c == '\u{1b}' && it.peek() == Some(&'[')) || c == '\u{9b}';
        if csi {
            if c == '\u{1b}' {
                it.next();
            }
            while matches!(it.peek(), Some(d) if ('\u{30}'..='\u{3f}').contains(d)) {
                it.next();
            }
            while matches!(it.peek(), Some(d) if ('\u{20}'..='\u{2f}').contains(d)) {
                it.next();
            }
            if matches!(it.peek(), Some(d) if ('\u{40}'..='\u{7e}').contains(d)) {
                it.next();
            }
            continue;
        }
        // Other ESC sequences (charset designate, etc.): drop ESC
        // plus its intermediate/final bytes.
        if c == '\u{1b}' {
            while matches!(it.peek(), Some(d) if ('\u{20}'..='\u{2f}').contains(d)) {
                it.next();
            }
            if matches!(it.peek(), Some(d) if ('\u{30}'..='\u{7e}').contains(d)) {
                it.next();
            }
            continue;
        }
        // M15: U+2028/U+2029 are line separators — the colour
        // path maps them to space, but NO_COLOR (strip_cc) kept
        // them, forging extra report lines in plain output.
        if matches!(c, '\u{2028}' | '\u{2029}') {
            out.push(' ');
            continue;
        }
        // H6: Cf format chars (soft hyphen, ZWSP, word joiner,
        // BOM, Arabic letter mark...) survive is_control; drop
        // them like bidi controls. ZWNJ/ZWJ (U+200C/U+200D) are
        // kept: Persian/Arabic orthography needs them.
        let is_cf = matches!(
            c,
            '\u{00ad}'
                | '\u{061c}'
                | '\u{180e}'
                | '\u{200b}'
                | '\u{200e}'
                | '\u{200f}'
                | '\u{202a}'..='\u{202e}'
                | '\u{2060}'..='\u{2064}'
                | '\u{2066}'..='\u{2069}'
                | '\u{feff}'
        );
        if !c.is_control() && !is_bidi_ctrl(c) && !is_cf {
            out.push(c);
        }
    }
    out
}

/// `_clean_str` (L1591): only strings survive, control-stripped and trimmed.
/// Python `str.strip()` trims Unicode whitespace; `char::is_whitespace`
/// covers the same set for practical inputs (plus \x1c-\x1f in Python,
/// already removed as Cc above).
pub fn clean_str(v: Option<&Value>) -> String {
    match v {
        Some(Value::String(s)) => strip_cc(s).trim().to_string(),
        _ => String::new(),
    }
}

/// `_strict_bool` (L1600): only a real JSON bool; anything else is unknown.
pub fn strict_bool(v: Option<&Value>) -> Option<bool> {
    match v {
        Some(Value::Bool(b)) => Some(*b),
        _ => None,
    }
}

/// A score value keeping Python's int/float distinction (evidence strings
/// print `85` vs `85.5` vs `43.0` differently).
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Score {
    Int(i64),
    Float(f64),
}

impl Score {
    pub fn as_f64(self) -> f64 {
        match self {
            Score::Int(i) => i as f64,
            Score::Float(f) => f,
        }
    }
    /// Python `min(pts, 100)` where pts may be int or float.
    pub fn min100(self) -> Score {
        match self {
            Score::Int(i) => Score::Int(i.min(100)),
            Score::Float(f) => {
                if f > 100.0 {
                    Score::Int(100)
                } else {
                    Score::Float(f)
                }
            }
        }
    }
    /// Python f-string formatting of an int/float (`f"{pts}"`).
    pub fn py_format(self) -> String {
        match self {
            Score::Int(i) => i.to_string(),
            Score::Float(f) => py_format_float(f),
        }
    }
}

/// Python `str(float)`: shortest round-trip, always with `.0` for integral
/// values, `inf`/`-inf`/`nan` spelled lowercase. Rust `{}` gives shortest
/// round-trip but prints `43` for 43.0; patch that case. Exponent form
/// (SUPP-11): Python switches to scientific notation for nonzero
/// `abs < 1e-4` or `abs >= 1e16`, with a signed at-least-two-digit
/// exponent (`1e-05`, `1.5e-05`, `1e+16`). Reachable here via a
/// near-zero `age_years` in scoring evidence (`BGP 1e-05yr`) and via
/// `py_str` on arbitrary JSON numbers, so align exactly instead of
/// printing the plain decimal Rust `{}` would give (`0.00001`).
pub fn py_format_float(f: f64) -> String {
    if f.is_nan() {
        return "nan".to_string();
    }
    if f.is_infinite() {
        return if f > 0.0 { "inf".into() } else { "-inf".into() };
    }
    if f != 0.0 && (f.abs() < 1e-4 || f.abs() >= 1e16) {
        // Rust `{:e}` gives the same shortest mantissa digits as
        // Python repr (`1e-5`, `1.5e-5`, `1.23e16`); only the
        // exponent needs Python's sign + two-digit padding.
        let s = format!("{:e}", f);
        if let Some((mant, exp)) = s.split_once('e') {
            if let Ok(e) = exp.parse::<i32>() {
                return format!("{mant}e{e:+03}");
            }
        }
        return s;
    }
    let s = format!("{}", f);
    if s.contains('.') || s.contains('e') {
        s
    } else {
        format!("{}.0", s)
    }
}

/// `_clamp_score` (L1608): finite numbers clamp to [0,100] (integral float
/// becomes int); bool/string/null/non-finite -> None.
pub fn clamp_score(v: Option<&Value>) -> Option<Score> {
    match v {
        Some(Value::Number(n)) => {
            if let Some(i) = n.as_i64() {
                return Some(Score::Int(i.clamp(0, 100)));
            }
            if let Some(u) = n.as_u64() {
                return Some(Score::Int(u.min(100) as i64));
            }
            let f = n.as_f64()?;
            if !f.is_finite() {
                return None;
            }
            let f = f.clamp(0.0, 100.0);
            if f == f.trunc() {
                Some(Score::Int(f as i64))
            } else {
                Some(Score::Float(f))
            }
        }
        _ => None,
    }
}

/// `_coerce_score` (L1632): like clamp but keeps float-ness (`85.0` stays
/// float, prints `85.0`). Used by fraud/reputation.
pub fn coerce_score(v: Option<&Value>) -> Option<Score> {
    match v {
        Some(Value::Number(n)) => {
            if let Some(i) = n.as_i64() {
                return Some(Score::Int(i.clamp(0, 100)));
            }
            if let Some(u) = n.as_u64() {
                return Some(Score::Int(u.min(100) as i64));
            }
            let f = n.as_f64()?;
            if !f.is_finite() {
                return None;
            }
            let f = f.clamp(0.0, 100.0);
            Some(Score::Float(if f == 0.0 { 0.0 } else { f }))
        }
        _ => None,
    }
}

/// `_opt_score` (L1648): coerce, never panics.
pub fn opt_score(v: Option<&Value>) -> Option<Score> {
    coerce_score(v)
}

/// `_clean_coord` (L1659): finite number within [lo,hi]. Note Python
/// `float(v)` accepts numeric strings here (unlike scores) — mirrored.
pub fn clean_coord(v: Option<&Value>, lo: f64, hi: f64) -> Option<f64> {
    let f = match v {
        Some(Value::Number(n)) => n.as_f64()?,
        Some(Value::String(s)) => parse_py_float(s)?,
        _ => return None,
    };
    if !f.is_finite() || !(lo <= f && f <= hi) {
        return None;
    }
    // Normalize -0.0: coordinates display/serialize as -0.0
    // otherwise, a distinct-looking value for the same point.
    Some(if f == 0.0 { 0.0 } else { f })
}

/// Python `float(str)`: trims whitespace, accepts inf/nan spellings and
/// underscores between digits. Enough for coordinate strings.
fn parse_py_float(s: &str) -> Option<f64> {
    let t = s.trim();
    if t.is_empty() {
        return None;
    }
    let lower = t.to_ascii_lowercase();
    match lower.as_str() {
        "inf" | "+inf" | "infinity" | "+infinity" => return Some(f64::INFINITY),
        "-inf" | "-infinity" => return Some(f64::NEG_INFINITY),
        "nan" | "+nan" | "-nan" => return Some(f64::NAN),
        _ => {}
    }
    // Underscores only between digits in Python literals via float().
    if t.contains('_') {
        let bytes: Vec<char> = t.chars().collect();
        for (i, c) in bytes.iter().enumerate() {
            if *c == '_'
                && !(i > 0
                    && i + 1 < bytes.len()
                    && bytes[i - 1].is_ascii_digit()
                    && bytes[i + 1].is_ascii_digit())
            {
                return None;
            }
        }
    }
    t.replace('_', "").parse::<f64>().ok()
}

/// `_safe_nonneg_int` (L1681): int, integral float, or pure digit string
/// (surrounding whitespace ok). Bool/negative/fraction/other -> None.
/// Python digit strings may be Unicode digits (`"٣".isdigit()` and int()
/// both accept); serde JSON sources in practice carry ASCII — we accept
/// ASCII digits only and note it in progress.md. Oversized digit strings
/// (>4300 digits Python int() limit, or > i64 here) -> None.
pub fn safe_nonneg_int(v: Option<&Value>) -> Option<i64> {
    match v {
        Some(Value::Number(n)) => {
            if let Some(i) = n.as_i64() {
                return if i >= 0 { Some(i) } else { None };
            }
            if let Some(u) = n.as_u64() {
                return i64::try_from(u).ok();
            }
            let f = n.as_f64()?;
            if f.is_finite() && f.fract() == 0.0 && (0.0..9_223_372_036_854_775_808.0).contains(&f)
            /* 2^63: i64::MAX as f64 rounds up to it */
            {
                Some(f as i64)
            } else {
                None
            }
        }
        Some(Value::String(s)) => {
            let t = s.trim();
            if t.is_empty() || !t.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            t.parse::<i64>().ok()
        }
        _ => None,
    }
}

/// `_as_dict` (L1675) + `_source_dicts` (L7195): non-object source values
/// behave as `{}`; non-object `s` behaves as empty. Accessor form: returns
/// the sub-object or None (treat as empty).
pub fn source<'a>(s: &'a Value, key: &str) -> Option<&'a serde_json::Map<String, Value>> {
    s.as_object()?.get(key)?.as_object()
}

/// Field access on a possibly-absent source object.
pub fn field<'a>(src: Option<&'a serde_json::Map<String, Value>>, key: &str) -> Option<&'a Value> {
    src.and_then(|m| m.get(key))
}

/// `src.get("ok")` truthiness — the gate every scoring source uses.
pub fn src_ok(src: Option<&serde_json::Map<String, Value>>) -> bool {
    truthy(field(src, "ok"))
}

/// `_resp_ip_ok` (L1721): missing `ip` key passes; explicit null fails;
/// otherwise compare by address value, falling back to string equality.
pub fn resp_ip_ok(d: &Value, ip: &str) -> bool {
    let obj = match d.as_object() {
        Some(o) => o,
        None => return true, // Python would raise on non-dict; callers pass dicts
    };
    // Unified IP semantics (F-24): providers echo the queried
    // address as `ip`, `ipAddress` (dbip/freeipapi) or `indicator`
    // (otx). Every such field present must match by address value;
    // explicit null fails, absence passes.
    for key in ["ip", "ipAddress", "indicator"] {
        let rip = match obj.get(key) {
            None => continue,
            Some(Value::Null) => return false,
            Some(v) => v,
        };
        let rip_s = py_str(rip);
        // IPv4-mapped IPv6 (::ffff:1.2.3.4) is the same address
        // as the dotted quad some providers echo.
        let norm = |a: IpAddr| match a {
            IpAddr::V6(v6) => v6
                .to_ipv4_mapped()
                .map(IpAddr::V4)
                .unwrap_or(IpAddr::V6(v6)),
            v4 => v4,
        };
        let ok = match (rip_s.trim().parse::<IpAddr>(), ip.parse::<IpAddr>()) {
            (Ok(a), Ok(b)) => norm(a) == norm(b),
            _ => rip_s.trim() == ip,
        };
        if !ok {
            return false;
        }
    }
    true
}

/// Python `str(v)` for JSON scalars (used in a few defensive paths).
pub fn py_str(v: &Value) -> String {
    match v {
        Value::Null => "None".to_string(),
        Value::Bool(true) => "True".to_string(),
        Value::Bool(false) => "False".to_string(),
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                i.to_string()
            } else if let Some(u) = n.as_u64() {
                u.to_string()
            } else {
                py_format_float(n.as_f64().unwrap_or(f64::NAN))
            }
        }
        Value::String(s) => s.clone(),
        Value::Array(_) | Value::Object(_) => v.to_string(),
    }
}

/// `_valid_country` (L1737).
pub fn valid_country(v: Option<&Value>) -> bool {
    matches!(v, Some(Value::String(s)) if !s.trim().is_empty())
}

/// `_lucene_escape` (L1743): backslash then quote.
pub fn lucene_escape(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}

// D-2: json_safe deleted — it was an identity clone (serde_json
// cannot hold NaN/Inf); callers serialize the value directly.

/// `_parse_asn` (L2648): int / integral float / `[AS ]digits` string,
/// range 0..=0xFFFFFFFF. Bool rejected.
pub fn parse_asn(v: Option<&Value>) -> Option<u32> {
    match v {
        Some(Value::Number(n)) => {
            if let Some(i) = n.as_i64() {
                return u32::try_from(i).ok();
            }
            if let Some(u) = n.as_u64() {
                return u32::try_from(u).ok();
            }
            let f = n.as_f64()?;
            if (0.0..=4294967295.0).contains(&f) && f.fract() == 0.0 {
                Some(f as u32)
            } else {
                None
            }
        }
        Some(Value::String(s)) => {
            let t = s.trim();
            let digits = strip_as_prefix(t)?;
            if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            let sig = digits.trim_start_matches('0');
            if sig.len() > 10 {
                return None;
            }
            let n: u64 = if sig.is_empty() { 0 } else { sig.parse().ok()? };
            u32::try_from(n).ok()
        }
        _ => None,
    }
}

fn strip_as_prefix(t: &str) -> Option<&str> {
    let b = t.as_bytes();
    if b.len() >= 2 && (b[0] == b'A' || b[0] == b'a') && (b[1] == b'S' || b[1] == b's') {
        // regex: (?:[Aa][Ss][ \t]*)? — spaces/tabs only, not other ws
        Some(t[2..].trim_start_matches([' ', '\t']))
    } else {
        Some(t)
    }
}

/// Python `round()` — banker's rounding (ties to even) on f64.
pub fn py_round(x: f64) -> i64 {
    x.round_ties_even() as i64
}

#[cfg(test)]
mod neon41710_a_tests {
    use super::*;
    #[test]
    fn m15_h6_strip_cc_separators_and_cf() {
        assert_eq!(strip_cc("a\u{2028}b\u{2029}c"), "a b c");
        assert_eq!(strip_cc("a\u{200b}b\u{feff}c\u{00ad}d"), "abcd");
        // ZWNJ kept (Persian orthography).
        assert_eq!(strip_cc("می\u{200c}خواهم"), "می\u{200c}خواهم");
        assert_eq!(strip_cc("\u{1b}[31mred\u{1b}[0m"), "red");
        assert_eq!(strip_cc("a\u{202e}b"), "ab");
    }
}
