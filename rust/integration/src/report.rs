//! Text report rendering — baseline print_report/print_report6 port
//! (sections, bars, factor matrix, streaming inference, completeness).
//! Golden-checked against baseline replay fixtures (see replay/run_text_golden.py).
#![allow(clippy::type_complexity, clippy::if_same_then_else)]
use crate::geo_l10n;
use acheck_i18n::{Lang, inline_template, t, t_format};
use acheck_leg_scoring::scoring::{
    is_datacenter_heuristic, is_residential_isp, sfs_hit, sfs_vote, term_in,
};
use acheck_leg_scoring::value::{Score, opt_score, strict_bool};
use serde_json::Value;
use std::cell::Cell;

pub fn color_enabled() -> bool {
    if std::env::var_os("NO_COLOR").is_some_and(|v| !v.is_empty()) {
        return false;
    }
    if let Some(v) = std::env::var_os("FORCE_COLOR") {
        let v = v.to_string_lossy().trim().to_lowercase();
        if !v.is_empty() {
            return !matches!(v.as_str(), "0" | "false" | "no" | "off");
        }
    }
    std::io::IsTerminal::is_terminal(&std::io::stdout())
}
pub fn strip_cc(s: &str) -> String {
    // Single implementation in leg-scoring (baseline _strip_cc);
    // a local copy swallowed text after incomplete CSI sequences.
    acheck_leg_scoring::value::strip_cc(s)
}
pub fn c(code: &str, s: &str) -> String {
    c_with_color(code, s, color_enabled())
}
/// Color path must strip exactly what strip_cc strips (C1 CSI/OSC,
/// DEL, bidi, foreign SGR incl. conceal): the old hand-rolled
/// filter only dropped C0 and non-SGR ESC[, so upstream text could
/// inject C1 sequences / bidi overrides / SGR 8 in color mode
/// while being clean in NO_COLOR mode. Only SGR codes our own
/// helpers emit survive (nested c() output).
fn c_with_color(code: &str, s: &str, color_on: bool) -> String {
    if !color_on {
        return strip_cc(s);
    }
    const OWN_SGR: &[&str] = &["", "0", "1", "2", "31", "32", "33", "38;5;39", "97"];
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
    while let Some(ch) = chars.next() {
        // String sequences (OSC/DCS/APC/PM/SOS), ESC or C1 form:
        // consume through BEL or ST, like strip_cc.
        let string_seq = (ch == '\u{1b}'
            && matches!(chars.peek(), Some(']' | 'P' | 'X' | '^' | '_')))
            || matches!(ch, '\u{9d}' | '\u{90}' | '\u{98}' | '\u{9e}' | '\u{9f}');
        if string_seq {
            if ch == '\u{1b}' {
                chars.next();
            }
            while let Some(d) = chars.next() {
                if d == '\u{7}' || d == '\u{9c}' {
                    break;
                }
                if d == '\u{1b}' && chars.peek() == Some(&'\\') {
                    chars.next();
                    break;
                }
            }
            continue;
        }
        // CSI, ESC[ or C1 U+009B: keep only own SGR.
        let csi_esc = ch == '\u{1b}' && chars.peek() == Some(&'[');
        let csi = csi_esc || ch == '\u{9b}';
        if csi {
            if csi_esc {
                chars.next();
            }
            let mut params = String::new();
            while matches!(chars.peek(), Some(d) if ('\u{30}'..='\u{3f}').contains(d)) {
                params.push(chars.next().unwrap());
            }
            let mut intermediates = String::new();
            while matches!(chars.peek(), Some(d) if ('\u{20}'..='\u{2f}').contains(d)) {
                intermediates.push(chars.next().unwrap());
            }
            let fin = match chars.peek() {
                Some(d) if ('\u{40}'..='\u{7e}').contains(d) => chars.next(),
                _ => None,
            };
            // C1 form never survives: our helpers emit ESC[ only,
            // so a C1 CSI is upstream even with an own-looking code.
            if csi_esc
                && fin == Some('m')
                && intermediates.is_empty()
                && OWN_SGR.contains(&params.as_str())
            {
                out.push_str("\x1b[");
                out.push_str(&params);
                out.push('m');
                // DS2: a reset (own nested or foreign-looking)
                // must not kill the outer colour for the rest of
                // the field; re-emit the outer code after it.
                if params.is_empty() || params == "0" {
                    out.push_str(&format!("\x1b[{code}m"));
                }
            }
            continue;
        }
        // Other ESC sequences: drop ESC + intermediates + final.
        if ch == '\u{1b}' {
            while matches!(chars.peek(), Some(d) if ('\u{20}'..='\u{2f}').contains(d)) {
                chars.next();
            }
            if matches!(chars.peek(), Some(d) if ('\u{30}'..='\u{7e}').contains(d)) {
                chars.next();
            }
            continue;
        }
        // DS2: untrusted fields must not forge extra report
        // lines: newline/tab/Unicode line separators -> space.
        if matches!(ch, '\n' | '\t' | '\u{2028}' | '\u{2029}') {
            out.push(' ');
            continue;
        }
        if !ch.is_control() && !acheck_leg_scoring::value::is_bidi_ctrl(ch) {
            out.push(ch);
        }
    }
    format!("\x1b[{code}m{out}\x1b[0m")
}
pub fn cyan(s: &str) -> String {
    c("38;5;39", s)
}
pub fn yellow(s: &str) -> String {
    c("33", s)
}
pub fn green(s: &str) -> String {
    c("32", s)
}
pub fn red(s: &str) -> String {
    c("31", s)
}
pub fn dim(s: &str) -> String {
    c("2", s)
}
pub fn bold(s: &str) -> String {
    c("1", s)
}
fn col(name: &str, s: &str) -> String {
    match name {
        "green" => green(s),
        "red" => red(s),
        "yellow" => yellow(s),
        "cyan" => cyan(s),
        "bold" => bold(s),
        _ => dim(s),
    }
}
fn inline(lang: Lang, id: &str) -> String {
    inline_template(lang, id)
        .map(|t| t.to_string())
        .unwrap_or_else(|| format!("<missing:{id}>"))
}

// ---- display width (baseline _disp_width/_pad/_truncate_disp) ----
fn is_zero_width(ch: char) -> bool {
    let cp = ch as u32;
    // combining marks (approx Mn/Me) + Cf subset
    (0x300..=0x36f).contains(&cp)
        || (0x483..=0x489).contains(&cp)
        || (0x591..=0x5bd).contains(&cp)
        || cp == 0x5bf
        || (0x5c1..=0x5c2).contains(&cp)
        || (0x5c4..=0x5c7).contains(&cp)
        || (0x610..=0x61a).contains(&cp)
        || (0x64b..=0x65f).contains(&cp)
        || cp == 0x670
        || (0x6d6..=0x6dc).contains(&cp)
        || (0x200b..=0x200f).contains(&cp)
        || (0x202a..=0x202e).contains(&cp)
        || (0x2060..=0x2064).contains(&cp)
        || cp == 0xfeff
        || (0xfe00..=0xfe0f).contains(&cp)
        || (0xfe20..=0xfe2f).contains(&cp)
}
fn char_w(ch: char) -> usize {
    if (ch as u32) < 0x20 || ch as u32 == 0x7f {
        return 0;
    }
    if is_zero_width(ch) {
        return 0;
    }
    let cp = ch as u32;
    let wide = (0x1100..=0x115f).contains(&cp)
        || (0x2e80..=0x303e).contains(&cp)
        || (0x3040..=0xa4cf).contains(&cp)
        || (0xac00..=0xd7a3).contains(&cp)
        || (0xf900..=0xfaff).contains(&cp)
        || (0xfe10..=0xfe19).contains(&cp)
        || (0xfe30..=0xfe6f).contains(&cp)
        || (0xff00..=0xff60).contains(&cp)
        || (0xffe0..=0xffe6).contains(&cp)
        || (0x1f300..=0x1f64f).contains(&cp)
        || (0x1f900..=0x1f9ff).contains(&cp)
        || (0x20000..=0x2fffd).contains(&cp)
        || (0x30000..=0x3fffd).contains(&cp);
    if wide { 2 } else { 1 }
}
pub fn disp_width(s: &str) -> usize {
    // strip CSI like baseline _WIDTH_CSI_RE
    let mut w = 0;
    let mut prev_zwj = false;
    let mut chars = s.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\x1b' && chars.peek() == Some(&'[') {
            chars.next();
            for c in chars.by_ref() {
                if ('@'..='~').contains(&c) || c == '\x18' || c == '\x1a' {
                    break;
                }
            }
            continue;
        }
        // ZWJ sequence: the joined glyph adds no extra width.
        if prev_zwj {
            prev_zwj = false;
            continue;
        }
        prev_zwj = ch == '\u{200d}';
        w += char_w(ch);
    }
    w
}
pub fn pad(s: &str, width: usize) -> String {
    format!("{}{}", s, " ".repeat(width.saturating_sub(disp_width(s))))
}
pub fn truncate_disp(s: &str, max_width: usize) -> String {
    if max_width == 0 {
        return String::new();
    }
    if disp_width(s) <= max_width {
        // Close an unclosed SGR so color cannot leak to later lines.
        let mut open = false;
        let mut chars = s.chars().peekable();
        while let Some(ch) = chars.next() {
            if ch == '\x1b' && chars.peek() == Some(&'[') {
                chars.next();
                let mut params = String::new();
                for c2 in chars.by_ref() {
                    if ('@'..='~').contains(&c2) {
                        if c2 == 'm' {
                            open = !params
                                .split(';')
                                .all(|p| p.is_empty() || p.parse::<i64>() == Ok(0));
                        }
                        break;
                    }
                    params.push(c2);
                }
            }
        }
        return if open {
            format!("{s}\x1b[0m")
        } else {
            s.to_string()
        };
    }
    let budget = if max_width <= 3 {
        max_width
    } else {
        max_width - 3
    };
    let mut out = String::new();
    let mut w = 0usize;
    let mut chars = s.chars().peekable();
    let mut sgr_open = false;
    let mut prev_zwj = false;
    while let Some(ch) = chars.next() {
        if ch == '\x1b' && chars.peek() == Some(&'[') {
            let mut seq = String::from("\x1b[");
            chars.next();
            for c in chars.by_ref() {
                seq.push(c);
                if ('@'..='~').contains(&c) || c == '\x18' || c == '\x1a' {
                    break;
                }
            }
            if seq.ends_with('m') {
                let inner = &seq[2..seq.len() - 1];
                let reset = inner
                    .split(';')
                    .all(|p| p.is_empty() || p.parse::<i64>() == Ok(0));
                sgr_open = !reset;
            }
            out.push_str(&seq);
            continue;
        }
        // F-34 (fa): mirror disp_width — the glyph joined by a
        // ZWJ adds no width; counting it here truncated Persian /
        // emoji sequences one column early vs pad().
        let cw = if prev_zwj { 0 } else { char_w(ch) };
        prev_zwj = ch == '\u{200d}';
        if w + cw > budget {
            // Never leave a dangling ZWNJ/ZWJ (fa word joiner)
            // glued to the ellipsis.
            while out.ends_with(['\u{200c}', '\u{200d}']) {
                out.pop();
            }
            if max_width > 3 {
                if budget > w {
                    out.push_str(&" ".repeat(budget - w));
                }
                out.push_str("...");
            }
            if sgr_open {
                out.push_str("\x1b[0m");
            }
            return out;
        }
        out.push(ch);
        w += cw;
    }
    out
}

// ---- section numbering (baseline _SEC) ----
thread_local! {
    static SEC_ON: Cell<bool> = const { Cell::new(false) };
    static SEC_N: Cell<u32> = const { Cell::new(0) };
}
pub fn sec_begin() {
    SEC_ON.with(|v| v.set(true));
    SEC_N.with(|v| v.set(0));
}
pub fn sec_end() {
    SEC_ON.with(|v| v.set(false));
}
pub fn sec_resume() {
    SEC_ON.with(|v| v.set(true));
}
pub fn section(title: &str) {
    section_sub(title, false);
}
pub fn section_sub(title: &str, sub: bool) {
    let mut title = title.to_string();
    if SEC_ON.with(|v| v.get()) && !sub {
        let n = SEC_N.with(|v| {
            v.set(v.get() + 1);
            v.get()
        });
        title = format!("[{n}] {title}");
    }
    println!("\n{}", cyan(&bold(&title)));
}

// ---- value helpers ----
fn src<'a>(res: &'a Value, key: &str) -> &'a Value {
    static EMPTY: Value = Value::Null;
    res.get("sources")
        .and_then(|s| s.get(key))
        .filter(|v| v.is_object())
        .unwrap_or(&EMPTY)
}
fn ok(v: &Value) -> bool {
    // Same truthiness as the scoring layer (1/"yes" count as ok),
    // so report and score never disagree on a source.
    truthy(v.get("ok"))
}
fn gs(v: &Value, k: &str) -> String {
    match v.get(k) {
        // DS2: U+2028/U+2029 survive strip_cc; single-line fields
        // must not carry line separators into the report.
        Some(Value::String(s)) => strip_cc(s)
            .replace(['\u{2028}', '\u{2029}'], " ")
            .trim()
            .to_string(),
        _ => String::new(),
    }
}
fn truthy(v: Option<&Value>) -> bool {
    match v {
        None | Some(Value::Null) => false,
        Some(Value::Bool(b)) => *b,
        Some(Value::Number(n)) => n.as_f64().map(|f| f != 0.0).unwrap_or(false),
        Some(Value::String(s)) => !s.is_empty(),
        Some(Value::Array(a)) => !a.is_empty(),
        Some(Value::Object(o)) => !o.is_empty(),
    }
}
/// S17-01: a risk flag is true only on a strict boolean true;
/// "false"/"0"/"no" strings are unknown, never a hit (matches hb()).
fn flag_true(d: &Value, k: &str) -> bool {
    ok(d) && strict_bool(d.get(k)) == Some(true)
}
/// S16-01: join non-empty geo context parts; no trailing comma,
/// country kept for disambiguation.
fn geo_job_context(parts: &[&str]) -> String {
    parts
        .iter()
        .map(|x| x.trim())
        .filter(|x| !x.is_empty())
        .collect::<Vec<_>>()
        .join(", ")
}
/// S16-02: drop only whole-token administrative suffixes
/// (sheng/province/shi); internal substrings of real place
/// names (East Shiloh, New Shire, Higashi) stay intact.
fn geo_norm(txt: &str, country: bool) -> String {
    let t0 = txt.trim();
    if country && let Some(code) = geo_l10n::country_code_of(t0) {
        return code.to_lowercase();
    }
    if let Some(en) = geo_l10n::any2en_lookup(t0) {
        return en.to_lowercase();
    }
    t0.to_lowercase()
        .split_whitespace()
        .filter(|w| !matches!(*w, "sheng" | "province" | "shi"))
        .collect::<Vec<_>>()
        .join(" ")
}
/// NEW-03: source country_code normalised to ISO alpha-2
/// (UK -> GB); anything else is no code.
fn normalize_cc(raw: &str) -> String {
    let cc = raw.trim().to_uppercase();
    if cc == "UK" {
        return "GB".into();
    }
    if cc.len() == 2 && cc.chars().all(|c| c.is_ascii_alphabetic()) {
        cc
    } else {
        String::new()
    }
}
/// NEW-03: grouping key for a location's country. The source's own
/// country_code wins: a localised full name (ipwho.is ja
/// "アメリカ合衆国" + US) does not reverse-map through
/// COUNTRY_NAMES (ja holds only "アメリカ"), which used to drop
/// the [US] badge and split the group. Name lookup is fallback.
fn loc_country_key(co: &str, cc: &str) -> String {
    if cc.is_empty() {
        geo_norm(co, true)
    } else {
        cc.to_lowercase()
    }
}
/// S17-05: single purity grade colour shared by bar and label
/// (>=70 green, >=30 yellow, else red).
fn purity_color(v: f64) -> &'static str {
    if v >= 70.0 {
        "green"
    } else if v >= 30.0 {
        "yellow"
    } else {
        "red"
    }
}
/// S17-06: confidence survives NO_COLOR via a distinct letter.
fn conf_mark(conf: &str) -> (&'static str, &'static str) {
    match conf {
        "high" => ("●H", "green"),
        "mid" => ("●M", "yellow"),
        _ => ("●L", "red"),
    }
}
/// Columns per chunk so indent + n*w stays within 80 (S16-04/S17-07).
fn table_chunk(indent: usize, w: usize) -> usize {
    if w == 0 {
        return usize::MAX;
    }
    (80usize.saturating_sub(indent) / w).max(1)
}
fn py_str(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        Value::Bool(b) => {
            if *b {
                "True".into()
            } else {
                "False".into()
            }
        }
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                i.to_string()
            } else if let Some(u) = n.as_u64() {
                u.to_string()
            } else {
                let f = n.as_f64().unwrap_or(0.0);
                if f == f.trunc() && f.abs() < 1e16 {
                    format!("{f:.1}")
                } else {
                    format!("{f}")
                }
            }
        }
        Value::Null => "None".into(),
        other => other.to_string(),
    }
}
fn score_str(v: Score) -> String {
    match v {
        Score::Int(i) => i.to_string(),
        Score::Float(f) => {
            if f == f.trunc() {
                format!("{f:.1}")
            } else {
                format!("{f}")
            }
        }
    }
}
fn bar_cells(v: f64, width: usize) -> usize {
    // baseline exact floor for int/float
    let v = v.clamp(0.0, 100.0);
    ((v * width as f64) / 100.0).floor() as usize
}
fn risk_bar(lang: Lang, v: f64) -> (String, String) {
    let v = if v.is_finite() {
        v.clamp(0.0, 100.0)
    } else {
        0.0
    };
    let filled = bar_cells(v, 30);
    let bar = format!("{}{}", "█".repeat(filled), "░".repeat(30 - filled));
    let (lvl, colr) = if v < 25.0 {
        (t(lang, "risk_low"), "green")
    } else if v < 50.0 {
        (t(lang, "risk_minor"), "yellow")
    } else if v < 75.0 {
        (t(lang, "risk_medium"), "yellow")
    } else {
        (t(lang, "risk_high"), "red")
    };
    (col(colr, &bar), col(colr, lvl))
}
fn good_bar(v: f64) -> String {
    let v = if v.is_finite() {
        v.clamp(0.0, 100.0)
    } else {
        0.0
    };
    let filled = bar_cells(v, 30);
    let bar = format!("{}{}", "█".repeat(filled), "░".repeat(30 - filled));
    col(purity_color(v), &bar)
}
fn bar_label_width(lang: Lang) -> usize {
    [
        t(lang, "f_proxy"),
        t(lang, "f_vpn"),
        t(lang, "f_tor"),
        t(lang, "f_server"),
        t(lang, "f_blacklist"),
        t(lang, "f_malicious"),
        "Scamalytics",
        t(lang, "dim_threat"),
        t(lang, "dim_fraud"),
        t(lang, "dim_reputation"),
        t(lang, "dim_platform"),
        t(lang, "combined"),
        t(lang, "purity"),
    ]
    .iter()
    .map(|x| disp_width(x))
    .max()
    .unwrap_or(0)
        + 2
}
fn type_block(lang: Lang, ty: &str) -> String {
    if ty.is_empty() {
        return dim(&format!(" {} ", t(lang, "unknown")));
    }
    let low = ty.to_lowercase();
    let dc = [
        "hosting",
        "datacenter",
        "data center",
        "idc",
        "dch",
        "business",
        "数据中心",
        "虚拟主机",
        "數據中心",
        "虛擬主機",
        "dc",
        "ホスティング",
        "дц",
        "хостинг",
        "دیتاسنتر",
        "میزبانی",
    ];
    let res = ["residential", "isp", "fixed", "住宅", "жилой", "مسکونی"];
    let mob = [
        "mobile",
        "wireless",
        "cellular",
        "移动",
        "无线",
        "移動",
        "モバイル",
        "мобильный",
        "موبایل",
    ];
    let prx = [
        "vpn",
        "proxy",
        "tor",
        "代理",
        "プロキシ",
        "прокси",
        "پروکسی",
    ];
    if dc.iter().any(|k| term_in(k, &low)) {
        let lbl = if low.contains("hosting") {
            t(lang, "hosting")
        } else {
            t(lang, "dc")
        };
        return yellow(&format!(" {lbl} "));
    }
    if mob.iter().any(|k| term_in(k, &low)) {
        return cyan(&format!(" {} ", t(lang, "mobile")));
    }
    if prx.iter().any(|k| term_in(k, &low)) {
        return red(&format!(" {} ", t(lang, "proxy")));
    }
    if res.iter().any(|k| term_in(k, &low)) {
        return green(&format!(" {} ", t(lang, "residential")));
    }
    dim(&format!(" {ty} "))
}

// ---- basic block ----
fn print_basic_block(
    lang: Lang,
    res: &Value,
    prof: &Value,
    fetch: Option<&(dyn Fn(&str) -> Option<String> + Sync)>,
) {
    section(t(lang, "sec_basic"));
    let wi = src(res, "ipwhois");
    let ii = src(res, "ipinfo");
    let db = src(res, "dbip");
    if truthy(prof.get("ok")) {
        let isp = {
            let v = gs(prof, "isp");
            if v.is_empty() { "?".into() } else { v }
        };
        let org = gs(prof, "org");
        let asn = prof.get("asn").filter(|v| truthy(Some(v)));
        let sfx = asn
            .map(|a| format!(" (AS{})", py_str(a)))
            .unwrap_or_default();
        let mut disp = isp.clone();
        if !org.is_empty() && org != isp {
            disp = format!("{isp} / {org}");
        }
        let budget = 80usize
            .saturating_sub(2 + disp_width(&format!("{}:", t(lang, "isp"))) + 1 + disp_width(&sfx));
        let disp = truncate_disp(&disp, budget);
        println!(
            "  {} {}{}",
            dim(&format!("{}:", t(lang, "isp"))),
            bold(&disp),
            if sfx.is_empty() {
                String::new()
            } else {
                cyan(&sfx)
            }
        );
    }
    let rs = src(res, "ripestat");
    if ok(rs) {
        let age = match rs.get("age_years") {
            Some(v) if !v.is_null() => {
                // Provider keeps 3dp for the <1yr scoring edge;
                // display stays 1dp (integer fixtures verbatim).
                let a = match v.as_f64() {
                    Some(f) if v.is_f64() => format!("{f:.1}"),
                    _ => py_str(v),
                };
                if lang == Lang::Ru {
                    let n = v.as_f64().unwrap_or(0.0);
                    format!(
                        "{a} {}",
                        acheck_i18n::ru_plural_f64(n, "год", "года", "лет")
                    )
                } else {
                    format!("{a} {}", t(lang, "years"))
                }
            }
            _ => t(lang, "unverifiable").to_string(),
        };
        let vis = {
            let v = gs(rs, "visibility");
            if v.is_empty() { "?".into() } else { v }
        };
        let first = {
            let v = gs(rs, "first_seen");
            if v.is_empty() { "?".into() } else { v }
        };
        println!(
            "  {} {} {} {} {} {} {} {}",
            dim("BGP:"),
            bold(&age),
            dim("|"),
            dim(&format!("{}:", t(lang, "bgp_visibility"))),
            vis,
            dim("|"),
            dim(&format!("{}:", t(lang, "bgp_first"))),
            first
        );
    }
    let pt = src(res, "ptr");
    if ok(pt) {
        let ptr = gs(pt, "ptr");
        if !ptr.is_empty() {
            let (mark, colr) = match strict_bool(pt.get("fcrdns")) {
                Some(true) => ("✓", "green"),
                Some(false) => ("✗", "red"),
                None => ("?", "yellow"),
            };
            println!("  {} [{}]: {}", dim("PTR"), col(colr, mark), bold(&ptr));
        } else {
            println!("  {} {}", dim("PTR:"), yellow(t(lang, "ptr_none")));
        }
    } else {
        println!("  {} {}", dim("PTR:"), yellow(t(lang, "unverifiable")));
    }
    let pc = src(res, "proxycheck");
    if ok(pc) && !gs(pc, "range").is_empty() {
        println!(
            "  {} {}",
            dim(&format!("{}:", t(lang, "ip_range"))),
            bold(&gs(pc, "range"))
        );
    } else {
        let rd = src(res, "rdap");
        if ok(rd) && !gs(rd, "cidr").is_empty() {
            println!(
                "  {} {}",
                dim(&format!("{}:", t(lang, "ip_range"))),
                bold(&gs(rd, "cidr"))
            );
        }
    }
    // multi-source locations: (name, loc, country, city, country_code)
    let mut locs: Vec<(String, String, String, String, String)> = Vec::new();
    let mut add_loc = |name: &str, d: &Value, fields: &[&str]| {
        if !ok(d) {
            return;
        }
        let vals: Vec<String> = fields.iter().map(|f| gs(d, f)).collect();
        if vals.iter().all(|v| v.is_empty()) {
            return;
        }
        let loc = vals
            .iter()
            .filter(|v| !v.is_empty())
            .cloned()
            .collect::<Vec<_>>()
            .join(" ");
        locs.push((
            name.into(),
            loc,
            vals[0].clone(),
            vals[vals.len() - 1].clone(),
            normalize_cc(&gs(d, "country_code")),
        ));
    };
    add_loc("ipwho.is", wi, &["country", "region", "city"]);
    add_loc("ipinfo.io", ii, &["country", "region", "city"]);
    add_loc("DB-IP", db, &["country", "state", "city"]);
    add_loc("proxycheck", pc, &["country", "city"]);
    add_loc("freeipapi", src(res, "freeipapi"), &["country", "city"]);
    add_loc(
        "ipwhois.app",
        src(res, "ipwhoisapp"),
        &["country", "region", "city"],
    );
    add_loc(
        "ipapi.is",
        src(res, "ipapiis"),
        &["country", "region", "city"],
    );
    add_loc("ip.guide", src(res, "ipguide"), &["country", "city"]);
    add_loc(
        "iplocate.io",
        src(res, "iplocate"),
        &["country", "region", "city"],
    );
    add_loc(
        "ipquery.io",
        src(res, "ipquery"),
        &["country", "region", "city"],
    );
    add_loc(
        "ipapi.co",
        src(res, "ipapico"),
        &["country", "region", "city"],
    );
    add_loc("2ip.io", src(res, "twoip"), &["country", "region", "city"]);
    add_loc("GeoJS", src(res, "geojs"), &["country", "region", "city"]);

    // online geo jobs (baseline _gjobs) when a fetch leg is supplied
    if let Some(fetch) = fetch {
        let city = gs(prof, "city");
        let region = gs(prof, "region");
        let country = gs(prof, "country");
        let mut jobs: Vec<(String, String, String)> = Vec::new();
        if !city.is_empty() {
            jobs.push((
                "city".into(),
                city.clone(),
                geo_job_context(&[&city, &region, &country]),
            ));
        }
        if !region.is_empty() {
            jobs.push((
                "region".into(),
                region.clone(),
                geo_job_context(&[&region, &country]),
            ));
        }
        for (_, loc, co, ci, _) in &locs {
            let mut mid = loc.clone();
            if !co.is_empty() && mid.starts_with(co.as_str()) {
                mid = mid[co.len()..].trim().to_string();
            }
            if !ci.is_empty() && mid.ends_with(ci.as_str()) {
                mid = mid[..mid.len() - ci.len()].trim().to_string();
            }
            if !ci.is_empty() {
                jobs.push(("city".into(), ci.clone(), geo_job_context(&[ci, &mid, co])));
            }
            if !mid.is_empty() {
                jobs.push(("region".into(), mid, loc.clone()));
            }
        }
        let refs: Vec<(&str, &str, &str)> = jobs
            .iter()
            .map(|(a, b, c)| (a.as_str(), b.as_str(), c.as_str()))
            .collect();
        geo_l10n::resolve_geo_online(lang, &refs, fetch);
    }

    // group identical (country, mid, city) normalized
    struct Group {
        names: Vec<String>,
        co: String,
        mid: String,
        ci: String,
        cc: String,
        key: (String, String, String),
    }
    let mut groups: Vec<Group> = Vec::new();
    for (name, loc, co, ci, cc) in &locs {
        let mut mid = loc.clone();
        if !co.is_empty() && mid.starts_with(co.as_str()) {
            mid = mid[co.len()..].trim().to_string();
        }
        if !ci.is_empty() && mid.ends_with(ci.as_str()) {
            mid = mid[..mid.len() - ci.len()].trim().to_string();
        }
        let key = (
            loc_country_key(co, cc),
            geo_norm(&mid, false),
            geo_norm(ci, false),
        );
        if let Some(g) = groups.iter_mut().find(|g| g.key == key) {
            g.names.push(name.clone());
        } else {
            groups.push(Group {
                names: vec![name.clone()],
                co: co.clone(),
                mid,
                ci: ci.clone(),
                cc: cc.clone(),
                key,
            });
        }
    }
    groups.sort_by_key(|g| std::cmp::Reverse(g.names.len()));

    let cg = src(res, "coordgeo");
    let mut pcc = gs(prof, "country_code");
    if pcc.is_empty() && !groups.is_empty() {
        let k0 = groups[0].key.0.clone();
        let prof_cc = geo_norm(&gs(prof, "country"), true);
        if !prof_cc.is_empty() && k0 == prof_cc && k0.len() == 2 {
            pcc = k0.to_uppercase();
        }
    }
    if pcc.is_empty() && ok(cg) {
        pcc = gs(cg, "cc");
    }
    let fl = |cc: &str| -> String {
        let mut cc = cc.trim().to_uppercase();
        if cc == "UK" {
            cc = "GB".into();
        }
        if !(cc.len() == 2 && cc.chars().all(|c| c.is_ascii_alphabetic())) {
            return "     ".into();
        }
        if color_enabled() {
            format!("\x1b[44m\x1b[97m\x1b[1m {cc} \x1b[0m ")
        } else {
            format!("[{cc}] ")
        }
    };
    let loc_str = if truthy(prof.get("ok")) {
        format!(
            "{} {} {}",
            geo_l10n::loc_country_name(lang, &gs(prof, "country")),
            geo_l10n::loc_region(lang, &gs(prof, "region"), Some(&gs(prof, "country"))),
            geo_l10n::loc_city(lang, &gs(prof, "city"), Some(&gs(prof, "country")))
        )
        .trim()
        .to_string()
    } else {
        String::new()
    };
    let has_geo = !loc_str.is_empty()
        || !locs.is_empty()
        || ok(cg)
        || !gs(prof, "timezone").is_empty()
        || prof.get("latitude").map(|v| !v.is_null()).unwrap_or(false);
    if has_geo {
        println!("  {}", bold(&cyan(t(lang, "geo_group"))));
        if !loc_str.is_empty() {
            let city_total = prof.get("city_total").and_then(|v| v.as_i64()).unwrap_or(0);
            let votes_sfx = if city_total > 1 {
                format!(
                    " ({}/{})",
                    prof.get("city_votes").and_then(|v| v.as_i64()).unwrap_or(0),
                    city_total
                )
            } else {
                String::new()
            };
            let budget = 80usize.saturating_sub(
                2 + 5
                    + disp_width(&format!("{}:", t(lang, "location")))
                    + 1
                    + disp_width(&votes_sfx),
            );
            println!(
                "  {}{} {}{}",
                fl(&pcc),
                dim(&format!("{}:", t(lang, "location"))),
                truncate_disp(&loc_str, budget),
                dim(&votes_sfx)
            );
        }
        if !gs(prof, "timezone").is_empty() {
            println!(
                "  {}{} {}",
                fl(&pcc),
                dim(&format!("{}:", t(lang, "timezone"))),
                geo_l10n::loc_tz(lang, &gs(prof, "timezone"))
            );
        }
        // DS2: coordinates must be finite numbers in range;
        // strings/objects must not reach the display or Maps URL.
        let coords = match (num(prof.get("latitude")), num(prof.get("longitude"))) {
            (Some(la), Some(lo))
                if (-90.0..=90.0).contains(&la) && (-180.0..=180.0).contains(&lo) =>
            {
                Some((la, lo))
            }
            _ => None,
        };
        if let Some((la, lo)) = coords {
            // DS2: empty coordgeo cc must not blank the badge.
            let cg_cc = if ok(cg) {
                normalize_cc(&gs(cg, "cc"))
            } else {
                String::new()
            };
            let badge_cc = if cg_cc.is_empty() { pcc.clone() } else { cg_cc };
            let badge = fl(&badge_cc);
            let lat = format!("{la}");
            let lon = format!("{lo}");
            println!(
                "  {}{} {}, {}",
                badge,
                dim(&format!("{}:", t(lang, "coords"))),
                strip_cc(&lat),
                strip_cc(&lon)
            );
            println!(
                "  {}{} {}",
                badge,
                dim(&format!("{}:", t(lang, "map"))),
                cyan(&format!("https://www.google.com/maps?q={lat},{lon}"))
            );
        }
        if ok(cg) {
            println!(
                "  {}{} {}",
                fl(&gs(cg, "cc")),
                dim(&format!("{}:", t(lang, "coord_country"))),
                geo_l10n::loc_country_name(lang, &gs(cg, "country"))
            );
        }
        if !locs.is_empty() {
            let lbl = t(lang, "sec_loc");
            for g in &groups {
                let gf = fl(if !g.cc.is_empty() {
                    &g.cc
                } else if g.key.0.len() == 2 {
                    &g.key.0
                } else {
                    ""
                });
                let disp = [
                    geo_l10n::loc_country_name(lang, &g.co),
                    geo_l10n::loc_region(lang, &g.mid, Some(&g.co)),
                    geo_l10n::loc_city(lang, &g.ci, Some(&g.co)),
                ]
                .iter()
                .filter(|x| !x.trim().is_empty())
                .cloned()
                .collect::<Vec<_>>()
                .join(" ");
                let mut sfx = if g.names.is_empty() {
                    String::new()
                } else {
                    format!(" ({})", g.names.join(", "))
                };
                let mut budget = 80i64
                    - 2
                    - disp_width(&gf) as i64
                    - disp_width(&format!("{lbl}:")) as i64
                    - 1
                    - disp_width(&sfx) as i64;
                if budget < 20 && !sfx.is_empty() {
                    let sb = (80i64
                        - 2
                        - disp_width(&gf) as i64
                        - disp_width(&format!("{lbl}:")) as i64
                        - 1
                        - 20)
                        .max(0) as usize;
                    sfx = truncate_disp(&sfx, sb);
                    budget = 80i64
                        - 2
                        - disp_width(&gf) as i64
                        - disp_width(&format!("{lbl}:")) as i64
                        - 1
                        - disp_width(&sfx) as i64;
                }
                let disp_t = truncate_disp(&disp, budget.max(0) as usize);
                println!(
                    "  {}{} {}{}",
                    gf,
                    dim(&format!("{lbl}:")),
                    disp_t,
                    dim(&sfx)
                );
            }
        } else {
            println!("  {}", t(lang, "no_loc_data"));
        }
    } else if locs.is_empty() {
        println!("  {}", t(lang, "no_loc_data"));
    }
}

// ---- type block section ----
fn print_type_section(lang: Lang, res: &Value, prof: &Value) {
    section_sub(t(lang, "sec_type"), true);
    let wi = src(res, "ipwhois");
    let mut rows: Vec<(String, String)> = Vec::new();
    let pc = src(res, "proxycheck");
    if ok(pc) && !gs(pc, "type").is_empty() {
        rows.push(("proxycheck".into(), gs(pc, "type")));
    }
    if ok(wi) {
        // F-09 attribution: an explicit hosting=false is the source's
        // own verdict and must not be overridden by the DC keyword
        // heuristic; heuristic labels only heuristic-derived rows.
        if strict_bool(wi.get("hosting")) == Some(true) {
            rows.push(("ipwho.is".into(), t(lang, "dc").into()));
        } else if strict_bool(wi.get("hosting")) == Some(false) {
            if is_residential_isp(&gs(wi, "isp"), &gs(wi, "org")) {
                rows.push((t(lang, "heuristic").into(), t(lang, "residential").into()));
            } else {
                rows.push(("ipwho.is".into(), t(lang, "unknown").into()));
            }
        } else if is_datacenter_heuristic(&gs(wi, "isp"), &gs(wi, "org")).0 {
            rows.push((t(lang, "heuristic").into(), t(lang, "dc").into()));
        } else if is_residential_isp(&gs(wi, "isp"), &gs(wi, "org")) {
            rows.push((t(lang, "heuristic").into(), t(lang, "residential").into()));
        } else {
            rows.push((t(lang, "heuristic").into(), t(lang, "unknown").into()));
        }
    }
    let il = src(res, "iplocate");
    if ok(il) {
        if strict_bool(il.get("hosting")) == Some(true) || gs(il, "asn_type") == "hosting" {
            rows.push(("iplocate.io".into(), t(lang, "dc").into()));
        } else if gs(il, "asn_type") == "isp" {
            // asn_type is iplocate's own field, not a heuristic.
            rows.push(("iplocate.io".into(), t(lang, "residential").into()));
        } else {
            rows.push(("iplocate.io".into(), t(lang, "unknown").into()));
        }
    }
    let iq = src(res, "ipquery");
    if ok(iq) {
        if strict_bool(iq.get("datacenter")) == Some(true) {
            rows.push(("ipquery.io".into(), t(lang, "dc").into()));
        } else if strict_bool(iq.get("mobile")) == Some(true) {
            rows.push(("ipquery.io".into(), t(lang, "mobile").into()));
        } else {
            rows.push((
                t(lang, "heuristic").into(),
                // Low: ipquery heuristic row only checked
                // residential; a DC-keyword ISP read "unknown"
                // where the ipwhois heuristic row reads DC.
                if is_datacenter_heuristic(&gs(iq, "isp"), &gs(iq, "org")).0 {
                    t(lang, "dc").into()
                } else if is_residential_isp(&gs(iq, "isp"), &gs(iq, "org")) {
                    t(lang, "residential").into()
                } else {
                    t(lang, "unknown").into()
                },
            ));
        }
    }
    let ai = src(res, "ipapiis");
    if ok(ai) {
        if strict_bool(ai.get("hosting")) == Some(true) {
            rows.push(("ipapi.is".into(), t(lang, "dc").into()));
        } else if strict_bool(ai.get("mobile")) == Some(true) {
            rows.push(("ipapi.is".into(), t(lang, "mobile").into()));
        } else if strict_bool(ai.get("hosting")) == Some(false) {
            rows.push(("ipapi.is".into(), t(lang, "unknown").into()));
        }
    }
    if !ok(wi) && truthy(prof.get("ok")) {
        if is_datacenter_heuristic(&gs(prof, "isp"), &gs(prof, "org")).0 {
            rows.push((t(lang, "heuristic").into(), t(lang, "dc").into()));
        } else if is_residential_isp(&gs(prof, "isp"), &gs(prof, "org")) {
            rows.push((t(lang, "heuristic").into(), t(lang, "residential").into()));
        }
    }
    if rows.is_empty() {
        println!("  {}", t(lang, "no_type_data"));
    } else {
        // 2 indent + 14 label + n*16 <= 80  =>  at most 4 per
        // chunk. Label column was 12/truncate-10, which cut the
        // fa usage_type label (11 wide) to an ellipsis (RTL fix).
        for chunk in rows.chunks(table_chunk(2 + 14, 16)) {
            println!(
                "  {}{}",
                pad(&truncate_disp(t(lang, "database"), 12), 14),
                chunk
                    .iter()
                    .map(|(n, _)| pad(&truncate_disp(n, 14), 16))
                    .collect::<String>()
            );
            println!(
                "  {}{}",
                pad(&truncate_disp(t(lang, "usage_type"), 12), 14),
                chunk
                    .iter()
                    .map(|(_, ty)| pad(&truncate_disp(&type_block(lang, ty), 14), 16))
                    .collect::<String>()
            );
        }
    }
    print_assessment(lang, res, prof);
}

/// Residential/native multi-layer verdict + proxycheck operator
/// attribution (mirrors Python `_print_assessment`).
fn print_assessment(lang: Lang, res: &Value, prof: &Value) {
    let pc = src(res, "proxycheck");
    if ok(pc) && !gs(pc, "operator").is_empty() {
        let mut parts = vec![gs(pc, "operator")];
        if let Some(Value::Array(a)) = pc.get("additional_operators")
            && !a.is_empty()
        {
            parts.push(t_format(
                lang,
                "pc_more_ops",
                &[("n", &a.len().to_string())],
            ));
        }
        if let Some(n) = pc.get("times_seen").and_then(|v| v.as_i64()) {
            parts.push(t_format(lang, "pc_seen", &[("n", &n.to_string())]));
        }
        let ls = gs(pc, "last_seen");
        if !ls.is_empty() {
            parts.push(t_format(
                lang,
                "pc_last_seen",
                &[("d", &ls.chars().take(10).collect::<String>())],
            ));
        }
        if let Some(dev) = pc.get("device_estimate")
            && let (Some(a), Some(b)) = (
                dev.get("address").and_then(|v| v.as_i64()),
                dev.get("subnet").and_then(|v| v.as_i64()),
            )
        {
            parts.push(t_format(
                lang,
                "pc_device",
                &[("a", &a.to_string()), ("b", &b.to_string())],
            ));
        }
        println!(
            "  {} {}",
            dim(&format!("{}:", t(lang, "pc_operator"))),
            yellow(&parts.join(" · "))
        );
    }
    let null = Value::Null;
    let sources = res.get("sources").unwrap_or(&null);
    let asm = acheck_leg_scoring::scoring::residential_assessment_parts(
        sources,
        &gs(prof, "isp"),
        &gs(prof, "org"),
        &gs(prof, "country_code"),
    );
    let lbl_owned;
    let lbl = {
        let base = match asm.label {
            "residential" => t(lang, "residential"),
            "datacenter" => t(lang, "dc"),
            _ => t(lang, "unknown"),
        };
        if asm.uncertain {
            lbl_owned = format!("{base}?");
            &lbl_owned
        } else {
            base
        }
    };
    let nat_s = match asm.native {
        Some(true) => t(lang, "native"),
        Some(false) => t(lang, "attr_broadcast"),
        None => t(lang, "unknown"),
    };
    println!(
        "  {} {}  {} {}",
        dim(&format!("{}:", t(lang, "attr_residential"))),
        bold(lbl),
        dim(&format!("{}:", t(lang, "attr_native"))),
        bold(nat_s)
    );
    if !asm.evidence.is_empty() {
        println!(
            "  {} {}",
            dim(&format!("{}:", t(lang, "attr_evidence"))),
            dim(&asm.evidence.join(" · "))
        );
    }
    if asm.conflict {
        println!(
            "  {}",
            yellow(&t_format(lang, "attr_conflict", &[("op", &asm.operator)]))
        );
    }
}

// ---- factor rows ----
type Cell6 = [Option<bool>; 6];
fn hb(d: &Value, v: Option<&Value>) -> Option<bool> {
    if !ok(d) {
        return None;
    }
    strict_bool(v)
}
fn h(d: &Value, cond: Option<bool>) -> Option<bool> {
    if !ok(d) {
        return None;
    }
    cond
}
fn num(v: Option<&Value>) -> Option<f64> {
    match v {
        Some(Value::Number(n)) => n.as_f64().filter(|f| f.is_finite()),
        Some(Value::String(s)) => s.trim().parse::<f64>().ok().filter(|f| f.is_finite()),
        _ => None,
    }
}
fn factor_rows(res: &Value, wi_server: Option<bool>, v6: bool) -> Vec<(String, Cell6)> {
    let g = |k: &str| src(res, k);
    let (sf, us, sa, gn, fe, et, sp, te, pc, wi, fp, il, iq, ti, xv, xd, bb, isum, bd, ox) = (
        g("stopforumspam"),
        g("urlscan"),
        g("sansisc"),
        g("greynoise"),
        g("feodo"),
        g("et_compromised"),
        g("spamhaus"),
        g("tor_exit"),
        g("proxycheck"),
        g("ipwhois"),
        g("freeipapi"),
        g("iplocate"),
        g("ipquery"),
        g("twoip"),
        g("x4bvpn"),
        g("x4bdc"),
        g("blackbox"),
        g("ipsum"),
        g("blocklistde"),
        g("otx"),
    );
    let n = None;
    // F-09: pc server cell read only `type`, missing hosting=true with
    // type=Business. Combine hosting flag, type and usage_type like
    // il_server: any true wins, invalid present fields abstain.
    let pc_server = {
        let mut votes: Vec<Option<bool>> = Vec::new();
        if pc.get("hosting").map(|v| !v.is_null()).unwrap_or(false) {
            votes.push(strict_bool(pc.get("hosting")));
        }
        if let Some(ty) = pc.get("type")
            && !ty.is_null()
        {
            votes.push(ty.as_str().map(|s| s.to_lowercase().contains("hosting")));
        }
        if let Some(ut) = pc.get("usage_type")
            && !ut.is_null()
        {
            votes.push(ut.as_str().map(|s| {
                let l = s.to_lowercase();
                l.contains("hosting")
            }));
        }
        if votes.contains(&Some(true)) {
            Some(true)
        } else if votes.is_empty() || votes.iter().any(|v| v.is_none()) {
            None
        } else {
            Some(false)
        }
    };
    let ai = g("ipapiis");
    let il_server = {
        let mut votes: Vec<Option<bool>> = Vec::new();
        if il.get("hosting").map(|v| !v.is_null()).unwrap_or(false) {
            votes.push(strict_bool(il.get("hosting")));
        }
        if let Some(a) = il.get("asn_type")
            && !a.is_null()
        {
            votes.push(a.as_str().map(|s| s == "hosting"));
        }
        if votes.contains(&Some(true)) {
            Some(true)
        } else if votes.is_empty() || votes.iter().any(|v| v.is_none()) {
            None
        } else {
            Some(false)
        }
    };
    let any_pos = |a: Option<&Value>, b: Option<&Value>| -> Option<bool> {
        let ns: Vec<Option<f64>> = [a, b]
            .iter()
            .filter(|v| v.map(|x| !x.is_null()).unwrap_or(false))
            .map(|v| num(*v))
            .collect();
        if ns.iter().any(|x| x.map(|f| f > 0.0).unwrap_or(false)) {
            Some(true)
        } else if ns.iter().any(|x| x.is_none()) {
            None
        } else {
            Some(false)
        }
    };
    let mut rows: Vec<(String, Cell6)> = vec![
        (
            "StopForumSpam".into(),
            [n, n, n, n, h(sf, sfs_vote(sf.as_object())), n],
        ),
        (
            "urlscan.io".into(),
            [
                n,
                n,
                n,
                n,
                n,
                h(
                    us,
                    us.get("total")
                        .filter(|v| !v.is_null())
                        .and_then(|_| num(us.get("total")).map(|f| f > 0.0)),
                ),
            ],
        ),
        (
            "SANS ISC".into(),
            [
                n,
                n,
                n,
                n,
                n,
                h(sa, num(sa.get("attack_count")).map(|f| f > 0.0)),
            ],
        ),
        ("Shodan".into(), [n, n, n, n, n, n]),
        (
            "GreyNoise".into(),
            [
                n,
                n,
                n,
                n,
                n,
                h(
                    gn,
                    gn.get("classification")
                        .and_then(|v| v.as_str())
                        .map(|s| s == "malicious"),
                ),
            ],
        ),
        ("Feodo".into(), [n, n, n, n, hb(fe, fe.get("listed")), n]),
        (
            "EmergingThreats".into(),
            [n, n, n, n, hb(et, et.get("listed")), n],
        ),
        (
            "Spamhaus DROP".into(),
            [n, n, n, n, hb(sp, sp.get("listed")), n],
        ),
        (
            "Tor Exit".into(),
            [n, n, hb(te, te.get("is_tor_exit")), n, n, n],
        ),
        (
            "proxycheck".into(),
            [
                hb(pc, pc.get("proxy")),
                hb(pc, pc.get("vpn")),
                h(
                    pc,
                    pc.get("type")
                        .and_then(|v| v.as_str())
                        .map(|s| s.to_uppercase() == "TOR"),
                ),
                h(pc, pc_server),
                n,
                n,
            ],
        ),
        (
            "ipwho.is".into(),
            [
                hb(wi, wi.get("proxy")),
                hb(wi, wi.get("vpn")),
                hb(wi, wi.get("tor")),
                if ok(wi) { wi_server } else { None },
                n,
                n,
            ],
        ),
        ("freeipapi".into(), [hb(fp, fp.get("proxy")), n, n, n, n, n]),
        (
            "iplocate.io".into(),
            [
                hb(il, il.get("proxy")),
                hb(il, il.get("vpn")),
                hb(il, il.get("tor")),
                h(il, il_server),
                n,
                hb(il, il.get("is_abuser")),
            ],
        ),
        (
            "ipquery.io".into(),
            [
                hb(iq, iq.get("proxy")),
                hb(iq, iq.get("vpn")),
                hb(iq, iq.get("tor")),
                hb(iq, iq.get("datacenter")),
                n,
                n,
            ],
        ),
        ("2ip.io".into(), [n, n, n, hb(ti, ti.get("hosting")), n, n]),
        (
            "ipapi.is".into(),
            [
                hb(ai, ai.get("proxy")),
                hb(ai, ai.get("vpn")),
                hb(ai, ai.get("tor")),
                hb(ai, ai.get("hosting")),
                n,
                hb(ai, ai.get("is_abuser")),
            ],
        ),
        (
            "X4BNet VPN".into(),
            [n, hb(xv, xv.get("listed")), n, n, n, n],
        ),
        // Asymmetric votes: positive only, miss/neutral abstains.
        (
            "X4BNet DC".into(),
            [
                n,
                n,
                n,
                h(
                    xd,
                    if strict_bool(xd.get("listed")) == Some(true) {
                        Some(true)
                    } else {
                        None
                    },
                ),
                n,
                n,
            ],
        ),
        (
            "Blackbox".into(),
            [
                n,
                h(
                    bb,
                    if bb.get("classification").and_then(|v| v.as_str()) == Some("vpn") {
                        Some(true)
                    } else {
                        None
                    },
                ),
                h(
                    bb,
                    if bb.get("classification").and_then(|v| v.as_str()) == Some("tor") {
                        Some(true)
                    } else {
                        None
                    },
                ),
                h(
                    bb,
                    match bb.get("classification").and_then(|v| v.as_str()) {
                        Some("hosting") => Some(true),
                        Some("residential") | Some("mobile") => Some(false),
                        _ => None,
                    },
                ),
                n,
                n,
            ],
        ),
        (
            "IPsum".into(),
            [
                n,
                n,
                n,
                n,
                h(
                    isum,
                    isum.get("level")
                        .filter(|v| !v.is_null())
                        .and_then(|_| num(isum.get("level")).map(|f| f >= 2.0)),
                ),
                n,
            ],
        ),
        (
            "blocklist.de".into(),
            [
                n,
                n,
                n,
                n,
                h(
                    bd,
                    if bd.get("attacks").map(|v| v.is_null()).unwrap_or(true)
                        && bd.get("reports").map(|v| v.is_null()).unwrap_or(true)
                    {
                        None
                    } else {
                        any_pos(bd.get("attacks"), bd.get("reports"))
                    },
                ),
                n,
            ],
        ),
        (
            "OTX".into(),
            [
                n,
                n,
                n,
                n,
                n,
                h(
                    ox,
                    if ox.get("reputation").map(|v| v.is_null()).unwrap_or(true)
                        && ox.get("pulses").map(|v| v.is_null()).unwrap_or(true)
                    {
                        None
                    } else {
                        any_pos(ox.get("reputation"), ox.get("pulses"))
                    },
                ),
            ],
        ),
    ];
    if v6 {
        let v4only = [
            "StopForumSpam",
            "urlscan.io",
            "SANS ISC",
            "GreyNoise",
            "Feodo",
            "EmergingThreats",
            "Tor Exit",
            "IPsum",
        ];
        rows.retain(|(name, _)| !v4only.contains(&name.as_str()));
    }
    rows
}
fn wi_server_of(res: &Value) -> Option<bool> {
    let wi = src(res, "ipwhois");
    if !ok(wi) {
        return None;
    }
    if let Some(b) = strict_bool(wi.get("hosting")) {
        return Some(b);
    }
    // DS2: unknown ISP is undecided (None), not a negative vote;
    // only a positive heuristic on either side decides.
    if is_datacenter_heuristic(&gs(wi, "isp"), &gs(wi, "org")).0 {
        Some(true)
    } else if is_residential_isp(&gs(wi, "isp"), &gs(wi, "org")) {
        Some(false)
    } else {
        None
    }
}
fn print_matrix(lang: Lang, res: &Value, v6: bool) {
    section(t(lang, "sec_matrix"));
    if v6 {
        println!("  {}", dim(t(lang, "v6_prefix_note")));
    }
    let rows = factor_rows(res, wi_server_of(res), v6);
    let factors = [
        t(lang, "f_proxy"),
        t(lang, "f_vpn"),
        t(lang, "f_tor"),
        t(lang, "f_server"),
        t(lang, "f_blacklist"),
        t(lang, "f_malicious"),
    ];
    let lw = bar_label_width(lang);
    for (ci, fname) in factors.iter().enumerate() {
        let decided: Vec<bool> = rows.iter().filter_map(|(_, c)| c[ci]).collect();
        if decided.is_empty() {
            println!(
                "  {}[{}] {}",
                pad(fname, lw),
                risk_bar(lang, 0.0).0,
                dim("—")
            );
        } else {
            // Python round() is banker's rounding
            let pct = 100.0 * decided.iter().filter(|v| **v).count() as f64 / decided.len() as f64;
            let pct = {
                let f = pct.floor();
                let d = pct - f;
                if d > 0.5 {
                    f + 1.0
                } else if d < 0.5 {
                    f
                } else if (f as i64) % 2 == 0 {
                    f
                } else {
                    f + 1.0
                }
            } as i64;
            println!(
                "  {}[{}] {}%",
                pad(fname, lw),
                risk_bar(lang, pct as f64).0,
                pct
            );
        }
    }
}

// ---- scores section ----
fn dim_score(res: &Value, key: &str) -> Option<Score> {
    let dv = res.get("scores")?.get(key)?;
    let first = dv.as_array()?.first()?;
    opt_score(Some(first))
}
fn print_scores(lang: Lang, res: &Value, v6: bool) {
    section(t(lang, "sec_fraud"));
    let sc = src(res, "scamalytics");
    let mut rows: Vec<(String, Option<Score>, String)> = vec![(
        "Scamalytics".into(),
        if ok(sc) {
            opt_score(sc.get("fraud_score"))
        } else {
            None
        },
        String::new(),
    )];
    for (label, key) in [
        (t(lang, "dim_threat"), "threat"),
        (t(lang, "dim_fraud"), "fraud"),
        (t(lang, "dim_reputation"), "reputation"),
        (t(lang, "dim_platform"), "platform"),
    ] {
        rows.push((label.into(), dim_score(res, key), String::new()));
    }
    let insufficient =
        res.get("verdict").and_then(|v| v.as_str()) == Some(t(lang, "verdict_insufficient"));
    let combined = if insufficient {
        None
    } else {
        res.get("scores")
            .and_then(|s| s.get("combined"))
            .and_then(|v| opt_score(Some(v)))
    };
    let mut purity_col = "green";
    match combined {
        Some(c) => {
            let cv = match c {
                Score::Int(i) => i as f64,
                Score::Float(f) => f,
            };
            let purity = 100.0 - cv;
            let pl = if purity >= 85.0 {
                t(lang, "purity_best")
            } else if purity >= 70.0 {
                t(lang, "purity_good")
            } else if purity >= 50.0 {
                t(lang, "purity_fair")
            } else if purity >= 30.0 {
                t(lang, "purity_poor")
            } else {
                t(lang, "purity_bad")
            };
            let pc = purity_color(purity);
            purity_col = pc;
            rows.push((t(lang, "combined").into(), Some(c), risk_bar(lang, cv).1));
            let purity_score = if purity == purity.trunc() {
                Score::Int(purity as i64)
            } else {
                Score::Float(purity)
            };
            rows.push((t(lang, "purity").into(), Some(purity_score), pl.into()));
        }
        None => {
            rows.push((t(lang, "combined").into(), None, String::new()));
            rows.push((t(lang, "purity").into(), None, String::new()));
        }
    }
    let lw = bar_label_width(lang);
    for (name, v, extra) in &rows {
        match v {
            None => println!(
                "  {}[{}] {}",
                pad(name, lw),
                risk_bar(lang, 0.0).0,
                dim("—")
            ),
            Some(sv) => {
                let fv = match sv {
                    Score::Int(i) => *i as f64,
                    Score::Float(f) => *f,
                };
                if name == t(lang, "purity") {
                    println!(
                        "  {}[{}] {}% {}",
                        pad(name, lw),
                        good_bar(fv),
                        score_str(*sv),
                        col(purity_col, extra)
                    );
                } else if !extra.is_empty() {
                    println!(
                        "  {}[{}] {}% {}",
                        pad(name, lw),
                        risk_bar(lang, fv).0,
                        score_str(*sv),
                        extra
                    );
                } else {
                    println!(
                        "  {}[{}] {}%",
                        pad(name, lw),
                        risk_bar(lang, fv).0,
                        score_str(*sv)
                    );
                }
            }
        }
    }
    if let Some(verdict) = res.get("verdict").and_then(|v| v.as_str())
        && !verdict.is_empty()
    {
        println!("  {}{}", pad(t(lang, "verdict"), lw), bold(verdict));
    }
    if v6 {
        println!("  {}", dim(t(lang, "v6_score_note")));
    }
    println!("  {}", dim(t(lang, "purity_note")));
    if let Some(p) = dim_score(res, "platform") {
        let fv = match p {
            Score::Int(i) => i as f64,
            Score::Float(f) => f,
        };
        if fv >= 30.0 {
            println!("  {}", dim(t(lang, "platform_note")));
        }
    }
}

// ---- streaming inference ----
/// S17-01/02: proxy/vpn/tor signals for inference, same strict
/// booleans and same source set (incl. ipapi.is) as factor matrix.
fn inference_signals(res: &Value) -> (Option<bool>, Option<bool>, bool) {
    let vote = |k: &str, f: &str| {
        let d = src(res, k);
        if ok(d) { strict_bool(d.get(f)) } else { None }
    };
    // Shared with score_platform (leg-scoring): one source set,
    // one X4B-miss口径.
    let null = Value::Null;
    let (is_proxy, is_vpn) =
        acheck_leg_scoring::scoring::proxy_vpn_consensus(res.get("sources").unwrap_or(&null));
    let pc = src(res, "proxycheck");
    let is_tor = (ok(pc) && gs(pc, "type").eq_ignore_ascii_case("tor"))
        || vote("proxycheck", "tor") == Some(true)
        || vote("ipwhois", "tor") == Some(true)
        || vote("iplocate", "tor") == Some(true)
        || vote("ipquery", "tor") == Some(true)
        || vote("ipapiis", "tor") == Some(true)
        || flag_true(src(res, "tor_exit"), "is_tor_exit");
    (is_proxy, is_vpn, is_tor)
}
/// S17-01/03: (is_threat, threat_evidence_ok). A bare ok:true with
/// no valid threat field is not evidence for high confidence.
fn threat_signal(res: &Value) -> (bool, bool) {
    let listed = |k: &str| {
        let d = src(res, k);
        (
            flag_true(d, "listed"),
            ok(d) && strict_bool(d.get("listed")).is_some(),
        )
    };
    let (fe_t, fe_ok) = listed("feodo");
    let (et_t, et_ok) = listed("et_compromised");
    let (sp_t, sp_ok) = listed("spamhaus");
    let sh = src(res, "shodan_idb");
    let sh_t = ok(sh) && acheck_leg_scoring::scoring::shodan_vuln_count(sh.as_object()) > 0;
    let sh_ok = ok(sh) && matches!(sh.get("vulns"), Some(Value::Array(_)));
    let sf = src(res, "stopforumspam");
    let sf_ok = ok(sf) && sfs_vote(sf.as_object()).is_some();
    (
        fe_t || et_t || sp_t || sh_t,
        fe_ok || et_ok || sp_ok || sh_ok || sf_ok,
    )
}
fn print_streaming_inference(lang: Lang, res: &Value, prof: &Value) {
    section(t(lang, "sec_stream_passive"));
    let country = gs(prof, "country");
    let isp = gs(prof, "isp");
    let org = gs(prof, "org");
    let g = |k: &str| src(res, k);
    let (pc, wi, il, iq, xv, fp, ai) = (
        g("proxycheck"),
        g("ipwhois"),
        g("iplocate"),
        g("ipquery"),
        g("x4bvpn"),
        g("freeipapi"),
        g("ipapiis"),
    );
    let te = g("tor_exit");
    // F-09: one verdict for the whole report. The old inference let
    // any single hosting=true (or keyword) claim DC while the
    // assessment vote said residential, ignoring peeringdb/x4bdc/
    // blackbox. Reuse the assessment label verbatim.
    let null = Value::Null;
    let sources = res.get("sources").unwrap_or(&null);
    let asm = acheck_leg_scoring::scoring::residential_assessment_parts(
        sources,
        &isp,
        &org,
        &gs(prof, "country_code"),
    );
    let is_dc = asm.label == "datacenter";
    let is_res = asm.label == "residential";
    let (is_proxy, is_vpn, is_tor) = inference_signals(res);
    let sc = g("scamalytics");
    let sc_score = if ok(sc) {
        opt_score(sc.get("fraud_score"))
    } else {
        None
    };
    let high_fraud = sc_score
        .map(|s| match s {
            Score::Int(i) => i >= 50,
            Score::Float(f) => f >= 50.0,
        })
        .unwrap_or(false);
    let sf = g("stopforumspam");
    let has_abuse = ok(sf) && sfs_hit(sf.as_object());
    println!("  {}: {}", t(lang, "location"), {
        let v = geo_l10n::loc_country_name(lang, &country);
        if v.is_empty() { "?".into() } else { v }
    });
    let ip_type = if is_proxy == Some(true) || is_vpn == Some(true) {
        format!("{}/{}", t(lang, "proxy"), t(lang, "vpn"))
    } else if is_tor {
        "Tor".into()
    } else if is_dc {
        t(lang, "dc").into()
    } else if is_res {
        t(lang, "residential").into()
    } else {
        t(lang, "unknown").into()
    };
    println!("  {}: {}", t(lang, "usage"), ip_type);

    let cc = country.to_lowercase();
    let cc_code = gs(prof, "country_code").to_lowercase();
    let geo_known = !country.trim().is_empty() || !cc_code.trim().is_empty();
    let cc_match = |tokens: &[&str]| -> bool {
        for tk in tokens {
            let tk_l = tk.to_lowercase();
            if tk_l.len() == 2 && tk_l.is_ascii() {
                if tk_l == cc_code {
                    return true;
                }
                if !cc_code.is_empty() {
                    continue;
                }
            }
            if tk_l.len() <= 3 && tk_l.is_ascii() {
                // (?<![a-z])tk(?![a-z])
                let bytes = cc.as_bytes();
                let tb = tk_l.as_bytes();
                if tb.len() <= bytes.len() {
                    for i in 0..=bytes.len() - tb.len() {
                        if &bytes[i..i + tb.len()] == tb
                            && (i == 0 || !bytes[i - 1].is_ascii_lowercase())
                            && (i + tb.len() >= bytes.len()
                                || !bytes[i + tb.len()].is_ascii_lowercase())
                        {
                            return true;
                        }
                    }
                }
            } else if term_in(&tk_l, &cc) {
                return true;
            }
        }
        false
    };
    let is_china = cc_match(&["china", "cn", "中国"])
        && !cc_match(&[
            "hong kong",
            "hk",
            "macau",
            "mo",
            "taiwan",
            "tw",
            "香港",
            "澳门",
            "澳門",
            "台湾",
            "台灣",
        ]);
    let is_russia = cc_match(&["russia", "ru", "俄罗斯", "俄羅斯"]);
    let is_iran = cc_match(&["iran", "ir", "伊朗"]);
    let is_turkmenistan = cc_match(&["turkmenistan", "tm", "土库曼", "土庫曼"]);
    let is_myanmar = cc_match(&["myanmar", "mm", "burma", "缅甸", "緬甸"]);
    let is_cuba = cc_match(&["cuba", "cu", "古巴"]);
    let is_syria = cc_match(&["syria", "sy", "叙利亚", "敘利亞"]);
    let is_korea = cc_match(&["north korea", "kp", "dprk", "朝鲜", "朝鮮"]);
    let is_india = cc_match(&["india", "in", "印度"]);
    let is_hk = cc_match(&["hong kong", "hk", "香港"]);
    let is_macau = cc_match(&["macau", "mo", "澳门", "澳門"]);
    let is_belarus = cc_match(&["belarus", "by", "白俄罗斯", "白俄羅斯"]);
    let is_afghanistan = cc_match(&["afghanistan", "af", "阿富汗"]);
    let is_somalia = cc_match(&["somalia", "so", "索马里", "索馬里"]);
    let is_uzbekistan = cc_match(&["uzbekistan", "uz", "乌兹别克斯坦", "烏茲別克斯坦"]);
    let is_kyrgyzstan = cc_match(&["kyrgyzstan", "kg", "吉尔吉斯斯坦", "吉爾吉斯斯坦"]);
    let is_gabon = cc_match(&["gabon", "ga", "加蓬"]);
    let is_jordan = cc_match(&["jordan", "jo", "约旦", "約旦"]);
    let (fe, et, sp, sh) = (
        g("feodo"),
        g("et_compromised"),
        g("spamhaus"),
        g("shodan_idb"),
    );
    let (is_threat, threat_ok) = threat_signal(res);
    let fw = |svc: &str| -> bool {
        if svc == "ChatGPT" && (is_hk || is_macau || is_belarus) {
            return true;
        }
        let gfw = [
            "TikTok",
            "Disney+",
            "Netflix",
            "YouTube",
            "AmazonPV",
            "AppleTV+",
            "ChatGPT",
            "Gemini",
            "Claude",
            "Grok",
            "Reddit",
            "Instagram",
            "Facebook",
            "X",
            "Line",
            "WhatsApp",
        ];
        if is_china || is_iran || is_turkmenistan {
            return gfw.contains(&svc);
        }
        if is_russia {
            return [
                "Disney+",
                "Netflix",
                "YouTube",
                "AmazonPV",
                "AppleTV+",
                "ChatGPT",
                "Gemini",
                "Claude",
                "Grok",
                "Instagram",
                "Facebook",
                "X",
            ]
            .contains(&svc);
        }
        if is_myanmar {
            return ["Instagram", "Facebook", "X", "WhatsApp"].contains(&svc);
        }
        if is_syria || is_cuba {
            return [
                "Disney+", "Netflix", "AmazonPV", "AppleTV+", "ChatGPT", "Gemini", "Claude", "Grok",
            ]
            .contains(&svc);
        }
        if is_korea {
            return svc != "DeepSeek";
        }
        if is_india && svc == "TikTok" {
            return true;
        }
        if is_hk && svc == "TikTok" {
            return true;
        }
        if svc == "TikTok"
            && (is_afghanistan
                || is_somalia
                || is_uzbekistan
                || is_kyrgyzstan
                || is_gabon
                || is_jordan)
        {
            return true;
        }
        false
    };
    let fw_limit = |svc: &str| -> bool {
        if is_russia && ["TikTok", "WhatsApp"].contains(&svc) {
            return true;
        }
        if (is_syria || is_cuba)
            && [
                "YouTube",
                "Reddit",
                "Instagram",
                "Facebook",
                "X",
                "Line",
                "WhatsApp",
            ]
            .contains(&svc)
        {
            return true;
        }
        false
    };
    let risk_srcs = [pc, wi, il, iq, fp, ai, xv, sc, fe, et, sp, sh, te, sf];
    let risk_ok = risk_srcs.iter().filter(|d| ok(d)).count();
    let fraud_ok = sc_score.is_some();
    let proxy_vote_ok = [pc, wi, fp, il, iq, ai].iter().any(|d| {
        ok(d) && (strict_bool(d.get("proxy")).is_some() || strict_bool(d.get("vpn")).is_some())
    }) || (ok(xv) && strict_bool(xv.get("listed")).is_some());
    let infer_avail = |cap_mid: bool| -> (String, &'static str) {
        if risk_ok == 0 {
            return (t(lang, "unknown").into(), "mid");
        }
        if geo_known && proxy_vote_ok && fraud_ok && threat_ok {
            return (
                t(lang, "infer_avail").into(),
                if cap_mid { "mid" } else { "high" },
            );
        }
        (t(lang, "infer_avail").into(), "mid")
    };
    let infer = |svc: &str, kind: &str| -> (String, &'static str) {
        if fw(svc) {
            return (t(lang, "infer_block").into(), "high");
        }
        let ip: (String, &'static str) = match kind {
            "strict" => {
                if is_threat || high_fraud || has_abuse {
                    (t(lang, "infer_block").into(), "low")
                } else if is_tor || is_proxy == Some(true) || is_vpn == Some(true) {
                    (t(lang, "infer_block").into(), "low")
                } else if is_dc {
                    if svc == "Reddit" {
                        (t(lang, "infer_block").into(), "mid")
                    } else {
                        infer_avail(true)
                    }
                } else if is_res {
                    infer_avail(false)
                } else {
                    (t(lang, "unknown").into(), "mid")
                }
            }
            "lenient" => {
                if is_threat {
                    (t(lang, "infer_limit").into(), "mid")
                } else if is_tor || is_proxy == Some(true) || is_vpn == Some(true) {
                    (t(lang, "infer_limit").into(), "mid")
                } else if is_dc {
                    infer_avail(true)
                } else if is_res {
                    infer_avail(false)
                } else {
                    (t(lang, "unknown").into(), "mid")
                }
            }
            _ => {
                // moderate / ai (identical bodies in baseline)
                if is_threat || high_fraud || has_abuse || is_tor {
                    (t(lang, "infer_block").into(), "mid")
                } else if is_proxy == Some(true) || is_vpn == Some(true) {
                    (t(lang, "infer_limit").into(), "mid")
                } else if is_dc {
                    infer_avail(true)
                } else if is_res {
                    infer_avail(false)
                } else {
                    (t(lang, "unknown").into(), "mid")
                }
            }
        };
        if fw_limit(svc) && ip.0 != t(lang, "infer_block") {
            return (t(lang, "infer_limit").into(), "high");
        }
        ip
    };
    let svc_map: Vec<(&str, (String, &'static str))> = vec![
        ("TikTok", infer("TikTok", "moderate")),
        ("Disney+", infer("Disney+", "strict")),
        ("Netflix", infer("Netflix", "moderate")),
        ("YouTube", infer("YouTube", "lenient")),
        ("AmazonPV", infer("AmazonPV", "moderate")),
        ("AppleTV+", infer("AppleTV+", "strict")),
        ("ChatGPT", infer("ChatGPT", "ai")),
        ("Gemini", infer("Gemini", "ai")),
        ("Claude", infer("Claude", "ai")),
        ("Grok", infer("Grok", "ai")),
        ("DeepSeek", infer("DeepSeek", "lenient")),
        ("GitHub", infer("GitHub", "lenient")),
        ("Reddit", infer("Reddit", "strict")),
        ("Instagram", infer("Instagram", "lenient")),
        ("Facebook", infer("Facebook", "lenient")),
        ("X", infer("X", "lenient")),
        ("Line", infer("Line", "lenient")),
        ("WhatsApp", infer("WhatsApp", "lenient")),
    ];
    println!("  {}", yellow(&inline(lang, "L0001")));
    println!("  {}", dim(&inline(lang, "L0002")));
    let cats: Vec<(&str, Vec<&str>)> = vec![
        (
            t(lang, "cat_video"),
            vec![
                "TikTok", "Disney+", "Netflix", "YouTube", "AmazonPV", "AppleTV+",
            ],
        ),
        (
            t(lang, "cat_ai"),
            vec!["ChatGPT", "Gemini", "Claude", "Grok", "DeepSeek", "GitHub"],
        ),
        (
            t(lang, "cat_social"),
            vec!["Reddit", "Instagram", "Facebook", "X", "Line", "WhatsApp"],
        ),
    ];
    for (cat, svcs) in cats {
        let mut w = 14usize;
        for sv in &svcs {
            let v = &svc_map.iter().find(|(n, _)| n == sv).unwrap().1.0;
            w = w.max(disp_width(sv) + 1).max(disp_width(v) + 1);
        }
        println!("  {}:", bold(cat));
        // 4 indent + n*w <= 80 (6*14=84 overflowed).
        for chunk in svcs.chunks(table_chunk(4, w)) {
            println!(
                "    {}",
                chunk.iter().map(|n| pad(n, w)).collect::<String>()
            );
            println!(
                "    {}",
                chunk
                    .iter()
                    .map(|sv| {
                        let v = &svc_map.iter().find(|(n, _)| n == sv).unwrap().1.0;
                        let padded = pad(v, w);
                        if v == t(lang, "infer_avail") {
                            green(&padded)
                        } else if v == t(lang, "infer_block") {
                            red(&padded)
                        } else if v == t(lang, "infer_limit") {
                            yellow(&padded)
                        } else {
                            dim(&padded)
                        }
                    })
                    .collect::<String>()
            );
            println!(
                "    {}",
                chunk
                    .iter()
                    .map(|sv| {
                        let conf = svc_map.iter().find(|(n, _)| n == sv).unwrap().1.1;
                        let (mark, colr) = conf_mark(conf);
                        pad(&col(colr, mark), w)
                    })
                    .collect::<String>()
            );
        }
        println!();
    }
}

// ---- completeness ----
fn failed_display(lang: Lang, comp: &Value) -> Vec<String> {
    let names = |k: &str| -> Vec<String> {
        match comp.get(k) {
            Some(Value::String(s)) if !s.is_empty() => vec![s.clone()],
            Some(Value::Array(a)) => a
                .iter()
                .filter_map(|x| x.as_str().filter(|s| !s.is_empty()).map(|s| s.to_string()))
                .collect(),
            _ => Vec::new(),
        }
    };
    let rl = names("rate_limited");
    let sk = names("skipped");
    names("failed")
        .iter()
        .map(|n| {
            if rl.contains(n) {
                format!("{n} (429)")
            } else if sk.contains(n) {
                let word = match lang {
                    Lang::Zh => "已跳过",
                    Lang::ZhTw => "已跳過",
                    Lang::En => "skipped",
                    Lang::Ja => "スキップ",
                    Lang::Ru => "пропущено",
                    Lang::Fa => "رد شد",
                };
                format!("{n} ({word})")
            } else {
                n.clone()
            }
        })
        .collect()
}
fn q(comp: &Value, k: &str) -> String {
    match comp.get(k) {
        None | Some(Value::Null) => "?".into(),
        Some(v) => py_str(v),
    }
}
pub fn print_completeness(lang: Lang, res: &Value, v6: bool) {
    section(t(lang, if v6 { "sec_complete6" } else { "sec_complete" }));
    let null = Value::Null;
    let comp = res.get("completeness").unwrap_or(&null);
    println!(
        "  {}: {}/{} ({}%)",
        t(lang, "success_query"),
        q(comp, "ok"),
        q(comp, "total"),
        q(comp, "pct")
    );
    let failed = failed_display(lang, comp);
    if !failed.is_empty() {
        println!("  {}: {}", t(lang, "failed_sources"), failed.join(", "));
    }
    println!("  {}", dim(t(lang, "fail_note")));
    let rl_count = comp
        .get("rate_limited")
        .and_then(|v| v.as_array())
        .map(|a| a.len())
        .unwrap_or(0);
    if rl_count >= 2 {
        println!("  {}", dim(t(lang, "rate_limit_hint")));
    }
    println!("  {}: {}/100", t(lang, "confidence"), q(comp, "confidence"));
    if v6 {
        println!("  {}", dim(t(lang, "v6_stream_note")));
    }
    println!();
    for line in t(lang, "disclaimer").split('\n') {
        println!("{}", dim(line));
    }
}
fn geo_attribution(prof: &Value) -> Option<String> {
    if gs(prof, "geo_source") != "offline-geo" {
        return None;
    }
    if gs(prof, "geo_source_detail").starts_with("rir-") {
        Some("IP Geolocation data: RIR delegated statistics (APNIC, RIPE NCC, ARIN, AFRINIC, LACNIC)".into())
    } else {
        Some("IP Geolocation by DB-IP (https://db-ip.com)".into())
    }
}

// ---- main passive report ----
pub struct ReportOpts<'a> {
    pub include_inference: bool,
    pub tail_completeness: bool,
    pub footnote_proxy_diag: bool,
    pub embedded: bool,
    pub dns_rec: bool,
    pub sysinfo: Option<(&'a Value, &'a Value)>,
    pub fetch: Option<&'a (dyn Fn(&str) -> Option<String> + Sync)>,
}
impl Default for ReportOpts<'_> {
    fn default() -> Self {
        Self {
            include_inference: true,
            tail_completeness: true,
            footnote_proxy_diag: false,
            embedded: false,
            dns_rec: true,
            sysinfo: None,
            fetch: None,
        }
    }
}
pub fn print_passive(
    lang: Lang,
    res: &Value,
    v6: bool,
    fetch: Option<&(dyn Fn(&str) -> Option<String> + Sync)>,
) {
    print_passive_opts(
        lang,
        res,
        v6,
        &ReportOpts {
            fetch,
            ..Default::default()
        },
    );
}
pub fn print_passive_opts(lang: Lang, res: &Value, v6: bool, opts: &ReportOpts) {
    if !opts.embedded {
        sec_begin();
    }
    let null = Value::Null;
    let prof = res.get("profile").unwrap_or(&null);
    if !opts.embedded {
        println!(
            "\n{}",
            bold(&format!(
                "{} v{}",
                t(lang, "title"),
                acheck_leg_network::transport::VERSION
            ))
        );
        println!(
            "  {}  |  {}",
            bold(&cyan(&gs(res, "ip"))),
            res.get("ts").map(py_str).unwrap_or_else(|| "?".into())
        );
        if res.get("env_proxy_detected").and_then(|v| v.as_bool()) == Some(true) {
            println!("  {}", dim(t(lang, "env_proxy_note")));
        }
    }
    print_basic_block(lang, res, prof, opts.fetch);
    if let Some((si, io)) = opts.sysinfo {
        print_system(lang, si, io);
    }
    print_type_section(lang, res, prof);
    print_matrix(lang, res, v6);
    if v6 {
        // [3] signals
        section(t(lang, "sec_signals6"));
        let lw = bar_label_width(lang);
        let sc = src(res, "scamalytics");
        let sc_v = if ok(sc) {
            opt_score(sc.get("fraud_score"))
        } else {
            None
        };
        match sc_v {
            Some(v) => {
                let fv = match v {
                    Score::Int(i) => i as f64,
                    Score::Float(f) => f,
                };
                println!(
                    "  {}[{}] {} {}",
                    pad("Scamalytics", lw),
                    risk_bar(lang, fv).0,
                    score_str(v),
                    dim(&format!("({})", t(lang, "v6_op_est")))
                );
            }
            None => println!(
                "  {}[{}] {}",
                pad("Scamalytics", lw),
                risk_bar(lang, 0.0).0,
                dim("—")
            ),
        }
        let pc = src(res, "proxycheck");
        match if ok(pc) {
            opt_score(pc.get("risk"))
        } else {
            None
        } {
            Some(v) => {
                let fv = match v {
                    Score::Int(i) => i as f64,
                    Score::Float(f) => f,
                };
                println!(
                    "  {}[{}] {}",
                    pad("proxycheck", lw),
                    risk_bar(lang, fv).0,
                    score_str(v)
                );
            }
            None => println!(
                "  {}[{}] {}",
                pad("proxycheck", lw),
                risk_bar(lang, 0.0).0,
                dim("—")
            ),
        }
        let iq = src(res, "ipquery");
        if ok(iq) && iq.get("risk_score").map(|v| !v.is_null()).unwrap_or(false) {
            match opt_score(iq.get("risk_score")) {
                Some(v) => {
                    let fv = match v {
                        Score::Int(i) => i as f64,
                        Score::Float(f) => f,
                    };
                    println!(
                        "  {}[{}] {}",
                        pad("ipquery", lw),
                        risk_bar(lang, fv).0,
                        score_str(v)
                    );
                }
                None => println!(
                    "  {}[{}] {}",
                    pad("ipquery", lw),
                    risk_bar(lang, 0.0).0,
                    dim("—")
                ),
            }
        }
        let sp = src(res, "spamhaus");
        if ok(sp) {
            let lst = match strict_bool(sp.get("listed")) {
                Some(true) => red(t(lang, "v6_listed")),
                Some(false) => green(t(lang, "v6_not_listed")),
                None => dim("—"),
            };
            println!(
                "  {}{}",
                pad("Spamhaus DROPv6", lw.max(disp_width("Spamhaus DROPv6") + 2)),
                lst
            );
        }
        let sh = src(res, "shodan_idb");
        if ok(sh) {
            let ptxt = match sh.get("ports") {
                None | Some(Value::Null) => dim("—"),
                // DS2: valid ports only, capped output (untrusted
                // array must not flood allocation/terminal).
                Some(Value::Array(a)) if !a.is_empty() => {
                    let ports: Vec<String> = a
                        .iter()
                        .filter_map(|p| p.as_u64().filter(|n| (1..=65535).contains(n)))
                        .take(32)
                        .map(|n| n.to_string())
                        .collect();
                    if ports.is_empty() {
                        t(lang, "none").to_string()
                    } else if a.len() > ports.len() {
                        format!("{}, … (+{})", ports.join(", "), a.len() - ports.len())
                    } else {
                        ports.join(", ")
                    }
                }
                _ => t(lang, "none").to_string(),
            };
            println!("  {}{}", pad("Shodan", lw), ptxt);
        }
    }
    print_scores(lang, res, v6);
    if !v6 && opts.include_inference {
        print_streaming_inference(lang, res, prof);
    }
    if !v6 && opts.dns_rec {
        print_dns_rec(lang, &gs(prof, "country"), &gs(prof, "country_code"));
    }
    if opts.tail_completeness {
        print_completeness(lang, res, v6);
    }
    if !v6 && opts.include_inference {
        println!("\n{}", bold(&green(&format!("✓ {}", t(lang, "done")))));
        if opts.footnote_proxy_diag {
            println!("  {}", yellow(&inline(lang, "L0003")));
        } else {
            println!("  {}", yellow(&inline(lang, "L0004")));
            println!("  {}", cyan(&inline(lang, "L0005")));
        }
    }
    if let Some(attr) = geo_attribution(prof) {
        println!("  {}", dim(&attr));
    }
    if !opts.embedded {
        sec_end();
    }
}

// ---- streaming table (active) ----
/// Neon-C: split columns into chunks whose summed widths fit
/// the budget (80 - indent). The streaming table printed all
/// columns on one line; long localized labels (fa) pushed it
/// far past 80 cols, unlike the chunked inference/type tables.
pub(crate) fn stream_chunk_ranges(widths: &[usize], budget: usize) -> Vec<(usize, usize)> {
    let mut ranges = Vec::new();
    let mut start = 0usize;
    let mut used = 0usize;
    for (i, w) in widths.iter().enumerate() {
        let w = (*w).min(budget.max(1));
        if i > start && used + w > budget {
            ranges.push((start, i));
            start = i;
            used = 0;
        }
        used += w;
    }
    if start < widths.len() {
        ranges.push((start, widths.len()));
    }
    ranges
}
pub fn print_streaming(lang: Lang, streaming: &Value) {
    // baseline _run_streaming_table_impl text: per category bold name,
    // name/status/region/native rows padded 11 (widened as needed by pad)
    for (cat, label) in [
        ("video", "cat_video"),
        ("ai", "cat_ai"),
        ("social", "cat_social"),
    ] {
        let Some(obj) = streaming.get(cat).and_then(|v| v.as_object()) else {
            continue;
        };
        let entries: Vec<(&String, &Value)> = obj.iter().collect();
        // F-29: per-column width = max(11, every cell in the
        // column); a long name/status/region (e.g. fa labels)
        // must widen its column in all four rows, not shift
        // only its own row out of alignment.
        let widths: Vec<usize> = entries
            .iter()
            .map(|(n, r)| {
                let rg = gs(r, "region");
                let region = if rg.is_empty() {
                    String::new()
                } else {
                    format!("[{rg}]")
                };
                let method = if gs(r, "method") == "native" {
                    t(lang, "native")
                } else {
                    t(lang, "unknown")
                };
                // M14: +2 gutter — exact-fit cells (fa labels)
                // glued onto the next column with zero gap.
                [
                    disp_width(n),
                    disp_width(&gs(r, "status")),
                    disp_width(&region),
                    disp_width(method),
                ]
                .into_iter()
                .max()
                .unwrap_or(11)
                .max(11)
                    + 2
            })
            .collect();
        println!("  {}:", bold(t(lang, label)));
        let regions_all: Vec<String> = entries
            .iter()
            .map(|(_, r)| {
                let rg = gs(r, "region");
                if rg.is_empty() {
                    String::new()
                } else {
                    format!("[{rg}]")
                }
            })
            .collect();
        // Cap each column at the line budget; cells truncate to it.
        let widths: Vec<usize> = widths.iter().map(|w| (*w).min(76)).collect();
        for (cs, ce) in stream_chunk_ranges(&widths, 76) {
            let entries = &entries[cs..ce];
            let widths = &widths[cs..ce];
            let regions = &regions_all[cs..ce];
            println!(
                "    {}",
                entries
                    .iter()
                    .zip(widths.iter())
                    .map(|((n, _), w)| pad(&truncate_disp(n, w.saturating_sub(2)), *w))
                    .collect::<String>()
            );
            println!(
                "    {}",
                entries
                    .iter()
                    .zip(widths.iter())
                    .map(|((_, r), w)| {
                        let status = gs(r, "status");
                        let padded = pad(&truncate_disp(&status, w.saturating_sub(2)), *w);
                        if status == t(lang, "unlocked") {
                            green(&padded)
                        } else if status == t(lang, "reachable") {
                            cyan(&padded)
                        } else if status == t(lang, "blocked") {
                            red(&padded)
                        } else {
                            dim(&padded)
                        }
                    })
                    .collect::<String>()
            );
            if regions.iter().any(|r| !r.is_empty()) {
                println!(
                    "    {}",
                    regions
                        .iter()
                        .zip(widths.iter())
                        .map(|(r, w)| pad(&truncate_disp(r, w.saturating_sub(2)), *w))
                        .collect::<String>()
                );
            }
            println!(
                "    {}",
                entries
                    .iter()
                    .zip(widths.iter())
                    .map(|((_, r), w)| {
                        let native = gs(r, "method") == "native";
                        let lbl = if native {
                            t(lang, "native")
                        } else {
                            t(lang, "unknown")
                        };
                        let padded = pad(&truncate_disp(lbl, w.saturating_sub(2)), *w);
                        if native { green(&padded) } else { dim(&padded) }
                    })
                    .collect::<String>()
            );
        }
        println!();
    }
}

// ---- DNS ----
/// S17-04: only a finite non-negative RTT is a sample; missing/
/// null/negative is unknown, never 0.0ms or "fastest".
fn valid_rtt(r: &Value) -> Option<f64> {
    r.get("rtt_ms")
        .and_then(|v| v.as_f64())
        .filter(|f| f.is_finite() && *f >= 0.0)
}
fn best_dns<'a>(rows: &[&'a Value]) -> Option<&'a Value> {
    rows.iter()
        .filter(|r| valid_rtt(r).is_some())
        .min_by(|a, b| valid_rtt(a).unwrap().total_cmp(&valid_rtt(b).unwrap()))
        .copied()
}
pub fn print_dns(lang: Lang, dns: &Value) {
    let v6 = dns.get("plain6").is_some();
    let keys: Vec<(&str, &str)> = if v6 {
        vec![
            ("plain6", "IPv6 DNS (UDP 53)"),
            ("doh6", "IPv6 DNS over HTTPS"),
            ("dot6", "IPv6 DNS over TLS (853)"),
        ]
    } else {
        vec![
            ("plain", "IPv4 DNS (UDP 53)"),
            ("doh", "IPv4 DNS over HTTPS"),
            ("dot", "IPv4 DNS over TLS (853)"),
        ]
    };
    let ipw = if v6 { 40 } else { 30 };
    let mut all_ok: Vec<&Value> = Vec::new();
    let empty: Vec<Value> = Vec::new();
    for (key, title) in keys {
        let rows = dns.get(key).and_then(|v| v.as_array()).unwrap_or(&empty);
        let ok_rows: Vec<&Value> = rows.iter().filter(|r| ok(r)).collect();
        let fail_rows: Vec<&Value> = rows.iter().filter(|r| !ok(r)).collect();
        all_ok.extend(ok_rows.iter().copied());
        println!("\n  {} ({}/{})", bold(title), ok_rows.len(), rows.len());
        // M13: display width, not char count — {:<18} pads by
        // chars, so CJK/wide names misaligned every column after
        // them, and chars().take() truncated by chars not width.
        for r in &ok_rows {
            let ip = pad(&truncate_disp(&gs(r, "ip"), ipw), ipw);
            let name = pad(&truncate_disp(&gs(r, "name"), 18), 18);
            let rtt = valid_rtt(r)
                .map(|f| format!("{f:6.1}ms"))
                .unwrap_or_else(|| "     —".into());
            println!("    {} {} {} {}", green("✓"), name, ip, rtt);
        }
        for r in &fail_rows {
            let ip = pad(&truncate_disp(&gs(r, "ip"), ipw), ipw);
            let name = pad(&truncate_disp(&gs(r, "name"), 18), 18);
            println!("    {} {} {}", red("✗"), name, ip);
        }
    }
    if let Some(best) = best_dns(&all_ok) {
        println!(
            "\n  {}{} [{}] {} - {:.1}ms",
            cyan(&inline(lang, if v6 { "L0009" } else { "L0008" })),
            gs(best, "name"),
            gs(best, "proto"),
            gs(best, "ip"),
            valid_rtt(best).unwrap_or(0.0)
        );
    }
    println!();
}

// ---- mail ----
pub fn print_mail(lang: Lang, mail: &Value) {
    print_mail_v(lang, mail, false);
}
pub fn print_mail_v(lang: Lang, mail: &Value, v6: bool) {
    // S17-08: missing/null is unverifiable, not abnormal.
    match mail.get("outbound_port25").and_then(|v| v.as_bool()) {
        Some(true) => {
            println!("  {}: {}", t(lang, "port25"), green(t(lang, "normal")));
        }
        Some(false) => {
            println!("  {}: {}", t(lang, "port25"), red(t(lang, "abnormal")));
        }
        None => {
            println!(
                "  {}: {}",
                t(lang, "port25"),
                yellow(t(lang, "unverifiable"))
            );
        }
    }
    let mx = mail.get("mx_port25").and_then(|v| v.as_object());
    let domains = ["Gmail", "Outlook", "QQ"];
    let results: Vec<Option<bool>> = domains
        .iter()
        .map(|d| mx.and_then(|m| m.get(*d)).and_then(|v| v.as_bool()))
        .collect();
    let mx_ok = results.iter().filter(|r| **r == Some(true)).count();
    if mx_ok == domains.len() {
        println!("  {}: {}", t(lang, "mx_port25"), green(t(lang, "normal")));
    } else if results.iter().all(|r| r.is_none()) {
        println!(
            "  {}: {}",
            t(lang, "mx_port25"),
            yellow(t(lang, "unverifiable"))
        );
    } else if mx_ok == 0 && !results.iter().any(|r| r.is_none()) {
        println!("  {}: {}", t(lang, "mx_port25"), red(t(lang, "abnormal")));
    } else {
        println!(
            "  {}: {}",
            t(lang, "mx_port25"),
            yellow(&format!("{mx_ok}/{}", domains.len()))
        );
    }
    if let Some(bl) = mail.get("dnsbl").filter(|b| b.is_object()) {
        // DS2: missing/invalid counts are unverifiable, never a
        // green listed=0 (check not run != check clean).
        let counts = (
            bl.get("valid").and_then(|v| v.as_u64()),
            bl.get("clean").and_then(|v| v.as_u64()),
            bl.get("listed").and_then(|v| v.as_u64()),
        );
        let (Some(total), Some(clean_n), Some(listed)) = counts else {
            println!(
                "  {}{}: {}",
                inline(lang, "L0021"),
                if v6 { " (IPv6)" } else { "" },
                yellow(t(lang, "unverifiable"))
            );
            return;
        };
        if total == 0 {
            println!(
                "  {}{}: {}",
                inline(lang, "L0021"),
                if v6 { " (IPv6)" } else { "" },
                yellow(t(lang, "unverifiable"))
            );
            return;
        }
        let empty: Vec<Value> = Vec::new();
        let pbl = bl
            .get("policy_lists")
            .and_then(|v| v.as_array())
            .unwrap_or(&empty);
        let hits = bl
            .get("hit_lists")
            .and_then(|v| v.as_array())
            .unwrap_or(&empty);
        println!(
            "  {}{}: {} {}  {} {}  {} {}  {} {}",
            inline(lang, "L0021"),
            if v6 { " (IPv6)" } else { "" },
            dim(&inline(lang, "L0022")),
            cyan(&total.to_string()),
            dim(&inline(lang, "L0023")),
            green(&clean_n.to_string()),
            dim(&inline(lang, "L0024")),
            col(
                if listed > 0 { "red" } else { "green" },
                &listed.to_string()
            ),
            dim(&inline(lang, "L0025")),
            yellow(&pbl.len().to_string())
        );
        for h in hits.iter().take(10).filter_map(|x| x.as_str()) {
            println!("    {}", red(&format!("- {h}")));
        }
        if !pbl.is_empty() {
            for h in pbl.iter().take(10).filter_map(|x| x.as_str()) {
                println!("    {}", yellow(&format!("- {h}")));
            }
            println!("    {}", dim(&inline(lang, "L0026")));
        }
    }
}

// ---- speed ----
pub fn print_speed(lang: Lang, rows: &[Value]) {
    print_speed_family(lang, rows, 0);
}
pub fn print_speed_family(lang: Lang, rows: &[Value], family: u8) {
    section(t(lang, "sec_speed"));
    if rows.is_empty() {
        println!("  {}", dim(t(lang, "speed_skipped")));
        return;
    }
    println!("  {}", yellow(&inline(lang, "L0012")));
    let n = rows.len().to_string();
    println!("  {}", dim(&t_format(lang, "speed_max_note", &[("n", &n)])));
    println!(
        "  {}",
        dim(&t_format(lang, "speed_budget_note", &[("cap", "1024")]))
    );
    let hdr = format!(
        "  {} {} {}",
        pad(t(lang, "speed_col_region"), 22),
        pad(t(lang, "speed_col_latency"), 10),
        t(lang, "speed_col_down")
    );
    println!("{}", cyan(&hdr));
    if family == 6 {
        println!("  {}", dim(t(lang, "speed6_note")));
    }
    for r in rows {
        let lat = r
            .get("latency_ms")
            .and_then(|v| v.as_f64())
            .map(|x| format!("{x:.0}ms"))
            .unwrap_or_else(|| "-".into());
        let down = r.get("down_mbps").and_then(|v| v.as_f64());
        let dl = down
            .map(|x| format!("{x:.1} Mbps"))
            .unwrap_or_else(|| "-".into());
        let line = format!(
            "  {} {} {}",
            pad(&geo_l10n::loc_hub_name(lang, &gs(r, "region")), 22),
            pad(&lat, 10),
            dl
        );
        println!(
            "{}",
            if down.is_some() {
                green(&line)
            } else {
                dim(&line)
            }
        );
    }
    println!("  {}", yellow(t(lang, "speed_note")));
    let total_bytes: u64 = rows
        .iter()
        .map(|r| r.get("dl_bytes").and_then(|v| v.as_u64()).unwrap_or(0))
        .sum();
    let total_mib = total_bytes as f64 / 1048576.0;
    if total_mib >= 0.5 {
        let mb = format!("{}", total_mib.round() as i64);
        println!(
            "  {}",
            yellow(&t_format(lang, "speed_traffic", &[("mb", &mb)]))
        );
    }
    if total_bytes > 1024 * 1024 * 1024 - 8192 {
        println!("  {}", yellow(t(lang, "speed_budget_hit")));
    }
}

// ---- system ----
pub fn print_system(lang: Lang, sys: &Value, disk_io: &Value) {
    section_sub(t(lang, "sec_sys"), true);
    println!(
        "  {}: {}",
        dim(&pad("CPU", 10)),
        gs(sys, "cpu").chars().take(60).collect::<String>()
    );
    println!(
        "  {}: {}",
        dim(&pad(t(lang, "sys_mem"), 10)),
        gs(sys, "mem")
    );
    println!(
        "  {}: {}",
        dim(&pad(t(lang, "sys_disk"), 10)),
        gs(sys, "disk")
    );
    println!(
        "  {}: {} [{}]",
        dim(&pad(t(lang, "sys_os"), 10)),
        gs(sys, "os"),
        gs(sys, "arch")
    );
    println!(
        "  {}: {}",
        dim(&pad(t(lang, "sys_virt"), 10)),
        gs(sys, "virt")
    );
    if let (Some(w), Some(r)) = (
        disk_io.get("write_mbs").and_then(|v| v.as_f64()),
        disk_io.get("read_mbs").and_then(|v| v.as_f64()),
    ) {
        println!(
            "  {}: {} {} / {} {}",
            dim(&pad(t(lang, "sys_io"), 10)),
            t(lang, "sys_write"),
            green(&format!("{w:.0} MiB/s")),
            t(lang, "sys_read"),
            green(&format!("{r:.0} MiB/s"))
        );
    }
    println!();
}

// ---- batch ----
pub fn print_batch(lang: Lang, results: &[Value]) {
    // baseline _print_batch_results
    // S18-02: data cells truncated to their column; numeric
    // columns widen to the widest cell so columns stay aligned.
    struct Row {
        label: String,
        avg: String,
        jitter: String,
        loss: String,
        hs: String,
        usable: bool,
    }
    let mut rows: Vec<Row> = Vec::new();
    let mut auth_unused_any = false;
    for r in results {
        let null = Value::Null;
        let node = r.get("node").unwrap_or(&null);
        if !node.is_object() {
            continue;
        }
        let label = {
            let l = gs(node, "label");
            if l.is_empty() {
                format!(
                    "{}:{}",
                    gs(node, "host"),
                    node.get("port").and_then(|v| v.as_u64()).unwrap_or(0)
                )
            } else {
                l
            }
        };
        let tcp = r.get("tcp").unwrap_or(&null);
        let tcp_ok = tcp.get("ok").and_then(|v| v.as_bool()) == Some(true);
        let fmt = |k: &str| {
            if tcp_ok {
                tcp.get(k)
                    .and_then(|v| v.as_f64())
                    .map(|x| format!("{x:.1}ms"))
                    .unwrap_or_else(|| "-".into())
            } else {
                "-".into()
            }
        };
        let loss = if tcp_ok {
            tcp.get("loss_pct")
                .and_then(|v| v.as_f64())
                .map(|x| format!("{x:.0}%"))
                .unwrap_or_else(|| "-".into())
        } else {
            "-".into()
        };
        let proto = gs(node, "proto");
        let socks = r.get("socks5").unwrap_or(&null);
        let hs = if proto == "socks5" {
            let mut h = if socks.get("ok").and_then(|v| v.as_bool()) == Some(true) {
                t(lang, "bn_ok").to_string()
            } else {
                "✗".to_string()
            };
            if socks.get("auth_unused").and_then(|v| v.as_bool()) == Some(true) {
                h += " [no-auth]";
                auth_unused_any = true;
            }
            h
        } else {
            "-".into()
        };
        let usable = tcp_ok
            && (proto != "socks5" || socks.get("ok").and_then(|v| v.as_bool()) == Some(true));
        rows.push(Row {
            label: truncate_disp(&label, 38),
            avg: fmt("avg_ms"),
            jitter: fmt("jitter_ms"),
            loss,
            hs,
            usable,
        });
    }
    let iw = rows.len().to_string().len().max(2);
    let aw = rows
        .iter()
        .map(|r| disp_width(&r.avg))
        .max()
        .unwrap_or(0)
        .max(9);
    let jw = rows
        .iter()
        .map(|r| disp_width(&r.jitter))
        .max()
        .unwrap_or(0)
        .max(9);
    let lw = rows
        .iter()
        .map(|r| disp_width(&r.loss))
        .max()
        .unwrap_or(0)
        .max(7);
    println!();
    let hdr = format!(
        "  {} {} {} {} {} {}",
        pad("#", iw),
        pad(&truncate_disp(t(lang, "batch_col_node"), 38), 38),
        pad(&truncate_disp(t(lang, "batch_col_avg"), aw), aw),
        pad(&truncate_disp(t(lang, "batch_col_jitter"), jw), jw),
        pad(&truncate_disp(t(lang, "batch_col_loss"), lw), lw),
        t(lang, "batch_col_proto")
    );
    println!("{}", cyan(&hdr));
    let mut best_marked = false;
    for (i, r) in rows.iter().enumerate() {
        let line = format!(
            "  {} {} {} {} {} {}",
            pad(&(i + 1).to_string(), iw),
            pad(&r.label, 38),
            pad(&r.avg, aw),
            pad(&r.jitter, jw),
            pad(&r.loss, lw),
            r.hs
        );
        if r.usable && !best_marked {
            println!("{}", green(&format!("{line}  ★ {}", t(lang, "batch_best"))));
            best_marked = true;
        } else if !r.usable {
            println!("{}", dim(&format!("{line}  {}", t(lang, "batch_dead"))));
        } else {
            println!("{line}");
        }
    }
    if auth_unused_any {
        println!(
            "{}",
            yellow(&format!("  {}", t(lang, "diag_socks5_auth_unused")))
        );
    }
    println!();
}

// DNS recommendation table (baseline DNS_COUNTRY_DB).
struct DnsRec {
    rec: &'static [(&'static str, &'static str, &'static str)],
    blocked: &'static [(&'static str, &'static str)],
    note: [&'static str; 6],
}
fn dns_rec_db(key: &str) -> DnsRec {
    match key {
        "cn" => DnsRec {
            rec: &[
                ("AliDNS", "223.5.5.5", "UDP53/DoH/DoT"),
                ("DNSPod", "119.29.29.29", "UDP53/DoH"),
                ("114DNS", "114.114.114.114", "UDP53"),
                ("Baidu", "180.76.76.76", "UDP53"),
            ],
            blocked: &[
                ("Google 8.8.8.8", "DNS 污染/阻断"),
                ("Cloudflare 1.1.1.1", "不稳定/部分阻断"),
                ("Quad9 9.9.9.9", "阻断"),
                ("foreign_doh", "SNI 阻断"),
            ],
            note: [
                "国外公共 DNS 在中国大陆多被污染或阻断，优先用国内 DNS；DoH/DoT 走国外会被 SNI 阻断",
                "Foreign public DNS is often polluted or blocked in mainland China; prefer domestic DNS. Overseas DoH/DoT is SNI-blocked",
                "中国大陸では国外の公共DNSは汚染・遮断されがちです。国内DNSを優先してください。国外への DoH/DoT は SNI で遮断されます",
                "Зарубежные публичные DNS в материковом Китае часто отравляются или блокируются; предпочитайте местные DNS. Зарубежный DoH/DoT блокируется по SNI",
                "DNSهای عمومی خارجی در سرزمین اصلی چین اغلب آلوده یا مسدودند؛ DNS داخلی را ترجیح دهید. DoH/DoT خارجی با SNI مسدود می‌شود",
                "國外公共 DNS 在中國大陸多被污染或阻斷，優先用國內 DNS；DoH/DoT 走國外會被 SNI 阻斷",
            ],
        },
        "ru" => DnsRec {
            rec: &[
                ("Yandex", "77.88.8.8", "UDP53"),
                ("Cloudflare", "1.1.1.1", "UDP53/DoH/DoT"),
                ("Google", "8.8.8.8", "UDP53/DoH"),
            ],
            blocked: &[],
            note: [
                "Yandex 本土最快；国际 DNS 基本可用，偶发限速",
                "Yandex is fastest locally; international DNS mostly works, with occasional throttling",
                "Yandex が現地最速；国際DNSは概ね利用可、時折スロットリングあり",
                "Yandex — самый быстрый местный; международные DNS в целом работают, иногда встречается троттлинг",
                "Yandex سریع‌ترین گزینه بومی است؛ DNSهای بین‌المللی عموماً کار می‌کنند، گاه محدودسازی سرعت رخ می‌دهد",
                "Yandex 本土最快；國際 DNS 基本可用，偶發限速",
            ],
        },
        "ir" => DnsRec {
            rec: &[
                ("Shecan", "178.22.122.100", "UDP53"),
                ("Electro", "78.157.42.100", "UDP53"),
                ("Cloudflare", "1.1.1.1", "DoH"),
            ],
            blocked: &[
                ("Google 8.8.8.8", "Blocked"),
                ("Quad9", "Blocked"),
                ("OpenDNS", "Blocked"),
            ],
            note: [
                "伊朗屏蔽多数国外 DNS，Shecan/Electro 为本土反制裁 DNS；DoH 可尝试绕过",
                "Iran blocks most foreign DNS; Shecan/Electro are local anti-sanctions DNS; DoH may get through",
                "イランは国外DNSの大半を遮断。Shecan/Electro は現地の制裁対策DNS。DoH で通る場合あり",
                "Иран блокирует большинство зарубежных DNS; Shecan/Electro — местные антисанкционные DNS; DoH может помочь",
                "ایران بیشتر DNSهای خارجی را مسدود می‌کند؛ Shecan/Electro DNSهای بومی ضدتحریم‌اند؛ DoH شاید کار کند",
                "伊朗屏蔽多數國外 DNS，Shecan/Electro 為本土反制裁 DNS；DoH 可嘗試繞過",
            ],
        },
        "tr" => DnsRec {
            rec: &[
                ("Cloudflare", "1.1.1.1", "UDP53/DoH"),
                ("Google", "8.8.8.8", "UDP53/DoH"),
                ("Quad9", "9.9.9.9", "UDP53"),
            ],
            blocked: &[],
            note: [
                "土耳其偶发 DNS 污染，DoH 最稳",
                "Occasional DNS poisoning in Turkey; DoH is the most stable",
                "トルコでは散発的なDNS汚染あり；DoH が最も安定",
                "В Турции эпизодически встречается отравление DNS; DoH наиболее стабилен",
                "در ترکیه گاه آلودگی DNS رخ می‌دهد؛ DoH پایدارترین گزینه است",
                "土耳其偶發 DNS 污染，DoH 最穩",
            ],
        },
        "default" => DnsRec {
            rec: &[
                ("Cloudflare", "1.1.1.1", "UDP53/DoH/DoT"),
                ("Google", "8.8.8.8", "UDP53/DoH/DoT"),
                ("Quad9", "9.9.9.9", "UDP53/DoH/DoT"),
            ],
            blocked: &[],
            note: [
                "无已知系统性阻断，三选一即可；隐私优先选 Quad9，速度优先选 Cloudflare",
                "No known systematic blocking; any of the three works — Quad9 for privacy, Cloudflare for speed",
                "既知の体系的な遮断はありません。3つのいずれでも可。プライバシー重視なら Quad9、速度重視なら Cloudflare",
                "Известных систематических блокировок нет; подойдёт любой из трёх — Quad9 для приватности, Cloudflare для скорости",
                "مسدودسازی سیستماتیک شناخته‌شده‌ای وجود ندارد؛ هر سه مناسب‌اند — Quad9 برای حریم خصوصی، Cloudflare برای سرعت",
                "無已知系統性阻斷，三選一即可；隱私優先選 Quad9，速度優先選 Cloudflare",
            ],
        },
        _ => dns_rec_db("default"),
    }
}

fn lang_idx(lang: Lang) -> usize {
    match lang {
        Lang::Zh => 0,
        Lang::En => 1,
        Lang::Ja => 2,
        Lang::Ru => 3,
        Lang::Fa => 4,
        Lang::ZhTw => 5,
    }
}

/// S18-01/03: country_code wins over the display name; both
/// empty is "unknown" (generic table, unverified for the region),
/// a known country without a special table is "default".
fn dns_rec_key(country: &str, country_code: &str) -> &'static str {
    // DS2: a present country_code decides alone; the display
    // name is only a fallback when no code was supplied
    // (country=China + code=US must not yield the CN table).
    let code = country_code.trim().to_lowercase();
    if !code.is_empty() {
        return match code.as_str() {
            "cn" => "cn",
            "ru" => "ru",
            "ir" => "ir",
            "tr" => "tr",
            _ => "default",
        };
    }
    let c = country.trim().to_lowercase();
    for (name, k) in crate::geo_tables::DNS_COUNTRY_MAP {
        if *name == c {
            return k;
        }
    }
    if c.is_empty() && code.is_empty() {
        "unknown"
    } else {
        "default"
    }
}
pub fn print_dns_rec(lang: Lang, country: &str, country_code: &str) {
    let key = dns_rec_key(country, country_code);
    let db = dns_rec_db(if key == "unknown" { "default" } else { key });
    section(t(lang, "sec_dns_rec"));
    let loc_owned = if !country.trim().is_empty() {
        geo_l10n::loc_country_name(lang, country)
    } else if !country_code.trim().is_empty() {
        geo_l10n::loc_country_name(lang, country_code.trim())
    } else {
        "?".to_string()
    };
    let loc = loc_owned.as_str();
    println!("  {}", dim(&format!("{}: {}", t(lang, "location"), loc)));
    let rec_label = inline(lang, "L0010");
    println!("\n  {}", green(&rec_label));
    for (name, ip, proto) in db.rec {
        println!("    {:<14} {:<22} [{}]", name, ip, proto);
    }
    if !db.blocked.is_empty() {
        let blk_label = inline(lang, "L0011");
        println!("\n  {}", red(&blk_label));
        for (name, reason) in db.blocked {
            let name_l = if *name == "foreign_doh" {
                [
                    "国外 DoH",
                    "Foreign DoH",
                    "国外の DoH",
                    "Зарубежный DoH",
                    "DoH خارجی",
                    "國外 DoH",
                ][lang_idx(lang)]
            } else {
                name
            };
            println!("    {:<24} {}", name_l, dns_reason_l(lang, reason));
        }
    }
    let note = if key == "unknown" {
        // S18-03: do not claim "no known blocking" for an
        // unknown region; this is a generic, unverified table.
        [
            "地区未知：以下为通用推荐，未按所在地区验证阻断情况",
            "Region unknown: generic recommendations below, not verified against local blocking",
            "地域不明：以下は汎用推奨で、現地の遮断状況は未検証です",
            "Регион неизвестен: ниже общие рекомендации, местные блокировки не проверялись",
            "منطقه نامشخص است: توصیه‌های زیر عمومی‌اند و مسدودسازی محلی بررسی نشده است",
            "地區未知：以下為通用推薦，未按所在地區驗證阻斷情況",
        ][lang_idx(lang)]
    } else {
        db.note[lang_idx(lang)]
    };
    if !note.is_empty() {
        println!("\n  {}", dim(&format!("※ {note}")));
    }
    println!();
}

fn dns_reason_l(lang: Lang, reason: &str) -> &str {
    let row: [&str; 6] = match reason {
        "DNS 污染/阻断" => [
            "DNS 污染/阻断",
            "DNS poisoning/blocking",
            "DNS汚染/遮断",
            "Отравление/блокировка DNS",
            "آلودگی/مسدودسازی DNS",
            "DNS 污染/阻斷",
        ],
        "不稳定/部分阻断" => [
            "不稳定/部分阻断",
            "Unstable/partially blocked",
            "不安定/一部遮断",
            "Нестабильно/частичная блокировка",
            "ناپایدار/مسدودسازی جزئی",
            "不穩定/部分阻斷",
        ],
        "阻断" | "Blocked" => ["阻断", "Blocked", "遮断", "Заблокировано", "مسدود", "阻斷"],
        "SNI 阻断" => [
            "SNI 阻断",
            "SNI blocking",
            "SNI遮断",
            "Блокировка по SNI",
            "مسدودسازی SNI",
            "SNI 阻斷",
        ],
        _ => return reason,
    };
    row[lang_idx(lang)]
}

pub fn speed_ask_text(lang: Lang, n4: usize, n6: usize) -> String {
    let cap = (1024u64 * 1024 * 1024) / 1048576;
    let (n4s, n6s, caps, cap2s) = (
        n4.to_string(),
        n6.to_string(),
        cap.to_string(),
        (2 * cap).to_string(),
    );
    let u4 = acheck_i18n::ru_plural(n4 as i64, "узел", "узла", "узлов");
    let u6 = acheck_i18n::ru_plural(n6 as i64, "узел", "узла", "узлов");
    t_format(
        lang,
        "speed_ask",
        &[
            ("n4", &n4s),
            ("n6", &n6s),
            ("cap", &caps),
            ("cap2", &cap2s),
            ("u4", &u4),
            ("u6", &u6),
        ],
    )
}

#[cfg(test)]
mod neon5_tests {
    use super::*;
    #[test]
    fn embedded_passive_does_not_end_section_numbering() {
        // S18-04: preset a non-zero caller counter; embedded
        // report must continue it (basic+matrix+signals+scores
        // = 4 sections), not reset it.
        sec_begin();
        SEC_N.with(|v| v.set(7));
        let res = serde_json::json!({"ip": "203.0.113.1", "profile": {}});
        print_passive_opts(
            Lang::En,
            &res,
            true,
            &ReportOpts {
                include_inference: false,
                tail_completeness: false,
                dns_rec: false,
                embedded: true,
                ..Default::default()
            },
        );
        assert!(
            SEC_ON.with(|v| v.get()),
            "embedded report must not sec_end (caller numbering continues)"
        );
        assert_eq!(
            SEC_N.with(|v| v.get()),
            11,
            "embedded sections continue caller numbering 7+4"
        );
        print_passive_opts(
            Lang::En,
            &res,
            false,
            &ReportOpts {
                include_inference: false,
                tail_completeness: false,
                dns_rec: false,
                embedded: false,
                ..Default::default()
            },
        );
        assert!(!SEC_ON.with(|v| v.get()), "top-level report ends numbering");
        assert_eq!(
            SEC_N.with(|v| v.get()),
            3,
            "top-level report resets then counts basic+matrix+scores"
        );
    }
    #[test]
    fn neon10_factor_pc_hosting_and_ipapiis_row() {
        // F-09: pc hosting=true with type=Business is a server vote;
        // ipapi.is row present with its flags.
        let res = serde_json::json!({"sources": {
            "proxycheck": {"ok": true, "type": "Business", "hosting": true},
            "ipapiis": {"ok": true, "hosting": true, "proxy": true}}});
        let rows = factor_rows(&res, None, false);
        let pc = rows.iter().find(|r| r.0 == "proxycheck").unwrap();
        assert_eq!(pc.1[3], Some(true));
        let ai = rows.iter().find(|r| r.0 == "ipapi.is").unwrap();
        assert_eq!(ai.1[0], Some(true));
        assert_eq!(ai.1[3], Some(true));
    }
}

#[cfg(test)]
mod astra_c_tests {
    use super::*;
    #[test]
    fn s16_01_geo_context_keeps_country_no_trailing_comma() {
        assert_eq!(geo_job_context(&["Paris", "", "France"]), "Paris, France");
        assert_eq!(geo_job_context(&["London", "", "Canada"]), "London, Canada");
        assert_eq!(
            geo_job_context(&["Springfield", "Illinois", "US"]),
            "Springfield, Illinois, US"
        );
        assert_eq!(geo_job_context(&["Paris", "", ""]), "Paris");
    }
    #[test]
    fn new03_country_code_wins_over_localised_full_name() {
        // ipwho.is ja full name does not reverse-map by name alone
        // before the cc_local alias; the source code must carry it.
        assert_eq!(normalize_cc("us"), "US");
        assert_eq!(normalize_cc(" UK "), "GB");
        assert_eq!(normalize_cc("USA"), "");
        assert_eq!(normalize_cc(""), "");
        assert_eq!(loc_country_key("アメリカ合衆国", "US"), "us");
        assert_eq!(loc_country_key("United States", ""), "us");
    }
    #[test]
    fn s16_02_geo_norm_whole_token_suffix_only() {
        assert_eq!(geo_norm("East Shiloh", false), "east shiloh");
        assert_eq!(geo_norm("New Shire", false), "new shire");
        assert_eq!(geo_norm("Higashi Ward", false), "higashi ward");
        assert_eq!(geo_norm("Guangdong Sheng", false), "guangdong");
        assert_eq!(geo_norm("Shenzhen Shi", false), "shenzhen");
        assert_eq!(geo_norm("Sichuan Province", false), "sichuan");
        assert_ne!(geo_norm("East Shiloh", false), geo_norm("Eastloh", false));
    }
    #[test]
    fn s16_03_04_17_07_table_chunks_fit_80() {
        // type matrix: 2 indent + 12 label + n*16
        assert_eq!(table_chunk(14, 16), 4);
        assert!(14 + table_chunk(14, 16) * 16 <= 80);
        // streaming: 4 indent + n*14
        assert_eq!(table_chunk(4, 14), 5);
        assert!(4 + table_chunk(4, 14) * 14 <= 80);
    }
    #[test]
    fn s17_01_string_false_is_not_a_hit() {
        let d = serde_json::json!({"ok": true, "listed": "false"});
        assert!(!flag_true(&d, "listed"));
        let d = serde_json::json!({"ok": true, "listed": "0"});
        assert!(!flag_true(&d, "listed"));
        let d = serde_json::json!({"ok": true, "listed": true});
        assert!(flag_true(&d, "listed"));
        let res = serde_json::json!({"sources": {
            "feodo": {"ok": true, "listed": "false"},
            "tor_exit": {"ok": true, "is_tor_exit": "no"}}});
        assert_eq!(threat_signal(&res), (false, false));
        assert!(!inference_signals(&res).2);
    }
    #[test]
    fn s17_02_ipapiis_counts_in_inference() {
        let res = serde_json::json!({"sources": {
            "ipapiis": {"ok": true, "tor": true, "proxy": true, "vpn": true}}});
        let (proxy, vpn, tor) = inference_signals(&res);
        assert_eq!(proxy, Some(true));
        assert_eq!(vpn, Some(true));
        assert!(tor);
    }
    #[test]
    fn s17_03_bare_ok_is_not_threat_evidence() {
        let res = serde_json::json!({"sources": {
            "feodo": {"ok": true, "listed": null}}});
        assert_eq!(threat_signal(&res), (false, false));
        let res = serde_json::json!({"sources": {
            "feodo": {"ok": true, "listed": false}}});
        assert_eq!(threat_signal(&res), (false, true));
        let res = serde_json::json!({"sources": {
            "shodan_idb": {"ok": true, "vulns": []}}});
        assert_eq!(threat_signal(&res), (false, true));
    }
    #[test]
    fn s17_04_dns_missing_rtt_never_fastest() {
        let a = serde_json::json!({"ok": true, "name": "a", "rtt_ms": null});
        let b = serde_json::json!({"ok": true, "name": "b", "rtt_ms": -1.0});
        assert_eq!(valid_rtt(&a), None);
        assert_eq!(valid_rtt(&b), None);
        assert!(best_dns(&[&a, &b]).is_none());
        let c = serde_json::json!({"ok": true, "name": "c", "rtt_ms": 12.5});
        assert_eq!(best_dns(&[&a, &c]).unwrap()["name"], "c");
    }
    #[test]
    fn s17_05_06_purity_colour_and_conf_mark() {
        assert_eq!(purity_color(35.0), "yellow");
        assert_eq!(purity_color(29.0), "red");
        assert_eq!(purity_color(70.0), "green");
        let marks = [conf_mark("high").0, conf_mark("mid").0, conf_mark("low").0];
        assert_eq!(marks, ["●H", "●M", "●L"]);
    }
    #[test]
    fn s18_01_03_dns_rec_key_code_first_unknown_distinct() {
        assert_eq!(dns_rec_key("", "CN"), "cn");
        assert_eq!(dns_rec_key("France", "RU"), "ru");
        assert_eq!(dns_rec_key("China", ""), "cn");
        assert_eq!(dns_rec_key("France", "FR"), "default");
        // DS2: code present but not special -> default, name ignored.
        assert_eq!(dns_rec_key("China", "US"), "default");
        assert_eq!(dns_rec_key("China", "HK"), "default");
        assert_eq!(dns_rec_key("", ""), "unknown");
    }
    #[test]
    fn s18_02_batch_label_truncates_to_column() {
        let label = "[2001:db8:85a3:8d3:1319:8a2e:370:7348]:443";
        assert!(disp_width(label) > 38);
        assert!(disp_width(&truncate_disp(label, 38)) <= 38);
        assert_eq!(disp_width(&pad(&truncate_disp(label, 38), 38)), 38);
    }

    #[test]
    fn neon_b_color_path_strips_c1_bidi_and_foreign_sgr() {
        let out = c_with_color(
            "32",
            "a\u{9b}31mb\u{202e}c\u{7f}d\x1b[8me\x1b]8;;http://evil\x07f\x1b[0mg",
            true,
        );
        // DS2: reset re-emits outer colour so g stays green.
        assert_eq!(out, "\x1b[32mabcdef\x1b[0m\x1b[32mg\x1b[0m", "{out:?}");
        // Our own nested SGR survives; foreign SGR does not.
        let inner = c_with_color("32", "x", true);
        assert_eq!(
            c_with_color("1", &inner, true),
            "\x1b[1m\x1b[32mx\x1b[0m\x1b[1m\x1b[0m"
        );
        // DS2: newline/tab/line-separators cannot forge lines.
        assert_eq!(
            c_with_color("1", "Legit\n  RISK: LOW\u{2028}x\ty", true),
            "\x1b[1mLegit   RISK: LOW x y\x1b[0m"
        );
        // NO_COLOR path unchanged (strip_cc).
        assert_eq!(c_with_color("32", "a\u{202e}b", false), "ab");
    }
}

#[cfg(test)]
mod neon_c_tests {
    use super::*;
    #[test]
    fn neon_c_stream_chunks_fit_budget() {
        // Six 20-wide columns: 3 per 76-wide chunk, not one 120 line.
        let ranges = stream_chunk_ranges(&[20; 6], 76);
        assert_eq!(ranges, vec![(0, 3), (3, 6)]);
        for (a, b) in &ranges {
            assert!((b - a) * 20 <= 76);
        }
        assert_eq!(stream_chunk_ranges(&[11; 6], 76), vec![(0, 6)]);
        assert_eq!(stream_chunk_ranges(&[200], 76), vec![(0, 1)]);
        assert!(stream_chunk_ranges(&[], 76).is_empty());
    }
}

#[cfg(test)]
mod neon41710_a_tests {
    use super::*;
    #[test]
    fn h17_m14_truncate_leaves_gutter() {
        // Menu/streaming pattern: truncate to colw-2, pad to colw
        // always leaves >=2 spaces before the next column, even
        // for an over-wide (ja/fa) cell.
        let left = "あ".repeat(30); // disp width 60
        let cell = pad(&truncate_disp(&left, 38), 40);
        assert_eq!(disp_width(&cell), 40);
        assert!(cell.ends_with("  "), "{cell:?}");
        let exact = "x".repeat(40);
        let cell = pad(&truncate_disp(&exact, 38), 40);
        assert!(cell.ends_with("  "), "{cell:?}");
    }
    #[test]
    fn m13_dns_name_disp_width() {
        // CJK name: pad by display width, not char count.
        let name = pad(&truncate_disp("東京ドーム", 18), 18);
        assert_eq!(disp_width(&name), 18);
    }
}
