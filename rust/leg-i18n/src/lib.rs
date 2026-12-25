//! A-Check v4.17.11 六语言 i18n 资源层 (腿B)。
//!
//! 资源 `assets/i18n.json` 由 `tools/extract_i18n.py` 从基线 `acheck.py`
//! AST 提取 (STR/T() 键表、内联 `_L()`、help、SCORING_RULES/explain),
//! 构建期 gzip-9 压缩嵌入, 运行时首次访问解压+解析 (OnceLock)。
//! 语义对齐基线: `T(key)` 缺键回退 en、再缺回退键名本身;
//! 格式化失败回退 en 模板、再失败逐字段保留字面量+`<?>`;
//! `_L` 的 zh-TW 缺省回退 zh (提取时已物化, `zhtw_fallback_zh` 标记)。
//! 协议/技术名称不翻译 (校验见 tools/validate_i18n.py 与 tests)。

use std::sync::OnceLock;

static I18N_GZ: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/i18n.json.gz"));

/// 嵌入的 gzip 压缩字节数。
pub const EMBEDDED_GZ_LEN: usize = I18N_GZ.len();

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Lang {
    Zh,
    ZhTw,
    En,
    Ja,
    Ru,
    Fa,
}

impl Lang {
    pub const ALL: [Lang; 6] = [Lang::Zh, Lang::ZhTw, Lang::En, Lang::Ja, Lang::Ru, Lang::Fa];
    /// 基线 T() 回退语言 en。
    pub const FALLBACK: Lang = Lang::En;

    pub fn code(self) -> &'static str {
        match self {
            Lang::Zh => "zh",
            Lang::ZhTw => "zh-TW",
            Lang::En => "en",
            Lang::Ja => "ja",
            Lang::Ru => "ru",
            Lang::Fa => "fa",
        }
    }

    pub fn from_code(code: &str) -> Option<Lang> {
        Lang::ALL.into_iter().find(|l| l.code() == code)
    }

    /// CLI 语言旗 (--zh/--zh-tw/--en/--ja/--ru/--fa), 多旗最后一个生效由调用方处理。
    pub fn from_flag(flag: &str) -> Option<Lang> {
        match flag {
            "--zh" => Some(Lang::Zh),
            "--zh-tw" => Some(Lang::ZhTw),
            "--en" => Some(Lang::En),
            "--ja" => Some(Lang::Ja),
            "--ru" => Some(Lang::Ru),
            "--fa" => Some(Lang::Fa),
            _ => None,
        }
    }
}

fn resource_text() -> &'static str {
    static TEXT: OnceLock<String> = OnceLock::new();
    TEXT.get_or_init(|| {
        // 上限 4MiB: 当前原文约 0.22MB, 留足增长空间又防异常膨胀。
        use std::io::Read as _;
        let mut raw = Vec::new();
        flate2::read::GzDecoder::new(I18N_GZ)
            .take(4 << 20)
            .read_to_end(&mut raw)
            .expect("decompress embedded i18n");
        String::from_utf8(raw).expect("embedded i18n is utf-8")
    })
}

/// 解压后的嵌入 i18n 文本 (运行时子集: str_keys/strings/
/// inline/help/explain; 提取元数据不嵌入, 见 build.rs)。
pub fn resource_json_text() -> &'static str {
    resource_text()
}

pub fn resource() -> &'static serde_json::Value {
    static VALUE: OnceLock<serde_json::Value> = OnceLock::new();
    VALUE
        .get_or_init(|| serde_json::from_str(resource_text()).expect("embedded i18n is valid json"))
}

fn get_str<'a>(value: &'a serde_json::Value, path: &[&str]) -> Option<&'a str> {
    let mut cur = value;
    for p in path {
        cur = cur.get(p)?;
    }
    cur.as_str()
}

/// STR 键序 (基线 zh 表插入序)。
pub fn str_keys() -> Vec<&'static str> {
    resource()["str_keys"]
        .as_array()
        .map(|a| a.iter().filter_map(|v| v.as_str()).collect())
        .unwrap_or_default()
}

/// 基线 `T(key)` 无参语义: 本语 -> en -> 键名本身。
pub fn t(lang: Lang, key: &str) -> &str {
    get_str(resource(), &["strings", lang.code(), key])
        .or_else(|| get_str(resource(), &["strings", Lang::FALLBACK.code(), key]))
        .unwrap_or(key)
}

/// 模板 `{field}` 占位符名集合 (排序去重; `{{`/`}}` 为字面量转义)。
pub fn fields_of(template: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let bytes = template.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'{' if bytes.get(i + 1) == Some(&b'{') => i += 2,
            b'}' if bytes.get(i + 1) == Some(&b'}') => i += 2,
            b'{' => {
                if let Some(end) = template[i..].find('}') {
                    let inner = &template[i + 1..i + end];
                    let name = inner.split([':', '!']).next().unwrap_or("");
                    if !name.is_empty() && !out.iter().any(|x| x == name) {
                        out.push(name.to_string());
                    }
                    i += end + 1;
                } else {
                    break;
                }
            }
            _ => i += 1,
        }
    }
    out.sort();
    out
}

/// 模板 %-转换序列 (如 ["s", ".1f"] 的转换字母 ["s", "f"]; `%%` 记 "%")。
pub fn pct_conversions_of(template: &str) -> Vec<String> {
    let bytes = template.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let mut j = i + 1;
            while j < bytes.len()
                && (matches!(bytes[j], b'#' | b'0' | b'-' | b' ' | b'+' | b'.')
                    || bytes[j].is_ascii_digit())
            {
                j += 1;
            }
            if j < bytes.len() && (bytes[j].is_ascii_alphabetic() || bytes[j] == b'%') {
                out.push((bytes[j] as char).to_string());
                i = j + 1;
                continue;
            }
        }
        i += 1;
    }
    out
}

/// Python `str.format(**kwargs)` 子集: `{name}`/`{name:spec}`/`{name!conv}`
/// 以 args 同名值替换。spec 支持常用子集: 对齐 `<`/`>`/`^`、宽度、
/// 零填充 (`03d`/`05`)、精度 (`.2f` 数值、`.3s` 截断)、符号 `+`/` `;
/// conv `r` 加单引号。基线 STR/help 模板均无非空 spec, 此为 API 健壮性。
/// `{{`/`}}` 还原字面量, 缺字段替换为 `<?>` (基线 _T_BAD_FIELD)。
/// 多余 args 忽略 (如 speed_ask 的 u4/u6 只在 ru 模板出现)。
fn apply_format_spec(value: &str, spec: &str) -> String {
    if spec.is_empty() {
        return value.to_string();
    }
    let bytes = spec.as_bytes();
    let mut i = 0usize;
    // [[fill]align][sign][0][width][.precision][type]
    let mut fill = ' ';
    let mut align: Option<char> = None;
    let second = spec.char_indices().nth(1);
    if let Some((off, ac)) = second.filter(|(_, c)| matches!(c, '<' | '>' | '^' | '=')) {
        fill = spec.chars().next().unwrap_or(' ');
        align = Some(ac);
        i = off + 1;
    } else if !bytes.is_empty() && matches!(bytes[0], b'<' | b'>' | b'^' | b'=') {
        align = Some(bytes[0] as char);
        i = 1;
    }
    let mut sign = "";
    if i < bytes.len() && matches!(bytes[i], b'+' | b' ' | b'-') {
        if bytes[i] != b'-' {
            sign = if bytes[i] == b'+' { "+" } else { " " };
        }
        i += 1;
    }
    let mut zero_pad = false;
    if i < bytes.len() && bytes[i] == b'0' {
        zero_pad = true;
        i += 1;
    }
    let wstart = i;
    while i < bytes.len() && bytes[i].is_ascii_digit() {
        i += 1;
    }
    let width: usize = spec[wstart..i].parse::<usize>().unwrap_or(0).min(1000); // H2 cap
    let mut precision: Option<usize> = None;
    if i < bytes.len() && bytes[i] == b'.' {
        i += 1;
        let pstart = i;
        while i < bytes.len() && bytes[i].is_ascii_digit() {
            i += 1;
        }
        precision = Some(spec[pstart..i].parse::<usize>().unwrap_or(0).min(1000));
        // H2 cap; bare '.' = 0
    }
    let explicit_ty = i < bytes.len();
    let ty = if explicit_ty {
        spec[i..].chars().next().unwrap_or('s')
    } else {
        's'
    };
    let mut out = value.to_string();
    let numeric =
        matches!(
            ty,
            'd' | 'f' | 'F' | 'e' | 'E' | 'g' | 'G' | '%' | 'x' | 'X' | 'o' | 'b'
        ) || (!explicit_ty && value.parse::<f64>().is_ok() && (precision.is_some() || zero_pad));
    if let Ok(n) = value.parse::<f64>() {
        if matches!(ty, 'f' | 'F' | '%') {
            // M28: NaN/inf spelled Python-style (nan/inf, NAN/INF
            // for F), not Rust's NaN.
            let p = precision.unwrap_or(6);
            out = py_fixed_format(if ty == '%' { n * 100.0 } else { n }, p, ty == 'F');
            if ty == '%' {
                out.push('%');
            }
        } else if matches!(ty, 'd' | 'x' | 'X' | 'o' | 'b') {
            let v = value.trim().parse::<i64>().unwrap_or(n as i64);
            // M28: Python sign-magnitude for negatives ("-ff"),
            // not Rust i64 two's-complement hex/oct/bin.
            out = match ty {
                'x' if v < 0 => format!("-{:x}", v.unsigned_abs()),
                'X' if v < 0 => format!("-{:X}", v.unsigned_abs()),
                'o' if v < 0 => format!("-{:o}", v.unsigned_abs()),
                'b' if v < 0 => format!("-{:b}", v.unsigned_abs()),
                'x' => format!("{v:x}"),
                'X' => format!("{v:X}"),
                'o' => format!("{v:o}"),
                'b' => format!("{v:b}"),
                _ => format!("{v}"),
            };
            if let Some(p) = precision {
                let neg = out.starts_with('-');
                let digits = out.trim_start_matches('-');
                if digits.len() < p {
                    out = format!(
                        "{}{}{}",
                        if neg { "-" } else { "" },
                        "0".repeat(p - digits.len()),
                        digits
                    );
                }
            }
        } else if matches!(ty, 'e' | 'E') {
            // M28: Python exponent form 1.234568e+04 (Rust
            // LowerExp drops the sign/padding: 1.234568e4).
            out = py_exp_format(n, precision.unwrap_or(6), ty == 'E');
        } else if matches!(ty, 'g' | 'G') {
            // M28: precision is significant digits; the old
            // format!("{}", n) ignored it entirely.
            out = py_g_format(n, precision, ty == 'G');
        } else if ty == 's' && !explicit_ty && precision.is_some() {
            // M28: {n:.2} on a number is Python general format
            // (3.14159 -> "3.1"), not string truncation ("3.").
            out = py_general_format(n, precision.unwrap_or(6));
        } else if ty == 's' {
            if let Some(p) = precision {
                out = out.chars().take(p).collect();
            }
        }
    } else if ty == 's' {
        if let Some(p) = precision {
            out = out.chars().take(p).collect();
        }
    }
    if numeric && !sign.is_empty() && !out.starts_with('-') {
        out = format!("{sign}{out}");
    }
    if out.chars().count() >= width {
        return out;
    }
    let padn = width - out.chars().count();
    if zero_pad && align.is_none() && numeric {
        // zero pad after sign
        let (head, tail) = if let Some(rest) = out.strip_prefix('-') {
            ("-", rest)
        } else if let Some(rest) = out.strip_prefix('+') {
            ("+", rest)
        } else if let Some(rest) = out.strip_prefix(' ') {
            (" ", rest)
        } else {
            ("", out.as_str())
        };
        return format!("{head}{}{tail}", "0".repeat(padn));
    }
    match align.unwrap_or(if numeric { '>' } else { '<' }) {
        '=' => {
            let (head, tail) = if let Some(r) = out.strip_prefix('-') {
                ("-", r)
            } else if let Some(r) = out.strip_prefix('+') {
                ("+", r)
            } else if let Some(r) = out.strip_prefix(' ') {
                (" ", r)
            } else {
                ("", out.as_str())
            };
            format!("{head}{}{tail}", fill.to_string().repeat(padn))
        }
        '>' => format!("{}{}", fill.to_string().repeat(padn), out),
        '^' => {
            let left = padn / 2;
            format!(
                "{}{}{}",
                fill.to_string().repeat(left),
                out,
                fill.to_string().repeat(padn - left)
            )
        }
        _ => format!("{}{}", out, fill.to_string().repeat(padn)),
    }
}
pub fn format_fields(template: &str, args: &[(&str, &str)]) -> String {
    let mut out = String::with_capacity(template.len());
    let bytes = template.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'{' if bytes.get(i + 1) == Some(&b'{') => {
                out.push('{');
                i += 2;
            }
            b'}' if bytes.get(i + 1) == Some(&b'}') => {
                out.push('}');
                i += 2;
            }
            b'{' => match template[i..].find('}') {
                Some(end) => {
                    let inner = &template[i + 1..i + end];
                    let (name_conv, spec) = match inner.split_once(':') {
                        Some((a, b)) => (a, b),
                        None => (inner, ""),
                    };
                    let (name, conv) = match name_conv.split_once('!') {
                        Some((a, b)) => (a, b),
                        None => (name_conv, ""),
                    };
                    match args.iter().find(|(k, _)| *k == name) {
                        Some((_, v)) => {
                            let v = if conv == "r" {
                                format!("'{v}'")
                            } else {
                                v.to_string()
                            };
                            out.push_str(&apply_format_spec(&v, spec));
                        }
                        None => out.push_str("<?>"),
                    }
                    i += end + 1;
                }
                None => {
                    out.push_str("<?>");
                    break;
                }
            },
            _ => {
                // 按 char 推进, 避免切碎多字节字符
                let ch_len = template[i..].chars().next().map_or(1, |c| c.len_utf8());
                out.push_str(&template[i..i + ch_len]);
                i += ch_len;
            }
        }
    }
    out
}

/// 基线 `T(key, **kwargs)` 语义: 本语模板字段齐全则用本语; 否则 en 模板
/// 字段齐全则用 en; 否则本语逐字段部分格式化 (缺字段 `<?>`)。
pub fn t_format(lang: Lang, key: &str, args: &[(&str, &str)]) -> String {
    let local = t(lang, key);
    if args.is_empty() {
        return local.to_string();
    }
    let have = |tmpl: &str| {
        fields_of(tmpl)
            .iter()
            .all(|f| args.iter().any(|(k, _)| k == f))
    };
    if have(local) {
        return format_fields(local, args);
    }
    let en = t(Lang::FALLBACK, key);
    if en != local && have(en) {
        return format_fields(en, args);
    }
    format_fields(local, args)
}

/// Python `%` 格式化子集: `%s`/`%r`/`%d`/`%f` 等按序替换, `%%` 还原 `%`。
/// 支持 flags (`-`/`0`/`+`/空格)、宽度与精度 (`%5s`/`%-5s`/`%05d`/`%.1f`);
/// 参数为预格式化字符串, 数值转换失败时保留原值。基线 _L 模板只有 %s/%r,
/// 宽度/精度为 API 健壮性 (既有 %.1f 调用方预格式化口径不变)。
fn apply_pct_spec(value: &str, spec: &str, conv: char) -> String {
    // spec: flags width [.precision]
    let bytes = spec.as_bytes();
    let mut i = 0usize;
    let (mut left, mut zero, mut plus, mut space) = (false, false, false, false);
    while i < bytes.len() && matches!(bytes[i], b'-' | b'0' | b'+' | b' ' | b'#') {
        match bytes[i] {
            b'-' => left = true,
            b'0' => zero = true,
            b'+' => plus = true,
            b' ' => space = true,
            _ => {}
        }
        i += 1;
    }
    let wstart = i;
    while i < bytes.len() && bytes[i].is_ascii_digit() {
        i += 1;
    }
    let width: usize = spec[wstart..i].parse::<usize>().unwrap_or(0).min(1000); // H2 cap
    let mut precision: Option<usize> = None;
    if i < bytes.len() && bytes[i] == b'.' {
        i += 1;
        let pstart = i;
        while i < bytes.len() && bytes[i].is_ascii_digit() {
            i += 1;
        }
        precision = Some(spec[pstart..i].parse::<usize>().unwrap_or(0).min(1000));
        // H2 cap; bare '.' = 0
    }
    let mut out = match conv {
        // Baseline callers pass an already-repr'd string for %r.
        'r' => value.to_string(),
        'd' | 'i' | 'u' | 'x' | 'X' | 'o' => match value.parse::<f64>() {
            Ok(n) => {
                let v = value.trim().parse::<i64>().unwrap_or(n as i64);
                // Python sign-magnitude for %x/%o negatives
                // ("-ff"), not Rust's two's-complement i64 fmt.
                let mut s = match conv {
                    'x' if v < 0 => format!("-{:x}", v.unsigned_abs()),
                    'X' if v < 0 => format!("-{:X}", v.unsigned_abs()),
                    'o' if v < 0 => format!("-{:o}", v.unsigned_abs()),
                    'x' => format!("{v:x}"),
                    'X' => format!("{v:X}"),
                    'o' => format!("{v:o}"),
                    _ => format!("{v}"),
                };
                if let Some(p) = precision {
                    let neg = s.starts_with('-');
                    let digits = s.trim_start_matches('-');
                    if digits.len() < p {
                        s = format!(
                            "{}{}{}",
                            if neg { "-" } else { "" },
                            "0".repeat(p - digits.len()),
                            digits
                        );
                    }
                    zero = false; // Python: precision disables 0 flag for ints
                }
                s
            }
            Err(_) => value.to_string(),
        },
        'f' | 'F' | 'e' | 'E' | 'g' | 'G' => match value.parse::<f64>() {
            Ok(n) => match conv {
                'e' | 'E' => py_exp_format(n, precision.unwrap_or(6), conv == 'E'),
                'g' | 'G' => py_g_format(n, precision, conv == 'G'),
                _ => py_fixed_format(n, precision.unwrap_or(6), conv == 'F'),
            },
            Err(_) => value.to_string(),
        },
        _ => {
            let mut s = value.to_string();
            if let Some(p) = precision {
                s = s.chars().take(p).collect();
            }
            s
        }
    };
    let numeric = matches!(
        conv,
        'd' | 'i' | 'u' | 'x' | 'X' | 'o' | 'f' | 'F' | 'e' | 'E' | 'g' | 'G'
    );
    if numeric && !out.starts_with('-') {
        if plus {
            out = format!("+{out}");
        } else if space {
            out = format!(" {out}");
        }
    }
    if out.chars().count() >= width {
        return out;
    }
    let padn = width - out.chars().count();
    if left {
        format!("{}{}", out, " ".repeat(padn))
    } else if zero && numeric {
        let (head, tail) = if let Some(rest) = out.strip_prefix('-') {
            ("-", rest)
        } else if let Some(rest) = out.strip_prefix('+') {
            ("+", rest)
        } else if let Some(rest) = out.strip_prefix(' ') {
            (" ", rest)
        } else {
            ("", out.as_str())
        };
        format!("{head}{}{tail}", "0".repeat(padn))
    } else {
        format!("{}{}", " ".repeat(padn), out)
    }
}

/// Python fixed-point spelling: nan/inf lowercase (NAN/INF for
/// the uppercase conversions), -0.0 keeps its sign.
fn py_fixed_format(n: f64, precision: usize, upper: bool) -> String {
    if n.is_nan() {
        return if upper { "NAN".into() } else { "nan".into() };
    }
    if n.is_infinite() {
        return match (n > 0.0, upper) {
            (true, true) => "INF".into(),
            (true, false) => "inf".into(),
            (false, true) => "-INF".into(),
            (false, false) => "-inf".into(),
        };
    }
    format!("{:.*}", precision, n)
}

/// Python %e: signed at-least-two-digit exponent ("1.23e+04"),
/// where Rust LowerExp prints "1.23e4".
fn py_exp_format(n: f64, precision: usize, upper: bool) -> String {
    if !n.is_finite() {
        return py_fixed_format(n, 0, upper);
    }
    let s = format!("{:.*e}", precision, n);
    let (mant, exp) = s.split_once('e').unwrap_or((s.as_str(), "0"));
    let exp: i32 = exp.parse().unwrap_or(0);
    let e = if upper { 'E' } else { 'e' };
    format!("{mant}{e}{exp:+03}")
}

/// Python %g: precision = significant digits (default 6, 0 -> 1);
/// scientific when exponent < -4 or >= precision, trailing
/// zeros stripped in both forms. The exponent is taken AFTER
/// rounding to precision (M28 carry: 999999.9 at .6g rounds to
/// 1e+06, not "1000000"; 9.999e-5 at .2g rounds to 0.0001, not
/// 1e-04), and -0.0 keeps its sign ("-0").
fn py_g_format(n: f64, precision: Option<usize>, upper: bool) -> String {
    if !n.is_finite() {
        return py_fixed_format(n, 0, upper);
    }
    if n == 0.0 {
        return if n.is_sign_negative() {
            "-0".into()
        } else {
            "0".into()
        };
    }
    let p = precision.unwrap_or(6).max(1);
    let strip = |s: String| -> String {
        if s.contains('.') {
            s.trim_end_matches('0').trim_end_matches('.').to_string()
        } else {
            s
        }
    };
    let sci = py_exp_format(n, p - 1, upper);
    let exp: i32 = sci
        .rsplit(['e', 'E'])
        .next()
        .and_then(|e| e.parse().ok())
        .unwrap_or(0);
    if exp < -4 || exp >= p as i32 {
        let (mant, e) = sci.split_once(['e', 'E']).unwrap();
        let e_char = if upper { 'E' } else { 'e' };
        format!("{}{e_char}{e}", strip(mant.to_string()))
    } else {
        let decimals = (p as i32 - 1 - exp).max(0) as usize;
        strip(format!("{:.*}", decimals, n))
    }
}

/// Python format(n, ".Pg")-adjacent empty-type form {n:.P}:
/// like %g but fixed-point keeps one digit past the point
/// (1.0 at .2 -> "1.0", -0.0 -> "-0.0") and the scientific
/// threshold is exponent >= P-1 (10.0 at .2 -> "1e+01").
fn py_general_format(n: f64, precision: usize) -> String {
    if !n.is_finite() {
        return py_fixed_format(n, 0, false);
    }
    if n == 0.0 {
        return if n.is_sign_negative() {
            "-0.0".into()
        } else {
            "0.0".into()
        };
    }
    let p = precision.max(1);
    let sci = py_exp_format(n, p - 1, false);
    let exp: i32 = sci
        .rsplit('e')
        .next()
        .and_then(|e| e.parse().ok())
        .unwrap_or(0);
    if exp < -4 || exp >= p as i32 - 1 {
        let (mant, e) = sci.split_once('e').unwrap();
        let mant = if mant.contains('.') {
            mant.trim_end_matches('0').trim_end_matches('.')
        } else {
            mant
        };
        format!("{mant}e{e}")
    } else {
        let decimals = (p as i32 - 1 - exp).max(0) as usize;
        let s = format!("{:.*}", decimals, n);
        if s.contains('.') {
            let t = s.trim_end_matches('0');
            if t.ends_with('.') {
                format!("{t}0")
            } else {
                t.to_string()
            }
        } else {
            format!("{s}.0")
        }
    }
}

pub fn pct_format(template: &str, args: &[&str]) -> String {
    let mut out = String::with_capacity(template.len());
    let bytes = template.as_bytes();
    let mut i = 0;
    let mut argi = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let mut j = i + 1;
            while j < bytes.len()
                && (matches!(bytes[j], b'#' | b'0' | b'-' | b' ' | b'+' | b'.')
                    || bytes[j].is_ascii_digit())
            {
                j += 1;
            }
            if j < bytes.len() && (bytes[j].is_ascii_alphabetic() || bytes[j] == b'%') {
                if bytes[j] == b'%' {
                    out.push('%');
                } else if let Some(v) = args.get(argi) {
                    out.push_str(&apply_pct_spec(v, &template[i + 1..j], bytes[j] as char));
                    argi += 1;
                } else {
                    out.push_str("<?>");
                }
                i = j + 1;
                continue;
            }
        }
        let ch_len = template[i..].chars().next().map_or(1, |c| c.len_utf8());
        out.push_str(&template[i..i + ch_len]);
        i += ch_len;
    }
    out
}

/// 内联 `_L` 条目 (按提取 id, 如 "L0001")。
pub fn inline_entry(id: &str) -> Option<&'static serde_json::Value> {
    resource()["inline"]
        .as_array()?
        .iter()
        .find(|e| e["id"].as_str() == Some(id))
}

/// 内联 `_L` 模板; conditional 条目返回 None (用 inline_conditional)。
pub fn inline_template(lang: Lang, id: &str) -> Option<&'static str> {
    inline_entry(id)?["templates"][lang.code()].as_str()
}

/// conditional 内联条目 (基线唯一一处 IfExp _L): (条件表达式源码, then, else)。
pub fn inline_conditional(
    lang: Lang,
    id: &str,
) -> Option<(&'static str, &'static str, &'static str)> {
    let e = inline_entry(id)?;
    let t = &e["templates"][lang.code()];
    Some((
        e["condition"].as_str()?,
        t["then"].as_str()?,
        t["else"].as_str()?,
    ))
}

/// help 模板 (含 {title}/{version} 占位符)。
pub fn help_template(lang: Lang) -> &'static str {
    get_str(resource(), &["help", lang.code()]).unwrap_or("")
}

/// 渲染 help: {title}=T('title'), {version}=传入版本。
/// 基线 print() 另加一个尾换行, 调用方 println! 即可复现。
pub fn help(lang: Lang, version: &str) -> String {
    format_fields(
        help_template(lang),
        &[("title", t(lang, "title")), ("version", version)],
    )
}

/// explain (SCORING_RULES) 原文; 基线 print() 另加尾换行。
pub fn explain(lang: Lang) -> &'static str {
    get_str(resource(), &["explain", lang.code()])
        .or_else(|| get_str(resource(), &["explain", Lang::FALLBACK.code()]))
        .unwrap_or("")
}

/// 基线 `_ru_plural` 整数路径: 按绝对值选俄语数量词形。
pub fn ru_plural(n: i64, one: &str, few: &str, many: &str) -> String {
    let i = n.unsigned_abs();
    if i % 10 == 1 && i % 100 != 11 {
        one.to_string()
    } else if (2..=4).contains(&(i % 10)) && !(12..=14).contains(&(i % 100)) {
        few.to_string()
    } else {
        many.to_string()
    }
}

/// 基线 `_ru_plural` 浮点路径: 非有限→many; 非整数→few; 整数值按绝对值
/// 末位规则 (与整数路径同)。整数入参的精确末位由 ru_plural(i64) 承担
/// (基线 isinstance(int) 分支不用 float 舍入末位)。
pub fn ru_plural_f64(n: f64, one: &str, few: &str, many: &str) -> String {
    if !n.is_finite() {
        return many.to_string();
    }
    let v = n.abs();
    if v.fract() != 0.0 {
        return few.to_string();
    }
    // v 为整数值; 超出 u64 时末位不可靠, 基线 int(v) 精确——此处用
    // f64 整数的十进制末两位 (v<2^53 精确, 更大时末位恒 0 类 many/few
    // 边界由 %100 决定, 与基线在可达输入域一致)。
    let i = v as u128;
    if i % 10 == 1 && i % 100 != 11 {
        one.to_string()
    } else if (2..=4).contains(&(i % 10)) && !(12..=14).contains(&(i % 100)) {
        few.to_string()
    } else {
        many.to_string()
    }
}
#[cfg(test)]
mod ru_plural_tests {
    use super::{ru_plural, ru_plural_f64};
    #[test]
    fn float_path() {
        assert_eq!(ru_plural_f64(1.0, "год", "года", "лет"), "год");
        assert_eq!(ru_plural_f64(-21.0, "год", "года", "лет"), "год");
        assert_eq!(ru_plural_f64(11.0, "год", "года", "лет"), "лет");
        assert_eq!(ru_plural_f64(3.0, "год", "года", "лет"), "года");
        assert_eq!(ru_plural_f64(13.0, "год", "года", "лет"), "лет");
        assert_eq!(ru_plural_f64(1.5, "год", "года", "лет"), "года");
        assert_eq!(ru_plural_f64(-0.5, "год", "года", "лет"), "года");
        assert_eq!(ru_plural_f64(f64::NAN, "год", "года", "лет"), "лет");
        assert_eq!(ru_plural_f64(f64::INFINITY, "год", "года", "лет"), "лет");
        assert_eq!(ru_plural_f64(0.0, "год", "года", "лет"), "лет");
        assert_eq!(ru_plural(101, "год", "года", "лет"), "год");
    }
}
