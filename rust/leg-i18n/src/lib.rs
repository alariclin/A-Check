//! A-Check v4.15.2 六语言 i18n 资源层 (Phase2 腿B)。
//!
//! 资源 `assets/i18n.json` 由 `tools/extract_i18n.py` 从基线 `acheck.py`
//! AST 提取 (STR/T() 键表、内联 `_L()`、help、SCORING_RULES/explain),
//! 构建期 zstd-19 压缩嵌入, 运行时首次访问解压+解析 (OnceLock)。
//! 语义对齐基线: `T(key)` 缺键回退 en、再缺回退键名本身;
//! 格式化失败回退 en 模板、再失败逐字段保留字面量+`<?>`;
//! `_L` 的 zh-TW 缺省回退 zh (提取时已物化, `zhtw_fallback_zh` 标记)。
//! 协议/技术名称不翻译 (校验见 tools/validate_i18n.py 与 tests)。

use std::sync::OnceLock;

static I18N_ZST: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/i18n.json.zst"));

/// 嵌入的 zstd 压缩字节数。
pub const EMBEDDED_ZST_LEN: usize = I18N_ZST.len();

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
    /// 基线默认语言 zh。
    pub const DEFAULT: Lang = Lang::Zh;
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
        // 上限 4MiB: 当前原文约 0.44MB, 留足增长空间又防异常膨胀。
        let raw = zstd::bulk::decompress(I18N_ZST, 4 << 20).expect("decompress embedded i18n");
        String::from_utf8(raw).expect("embedded i18n is utf-8")
    })
}

/// 解压后的 i18n.json 原文 (与 assets/i18n.json 逐字节一致)。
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
/// 以 args 同名值替换 (spec/conv 不再二次格式化, 基线 STR/help 模板均无
/// 非空 spec), `{{`/`}}` 还原字面量, 缺字段替换为 `<?>` (基线 _T_BAD_FIELD)。
/// 多余 args 忽略 (如 speed_ask 的 u4/u6 只在 ru 模板出现)。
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
                    let name = inner.split([':', '!']).next().unwrap_or("");
                    match args.iter().find(|(k, _)| *k == name) {
                        Some((_, v)) => out.push_str(v),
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

/// Python `%` 格式化子集: `%s`/`%r`/其他转换按序以预格式化字符串替换,
/// `%%` 还原 `%`。数值格式 (如 `%.1f`) 由调用方先用 format! 预格式化,
/// 本函数只做位置替换 (基线 _L 模板只有 %s/%r)。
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
                    out.push_str(v);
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
