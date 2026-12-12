//! Split from main.rs (Neon review: 9 modules).
use super::*;

#[derive(Default, Clone)]
pub(crate) struct Args {
    pub(crate) help: bool,
    pub(crate) active: bool,
    pub(crate) ipv4_only: bool,
    pub(crate) ipv6_only: bool,
    pub(crate) json: bool,
    pub(crate) explain: bool,
    pub(crate) shortcut: Option<String>,
    pub(crate) system: bool,
    pub(crate) accept_ac_risk: bool,
    pub(crate) names: Option<String>,
    pub(crate) old_name: Option<String>,
    pub(crate) new_name: Option<String>,
    pub(crate) proxy: Option<String>,
    pub(crate) proxy_user: Option<String>,
    pub(crate) proxy_pass: Option<String>,
    pub(crate) speed: bool,
    pub(crate) no_speed: bool,
    pub(crate) with_speed: bool,
    pub(crate) no_geo_update: bool,
    pub(crate) geo_update: bool,
    pub(crate) batch: Option<String>,
    pub(crate) lang: Option<Lang>,
    pub(crate) ip: Option<String>,
}

pub(crate) fn lang_preparse(argv: &[String]) -> Lang {
    let mut lang = Lang::Zh;
    let mut i = 0;
    while i < argv.len() {
        let a = &argv[i];
        if a == "--" {
            break;
        }
        if let Some(l) = Lang::from_flag(a) {
            lang = l;
        }
        i += 1;
    }
    lang
}

pub(crate) fn parse_args(argv: &[String]) -> Result<Args, String> {
    let mut a = Args::default();
    let mut positional: Vec<String> = Vec::new();
    let mut i = 0;
    let mut only_pos = false;
    while i < argv.len() {
        let arg = argv[i].clone();
        i += 1;
        if only_pos {
            positional.push(arg);
            continue;
        }
        if arg == "--" {
            only_pos = true;
            continue;
        }
        let (flag, inline_val) = match arg.split_once('=') {
            Some((f, v)) if f.starts_with("--") => (f.to_string(), Some(v.to_string())),
            _ => (arg.clone(), None),
        };
        let take_value = |name: &str, i: &mut usize| -> Result<String, String> {
            if let Some(v) = &inline_val {
                return Ok(v.clone());
            }
            if *i >= argv.len()
                || (argv[*i].starts_with('-') && argv[*i] != "-" && !is_negative_number(&argv[*i]))
            {
                // argparse: value starting with - is treated as missing unless negative number-like
                if *i < argv.len() && is_negative_number(&argv[*i]) {
                    let v = argv[*i].clone();
                    *i += 1;
                    return Ok(v);
                }
                return Err(format!("argument {name}: expected one argument"));
            }
            let v = argv[*i].clone();
            *i += 1;
            Ok(v)
        };
        match flag.as_str() {
            "-h" | "--help" => {
                no_inline(&flag, &inline_val)?;
                a.help = true;
            }
            "--active" => {
                no_inline(&flag, &inline_val)?;
                a.active = true;
            }
            "--ipv4-only" => {
                no_inline(&flag, &inline_val)?;
                a.ipv4_only = true;
            }
            "--ipv6-only" => {
                no_inline(&flag, &inline_val)?;
                a.ipv6_only = true;
            }
            "--json" => {
                no_inline(&flag, &inline_val)?;
                a.json = true;
            }
            "--explain" => {
                no_inline(&flag, &inline_val)?;
                a.explain = true;
            }
            "--system" => {
                no_inline(&flag, &inline_val)?;
                a.system = true;
            }
            "--accept-ac-risk" => {
                no_inline(&flag, &inline_val)?;
                a.accept_ac_risk = true;
            }
            "--speed" => {
                no_inline(&flag, &inline_val)?;
                a.speed = true;
            }
            "--no-speed" => {
                no_inline(&flag, &inline_val)?;
                a.no_speed = true;
            }
            "--with-speed" => {
                no_inline(&flag, &inline_val)?;
                a.with_speed = true;
            }
            "--no-geo-update" => {
                no_inline(&flag, &inline_val)?;
                a.no_geo_update = true;
            }
            "--geo-update" => {
                no_inline(&flag, &inline_val)?;
                a.geo_update = true;
            }
            "--shortcut" => {
                // nargs="?" const="status": consume next only if it is a choice-like
                // token (argparse consumes next non-option as value then validates).
                let v = if let Some(v) = inline_val {
                    v
                } else if i < argv.len() && !argv[i].starts_with('-') {
                    let v = argv[i].clone();
                    i += 1;
                    v
                } else {
                    "status".to_string()
                };
                if !["install", "status", "change", "remove"].contains(&v.as_str()) {
                    return Err(format!(
                        "argument --shortcut: invalid choice: '{v}' (choose from 'install', 'status', 'change', 'remove')"));
                }
                a.shortcut = Some(v);
            }
            "--names" => a.names = Some(take_value("--names", &mut i)?),
            "--old-name" => a.old_name = Some(take_value("--old-name", &mut i)?),
            "--new-name" => a.new_name = Some(take_value("--new-name", &mut i)?),
            "--proxy" => a.proxy = Some(take_value("--proxy", &mut i)?),
            "--proxy-user" => a.proxy_user = Some(take_value("--proxy-user", &mut i)?),
            "--proxy-pass" => a.proxy_pass = Some(take_value("--proxy-pass", &mut i)?),
            "--batch" => a.batch = Some(take_value("--batch", &mut i)?),
            f if Lang::from_flag(f).is_some() => {
                no_inline(&flag, &inline_val)?;
                a.lang = Lang::from_flag(f);
            }
            f if f.starts_with('-') && f != "-" => {
                return Err(format!("unrecognized arguments: {arg}"));
            }
            _ => positional.push(arg),
        }
    }
    if positional.len() > 1 {
        return Err(format!(
            "unrecognized arguments: {}",
            positional[1..].join(" ")
        ));
    }
    a.ip = positional.into_iter().next();
    Ok(a)
}
pub(crate) fn is_negative_number(s: &str) -> bool {
    s.len() > 1
        && s.starts_with('-')
        && s[1..]
            .chars()
            .next()
            .map(|c| c.is_ascii_digit() || c == '.')
            .unwrap_or(false)
}
pub(crate) fn no_inline(flag: &str, inline: &Option<String>) -> Result<(), String> {
    match inline {
        Some(v) => Err(format!("argument {flag}: ignored explicit argument '{v}'")),
        None => Ok(()),
    }
}

pub(crate) fn warn_meta(lang: Lang, meta: &str, ignored: &[String]) {
    let tpl = match lang {
        Lang::Zh => "警告：%s 优先，忽略：%s",
        Lang::ZhTw => "警告：%s 優先，忽略：%s",
        Lang::En => "Warning: %s takes precedence, ignoring: %s",
        Lang::Ja => "警告：%s が優先され、次を無視します：%s",
        Lang::Ru => "Предупреждение: %s имеет приоритет, игнорируется: %s",
        Lang::Fa => "هشدار: %s اولویت دارد، نادیده گرفته شد: %s",
    };
    eprintln!("{}", pct_format(tpl, &[meta, &ignored.join(", ")]));
}
pub(crate) fn warn_modes(lang: Lang, first: &str, rest: &[String]) {
    let tpl = match lang {
        Lang::Zh => "警告：模式冲突，仅运行%s，忽略：%s",
        Lang::ZhTw => "警告：模式衝突，僅運行%s，忽略：%s",
        Lang::En => "Warning: conflicting modes, running %s only, ignoring: %s",
        Lang::Ja => "警告：モードが競合しています、%s のみ実行し、%s を無視します",
        Lang::Ru => "Предупреждение: конфликт режимов, выполняется только %s, игнорируется: %s",
        Lang::Fa => "هشدار: حالت‌های متناقض، فقط %s اجرا می‌شود، نادیده گرفته شد: %s",
    };
    eprintln!("{}", pct_format(tpl, &[first, &rest.join(", ")]));
}
pub(crate) fn ip_ignored_tpl(lang: Lang) -> &'static str {
    match lang {
        Lang::Zh => "※ %s 模式忽略指定的 IP 参数",
        Lang::ZhTw => "※ %s 模式忽略指定的 IP 參數",
        Lang::En => "Note: %s mode ignores the specified IP argument.",
        Lang::Ja => "※ %s モードは指定した IP 引数を無視します。",
        Lang::Ru => "※ Режим %s игнорирует указанный IP.",
        Lang::Fa => "※ حالت %s آرگومان IP را نادیده میگیرد.",
    }
}

/// Python json.dumps(..., ensure_ascii=False) default separators (', ', ': ').
pub(crate) fn py_dumps(v: &Value) -> String {
    match v {
        Value::Null => "null".into(),
        Value::Bool(b) => b.to_string(),
        Value::Number(n) => n.to_string(),
        Value::String(s) => serde_json::to_string(s).unwrap(),
        Value::Array(a) => format!(
            "[{}]",
            a.iter().map(py_dumps).collect::<Vec<_>>().join(", ")
        ),
        Value::Object(o) => format!(
            "{{{}}}",
            o.iter()
                .map(|(k, v)| format!("{}: {}", serde_json::to_string(k).unwrap(), py_dumps(v)))
                .collect::<Vec<_>>()
                .join(", ")
        ),
    }
}
