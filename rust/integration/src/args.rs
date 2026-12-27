//! Split from main.rs (Neon review: 9 modules).
use super::*;

#[derive(Default, Clone)]
pub(crate) struct Args {
    pub(crate) help: bool,
    pub(crate) version: bool,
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
    pub(crate) proxy_pass_env: Option<String>,
    pub(crate) speed: bool,
    pub(crate) no_speed: bool,
    pub(crate) with_speed: bool,
    pub(crate) no_geo_update: bool,
    pub(crate) geo_update: bool,
    pub(crate) batch: Option<String>,
    pub(crate) lang: Option<Lang>,
    pub(crate) ip: Option<String>,
}

/// Baseline language pre-parser (argparse, six lang flags only):
/// a `--<lang>=<value>` token makes it error out (usage + error on
/// stderr, SystemExit caught), discarding any language read so far.
/// Returns the first such (flag, value) before `--`, if any
/// (audit3 E-5).
pub(crate) fn lang_explicit_arg(argv: &[String]) -> Option<(String, String)> {
    for a in argv {
        if a == "--" {
            break;
        }
        if let Some((f, v)) = a.split_once('=')
            && Lang::from_flag(f).is_some()
        {
            return Some((f.to_string(), v.to_string()));
        }
    }
    None
}

pub(crate) fn lang_preparse(argv: &[String]) -> Lang {
    // Pre-parser failure discards the language it had read: help
    // falls back to the default (baseline --ja --en=x prints zh).
    if lang_explicit_arg(argv).is_some() {
        return Lang::Zh;
    }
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
            Some((f, v)) if f.starts_with("--") || f == "-h" => {
                (f.to_string(), Some(v.to_string()))
            }
            _ => (arg.clone(), None),
        };
        // audit3 E-4: argparse short-option bundling. The only
        // short option is -h, so -hh is help twice, -hen reports
        // the unrecognized remainder -en, -hh=x is the explicit-
        // argument error. Negative-number tokens (-5, -1.5, -.5)
        // are positionals, as argparse treats them.
        if arg.starts_with('-') && !arg.starts_with("--") && arg.len() > 1 {
            if is_negative_number(&arg) {
                positional.push(arg);
                continue;
            }
            if let Some(rest) = arg[1..].strip_prefix('h') {
                let rest = rest.trim_start_matches('h');
                if rest.is_empty() {
                    a.help = true;
                    continue;
                }
                if let Some(v) = rest.strip_prefix('=') {
                    return Err(format!(
                        "argument -h/--help: ignored explicit argument '{v}'"
                    ));
                }
                return Err(format!("unrecognized arguments: -{rest}"));
            }
        }
        let take_value = |name: &str, i: &mut usize| -> Result<String, String> {
            if let Some(v) = &inline_val {
                return Ok(v.clone());
            }
            if *i >= argv.len()
                || (argv[*i].starts_with('-') && argv[*i] != "-" && !is_negative_number(&argv[*i]))
            {
                // argparse: value starting with - is treated as missing unless negative number-like
                return Err(format!("argument {name}: expected one argument"));
            }
            let v = argv[*i].clone();
            *i += 1;
            Ok(v)
        };
        match flag.as_str() {
            "-h" | "--help" => {
                // argparse names the action "-h/--help" in errors.
                no_inline("-h/--help", &inline_val)?;
                a.help = true;
            }
            // Release smoke (H11) runs --version; it must exist.
            "--version" => {
                no_inline("--version", &inline_val)?;
                a.version = true;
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
                } else if i < argv.len()
                    && (!argv[i].starts_with('-') || argv[i] == "-" || is_negative_number(&argv[i]))
                {
                    // S06-08: same option-like rule as take_value:
                    // "-" and negative numbers are values (argparse),
                    // so they reach choices validation below.
                    let v = argv[i].clone();
                    i += 1;
                    v
                } else {
                    "status".to_string()
                };
                if !["install", "status", "change", "remove"].contains(&v.as_str()) {
                    return Err(format!(
                        "argument --shortcut: invalid choice: '{v}' (choose from 'install', 'status', 'change', 'remove')"
                    ));
                }
                a.shortcut = Some(v);
            }
            "--names" => a.names = Some(take_value("--names", &mut i)?),
            "--old-name" => a.old_name = Some(take_value("--old-name", &mut i)?),
            "--new-name" => a.new_name = Some(take_value("--new-name", &mut i)?),
            "--proxy" => a.proxy = Some(take_value("--proxy", &mut i)?),
            "--proxy-user" => a.proxy_user = Some(take_value("--proxy-user", &mut i)?),
            "--proxy-pass" => a.proxy_pass = Some(take_value("--proxy-pass", &mut i)?),
            // ML-08: password via env var, never in argv/ps/history.
            // F-22: keep the var name; resolution (and the
            // missing-var error) happens in the proxy branch, and
            // presence alone drives the irrelevant-flag warning.
            "--proxy-pass-env" => {
                a.proxy_pass_env = Some(take_value("--proxy-pass-env", &mut i)?);
            }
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
    // argparse _negative_number_matcher: -<digits>, -<digits>.<digits>
    // or -.<digits>; "-1abc" is an option-like token.
    let Some(rest) = s.strip_prefix('-') else {
        return false;
    };
    let (int, frac) = match rest.split_once('.') {
        Some((i, f)) => (i, Some(f)),
        None => (rest, None),
    };
    let int_ok = int.bytes().all(|b| b.is_ascii_digit());
    match frac {
        None => int_ok && !int.is_empty(),
        Some(f) => int_ok && !f.is_empty() && f.bytes().all(|b| b.is_ascii_digit()),
    }
}
pub(crate) fn no_inline(flag: &str, inline: &Option<String>) -> Result<(), String> {
    match inline {
        Some(v) => Err(format!("argument {flag}: ignored explicit argument '{v}'")),
        None => Ok(()),
    }
}

pub(crate) fn warn_meta(lang: Lang, meta: &str, ignored: &[String]) {
    let tpl = inline_template(lang, "L0177").unwrap_or("<missing:L0177>");
    eprintln!("{}", pct_format(tpl, &[meta, &ignored.join(", ")]));
}
pub(crate) fn warn_modes(lang: Lang, first: &str, rest: &[String]) {
    let tpl = inline_template(lang, "L0178").unwrap_or("<missing:L0178>");
    eprintln!("{}", pct_format(tpl, &[first, &rest.join(", ")]));
}
pub(crate) fn ip_ignored_tpl(lang: Lang) -> &'static str {
    inline_template(lang, "L0179").unwrap_or("<missing:L0179>")
}

/// Python json.dumps(..., ensure_ascii=False) default separators (', ', ': ').
/// OPT-16: single output buffer threaded through the recursion
/// instead of a fresh String + Vec + join per nesting level
/// (byte-identical output).
pub(crate) fn py_dumps(v: &Value) -> String {
    let mut out = String::new();
    py_dumps_into(v, &mut out);
    out
}
/// DS2: CPython float.__repr__ shape for JSON floats (serde/ryu
/// emits 1e-5 / 1e20; Python json.dumps emits 1e-05 / 1e+20, and
/// fixed notation below 1e16 with a trailing .0 for integrals).
fn py_number(n: &serde_json::Number) -> String {
    if n.is_i64() || n.is_u64() {
        return n.to_string();
    }
    let f = n.as_f64().unwrap_or(0.0);
    if f == 0.0 {
        return if f.is_sign_negative() { "-0.0" } else { "0.0" }.to_string();
    }
    let sci = format!("{f:e}"); // shortest mantissa, e.g. 1.5e-5
    let (mant, exp) = sci.split_once('e').unwrap_or((&sci, "0"));
    let exp: i32 = exp.parse().unwrap_or(0);
    if (-4..16).contains(&exp) {
        let mut s = format!("{f}");
        if !s.contains('.') {
            s.push_str(".0");
        }
        s
    } else {
        format!("{mant}e{}{:02}", if exp < 0 { "-" } else { "+" }, exp.abs())
    }
}
fn py_dumps_into(v: &Value, out: &mut String) {
    match v {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Number(n) => out.push_str(&py_number(n)),
        Value::String(s) => out.push_str(&serde_json::to_string(s).unwrap()),
        Value::Array(a) => {
            out.push('[');
            for (i, x) in a.iter().enumerate() {
                if i > 0 {
                    out.push_str(", ");
                }
                py_dumps_into(x, out);
            }
            out.push(']');
        }
        Value::Object(o) => {
            out.push('{');
            for (i, (k, x)) in o.iter().enumerate() {
                if i > 0 {
                    out.push_str(", ");
                }
                out.push_str(&serde_json::to_string(k).unwrap());
                out.push_str(": ");
                py_dumps_into(x, out);
            }
            out.push('}');
        }
    }
}

#[cfg(test)]
mod astra_tests {
    use super::*;
    #[test]
    fn opt16_py_dumps_single_buffer_byte_equivalent() {
        let v = serde_json::json!({
            "a": [1, 2.5, "x\"y", true, null, {"b": []}],
            "c": {},
            "d": "caf\u{e9}"
        });
        assert_eq!(
            py_dumps(&v),
            "{\"a\": [1, 2.5, \"x\\\"y\", true, null, {\"b\": []}], \"c\": {}, \"d\": \"caf\u{e9}\"}"
        );
        assert_eq!(py_dumps(&serde_json::json!([])), "[]");
        assert_eq!(py_dumps(&serde_json::json!({})), "{}");
        assert_eq!(py_dumps(&Value::Null), "null");
    }
    #[test]
    fn ds2_py_dumps_python_float_repr() {
        // CPython json.dumps float shapes.
        for (v, want) in [
            (serde_json::json!(1e-5), "1e-05"),
            (serde_json::json!(1e20), "1e+20"),
            (serde_json::json!(1e16), "1e+16"),
            (serde_json::json!(1.5e-5), "1.5e-05"),
            (serde_json::json!(0.0001), "0.0001"),
            (serde_json::json!(2.5), "2.5"),
            (serde_json::json!(100.0), "100.0"),
            (serde_json::json!(-0.0), "-0.0"),
            (serde_json::json!(1234567890123456.0), "1234567890123456.0"),
            (serde_json::json!(42), "42"),
        ] {
            assert_eq!(py_dumps(&v), want, "{v}");
        }
    }
    #[test]
    fn s06_08_shortcut_negative_and_dash_are_choice_values() {
        // "-" / negative numbers are argparse values, not positionals:
        // they must reach --shortcut choices validation and error.
        for v in ["-", "-5", "-1.5"] {
            let argv: Vec<String> = vec!["--shortcut".into(), v.into()];
            let err = parse_args(&argv).err().expect("invalid choice");
            assert!(err.contains("invalid choice"), "{v}: {err}");
            assert!(err.contains(v), "{v}: {err}");
        }
        // Option-like token still leaves the const default.
        let argv: Vec<String> = vec!["--shortcut".into(), "--json".into()];
        assert_eq!(
            parse_args(&argv).unwrap().shortcut.as_deref(),
            Some("status")
        );
    }
}
