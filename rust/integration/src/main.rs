//! acheck-rs — A-Check v4.15.2 Rust integration binary (Phase2).
//! Parallel to Python acheck.py; NOT the default entry (stop before switch).
//! CLI contract: contracts/acheck-cli.md (34 add_argument, exit 0/1/2/130).
mod geo_l10n;
#[allow(dead_code)]
#[rustfmt::skip]
mod geo_tables;
mod active;
mod args;
mod diag;
mod geo;
mod menu;
mod passive;
mod providers;
mod proxy;
mod report;
mod shortcut_cmd;
mod system;
mod transport;

use acheck_i18n::{explain, help, inline_template, pct_format, t, Lang};
use acheck_leg_network::batch;
use acheck_leg_network::dns;
use acheck_leg_network::egress;
use acheck_leg_network::mail;
use acheck_leg_network::providers as netprov;
use acheck_leg_network::socks;
use acheck_leg_network::speed;
use acheck_leg_network::streaming;
use acheck_leg_network::tcp_ping;
use acheck_leg_network::transport::{nonzero_timeout, Family, HttpClient, HttpRequest};
use acheck_leg_scoring::geo::GeoDb;
use acheck_leg_scoring::ip::parse_any_ip;
use acheck_leg_scoring::profile::build_unified_profile;
use acheck_leg_scoring::scoring::{score_all_v4, score_all_v6, ProviderRef};
use acheck_leg_scoring::value::{json_safe, Score};
use serde_json::{json, Map, Value};
use std::collections::BTreeSet;
use std::io::{BufRead, IsTerminal, Write};
use std::net::IpAddr;
use std::sync::{mpsc, Arc, Mutex, OnceLock};
use std::time::Duration;
use transport::{make_transport, replay_doc, AnyTransport};

const VERSION: &str = env!("CARGO_PKG_VERSION"); // single source: Cargo.toml (release-draft extracts it)

#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

pub(crate) use active::*;
pub(crate) use args::*;
pub(crate) use diag::*;
pub(crate) use geo::*;
pub(crate) use menu::*;
pub(crate) use passive::*;
pub(crate) use proxy::*;
pub(crate) use shortcut_cmd::*;
pub(crate) use system::*;

pub(crate) struct App {
    pub(crate) lang: Lang,
    pub(crate) client: Arc<HttpClient<AnyTransport>>,
    pub(crate) args: Args,
    pub(crate) geo_started: Mutex<bool>,
    pub(crate) geo_error: Mutex<Option<String>>,
    pub(crate) speed_decision: Mutex<Option<bool>>,
}
impl App {
    fn start_geo(&self, consume: bool) {
        {
            let mut started = self.geo_started.lock().unwrap_or_else(|e| e.into_inner());
            if *started {
                return;
            }
            *started = true;
        }
        if self.args.geo_update {
            geo_update_sync(&self.client);
            *self.geo_started.lock().unwrap_or_else(|e| e.into_inner()) = false;
        } else if consume && !self.args.no_geo_update && !env_no_geo_update() {
            let client = self.client.clone();
            match std::thread::Builder::new()
                .name("acheck-geo-update".into())
                .spawn(move || geo_maybe_update(&client))
            {
                Ok(h) => geo_register_handle(h),
                Err(e) => {
                    *self.geo_error.lock().unwrap_or_else(|e| e.into_inner()) = Some(e.to_string());
                    *self.geo_started.lock().unwrap_or_else(|e| e.into_inner()) = false;
                }
            }
        } else {
            *self.geo_started.lock().unwrap_or_else(|e| e.into_inner()) = false;
        }
    }
}
fn env_no_geo_update() -> bool {
    std::env::var("ACHECK_NO_GEO_UPDATE")
        .map(|v| ["1", "true", "yes"].contains(&v.trim().to_lowercase().as_str()))
        .unwrap_or(false)
}

fn main() -> std::process::ExitCode {
    // Return ExitCode instead of process::exit: exit() skips destructors
    // and stdio cleanup and hard-kills the background geo-update thread
    // mid-publish. Returning lets locals drop normally; the geo lock
    // itself is OS-released (flock/LockFileEx, see geo.rs) so a thread
    // still running at process end cannot leave a stale lock behind.
    let argv: Vec<String> = std::env::args().skip(1).collect();
    let pre_lang = lang_preparse(&argv);
    let args = match parse_args(&argv) {
        Ok(a) => a,
        Err(e) => {
            if argv.iter().any(|x| x == "--json") {
                println!("{}", py_dumps(&json!({"error": e})));
            } else {
                eprintln!("[Error] {e}\n");
                println!("{}", help(pre_lang, VERSION));
            }
            return std::process::ExitCode::from(2);
        }
    };
    let lang = args.lang.unwrap_or(Lang::Zh);
    let code = run(args, lang);
    std::process::ExitCode::from(u8::try_from(code).unwrap_or(1))
}

fn geo_conflict_warning(lang: Lang) -> &'static str {
    match lang {
        Lang::Zh => "警告：--geo-update 与 --no-geo-update 冲突，仅执行 --geo-update（强制刷新）",
        Lang::ZhTw => "警告：--geo-update 與 --no-geo-update 衝突，僅執行 --geo-update（強制刷新）",
        Lang::En => "Warning: --geo-update conflicts with --no-geo-update; only --geo-update (forced refresh) will run",
        Lang::Ja => "警告：--geo-update と --no-geo-update が競合しています。--geo-update（強制更新）のみ実行します",
        Lang::Ru => "Предупреждение: --geo-update конфликтует с --no-geo-update; выполнится только --geo-update (принудительное обновление)",
        Lang::Fa => "هشدار: --geo-update با --no-geo-update در تعارض است؛ فقط --geo-update (به‌روزرسانی اجباری) اجرا می‌شود",
    }
}
fn run(args: Args, lang: Lang) -> i32 {
    let code = run_inner(args, lang);
    geo_join_registered();
    code
}
fn run_inner(args: Args, lang: Lang) -> i32 {
    if args.ipv4_only && args.ipv6_only {
        if args.json {
            println!(
                "{}",
                py_dumps(&json!({"error": "--ipv4-only and --ipv6-only conflict"}))
            );
        } else {
            eprintln!("[Error] {}", t(lang, "ipv4_ipv6_conflict"));
        }
        return 2;
    }
    if args.geo_update && args.no_geo_update {
        // Baseline: warn (stderr, six languages) and run only the
        // forced refresh; not an error, JSON stdout stays clean.
        eprintln!("{}", geo_conflict_warning(lang));
    }
    if args.no_speed && args.with_speed {
        if args.json {
            println!(
                "{}",
                py_dumps(&json!({"error": "--no-speed and --with-speed conflict"}))
            );
        } else {
            eprintln!("[Error] {}", t(lang, "no_speed_with_speed_conflict"));
        }
        return 2;
    }
    // meta precedence help > explain > shortcut
    let mut func_flags: Vec<String> = Vec::new();
    if args.active {
        func_flags.push("--active".into());
    }
    if args.speed {
        func_flags.push("--speed".into());
    }
    if args.proxy.is_some() {
        func_flags.push("--proxy".into());
    }
    if args.batch.is_some() {
        func_flags.push("--batch".into());
    }
    if args.ip.is_some() {
        func_flags.push("IP".into());
    }
    let (meta, ignored): (Option<&str>, Vec<String>) = if args.help {
        let mut ig = Vec::new();
        if args.explain {
            ig.push("--explain".into());
        }
        if args.shortcut.is_some() {
            ig.push("--shortcut".into());
        }
        ig.extend(func_flags.clone());
        (Some("--help"), ig)
    } else if args.explain {
        let mut ig = Vec::new();
        if args.shortcut.is_some() {
            ig.push("--shortcut".into());
        }
        ig.extend(func_flags.clone());
        (Some("--explain"), ig)
    } else if args.shortcut.is_some() {
        (Some("--shortcut"), func_flags.clone())
    } else {
        (None, Vec::new())
    };
    if let Some(m) = meta {
        if !ignored.is_empty() {
            warn_meta(lang, m, &ignored);
        }
    }
    if args.help {
        println!("{}", help(lang, VERSION));
        return 0;
    }
    if args.explain {
        if args.json {
            println!(
                "{}",
                py_dumps(&json!({"explain": explain(lang), "language": lang.code()}))
            );
        } else {
            println!("{}", explain(lang));
        }
        return 0;
    }
    let app = App {
        lang,
        client: Arc::new(HttpClient::new(make_transport())),
        args: args.clone(),
        geo_started: Mutex::new(false),
        geo_error: Mutex::new(None),
        speed_decision: Mutex::new(None),
    };
    if let Some(action) = &args.shortcut {
        return cmd_shortcut(&app, action);
    }
    let mut modes: Vec<String> = Vec::new();
    if args.active {
        modes.push("--active".into());
    }
    if args.speed {
        modes.push("--speed".into());
    }
    if args.proxy.is_some() {
        modes.push("--proxy".into());
    }
    if args.batch.is_some() {
        modes.push("--batch".into());
    }
    if modes.len() > 1 {
        warn_modes(lang, &modes[0], &modes[1..]);
    }
    if args.active {
        app.start_geo(true);
        if args.ip.is_some() && !args.json {
            println!("{}", report::yellow(t(lang, "active_ip_ignored")));
        }
        return if run_active(&app).is_none() { 1 } else { 0 };
    }
    if args.speed {
        app.start_geo(false);
        if args.ip.is_some() && !args.json {
            println!(
                "{}",
                report::yellow(&pct_format(ip_ignored_tpl(lang), &["--speed"]))
            );
        }
        run_speed_only(&app);
        return 0;
    }
    if let Some(proxy) = &args.proxy {
        let hp = batch::parse_host_port_strict(proxy.trim());
        let (host, port) = match hp {
            Some(v) => v,
            None => {
                if args.json {
                    println!(
                        "{}",
                        py_dumps(&json!({"error": "invalid --proxy format, want HOST:PORT"}))
                    );
                } else {
                    eprintln!("{}", t(lang, "invalid_proxy_format"));
                }
                return 2;
            }
        };
        if args.ip.is_some() && !args.json {
            println!(
                "{}",
                report::yellow(&pct_format(ip_ignored_tpl(lang), &["--proxy"]))
            );
        }
        let (user, pass) = match resolve_proxy_auth(&app) {
            Ok(v) => v,
            Err(()) => {
                if args.json {
                    println!(
                        "{}",
                        py_dumps(
                            &json!({"error": "proxy auth needs both --proxy-user and --proxy-pass"})
                        )
                    );
                } else {
                    eprintln!("[Error] {}", t(lang, "proxy_auth_one_sided"));
                }
                return 2;
            }
        };
        app.start_geo(true);
        let diag = run_proxy_diag(
            &app,
            &host,
            port,
            user.as_deref(),
            pass.as_deref(),
            args.json,
        );
        let ok = diag
            .pointer("/socks5/ok")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let has_egress = diag.get("egress_ip").map(|v| !v.is_null()).unwrap_or(false);
        return if ok && has_egress { 0 } else { 1 };
    }
    if let Some(spec) = &args.batch {
        let (nodes, invalid) = parse_batch_cli(spec);
        if nodes.is_empty() {
            if args.json {
                println!("{}", py_dumps(&json!({"error": "no valid nodes"})));
            } else {
                eprintln!("{}", t(lang, "no_valid_nodes"));
            }
            return 2;
        }
        app.start_geo(false);
        if args.ip.is_some() && !args.json {
            println!(
                "{}",
                report::yellow(&pct_format(ip_ignored_tpl(lang), &["--batch"]))
            );
        }
        let results = batch_node_test_pool(&nodes);
        if args.json {
            println!(
                "{}",
                py_dumps(&json_safe(&json!({
                    "batch": sanitize_batch(&results),
                    "partial": !invalid.is_empty(),
                    "invalid_lines": invalid,
                })))
            );
        } else {
            for iv in &invalid {
                eprintln!(
                    "{} [{}]",
                    t(lang, "invalid_input"),
                    iv.get("reason").and_then(|v| v.as_str()).unwrap_or("")
                );
            }
            report::print_batch(lang, &sanitize_batch(&results));
            batch_best_throughput(&app, &results);
        }
        return 0;
    }
    if args.json {
        let parsed = args.ip.as_deref().and_then(|s| parse_any_ip(s).ok());
        let (ip, ver) = match parsed {
            Some(v) => v,
            None => {
                println!(
                    "{}",
                    py_dumps(&json!({"error": "invalid or non-public IP address"}))
                );
                return 1;
            }
        };
        app.start_geo(true);
        let res = run_passive(&app, ip, true);
        let mut out = res.clone();
        if let Some(o) = out.as_object_mut() {
            let prof = res.get("profile").cloned().unwrap_or(json!({}));
            o.insert(
                "profile".into(),
                geo_l10n::localize_profile_online(lang, &prof, &wd_fetch(&app)),
            );
            if ver == 6 {
                // key order: ip, ipv6, profile, sources, scores, completeness, verdict, ts
            }
        }
        println!(
            "{}",
            serde_json::to_string_pretty(&json_safe(&out)).unwrap()
        );
        return 0;
    }
    if let Some(raw_ip) = &args.ip {
        match parse_any_ip(raw_ip.trim()) {
            Ok((ip, ver)) => {
                app.start_geo(true);
                let res = run_passive(&app, ip, false);
                let fetch = wd_fetch(&app);
                report::print_passive(lang, &res, ver == 6, Some(&fetch));
                return 0;
            }
            Err(key) => {
                eprintln!("{}", t(lang, key));
                return 1;
            }
        }
    }
    // Explicit --geo-update with no other mode: update-only run; a
    // non-TTY invocation must still do the update (not fall into menu
    // no_tty exit), and conflicts were rejected above.
    let no_mode = !args.active
        && !args.speed
        && args.proxy.is_none()
        && args.batch.is_none()
        && args.ip.is_none()
        && !args.json;
    if args.geo_update && no_mode {
        app.start_geo(true);
        return 0;
    }
    // interactive menu
    if !interactive_available() {
        eprintln!("[Info] {}", t(lang, "no_tty"));
        return 2;
    }
    app.start_geo(true);
    menu(&app)
}

// ---------- passive ----------
fn profile_json(p: &acheck_leg_scoring::profile::Profile) -> Value {
    let mut o = Map::new();
    o.insert("ok".into(), json!(p.ok));
    o.insert("isp".into(), json!(p.isp));
    o.insert("org".into(), json!(p.org));
    o.insert("asn".into(), p.asn.map(|a| json!(a)).unwrap_or(Value::Null));
    o.insert("country".into(), json!(p.country));
    o.insert("country_code".into(), json!(p.country_code));
    o.insert("region".into(), json!(p.region));
    o.insert("city".into(), json!(p.city));
    o.insert(
        "latitude".into(),
        p.latitude.map(|x| json!(x)).unwrap_or(Value::Null),
    );
    o.insert(
        "longitude".into(),
        p.longitude.map(|x| json!(x)).unwrap_or(Value::Null),
    );
    o.insert("timezone".into(), json!(p.timezone));
    if let Some(g) = &p.geo_source {
        o.insert("geo_source".into(), json!(g));
    }
    if let Some(g) = &p.geo_source_detail {
        o.insert("geo_source_detail".into(), json!(g));
    }
    Value::Object(o)
}
