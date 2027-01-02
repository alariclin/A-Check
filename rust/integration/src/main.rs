//! acheck-rs — A-Check v4.17.16 Rust binary.
//! Rust only (Python build removed in the v4.17 series).
//! CLI contract: contracts/acheck-cli.md (34 add_argument, exit 0/1/2/130).
#[macro_use]
mod out;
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

#[cfg(unix)]
use acheck_i18n::inline_conditional;
use acheck_i18n::{Lang, explain, help, inline_template, pct_format, t};
use acheck_leg_network::batch;
use acheck_leg_network::dns;
use acheck_leg_network::egress;
use acheck_leg_network::mail;
use acheck_leg_network::providers as netprov;
use acheck_leg_network::socks;
use acheck_leg_network::speed;
use acheck_leg_network::streaming;
use acheck_leg_network::tcp_ping;
use acheck_leg_network::transport::{Family, HttpClient, HttpRequest, nonzero_timeout};
use acheck_leg_scoring::geo::GeoDb;
use acheck_leg_scoring::ip::parse_any_ip;
use acheck_leg_scoring::profile::build_unified_profile;
use acheck_leg_scoring::scoring::{ProviderRef, score_all_v4, score_all_v6};
use acheck_leg_scoring::value::Score;
use serde_json::{Map, Value, json};
use std::collections::BTreeSet;
use std::io::{BufRead, IsTerminal, Write};
use std::net::IpAddr;
use std::sync::{Arc, Mutex, OnceLock, mpsc};
use std::time::Duration;
use transport::{AnyTransport, make_transport, replay_doc};

const VERSION: &str = env!("CARGO_PKG_VERSION"); // single source: Cargo.toml

pub(crate) use active::*;
pub(crate) use args::*;
pub(crate) use diag::*;
pub(crate) use geo::*;
pub(crate) use menu::*;
pub(crate) use passive::*;
pub(crate) use proxy::*;
pub(crate) use shortcut_cmd::*;
pub(crate) use system::*;

/// S11-02: an explicit --geo-update combined with another mode
/// must not fail silently; start_geo records the failure here and
/// run() turns an otherwise-successful exit into rc=1.
static GEO_EXPLICIT_FAILED: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

/// S11-01/S12-02 shared passive-query family check (CLI + menu).
pub(crate) fn passive_family_conflict(
    ipv4_only: bool,
    ipv6_only: bool,
    ver: u8,
) -> Option<&'static str> {
    if ver == 6 && ipv4_only {
        Some("--ipv4-only conflicts with an IPv6 address")
    } else if ver == 4 && ipv6_only {
        Some("--ipv6-only conflicts with an IPv4 address")
    } else {
        None
    }
}

pub(crate) struct App {
    pub(crate) lang: Lang,
    pub(crate) client: Arc<HttpClient<AnyTransport>>,
    pub(crate) args: Args,
    pub(crate) geo_started: Mutex<bool>,
    /// M10: per-scenario speed consent [active, proxy/batch]:
    /// approving the small proxy-hub test must not silently
    /// authorise the 1-2GiB active speed run later in the same
    /// menu session (and vice versa).
    pub(crate) speed_decision: Arc<Mutex<[Option<bool>; 2]>>,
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
            if let Err(reason) = geo_update_sync(&self.client) {
                GEO_EXPLICIT_FAILED.store(true, std::sync::atomic::Ordering::SeqCst);
                let tpl = inline_template(self.lang, "L0180").unwrap_or("<missing:L0180>");
                eprintln!("{}", pct_format(tpl, &[&reason]));
            }
            *self.geo_started.lock().unwrap_or_else(|e| e.into_inner()) = false;
        } else if consume && !self.args.no_geo_update && !env_no_geo_update() {
            let client = self.client.clone();
            match std::thread::Builder::new()
                .name("acheck-geo-update".into())
                .spawn(move || geo_maybe_update(&client))
            {
                Ok(h) => geo_register_handle(h),
                Err(_) => {
                    *self.geo_started.lock().unwrap_or_else(|e| e.into_inner()) = false;
                }
            }
        } else {
            *self.geo_started.lock().unwrap_or_else(|e| e.into_inner()) = false;
        }
    }
}
fn env_no_geo_update() -> bool {
    std::env::var(acheck_leg_scoring::geo::ENV_NO_UPDATE)
        .map(|v| ["1", "true", "yes"].contains(&v.trim().to_lowercase().as_str()))
        .unwrap_or(false)
}

fn main() -> std::process::ExitCode {
    // Return ExitCode instead of process::exit: exit() skips destructors
    // and stdio cleanup and hard-kills the background geo-update thread
    // mid-publish. Returning lets locals drop normally; the geo lock
    // itself is OS-released (flock/LockFileEx, see geo.rs) so a thread
    // still running at process end cannot leave a stale lock behind.
    install_signal_handlers();
    // args_os + lossy: non-UTF-8 argv must not panic (std::env::args
    // does); the replacement chars simply fail flag/IP/name parsing.
    let argv: Vec<String> = std::env::args_os()
        .skip(1)
        .map(|a| a.to_string_lossy().into_owned())
        .collect();
    let pre_lang = lang_preparse(&argv);
    let args = match parse_args(&argv) {
        Ok(a) => a,
        Err(e) => {
            // audit3 E-5: the baseline language pre-parser errors
            // first (usage + error on stderr) before the main
            // parser's [Error] line, even in --json mode.
            if let Some((flag, val)) = lang_explicit_arg(&argv) {
                eprintln!("usage: acheck-rs [--zh] [--zh-tw] [--en] [--ja] [--ru] [--fa]");
                eprintln!("acheck-rs: error: argument {flag}: ignored explicit argument '{val}'");
            }
            // S11-03: only scan before the `--` terminator; a
            // positional --json after it is not JSON mode.
            if argv
                .iter()
                .take_while(|x| x.as_str() != "--")
                .any(|x| x == "--json")
            {
                println!("{}", py_dumps(&json!({"error": e})));
            } else {
                eprintln!("[Error] {e}\n");
                println!("{}", help(pre_lang, VERSION));
            }
            return std::process::ExitCode::from(2);
        }
    };
    let lang = args.lang.unwrap_or(Lang::Zh);
    let mut code = run(args, lang);
    // S12-04: non-BrokenPipe stdout failure (incl. final flush)
    // must not exit as success on truncated output.
    out::flush_stdout();
    if code == 0 && out::stdout_failed() {
        code = 1;
    }
    std::process::ExitCode::from(u8::try_from(code).unwrap_or(1))
}

fn geo_conflict_warning(lang: Lang) -> String {
    inline_template(lang, "L0176")
        .unwrap_or("<missing:L0176>")
        .to_string()
}
fn run(args: Args, lang: Lang) -> i32 {
    let code = run_inner(args, lang);
    geo_join_registered();
    // S11-02 exit-code policy: explicit geo refresh failure in a
    // combined mode fails the run even if the main mode succeeded.
    if code == 0 && GEO_EXPLICIT_FAILED.load(std::sync::atomic::Ordering::SeqCst) {
        return 1;
    }
    code
}
/// Functional-mode flags a meta mode (--help/--explain/--shortcut)
/// does not consume; listed as ignored via warn_meta. NEW-05:
/// --ipv4-only/--ipv6-only/--no-speed/--with-speed/--no-geo-update
/// were missing, so e.g. --help --ipv4-only --no-speed swallowed
/// them silently.
fn func_flag_names(args: &Args) -> Vec<String> {
    let mut f: Vec<String> = Vec::new();
    if args.active {
        f.push("--active".into());
    }
    if args.speed {
        f.push("--speed".into());
    }
    if args.proxy.is_some() {
        f.push("--proxy".into());
    }
    if args.batch.is_some() {
        f.push("--batch".into());
    }
    if args.geo_update {
        f.push("--geo-update".into());
    }
    if args.no_geo_update {
        f.push("--no-geo-update".into());
    }
    if args.ipv4_only {
        f.push("--ipv4-only".into());
    }
    if args.ipv6_only {
        f.push("--ipv6-only".into());
    }
    if args.no_speed {
        f.push("--no-speed".into());
    }
    if args.with_speed {
        f.push("--with-speed".into());
    }
    if args.ip.is_some() {
        f.push("IP".into());
    }
    f
}
fn run_inner(args: Args, lang: Lang) -> i32 {
    // meta precedence help > explain > shortcut
    let func_flags = func_flag_names(&args);
    // Meta precedence help > version > explain > shortcut.
    // --version used to return silently, swallowing every other
    // flag without the ignored-list warning help/explain emit.
    let (meta, ignored): (Option<&str>, Vec<String>) = if args.help {
        let mut ig = Vec::new();
        if args.version {
            ig.push("--version".into());
        }
        if args.explain {
            ig.push("--explain".into());
        }
        if args.shortcut.is_some() {
            ig.push("--shortcut".into());
        }
        if args.json {
            ig.push("--json".into());
        }
        ig.extend(func_flags.clone());
        (Some("--help"), ig)
    } else if args.version {
        let mut ig = Vec::new();
        if args.explain {
            ig.push("--explain".into());
        }
        if args.shortcut.is_some() {
            ig.push("--shortcut".into());
        }
        if args.json {
            ig.push("--json".into());
        }
        ig.extend(func_flags.clone());
        (Some("--version"), ig)
    } else if args.explain {
        let mut ig = Vec::new();
        if args.shortcut.is_some() {
            ig.push("--shortcut".into());
        }
        ig.extend(func_flags.clone());
        (Some("--explain"), ig)
    } else if args.shortcut.is_some() {
        // NEW-05: proxy-auth flags are not shortcut flags; under
        // --shortcut they were silently swallowed (e.g.
        // --shortcut status --proxy-pass x). List them as ignored
        // via warn_meta, same contract as func_flags; shortcut's
        // own misplaced flags stay L0182/rc2 in cmd_shortcut (P-1).
        let mut ig = func_flags.clone();
        if args.proxy_user.is_some() {
            ig.push("--proxy-user".into());
        }
        if args.proxy_pass.is_some() {
            ig.push("--proxy-pass".into());
        }
        if args.proxy_pass_env.is_some() {
            ig.push("--proxy-pass-env".into());
        }
        (Some("--shortcut"), ig)
    } else {
        (None, Vec::new())
    };
    let (meta, mut ignored) = (meta, ignored);
    if matches!(meta, Some("--help") | Some("--version") | Some("--explain")) {
        // Baseline self-audit2 P-5: shortcut-only / proxy-auth flags
        // are listed as ignored under --help/--explain too.
        if args.system {
            ignored.push("--system".into());
        }
        if args.names.is_some() {
            ignored.push("--names".into());
        }
        if args.old_name.is_some() {
            ignored.push("--old-name".into());
        }
        if args.new_name.is_some() {
            ignored.push("--new-name".into());
        }
        if args.accept_ac_risk {
            ignored.push("--accept-ac-risk".into());
        }
        if args.proxy_user.is_some() {
            ignored.push("--proxy-user".into());
        }
        if args.proxy_pass.is_some() {
            ignored.push("--proxy-pass".into());
        }
        if args.proxy_pass_env.is_some() {
            ignored.push("--proxy-pass-env".into());
        }
    }
    if let Some(m) = meta
        && !ignored.is_empty()
    {
        warn_meta(lang, m, &ignored);
    }
    if args.help {
        println!("{}", help(lang, VERSION));
        return 0;
    }
    if args.version {
        println!("acheck-rs {VERSION}");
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
        speed_decision: Arc::new(Mutex::new([None, None])),
    };
    if let Some(action) = &args.shortcut {
        return cmd_shortcut(&app, action);
    }
    // Contradiction checks run only for functional modes:
    // --help/--explain/--shortcut list these flags as ignored
    // (warn_meta) instead of erroring/warning on a mode that
    // never consumes them.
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
    // Help contract: proxy auth is both-or-neither, one alone is
    // an error. With --proxy that was enforced in the proxy
    // branch; without --proxy a lone --proxy-user/--proxy-pass
    // only warned and fell into the menu (rc=2 no-TTY), which
    // contradicted the help text. Enforce it here too.
    let auth_user = args.proxy_user.is_some();
    let auth_pass = args.proxy_pass.is_some() || args.proxy_pass_env.is_some();
    if args.proxy.is_none() && auth_user != auth_pass {
        if args.json {
            println!(
                "{}",
                py_dumps(&json!({"error": "proxy auth needs both --proxy-user and --proxy-pass"}))
            );
        } else {
            eprintln!("[Error] {}", t(lang, "proxy_auth_one_sided"));
        }
        return 2;
    }
    // Baseline self-audit2 P-5: flags this mode does not consume
    // must not be silently ignored (shortcut-only flags without
    // --shortcut, proxy auth without --proxy). Warning only.
    let mut irrelevant: Vec<&str> = Vec::new();
    if args.system {
        irrelevant.push("--system");
    }
    if args.names.is_some() {
        irrelevant.push("--names");
    }
    if args.old_name.is_some() {
        irrelevant.push("--old-name");
    }
    if args.new_name.is_some() {
        irrelevant.push("--new-name");
    }
    if args.accept_ac_risk {
        irrelevant.push("--accept-ac-risk");
    }
    // S11-04: proxy auth is consumed only when proxy is the
    // effective mode (active/speed outrank it), not merely present.
    let proxy_effective = !args.active && !args.speed && args.proxy.is_some();
    if !proxy_effective && args.proxy_user.is_some() {
        irrelevant.push("--proxy-user");
    }
    if !proxy_effective && args.proxy_pass.is_some() {
        irrelevant.push("--proxy-pass");
    }
    if !proxy_effective && args.proxy_pass_env.is_some() {
        irrelevant.push("--proxy-pass-env");
    }
    if !irrelevant.is_empty() {
        let tpl = inline_template(lang, "L0183").unwrap_or("<missing:L0183>");
        eprintln!("{}", pct_format(tpl, &[&irrelevant.join(", ")]));
    }
    // --ipv4-only/--ipv6-only conflicting with the passive IP family
    // is an error (rc=2), not a silent check of the other family.
    // S11-01: only in passive mode; functional modes ignore the
    // positional IP, so it must not trigger this check there.
    let passive_mode = !args.active && !args.speed && args.proxy.is_none() && args.batch.is_none();
    if passive_mode
        && let Some(raw) = &args.ip
        && let Ok((_, ver)) = parse_any_ip(raw.trim())
        && let Some(msg) = passive_family_conflict(args.ipv4_only, args.ipv6_only, ver)
    {
        if args.json {
            println!("{}", py_dumps(&json!({"error": msg})));
        } else {
            eprintln!("[Error] {msg}");
        }
        return 2;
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
        if args.ip.is_some() {
            // stderr in JSON mode: the IP must not be silently
            // ignored, and stdout must stay parseable.
            if args.json {
                eprintln!("{}", pct_format(ip_ignored_tpl(lang), &["--speed"]));
            } else {
                println!(
                    "{}",
                    report::yellow(&pct_format(ip_ignored_tpl(lang), &["--speed"]))
                );
            }
        }
        // Baseline self-audit2 P-4: every node failing is rc=1.
        return if run_speed_only(&app) { 0 } else { 1 };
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
                py_dumps(&json!({
                    "batch": sanitize_batch(&results, false),
                    "partial": !invalid.is_empty(),
                    "invalid_lines": invalid,
                }))
            );
        } else {
            for iv in &invalid {
                eprintln!(
                    "{} [{}]",
                    t(lang, "invalid_input"),
                    iv.get("reason").and_then(|v| v.as_str()).unwrap_or("")
                );
            }
            report::print_batch(lang, &sanitize_batch(&results, true));
            batch_best_throughput(&app, &results);
        }
        // Baseline self-audit2 P-4: all nodes unusable, or any
        // invalid line (partial), is rc=1; output already printed.
        return if !invalid.is_empty() || !results.iter().any(|r| r.usable()) {
            1
        } else {
            0
        };
    }
    if args.json {
        let parsed = args.ip.as_deref().and_then(|s| parse_any_ip(s).ok());
        let (ip, _ver) = match parsed {
            Some(v) => v,
            None => {
                // Baseline self-audit2 P-5: --geo-update --json with
                // no IP names the invalid combination (rc=2).
                if args.geo_update && args.ip.is_none() {
                    println!(
                        "{}",
                        py_dumps(
                            &json!({"error": "--geo-update does not support --json; run --geo-update alone or with an IP"})
                        )
                    );
                    return 2;
                }
                println!(
                    "{}",
                    py_dumps(&json!({"error": "invalid or non-public IP address"}))
                );
                return 1;
            }
        };
        app.start_geo(true);
        // H1: passive panic -> structured error + rc=1, never an
        // empty report with rc=0.
        let Some(res) = run_passive_guarded(&app, ip, true) else {
            println!("{}", py_dumps(&passive_panic_error()));
            return 1;
        };
        let mut out = res.clone();
        if let Some(o) = out.as_object_mut() {
            let prof = res.get("profile").cloned().unwrap_or(json!({}));
            o.insert(
                "profile".into(),
                geo_l10n::localize_profile_online(lang, &prof, &wd_fetch(&app)),
            );
            // key order: ip, ipv6, profile, sources, scores, completeness, verdict, ts
        }
        println!("{}", serde_json::to_string_pretty(&out).unwrap());
        // Baseline self-audit2 P-4: all sources failed
        // (completeness ok=0) is rc=1; JSON already printed.
        let ok = res
            .pointer("/completeness/ok")
            .and_then(|v| v.as_i64())
            .unwrap_or(0);
        return if ok > 0 { 0 } else { 1 };
    }
    if let Some(raw_ip) = &args.ip {
        match parse_any_ip(raw_ip.trim()) {
            Ok((ip, ver)) => {
                app.start_geo(true);
                let Some(res) = run_passive_guarded(&app, ip, false) else {
                    eprintln!(
                        "{}",
                        passive_panic_error()
                            .get("error")
                            .and_then(|v| v.as_str())
                            .unwrap_or("internal panic in passive section")
                    );
                    return 1;
                };
                let fetch = wd_fetch(&app);
                report::print_passive(lang, &res, ver == 6, Some(&fetch));
                let ok = res
                    .pointer("/completeness/ok")
                    .and_then(|v| v.as_i64())
                    .unwrap_or(0);
                return if ok > 0 { 0 } else { 1 };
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
        // Standalone forced refresh reports failure (rc=1 + stderr)
        // instead of the baseline's silent rc=0: a caller scripting
        // --geo-update must be able to tell the refresh did not land.
        match geo_update_sync(&app.client) {
            Ok(()) => {
                println!(
                    "{}",
                    inline_template(lang, "L0181").unwrap_or("<missing:L0181>")
                );
                return 0;
            }
            Err(reason) => {
                // audit3 E-11: per-source reason, baseline shape.
                let tpl = inline_template(lang, "L0180").unwrap_or("<missing:L0180>");
                eprintln!("{}", pct_format(tpl, &[&reason]));
                return 1;
            }
        }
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
    o.insert("city_votes".into(), json!(p.city_votes));
    o.insert("city_total".into(), json!(p.city_total));
    o.insert("region_votes".into(), json!(p.region_votes));
    o.insert("region_total".into(), json!(p.region_total));
    o.insert("geo_confidence_cap".into(), json!(p.geo_confidence_cap));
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

#[cfg(test)]
mod legb_main_tests {
    use super::*;
    #[test]
    fn s11_s12_passive_family_conflict_matrix() {
        assert!(passive_family_conflict(true, false, 6).is_some());
        assert!(passive_family_conflict(false, true, 4).is_some());
        assert!(passive_family_conflict(true, false, 4).is_none());
        assert!(passive_family_conflict(false, true, 6).is_none());
        assert!(passive_family_conflict(false, false, 6).is_none());
    }
    #[test]
    fn new05_func_flags_cover_family_speed_geo() {
        let a = Args {
            ipv4_only: true,
            no_speed: true,
            no_geo_update: true,
            ..Default::default()
        };
        assert_eq!(
            func_flag_names(&a),
            vec!["--no-geo-update", "--ipv4-only", "--no-speed"]
        );
        let b = Args {
            ipv6_only: true,
            with_speed: true,
            ..Default::default()
        };
        assert_eq!(func_flag_names(&b), vec!["--ipv6-only", "--with-speed"]);
        assert!(func_flag_names(&Args::default()).is_empty());
    }
}
