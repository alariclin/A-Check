//! Split from main.rs (Neon review: 9 modules).
use super::*;

/// Localize a leg-layer shortcut error (English String) via the
/// six-language inline templates. Known shapes map by stable prefix
/// to their L-template with extracted args; unknown/OS errors pass
/// through verbatim (never swallowed).
#[cfg_attr(windows, allow(dead_code))]
pub(crate) fn localize_shortcut_error(lang: Lang, msg: &str) -> String {
    let inl = |id: &str| inline_template(lang, id).unwrap_or("").to_string();
    let after = |prefix: &str| msg.strip_prefix(prefix);
    let rules: &[(&str, &str)] = &[
        ("Home directory is not an absolute path: ", "L0044"),
        ("System root is not an absolute path: ", "L0045"),
        ("Invalid instance id: ", "L0046"),
        ("Permission denied reading state file: ", "L0048"),
        ("Cannot write launcher temp file: ", "L0050"),
        ("Cannot read source binary ", "L0068"),
        ("Cannot save state: ", "L0095"),
        ("Cannot save state after remove: ", "L0095"),
        ("Cannot remove state file: ", "L0146"),
        ("Entry not installed: ", "L0115"),
        ("Entry already installed: ", "L0120"),
    ];
    for (prefix, id) in rules {
        if let Some(arg) = after(prefix) {
            return pct_format(&inl(id), &[arg]);
        }
    }
    if let Some(rest) = after("Target appeared during install: ") {
        let arg = rest
            .strip_suffix(" (refusing to overwrite)")
            .unwrap_or(rest);
        return pct_format(&inl("L0051"), &[arg]);
    }
    if let Some(rest) = after("State file is corrupt: ") {
        if let Some(arg) = rest.strip_suffix(" (refusing to delete anything)") {
            return pct_format(&inl("L0135"), &[arg]);
        }
        if let Some(arg) = rest.strip_suffix("; refusing to overwrite anything") {
            return pct_format(&inl("L0070"), &[arg]);
        }
        return pct_format(&inl("L0113"), &[rest]);
    }
    if msg == "State file is corrupt; refusing to change anything" {
        return inl("L0113").replace("%s", "");
    }
    if msg.starts_with("New name is the same as old name") {
        return inl("L0119");
    }
    if msg.starts_with("Managed script path in state") {
        return inl("L0124");
    }
    if msg == "No shortcuts installed" {
        return inl("L0160");
    }
    if msg.starts_with("Cannot create state lock file ") {
        let rest = msg
            .strip_prefix("Cannot create state lock file ")
            .unwrap_or("");
        if let Some((path, err)) = rest.rsplit_once(": ") {
            return pct_format(&inl("L0062"), &[path, err]);
        }
    }
    if let Some(rest) = after("Cannot lock state file ") {
        return pct_format(&inl("L0063"), &[rest, ""]);
    }
    msg.to_string()
}

pub(crate) fn cmd_shortcut(app: &App, action: &str) -> i32 {
    #[cfg(not(unix))]
    {
        // Windows: baseline gate, rc=2, creates nothing. status+json
        // emits the JSON error shape; everything else stderr.
        let msg = inline_template(app.lang, "L0034")
            .unwrap_or("Command shortcut management only supports Linux and macOS, not Windows.")
            .to_string();
        if matches!(action, "install" | "change" | "remove") && app.args.json {
            let tpl = inline_template(app.lang, "L0167").unwrap_or("");
            eprintln!("{}", pct_format(tpl, &[action]));
            return 2;
        }
        if action == "status" && app.args.json {
            let scope = if app.args.system { "system" } else { "user" };
            println!("{}", py_dumps(&json!({"scope": scope, "error": msg})));
            return 2;
        }
        eprintln!("{msg}");
        return 2;
    }
    #[cfg(unix)]
    return cmd_shortcut_unix(app, action);
}
#[cfg(unix)]
fn cmd_shortcut_unix(app: &App, action: &str) -> i32 {
    use leg_update_pack::shortcut as sc;
    let lang = app.lang;
    let inl = |id: &str| inline_template(lang, id).unwrap_or("").to_string();
    if matches!(action, "install" | "change" | "remove") && app.args.json {
        eprintln!("{}", pct_format(&inl("L0167"), &[action]));
        return 2;
    }
    let names = app.args.names.as_ref().map(|s| {
        s.split(',')
            .map(|x| x.trim().to_string())
            .filter(|x| !x.is_empty())
            .collect::<Vec<_>>()
    });
    let sysroot = std::env::var("ACHECK_SYSROOT")
        .ok()
        .map(std::path::PathBuf::from);
    let source = std::env::current_exe().ok();
    let scope = if app.args.system {
        sc::Scope::System
    } else {
        sc::Scope::User
    };
    let interactive = std::io::stdin().is_terminal();
    let confirm = |prompt: &str| -> bool {
        // Leg passes the English ac-risk text; render six-language.
        let shown = if prompt.starts_with("ac is provided") {
            pct_format(&inl("L0121"), &[&inl("L0047")])
        } else {
            prompt.to_string()
        };
        eprint!("{shown} [y/N]: ");
        let _ = std::io::stderr().flush();
        let mut line = String::new();
        std::io::stdin().lock().read_line(&mut line).is_ok()
            && matches!(line.trim().to_lowercase().as_str(), "y" | "yes")
    };
    match action {
        "status" => {
            let (doc, rc) = sc::status_doc(scope, None, sysroot.as_deref(), VERSION, None, None);
            if app.args.json {
                println!("{}", py_dumps(&doc));
                return rc;
            }
            if let Some(err) = doc.get("error").and_then(|v| v.as_str()) {
                println!("{}", localize_shortcut_error(lang, err));
                return rc;
            }
            let g = |k: &str| {
                doc.get(k)
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string()
            };
            println!("{}", pct_format(&inl("L0100"), &[&g("scope")]));
            println!("  {}: {}", inl("L0101"), g("managed_dir"));
            println!("  {}: {}", inl("L0102"), g("launcher_dir"));
            let entries = doc
                .get("entries")
                .and_then(|v| v.as_array())
                .cloned()
                .unwrap_or_default();
            if entries.is_empty() && doc.get("installed_version").is_none() {
                println!("  {}", inl("L0103"));
                if doc.get("bin_in_path").and_then(|v| v.as_bool()) == Some(false) {
                    println!("  {}", pct_format(&inl("L0104"), &[&g("launcher_dir")]));
                }
                return rc;
            }
            if let Some(v) = doc.get("installed_version").and_then(|v| v.as_str()) {
                println!("  {}: {v}", inl("L0106"));
                println!("  {}: {}", inl("L0107"), g("running_version"));
                if doc.get("version_mismatch").and_then(|v| v.as_bool()) == Some(true) {
                    println!("  {}", inl("L0108"));
                }
            }
            if let Some(ms) = doc.get("managed_script") {
                println!(
                    "  {}: {} ({})",
                    inl("L0109"),
                    ms.get("path").and_then(|v| v.as_str()).unwrap_or(""),
                    ms.get("status").and_then(|v| v.as_str()).unwrap_or("")
                );
            }
            for e in &entries {
                println!(
                    "  {}: {} ({})",
                    e.get("name").and_then(|v| v.as_str()).unwrap_or(""),
                    e.get("path").and_then(|v| v.as_str()).unwrap_or(""),
                    e.get("status").and_then(|v| v.as_str()).unwrap_or("")
                );
                if let Some(ws) = e.get("warnings").and_then(|v| v.as_array()) {
                    for w in ws {
                        let wp = w.get("path").and_then(|v| v.as_str()).unwrap_or("");
                        match w.get("kind").and_then(|v| v.as_str()) {
                            Some("target_foreign") => println!(
                                "    {}",
                                pct_format(
                                    &inl("L0111"),
                                    &[e.get("name").and_then(|v| v.as_str()).unwrap_or(""), wp]
                                )
                            ),
                            _ => println!("    {}", pct_format(&inl("L0110"), &[wp])),
                        }
                    }
                }
            }
            if doc.get("bin_in_path").and_then(|v| v.as_bool()) == Some(false) {
                println!("  {}", pct_format(&inl("L0112"), &[&g("launcher_dir")]));
            }
            rc
        }
        "install" => {
            let res = sc::install(&sc::InstallOpts {
                names,
                scope,
                accept_ac_risk: app.args.accept_ac_risk,
                home: None,
                sysroot: sysroot.as_deref(),
                source_path: source.as_deref(),
                running_version: VERSION,
                path_dirs: None,
                system_dirs: None,
                confirm: if interactive { Some(&confirm) } else { None },
            });
            if !res.installed.is_empty() {
                println!(
                    "{}",
                    pct_format(&inl("L0161"), &[&res.installed.join(", ")])
                );
                let paths = sc::shortcut_paths(scope, None, sysroot.as_deref()).ok();
                let (data_dir, bin_dir) = paths
                    .as_ref()
                    .map(|p| {
                        (
                            p.data_dir.to_string_lossy().into_owned(),
                            p.bin_dir.to_string_lossy().into_owned(),
                        )
                    })
                    .unwrap_or_default();
                println!("{}", pct_format(&inl("L0162"), &[&data_dir]));
                if res.degraded {
                    println!("{}", inl("L0163"));
                }
                let in_path = paths
                    .as_ref()
                    .map(|p| sc::bin_in_path(&p.bin_dir))
                    .unwrap_or(false);
                if !in_path {
                    println!("{}", pct_format(&inl("L0164"), &[&bin_dir]));
                } else {
                    println!("{}", inl("L0165"));
                }
            }
            for e in &res.errors {
                println!("  {}", localize_shortcut_error(lang, e));
            }
            if !res.failed.is_empty() {
                println!("{}", pct_format(&inl("L0166"), &[&res.failed.join(", ")]));
            }
            res.rc
        }
        "change" => {
            let mut old = app.args.old_name.clone().unwrap_or_default();
            let mut new = app.args.new_name.clone().unwrap_or_default();
            if old.is_empty() || new.is_empty() {
                if !interactive {
                    eprintln!("{}", inl("L0170"));
                    return 2;
                }
                let ask = |label: &str| -> String {
                    eprint!("{label}: ");
                    let _ = std::io::stderr().flush();
                    let mut line = String::new();
                    let _ = std::io::stdin().lock().read_line(&mut line);
                    line.trim().to_string()
                };
                if old.is_empty() {
                    old = ask(inl("L0168").trim_end());
                }
                if new.is_empty() {
                    new = ask(inl("L0169").trim_end());
                }
                if old.is_empty() || new.is_empty() {
                    eprintln!("{}", inl("L0170"));
                    return 2;
                }
            }
            let res = sc::change(
                &old,
                &new,
                scope,
                app.args.accept_ac_risk,
                None,
                sysroot.as_deref(),
                None,
                None,
                if interactive { Some(&confirm) } else { None },
            );
            if res.ok {
                println!("{}", pct_format(&inl("L0171"), &[&old, &new]));
                0
            } else {
                for e in &res.errors {
                    println!("  {}", localize_shortcut_error(lang, e));
                }
                res.rc
            }
        }
        "remove" => {
            let res = sc::remove(scope, None, sysroot.as_deref());
            if res.ok {
                if !res.removed.is_empty() {
                    println!("{}", pct_format(&inl("L0172"), &[&res.removed.join(", ")]));
                } else {
                    println!("{}", inl("L0160"));
                }
            }
            for e in &res.errors {
                println!("  {}", localize_shortcut_error(lang, e));
            }
            res.rc
        }
        _ => 2,
    }
}

/// 200 + complete body only may classify; a truncated 200 is a
/// response failure, never "latest"/"available" from partial JSON.
pub(crate) fn classify_update_resp(
    status: u16,
    complete: bool,
    body: &[u8],
    version: &str,
) -> leg_update_pack::update::UpdateStatus {
    use leg_update_pack::update::{classify_github_latest, Cause, UpdateStatus};
    if status == 200 && !complete {
        return UpdateStatus::Failed {
            cause: Cause::Response,
        };
    }
    if status == 200 {
        classify_github_latest(body, version)
    } else {
        UpdateStatus::Failed {
            cause: Cause::Http(status),
        }
    }
}
pub(crate) fn check_update(app: &App) {
    use leg_update_pack::update::{user_agent, Cause, UpdateStatus};
    let mut req = HttpRequest::get(
        "https://api.github.com/repos/alariclin/A-Check/releases/latest".to_string(),
    )
    .header("User-Agent", &user_agent(VERSION));
    req.timeout = Duration::from_secs(8);
    req.attempts = 1;
    req.use_cache = false;
    let status = match app.client.get_raw(&req) {
        Ok(resp) if resp.status == 200 => {
            classify_update_resp(resp.status, resp.complete, &resp.body, VERSION)
        }
        Ok(resp) => UpdateStatus::Failed {
            cause: Cause::Http(resp.status),
        },
        Err(e) => {
            let low = e.to_lowercase();
            let cause = if low.contains("timed out") || low.contains("timeout") {
                Cause::Timeout
            } else if low.contains("dns") || low.contains("resolve") {
                Cause::Dns
            } else if low.contains("connect") {
                Cause::Connection
            } else {
                Cause::Unknown
            };
            UpdateStatus::Failed { cause }
        }
    };
    match status {
        UpdateStatus::Available { latest } => println!(
            "  {}",
            report::yellow(&pct_format(
                t(app.lang, "upd_available"),
                &[&latest, VERSION]
            ))
        ),
        UpdateStatus::Latest => println!(
            "  {}",
            report::green(&pct_format(t(app.lang, "upd_latest"), &[VERSION]))
        ),
        UpdateStatus::Ahead { latest } => println!(
            "  {}",
            report::dim(&pct_format(t(app.lang, "upd_ahead"), &[&latest]))
        ),
        UpdateStatus::Failed { cause } => {
            println!("  {}", report::dim(t(app.lang, "upd_failed")));
            println!("  {}", report::dim(&format!("[cause: {}]", cause.as_str())));
        }
    }
}

// ---------- menu ----------

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn shortcut_errors_localize_six_lang() {
        let zh = localize_shortcut_error(Lang::Zh, "Entry not installed: ac");
        assert!(
            zh.contains("ac") && !zh.contains("Entry not installed"),
            "{zh}"
        );
        let ja = localize_shortcut_error(
            Lang::Ja,
            "State file is corrupt: /tmp/s.json (refusing to delete anything)",
        );
        assert!(ja.contains("/tmp/s.json"), "{ja}");
        for lang in Lang::ALL {
            let m = localize_shortcut_error(lang, "No shortcuts installed");
            assert!(!m.is_empty(), "{lang:?}");
            // unknown OS errors pass through verbatim
            assert_eq!(
                localize_shortcut_error(lang, "Permission denied (os error 13)"),
                "Permission denied (os error 13)"
            );
        }
        let en = localize_shortcut_error(Lang::En, "Home directory is not an absolute path: rel");
        assert!(en.contains("rel"), "{en}");
    }

    #[test]
    fn neon4_check_update_requires_complete_body() {
        use leg_update_pack::update::{Cause, UpdateStatus};
        let body = br#"{"tag_name":"v99.0.0"}"#;
        assert!(matches!(
            classify_update_resp(200, true, body, VERSION),
            UpdateStatus::Available { .. }
        ));
        assert!(matches!(
            classify_update_resp(200, false, body, VERSION),
            UpdateStatus::Failed {
                cause: Cause::Response
            }
        ));
    }
}
