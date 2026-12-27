//! Split from main.rs (Neon review: 9 modules).
use super::*;

/// Localize a structured shortcut message (Neon4 A1). Exhaustive
/// match over ShortcutMessage: a new leg variant fails compilation
/// here until localized in all six languages. Existing _L templates
/// are reused where the baseline has one; variants with no baseline
/// template carry inline six-language text. OS error text (Io / err
/// args) passes through verbatim inside the localized frame.
#[cfg_attr(windows, allow(dead_code))]
pub(crate) fn localize_shortcut_message(
    lang: Lang,
    msg: &leg_update_pack::shortcut::ShortcutMessage,
) -> String {
    use leg_update_pack::shortcut::ShortcutMessage as M;
    let inl = |id: &str| {
        inline_template(lang, id)
            .map(|t| t.to_string())
            .unwrap_or_else(|| format!("<missing:{id}>"))
    };
    let tpl = |id: &str, args: &[&str]| pct_format(&inl(id), args);
    // Inline six-language fallback: [zh, zh-TW, en, ja, ru, fa].
    let six = |texts: [&str; 6], args: &[&str]| {
        let t = match lang {
            Lang::Zh => texts[0],
            Lang::ZhTw => texts[1],
            Lang::En => texts[2],
            Lang::Ja => texts[3],
            Lang::Ru => texts[4],
            Lang::Fa => texts[5],
        };
        pct_format(t, args)
    };
    let quoted = |v: &str| format!("'{v}'");
    // DS2: dynamic args (names/paths/OS errors) are untrusted
    // terminal input; strip control/OSC/bidi from the composed
    // message at this single boundary.
    let out = match msg {
        M::InvalidName { name } => tpl("L0056", &[&quoted(name)]),
        M::TargetExists { kind, path } => {
            use leg_update_pack::shortcut::ExistingKind as EK;
            let what = match kind {
                EK::Symlink => six(
                    [
                        "已存在的符号链接",
                        "已存在的符號連結",
                        "existing symlink",
                        "既存のシンボリックリンク",
                        "существующая символическая ссылка",
                        "پیوند نمادین موجود",
                    ],
                    &[],
                ),
                EK::Directory => six(
                    [
                        "已存在的目录",
                        "已存在的目錄",
                        "existing directory",
                        "既存のディレクトリ",
                        "существующий каталог",
                        "پوشه موجود",
                    ],
                    &[],
                ),
                EK::File => six(
                    [
                        "已存在的文件",
                        "已存在的檔案",
                        "existing file",
                        "既存のファイル",
                        "существующий файл",
                        "فایل موجود",
                    ],
                    &[],
                ),
            };
            tpl("L0057", &[&what, path])
        }
        M::PathHit { first, path } => {
            let suffix = if *first {
                six(
                    [
                        "（首个）",
                        "（首個）",
                        " (first)",
                        "（最初）",
                        " (первый)",
                        " (نخستین)",
                    ],
                    &[],
                )
            } else {
                String::new()
            };
            tpl("L0058", &[&suffix, path])
        }
        M::SystemPathHit { path } => tpl("L0059", &[path]),
        M::AcRiskFinding => tpl("L0060", &[&inl("L0047")]),
        M::AlreadyOwned { path } => tpl("L0061", &[path]),
        M::HomeNotAbsolute { path } => tpl("L0044", &[path]),
        M::SystemRootNotAbsolute { path } => tpl("L0045", &[path]),
        M::InvalidInstanceId { id } => tpl("L0046", &[&quoted(id)]),
        M::PermissionDeniedState { path } => tpl("L0048", &[path]),
        M::StateCorruptOverwrite { path } => tpl("L0070", &[path]),
        M::StateCorruptDelete { path } => tpl("L0135", &[path]),
        M::StateCorruptChange => tpl("L0113", &[""]),
        M::StateCorruptStatus { path } => tpl("L0113", &[path]),
        M::NoShortcuts { scope } => tpl("L0114", &[scope]),
        M::EmptyNames => inl("L0065"),
        M::DuplicateNames { names } => {
            let repr = format!(
                "[{}]",
                names
                    .iter()
                    .map(|n| format!("'{n}'"))
                    .collect::<Vec<_>>()
                    .join(", ")
            );
            tpl("L0066", &[&repr])
        }
        M::CancelledByUser => inl("L0139"),
        M::NonUtf8ManagedPath { path } => six(
            [
                "受管理路径不是有效的 UTF-8：%s",
                "受管理路徑不是有效的 UTF-8：%s",
                "Managed path is not valid UTF-8: %s",
                "管理パスが有効な UTF-8 ではありません: %s",
                "Управляемый путь не является корректным UTF-8: %s",
                "مسیر مدیریت‌شده UTF-8 معتبر نیست: %s",
            ],
            &[path],
        ),
        M::EntryNotInstalled { name } => tpl("L0115", &[&quoted(name)]),
        M::EntryAlreadyInstalled { name } => tpl("L0120", &[&quoted(name)]),
        M::NewNameSame { .. } => inl("L0119"),
        // S19-02: keep both paths in the diagnostic; L0124 alone
        // cannot show which directory diverged.
        M::ManagedPathMismatch {
            state_path,
            current,
        } => format!("{}: {} != {}", inl("L0124"), state_path, current),
        M::CannotReadLegacyLauncher => six(
            [
                "无法读取旧版启动器",
                "無法讀取舊版啟動器",
                "Cannot read legacy launcher",
                "旧ランチャーを読み取れません",
                "Не удалось прочитать старый лаунчер",
                "خواندن راه‌انداز قدیمی ممکن نیست",
            ],
            &[],
        ),
        M::AcRiskNotConfirmedInstall => tpl("L0082", &["ac"]),
        M::AcRiskNotConfirmedChange => inl("L0123"),
        M::Randomness => six(
            [
                "无法获得强随机数生成实例 ID",
                "無法取得強隨機數產生實例 ID",
                "Cannot obtain strong randomness for instance id",
                "インスタンス ID 用の強い乱数を取得できません",
                "Не удалось получить надёжную случайность для ID экземпляра",
                "دریافت تصادفی قوی برای شناسه نمونه ممکن نیست",
            ],
            &[],
        ),
        M::CannotReadSourceBinary { path } => tpl("L0068", &[path]),
        M::ExistingNotOurs { name } => tpl("L0088", &[name]),
        M::LauncherStartupCheck { name } => tpl("L0089", &[name]),
        M::LauncherStartupCheckOldKept { name } => six(
            [
                "%s：启动器未通过最小启动检查 (--help)，已保留旧入口",
                "%s：啟動器未通過最小啟動檢查 (--help)，已保留舊入口",
                "%s: launcher failed minimal startup check (--help); old entry kept",
                "%s: ランチャーが最小起動チェック (--help) に失敗しました。旧エントリを保持しました",
                "%s: лаунчер не прошёл минимальную проверку запуска (--help); старая запись сохранена",
                "%s: راه‌انداز در بررسی حداقلی راه‌اندازی (--help) ناموفق بود؛ ورودی قدیمی نگه داشته شد",
            ],
            &[name],
        ),
        M::ChangedDuringInstall { name } => tpl("L0090", &[name]),
        M::TargetAppeared { path } => tpl("L0051", &[path]),
        M::CannotWriteLauncherTemp { err } => {
            tpl("L0050", &[&localize_shortcut_message(lang, err)])
        }
        M::CannotSaveState { err } => tpl("L0095", &[&localize_shortcut_message(lang, err)]),
        M::CannotSaveStateAfterRemove { err } => {
            tpl("L0148", &[&localize_shortcut_message(lang, err)])
        }
        M::CannotSaveTransitionState {
            err,
            new,
            old,
            rolled_back,
        } => {
            let e = localize_shortcut_message(lang, err);
            if *rolled_back {
                tpl("L0128", &[&e, new, old])
            } else {
                tpl(
                    "L0127",
                    &[
                        &e,
                        new,
                        &six(
                            [
                                "删除前重验失败",
                                "刪除前重驗失敗",
                                "pre-delete re-check failed",
                                "削除前再確認に失敗",
                                "повторная проверка перед удалением не пройдена",
                                "بازبینی پیش از حذف ناموفق بود",
                            ],
                            &[],
                        ),
                    ],
                )
            }
        }
        M::CannotSaveFinalState { err } => tpl("L0132", &[&localize_shortcut_message(lang, err)]),
        M::OldEntryPreDeleteRecheck { old, path } => tpl("L0131", &[path, old]),
        M::OutsideLauncherDir { name, path } => tpl("L0140", &[name, path]),
        // S19-01: surface the re-check failure reason like the
        // other recheck/remove/rollback variants do.
        M::PreDeleteRecheck { name, path, why } => {
            let base = tpl("L0141", &[name, path]);
            if why.trim().is_empty() {
                base
            } else {
                format!("{base}: {why}")
            }
        }
        M::ManagedHashMismatch { path } => tpl("L0146", &[path]),
        M::CannotRemoveStateFile { path, err } => tpl("L0147", &[path, err]),
        M::CacheResidual { path, files } => tpl("L0184", &[path, files]),
        M::CacheCleanFailed { path, err } => tpl("L0185", &[path, err]),
        M::ConflictsRemain { names } => tpl("L0081", &[&names.join(", ")]),
        M::NoEntriesLeft => inl("L0083"),
        M::CannotRemoveDropped { path, why } => tpl("L0094", &[path, why]),
        M::RollbackIncomplete { name, path, why } => tpl("L0093", &[name, path, why]),
        M::ChangeRollbackIncomplete { path, why } => tpl("L0126", &[path, why]),
        M::CannotCreateLockFile { path, err } => tpl("L0062", &[path, err]),
        M::CannotLockState { path } => tpl(
            "L0063",
            &[
                path,
                &six(
                    [
                        "无法锁定",
                        "無法鎖定",
                        "lock failed",
                        "ロック失敗",
                        "не удалось заблокировать",
                        "قفل ناموفق بود",
                    ],
                    &[],
                ),
            ],
        ),
        M::FlockFailed => six(
            [
                "文件锁定失败 (flock)",
                "檔案鎖定失敗 (flock)",
                "flock failed",
                "ファイルロック (flock) に失敗しました",
                "Не удалось выполнить flock",
                "قفل فایل (flock) ناموفق بود",
            ],
            &[],
        ),
        M::NewManagedStartupCheck => inl("L0086"),
        M::CannotBackUpManaged { err } => six(
            [
                "无法备份受管理副本：%s",
                "無法備份受管理副本：%s",
                "Cannot back up managed copy: %s",
                "管理コピーをバックアップできません: %s",
                "Не удалось создать резервную копию управляемой копии: %s",
                "پشتیبان‌گیری از نسخه مدیریت‌شده ممکن نیست: %s",
            ],
            &[err],
        ),
        M::Io { err } => err.clone(),
        M::Named { name, inner } => {
            format!("{name}: {}", localize_shortcut_message(lang, inner))
        }
    };
    report::strip_cc(&out).replace(['\u{2028}', '\u{2029}'], " ")
}

pub(crate) fn cmd_shortcut(app: &App, action: &str) -> i32 {
    // Baseline self-audit2 P-1: flags this action does not consume
    // are refused (rc=2, nothing changed) instead of silently
    // ignored -- `remove --names x` used to delete every entry.
    let allowed: &[&str] = match action {
        "install" => &["names", "accept_ac_risk"],
        "change" => &["old_name", "new_name", "accept_ac_risk"],
        _ => &[],
    };
    let given: [(&str, &str, bool); 4] = [
        ("names", "--names", app.args.names.is_some()),
        ("old_name", "--old-name", app.args.old_name.is_some()),
        ("new_name", "--new-name", app.args.new_name.is_some()),
        (
            "accept_ac_risk",
            "--accept-ac-risk",
            app.args.accept_ac_risk,
        ),
    ];
    let bad: Vec<&str> = given
        .iter()
        .filter(|(f, _, present)| *present && !allowed.contains(f))
        .map(|(_, flag, _)| *flag)
        .collect();
    if !bad.is_empty() {
        let tpl = inline_template(app.lang, "L0182").unwrap_or("<missing:L0182>");
        eprintln!("{}", pct_format(tpl, &[action, &bad.join(", ")]));
        return 2;
    }
    #[cfg(not(unix))]
    {
        // Windows: baseline gate, rc=2, creates nothing. status+json
        // emits the JSON error shape; everything else stderr.
        let msg = inline_template(app.lang, "L0034")
            .unwrap_or("Command shortcut management only supports Linux and macOS, not Windows.")
            .to_string();
        if matches!(action, "install" | "change" | "remove") && app.args.json {
            let tpl = inline_template(app.lang, "L0169").unwrap_or("");
            eprintln!("{}", pct_format(tpl, &[action]));
            return 2;
        }
        if action == "status" && app.args.json {
            let scope = if app.args.system { "system" } else { "user" };
            println!("{}", py_dumps(&json!({"scope": scope, "error": msg})));
            return 2;
        }
        eprintln!("{msg}");
        2
    }
    #[cfg(unix)]
    {
        cmd_shortcut_unix(app, action)
    }
}
#[cfg(unix)]
fn cmd_shortcut_unix(app: &App, action: &str) -> i32 {
    use leg_update_pack::shortcut as sc;
    let lang = app.lang;
    let inl = |id: &str| {
        inline_template(lang, id)
            .map(|t| t.to_string())
            .unwrap_or_else(|| format!("<missing:{id}>"))
    };
    if matches!(action, "install" | "change" | "remove") && app.args.json {
        eprintln!("{}", pct_format(&inl("L0169"), &[action]));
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
        .filter(|v| !v.is_empty())
        .map(std::path::PathBuf::from);
    let source = std::env::current_exe().ok();
    let scope = if app.args.system {
        sc::Scope::System
    } else {
        sc::Scope::User
    };
    let interactive = interactive_available();
    let confirm = |prompt: leg_update_pack::shortcut::ConfirmPrompt| -> bool {
        // Typed prompt (Neon5 A1): exhaustive match, six-language,
        // no English passthrough branch.
        let shown = match &prompt {
            leg_update_pack::shortcut::ConfirmPrompt::AcRisk => {
                format!("{} [y/N]: ", pct_format(&inl("L0121"), &[&inl("L0047")]))
            }
            leg_update_pack::shortcut::ConfirmPrompt::RemoveAll { entries } => {
                let repr = format!(
                    "[{}]",
                    entries
                        .iter()
                        .map(|n| format!("'{n}'"))
                        .collect::<Vec<_>>()
                        .join(", ")
                );
                pct_format(&inl("L0138"), &[&repr])
            }
        };
        match read_line_prompt(&shown) {
            Some(line) => matches!(line.trim().to_lowercase().as_str(), "y" | "yes"),
            None => false,
        }
    };
    // Install conflict interaction (baseline L0072-L0081): the leg
    // owns the loop; this closure only renders/reads. Cancel text
    // (L0077/L0079) is printed by the install report via
    // CancelledByUser, matching baseline error reporting.
    let conflict = |prompt: sc::ConflictPrompt| -> sc::ConflictReply {
        use sc::{ConflictNotice, ConflictPrompt, ConflictReply};
        match prompt {
            ConflictPrompt::Present { blocked, risk } => {
                println!("{}", inl("L0072"));
                for (nm, findings) in &blocked {
                    let text = findings
                        .iter()
                        .map(|f| localize_shortcut_message(lang, f))
                        .collect::<Vec<_>>()
                        .join("; ");
                    println!("  {nm}: {text}");
                }
                for nm in &risk {
                    println!("{}", pct_format(&inl("L0073"), &[nm, &inl("L0047")]));
                }
                ConflictReply::Ack
            }
            ConflictPrompt::Choose { risk_unconfirmed } => {
                println!("{}", inl("L0074"));
                if risk_unconfirmed {
                    println!("{}", inl("L0075"));
                }
                let ask = inline_conditional(lang, "L0076")
                    .map(|(_, then, els)| if risk_unconfirmed { then } else { els }.to_string())
                    .unwrap_or_else(|| inl("L0076"));
                match read_line_prompt(&ask) {
                    None => ConflictReply::Eof,
                    Some(line) => match line.trim() {
                        "1" => ConflictReply::Choice(1),
                        "2" => ConflictReply::Choice(2),
                        "3" => ConflictReply::Choice(3),
                        "4" => ConflictReply::Choice(4),
                        _ => ConflictReply::Choice(0),
                    },
                }
            }
            ConflictPrompt::CustomName { for_name } => {
                let ask = pct_format(&inl("L0078"), &[&for_name]);
                ConflictReply::Name(read_line_prompt(&ask))
            }
            ConflictPrompt::Notice(notice) => {
                match notice {
                    ConflictNotice::AcRisk { name } => {
                        println!("{}", pct_format(&inl("L0073"), &[&name, &inl("L0047")]));
                    }
                    ConflictNotice::DuplicateName { name } => {
                        println!("{}", pct_format(&inl("L0080"), &[&name]));
                    }
                    ConflictNotice::CustomBlocked { name, findings } => {
                        let text = findings
                            .iter()
                            .map(|f| localize_shortcut_message(lang, f))
                            .collect::<Vec<_>>()
                            .join("; ");
                        println!("  {name}: {text}");
                    }
                    ConflictNotice::InvalidInput => {
                        println!("{}", t(lang, "invalid_input"));
                    }
                }
                ConflictReply::Ack
            }
        }
    };
    match action {
        "status" => {
            let (doc, rc, status_err) =
                sc::status_doc_with_error(scope, None, sysroot.as_deref(), VERSION, None, None);
            if app.args.json {
                println!("{}", py_dumps(&doc));
                return rc;
            }
            if let Some(err) = &status_err {
                println!("{}", localize_shortcut_message(lang, err));
                return rc;
            }
            // DS2: status fields are paths/names from disk state;
            // sanitize before terminal output.
            let g = |k: &str| report::strip_cc(doc.get(k).and_then(|v| v.as_str()).unwrap_or(""));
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
                // M19: installed_version / managed_script fields
                // come from on-disk state like every other status
                // field; they were printed raw (terminal escape
                // injection via a tampered state file).
                println!("  {}: {}", inl("L0106"), report::strip_cc(v));
                println!("  {}: {}", inl("L0107"), g("running_version"));
                if doc.get("version_mismatch").and_then(|v| v.as_bool()) == Some(true) {
                    println!("  {}", inl("L0108"));
                }
            }
            if let Some(ms) = doc.get("managed_script") {
                println!(
                    "  {}: {} ({})",
                    inl("L0109"),
                    report::strip_cc(ms.get("path").and_then(|v| v.as_str()).unwrap_or("")),
                    report::strip_cc(ms.get("status").and_then(|v| v.as_str()).unwrap_or(""))
                );
            }
            for e in &entries {
                println!(
                    "  {}: {} ({})",
                    report::strip_cc(e.get("name").and_then(|v| v.as_str()).unwrap_or("")),
                    report::strip_cc(e.get("path").and_then(|v| v.as_str()).unwrap_or("")),
                    report::strip_cc(e.get("status").and_then(|v| v.as_str()).unwrap_or(""))
                );
                if let Some(ws) = e.get("warnings").and_then(|v| v.as_array()) {
                    for w in ws {
                        let wp_owned =
                            report::strip_cc(w.get("path").and_then(|v| v.as_str()).unwrap_or(""));
                        let wp = wp_owned.as_str();
                        match w.get("kind").and_then(|v| v.as_str()) {
                            Some("target_foreign") => println!(
                                "    {}",
                                pct_format(
                                    &inl("L0111"),
                                    &[
                                        &report::strip_cc(
                                            e.get("name").and_then(|v| v.as_str()).unwrap_or(""),
                                        ),
                                        wp,
                                    ]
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
                conflict: if interactive { Some(&conflict) } else { None },
            });
            if !res.installed.is_empty() {
                println!(
                    "{}",
                    pct_format(&inl("L0163"), &[&res.installed.join(", ")])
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
                println!("{}", pct_format(&inl("L0164"), &[&data_dir]));
                if res.degraded {
                    println!("{}", inl("L0165"));
                }
                let in_path = paths
                    .as_ref()
                    .map(|p| sc::bin_in_path(&p.bin_dir))
                    .unwrap_or(false);
                if !in_path {
                    println!("{}", pct_format(&inl("L0166"), &[&bin_dir]));
                } else {
                    println!("{}", inl("L0167"));
                }
            }
            for e in &res.errors {
                println!("  {}", localize_shortcut_message(lang, e));
            }
            if !res.failed.is_empty() {
                println!("{}", pct_format(&inl("L0168"), &[&res.failed.join(", ")]));
            }
            res.rc
        }
        "change" => {
            let mut old = app.args.old_name.clone().unwrap_or_default();
            let mut new = app.args.new_name.clone().unwrap_or_default();
            if old.is_empty() || new.is_empty() {
                if !interactive {
                    eprintln!("{}", inl("L0172"));
                    return 2;
                }
                let ask = |label: &str| -> String {
                    read_line_prompt(&format!("{label}: "))
                        .unwrap_or_default()
                        .trim()
                        .to_string()
                };
                if old.is_empty() {
                    old = ask(inl("L0170").trim_end());
                }
                if new.is_empty() {
                    new = ask(inl("L0171").trim_end());
                }
                if old.is_empty() || new.is_empty() {
                    eprintln!("{}", inl("L0172"));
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
                println!("{}", pct_format(&inl("L0173"), &[&old, &new]));
                0
            } else {
                for e in &res.errors {
                    println!("  {}", localize_shortcut_message(lang, e));
                }
                res.rc
            }
        }
        "remove" => {
            let res = sc::remove(
                scope,
                None,
                sysroot.as_deref(),
                if interactive { Some(&confirm) } else { None },
            );
            if res.ok {
                let removed = if res.removed.is_empty() {
                    inl("L0175")
                } else {
                    res.removed.join(", ")
                };
                println!("{}", pct_format(&inl("L0174"), &[&removed]));
                if res.removed.is_empty() {
                    for e in &res.errors {
                        println!("  {}", localize_shortcut_message(lang, e));
                    }
                }
            } else {
                for e in &res.errors {
                    println!("  {}", localize_shortcut_message(lang, e));
                }
            }
            res.rc
        }
        _ => 2,
    }
}

/// Menu-13 remove output (baseline _shortcut_menu): removed ->
/// Removed line; nothing installed -> single No-shortcuts line;
/// errors only on failure. Interactive confirm always applies.
#[cfg(unix)]
pub(crate) fn cmd_shortcut_menu_remove(app: &App) -> i32 {
    use leg_update_pack::shortcut as sc;
    let lang = app.lang;
    let inl = |id: &str| {
        inline_template(lang, id)
            .map(|t| t.to_string())
            .unwrap_or_else(|| format!("<missing:{id}>"))
    };
    let sysroot = std::env::var("ACHECK_SYSROOT")
        .ok()
        .filter(|v| !v.is_empty())
        .map(std::path::PathBuf::from);
    let scope = if app.args.system {
        sc::Scope::System
    } else {
        sc::Scope::User
    };
    let confirm = |prompt: sc::ConfirmPrompt| -> bool {
        let shown = match &prompt {
            sc::ConfirmPrompt::RemoveAll { entries } => {
                let repr = format!(
                    "[{}]",
                    entries
                        .iter()
                        .map(|n| format!("'{n}'"))
                        .collect::<Vec<_>>()
                        .join(", ")
                );
                pct_format(&inl("L0138"), &[&repr])
            }
            sc::ConfirmPrompt::AcRisk => {
                format!("{} [y/N]: ", pct_format(&inl("L0121"), &[&inl("L0047")]))
            }
        };
        match read_line_prompt(&shown) {
            Some(line) => matches!(line.trim().to_lowercase().as_str(), "y" | "yes"),
            None => false,
        }
    };
    let res = sc::remove(scope, None, sysroot.as_deref(), Some(&confirm));
    if res.ok {
        if res.removed.is_empty() {
            println!("{}", inl("L0162"));
        } else {
            println!("{}", pct_format(&inl("L0161"), &[&res.removed.join(", ")]));
        }
    } else {
        for e in &res.errors {
            println!("  {}", localize_shortcut_message(lang, e));
        }
    }
    res.rc
}
// M12: no not(unix) stub — the only caller is the unix menu
// loop, so the stub was dead code on Windows (clippy -D warnings).

/// 200 + complete body only may classify; a truncated 200 is a
/// response failure, never "latest"/"available" from partial JSON.
pub(crate) fn classify_update_resp(
    status: u16,
    complete: bool,
    body: &[u8],
    version: &str,
) -> leg_update_pack::update::UpdateStatus {
    use leg_update_pack::update::{Cause, UpdateStatus, classify_github_latest};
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
/// F-28: classify a transport error string (reqwest source chain
/// joined by the transport) plus the elapsed wall time: an error
/// surfacing at/after the 8s deadline is a timeout even when the
/// message only says "deadline exceeded" / "error sending request".
pub(crate) fn classify_update_error(e: &str, elapsed: Duration) -> leg_update_pack::update::Cause {
    use leg_update_pack::update::Cause;
    let low = e.to_lowercase();
    if elapsed >= Duration::from_secs(leg_update_pack::update::DEADLINE_SECS)
        || low.contains("timed out")
        || low.contains("timeout")
        || low.contains("deadline")
    {
        Cause::Timeout
    } else if low.contains("dns")
        || low.contains("resolve")
        || low.contains("failed to lookup")
        || low.contains("name resolution")
        || low.contains("nodename")
        || low.contains("no such host")
    {
        Cause::Dns
    } else if low.contains("connect") || low.contains("connection") {
        Cause::Connection
    } else {
        Cause::Unknown
    }
}
pub(crate) fn check_update(app: &App) {
    use leg_update_pack::update::{
        Cause, DEADLINE_SECS, GITHUB_LATEST_URL, UpdateStatus, user_agent,
    };
    let mut req =
        HttpRequest::get(GITHUB_LATEST_URL.to_string()).header("User-Agent", &user_agent(VERSION));
    req.timeout = Duration::from_secs(DEADLINE_SECS);
    req.attempts = 1;
    req.use_cache = false;
    let t0 = std::time::Instant::now();
    let status = match app.client.get_raw(&req) {
        Ok(resp) if resp.status == 200 => {
            classify_update_resp(resp.status, resp.complete, &resp.body, VERSION)
        }
        Ok(resp) => UpdateStatus::Failed {
            cause: Cause::Http(resp.status),
        },
        Err(e) => UpdateStatus::Failed {
            cause: classify_update_error(&e, t0.elapsed()),
        },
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
    use leg_update_pack::shortcut::ShortcutMessage as M;

    fn all_messages() -> Vec<M> {
        vec![
            M::InvalidName { name: "Bad".into() },
            M::TargetExists {
                kind: leg_update_pack::shortcut::ExistingKind::File,
                path: "/p/ac".into(),
            },
            M::TargetExists {
                kind: leg_update_pack::shortcut::ExistingKind::Symlink,
                path: "/p/%s".into(),
            },
            M::TargetExists {
                kind: leg_update_pack::shortcut::ExistingKind::Directory,
                path: "/p/%s".into(),
            },
            M::PathHit {
                first: true,
                path: "/usr/bin/ac".into(),
            },
            M::PathHit {
                first: false,
                path: "/opt/bin/ac".into(),
            },
            M::SystemPathHit {
                path: "/usr/bin/ac".into(),
            },
            M::AcRiskFinding,
            M::AlreadyOwned {
                path: "/p/ac".into(),
            },
            M::HomeNotAbsolute { path: "rel".into() },
            M::SystemRootNotAbsolute { path: "rel".into() },
            M::InvalidInstanceId { id: "!!".into() },
            M::PermissionDeniedState {
                path: "/s.json".into(),
            },
            M::StateCorruptOverwrite {
                path: "/s.json".into(),
            },
            M::StateCorruptDelete {
                path: "/s.json".into(),
            },
            M::StateCorruptChange,
            M::StateCorruptStatus {
                path: "/s.json".into(),
            },
            M::NoShortcuts {
                scope: "user".into(),
            },
            M::EmptyNames,
            M::DuplicateNames {
                names: vec!["ac".into(), "ac".into()],
            },
            M::CancelledByUser,
            M::NonUtf8ManagedPath {
                path: "/p/x".into(),
            },
            M::EntryNotInstalled { name: "ac".into() },
            M::EntryAlreadyInstalled { name: "ac".into() },
            M::NewNameSame { name: "ac".into() },
            M::ManagedPathMismatch {
                state_path: "/a".into(),
                current: "/b".into(),
            },
            M::CannotReadLegacyLauncher,
            M::AcRiskNotConfirmedInstall,
            M::AcRiskNotConfirmedChange,
            M::Randomness,
            M::CannotReadSourceBinary {
                path: "/tmp/x".into(),
            },
            M::ExistingNotOurs { name: "ac".into() },
            M::LauncherStartupCheck { name: "ac".into() },
            M::LauncherStartupCheckOldKept { name: "ac".into() },
            M::ChangedDuringInstall { name: "ac".into() },
            M::TargetAppeared {
                path: "/p/ac".into(),
            },
            M::CannotWriteLauncherTemp {
                err: Box::new(M::Io {
                    err: "EACCES".into(),
                }),
            },
            M::CannotSaveState {
                err: Box::new(M::Io {
                    err: "EACCES".into(),
                }),
            },
            M::CannotSaveStateAfterRemove {
                err: Box::new(M::Io {
                    err: "EACCES".into(),
                }),
            },
            M::CannotSaveTransitionState {
                err: Box::new(M::Io {
                    err: "EACCES".into(),
                }),
                new: "new1".into(),
                old: "old1".into(),
                rolled_back: true,
            },
            M::CannotSaveTransitionState {
                err: Box::new(M::Io {
                    err: "EACCES".into(),
                }),
                new: "new1".into(),
                old: "old1".into(),
                rolled_back: false,
            },
            M::CannotSaveFinalState {
                err: Box::new(M::Io {
                    err: "EACCES".into(),
                }),
            },
            M::OldEntryPreDeleteRecheck {
                old: "ac".into(),
                path: "/p/ac".into(),
            },
            M::OutsideLauncherDir {
                name: "ac".into(),
                path: "/p/ac".into(),
            },
            M::PreDeleteRecheck {
                name: "ac".into(),
                path: "/p/ac".into(),
                why: "recheck".into(),
            },
            M::ManagedHashMismatch {
                path: "/p/managed".into(),
            },
            M::CannotRemoveStateFile {
                path: "/s.json".into(),
                err: "EACCES".into(),
            },
            M::CannotCreateLockFile {
                path: "/s.lock".into(),
                err: "EACCES".into(),
            },
            M::CannotLockState {
                path: "/s.json".into(),
            },
            M::FlockFailed,
            M::NewManagedStartupCheck,
            M::CannotBackUpManaged {
                err: "EACCES".into(),
            },
            M::CacheResidual {
                path: "/c".into(),
                files: "x.pyc".into(),
            },
            M::CacheCleanFailed {
                path: "/c".into(),
                err: "EACCES".into(),
            },
            M::ConflictsRemain {
                names: vec!["ac".into()],
            },
            M::NoEntriesLeft,
            M::CannotRemoveDropped {
                path: "/p/ac".into(),
                why: "recheck".into(),
            },
            M::RollbackIncomplete {
                name: "ac".into(),
                path: "/p/ac".into(),
                why: "recheck".into(),
            },
            M::ChangeRollbackIncomplete {
                path: "/p/ac".into(),
                why: "recheck".into(),
            },
            M::Io {
                err: "Permission denied (os error 13)".into(),
            },
            M::named(
                "ac",
                M::TargetAppeared {
                    path: "/p/ac".into(),
                },
            ),
        ]
    }

    /// Neon4 A1: every variant renders non-empty in all six
    /// languages, and non-English renderings are not the English
    /// canonical text (Io verbatim passthrough excepted).
    #[test]
    fn shortcut_messages_localize_six_lang() {
        for msg in all_messages() {
            let en = localize_shortcut_message(Lang::En, &msg);
            assert!(!en.trim().is_empty(), "{msg:?} en empty");
            assert!(!en.contains("<?>"), "{msg:?} en placeholder leak: {en}");
            // S19-03: a template missing in one language renders
            // "<missing:Lxxxx>", which is non-empty and has no <?>.
            assert!(
                !en.contains("<missing:"),
                "{msg:?} en missing template: {en}"
            );
            for lang in Lang::ALL {
                let m = localize_shortcut_message(lang, &msg);
                assert!(!m.trim().is_empty(), "{msg:?} {lang:?} empty");
                assert!(!m.contains("<?>"), "{msg:?} {lang:?} placeholder leak: {m}");
                assert!(
                    !m.contains("<missing:"),
                    "{msg:?} {lang:?} missing template: {m}"
                );
                if lang != Lang::En && !matches!(msg, M::Io { .. }) {
                    assert_ne!(m, en, "{msg:?} {lang:?} leaked English: {m}");
                }
            }
        }
        // OS errors pass through verbatim in every language.
        for lang in Lang::ALL {
            assert_eq!(
                localize_shortcut_message(
                    lang,
                    &M::Io {
                        err: "Permission denied (os error 13)".into()
                    }
                ),
                "Permission denied (os error 13)"
            );
        }
    }

    /// Neon5 A1: an arg literally containing %s must survive
    /// pct_format verbatim (not be re-substituted / leak <?>),
    /// in every language, for path- and name-carrying variants.
    #[test]
    fn neon5_pct_s_args_stay_literal_six_lang() {
        use leg_update_pack::shortcut::ExistingKind as EK;
        // S19-04: assert the full literal argument, not just "%s"
        // (an unsubstituted template placeholder also contains %s).
        let msgs: [(M, &str); 5] = [
            (
                M::TargetExists {
                    kind: EK::Symlink,
                    path: "/p/%s".into(),
                },
                "/p/%s",
            ),
            (
                M::TargetExists {
                    kind: EK::Directory,
                    path: "/p/%s".into(),
                },
                "/p/%s",
            ),
            (
                M::InvalidName {
                    name: "name_%s_test".into(),
                },
                "name_%s_test",
            ),
            (
                M::EntryNotInstalled {
                    name: "name_%s_test".into(),
                },
                "name_%s_test",
            ),
            (
                M::ManagedHashMismatch {
                    path: "/p/%s/acheck.py".into(),
                },
                "/p/%s/acheck.py",
            ),
        ];
        for (msg, literal) in &msgs {
            for lang in Lang::ALL {
                let m = localize_shortcut_message(lang, msg);
                assert!(
                    m.contains(literal),
                    "{msg:?} {lang:?} lost literal {literal}: {m}"
                );
                assert!(!m.contains("<?>"), "{msg:?} {lang:?} placeholder leak: {m}");
                assert!(
                    !m.contains("<missing:"),
                    "{msg:?} {lang:?} missing template: {m}"
                );
            }
        }
        // Symlink vs directory wording actually differs per language.
        for lang in Lang::ALL {
            let link = localize_shortcut_message(lang, &msgs[0].0);
            let dir = localize_shortcut_message(lang, &msgs[1].0);
            assert_ne!(link, dir, "{lang:?} symlink/directory identical: {link}");
        }
    }

    #[test]
    fn astra_s19_diagnostics_keep_reason_and_paths() {
        for lang in Lang::ALL {
            let m = localize_shortcut_message(
                lang,
                &M::PreDeleteRecheck {
                    name: "ac".into(),
                    path: "/p/ac".into(),
                    why: "inode-changed-xyz".into(),
                },
            );
            assert!(m.contains("inode-changed-xyz"), "{lang:?}: {m}");
            let m = localize_shortcut_message(
                lang,
                &M::ManagedPathMismatch {
                    state_path: "/state/dir".into(),
                    current: "/current/dir".into(),
                },
            );
            assert!(
                m.contains("/state/dir") && m.contains("/current/dir"),
                "{lang:?}: {m}"
            );
        }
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

    #[test]
    fn neon10_classify_update_error_deadline_and_chain() {
        use leg_update_pack::update::Cause;
        assert_eq!(
            classify_update_error("error sending request", Duration::from_secs(8)),
            Cause::Timeout
        );
        assert_eq!(
            classify_update_error(
                "error sending request: client error (Connect): dns error: failed to lookup address information",
                Duration::from_secs(1)
            ),
            Cause::Dns
        );
        assert_eq!(
            classify_update_error(
                "error sending request: tcp connect error: Connection refused",
                Duration::from_secs(1)
            ),
            Cause::Connection
        );
        assert_eq!(
            classify_update_error("deadline exceeded", Duration::from_secs(1)),
            Cause::Timeout
        );
    }
}
