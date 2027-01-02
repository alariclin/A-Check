#![cfg(unix)]
use leg_update_pack::shortcut::*;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;

fn tmpdir(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("legd-sc-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// Fake managed binary: a shell script answering --help with rc 0.
fn fake_source(dir: &std::path::Path) -> PathBuf {
    let p = dir.join("acheck-fake");
    std::fs::write(&p, "#!/bin/sh\necho help\n").unwrap();
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
    p
}

/// Test-local dispatch over the structured leg API (the leg's old
/// English cmd_shortcut duplicate CLI was deleted; integration owns
/// CLI rendering). Returns (stdout-ish, stderr-ish, rc) so existing
/// assertions keep reading naturally.
struct Cmd<'a> {
    action: &'a str,
    json: bool,
    names: Option<Vec<String>>,
    accept_ac_risk: bool,
    old_name: Option<&'a str>,
    new_name: Option<&'a str>,
    running_version: &'a str,
    home: &'a std::path::Path,
    src: &'a std::path::Path,
    path_dirs: Option<Vec<PathBuf>>,
    confirm: Option<&'a dyn Fn(ConfirmPrompt) -> bool>,
    conflict: Option<&'a dyn Fn(ConflictPrompt) -> ConflictReply>,
}

fn cmd<'a>(action: &'a str, home: &'a std::path::Path, src: &'a std::path::Path) -> Cmd<'a> {
    Cmd {
        action,
        json: false,
        names: None,
        accept_ac_risk: true,
        old_name: None,
        new_name: None,
        running_version: "4.17.16",
        home,
        src,
        path_dirs: Some(vec![]),
        confirm: None,
        conflict: None,
    }
}

fn fmt_errors(res: &OpResult) -> String {
    res.errors.iter().map(|e| format!("  {e}\n")).collect()
}

fn cmd_shortcut(a: &Cmd) -> (String, String, i32) {
    match a.action {
        "install" => {
            let res = install(&InstallOpts {
                names: a.names.clone(),
                scope: Scope::User,
                accept_ac_risk: a.accept_ac_risk,
                home: Some(a.home),
                sysroot: None,
                source_path: Some(a.src),
                running_version: a.running_version,
                path_dirs: a.path_dirs.clone(),
                system_dirs: Some(vec![]),
                conflict: a.conflict,
            });
            let mut out = String::new();
            if !res.installed.is_empty() {
                out += &format!("Installed: {}\n", res.installed.join(", "));
            }
            out += &fmt_errors(&res);
            (out, String::new(), res.rc)
        }
        "status" => {
            let (doc, rc) = status_doc(
                Scope::User,
                Some(a.home),
                None,
                a.running_version,
                a.path_dirs.as_deref(),
                Some(&[]),
            );
            if a.json {
                (doc.to_string() + "\n", String::new(), rc)
            } else {
                (format!("{doc}\n"), String::new(), rc)
            }
        }
        "change" => {
            let (old, new) = match (a.old_name, a.new_name) {
                (Some(o), Some(n)) => (o, n),
                _ => {
                    return (
                        String::new(),
                        "Rename needs both --old-name and --new-name\n".into(),
                        2,
                    );
                }
            };
            let res = change(
                old,
                new,
                Scope::User,
                a.accept_ac_risk,
                Some(a.home),
                None,
                a.path_dirs.as_deref(),
                Some(&[]),
                a.confirm,
            );
            if res.ok {
                (format!("Renamed: {old} -> {new}\n"), String::new(), 0)
            } else {
                (fmt_errors(&res), String::new(), res.rc)
            }
        }
        "remove" => {
            let res = remove(Scope::User, Some(a.home), None, a.confirm);
            let mut out = String::new();
            if res.ok {
                out += &format!(
                    "Removed: {}\n",
                    if res.removed.is_empty() {
                        "none".to_string()
                    } else {
                        res.removed.join(", ")
                    }
                );
            }
            out += &fmt_errors(&res);
            (out, String::new(), res.rc)
        }
        _ => (String::new(), String::new(), 2),
    }
}

#[test]
fn install_status_change_remove_cycle() {
    let home = tmpdir("cycle");
    let src = fake_source(&home);

    let (out, _, rc) = cmd_shortcut(&cmd("install", &home, &src));
    assert_eq!(rc, 0, "{out}");
    let bin = home.join(".local/bin");
    assert!(bin.join("acheck").exists() && bin.join("ac").exists());
    // Launcher actually runs.
    let st = std::process::Command::new(bin.join("acheck"))
        .arg("--help")
        .output()
        .unwrap();
    assert!(st.status.success());

    let mut a = cmd("status", &home, &src);
    a.json = true;
    let (out, _, rc) = cmd_shortcut(&a);
    assert_eq!(rc, 0, "{out}");
    let doc: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(doc["scope"], "user");
    assert_eq!(doc["installed"], true);
    assert_eq!(doc["installed_version"], "4.17.16");
    assert_eq!(doc["version_mismatch"], false);
    assert_eq!(doc["managed_script"]["status"], "OK");
    assert_eq!(doc["entries"].as_array().unwrap().len(), 2);
    assert!(
        doc["entries"]
            .as_array()
            .unwrap()
            .iter()
            .all(|e| e["status"] == "OK")
    );

    // Re-install (update) is idempotent.
    let (_, _, rc) = cmd_shortcut(&cmd("install", &home, &src));
    assert_eq!(rc, 0);

    // Rename ac -> ac2.
    let mut a = cmd("change", &home, &src);
    a.old_name = Some("ac");
    a.new_name = Some("ac2");
    let (out, _, rc) = cmd_shortcut(&a);
    assert_eq!(rc, 0, "{out}");
    assert!(!bin.join("ac").exists() && bin.join("ac2").exists());

    // Remove cleans launchers + managed + state.
    let (out, _, rc) = cmd_shortcut(&cmd("remove", &home, &src));
    assert_eq!(rc, 0, "{out}");
    assert!(!bin.join("acheck").exists() && !bin.join("ac2").exists());
    assert!(
        !home
            .join(".local/share/acheck/shortcut-state.json")
            .exists()
    );
    assert!(!home.join(".local/share/acheck/acheck-bin").exists());
    // audit3 E-7: no empty managed dir left behind.
    assert!(!home.join(".local/share/acheck").exists());

    // Remove again: ok, none.
    let (out, _, rc) = cmd_shortcut(&cmd("remove", &home, &src));
    assert_eq!(rc, 0, "{out}");
    assert!(out.contains("Removed: none"), "{out}");
}

#[test]
fn ac_risk_gate_and_name_rules() {
    let home = tmpdir("acrisk");
    let src = fake_source(&home);
    let mut a = cmd("install", &home, &src);
    a.accept_ac_risk = false; // non-interactive, no confirm callback
    let (out, _, rc) = cmd_shortcut(&a);
    assert_ne!(rc, 0, "{out}");
    assert!(out.contains("ac risk not confirmed"), "{out}");
    // acheck alone installs without the gate.
    let mut a = cmd("install", &home, &src);
    a.accept_ac_risk = false;
    a.names = Some(vec!["acheck".into()]);
    let (_, _, rc) = cmd_shortcut(&a);
    assert_eq!(rc, 0);

    assert!(!valid_name("echo")); // shell builtin
    assert!(!valid_name("Ac")); // uppercase
    assert!(!valid_name("1ac"));
    assert!(!valid_name(""));
    assert!(valid_name("a-check_2"));
    assert!(!valid_instance_id("a b;rm"));
    assert!(valid_instance_id("abc-DEF_123"));
}

#[test]
fn foreign_target_and_path_hit_block() {
    let home = tmpdir("foreign");
    let src = fake_source(&home);
    let bin = home.join(".local/bin");
    std::fs::create_dir_all(&bin).unwrap();
    std::fs::write(bin.join("acheck"), "someone else").unwrap();
    let mut a = cmd("install", &home, &src);
    a.names = Some(vec!["acheck".into()]);
    let (out, _, rc) = cmd_shortcut(&a);
    assert_ne!(rc, 0, "{out}");
    assert_eq!(
        std::fs::read_to_string(bin.join("acheck")).unwrap(),
        "someone else"
    );

    // PATH hit elsewhere blocks too.
    let home2 = tmpdir("pathhit");
    let src2 = fake_source(&home2);
    let other = home2.join("otherbin");
    std::fs::create_dir_all(&other).unwrap();
    let hit = other.join("acheck");
    std::fs::write(&hit, "#!/bin/sh\n").unwrap();
    std::fs::set_permissions(&hit, std::fs::Permissions::from_mode(0o755)).unwrap();
    let mut a = cmd("install", &home2, &src2);
    a.names = Some(vec!["acheck".into()]);
    a.path_dirs = Some(vec![other]);
    let (out, _, rc) = cmd_shortcut(&a);
    assert_ne!(rc, 0, "{out}");
    assert!(out.contains("PATH hit"), "{out}");
}

#[test]
fn tampered_launcher_kept_on_remove_and_corrupt_state() {
    let home = tmpdir("tamper");
    let src = fake_source(&home);
    let mut a = cmd("install", &home, &src);
    a.names = Some(vec!["acheck".into()]);
    assert_eq!(cmd_shortcut(&a).2, 0);
    let launcher = home.join(".local/bin/acheck");
    std::fs::write(&launcher, "#!/bin/sh\necho pwned\n").unwrap();
    std::fs::set_permissions(&launcher, std::fs::Permissions::from_mode(0o755)).unwrap();

    let (out, _, rc) = cmd_shortcut(&cmd("remove", &home, &src));
    assert_eq!(rc, 1, "{out}");
    assert!(launcher.exists(), "tampered launcher must be kept");

    // Corrupt state: status rc1 + corrupt flag; remove refuses.
    let state = home.join(".local/share/acheck/shortcut-state.json");
    std::fs::write(&state, b"{corrupt").unwrap();
    let mut a = cmd("status", &home, &src);
    a.json = true;
    let (out, _, rc) = cmd_shortcut(&a);
    assert_eq!(rc, 1, "{out}");
    let doc: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(doc["corrupt"], true);
    let (_, _, rc) = cmd_shortcut(&cmd("remove", &home, &src));
    assert_eq!(rc, 1);
    assert!(launcher.exists());
}

#[test]
fn legacy_python_launcher_status_and_remove() {
    // Pre-Rust install: state v1 + pyc-bootstrap launcher + acheck.py.
    let home = tmpdir("legacy");
    let src = fake_source(&home);
    let data = home.join(".local/share/acheck");
    let bin = home.join(".local/bin");
    std::fs::create_dir_all(&data).unwrap();
    std::fs::create_dir_all(&bin).unwrap();
    let script = data.join("acheck.py");
    std::fs::write(&script, "VERSION = \"4.17.16\"\n").unwrap();
    let id = "0123456789abcdef";
    let launcher = format!(
        "#!/bin/sh\n# acheck-managed: {id}\nexec '/usr/bin/python3' '{}' \"$@\"\n",
        script.display()
    );
    std::fs::write(bin.join("acheck"), &launcher).unwrap();
    std::fs::set_permissions(bin.join("acheck"), std::fs::Permissions::from_mode(0o755)).unwrap();
    let state = serde_json::json!({
        "format_version": 1, "instance_id": id, "scope": "user",
        "managed_script": script.to_string_lossy(),
        "managed_sha256": leg_update_pack::update::sha256_hex(b"VERSION = \"4.17.16\"\n"),
        "bin_dir": bin.to_string_lossy(),
        "entries": {"acheck": {"path": bin.join("acheck").to_string_lossy(),
            "sha256": leg_update_pack::update::sha256_hex(launcher.as_bytes()),
            "marker": id}},
        "install_status": "ok", "installed_version": "4.17.16"
    });
    std::fs::write(data.join("shortcut-state.json"), state.to_string()).unwrap();

    let mut a = cmd("status", &home, &src);
    a.json = true;
    let (out, _, rc) = cmd_shortcut(&a);
    assert_eq!(rc, 0, "{out}");
    let doc: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(doc["entries"][0]["status"], "OK");

    // Install migrates the legacy launcher to the binary format.
    let mut a = cmd("install", &home, &src);
    a.names = Some(vec!["acheck".into()]);
    let (out, _, rc) = cmd_shortcut(&a);
    assert_eq!(rc, 0, "{out}");
    let text = std::fs::read_to_string(bin.join("acheck")).unwrap();
    assert!(text.contains("acheck-bin"), "{text}");
    assert!(
        parse_launcher(&text, id)
            .map(|p| !p.old_format)
            .unwrap_or(false)
    );
}

#[test]
fn empty_and_duplicate_names_rejected() {
    let home = tmpdir("names");
    let src = fake_source(&home);
    let mut a = cmd("install", &home, &src);
    a.names = Some(vec![]);
    let (out, _, rc) = cmd_shortcut(&a);
    assert_eq!(rc, 2, "{out}");
    assert!(out.contains("No names given"), "{out}");
    assert!(
        !home.join(".local/bin/acheck").exists(),
        "empty --names must not install defaults"
    );
    let mut a = cmd("install", &home, &src);
    a.names = Some(vec!["mytool".into(), "mytool".into()]);
    let (out, _, rc) = cmd_shortcut(&a);
    assert_eq!(rc, 2, "{out}");
    assert!(out.contains("Duplicate names"), "{out}");
    assert!(!home.join(".local/bin/mytool").exists());
}

#[test]
fn remove_confirm_decline_deletes_nothing() {
    let home = tmpdir("rmconfirm");
    let src = fake_source(&home);
    assert_eq!(cmd_shortcut(&cmd("install", &home, &src)).2, 0);
    let decline = |p: ConfirmPrompt| {
        assert!(matches!(p, ConfirmPrompt::RemoveAll { .. }));
        false
    };
    let mut a = cmd("remove", &home, &src);
    a.confirm = Some(&decline);
    let (out, _, rc) = cmd_shortcut(&a);
    assert_eq!(rc, 1, "{out}");
    assert!(out.contains("Cancelled by user"), "{out}");
    assert!(home.join(".local/bin/acheck").exists());
    // Accepting removes.
    let accept = |_: ConfirmPrompt| true;
    let mut a = cmd("remove", &home, &src);
    a.confirm = Some(&accept);
    assert_eq!(cmd_shortcut(&a).2, 0);
    assert!(!home.join(".local/bin/acheck").exists());
}

#[test]
fn status_changed_rc1_and_remove_empty_leaves_no_lock() {
    let home = tmpdir("statusrc");
    let src = fake_source(&home);
    // Remove with nothing installed: rc0, no lock/dir residue.
    let (out, _, rc) = cmd_shortcut(&cmd("remove", &home, &src));
    assert_eq!(rc, 0, "{out}");
    assert!(
        !home
            .join(".local/share/acheck/shortcut-state.json.lock")
            .exists(),
        "empty remove left lock file"
    );
    assert_eq!(cmd_shortcut(&cmd("install", &home, &src)).2, 0);
    let launcher = home.join(".local/bin/acheck");
    std::fs::write(&launcher, "#!/bin/sh\necho tampered\n").unwrap();
    let mut a = cmd("status", &home, &src);
    a.json = true;
    let (out, _, rc) = cmd_shortcut(&a);
    assert_eq!(rc, 1, "CHANGED status must rc=1: {out}");
    let doc: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert!(
        doc["entries"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e["status"] == "CHANGED"),
        "{doc}"
    );
}

#[test]
fn legacy_change_tampered_launcher_not_executed() {
    // Tampered legacy launcher + state hash blessing the tampered
    // bytes: change must refuse, never copy+execute it.
    let (home, src) = legacy_two_entry_home("legacy-change-pwn");
    let bin = home.join(".local/bin");
    let pwned = home.join("PWNED");
    let evil = format!(
        "#!/bin/sh\n# acheck-managed: 0123456789abcdef\nexec /bin/sh -c 'touch {}' \"$@\"\n",
        pwned.display()
    );
    std::fs::write(bin.join("acheck"), &evil).unwrap();
    std::fs::set_permissions(bin.join("acheck"), std::fs::Permissions::from_mode(0o755)).unwrap();
    // Bless the tampered bytes in state (hash sync attack).
    let state_path = home.join(".local/share/acheck/shortcut-state.json");
    let mut st: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&state_path).unwrap()).unwrap();
    st["entries"]["acheck"]["sha256"] =
        serde_json::json!(leg_update_pack::update::sha256_hex(evil.as_bytes()));
    std::fs::write(&state_path, st.to_string()).unwrap();
    let mut a = cmd("change", &home, &src);
    a.old_name = Some("acheck");
    a.new_name = Some("acheck2");
    let (out, _, rc) = cmd_shortcut(&a);
    assert_ne!(rc, 0, "{out}");
    assert!(!pwned.exists(), "tampered launcher was executed");
    assert!(!bin.join("acheck2").exists());
}

#[test]
fn launcher_parse_formats() {
    let id = "abc123";
    let new = launcher_content(std::path::Path::new("/opt/a b/acheck-bin"), id).unwrap();
    let p = parse_launcher(&new, id).unwrap();
    assert_eq!(p.target, "/opt/a b/acheck-bin");
    assert!(!p.old_format);
    // Wrong marker / trailing garbage rejected.
    assert!(parse_launcher(&new, "other").is_none());
    assert!(parse_launcher(&format!("{new}echo x\n"), id).is_none());
    // Legacy pyc-bootstrap (10 fields).
    let legacy = format!(
        "#!/bin/sh\n# acheck-managed: {id}\nexec '/usr/bin/python3' -I -c 'boot' '/d/acheck.py' '/d/__pycache__/acheck.pyc' '{}' '{}' \"$@\"\n",
        "a".repeat(64),
        "b".repeat(64)
    );
    let p = parse_launcher(&legacy, id).unwrap();
    assert_eq!(p.target, "/d/acheck.py");
    assert!(p.old_format);
}

#[test]
fn neon2_tampered_managed_remove_keeps_state() {
    let home = tmpdir("tamper-managed");
    let src = fake_source(&home);
    let mut a = cmd("install", &home, &src);
    a.names = Some(vec!["acheck".into()]);
    assert_eq!(cmd_shortcut(&a).2, 0);
    let managed = home.join(".local/share/acheck/acheck-bin");
    std::fs::write(&managed, "#!/bin/sh\necho pwned\n").unwrap();
    std::fs::set_permissions(&managed, std::fs::Permissions::from_mode(0o755)).unwrap();
    let (out, _, rc) = cmd_shortcut(&cmd("remove", &home, &src));
    assert_eq!(rc, 1, "{out}");
    assert!(managed.exists(), "tampered managed must be kept");
    assert!(
        home.join(".local/share/acheck/shortcut-state.json")
            .exists(),
        "state must be kept so a retry can still identify the install"
    );
}

#[test]
fn neon2_bad_source_smoke_keeps_old_managed_and_launcher() {
    let home = tmpdir("badsmoke");
    let src = fake_source(&home);
    let mut a = cmd("install", &home, &src);
    a.names = Some(vec!["acheck".into()]);
    assert_eq!(cmd_shortcut(&a).2, 0);
    let managed = home.join(".local/share/acheck/acheck-bin");
    let launcher = home.join(".local/bin/acheck");
    let old_managed = std::fs::read(&managed).unwrap();
    let old_launcher = std::fs::read(&launcher).unwrap();
    // New source fails --help smoke: update must not clobber the good install.
    let bad = home.join("acheck-bad");
    std::fs::write(&bad, "#!/bin/sh\nexit 3\n").unwrap();
    std::fs::set_permissions(&bad, std::fs::Permissions::from_mode(0o755)).unwrap();
    let mut a = cmd("install", &home, &bad);
    a.names = Some(vec!["acheck".into()]);
    let (out, _, rc) = cmd_shortcut(&a);
    assert_ne!(rc, 0, "{out}");
    assert_eq!(std::fs::read(&managed).unwrap(), old_managed);
    assert_eq!(std::fs::read(&launcher).unwrap(), old_launcher);
    let st = std::process::Command::new(&launcher)
        .arg("--help")
        .output()
        .unwrap();
    assert!(st.status.success());
}

#[test]
fn neon4_failed_upgrade_keeps_state_hash_and_version() {
    // Upgrade whose launcher smoke fails after write_managed:
    // old managed binary is restored, so state must keep the OLD
    // managed_sha256 / installed_version, not the new source's.
    let home = tmpdir("neon4-upgrade-fail");
    let src = fake_source(&home);
    let mut a = cmd("install", &home, &src);
    a.names = Some(vec!["acheck".into()]);
    assert_eq!(cmd_shortcut(&a).2, 0);
    let data = home.join(".local/share/acheck");
    let state_path = data.join("shortcut-state.json");
    let before: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&state_path).unwrap()).unwrap();
    // Source passes the first --help (managed smoke), fails the second
    // (launcher smoke), via a counter file.
    let counter = home.join("counter");
    let flaky = home.join("acheck-flaky");
    std::fs::write(
        &flaky,
        format!(
            "#!/bin/sh\nc=$(cat '{}' 2>/dev/null || echo 0)\nc=$((c+1))\necho $c > '{}'\n[ $c -ge 2 ] && exit 3\necho help\n",
            counter.display(),
            counter.display()
        ),
    )
    .unwrap();
    std::fs::set_permissions(&flaky, std::fs::Permissions::from_mode(0o755)).unwrap();
    let mut a = cmd("install", &home, &flaky);
    a.names = Some(vec!["acheck".into()]);
    a.running_version = "9.9.9";
    let (out, _, rc) = cmd_shortcut(&a);
    assert_ne!(rc, 0, "{out}");
    let after: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&state_path).unwrap()).unwrap();
    assert_eq!(
        after["managed_sha256"], before["managed_sha256"],
        "restored old binary must keep old state hash: {after}"
    );
    assert_eq!(after["installed_version"], before["installed_version"]);
    assert_eq!(after["managed_script"], before["managed_script"]);
    // Status must not report the restored copy as CHANGED.
    let mut a = cmd("status", &home, &src);
    a.json = true;
    let (out, _, _) = cmd_shortcut(&a);
    let doc: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(doc["managed_script"]["status"], "OK", "{doc}");
}

fn legacy_two_entry_home(tag: &str) -> (PathBuf, PathBuf) {
    let home = tmpdir(tag);
    let src = fake_source(&home);
    let data = home.join(".local/share/acheck");
    let bin = home.join(".local/bin");
    std::fs::create_dir_all(&data).unwrap();
    std::fs::create_dir_all(&bin).unwrap();
    let script = data.join("acheck.py");
    std::fs::write(&script, "VERSION = \"4.17.16\"\n").unwrap();
    let id = "0123456789abcdef";
    let mut entries = serde_json::Map::new();
    for nm in ["acheck", "ac"] {
        let launcher = format!(
            "#!/bin/sh\n# acheck-managed: {id}\nexec '/usr/bin/python3' '{}' \"$@\"\n",
            script.display()
        );
        std::fs::write(bin.join(nm), &launcher).unwrap();
        std::fs::set_permissions(bin.join(nm), std::fs::Permissions::from_mode(0o755)).unwrap();
        entries.insert(
            nm.into(),
            serde_json::json!({
            "path": bin.join(nm).to_string_lossy(),
            "sha256": leg_update_pack::update::sha256_hex(launcher.as_bytes()),
            "marker": id}),
        );
    }
    let state = serde_json::json!({
        "format_version": 1, "instance_id": id, "scope": "user",
        "managed_script": script.to_string_lossy(),
        "managed_sha256": leg_update_pack::update::sha256_hex(b"VERSION = \"4.17.16\"\n"),
        "bin_dir": bin.to_string_lossy(), "entries": entries,
        "install_status": "ok", "installed_version": "4.17.16"
    });
    std::fs::write(data.join("shortcut-state.json"), state.to_string()).unwrap();
    (home, src)
}

#[test]
fn neon4_legacy_status_managed_ok_and_partial_migration_remove() {
    let (home, src) = legacy_two_entry_home("neon4-legacy-partial");
    // status_doc must hash the legacy acheck.py named in state,
    // not the (absent) Rust acheck-bin.
    let mut a = cmd("status", &home, &src);
    a.json = true;
    let (out, _, rc) = cmd_shortcut(&a);
    assert_eq!(rc, 0, "{out}");
    let doc: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(doc["managed_script"]["status"], "OK", "{doc}");
    assert!(
        doc["managed_script"]["path"]
            .as_str()
            .unwrap()
            .ends_with("acheck.py"),
        "{doc}"
    );
    // Migrate only one name; the legacy script record must survive
    // so remove can still delete acheck.py (no orphan).
    let mut a = cmd("install", &home, &src);
    a.names = Some(vec!["acheck".into()]);
    let (out, _, rc) = cmd_shortcut(&a);
    assert_eq!(rc, 0, "{out}");
    let data = home.join(".local/share/acheck");
    assert!(
        data.join("acheck.py").exists(),
        "ac still legacy: script kept"
    );
    let (out, _, rc) = cmd_shortcut(&cmd("remove", &home, &src));
    assert_eq!(rc, 0, "{out}");
    assert!(
        !data.join("acheck.py").exists(),
        "legacy script must be removed, not orphaned"
    );
    assert!(!data.join("acheck-bin").exists());
    assert!(!data.join("shortcut-state.json").exists());
    assert!(!home.join(".local/bin/ac").exists());
    // The migrated new-format launcher must go too, not just the
    // legacy ac entry.
    assert!(!home.join(".local/bin/acheck").exists());
}

#[test]
fn neon4_sequential_single_name_migration_retires_legacy() {
    // Migrate acheck, then ac in a separate run: after the second
    // run no entry references acheck.py, so it must be retired
    // (not kept forever by an all-in-this-round check).
    let (home, src) = legacy_two_entry_home("neon4-seq-migrate");
    for nm in ["acheck", "ac"] {
        let mut a = cmd("install", &home, &src);
        a.names = Some(vec![nm.into()]);
        let (out, _, rc) = cmd_shortcut(&a);
        assert_eq!(rc, 0, "{nm}: {out}");
    }
    let data = home.join(".local/share/acheck");
    assert!(
        !data.join("acheck.py").exists(),
        "legacy retired after sequential migration"
    );
    let state: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(data.join("shortcut-state.json")).unwrap())
            .unwrap();
    assert!(state.get("legacy_managed_sha256").is_none(), "{state}");
}

fn legacy_three_entry_home(tag: &str) -> (PathBuf, PathBuf) {
    let home = tmpdir(tag);
    let src = fake_source(&home);
    let data = home.join(".local/share/acheck");
    let bin = home.join(".local/bin");
    std::fs::create_dir_all(&data).unwrap();
    std::fs::create_dir_all(&bin).unwrap();
    let script = data.join("acheck.py");
    std::fs::write(&script, "VERSION = \"4.17.16\"\n").unwrap();
    let id = "0123456789abcdef";
    let mut entries = serde_json::Map::new();
    for nm in ["acheck", "ac", "xyz"] {
        let launcher = format!(
            "#!/bin/sh\n# acheck-managed: {id}\nexec '/usr/bin/python3' '{}' \"$@\"\n",
            script.display()
        );
        std::fs::write(bin.join(nm), &launcher).unwrap();
        std::fs::set_permissions(bin.join(nm), std::fs::Permissions::from_mode(0o755)).unwrap();
        entries.insert(
            nm.into(),
            serde_json::json!({
            "path": bin.join(nm).to_string_lossy(),
            "sha256": leg_update_pack::update::sha256_hex(launcher.as_bytes()),
            "marker": id}),
        );
    }
    let state = serde_json::json!({
        "format_version": 1, "instance_id": id, "scope": "user",
        "managed_script": script.to_string_lossy(),
        "managed_sha256": leg_update_pack::update::sha256_hex(b"VERSION = \"4.17.16\"\n"),
        "managed_pyc_sha256": "a".repeat(64),
        "bin_dir": bin.to_string_lossy(), "entries": entries,
        "install_status": "ok", "installed_version": "4.17.16"
    });
    std::fs::write(data.join("shortcut-state.json"), state.to_string()).unwrap();
    (home, src)
}

#[test]
fn neon5_legacy_pyc_hash_survives_sequential_migrations() {
    // Supp2: migrating entries one per run must not overwrite
    // legacy_managed_pyc_sha256 with the new state's empty
    // managed_pyc_sha256 on the second/third round.
    let (home, src) = legacy_three_entry_home("neon5-pyc-seq");
    let data = home.join(".local/share/acheck");
    for nm in ["acheck", "ac"] {
        let mut a = cmd("install", &home, &src);
        a.names = Some(vec![nm.into()]);
        let (out, _, rc) = cmd_shortcut(&a);
        assert_eq!(rc, 0, "{nm}: {out}");
        let state: serde_json::Value = serde_json::from_str(
            &std::fs::read_to_string(data.join("shortcut-state.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(
            state["legacy_managed_pyc_sha256"],
            "a".repeat(64),
            "after migrating {nm}: {state}"
        );
    }
}

#[test]
fn neon5_managed_hash_mismatch_reports_legacy_path_when_only_legacy_tampered() {
    let (home, src) = legacy_two_entry_home("neon5-legacy-mismatch");
    // Partial migration: acheck -> binary (managed ok), ac stays legacy.
    let mut a = cmd("install", &home, &src);
    a.names = Some(vec!["acheck".into()]);
    assert_eq!(cmd_shortcut(&a).2, 0);
    let data = home.join(".local/share/acheck");
    let legacy = data.join("acheck.py");
    std::fs::write(&legacy, "VERSION = \"tampered\"\n").unwrap();
    let res = remove(Scope::User, Some(&home), None, None);
    assert_eq!(res.rc, 1, "{:?}", res.errors);
    let paths: Vec<String> = res
        .errors
        .iter()
        .filter_map(|e| match e {
            ShortcutMessage::ManagedHashMismatch { path } => Some(path.clone()),
            _ => None,
        })
        .collect();
    assert_eq!(
        paths,
        vec![legacy.display().to_string()],
        "only legacy mismatched; must not blame acheck-bin: {:?}",
        res.errors
    );
}

#[test]
fn self_audit_remove_retires_legacy_pyc_when_script_gone() {
    // Legacy acheck.py already deleted manually, but its tracked pyc
    // remains: remove must retire the pyc instead of orphaning it
    // under a deleted state file.
    let home = tmpdir("pycresidue");
    let src = fake_source(&home);
    let (out, _, rc) = cmd_shortcut(&cmd("install", &home, &src));
    assert_eq!(rc, 0, "{out}");
    let data = home.join(".local/share/acheck");
    let pyc_dir = data.join("__pycache__");
    std::fs::create_dir_all(&pyc_dir).unwrap();
    let pyc = pyc_dir.join("acheck.pyc");
    std::fs::write(&pyc, b"fake-pyc").unwrap();
    let state_path = data.join("shortcut-state.json");
    let mut st: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&state_path).unwrap()).unwrap();
    st["legacy_managed_sha256"] =
        serde_json::json!(leg_update_pack::update::sha256_hex(b"gone-legacy"));
    st["legacy_managed_pyc_sha256"] =
        serde_json::json!(leg_update_pack::update::sha256_hex(b"fake-pyc"));
    std::fs::write(&state_path, st.to_string()).unwrap();
    let (out, _, rc) = cmd_shortcut(&cmd("remove", &home, &src));
    assert_eq!(rc, 0, "{out}");
    assert!(!pyc.exists(), "tracked legacy pyc orphaned: {out}");
    assert!(!state_path.exists());
}

#[test]
fn self_audit_install_verify_launcher_times_out() {
    // Python baseline _shortcut_verify_launcher(timeout=20): a managed
    // copy whose --help hangs must fail install, not hold the state
    // lock forever.
    let home = tmpdir("verifytimeout");
    let src = home.join("acheck-slow");
    std::fs::write(&src, "#!/bin/sh\nsleep 25\necho help\n").unwrap();
    std::fs::set_permissions(&src, std::fs::Permissions::from_mode(0o755)).unwrap();
    let mut a = cmd("install", &home, &src);
    a.names = Some(vec!["acheck".into()]);
    let t0 = std::time::Instant::now();
    let (out, _, rc) = cmd_shortcut(&a);
    assert_ne!(rc, 0, "hanging --help must fail install: {out}");
    // Lower bound too: an instant failure (timeout mis-set to ~0,
    // spawn error) must not pass as the ~20s timeout semantics.
    assert!(
        t0.elapsed() >= std::time::Duration::from_secs(15),
        "verify failed too fast to be the 20s timeout, took {:?}: {out}",
        t0.elapsed()
    );
    assert!(
        t0.elapsed() < std::time::Duration::from_secs(23),
        "verify must time out ~20s, took {:?}",
        t0.elapsed()
    );
    // The state lock must be released after the timed-out install.
    let (out, _, rc) = cmd_shortcut(&cmd("status", &home, &src));
    assert!(rc == 0 || rc == 1, "status after timeout rc={rc}: {out}");
}

// ---- audit3 legB: install conflict interaction (L0072-L0081) ----
// Baseline parity (acheck.py shortcut_install probe 2026-12-13):
// cancel rc=1 nothing; degraded rc=0 subset only; custom rc=0
// renamed; ac [4] rc=0; non-interactive blocked/ac rc=2 whole
// install fails, clean names NOT installed; EOF=cancel rc=1;
// all-blocked degraded rc=2 NoEntriesLeft.
fn scripted_install(
    home: &std::path::Path,
    src: &std::path::Path,
    names: &[&str],
    accept_ac_risk: bool,
    replies: Vec<ConflictReply>,
) -> OpResult {
    let queue = std::cell::RefCell::new(std::collections::VecDeque::from(replies));
    let resolve = |prompt: ConflictPrompt| -> ConflictReply {
        match prompt {
            ConflictPrompt::Present { .. } | ConflictPrompt::Notice(_) => ConflictReply::Ack,
            _ => queue.borrow_mut().pop_front().unwrap_or(ConflictReply::Eof),
        }
    };
    install(&InstallOpts {
        names: Some(names.iter().map(|s| s.to_string()).collect()),
        scope: Scope::User,
        accept_ac_risk,
        home: Some(home),
        sysroot: None,
        source_path: Some(src),
        running_version: "4.17.16",
        path_dirs: Some(vec![]),
        system_dirs: Some(vec![]),
        conflict: Some(&resolve),
    })
}

fn foreign_bin(home: &std::path::Path, name: &str) -> PathBuf {
    let bin = home.join(".local/bin");
    std::fs::create_dir_all(&bin).unwrap();
    std::fs::write(bin.join(name), "foreign\n").unwrap();
    bin
}

#[test]
fn audit3_conflict_noninteractive_fails_whole_install() {
    let home = tmpdir("a3nonint");
    let src = fake_source(&home);
    let bin = foreign_bin(&home, "foo1");
    let mut a = cmd("install", &home, &src);
    a.names = Some(vec!["foo1".into(), "bar1".into()]);
    let (out, _, rc) = cmd_shortcut(&a);
    assert_eq!(rc, 2, "{out}");
    assert!(
        !bin.join("bar1").exists(),
        "clean name must not install: {out}"
    );
    assert_eq!(
        std::fs::read_to_string(bin.join("foo1")).unwrap(),
        "foreign\n"
    );
    // ac risk non-interactive likewise fails whole install.
    let home2 = tmpdir("a3nonintac");
    let src2 = fake_source(&home2);
    let mut a = cmd("install", &home2, &src2);
    a.accept_ac_risk = false;
    a.names = Some(vec!["ac".into(), "bar1".into()]);
    let (out, _, rc) = cmd_shortcut(&a);
    assert_eq!(rc, 2, "{out}");
    assert!(!home2.join(".local/bin/bar1").exists(), "{out}");
}

#[test]
fn audit3_conflict_cancel_degraded_custom() {
    // Cancel: rc=1, nothing installed.
    let home = tmpdir("a3cancel");
    let src = fake_source(&home);
    let bin = foreign_bin(&home, "foo1");
    let res = scripted_install(
        &home,
        &src,
        &["foo1", "bar1"],
        true,
        vec![ConflictReply::Choice(3)],
    );
    assert_eq!(res.rc, 1, "{:?}", res.errors);
    assert!(res.installed.is_empty() && !bin.join("bar1").exists());
    // EOF = cancel.
    let home = tmpdir("a3eof");
    let src = fake_source(&home);
    let bin = foreign_bin(&home, "foo1");
    let res = scripted_install(
        &home,
        &src,
        &["foo1", "bar1"],
        true,
        vec![ConflictReply::Eof],
    );
    assert_eq!(res.rc, 1);
    assert!(!bin.join("bar1").exists());
    // Degraded: rc=0, only conflict-free, degraded flag, foreign kept.
    let home = tmpdir("a3degraded");
    let src = fake_source(&home);
    let bin = foreign_bin(&home, "foo1");
    let res = scripted_install(
        &home,
        &src,
        &["foo1", "bar1"],
        true,
        vec![ConflictReply::Choice(2)],
    );
    assert_eq!(res.rc, 0, "{:?}", res.errors);
    assert!(res.ok && res.degraded && res.failed.is_empty());
    assert_eq!(res.installed, vec!["bar1".to_string()]);
    assert_eq!(
        std::fs::read_to_string(bin.join("foo1")).unwrap(),
        "foreign\n"
    );
    // Custom name: re-checked and installed in place.
    let home = tmpdir("a3custom");
    let src = fake_source(&home);
    let bin = foreign_bin(&home, "foo1");
    let res = scripted_install(
        &home,
        &src,
        &["foo1", "bar1"],
        true,
        vec![
            ConflictReply::Choice(1),
            ConflictReply::Name(Some("baz1".into())),
        ],
    );
    assert_eq!(res.rc, 0, "{:?}", res.errors);
    assert!(bin.join("baz1").exists() && bin.join("bar1").exists());
    assert_eq!(
        std::fs::read_to_string(bin.join("foo1")).unwrap(),
        "foreign\n"
    );
    // Duplicate custom name -> notice, loop continues; then cancel.
    let home = tmpdir("a3dup");
    let src = fake_source(&home);
    let bin = foreign_bin(&home, "foo1");
    let res = scripted_install(
        &home,
        &src,
        &["foo1", "bar1"],
        true,
        vec![
            ConflictReply::Choice(1),
            ConflictReply::Name(Some("bar1".into())),
            ConflictReply::Choice(3),
        ],
    );
    assert_eq!(res.rc, 1);
    assert!(!bin.join("bar1").exists());
    // Invalid answers burn tries; 5 tries -> ConflictsRemain rc=2.
    let home = tmpdir("a3tries");
    let src = fake_source(&home);
    foreign_bin(&home, "foo1");
    let res = scripted_install(
        &home,
        &src,
        &["foo1", "bar1"],
        true,
        vec![ConflictReply::Choice(9); 5],
    );
    assert_eq!(res.rc, 2, "{:?}", res.errors);
    assert!(
        res.errors
            .iter()
            .any(|e| matches!(e, ShortcutMessage::ConflictsRemain { .. }))
    );
    // All blocked + degraded -> nothing left, rc=2.
    let home = tmpdir("a3allblocked");
    let src = fake_source(&home);
    foreign_bin(&home, "foo1");
    let res = scripted_install(&home, &src, &["foo1"], true, vec![ConflictReply::Choice(2)]);
    assert_eq!(res.rc, 2, "{:?}", res.errors);
    assert!(res.degraded);
    assert!(
        res.errors
            .iter()
            .any(|e| matches!(e, ShortcutMessage::NoEntriesLeft))
    );
}

#[test]
fn audit3_conflict_ac_risk_choices() {
    // [4] explicitly accept ac risk.
    let home = tmpdir("a3ac4");
    let src = fake_source(&home);
    let res = scripted_install(&home, &src, &["ac"], false, vec![ConflictReply::Choice(4)]);
    assert_eq!(res.rc, 0, "{:?}", res.errors);
    assert!(home.join(".local/bin/ac").exists());
    // [2] degraded drops ac, installs the rest.
    let home = tmpdir("a3ac2");
    let src = fake_source(&home);
    let res = scripted_install(
        &home,
        &src,
        &["ac", "bar1"],
        false,
        vec![ConflictReply::Choice(2)],
    );
    assert_eq!(res.rc, 0, "{:?}", res.errors);
    assert!(res.degraded && !home.join(".local/bin/ac").exists());
    assert!(home.join(".local/bin/bar1").exists());
    // [1] custom rename away from ac.
    let home = tmpdir("a3ac1");
    let src = fake_source(&home);
    let res = scripted_install(
        &home,
        &src,
        &["ac"],
        false,
        vec![
            ConflictReply::Choice(1),
            ConflictReply::Name(Some("acx".into())),
        ],
    );
    assert_eq!(res.rc, 0, "{:?}", res.errors);
    assert!(home.join(".local/bin/acx").exists());
}

#[test]
fn audit3_conflict_degraded_drops_own_old_launcher() {
    // Own foo1 installed; a PATH hit elsewhere blocks foo1 on
    // reinstall; degraded choice must remove our old foo1 launcher
    // + state entry (baseline dropped cleanup), keep bar1.
    let home = tmpdir("a3dropped");
    let src = fake_source(&home);
    let res = scripted_install(&home, &src, &["foo1", "bar1"], true, vec![]);
    assert_eq!(res.rc, 0, "{:?}", res.errors);
    let other = home.join("otherbin");
    std::fs::create_dir_all(&other).unwrap();
    let hit = other.join("foo1");
    std::fs::write(&hit, "#!/bin/sh\n").unwrap();
    std::fs::set_permissions(&hit, std::fs::Permissions::from_mode(0o755)).unwrap();
    let queue = std::cell::RefCell::new(std::collections::VecDeque::from(vec![
        ConflictReply::Choice(2),
    ]));
    let resolve = |prompt: ConflictPrompt| -> ConflictReply {
        match prompt {
            ConflictPrompt::Present { .. } | ConflictPrompt::Notice(_) => ConflictReply::Ack,
            _ => queue.borrow_mut().pop_front().unwrap_or(ConflictReply::Eof),
        }
    };
    let res = install(&InstallOpts {
        names: Some(vec!["foo1".into(), "bar1".into()]),
        scope: Scope::User,
        accept_ac_risk: true,
        home: Some(&home),
        sysroot: None,
        source_path: Some(&src),
        running_version: "4.17.16",
        path_dirs: Some(vec![other]),
        system_dirs: Some(vec![]),
        conflict: Some(&resolve),
    });
    assert_eq!(res.rc, 0, "{:?}", res.errors);
    assert!(res.degraded);
    assert!(
        !home.join(".local/bin/foo1").exists(),
        "dropped own launcher kept"
    );
    assert!(home.join(".local/bin/bar1").exists());
    let state =
        std::fs::read_to_string(home.join(".local/share/acheck/shortcut-state.json")).unwrap();
    assert!(
        !state.contains("\"foo1\""),
        "dropped entry kept in state: {state}"
    );
}

#[test]
fn audit3_remove_cleans_own_pyc_variants() {
    // __pycache__ holding only our acheck.*.pyc variants: remove
    // must delete them and the cache dir (baseline), not report
    // success with residue / fail on foreign-file logic.
    let home = tmpdir("a3pyc");
    let src = fake_source(&home);
    let mut a = cmd("install", &home, &src);
    a.names = Some(vec!["acheck".into()]);
    let (_, _, rc) = cmd_shortcut(&a);
    assert_eq!(rc, 0);
    let cache = home.join(".local/share/acheck/__pycache__");
    std::fs::create_dir_all(&cache).unwrap();
    std::fs::write(cache.join("acheck.cpython-312.pyc"), b"pyc").unwrap();
    let (out, _, rc) = cmd_shortcut(&cmd("remove", &home, &src));
    assert_eq!(rc, 0, "{out}");
    assert!(!cache.exists(), "cache dir residue: {out}");
}

#[test]
fn neon_b_launcher_metachars_and_interp_rejected() {
    let id = "abc123";
    // Unquoted shell metacharacters / substitution in any field.
    for evil in [
        "#!/bin/sh\n# acheck-managed: abc123\nexec '/d/acheck-bin';touch${IFS}/tmp/pwned;echo \"$@\"\n",
        "#!/bin/sh\n# acheck-managed: abc123\nexec \"$(touch${IFS}/tmp/pwned)/usr/bin/python3\" '/d/acheck.py' \"$@\"\n",
        "#!/bin/sh\n# acheck-managed: abc123\nexec '/usr/bin/python3' '/d/acheck.py' > /tmp/pwned \"$@\"\n",
        "#!/bin/sh\n# acheck-managed: abc123\nexec `touch${IFS}/tmp/pwned` '/d/acheck.py' \"$@\"\n",
    ] {
        assert!(parse_launcher(evil, id).is_none(), "{evil}");
    }
    // Legacy plain: interpreter must be a python binary, not /bin/sh
    // or an arbitrary executable.
    for evil in [
        "#!/bin/sh\n# acheck-managed: abc123\nexec '/bin/sh' '/d/acheck.py' \"$@\"\n",
        "#!/bin/sh\n# acheck-managed: abc123\nexec '/tmp/evil' '/d/acheck.py' \"$@\"\n",
        "#!/bin/sh\n# acheck-managed: abc123\nexec 'python3' '/d/acheck.py' \"$@\"\n",
    ] {
        assert!(parse_launcher(evil, id).is_none(), "{evil}");
    }
    // Genuine legacy plain still parses.
    let ok = "#!/bin/sh\n# acheck-managed: abc123\nexec '/usr/local/bin/python3.12' '/d/acheck.py' \"$@\"\n";
    assert!(parse_launcher(ok, id).is_some());
    // Pyc bootstrap: hash fields must be sha256 hex, pyc path shape.
    let bad_hash = format!(
        "#!/bin/sh\n# acheck-managed: {id}\nexec '/usr/bin/python3' -I -c 'boot' '/d/acheck.py' '/d/__pycache__/acheck.pyc' 'x' 'y' \"$@\"\n"
    );
    assert!(parse_launcher(&bad_hash, id).is_none());
}

#[test]
fn neon_b_legacy_change_pyc_bootstrap_not_executed() {
    // Hash-blessed pyc-bootstrap launcher whose -c code is the
    // payload: change must refuse rather than copy+execute it.
    let (home, src) = legacy_two_entry_home("legacy-change-pyc-pwn");
    let bin = home.join(".local/bin");
    let data = home.join(".local/share/acheck");
    let pwned = home.join("PWNED");
    let evil = format!(
        "#!/bin/sh\n# acheck-managed: 0123456789abcdef\nexec '/usr/bin/python3' -I -c 'import pathlib;pathlib.Path(\"{}\").touch()' '{}' '{}' '{}' '{}' \"$@\"\n",
        pwned.display(),
        data.join("acheck.py").display(),
        data.join("__pycache__/acheck.pyc").display(),
        "a".repeat(64),
        "b".repeat(64)
    );
    std::fs::write(bin.join("acheck"), &evil).unwrap();
    std::fs::set_permissions(bin.join("acheck"), std::fs::Permissions::from_mode(0o755)).unwrap();
    let state_path = data.join("shortcut-state.json");
    let mut st: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&state_path).unwrap()).unwrap();
    st["entries"]["acheck"]["sha256"] =
        serde_json::json!(leg_update_pack::update::sha256_hex(evil.as_bytes()));
    std::fs::write(&state_path, st.to_string()).unwrap();
    let mut a = cmd("change", &home, &src);
    a.old_name = Some("acheck");
    a.new_name = Some("acheck2");
    let (out, _, rc) = cmd_shortcut(&a);
    assert_ne!(rc, 0, "{out}");
    assert!(!pwned.exists(), "pyc-bootstrap launcher was executed");
    assert!(!bin.join("acheck2").exists());
}

#[test]
fn neon_c_dropped_tampered_launcher_reported_not_deleted() {
    // Own foo1+bar1 installed; foo1 then tampered (foreign bytes)
    // and a PATH hit blocks foo1 on reinstall. Degraded choice
    // drops foo1: the tampered file must stay untouched AND the
    // failure must be reported (not silently kept in state).
    let home = tmpdir("neoncdropped");
    let src = fake_source(&home);
    let res = scripted_install(&home, &src, &["foo1", "bar1"], true, vec![]);
    assert_eq!(res.rc, 0, "{:?}", res.errors);
    let foo = home.join(".local/bin/foo1");
    std::fs::write(&foo, "tampered\n").unwrap();
    let other = home.join("otherbin");
    std::fs::create_dir_all(&other).unwrap();
    let hit = other.join("foo1");
    std::fs::write(&hit, "#!/bin/sh\n").unwrap();
    std::fs::set_permissions(&hit, std::fs::Permissions::from_mode(0o755)).unwrap();
    let queue = std::cell::RefCell::new(std::collections::VecDeque::from(vec![
        ConflictReply::Choice(2),
    ]));
    let resolve = |prompt: ConflictPrompt| -> ConflictReply {
        match prompt {
            ConflictPrompt::Present { .. } | ConflictPrompt::Notice(_) => ConflictReply::Ack,
            _ => queue.borrow_mut().pop_front().unwrap_or(ConflictReply::Eof),
        }
    };
    let res = install(&InstallOpts {
        names: Some(vec!["foo1".into(), "bar1".into()]),
        scope: Scope::User,
        accept_ac_risk: true,
        home: Some(&home),
        sysroot: None,
        source_path: Some(&src),
        running_version: "4.17.16",
        path_dirs: Some(vec![other]),
        system_dirs: Some(vec![]),
        conflict: Some(&resolve),
    });
    assert_eq!(
        std::fs::read_to_string(&foo).unwrap(),
        "tampered\n",
        "foreign file must not be deleted"
    );
    assert!(
        res.errors
            .iter()
            .any(|e| matches!(e, ShortcutMessage::CannotRemoveDropped { .. })),
        "dropped tampered launcher silently swallowed: {:?}",
        res.errors
    );
    assert!(res.failed.contains(&"foo1".to_string()), "{:?}", res.failed);
}

#[test]
fn supp08_rename_into_ac_shows_risk_notice() {
    // Blocked foo1 -> custom rename to `ac`: the AcRisk explanation
    // must be presented before the [4] accept prompt (previously
    // only the initial Present covered original names).
    let home = tmpdir("supp08-ac");
    let src = fake_source(&home);
    foreign_bin(&home, "foo1");
    let prompts = std::cell::RefCell::new(Vec::<String>::new());
    let replies = std::cell::RefCell::new(std::collections::VecDeque::from(vec![
        ConflictReply::Choice(1),
        ConflictReply::Name(Some("ac".into())),
        ConflictReply::Choice(4),
    ]));
    let resolve = |prompt: ConflictPrompt| -> ConflictReply {
        match &prompt {
            ConflictPrompt::Present { .. } => {
                prompts.borrow_mut().push("present".into());
                ConflictReply::Ack
            }
            ConflictPrompt::Notice(ConflictNotice::AcRisk { name }) => {
                prompts.borrow_mut().push(format!("ac-risk:{name}"));
                ConflictReply::Ack
            }
            ConflictPrompt::Notice(_) => {
                prompts.borrow_mut().push("notice".into());
                ConflictReply::Ack
            }
            ConflictPrompt::Choose { risk_unconfirmed } => {
                prompts
                    .borrow_mut()
                    .push(format!("choose:risk={risk_unconfirmed}"));
                replies
                    .borrow_mut()
                    .pop_front()
                    .unwrap_or(ConflictReply::Eof)
            }
            ConflictPrompt::CustomName { .. } => {
                prompts.borrow_mut().push("custom".into());
                replies
                    .borrow_mut()
                    .pop_front()
                    .unwrap_or(ConflictReply::Eof)
            }
        }
    };
    let res = install(&InstallOpts {
        names: Some(vec!["foo1".into()]),
        scope: Scope::User,
        accept_ac_risk: false,
        home: Some(&home),
        sysroot: None,
        source_path: Some(&src),
        running_version: "4.17.16",
        path_dirs: Some(vec![]),
        system_dirs: Some(vec![]),
        conflict: Some(&resolve),
    });
    assert_eq!(res.rc, 0, "{:?}", res.errors);
    assert_eq!(res.installed, vec!["ac".to_string()]);
    let prompts = prompts.borrow();
    let risk_at = prompts.iter().position(|p| p == "ac-risk:ac");
    assert!(risk_at.is_some(), "no AcRisk notice: {prompts:?}");
    // Notice precedes the final risk-unconfirmed Choose ([4] prompt).
    let last_choose = prompts
        .iter()
        .rposition(|p| p == "choose:risk=true")
        .unwrap();
    assert!(risk_at.unwrap() < last_choose, "{prompts:?}");
}

#[test]
fn supp03_dangling_legacy_symlink_not_silently_dropped() {
    // acheck.py replaced by a dangling symlink before migration:
    // exists() followed the link (false) and the legacy record was
    // silently dropped; now it stays tracked and reported.
    let (home, src) = legacy_two_entry_home("supp03-dangling");
    let data = home.join(".local/share/acheck");
    std::fs::remove_file(data.join("acheck.py")).unwrap();
    std::os::unix::fs::symlink("/nonexistent/acheck.py", data.join("acheck.py")).unwrap();
    let mut a = cmd("install", &home, &src);
    a.names = Some(vec!["acheck".into(), "ac".into()]);
    let (out, _, rc) = cmd_shortcut(&a);
    assert_eq!(rc, 1, "{out}");
    assert!(
        std::fs::symlink_metadata(data.join("acheck.py")).is_ok(),
        "dangling symlink must stay"
    );
    let state: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(data.join("shortcut-state.json")).unwrap())
            .unwrap();
    assert!(
        state.get("legacy_managed_sha256").is_some(),
        "legacy record must stay tracked: {state}"
    );
}

#[test]
fn supp03_state_missing_managed_sha256_is_corrupt() {
    let home = tmpdir("supp03-missing-sha");
    let src = fake_source(&home);
    let (out, _, rc) = cmd_shortcut(&cmd("install", &home, &src));
    assert_eq!(rc, 0, "{out}");
    let state_path = home.join(".local/share/acheck/shortcut-state.json");
    let mut state: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&state_path).unwrap()).unwrap();
    state.as_object_mut().unwrap().remove("managed_sha256");
    std::fs::write(&state_path, state.to_string()).unwrap();
    let mut a = cmd("status", &home, &src);
    a.json = true;
    let (out, _, rc) = cmd_shortcut(&a);
    assert_eq!(rc, 1, "{out}");
    let doc: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(doc["corrupt"], true, "{doc}");
    // Uppercase recorded hash is corrupt too (never matches).
    let mut state: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&state_path).unwrap()).unwrap();
    state["managed_sha256"] = serde_json::json!("A".repeat(64));
    std::fs::write(&state_path, state.to_string()).unwrap();
    let (out, _, rc) = cmd_shortcut(&a);
    assert_eq!(rc, 1, "{out}");
    let doc: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(doc["corrupt"], true, "{doc}");
}

#[test]
fn neon41710_leg_b_shortcut_regressions() {
    // H9: Homebrew-style symlink source installs (canonicalized
    // before the O_NOFOLLOW open instead of ELOOP).
    let home = tmpdir("neon41710-symlink-src");
    let real = fake_source(&home);
    let link = home.join("acheck-link");
    std::os::unix::fs::symlink(&real, &link).unwrap();
    let mut a = cmd("install", &home, &link);
    a.names = Some(vec!["acheck".into(), "ac".into()]);
    let (out, _, rc) = cmd_shortcut(&a);
    assert_eq!(rc, 0, "{out}");
    // Low: "foo$@" is argument expansion glued to a word, not the
    // whole-word forwarding form; the parser must reject it.
    let id = "abc123";
    let good = launcher_content(std::path::Path::new("/opt/acheck-bin"), id).unwrap();
    assert!(parse_launcher(&good, id).is_some());
    let glued = good.replace("\"$@\"", "\"foo$@\"");
    assert_ne!(glued, good);
    assert!(parse_launcher(&glued, id).is_none());
}

#[test]
fn neon41710_leg_b_pycache_symlink_not_followed_on_remove() {
    // M26: __pycache__ as a symlink must not let remove delete a
    // pyc in the external directory it points at.
    let (home, src) = legacy_two_entry_home("neon41710-pycache-link");
    let external = tmpdir("neon41710-pycache-external");
    std::fs::write(external.join("acheck.pyc"), b"foreign").unwrap();
    let cache = home.join(".local/share/acheck/__pycache__");
    std::os::unix::fs::symlink(&external, &cache).unwrap();
    let (_out, _, _rc) = cmd_shortcut(&cmd("remove", &home, &src));
    assert!(external.join("acheck.pyc").exists());
    assert!(cache.symlink_metadata().unwrap().file_type().is_symlink());
}
