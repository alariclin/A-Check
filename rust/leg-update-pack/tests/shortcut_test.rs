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

fn cmd<'a>(action: &'a str, home: &'a std::path::Path, src: &'a std::path::Path) -> CmdArgs<'a> {
    CmdArgs {
        action,
        system: false,
        json: false,
        names: None,
        accept_ac_risk: true,
        old_name: None,
        new_name: None,
        running_version: "4.15.2",
        home: Some(home),
        sysroot: None,
        source_path: Some(src),
        path_dirs: Some(vec![]),
        system_dirs: Some(vec![]),
        confirm: None,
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
    assert_eq!(doc["installed_version"], "4.15.2");
    assert_eq!(doc["version_mismatch"], false);
    assert_eq!(doc["managed_script"]["status"], "OK");
    assert_eq!(doc["entries"].as_array().unwrap().len(), 2);
    assert!(doc["entries"]
        .as_array()
        .unwrap()
        .iter()
        .all(|e| e["status"] == "OK"));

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
    assert!(!home
        .join(".local/share/acheck/shortcut-state.json")
        .exists());
    assert!(!home.join(".local/share/acheck/acheck-bin").exists());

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
    std::fs::write(&script, "VERSION = \"4.15.2\"\n").unwrap();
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
        "managed_sha256": leg_update_pack::update::sha256_hex(b"VERSION = \"4.15.2\"\n"),
        "bin_dir": bin.to_string_lossy(),
        "entries": {"acheck": {"path": bin.join("acheck").to_string_lossy(),
            "sha256": leg_update_pack::update::sha256_hex(launcher.as_bytes()),
            "marker": id}},
        "install_status": "ok", "installed_version": "4.15.2"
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
    assert!(parse_launcher(&text, id)
        .map(|p| !p.old_format)
        .unwrap_or(false));
}

#[test]
fn json_only_status_and_change_usage() {
    let home = tmpdir("json");
    let src = fake_source(&home);
    for action in ["install", "change", "remove"] {
        let mut a = cmd(action, &home, &src);
        a.json = true;
        let (out, err, rc) = cmd_shortcut(&a);
        assert_eq!(rc, 2);
        assert!(out.is_empty());
        assert!(err.contains("does not support --json"), "{err}");
    }
    let (_, err, rc) = cmd_shortcut(&cmd("change", &home, &src));
    assert_eq!(rc, 2);
    assert!(err.contains("--old-name"), "{err}");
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
