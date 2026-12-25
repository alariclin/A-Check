//! Integration contract tests: binary-level CLI (help/explain/errors/exit codes)
//! + replay fixture smoke. Network-free.
use std::process::{Command, Stdio};

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_acheck-rs")
}
fn run(args: &[&str]) -> (i32, String, String) {
    let out = Command::new(bin())
        .args(args)
        .env("NO_COLOR", "1")
        .env("ACHECK_NO_GEO_UPDATE", "1")
        .stdin(Stdio::null())
        .output()
        .expect("run acheck-rs");
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

#[test]
fn help_all_langs() {
    // S22-05: per-language anchor, not just the shared version
    // string — default-language output for every flag must fail.
    for (lg, anchor) in [
        ("--zh", "双模式"),
        ("--zh-tw", "雙模式"),
        ("--en", "Usage: acheck-rs"),
        ("--ja", "使い方"),
        ("--ru", "Использование"),
        ("--fa", "کاربرد"),
    ] {
        let (rc, out, _) = run(&["--help", lg]);
        assert_eq!(rc, 0, "{lg}");
        assert!(out.contains("4.17.11"), "{lg}: {out:.80}");
        assert!(
            out.contains(anchor),
            "{lg}: missing anchor {anchor}: {out:.120}"
        );
    }
}
#[test]
fn explain_json_shape() {
    let (rc, out, _) = run(&["--explain", "--json", "--en"]);
    assert_eq!(rc, 0);
    let v: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(v["language"], "en");
    assert!(v["explain"].as_str().unwrap().contains("Scoring rules"));
    // Python separators
    assert!(out.starts_with("{\"explain\": \""));
}
#[test]
fn error_exit_codes() {
    assert_eq!(run(&["--act"]).0, 2);
    // --version is a real flag (release smoke H11 runs it).
    let (rc, out, _) = run(&["--version"]);
    assert_eq!(rc, 0);
    assert!(out.contains("4.17.11"), "{out}");
    assert_eq!(run(&["--ipv4-only", "--ipv6-only"]).0, 2);
    assert_eq!(run(&["--no-speed", "--with-speed"]).0, 2);
    assert_eq!(run(&["--json"]).0, 1);
    assert_eq!(run(&["--json", "10.0.0.1"]).0, 1);
    assert_eq!(run(&["192.168.1.1"]).0, 1);
    assert_eq!(run(&["8.8.8.8", "1.1.1.1"]).0, 2);
    assert_eq!(run(&["--proxy", "bad"]).0, 2);
    assert_eq!(run(&["--batch", "junk"]).0, 2);
    assert_eq!(run(&["--shortcut", "bogus"]).0, 2);
    let (rc, out, _) = run(&["--json", "999.1.1.1"]);
    assert_eq!(rc, 1);
    assert_eq!(
        out.trim(),
        "{\"error\": \"invalid or non-public IP address\"}"
    );
}
#[test]
fn precedence_warnings() {
    let (rc, _, err) = run(&["--help", "--explain", "--active", "--en"]);
    assert_eq!(rc, 0);
    assert!(err.contains("--help takes precedence"), "{err}");
}
#[test]
fn shortcut_status_json() {
    let dir = std::env::temp_dir().join(format!("acheck-rs-test-{}", std::process::id()));
    let out = Command::new(bin())
        .args(["--shortcut", "status", "--json"])
        .env("HOME", &dir)
        .env("ACHECK_SYSROOT", &dir)
        .stdin(Stdio::null())
        .output()
        .unwrap();
    // Windows: shortcut unsupported, rc=2 exactly (baseline); POSIX: 0/1.
    #[cfg(windows)]
    assert_eq!(out.status.code(), Some(2));
    #[cfg(not(windows))]
    assert!(out.status.success() || out.status.code() == Some(1));
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert!(v.get("scope").is_some(), "{v}");
}

fn shortcut_run(dir: &std::path::Path, args: &[&str]) -> (i32, String, String) {
    let out = Command::new(bin())
        .args(args)
        .env("HOME", dir)
        .env("ACHECK_SYSROOT", dir)
        // Empty PATH: a system `ac` on PATH (macOS /usr/sbin/ac)
        // must not pre-empt the confirmation gate via PATH hit.
        .env("PATH", dir)
        .env("NO_COLOR", "1")
        .stdin(Stdio::null())
        .output()
        .unwrap();
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}
fn dir_is_empty(dir: &std::path::Path) -> bool {
    // Missing dir counts as no side effects.
    std::fs::read_dir(dir)
        .map(|mut it| it.next().is_none())
        .unwrap_or(true)
}

#[test]
fn shortcut_install_noninteractive_degrades() {
    // S22-04: no --json here (install rejects --json outright, so
    // the old test never reached the confirmation logic).
    // No TTY + no --accept-ac-risk: must refuse rc=2 with the
    // ac-risk reason, and create nothing.
    let dir = std::env::temp_dir().join(format!(
        "acheck-rs-sc-{}-{}",
        std::process::id(),
        "noninteractive"
    ));
    let _ = std::fs::remove_dir_all(&dir);
    let (rc, out, err) = shortcut_run(&dir, &["--shortcut", "install", "--en"]);
    assert_eq!(rc, 2, "stdout={out} stderr={err}");
    // DS2: only the ac-risk reason proves the confirmation gate
    // ran. macOS ships /usr/sbin/ac and the fixed system-dir
    // scan (leg-update-pack) refuses earlier there, so that
    // platform explicitly skips instead of false-greening on a
    // different refusal.
    #[cfg(target_os = "macos")]
    if std::path::Path::new("/usr/sbin/ac").exists() {
        eprintln!("skip: /usr/sbin/ac pre-empts confirmation gate on macOS");
        let _ = std::fs::remove_dir_all(&dir);
        return;
    }
    #[cfg(not(windows))]
    assert!(
        err.contains("--accept-ac-risk") || out.contains("--accept-ac-risk"),
        "refusal must name the ac-risk gate: stdout={out} stderr={err}"
    );
    // No entry/state may be installed. (The state lock file is
    // created before the confirmation gate; that residual is
    // documented in legD-report.md, not an installed shortcut.)
    fn collect_files(dir: &std::path::Path, out: &mut Vec<String>) {
        if let Ok(entries) = std::fs::read_dir(dir) {
            for e in entries.flatten() {
                let path = e.path();
                if path.is_dir() {
                    collect_files(&path, out);
                } else {
                    out.push(e.file_name().to_string_lossy().into_owned());
                }
            }
        }
    }
    let mut files = Vec::new();
    collect_files(&dir, &mut files);
    assert!(
        files.iter().all(|f| f == "shortcut-state.json.lock"),
        "refused install created files: {files:?}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn shortcut_install_json_rejected() {
    // S22-04: --json is status-only; install --json is its own
    // contract (rc=2, reason named, nothing created).
    let dir = std::env::temp_dir().join(format!("acheck-rs-sc-{}-{}", std::process::id(), "json"));
    let _ = std::fs::remove_dir_all(&dir);
    let (rc, out, err) = shortcut_run(&dir, &["--shortcut", "install", "--json", "--en"]);
    assert_eq!(rc, 2, "stdout={out} stderr={err}");
    assert!(
        err.contains("does not support --json") || out.contains("does not support --json"),
        "stdout={out} stderr={err}"
    );
    assert!(
        dir_is_empty(&dir),
        "rejected install left side effects in {dir:?}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn audit3_argparse_edges() {
    // E-4: short-option bundling (-hh help, -hen remainder).
    assert_eq!(run(&["-hh"]).0, 0);
    let (rc, _, err) = run(&["-hen"]);
    assert_eq!(rc, 2);
    assert!(err.contains("unrecognized arguments: -en"), "{err}");
    let (rc, _, err) = run(&["-hh=x"]);
    assert_eq!(rc, 2);
    assert!(
        err.contains("argument -h/--help: ignored explicit argument 'x'"),
        "{err}"
    );
    // Negative-number tokens are positionals (invalid IP, rc=1).
    assert_eq!(run(&["-5"]).0, 1);
    assert_eq!(run(&["-1.5"]).0, 1);
    // E-5: language explicit argument gets the argparse
    // pre-parser usage + error prefix before [Error].
    let (rc, _, err) = run(&["--en=x", "--help"]);
    assert_eq!(rc, 2);
    assert!(
        err.starts_with(
            "usage: acheck-rs [--zh] [--zh-tw] [--en] [--ja] [--ru] [--fa]\n\
             acheck-rs: error: argument --en: ignored explicit argument 'x'\n\
             [Error] argument --en: ignored explicit argument 'x'"
        ),
        "{err}"
    );
    // E-3: ORCHIDv2 is not a public query target.
    let (rc, out, _) = run(&["--json", "2001:20::1"]);
    assert_eq!(rc, 1);
    assert!(out.contains("invalid or non-public IP address"), "{out}");
}
