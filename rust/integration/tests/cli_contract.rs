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
    for lg in ["--zh", "--zh-tw", "--en", "--ja", "--ru", "--fa"] {
        let (rc, out, _) = run(&["--help", lg]);
        assert_eq!(rc, 0, "{lg}");
        assert!(out.contains("4.16.2"), "{lg}: {out:.80}");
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
    assert_eq!(run(&["--version"]).0, 2);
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

#[test]
fn shortcut_install_noninteractive_degrades() {
    // No TTY + no --accept-ac-risk: must refuse rc=2, never install silently.
    let dir = std::env::temp_dir().join(format!("acheck-rs-sc-{}", std::process::id()));
    let out = Command::new(bin())
        .args(["--shortcut", "install", "--json"])
        .env("HOME", &dir)
        .env("ACHECK_SYSROOT", &dir)
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(2),
        "{}",
        String::from_utf8_lossy(&out.stdout)
    );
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
            "usage: acheck.py [--zh] [--zh-tw] [--en] [--ja] [--ru] [--fa]\n\
             acheck.py: error: argument --en: ignored explicit argument 'x'\n\
             [Error] argument --en: ignored explicit argument 'x'"
        ),
        "{err}"
    );
    // E-3: ORCHIDv2 is not a public query target.
    let (rc, out, _) = run(&["--json", "2001:20::1"]);
    assert_eq!(rc, 1);
    assert!(out.contains("invalid or non-public IP address"), "{out}");
}
