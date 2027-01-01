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
        assert!(out.contains("4.17.15"), "{lg}: {out:.80}");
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
    assert!(out.contains("4.17.15"), "{out}");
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
fn version_and_proxy_auth_warnings() {
    // --version is a meta mode: other flags are listed as ignored,
    // not silently swallowed.
    let (rc, out, err) = run(&["--version", "--active", "--en"]);
    assert_eq!(rc, 0);
    assert!(out.contains("acheck-rs"), "{out}");
    assert!(err.contains("--version takes precedence"), "{err}");
    assert!(err.contains("--active"), "{err}");
    let (rc, _, err) = run(&["--explain", "--version", "--en"]);
    assert_eq!(rc, 0);
    assert!(err.contains("--explain"), "{err}");
    // Help contract: proxy auth one alone is an error, also
    // without --proxy (was: warning + menu fallthrough).
    let (rc, _, err) = run(&["--proxy-user", "alice", "--en"]);
    assert_eq!(rc, 2, "{err}");
    assert!(err.contains("--proxy-user"), "{err}");
    let (rc, out, _) = run(&["--json", "--proxy-pass", "secret"]);
    assert_eq!(rc, 2);
    assert!(out.contains("proxy auth needs both"), "{out}");
    assert!(!out.contains("secret"), "password echoed: {out}");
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

/// A3: end-to-end signal regression gate. The menu handler design
/// (SIGTERM re-raised so the parent sees death-by-signal, SIGINT
/// exits 130) was verified by hand but had no test; a handler
/// refactor could silently regress H2. Spawn the real binary on a
/// pty, wait for menu output, send the signal, assert wait status.
#[cfg(unix)]
#[test]
fn signal_e2e_sigterm_dies_by_signal_sigint_exits_130() {
    use std::io::Read;
    use std::os::unix::io::FromRawFd;
    use std::os::unix::process::ExitStatusExt;

    unsafe extern "C" {
        fn openpty(
            amaster: *mut i32,
            aslave: *mut i32,
            name: *mut u8,
            termp: *const u8,
            winp: *const u8,
        ) -> i32;
        fn kill(pid: i32, sig: i32) -> i32;
        fn fcntl(fd: i32, cmd: i32, arg: i32) -> i32;
    }
    const SIGINT: i32 = 2;
    const SIGTERM: i32 = 15;
    const F_SETFL: i32 = 4;
    const O_NONBLOCK: i32 = 0o4000;

    for (sig, want_signal, want_code) in [(SIGTERM, Some(15), None), (SIGINT, None, Some(130))] {
        let (mut master, mut slave) = (0i32, 0i32);
        let rc = unsafe {
            openpty(
                &mut master,
                &mut slave,
                std::ptr::null_mut(),
                std::ptr::null(),
                std::ptr::null(),
            )
        };
        assert_eq!(rc, 0, "openpty failed");
        unsafe { fcntl(master, F_SETFL, O_NONBLOCK) };
        let slave_in = unsafe { std::fs::File::from_raw_fd(slave) };
        let slave_out = slave_in.try_clone().unwrap();
        let slave_err = slave_in.try_clone().unwrap();
        let dir = std::env::temp_dir().join(format!("acheck-sig-{}-{sig}", std::process::id()));
        let mut child = Command::new(bin())
            .args(["--en", "--no-geo-update"])
            .env("HOME", &dir)
            .env("NO_COLOR", "1")
            .env("ACHECK_NO_GEO_UPDATE", "1")
            .stdin(Stdio::from(slave_in))
            .stdout(Stdio::from(slave_out))
            .stderr(Stdio::from(slave_err))
            .spawn()
            .expect("spawn menu on pty");
        // Wait until the menu/banner produces output (handler is
        // installed before arg parsing, so even a slow banner
        // probe cannot outrun it), bounded so a hung spawn fails
        // the test instead of hanging CI.
        let mut master_file = unsafe { std::fs::File::from_raw_fd(master) };
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
        let mut buf = [0u8; 4096];
        let mut seen = Vec::new();
        while std::time::Instant::now() < deadline {
            match master_file.read(&mut buf) {
                Ok(n) if n > 0 => {
                    seen.extend_from_slice(&buf[..n]);
                    if seen.windows(3).any(|w| w == b"0. ") || seen.len() > 200 {
                        break;
                    }
                }
                _ => std::thread::sleep(std::time::Duration::from_millis(50)),
            }
            if let Some(st) = child.try_wait().unwrap() {
                panic!(
                    "menu exited before signal {sig}: {st:?}, output: {}",
                    String::from_utf8_lossy(&seen)
                );
            }
        }
        assert!(!seen.is_empty(), "no menu output before signal {sig}");
        let pid = child.id() as i32;
        assert_eq!(unsafe { kill(pid, sig) }, 0, "kill({pid}, {sig})");
        let status = child.wait().expect("wait after signal");
        assert_eq!(status.signal(), want_signal, "sig {sig}: {status:?}");
        assert_eq!(status.code(), want_code, "sig {sig}: {status:?}");
    }
}
