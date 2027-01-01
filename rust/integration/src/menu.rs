//! Split from main.rs (Neon review: 9 modules).
use super::*;

/// Interactive input channel. When stdin is a pipe but a controlling
/// terminal exists, keep /dev/tty (CONIN$ on Windows) open for the whole
/// process — dropping the handle made piped menus read EOF immediately.
pub(crate) fn interactive_available() -> bool {
    std::io::stdin().is_terminal() || tty_file().is_some()
}
fn tty_file() -> Option<&'static std::sync::Mutex<std::io::BufReader<std::fs::File>>> {
    use std::sync::OnceLock;
    static TTY: OnceLock<Option<std::sync::Mutex<std::io::BufReader<std::fs::File>>>> =
        OnceLock::new();
    TTY.get_or_init(|| {
        if std::io::stdin().is_terminal() {
            return None;
        }
        #[cfg(windows)]
        let path = "CONIN$";
        #[cfg(not(windows))]
        let path = "/dev/tty";
        std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(path)
            .ok()
            .map(|f| std::sync::Mutex::new(std::io::BufReader::new(f)))
    })
    .as_ref()
}
/// Read one line with a 64KiB cap (excess discarded to the newline)
/// and lossy UTF-8: unbounded/non-UTF-8 input must not hang or be
/// mistaken for EOF. Strips one trailing LF and an optional CR.
fn read_line_capped<R: BufRead>(reader: &mut R) -> Option<String> {
    // F-08: stream through fill_buf/consume with a hard cap.
    // read_until allocated the whole line first, so a multi-GB
    // line with no newline OOMed before the cap applied.
    const CAP: usize = 64 * 1024;
    // DS2: draining an overlong line is also bounded — an
    // endless no-newline stream must return the truncated line
    // instead of consuming input forever.
    const DRAIN_CAP: usize = 1024 * 1024;
    let mut buf: Vec<u8> = Vec::new();
    let mut drained: usize = 0;
    let mut saw_any = false;
    loop {
        let chunk = match reader.fill_buf() {
            Ok(c) => c,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        };
        if chunk.is_empty() {
            break; // EOF
        }
        saw_any = true;
        let nl = chunk.iter().position(|b| *b == b'\n');
        let take_end = nl.map(|i| i + 1).unwrap_or(chunk.len());
        if buf.len() < CAP {
            let take = (CAP - buf.len()).min(take_end);
            buf.extend_from_slice(&chunk[..take]);
        }
        reader.consume(take_end);
        drained += take_end;
        if nl.is_some() || drained >= DRAIN_CAP {
            break;
        }
    }
    if !saw_any {
        return None;
    }
    let mut line = String::from_utf8_lossy(&buf).into_owned();
    if line.ends_with('\n') {
        line.pop();
        if line.ends_with('\r') {
            line.pop();
        }
    }
    Some(line)
}
fn read_interactive_line() -> Option<String> {
    if let Some(tty) = tty_file() {
        read_line_capped(&mut *tty.lock().unwrap_or_else(|e| e.into_inner()))
    } else {
        read_line_capped(&mut std::io::stdin().lock())
    }
}
pub(crate) fn read_line_prompt(prompt: &str) -> Option<String> {
    print!("{prompt}");
    let _ = std::io::stdout().flush();
    read_interactive_line()
}
/// Read a password with terminal echo disabled; fail-closed: if echo
/// cannot be disabled on a terminal, return None instead of reading
/// the secret in cleartext.
pub(crate) fn read_password_prompt(prompt: &str) -> Option<String> {
    print!("{prompt}");
    let _ = std::io::stdout().flush();
    let guard = EchoGuard::disable()?;
    let line = read_interactive_line();
    drop(guard);
    println!();
    line
}
pub(crate) enum SecretLine {
    Line(String),
    Eof,
    EchoUnavailable,
}
/// Read one credential-bearing line with echo off on a terminal.
/// Pipe input reads normally; echo failure aborts (never cleartext).
pub(crate) fn read_secret_line() -> SecretLine {
    let guard = match EchoGuard::disable() {
        Some(g) => g,
        None => return SecretLine::EchoUnavailable,
    };
    let line = read_interactive_line();
    drop(guard);
    if interactive_available() {
        println!();
    }
    match line {
        Some(l) => SecretLine::Line(l),
        None => SecretLine::Eof,
    }
}

// ---- SIGINT/SIGTERM handling ----
// Baseline menu Ctrl-C exits 130 gracefully; without a handler the
// process dies by signal (rc=-2) and, worse, a password prompt's
// disabled terminal echo is never restored. The handler restores
// echo (async-signal-safe tcsetattr/SetConsoleMode) then exits 130
// for SIGINT; SIGTERM restores echo and re-raises with the default
// disposition. Windows uses SetConsoleCtrlHandler equivalently.
// Sweep-A A1: pthread_sigmask (SigBlock) only defers delivery on
// the calling thread; a process-directed SIGINT can run the handler
// on any other unblocked thread concurrently with register/drop.
// So everything the handler touches is atomic: the fd plus the one
// bit we changed (ECHO was on/off). No UnsafeCell termios snapshot
// for the handler to read half-written. The handler claims the fd
// (CAS to -2) before use; whoever loses the CAS (handler vs the
// guard's unregister) must not close it, so the fd can never be
// closed/reused under the handler. -1 = none, -2 = handler-claimed.
#[cfg(unix)]
static ECHO_FD: std::sync::atomic::AtomicI32 = std::sync::atomic::AtomicI32::new(-1);
#[cfg(unix)]
static ECHO_WAS_ON: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
#[cfg(windows)]
static ECHO_HANDLE: std::sync::atomic::AtomicIsize = std::sync::atomic::AtomicIsize::new(0);
#[cfg(windows)]
static ECHO_MODE: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);

#[cfg(unix)]
extern "C" fn on_signal(sig: i32) {
    unsafe {
        // Claim the published fd before touching it (A1). If the
        // guard unregistered first the CAS fails and its Drop has
        // already restored echo; if we win, Drop will not close.
        let mut fd = ECHO_FD.load(std::sync::atomic::Ordering::SeqCst);
        while fd >= 0 {
            match ECHO_FD.compare_exchange(
                fd,
                -2,
                std::sync::atomic::Ordering::SeqCst,
                std::sync::atomic::Ordering::SeqCst,
            ) {
                Ok(_) => {
                    // tcgetattr/tcsetattr are async-signal-safe.
                    // Restore only the ECHO bit we cleared; other
                    // termios settings are not ours to clobber.
                    let mut term: libc::termios = std::mem::zeroed();
                    if libc::tcgetattr(fd, &mut term) == 0 {
                        if ECHO_WAS_ON.load(std::sync::atomic::Ordering::SeqCst) {
                            term.c_lflag |= libc::ECHO;
                        } else {
                            term.c_lflag &= !libc::ECHO;
                        }
                        libc::tcsetattr(fd, libc::TCSANOW, &term);
                    }
                    break;
                }
                Err(cur) => fd = cur,
            }
        }
        if sig == libc::SIGINT {
            libc::_exit(130);
        }
        libc::signal(sig, libc::SIG_DFL);
        // H2: sa_mask blocks SIGINT+SIGTERM while this handler
        // runs, so a bare raise() only queues the signal as
        // pending and control falls through to _exit(143) — the
        // process never actually dies BY SIGTERM (parent sees a
        // normal exit 143, WIFSIGNALED false). Unblock first so
        // the re-raised signal kills us with the default action.
        // pthread_sigmask is async-signal-safe.
        let mut set: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut set);
        libc::sigaddset(&mut set, sig);
        libc::pthread_sigmask(libc::SIG_UNBLOCK, &set, std::ptr::null_mut());
        libc::raise(sig);
        libc::_exit(128 + sig);
    }
}
#[cfg(windows)]
unsafe extern "system" fn on_console_ctrl(ctrl: u32) -> i32 {
    // CTRL_C_EVENT=0, CTRL_BREAK_EVENT=1, CTRL_CLOSE_EVENT=2
    if ctrl <= 2 {
        // A1 (Windows twin): claim the handle (CAS to -1) before
        // use so Drop cannot CloseHandle it under us; if Drop
        // unregistered first, it already restored the mode.
        let mut h = ECHO_HANDLE.load(std::sync::atomic::Ordering::SeqCst);
        let mut claimed = false;
        while h != 0 && h != -1 {
            match ECHO_HANDLE.compare_exchange(
                h,
                -1,
                std::sync::atomic::Ordering::SeqCst,
                std::sync::atomic::Ordering::SeqCst,
            ) {
                Ok(_) => {
                    claimed = true;
                    break;
                }
                Err(cur) => h = cur,
            }
        }
        if claimed {
            #[link(name = "kernel32")]
            unsafe extern "system" {
                fn SetConsoleMode(h: isize, mode: u32) -> i32;
                fn ExitProcess(code: u32) -> !;
            }
            // SAFETY: kernel32 FFI; h was claimed via CAS above.
            unsafe {
                SetConsoleMode(h, ECHO_MODE.load(std::sync::atomic::Ordering::SeqCst));
                if ctrl == 0 {
                    ExitProcess(130);
                }
            }
        } else if ctrl == 0 {
            #[link(name = "kernel32")]
            unsafe extern "system" {
                fn ExitProcess(code: u32) -> !;
            }
            // SAFETY: kernel32 FFI, terminates the process.
            unsafe { ExitProcess(130) };
        }
    }
    0
}
pub(crate) fn install_signal_handlers() {
    #[cfg(unix)]
    unsafe {
        let mut sa: libc::sigaction = std::mem::zeroed();
        sa.sa_sigaction = on_signal as *const () as usize;
        // NEW-04: block both signals while either handler runs, so
        // SIGTERM cannot re-enter on_signal mid-SIGINT (or vv.).
        libc::sigemptyset(&mut sa.sa_mask);
        libc::sigaddset(&mut sa.sa_mask, libc::SIGINT);
        libc::sigaddset(&mut sa.sa_mask, libc::SIGTERM);
        sa.sa_flags = 0; // no SA_RESTART: blocking reads return EINTR
        libc::sigaction(libc::SIGINT, &sa, std::ptr::null_mut());
        libc::sigaction(libc::SIGTERM, &sa, std::ptr::null_mut());
    }
    #[cfg(windows)]
    unsafe {
        #[link(name = "kernel32")]
        unsafe extern "system" {
            fn SetConsoleCtrlHandler(
                handler: Option<unsafe extern "system" fn(u32) -> i32>,
                add: i32,
            ) -> i32;
        }
        SetConsoleCtrlHandler(Some(on_console_ctrl), 1);
    }
}
/// NEW-04: block SIGINT+SIGTERM on this thread for a critical
/// section, restoring the previous mask on drop, so a signal
/// delivered here stays pending until ECHO_FD is consistent again.
/// (Per-thread only — cross-thread safety comes from the atomics +
/// claim CAS above, sweep-A A1.) Nesting is safe: the inner guard
/// saves and restores the already-blocked mask.
#[cfg(unix)]
struct SigBlock(libc::sigset_t);
#[cfg(unix)]
impl SigBlock {
    fn new() -> Self {
        unsafe {
            let mut set: libc::sigset_t = std::mem::zeroed();
            let mut old: libc::sigset_t = std::mem::zeroed();
            libc::sigemptyset(&mut set);
            libc::sigaddset(&mut set, libc::SIGINT);
            libc::sigaddset(&mut set, libc::SIGTERM);
            libc::pthread_sigmask(libc::SIG_BLOCK, &set, &mut old);
            Self(old)
        }
    }
}
#[cfg(unix)]
impl Drop for SigBlock {
    fn drop(&mut self) {
        unsafe {
            libc::pthread_sigmask(libc::SIG_SETMASK, &self.0, std::ptr::null_mut());
        }
    }
}
#[cfg(unix)]
fn echo_register(fd: i32, saved: &libc::termios) {
    // Publish the ECHO bit before the fd: a handler that sees
    // fd>=0 (SeqCst) also sees the matching bit.
    let _block = SigBlock::new();
    ECHO_WAS_ON.store(
        saved.c_lflag & libc::ECHO != 0,
        std::sync::atomic::Ordering::SeqCst,
    );
    ECHO_FD.store(fd, std::sync::atomic::Ordering::SeqCst);
}
/// Unregister `fd`; true only if we won the CAS, i.e. no handler
/// has claimed it and the caller may close it (A1).
#[cfg(unix)]
fn echo_unregister(fd: i32) -> bool {
    let _block = SigBlock::new();
    ECHO_FD
        .compare_exchange(
            fd,
            -1,
            std::sync::atomic::Ordering::SeqCst,
            std::sync::atomic::Ordering::SeqCst,
        )
        .is_ok()
}
#[cfg(windows)]
fn echo_register(h: isize, mode: u32) {
    ECHO_MODE.store(mode, std::sync::atomic::Ordering::SeqCst);
    ECHO_HANDLE.store(h, std::sync::atomic::Ordering::SeqCst);
}
/// Unregister `h`; true only if we won the CAS, i.e. no console
/// handler has claimed it and the caller may close it (A1).
#[cfg(windows)]
fn echo_unregister(h: isize) -> bool {
    ECHO_HANDLE
        .compare_exchange(
            h,
            0,
            std::sync::atomic::Ordering::SeqCst,
            std::sync::atomic::Ordering::SeqCst,
        )
        .is_ok()
}

struct EchoGuard {
    // Owned duplicate of the terminal fd/handle: restore works even
    // if the original stdin/tty handle is closed or replaced while
    // the guard lives; Drop closes the duplicate unless a
    // signal handler claimed it first (A1).
    #[cfg(unix)]
    saved: Option<(i32, libc::termios)>,
    #[cfg(windows)]
    saved: Option<(isize, u32)>,
}
impl EchoGuard {
    fn disable() -> Option<Self> {
        #[cfg(unix)]
        unsafe {
            // Operate on the tty fd when stdin is piped.
            let fd = if std::io::stdin().is_terminal() {
                libc::STDIN_FILENO
            } else {
                use std::os::unix::io::AsRawFd;
                match tty_file() {
                    Some(t) => t
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .get_ref()
                        .as_raw_fd(),
                    None => return Some(Self { saved: None }),
                }
            };
            let mut term: libc::termios = std::mem::zeroed();
            if libc::tcgetattr(fd, &mut term) != 0 {
                return None;
            }
            let saved = term;
            // L-15: dup+register BEFORE disabling echo, so a signal
            // in between can always restore the terminal.
            let owned = libc::dup(fd);
            if owned < 0 {
                return None;
            }
            echo_register(owned, &saved);
            term.c_lflag &= !libc::ECHO;
            if libc::tcsetattr(fd, libc::TCSANOW, &term) != 0 {
                // Close only if no handler claimed it (A1); a
                // claimed fd stays open for the dying handler.
                if echo_unregister(owned) {
                    libc::close(owned);
                }
                return None;
            }
            Some(Self {
                saved: Some((owned, saved)),
            })
        }
        #[cfg(windows)]
        unsafe {
            #[link(name = "kernel32")]
            unsafe extern "system" {
                fn GetStdHandle(n: i32) -> isize;
                fn GetConsoleMode(h: isize, mode: *mut u32) -> i32;
                fn SetConsoleMode(h: isize, mode: u32) -> i32;
            }
            const STD_INPUT_HANDLE: i32 = -10;
            const ENABLE_ECHO_INPUT: u32 = 0x0004;
            let h = if std::io::stdin().is_terminal() {
                GetStdHandle(STD_INPUT_HANDLE)
            } else {
                use std::os::windows::io::AsRawHandle;
                match tty_file() {
                    Some(t) => t
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .get_ref()
                        .as_raw_handle() as isize,
                    None => return Some(Self { saved: None }),
                }
            };
            let mut mode: u32 = 0;
            if h == 0 || h == -1 || GetConsoleMode(h, &mut mode) == 0 {
                return if interactive_available() {
                    None
                } else {
                    Some(Self { saved: None })
                };
            }
            unsafe extern "system" {
                fn GetCurrentProcess() -> isize;
                fn DuplicateHandle(
                    src_proc: isize,
                    src: isize,
                    dst_proc: isize,
                    dst: *mut isize,
                    access: u32,
                    inherit: i32,
                    options: u32,
                ) -> i32;
            }
            const DUPLICATE_SAME_ACCESS: u32 = 0x2;
            let mut owned: isize = 0;
            let proc_h = GetCurrentProcess();
            if DuplicateHandle(proc_h, h, proc_h, &mut owned, 0, 0, DUPLICATE_SAME_ACCESS) == 0 {
                return None;
            }
            // L-15: register before disabling echo (signal race).
            echo_register(owned, mode);
            if SetConsoleMode(h, mode & !ENABLE_ECHO_INPUT) == 0 {
                // F-18: duplicated handle leaked on this path.
                // A1: close only if no handler claimed it.
                if echo_unregister(owned) {
                    #[link(name = "kernel32")]
                    unsafe extern "system" {
                        fn CloseHandle(h: isize) -> i32;
                    }
                    CloseHandle(owned);
                }
                return None;
            }
            Some(Self {
                saved: Some((owned, mode)),
            })
        }
        #[cfg(not(any(unix, windows)))]
        {
            Some(Self {})
        }
    }
}
impl Drop for EchoGuard {
    fn drop(&mut self) {
        // F-18: restore BEFORE unregistering. Unregister-first
        // opened a window where a signal handler saw no saved
        // state and exited leaving echo disabled.
        #[cfg(unix)]
        if let Some((fd, saved)) = self.saved {
            // SigBlock defers delivery on this thread; the claim
            // CAS covers handlers on other threads (A1): close
            // only if unregister won, else the handler owns fd.
            let _block = SigBlock::new();
            unsafe {
                libc::tcsetattr(fd, libc::TCSANOW, &saved);
            }
            if echo_unregister(fd) {
                unsafe {
                    libc::close(fd);
                }
            }
        }
        #[cfg(windows)]
        if let Some((h, mode)) = self.saved {
            unsafe {
                #[link(name = "kernel32")]
                unsafe extern "system" {
                    fn SetConsoleMode(h: isize, mode: u32) -> i32;
                    fn CloseHandle(h: isize) -> i32;
                }
                SetConsoleMode(h, mode);
                // A1: close only if no handler claimed it.
                if echo_unregister(h) {
                    CloseHandle(h);
                }
            }
        }
    }
}
pub(crate) const LOGO_LINES: [&str; 6] = [
    " █████╗            ██████╗ ██╗  ██╗ ███████╗  ██████╗ ██╗  ██╗",
    "██╔══██╗          ██╔════╝ ██║  ██║ ██╔════╝ ██╔════╝ ██║ ██╔╝",
    "███████║          ██║      ███████║ █████╗   ██║      █████╔╝ ",
    "██╔══██║  ██████╗ ██║      ██╔══██║ ██╔══╝   ██║      ██╔═██╗ ",
    "██║  ██║  ╚═════╝ ╚██████╗ ██║  ██║ ███████╗ ╚██████╗ ██║  ██║",
    "╚═╝  ╚═╝           ╚═════╝ ╚═╝  ╚═╝ ╚══════╝  ╚═════╝ ╚═╝  ╚═╝",
];
pub(crate) const LOGO_PALETTE: [u32; 7] = [26, 27, 32, 33, 39, 39, 39];

#[allow(clippy::if_same_then_else)]
pub(crate) fn logo_spread(lines: &[String], target: usize) -> Vec<String> {
    if lines.is_empty() {
        return Vec::new();
    }
    let chars: Vec<Vec<char>> = lines.iter().map(|l| l.chars().collect()).collect();
    let w0 = chars.iter().map(|l| l.len()).max().unwrap_or(0);
    if w0 >= target {
        return lines.to_vec();
    }
    let gaps: Vec<usize> = (1..w0.saturating_sub(1))
        .filter(|c| chars.iter().all(|l| *c >= l.len() || l[*c] == ' '))
        .collect();
    if gaps.is_empty() {
        return lines.to_vec();
    }
    let mut groups: Vec<Vec<usize>> = vec![vec![gaps[0]]];
    for c in &gaps[1..] {
        if *c == groups.last().unwrap().last().unwrap() + 1 {
            groups.last_mut().unwrap().push(*c);
        } else {
            groups.push(vec![*c]);
        }
    }
    let add = target - w0;
    let total_gap: usize = groups.iter().map(|g| g.len()).sum();
    let mut insert_at: std::collections::HashMap<usize, usize> = Default::default();
    let mut rem = add as i64;
    for (i, g) in groups.iter().enumerate() {
        let a: i64 = if i == groups.len() - 1 {
            rem
        } else if rem <= (groups.len() - 1 - i) as i64 {
            if rem > 0 { 1 } else { 0 }
        } else {
            // Python round() banker's
            let v = add as f64 * g.len() as f64 / total_gap as f64;
            let f = v.floor();
            let d = v - f;
            let r = if d > 0.5 {
                f + 1.0
            } else if d < 0.5 {
                f
            } else if (f as i64) % 2 == 0 {
                f
            } else {
                f + 1.0
            };
            (r as i64).max(1).min(rem - (groups.len() - 1 - i) as i64)
        };
        insert_at.insert(*g.last().unwrap(), a.max(0) as usize);
        rem -= a;
    }
    chars
        .iter()
        .map(|line| {
            let mut out = String::new();
            for (c, ch) in line.iter().enumerate() {
                out.push(*ch);
                if let Some(n) = insert_at.get(&c) {
                    out.push_str(&" ".repeat(*n));
                }
            }
            out
        })
        .collect()
}
pub(crate) fn logo_shift_a(lines: Vec<String>, n: usize) -> Vec<String> {
    lines
        .into_iter()
        .map(|line| {
            let ch: Vec<char> = line.chars().collect();
            if ch.len() > 8 + n {
                let mut out = " ".repeat(n);
                out.extend(&ch[..8]);
                out.extend(&ch[8 + n..]);
                out
            } else {
                line
            }
        })
        .collect()
}
pub(crate) fn logo_render() -> Vec<String> {
    let lines = logo_shift_a(
        logo_spread(
            &LOGO_LINES.iter().map(|s| s.to_string()).collect::<Vec<_>>(),
            76,
        ),
        2,
    );
    if !report::color_enabled() {
        return lines;
    }
    let refc: Vec<char> = lines[3].chars().collect();
    let mut segs: Vec<(usize, usize)> = Vec::new();
    let (mut start, mut end, mut gap) = (None::<usize>, 0usize, 0usize);
    for (i, ch) in refc.iter().enumerate() {
        if *ch != ' ' {
            if start.is_none() {
                start = Some(i);
            }
            end = i;
            gap = 0;
        } else if start.is_some() {
            gap += 1;
            if gap >= 3 {
                segs.push((start.unwrap(), end));
                start = None;
                gap = 0;
            }
        }
    }
    if let Some(st) = start {
        segs.push((st, end));
    }
    let bounds: Vec<f64> = segs
        .windows(2)
        .map(|w| (w[0].1 + w[1].0) as f64 / 2.0)
        .collect();
    lines
        .iter()
        .map(|line| {
            let mut out = String::new();
            for (ci, ch) in line.chars().enumerate() {
                if ch == ' ' {
                    out.push(ch);
                } else {
                    let gi = bounds.iter().filter(|b| ci as f64 > **b).count();
                    out.push_str(&format!(
                        "\x1b[38;5;{}m{}",
                        LOGO_PALETTE[gi.min(LOGO_PALETTE.len() - 1)],
                        ch
                    ));
                }
            }
            out.push_str("\x1b[0m");
            out
        })
        .collect()
}
pub(crate) fn white(s: &str) -> String {
    report::c("97", s)
}

pub(crate) fn print_banner(app: &App) {
    let w = 78usize;
    let border = report::cyan(&"═".repeat(w));
    println!("{border}");
    let logo = logo_render();
    let logo_w = logo
        .iter()
        .map(|l| report::disp_width(l))
        .max()
        .unwrap_or(0);
    let logo_pad = " ".repeat(w.saturating_sub(logo_w) / 2);
    for line in &logo {
        println!("{logo_pad}{line}");
    }
    println!("{border}");
    // Network info cache: complete results refresh after 5 min
    // (egress IP can change mid-session), failures retry after 60s,
    // showing the last info meanwhile.
    #[derive(Clone)]
    struct BannerNet {
        v4: Option<String>,
        v6: Option<String>,
        v6_state: Option<bool>, // Some(true)=verified, Some(false)=none, None=untested
        geo: Option<(String, String, String, Option<bool>)>, // country, city, org, hosting
        geo_for_v6: bool,       // M11: geo was fetched for the v6 egress
    }
    static NET: OnceLock<Mutex<Option<(std::time::Instant, BannerNet, bool)>>> = OnceLock::new();
    let cell = NET.get_or_init(|| Mutex::new(None));
    let net = {
        let cached = cell.lock().unwrap_or_else(|e| e.into_inner()).clone();
        match cached {
            Some((at, n, true)) if at.elapsed() < Duration::from_secs(300) => n,
            Some((at, n, false)) if at.elapsed() < Duration::from_secs(60) => n,
            _ => {
                // S12-01: banner probes honor --ipv4-only/--ipv6-only;
                // the excluded family is shown untested, not probed.
                let (v4, v6) = std::thread::scope(|sc| {
                    // audit3 E-1: a 6s total budget lets the first
                    // source (6s cap) starve the rest; baseline
                    // banner budget is 15s for egress+geo. 10s here
                    // (v4/v6 parallel) + 5s geo keeps that wall.
                    let h4 = if app.args.ipv6_only {
                        None
                    } else {
                        Some(sc.spawn(|| {
                            egress::get_egress_ip(&app.client, Some(Duration::from_secs(10)))
                                .map(|i| i.to_string())
                        }))
                    };
                    let h6 = if app.args.ipv4_only {
                        None
                    } else {
                        Some(sc.spawn(|| {
                            egress::get_egress_ip6(&app.client, Some(Duration::from_secs(10)))
                                .map(|i| i.to_string())
                        }))
                    };
                    (
                        h4.and_then(|h| h.join().unwrap_or(None)),
                        h6.and_then(|h| h.join().unwrap_or(None)),
                    )
                });
                let v6_state = if app.args.ipv4_only {
                    None // excluded by flag: untested, not "none"
                } else if v6.is_some() {
                    Some(true)
                } else {
                    // UDP route probe distinguishes "no v6" from untested.
                    let probe = std::net::UdpSocket::bind("[::]:0").and_then(|u| {
                        u.connect("[2606:4700:4700::1111]:53")?;
                        u.local_addr()
                    });
                    match probe {
                        Ok(a) if egress::is_public_unicast(a.ip()) => None,
                        _ => Some(false),
                    }
                };
                // DS2: --ipv6-only / v4-failed hosts still get geo
                // from the v6 egress instead of a permanent blank.
                // M11: remember WHICH egress the geo belongs to;
                // it was only ever rendered on the IPv4 line, so
                // v6 geo was fetched then discarded.
                let geo_for_v6 = v4.is_none() && v6.is_some();
                let geo = v4.as_ref().or(v6.as_ref()).and_then(|ip| {
                    let mut r = HttpRequest::get(format!("https://ipwho.is/{ip}"))
                        .header("User-Agent", &acheck_leg_network::transport::ua_tool());
                    r.timeout = Duration::from_secs(5);
                    r.attempts = 1;
                    r.use_cache = false;
                    let resp = app.client.get_raw(&r).ok()?;
                    if resp.status != 200 || !resp.complete {
                        return None;
                    }
                    let d: Value = serde_json::from_slice(&resp.body).ok()?;
                    if d.get("success").and_then(|v| v.as_bool()) != Some(true) {
                        return None;
                    }
                    let clean = |v: Option<&Value>| {
                        v.and_then(|x| x.as_str())
                            .map(|x| report::strip_cc(x).trim().to_string())
                            .unwrap_or_default()
                    };
                    let org = {
                        let o = clean(d.pointer("/connection/org"));
                        if o.is_empty() {
                            clean(d.pointer("/connection/isp"))
                        } else {
                            o
                        }
                    };
                    let (country, city) = (clean(d.get("country")), clean(d.get("city")));
                    let hosting = d.pointer("/security/hosting").and_then(|v| v.as_bool());
                    // S12-05: success with no displayable field is
                    // incomplete (60s retry), not a complete geo.
                    if country.is_empty() && city.is_empty() && org.is_empty() && hosting.is_none()
                    {
                        return None;
                    }
                    Some((country, city, org, hosting))
                });
                let n = BannerNet {
                    v4,
                    v6,
                    v6_state,
                    geo,
                    geo_for_v6,
                };
                // S12-01: an excluded family does not make the
                // banner permanently incomplete.
                let permanent = n.geo.is_some()
                    && (n.v4.is_some() || n.v6.is_some())
                    && (app.args.ipv4_only || n.v6_state.is_some());
                *cell.lock().unwrap_or_else(|e| e.into_inner()) =
                    Some((std::time::Instant::now(), n.clone(), permanent));
                n
            }
        }
    };
    let si = system_info(app.lang);
    let os_name = report::strip_cc(si.get("os").and_then(|v| v.as_str()).unwrap_or("?"));
    let arch = report::strip_cc(si.get("arch").and_then(|v| v.as_str()).unwrap_or("?"));
    // No runtime token in the banner (user decision 2026-12-11): neither
    // "Python x.y.z" nor "Rust" — system line stays name/arch only.
    let sys_val = report::truncate_disp(
        &format!("{os_name} · {arch}"),
        w.saturating_sub(1 + report::disp_width(t(app.lang, "bn_system")) + 3),
    );
    println!(
        " {}:  {}",
        report::cyan(t(app.lang, "bn_system")),
        white(&sys_val)
    );
    let cores_n = std::thread::available_parallelism().map(|n| n.get()).ok();
    let cores = cores_n.map(|n| n.to_string()).unwrap_or_else(|| "?".into());
    let cores_word = if app.lang == Lang::Ru {
        acheck_i18n::ru_plural(cores_n.unwrap_or(0) as i64, " ядро", " ядра", " ядер").to_string()
    } else if app.lang == Lang::En && cores_n == Some(1) {
        " core".to_string()
    } else {
        t(app.lang, "bn_cores").to_string()
    };
    let hw_budget = w.saturating_sub(1 + report::disp_width(t(app.lang, "bn_hardware")) + 3);
    let hw_tail = format!(
        " ({cores}{cores_word}) · {} {} · {} {}",
        t(app.lang, "sys_mem"),
        report::strip_cc(si.get("mem").and_then(|v| v.as_str()).unwrap_or("?")),
        t(app.lang, "sys_disk"),
        report::strip_cc(si.get("disk").and_then(|v| v.as_str()).unwrap_or("?"))
    );
    let cpu = report::strip_cc(si.get("cpu").and_then(|v| v.as_str()).unwrap_or("?"));
    let hw_val = report::truncate_disp(
        &format!(
            "{}{}",
            report::truncate_disp(&cpu, hw_budget.saturating_sub(report::disp_width(&hw_tail))),
            hw_tail
        ),
        hw_budget,
    );
    println!(
        " {}:  {}",
        report::cyan(t(app.lang, "bn_hardware")),
        white(&hw_val)
    );
    let geo_txt_of = |geo: &Option<(String, String, String, Option<bool>)>| -> String {
        match geo {
            Some((country, city, org, hosting)) => {
                let mut parts: Vec<String> = Vec::new();
                let ctry = geo_l10n::loc_country_name(app.lang, country);
                if !ctry.is_empty() {
                    parts.push(ctry);
                }
                let cty = geo_l10n::loc_city(app.lang, city, Some(country));
                if !cty.is_empty() {
                    parts.push(cty);
                }
                match hosting {
                    Some(true) => parts.push(t(app.lang, "dc").to_string()),
                    Some(false) => parts.push(t(app.lang, "residential").to_string()),
                    None => {}
                }
                if !org.is_empty() {
                    parts.push(org.clone());
                }
                if parts.is_empty() {
                    String::new()
                } else {
                    format!(" {}", parts.join(" · "))
                }
            }
            None => String::new(),
        }
    };
    let v4 = match &net.v4 {
        Some(ip) => {
            let geo_txt = if net.geo_for_v6 {
                String::new()
            } else {
                geo_txt_of(&net.geo)
            };
            let txt = report::truncate_disp(
                &format!("{ip}{geo_txt}"),
                w.saturating_sub(1 + report::disp_width(t(app.lang, "bn_network")) + 3 + 7),
            );
            format!("{} {}", report::green("●"), white(&txt))
        }
        None => format!(
            "{} {}",
            report::dim("○"),
            white(t(
                app.lang,
                if app.args.ipv6_only {
                    "bn_untested"
                } else {
                    "bn_none"
                }
            ))
        ),
    };
    println!(
        " {}:  {}{}",
        report::cyan(t(app.lang, "bn_network")),
        white("IPv4 "),
        v4
    );
    let v6mark = if net.v6.is_some() {
        report::green("●")
    } else {
        report::dim("○")
    };
    let v6t = match &net.v6 {
        Some(addr) => {
            let geo_txt = if net.geo_for_v6 {
                geo_txt_of(&net.geo)
            } else {
                String::new()
            };
            let txt = report::truncate_disp(
                &format!("{addr}{geo_txt}"),
                w.saturating_sub(1 + report::disp_width(t(app.lang, "bn_network")) + 3 + 7),
            );
            format!(" {txt}")
        }
        None if net.v6_state == Some(false) => format!(" {}", t(app.lang, "bn_none")),
        None => format!(" {}", t(app.lang, "bn_untested")),
    };
    println!(
        "{}{}{}{}",
        " ".repeat(report::disp_width(t(app.lang, "bn_network")) + 4),
        white("IPv6 "),
        v6mark,
        white(&v6t)
    );
    let legend = format!(
        "{} {} · {} {} · {} {}",
        report::green("●"),
        white(t(app.lang, "bn_ok")),
        report::dim("○"),
        white(t(app.lang, "bn_untested")),
        report::red("●"),
        white(t(app.lang, "bn_fault"))
    );
    println!(" {}:  {}", report::cyan(t(app.lang, "bn_status")), legend);
    println!("{border}");
}
pub(crate) fn print_menu(app: &App) {
    let lang = app.lang;
    let item = |n: u32, key: &str| format!("{} {}", report::cyan(&format!("{n}.")), t(lang, key));
    let rows: Vec<(String, String)> = vec![
        (
            report::cyan(t(lang, "grp_ip")),
            report::cyan(t(lang, "grp_net")),
        ),
        (item(1, "m_self"), item(7, "m_proxy")),
        (item(2, "m_query"), item(8, "m_dnsleak")),
        (item(3, "m_stream"), item(9, "m_tcpping")),
        (
            report::cyan(t(lang, "grp_sys")),
            report::cyan(t(lang, "grp_tools")),
        ),
        (item(4, "m_sysinfo"), item(10, "m_explain")),
        (item(5, "m_lang"), item(11, "m_batch")),
        (item(6, "m_update"), item(12, "m_speed")),
        (item(13, "m_shortcut"), String::new()),
    ];
    let colw = 40usize;
    for (left, right) in rows {
        // H17: a left cell wider than the column (ja menu) made
        // pad() a no-op and glued the right cell on with zero
        // gap; an exactly-40 left cell did the same. Always
        // reserve a 2-column gutter: content truncates to
        // colw-2, the column stays colw wide.
        if right.is_empty() {
            // Lone left cell (item 13) spans the full width; the
            // 38-wide column truncated en/fa shortcut labels.
            println!("  {}", report::truncate_disp(&left, 78));
            continue;
        }
        let left = report::pad(&report::truncate_disp(&left, colw - 2), colw);
        let right = report::truncate_disp(&right, 82 - 2 - colw);
        println!("  {left}{right}");
    }
    println!("{}", report::cyan(&"═".repeat(78)));
    println!("  {} {}", report::cyan("0."), t(lang, "m_quit"));
    println!("{}", report::cyan(&"═".repeat(78)));
    println!();
}

pub(crate) fn menu(app: &App) -> i32 {
    let mut lang = app.lang;
    let mut first = true;
    loop {
        if !first {
            println!("{}", report::cyan(&"─".repeat(78)));
        }
        first = false;
        // rebuild app view with current lang
        let cur = App {
            lang,
            client: app.client.clone(),
            args: app.args.clone(),
            geo_started: Mutex::new(true),
            speed_decision: app.speed_decision.clone(),
        };
        print_banner(&cur);
        print_menu(&cur);
        let choice = match read_line_prompt(t(lang, "prompt_choice2")) {
            Some(c) => c.trim().to_lowercase(),
            None => {
                eprintln!("\n  {}", t(lang, "cancelled"));
                return 130;
            }
        };
        match choice.as_str() {
            "q" | "0" => break,
            "5" => {
                let langs = Lang::ALL;
                let names = [
                    "简体中文",
                    "繁體中文",
                    "English",
                    "日本語",
                    "Русский",
                    "فارسی",
                ];
                println!();
                for (i, lg) in langs.iter().enumerate() {
                    let mark = if *lg == lang { " ←" } else { "" };
                    println!("  [{}] {}{}", i + 1, names[i], mark);
                }
                println!("  [0] {}", t(lang, "back"));
                let prompt = match lang {
                    Lang::Zh => "请选择 [0-6]: ",
                    Lang::ZhTw => "請選擇 [0-6]: ",
                    Lang::En => "Choose [0-6]: ",
                    Lang::Ja => "選択してください [0-6]: ",
                    Lang::Ru => "Выберите [0-6]: ",
                    Lang::Fa => "انتخاب کنید [0-6]: ",
                };
                match read_line_prompt(prompt) {
                    None => {
                        eprintln!("\n  {}", t(lang, "cancelled"));
                        return 130;
                    }
                    Some(sel) => {
                        let sel = sel.trim();
                        if sel == "0" || sel.eq_ignore_ascii_case("b") {
                            continue;
                        }
                        match sel.parse::<usize>() {
                            Ok(idx) if (1..=6).contains(&idx) => {
                                lang = langs[idx - 1];
                                println!("  → {}", names[idx - 1]);
                            }
                            _ => println!("{}", t(lang, "invalid_input")),
                        }
                    }
                }
            }
            "1" => {
                run_active(&cur);
            }
            "3" => {
                // audit3 E-8: baseline run_streaming_only shape --
                // detecting line, egress per stack (family flags pin
                // one stack), failure line when no egress at all,
                // section header, then one table per egress.
                println!("  {}", t(lang, "detecting_egress"));
                let mut egresses: Vec<(IpAddr, Family)> = Vec::new();
                if !cur.args.ipv6_only
                    && let Some(ip) = egress::get_egress_ip(&cur.client, None)
                {
                    egresses.push((ip, Family::V4));
                }
                if !cur.args.ipv4_only
                    && let Some(ip) = egress::get_egress_ip6(&cur.client, None)
                {
                    egresses.push((ip, Family::V6));
                }
                if egresses.is_empty() {
                    println!("  {}", report::red(t(lang, "egress_fail")));
                } else {
                    report::section(t(lang, "sec_stream"));
                    for (ip, fam) in egresses {
                        println!(
                            "  {}: {}",
                            t(lang, "current_egress"),
                            report::cyan(&ip.to_string())
                        );
                        let j = streaming_json(&cur, fam);
                        report::print_streaming(lang, &j);
                    }
                }
            }
            "4" => {
                let si = system_info(lang);
                let io = disk_io_test().unwrap_or(Value::Null);
                report::print_system(lang, &si, &io);
            }
            "10" => println!("{}", explain(lang)),
            "11" => {
                println!();
                run_batch_nodes(&cur);
            }
            "12" => {
                println!();
                let _ = run_speed_only(&cur);
            }
            "13" => shortcut_menu(&cur),
            "6" => {
                println!();
                check_update(&cur);
            }
            "8" => {
                println!();
                run_dnsleak_only(&cur);
            }
            "9" => run_tcpping_only(&cur),
            "7" => loop {
                let pinp = match read_line_prompt(t(lang, "prompt_proxy")) {
                    Some(v) => v,
                    None => {
                        eprintln!("\n  {}", t(lang, "cancelled"));
                        return 130;
                    }
                };
                let pinp_t = pinp.trim();
                if pinp_t.eq_ignore_ascii_case("q") {
                    return 0;
                }
                if pinp_t.eq_ignore_ascii_case("b") || pinp_t.is_empty() {
                    break;
                }
                let (host, port) = match batch::parse_host_port_strict(pinp_t) {
                    Some(v) => v,
                    None => {
                        println!("{}", t(lang, "invalid_proxy_format"));
                        continue;
                    }
                };
                let user_in = match read_line_prompt(t(lang, "prompt_proxy_user")) {
                    Some(v) => v,
                    None => {
                        eprintln!("\n  {}", t(lang, "cancelled"));
                        return 130;
                    }
                };
                // Neon-final: trim the menu username -- surrounding
                // whitespace is paste noise, and a spaces-only entry
                // means "no auth", not a username of spaces that
                // then demands a password and fails auth.
                let user_in = menu_proxy_user(&user_in);
                let (user, pass) = if !user_in.is_empty() {
                    match read_password_prompt(t(lang, "prompt_proxy_pass")) {
                        Some(p) => (Some(user_in), Some(p)),
                        None => {
                            eprintln!("\n  {}", t(lang, "cancelled"));
                            return 130;
                        }
                    }
                } else {
                    (None, None)
                };
                println!();
                run_proxy_diag(&cur, &host, port, user.as_deref(), pass.as_deref(), false);
            },
            "2" => {
                let inp = match read_line_prompt(t(lang, "prompt_ip")) {
                    Some(v) => v,
                    None => {
                        eprintln!("\n  {}", t(lang, "cancelled"));
                        return 130;
                    }
                };
                let inp_t = inp.trim().to_lowercase();
                if inp_t == "q" {
                    return 0;
                }
                if inp_t == "b" || inp_t.is_empty() {
                    continue;
                }
                match parse_any_ip(&inp_t) {
                    // S12-02: same family check as CLI passive.
                    Ok((_, ver))
                        if passive_family_conflict(cur.args.ipv4_only, cur.args.ipv6_only, ver)
                            .is_some() =>
                    {
                        let msg =
                            passive_family_conflict(cur.args.ipv4_only, cur.args.ipv6_only, ver)
                                .unwrap();
                        println!("[Error] {msg}");
                    }
                    Ok((ip, ver)) => {
                        // H1: passive panic is reported, menu survives.
                        match run_passive_guarded(&cur, ip, false) {
                            Some(res) => {
                                let fetch = wd_fetch(&cur);
                                report::print_passive(lang, &res, ver == 6, Some(&fetch));
                            }
                            None => eprintln!(
                                "{}",
                                passive_panic_error()
                                    .get("error")
                                    .and_then(|v| v.as_str())
                                    .unwrap_or("internal panic in passive section")
                            ),
                        }
                    }
                    Err(key) => {
                        if key == "invalid_ip" {
                            println!("{}", t(lang, "invalid_ip"));
                        } else {
                            println!("  {}", report::dim(t(lang, key)));
                        }
                    }
                }
            }
            _ => println!("{}", t(lang, "invalid_input")),
        }
    }
    0
}

/// Menu proxy username: surrounding whitespace is paste noise;
/// a spaces-only entry means "no auth" (Neon-final).
pub(crate) fn menu_proxy_user(raw: &str) -> String {
    raw.trim().to_string()
}

pub(crate) fn run_batch_nodes(app: &App) {
    println!("{}", t(app.lang, "batch_hint"));
    let mut nodes = Vec::new();
    loop {
        match read_secret_line() {
            SecretLine::Line(l) if l.trim().eq_ignore_ascii_case("b") => return,
            SecretLine::Line(l) if !l.trim().is_empty() => match batch::parse_node_line(&l) {
                // F-25: menu batch shares the CLI 256-node cap;
                // excess nodes are refused, not silently queued
                // into an unbounded probe pool.
                Some(n) if nodes.len() < batch::MAX_BATCH_NODES => nodes.push(n),
                // S12-07: localized (inline match precedent: the
                // language picker prompt in menu()).
                Some(_) => println!(
                    "{}",
                    match app.lang {
                        Lang::Zh => format!("节点过多（上限 {}）", batch::MAX_BATCH_NODES),
                        Lang::ZhTw => format!("節點過多（上限 {}）", batch::MAX_BATCH_NODES),
                        Lang::En => format!("too many nodes (max {})", batch::MAX_BATCH_NODES),
                        Lang::Ja =>
                            format!("ノードが多すぎます（上限 {}）", batch::MAX_BATCH_NODES),
                        Lang::Ru =>
                            format!("слишком много узлов (макс. {})", batch::MAX_BATCH_NODES),
                        Lang::Fa =>
                            format!("گره‌ها بیش از حد هستند (حداکثر {})", batch::MAX_BATCH_NODES),
                    }
                ),
                None => println!("{}", t(app.lang, "invalid_input")),
            },
            SecretLine::EchoUnavailable => {
                println!("{}", report::red(t(app.lang, "batch_echo_unavailable")));
                return;
            }
            _ => break,
        }
    }
    if nodes.is_empty() {
        return;
    }
    let results = batch_node_test_pool(&nodes);
    report::print_batch(app.lang, &sanitize_batch(&results, true));
    batch_best_throughput(app, &results);
}

/// Neon-C: menu probes honor --ipv4-only/--ipv6-only like the
/// banner/streaming paths (S12-01); 0 = either family.
pub(crate) fn menu_family(ipv4_only: bool, ipv6_only: bool) -> u8 {
    if ipv6_only {
        6
    } else if ipv4_only {
        4
    } else {
        0
    }
}
pub(crate) fn run_dnsleak_only(app: &App) {
    // --ipv6-only must not silently probe the IPv4 egress.
    // DS2: family 0 (either) falls back to v6 when v4 probing
    // fails (pure-v6 host); explicit --ipv4-only never does.
    let egress_ip = match menu_family(app.args.ipv4_only, app.args.ipv6_only) {
        6 => egress::get_egress_ip6(&app.client, None),
        4 => egress::get_egress_ip(&app.client, None),
        _ => egress::get_egress_ip(&app.client, None)
            .or_else(|| egress::get_egress_ip6(&app.client, None)),
    };
    let leak = dns_leak_check(app, egress_ip);
    match leak.get("verdict").and_then(|v| v.as_str()) {
        Some("public_dns") => println!("  {}", report::dim(t(app.lang, "diag_dns_public"))),
        _ => match leak.get("asn_mismatch").and_then(|v| v.as_bool()) {
            Some(true) => {
                println!("  {}", report::red(t(app.lang, "diag_dns_leaked")));
                if let Some(rows) = leak.pointer("/detail/resolvers").and_then(|v| v.as_array()) {
                    for r in rows {
                        // Upstream text: strip_cc against terminal escape injection.
                        let org = r.get("org").and_then(|v| v.as_str()).unwrap_or("?");
                        // S12-06: string ASN must not gain JSON quotes.
                        let asn = asn_display(r.get("asn"));
                        println!(
                            "    {} ({}, AS{})",
                            report::strip_cc(
                                r.get("resolver").and_then(|v| v.as_str()).unwrap_or("")
                            ),
                            report::strip_cc(org),
                            report::strip_cc(&asn)
                        );
                    }
                }
            }
            Some(false) => println!("  {}", report::green(t(app.lang, "diag_dns_clean"))),
            None => println!("  {}", report::dim(t(app.lang, "diag_dns_unknown"))),
        },
    }
}

pub(crate) fn run_tcpping_only(app: &App) {
    loop {
        let inp = match read_line_prompt(t(app.lang, "prompt_tcp")) {
            Some(v) => v,
            None => return,
        };
        let inp = inp.trim();
        if inp.eq_ignore_ascii_case("b") || inp.is_empty() {
            return;
        }
        match batch::parse_host_port_strict(inp) {
            Some((host, port)) => {
                // audit3 E-9: baseline tcp_ping_stats defaults
                // count=10, timeout=3.
                let tcp = tcp_ping::tcp_ping_stats(
                    &host,
                    port,
                    10,
                    Duration::from_secs(3),
                    menu_family(app.args.ipv4_only, app.args.ipv6_only),
                );
                if tcp.ok {
                    println!(
                        "  {}",
                        pct_format(
                            t(app.lang, "diag_tcp_ok"),
                            &[
                                &format!("{:.1}", tcp.avg_ms.unwrap_or(0.0)),
                                &format!("{:.1}", tcp.jitter_ms.unwrap_or(0.0)),
                                &format!("{:.1}", tcp.loss_pct.unwrap_or(0.0))
                            ]
                        )
                    );
                    // audit3 E-9: baseline "    min X ms / max Y ms"
                    // with localized min/max labels (L0032/L0033).
                    println!(
                        "    {} {:.1} ms / {} {:.1} ms",
                        inl(app.lang, "L0032"),
                        tcp.min_ms.unwrap_or(0.0),
                        inl(app.lang, "L0033"),
                        tcp.max_ms.unwrap_or(0.0)
                    );
                } else {
                    println!("  {}", report::red(t(app.lang, "diag_tcp_fail")));
                }
            }
            None => println!("{}", t(app.lang, "invalid_input")),
        }
    }
}

pub(crate) fn inl(lang: Lang, id: &str) -> String {
    inline_template(lang, id)
        .map(|t| t.to_string())
        .unwrap_or_else(|| format!("<missing:{id}>"))
}
/// S12-06: ASN display without JSON quoting for string values.
pub(crate) fn asn_display(v: Option<&Value>) -> String {
    match v {
        Some(Value::String(s)) => s.clone(),
        Some(Value::Null) | None => "?".into(),
        Some(other) => other.to_string(),
    }
}

/// S12-03: scope answer parsing. Prompt declares default 1, so
/// empty = user-level; "1"/"2" explicit; anything else invalid
/// (caller re-prompts); EOF is handled by the caller as cancel.
#[cfg(any(unix, test))]
pub(crate) fn parse_scope_answer(ans: &str) -> Option<bool> {
    match ans.trim() {
        "" | "1" => Some(false),
        "2" => Some(true),
        _ => None,
    }
}

/// Returns Some(system?) or None when the user cancels (EOF).
/// M12: only called from the unix menu loop — on Windows the
/// [13] early-return made this (and parse_scope_answer) dead
/// code and clippy -D warnings failed the Windows build.
#[cfg(unix)]
pub(crate) fn shortcut_menu_scope(app: &App) -> Option<bool> {
    shortcut_menu_scope_unix(app)
}
#[cfg(unix)]
fn shortcut_menu_scope_unix(app: &App) -> Option<bool> {
    // returns system? baseline _shortcut_menu_scope: both installed -> ask
    let sysroot = std::env::var("ACHECK_SYSROOT")
        .ok()
        .filter(|v| !v.is_empty())
        .map(std::path::PathBuf::from);
    // audit3 P-15: a corrupt/unreadable side must not be silently
    // masked by the healthy side -- warn (L0113) and treat that
    // side as not installed for scope choice only; the operation
    // itself still fail-closes on the corrupt state.
    let installed = |system: bool| -> bool {
        let scope = if system {
            leg_update_pack::shortcut::Scope::System
        } else {
            leg_update_pack::shortcut::Scope::User
        };
        match leg_update_pack::shortcut::shortcut_paths(scope, None, sysroot.as_deref()) {
            Ok(paths) => match leg_update_pack::shortcut::load_state(&paths) {
                Ok((Some(st), false)) => !st.entries.is_empty(),
                Ok((_, true)) | Err(_) => {
                    println!(
                        "{}",
                        pct_format(
                            &inl(app.lang, "L0113"),
                            &[&paths.state_path.display().to_string()]
                        )
                    );
                    false
                }
                Ok((None, false)) => false,
            },
            Err(_) => false,
        }
    };
    let (u, sy) = (installed(false), installed(true));
    if u && sy {
        // S12-03: invalid input re-prompts; EOF cancels instead of
        // silently choosing user-level.
        loop {
            let ans = read_line_prompt(&inl(app.lang, "L0150"))?;
            match parse_scope_answer(&ans) {
                Some(system) => return Some(system),
                None => println!("{}", t(app.lang, "invalid_input")),
            }
        }
    } else {
        Some(sy)
    }
}
pub(crate) fn shortcut_menu(app: &App) {
    let lang = app.lang;
    // SUPP-09: Windows gate at entry. Previously [13]->[1] asked
    // the install scope first and only then reported unsupported.
    #[cfg(not(unix))]
    {
        println!(
            "{}",
            inline_template(lang, "L0034").unwrap_or(
                "Command shortcut management only supports Linux and macOS, not Windows."
            )
        );
    }
    #[cfg(unix)]
    loop {
        println!();
        println!("  {}", report::cyan(&inl(lang, "L0151")));
        println!("  [1] {}", inl(lang, "L0152"));
        println!("  [2] {}", inl(lang, "L0153"));
        println!("  [3] {}", inl(lang, "L0154"));
        println!("  [4] {}", inl(lang, "L0155"));
        println!("  [0] {}", t(lang, "back"));
        let sel = match read_line_prompt(&inl(lang, "L0156")) {
            Some(v) => v.trim().to_lowercase(),
            None => return,
        };
        let mut sub = App {
            lang,
            client: app.client.clone(),
            args: app.args.clone(),
            geo_started: Mutex::new(true),
            speed_decision: app.speed_decision.clone(),
        };
        sub.args.json = false;
        sub.args.names = None;
        sub.args.old_name = None;
        sub.args.new_name = None;
        match sel.as_str() {
            "0" | "b" | "q" => return,
            "2" => {
                let Some(system) = shortcut_menu_scope(app) else {
                    continue;
                };
                sub.args.system = system;
                cmd_shortcut(&sub, "status");
                println!();
            }
            "1" => {
                println!("{}", inl(lang, "L0157"));
                // S12-03: invalid scope re-prompts, EOF cancels.
                let mut system = None;
                while let Some(v) = read_line_prompt(&inl(lang, "L0158")) {
                    match parse_scope_answer(&v) {
                        Some(s) => {
                            system = Some(s);
                            break;
                        }
                        None => println!("{}", t(lang, "invalid_input")),
                    }
                }
                let Some(system) = system else {
                    continue;
                };
                sub.args.system = system;
                cmd_shortcut(&sub, "install");
            }
            "3" => {
                let Some(system) = shortcut_menu_scope(app) else {
                    continue;
                };
                sub.args.system = system;
                cmd_shortcut(&sub, "status");
                println!();
                let old = match read_line_prompt(&inl(lang, "L0159")) {
                    Some(v) => v.trim().to_string(),
                    None => continue,
                };
                if old.is_empty() {
                    continue;
                }
                let new_prompt = inl(lang, "L0117");
                let new = match read_line_prompt(&new_prompt) {
                    Some(v) => v.trim().to_string(),
                    None => continue,
                };
                if new.is_empty() {
                    continue;
                }
                sub.args.old_name = Some(old);
                sub.args.new_name = Some(new);
                cmd_shortcut(&sub, "change");
            }
            "4" => {
                let Some(system) = shortcut_menu_scope(app) else {
                    continue;
                };
                sub.args.system = system;
                cmd_shortcut_menu_remove(&sub);
            }
            _ => println!("{}", t(lang, "invalid_input")),
        }
    }
}

#[cfg(test)]
mod neon10_tests {
    use super::*;
    #[test]
    fn neon10_read_line_capped_bounds_and_continues() {
        let big = vec![b'x'; 200_000];
        let mut data = big.clone();
        data.extend_from_slice(b"\nnext\n");
        let mut cur = std::io::Cursor::new(data);
        let line = read_line_capped(&mut cur).unwrap();
        assert_eq!(line.len(), 64 * 1024);
        assert_eq!(read_line_capped(&mut cur).unwrap(), "next");
        let mut empty = std::io::Cursor::new(Vec::<u8>::new());
        assert!(read_line_capped(&mut empty).is_none());
        // DS2: endless no-newline stream returns truncated, bounded.
        struct Endless {
            served: usize,
        }
        impl std::io::Read for Endless {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                buf.fill(b'x');
                Ok(buf.len())
            }
        }
        impl BufRead for Endless {
            fn fill_buf(&mut self) -> std::io::Result<&[u8]> {
                Ok(&[b'x'; 8192])
            }
            fn consume(&mut self, amt: usize) {
                self.served += amt;
            }
        }
        let mut endless = Endless { served: 0 };
        let line = read_line_capped(&mut endless).unwrap();
        assert_eq!(line.len(), 64 * 1024);
        assert!(endless.served <= 1024 * 1024 + 8192, "{}", endless.served);
    }
    #[test]
    fn s12_03_scope_answer_parsing() {
        assert_eq!(parse_scope_answer(""), Some(false)); // declared default 1
        assert_eq!(parse_scope_answer("1"), Some(false));
        assert_eq!(parse_scope_answer(" 2 "), Some(true));
        assert_eq!(parse_scope_answer("3"), None);
        assert_eq!(parse_scope_answer("x"), None);
    }
    #[test]
    fn s12_06_asn_display_no_json_quotes() {
        assert_eq!(asn_display(Some(&json!("64500"))), "64500");
        assert_eq!(asn_display(Some(&json!(64500))), "64500");
        assert_eq!(asn_display(Some(&Value::Null)), "?");
        assert_eq!(asn_display(None), "?");
    }
}

#[cfg(test)]
mod neon_c_tests {
    use super::*;
    #[cfg(unix)]
    #[test]
    fn new04_sigblock_masks_and_restores() {
        unsafe {
            let query = || {
                let mut cur: libc::sigset_t = std::mem::zeroed();
                libc::pthread_sigmask(libc::SIG_BLOCK, std::ptr::null(), &mut cur);
                (
                    libc::sigismember(&cur, libc::SIGINT),
                    libc::sigismember(&cur, libc::SIGTERM),
                )
            };
            let before = query();
            {
                let _b = SigBlock::new();
                assert_eq!(query(), (1, 1));
                // Nested guard restores the blocked mask, not open.
                {
                    let _b2 = SigBlock::new();
                }
                assert_eq!(query(), (1, 1));
            }
            assert_eq!(query(), before);
        }
    }
    #[test]
    fn neon_c_menu_family_honours_flags() {
        assert_eq!(menu_family(false, true), 6);
        assert_eq!(menu_family(true, false), 4);
        assert_eq!(menu_family(false, false), 0);
    }
}

#[cfg(test)]
mod neon_final_tests {
    use super::*;
    #[test]
    fn menu_items_fit_columns_all_langs() {
        // fa m_batch/m_stream overflowed their columns and were
        // ellipsis-truncated / wrapped into the group header
        // (RTL screenshot defect). Left column truncates at 38,
        // right at 40; every language must fit untruncated.
        let left = [
            (1, "m_self"),
            (2, "m_query"),
            (3, "m_stream"),
            (4, "m_sysinfo"),
            (5, "m_lang"),
            (6, "m_update"),
        ];
        let right = [
            (7, "m_proxy"),
            (8, "m_dnsleak"),
            (9, "m_tcpping"),
            (10, "m_explain"),
            (11, "m_batch"),
            (12, "m_speed"),
        ];
        for lang in Lang::ALL {
            for (n, key) in left {
                let s = format!("{n}. {}", t(lang, key));
                assert!(
                    report::disp_width(&s) <= 38,
                    "{lang:?} {key}: {} wide: {s}",
                    report::disp_width(&s)
                );
            }
            for (n, key) in right {
                let s = format!("{n}. {}", t(lang, key));
                assert!(
                    report::disp_width(&s) <= 40,
                    "{lang:?} {key}: {} wide: {s}",
                    report::disp_width(&s)
                );
            }
            // Item 13 spans the full 78-wide row.
            let s = format!("13. {}", t(lang, "m_shortcut"));
            assert!(report::disp_width(&s) <= 78, "{lang:?} m_shortcut: {s}");
            for key in ["grp_ip", "grp_net", "grp_sys", "grp_tools"] {
                assert!(report::disp_width(t(lang, key)) <= 38, "{lang:?} {key}");
            }
            // Type-table labels must fit the 12-wide truncate.
            for key in ["database", "usage_type"] {
                assert!(
                    report::disp_width(t(lang, key)) <= 12,
                    "{lang:?} {key}: {}",
                    t(lang, key)
                );
            }
        }
    }
    #[test]
    fn menu_username_trimmed() {
        assert_eq!(menu_proxy_user("  alice  "), "alice");
        assert_eq!(menu_proxy_user("   "), "");
        assert_eq!(menu_proxy_user("alice"), "alice");
        assert_eq!(menu_proxy_user("\t alice bob \n"), "alice bob");
    }
}
