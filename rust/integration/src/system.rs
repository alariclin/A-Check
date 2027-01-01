//! System info + disk IO (baseline get_system_info / disk_io_test).
use super::*;

/// Run a helper command with a hard timeout (ML-05): a hung or
/// A hung sysctl/scutil/ipconfig must not hang the menu
/// (callers pass absolute paths, sweep-A A2).
/// Returns stdout text, or None on spawn failure/timeout.
/// Neon-C: terminate the helper's whole process group (SIGTERM,
/// short grace, then SIGKILL) so grandchildren a PATH-shadowed
/// helper spawned cannot outlive the timeout. The child is put
/// in its own group at spawn (unix); elsewhere plain kill.
fn kill_child_group(child: &mut std::process::Child) {
    #[cfg(unix)]
    {
        // pid must be a positive i32 before negating: kill(0/-1)
        // would signal our own group / every process.
        let pid = i32::try_from(child.id()).unwrap_or(0);
        if pid > 0 {
            unsafe {
                libc::kill(-pid, libc::SIGTERM);
            }
        }
        let grace_end = std::time::Instant::now() + Duration::from_millis(200);
        loop {
            match child.try_wait() {
                Ok(Some(_)) => break,
                _ if std::time::Instant::now() >= grace_end => break,
                _ => std::thread::sleep(Duration::from_millis(10)),
            }
        }
        if pid > 0 {
            unsafe {
                libc::kill(-pid, libc::SIGKILL);
            }
        }
    }
    let _ = child.kill();
    let _ = child.wait();
}
pub(crate) fn run_cmd_timeout(prog: &str, args: &[&str], secs: u64) -> Option<String> {
    let mut cmd = std::process::Command::new(prog);
    cmd.args(args)
        // B-2: never inherit stdin (a helper must not consume
        // menu input).
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null());
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt as _;
        // Own process group so timeout kill reaches grandchildren.
        unsafe {
            cmd.pre_exec(|| {
                if libc::setpgid(0, 0) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
    }
    let mut child = cmd.spawn().ok()?;
    // F-05: drain stdout on a side thread while waiting. Polling
    // try_wait without reading deadlocks once the child fills
    // the pipe buffer (>64KiB: ipconfig /all, scutil --dns).
    // B-2: chunks arrive over a channel and collection is
    // time-bounded — a grandchild inheriting the pipe must not
    // block the caller past the hard timeout via join().
    let mut out_pipe = child.stdout.take()?;
    // Neon-C OOM bound: bounded channel + forwarding cap in the
    // drain thread itself. An unbounded channel let a spewing
    // helper queue chunks faster than the 20ms collect slices
    // drained them; past the 1MiB cap we read-and-discard so the
    // pipe never blocks and memory stays flat.
    let (tx, rx) = std::sync::mpsc::sync_channel::<Vec<u8>>(16);
    std::thread::spawn(move || {
        use std::io::Read as _;
        let mut chunk = [0u8; 8192];
        let mut forwarded = 0usize;
        loop {
            match out_pipe.read(&mut chunk) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if forwarded >= 1024 * 1024 {
                        continue; // discard past cap, keep draining
                    }
                    let take = (1024 * 1024 - forwarded).min(n);
                    forwarded += take;
                    if tx.send(chunk[..take].to_vec()).is_err() {
                        break;
                    }
                }
            }
        }
    });
    let deadline = std::time::Instant::now() + Duration::from_secs(secs);
    let mut buf: Vec<u8> = Vec::new();
    // S20-04: report Disconnected separately from Timeout. Once
    // the drain thread exits (child closed stdout but keeps
    // running) recv_timeout returns instantly, and treating that
    // as the poll wait busy-spins try_wait until the deadline.
    let collect = |buf: &mut Vec<u8>, until: std::time::Instant| -> bool {
        loop {
            let remain = until.saturating_duration_since(std::time::Instant::now());
            if remain.is_zero() {
                return false;
            }
            match rx.recv_timeout(remain) {
                Ok(chunk) => {
                    if buf.len() < 1024 * 1024 {
                        let take = (1024 * 1024 - buf.len()).min(chunk.len());
                        buf.extend_from_slice(&chunk[..take]);
                    }
                }
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => return false,
                Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => return true,
            }
        }
    };
    let mut stdout_closed = false;
    loop {
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) => {
                if std::time::Instant::now() >= deadline {
                    kill_child_group(&mut child);
                    return None;
                }
                // Drain what is available without blocking past
                // the poll interval; channel buffers the rest.
                // S20-04: stdout already at EOF -> sleep the poll
                // interval instead of spinning on try_wait.
                if stdout_closed {
                    std::thread::sleep(Duration::from_millis(20));
                } else {
                    stdout_closed = collect(
                        &mut buf,
                        std::time::Instant::now() + Duration::from_millis(20),
                    );
                }
            }
            Err(_) => {
                kill_child_group(&mut child);
                return None;
            }
        }
    }
    // Child exited; give the pipe a short grace to reach EOF,
    // but a grandchild holding it open cannot hang us.
    // DS2: if the grace expires without EOF, kill the process
    // group — the grandchild must not survive holding the pipe
    // (drain thread + fd leak per call).
    let eof = collect(
        &mut buf,
        (std::time::Instant::now() + Duration::from_secs(1)).min(deadline + Duration::from_secs(1)),
    );
    if !eof {
        kill_child_group(&mut child);
        let _ = collect(&mut buf, std::time::Instant::now() + Duration::from_secs(1));
    }
    Some(String::from_utf8_lossy(&buf).to_string())
}

fn run_cmd(prog: &str, args: &[&str]) -> String {
    run_cmd_timeout(prog, args, 4)
        .map(|s| s.trim().to_string())
        .unwrap_or_default()
}

#[cfg(windows)]
fn winreg_str(subkey: &str, name: &str) -> String {
    // Raw advapi32 (winreg equivalent); failure/non-string/empty -> "".
    #[link(name = "advapi32")]
    unsafe extern "system" {
        fn RegOpenKeyExW(
            key: isize,
            subkey: *const u16,
            options: u32,
            access: u32,
            result: *mut isize,
        ) -> i32;
        fn RegQueryValueExW(
            key: isize,
            name: *const u16,
            reserved: *mut u32,
            ty: *mut u32,
            data: *mut u8,
            len: *mut u32,
        ) -> i32;
        fn RegCloseKey(key: isize) -> i32;
    }
    const HKEY_LOCAL_MACHINE: isize = 0x8000_0002u32 as i32 as isize;
    const KEY_READ: u32 = 0x20019;
    let wide = |s: &str| -> Vec<u16> { s.encode_utf16().chain([0]).collect() };
    unsafe {
        let mut key: isize = 0;
        if RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            wide(subkey).as_ptr(),
            0,
            KEY_READ,
            &mut key,
        ) != 0
        {
            return String::new();
        }
        let mut ty: u32 = 0;
        let mut len: u32 = 0;
        let name_w = wide(name);
        let mut out = String::new();
        if RegQueryValueExW(
            key,
            name_w.as_ptr(),
            std::ptr::null_mut(),
            &mut ty,
            std::ptr::null_mut(),
            &mut len,
        ) == 0
            && (ty == 1 || ty == 2)
            && len > 0
            && len < 65536
        {
            let mut buf = vec![0u8; len as usize];
            if RegQueryValueExW(
                key,
                name_w.as_ptr(),
                std::ptr::null_mut(),
                &mut ty,
                buf.as_mut_ptr(),
                &mut len,
            ) == 0
            {
                let units: Vec<u16> = buf[..len as usize]
                    .as_chunks::<2>()
                    .0
                    .iter()
                    .map(|c| u16::from_le_bytes(*c))
                    .take_while(|u| *u != 0)
                    .collect();
                out = String::from_utf16_lossy(&units);
            }
        }
        RegCloseKey(key);
        out.chars()
            .filter(|c| !c.is_control())
            .collect::<String>()
            .trim()
            .to_string()
    }
}

#[cfg(not(windows))]
fn winreg_str(_subkey: &str, _name: &str) -> String {
    String::new()
}

#[cfg(windows)]
fn win_mem_gb() -> Option<u64> {
    #[repr(C)]
    struct MemoryStatusEx {
        length: u32,
        load: u32,
        total_phys: u64,
        avail_phys: u64,
        total_page: u64,
        avail_page: u64,
        total_virtual: u64,
        avail_virtual: u64,
        avail_extended: u64,
    }
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GlobalMemoryStatusEx(buf: *mut MemoryStatusEx) -> i32;
    }
    unsafe {
        let mut ms = MemoryStatusEx {
            length: std::mem::size_of::<MemoryStatusEx>() as u32,
            load: 0,
            total_phys: 0,
            avail_phys: 0,
            total_page: 0,
            avail_page: 0,
            total_virtual: 0,
            avail_virtual: 0,
            avail_extended: 0,
        };
        if GlobalMemoryStatusEx(&mut ms) == 0 {
            return None;
        }
        Some(ms.total_phys / 1024 / 1024 / 1024)
    }
}

#[cfg(windows)]
fn win_disk_gb() -> Option<u64> {
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetDiskFreeSpaceExW(
            dir: *const u16,
            free_avail: *mut u64,
            total: *mut u64,
            total_free: *mut u64,
        ) -> i32;
    }
    let drive = std::env::var("SystemDrive").unwrap_or_else(|_| "C:".into());
    let path = format!("{drive}\\");
    let wide: Vec<u16> = path.encode_utf16().chain([0]).collect();
    unsafe {
        let (mut free, mut total, mut tfree) = (0u64, 0u64, 0u64);
        if GetDiskFreeSpaceExW(wide.as_ptr(), &mut free, &mut total, &mut tfree) == 0 {
            return None;
        }
        Some(total / 1024 / 1024 / 1024)
    }
}

pub(crate) fn system_info(lang: Lang) -> Value {
    let os = if cfg!(target_os = "macos") {
        let ver = run_cmd("/usr/bin/sw_vers", &["-productVersion"]);
        if ver.is_empty() {
            format!("Darwin {}", uname("-r"))
        } else {
            format!("macOS {ver}")
        }
    } else if cfg!(target_os = "windows") {
        let ver = winreg_str(
            r"SOFTWARE\Microsoft\Windows NT\CurrentVersion",
            "DisplayVersion",
        );
        if ver.is_empty() {
            "Windows".to_string()
        } else {
            format!("Windows {ver}")
        }
    } else {
        let pretty = std::fs::read_to_string("/etc/os-release")
            .ok()
            .and_then(|t| {
                t.lines().find(|l| l.starts_with("PRETTY_NAME=")).map(|l| {
                    l.trim_start_matches("PRETTY_NAME=")
                        .trim_matches('"')
                        .to_string()
                })
            });
        pretty.unwrap_or_else(|| format!("Linux {}", uname("-r")))
    };
    let mut arch = std::env::consts::ARCH.to_string();
    if cfg!(target_os = "macos")
        && arch == "x86_64"
        && run_cmd("/usr/sbin/sysctl", &["-n", "sysctl.proc_translated"]) == "1"
    {
        arch = "x86_64 (Rosetta)".into();
    }
    let cpu = cpu_name(&arch);
    let mem = mem_string();
    let disk = disk_total_gb()
        .map(|g| format!("{g}GiB"))
        .unwrap_or_else(|| "?".into());
    let virt = detect_virt(lang);
    json!({"os": os, "arch": arch, "cpu": cpu, "mem": mem, "disk": disk, "virt": virt})
}

fn cpu_name(arch: &str) -> String {
    #[cfg(windows)]
    {
        let v = winreg_str(
            r"HARDWARE\DESCRIPTION\System\CentralProcessor\0",
            "ProcessorNameString",
        );
        if !v.is_empty() {
            return v;
        }
        arch.to_string()
    }
    #[cfg(target_os = "macos")]
    {
        let v = run_cmd("/usr/sbin/sysctl", &["-n", "machdep.cpu.brand_string"]);
        if !v.is_empty() {
            return v;
        }
        arch.to_string()
    }
    #[cfg(not(any(windows, target_os = "macos")))]
    {
        std::fs::read_to_string("/proc/cpuinfo")
            .ok()
            .and_then(|t| {
                t.lines()
                    .find(|l| l.starts_with("model name") || l.starts_with("Model"))
                    .and_then(|l| l.split(':').nth(1).map(|s| s.trim().to_string()))
            })
            .unwrap_or_else(|| arch.to_string())
    }
}

fn mem_string() -> String {
    #[cfg(windows)]
    {
        win_mem_gb()
            .map(|g| format!("{g}GiB"))
            .unwrap_or_else(|| "?".into())
    }
    #[cfg(target_os = "macos")]
    {
        let v = run_cmd("/usr/sbin/sysctl", &["-n", "hw.memsize"]);
        if let Ok(b) = v.parse::<u64>() {
            return format!("{}GiB", b / 1024 / 1024 / 1024);
        }
        "?".into()
    }
    #[cfg(not(any(windows, target_os = "macos")))]
    {
        std::fs::read_to_string("/proc/meminfo")
            .ok()
            .and_then(|t| {
                t.lines()
                    .find(|l| l.starts_with("MemTotal:"))
                    .and_then(|l| {
                        l.split_whitespace()
                            .nth(1)
                            .and_then(|v| v.parse::<u64>().ok())
                    })
            })
            .map(|kb| {
                if kb >= 1048576 {
                    format!("{}GiB", kb / 1024 / 1024)
                } else {
                    format!("{}MiB", kb / 1024)
                }
            })
            .unwrap_or_else(|| "?".into())
    }
}

pub(crate) fn uname(flag: &str) -> String {
    // Sweep-A A2: absolute paths only — a bare name resolves via
    // PATH (and, on Windows, the current directory), so a planted
    // same-name helper would run with our privileges. /bin/uname
    // covers non-usrmerge Linux where /usr/bin/uname is absent.
    let v = run_cmd("/usr/bin/uname", &[flag]);
    if v.is_empty() {
        run_cmd("/bin/uname", &[flag])
    } else {
        v
    }
}

pub(crate) fn disk_total_gb() -> Option<u64> {
    #[cfg(windows)]
    {
        win_disk_gb()
    }
    #[cfg(not(windows))]
    {
        // statvfs("/") total blocks.
        let path = std::ffi::CString::new("/").ok()?;
        unsafe {
            let mut st: libc::statvfs = std::mem::zeroed();
            if libc::statvfs(path.as_ptr(), &mut st) != 0 {
                return None;
            }
            let total = (st.f_blocks as u128) * (st.f_frsize as u128);
            Some(u64::try_from(total / 1024 / 1024 / 1024).unwrap_or(u64::MAX))
        }
    }
}

pub(crate) fn detect_virt(lang: Lang) -> String {
    #[cfg(windows)]
    {
        let model =
            winreg_str(r"HARDWARE\DESCRIPTION\System\BIOS", "SystemProductName").to_lowercase();
        let mfr =
            winreg_str(r"HARDWARE\DESCRIPTION\System\BIOS", "SystemManufacturer").to_lowercase();
        if model.is_empty() && mfr.is_empty() {
            return "?".into();
        }
        let vm_words = [
            "virtual",
            "vmware",
            "hyper-v",
            "kvm",
            "xen",
            "parallels",
            "qemu",
            "bochs",
            "innotek",
        ];
        if vm_words
            .iter()
            .any(|k| model.contains(k) || mfr.contains(k))
        {
            return t(lang, "virt_vm").to_string();
        }
        if mfr.contains("amazon ec2") || mfr.contains("google") {
            return "?".into();
        }
        t(lang, "virt_phys").to_string()
    }
    #[cfg(target_os = "macos")]
    {
        match run_cmd("/usr/sbin/sysctl", &["-n", "kern.hv_vmm_present"]).as_str() {
            "1" => t(lang, "virt_vm").to_string(),
            "0" => t(lang, "virt_phys").to_string(),
            _ => "?".into(),
        }
    }
    #[cfg(not(any(windows, target_os = "macos")))]
    {
        let container = std::path::Path::new("/.dockerenv").exists()
            || std::path::Path::new("/run/.containerenv").exists()
            || std::path::Path::new("/run/systemd/container").exists()
            || std::env::var_os("container").is_some()
            || std::fs::read_to_string("/proc/self/cgroup")
                .map(|t| {
                    let t = t.to_lowercase();
                    ["docker", "kubepods", "lxc", "libpod", "containerd"]
                        .iter()
                        .any(|k| t.contains(k))
                })
                .unwrap_or(false);
        if container {
            return t(lang, "virt_container").to_string();
        }
        let mut dmi = String::new();
        let mut dmi_read = false;
        for p in [
            "/sys/class/dmi/id/product_name",
            "/sys/class/dmi/id/sys_vendor",
            "/sys/class/dmi/id/board_vendor",
        ] {
            if let Ok(v) = std::fs::read_to_string(p) {
                dmi_read = true;
                dmi.push_str(&v.to_lowercase());
                dmi.push(' ');
            }
        }
        let vm_words = [
            "virtual",
            "vmware",
            "kvm",
            "qemu",
            "virtualbox",
            "hyper-v",
            "xen",
            "bochs",
            "parallels",
        ];
        if vm_words.iter().any(|k| dmi.contains(k)) {
            return t(lang, "virt_vm").to_string();
        }
        let cpuinfo = std::fs::read_to_string("/proc/cpuinfo")
            .unwrap_or_default()
            .to_lowercase();
        if cpuinfo.contains("hypervisor") {
            return t(lang, "virt_vm").to_string();
        }
        if dmi.contains("amazon ec2") || dmi.contains("google") {
            return "?".into();
        }
        if !dmi_read && cpuinfo.is_empty() {
            return "?".into();
        }
        t(lang, "virt_phys").to_string()
    }
}

/// S20-02: undo /proc/mounts octal escaping (\040 space, \011
/// tab, \012 newline, \134 backslash) on raw bytes, preserving
/// non-ASCII / non-UTF-8 mount-point bytes exactly.
#[cfg(target_os = "linux")]
fn unescape_mount_path(x: &[u8]) -> std::path::PathBuf {
    use std::os::unix::ffi::OsStringExt;
    let mut out: Vec<u8> = Vec::with_capacity(x.len());
    let mut i = 0;
    while i < x.len() {
        if x[i] == b'\\'
            && i + 3 < x.len()
            && x[i + 1..i + 4].iter().all(|c| (b'0'..=b'7').contains(c))
        {
            let v = x[i + 1..i + 4]
                .iter()
                .fold(0u16, |a, c| a * 8 + u16::from(c - b'0'));
            out.push(v as u8);
            i += 4;
        } else {
            out.push(x[i]);
            i += 1;
        }
    }
    // Trailing slash is not part of the mount identity (except "/").
    while out.len() > 1 && out.last() == Some(&b'/') {
        out.pop();
    }
    if out.is_empty() {
        out.push(b'/');
    }
    std::path::PathBuf::from(std::ffi::OsString::from_vec(out))
}

/// Real-disk temp dir avoiding tmpfs/ramfs (baseline _get_real_disk_tempdir).
fn real_disk_tempdir() -> Option<std::path::PathBuf> {
    #[cfg(target_os = "linux")]
    {
        // Fail closed: unreadable /proc/mounts, unknown fstype, or an
        // overlay whose upperdir backend cannot be proven real-disk
        // all skip the test instead of measuring RAM.
        // S20-02: parse /proc/mounts as bytes. Mount points may
        // carry non-ASCII (or non-UTF-8) bytes; the old
        // byte-as-char unescape turned e.g. é (C3 A9) into Ã©,
        // so such mounts never matched the candidate path.
        let mounts = std::fs::read("/proc/mounts").ok()?;
        #[derive(Clone)]
        struct Mount {
            point: std::path::PathBuf,
            fstype: String,
            opts: Vec<u8>,
        }
        let entries: Vec<Mount> = mounts
            .split(|b| *b == b'\n')
            .filter_map(|line| {
                let parts: Vec<&[u8]> = line
                    .split(|b| *b == b' ' || *b == b'\t')
                    .filter(|p| !p.is_empty())
                    .collect();
                if parts.len() < 4 {
                    return None;
                }
                Some(Mount {
                    point: unescape_mount_path(parts[1]),
                    fstype: String::from_utf8_lossy(parts[2]).into_owned(),
                    opts: parts[3].to_vec(),
                })
            })
            .collect();
        fn fstype_of(entries: &[Mount], path: &std::path::Path, depth: usize) -> Option<String> {
            if depth > 4 {
                return None;
            }
            let canon = std::fs::canonicalize(path).ok()?;
            let mut best: Option<&Mount> = None;
            for m in entries {
                // Path::starts_with is component-wise, so /mnt/ab
                // does not cover /mnt/abc; "/" covers everything.
                let covers = canon == m.point || canon.starts_with(&m.point);
                if covers
                    && best
                        .map(|b| m.point.as_os_str().len() >= b.point.as_os_str().len())
                        .unwrap_or(true)
                {
                    best = Some(m);
                }
            }
            let m = best?;
            if m.fstype == "overlay" {
                let upper = m.opts.split(|b| *b == b',').find_map(|o| {
                    o.starts_with(b"upperdir=")
                        .then(|| &o[b"upperdir=".len()..])
                })?;
                return fstype_of(entries, &unescape_mount_path(upper), depth + 1);
            }
            Some(m.fstype.clone())
        }
        const REAL: &[&str] = &[
            "ext2", "ext3", "ext4", "xfs", "btrfs", "zfs", "f2fs", "ntfs", "ntfs3", "vfat",
            "exfat", "hfsplus", "apfs", "jfs", "reiserfs", "ufs",
        ];
        let mut candidates = vec![std::env::temp_dir(), std::path::PathBuf::from("/var/tmp")];
        if let Ok(cwd) = std::env::current_dir() {
            candidates.push(cwd);
        }
        for cand in candidates {
            if !cand.is_dir() {
                continue;
            }
            #[cfg(unix)]
            {
                use std::os::unix::ffi::OsStrExt;
                let c = match std::ffi::CString::new(cand.as_os_str().as_bytes()) {
                    Ok(c) => c,
                    Err(_) => continue,
                };
                if unsafe { libc::access(c.as_ptr(), libc::W_OK | libc::X_OK) } != 0 {
                    continue;
                }
            }
            match fstype_of(&entries, &cand, 0) {
                // F-19: fuse.* is usually a remote mount
                // (sshfs/rclone/gvfs); measuring it as local disk
                // is wrong and can hang. Only proven local fs.
                Some(fs) if REAL.contains(&fs.as_str()) => {
                    return Some(cand);
                }
                _ => continue,
            }
        }
        None
    }
    #[cfg(target_os = "macos")]
    {
        // DS2: TMPDIR may point at tmpfs/RAM/remote mounts;
        // require a proven local filesystem via statfs.
        for cand in [std::env::temp_dir(), std::path::PathBuf::from("/var/tmp")] {
            if !cand.is_dir() {
                continue;
            }
            use std::os::unix::ffi::OsStrExt;
            let Ok(c) = std::ffi::CString::new(cand.as_os_str().as_bytes()) else {
                continue;
            };
            unsafe {
                let mut st: libc::statfs = std::mem::zeroed();
                if libc::statfs(c.as_ptr(), &mut st) != 0 {
                    continue;
                }
                let name: Vec<u8> = st
                    .f_fstypename
                    .iter()
                    .take_while(|b| **b != 0)
                    .map(|b| *b as u8)
                    .collect();
                if matches!(name.as_slice(), b"apfs" | b"hfs") {
                    return Some(cand);
                }
            }
        }
        None
    }
    #[cfg(windows)]
    {
        // DS2: TEMP may be a RAM disk / network drive; require
        // DRIVE_FIXED for the volume root.
        #[link(name = "kernel32")]
        unsafe extern "system" {
            fn GetDriveTypeW(root: *const u16) -> u32;
        }
        let cand = std::env::temp_dir();
        if !cand.is_dir() {
            return None;
        }
        use std::os::windows::ffi::OsStrExt;
        // Root of the temp path (e.g. C:\ or \\server\share\).
        let mut root = cand.clone();
        while let Some(parent) = root.parent() {
            if parent == root {
                break;
            }
            root = parent.to_path_buf();
        }
        let wide: Vec<u16> = root.as_os_str().encode_wide().chain([0]).collect();
        const DRIVE_FIXED: u32 = 3;
        if unsafe { GetDriveTypeW(wide.as_ptr()) } == DRIVE_FIXED {
            Some(cand)
        } else {
            None
        }
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    {
        // Unproven platform: fail closed rather than measure RAM.
        None
    }
}
fn free_bytes(path: &std::path::Path) -> Option<u64> {
    #[cfg(unix)]
    {
        // F-19: non-UTF8 paths must reach statvfs byte-exact,
        // not lossy-mangled into a different directory.
        use std::os::unix::ffi::OsStrExt;
        let c = std::ffi::CString::new(path.as_os_str().as_bytes()).ok()?;
        unsafe {
            let mut st: libc::statvfs = std::mem::zeroed();
            if libc::statvfs(c.as_ptr(), &mut st) != 0 {
                return None;
            }
            Some(u64::try_from((st.f_bavail as u128) * (st.f_frsize as u128)).unwrap_or(u64::MAX))
        }
    }
    #[cfg(windows)]
    {
        #[link(name = "kernel32")]
        unsafe extern "system" {
            fn GetDiskFreeSpaceExW(
                dir: *const u16,
                free_avail: *mut u64,
                total: *mut u64,
                total_free: *mut u64,
            ) -> i32;
        }
        use std::os::windows::ffi::OsStrExt;
        let wide: Vec<u16> = path.as_os_str().encode_wide().chain([0]).collect();
        unsafe {
            let (mut free, mut total, mut tfree) = (0u64, 0u64, 0u64);
            if GetDiskFreeSpaceExW(wide.as_ptr(), &mut free, &mut total, &mut tfree) == 0 {
                return None;
            }
            Some(free)
        }
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = path;
        None
    }
}

/// RAII cleanup for disk_io_test: deletes the (up to 64 MiB) temp file
/// and its private dir on EVERY exit path. Previously any early `?`
/// after file creation leaked the file and remove_dir then failed on
/// the non-empty dir, leaking both.
pub(crate) struct DiskIoCleanup {
    dir: std::path::PathBuf,
    file: Option<std::path::PathBuf>,
    #[cfg(unix)]
    inode: Option<(u64, u64)>,
}
impl DiskIoCleanup {
    fn new(dir: std::path::PathBuf) -> Self {
        Self {
            dir,
            file: None,
            #[cfg(unix)]
            inode: None,
        }
    }
    fn set_file(&mut self, path: std::path::PathBuf, f: &std::fs::File) {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            self.inode = f.metadata().ok().map(|m| (m.dev(), m.ino()));
        }
        #[cfg(not(unix))]
        let _ = f;
        self.file = Some(path);
    }
}
impl Drop for DiskIoCleanup {
    fn drop(&mut self) {
        if let Some(path) = &self.file {
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                // Only unlink if still the inode we created.
                if let (Some((dev, ino)), Ok(md)) = (self.inode, std::fs::symlink_metadata(path))
                    && md.dev() == dev
                    && md.ino() == ino
                {
                    let _ = std::fs::remove_file(path);
                }
            }
            #[cfg(not(unix))]
            {
                let _ = std::fs::remove_file(path);
            }
        }
        let _ = std::fs::remove_dir(&self.dir);
    }
}

/// S20-01: stamp each 4KiB chunk of the 1MiB block with a
/// (round, chunk) header so no two 4KiB blocks in the 64MiB
/// file are identical; the rest stays random (incompressible).
fn vary_disk_block(block: &mut [u8], round: u8) {
    for (idx, chunk) in block.chunks_mut(4096).enumerate() {
        if chunk.len() >= 8 {
            let stamp = (u64::from(round) << 32) | idx as u64;
            chunk[..8].copy_from_slice(&stamp.to_le_bytes());
        }
    }
}

/// M3 (legA): total bound for the disk test. 64MiB write+sync+
/// read on a healthy disk is seconds; 30s only fires on a
/// failing/hung device, where the old code joined forever.
const DISK_IO_TIMEOUT: Duration = Duration::from_secs(30);
/// One disk test at a time: an abandoned (timed-out) worker may
/// still be stuck in sync_all; starting another would pile up
/// hung threads and 64MiB temp files across menu rounds.
static DISK_IO_RUNNING: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Run `f` on a worker the caller can abandon: recv_timeout
/// bounds the caller even when `f` never returns (the worker is
/// detached; its own cleanup still runs if it ever finishes).
fn run_abandonable<T: Send + 'static>(
    timeout: Duration,
    f: impl FnOnce() -> T + Send + 'static,
) -> Option<T> {
    let (tx, rx) = mpsc::channel::<T>();
    std::thread::Builder::new()
        .spawn(move || {
            let _ = tx.send(f());
        })
        .ok()?;
    rx.recv_timeout(timeout).ok()
}

/// 64 MiB write+read on a real disk; None (skip) when no real disk, low
/// space, or any failure. Private 0700 dir, random create_new file, same
/// fd re-read, inode-checked delete. M3: bounded by
/// DISK_IO_TIMEOUT — timeout/already-running returns a labelled
/// error object instead of joining a hung disk forever.
pub(crate) fn disk_io_test() -> Option<Value> {
    use std::sync::atomic::Ordering;
    if DISK_IO_RUNNING
        .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
        .is_err()
    {
        return Some(json!({"error": "disk io test already running", "timeout": true}));
    }
    // Clear the single-flight flag on every worker exit,
    // including spawn failure (closure dropped) and panic.
    struct ClearOnDrop;
    impl Drop for ClearOnDrop {
        fn drop(&mut self) {
            DISK_IO_RUNNING.store(false, std::sync::atomic::Ordering::SeqCst);
        }
    }
    let clear = ClearOnDrop;
    let done = run_abandonable(DISK_IO_TIMEOUT, move || {
        let _clear = clear;
        disk_io_test_inner()
    });
    match done {
        Some(v) => v,
        None => Some(json!({"error": "disk io test timeout", "timeout": true})),
    }
}

fn disk_io_test_inner() -> Option<Value> {
    let base = real_disk_tempdir()?;
    let size: u64 = 64 * 1024 * 1024;
    match free_bytes(&base) {
        Some(free) if free >= (512 * 1024 * 1024).max(size + 64 * 1024 * 1024) => {}
        _ => return None,
    }
    let mut dir = None;
    // S20-05: guard exists from the moment the dir is created, so
    // a metadata/mode failure cannot leak the empty dir.
    let mut cleanup: Option<DiskIoCleanup> = None;
    for _ in 0..16 {
        let cand = base.join(format!(".acheck-io-{}", random_hex(8)?));
        #[cfg(unix)]
        let mut builder = std::fs::DirBuilder::new();
        #[cfg(not(unix))]
        let builder = std::fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        if builder.create(&cand).is_ok() {
            cleanup = Some(DiskIoCleanup::new(cand.clone()));
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mode = std::fs::metadata(&cand).ok()?.permissions().mode() & 0o777;
                if mode != 0o700 {
                    return None; // guard drop removes the dir
                }
            }
            dir = Some(cand);
            break;
        }
    }
    let dir = dir?;
    let mut cleanup = cleanup?;
    let result = (|| -> Option<Value> {
        let (path, mut f) = create_random_temp(&dir, "io-", ".bin")?;
        cleanup.set_file(path.clone(), &f);
        // Random block content (defeats compression/dedup).
        let mut block = vec![0u8; 1024 * 1024];
        if !random_bytes(&mut block) {
            return None;
        }
        #[cfg(target_os = "macos")]
        unsafe {
            use std::os::unix::io::AsRawFd;
            // F-19: set F_NOCACHE before writing; setting it only
            // before the re-read leaves the write-populated cache
            // in place and inflates read speed.
            // S20-03: a failed cache-control call means the read
            // speed would measure page cache; fail closed (None).
            if libc::fcntl(f.as_raw_fd(), libc::F_NOCACHE, 1) == -1 {
                return None;
            }
        }
        let t0 = std::time::Instant::now();
        for i in 0..64u8 {
            // S20-01: vary EVERY 4KiB chunk, not 2 bytes per MiB:
            // block-level dedup (btrfs/zfs/APFS) otherwise sees
            // 254/256 identical 4KiB blocks per MiB and the write
            // measures dedup, not disk. 256 header writes per MiB
            // is negligible inside the timed region.
            vary_disk_block(&mut block, i);
            f.write_all(&block).ok()?;
        }
        // M18: EINTR is not an IO failure (write_all already
        // retries it internally; sync_all/read did not, so one
        // signal discarded the whole measurement).
        loop {
            match f.sync_all() {
                Ok(()) => break,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => return None,
            }
        }
        let write_mbs = 64.0 / t0.elapsed().as_secs_f64().max(1e-6);
        use std::io::{Read as _, Seek, SeekFrom};
        f.seek(SeekFrom::Start(0)).ok()?;
        // S20-03: cache eviction must not fail silently; an
        // explicit error means the re-read may hit page cache, so
        // report no result instead of a fabricated disk speed.
        // (fadvise success is only advice, not a guarantee.)
        #[cfg(target_os = "linux")]
        unsafe {
            use std::os::unix::io::AsRawFd;
            if libc::posix_fadvise(f.as_raw_fd(), 0, 0, libc::POSIX_FADV_DONTNEED) != 0 {
                return None;
            }
        }
        #[cfg(target_os = "macos")]
        unsafe {
            use std::os::unix::io::AsRawFd;
            if libc::fcntl(f.as_raw_fd(), libc::F_NOCACHE, 1) == -1 {
                return None;
            }
        }
        // M18: allocate the read buffer before starting the read
        // clock (alloc/page-fault time is not disk time).
        #[cfg(not(windows))]
        let mut buf = vec![0u8; 1024 * 1024];
        let t1 = std::time::Instant::now();
        let mut total = 0usize;
        #[cfg(windows)]
        {
            // DS2: sync_all does not evict the Windows cache;
            // re-read via FILE_FLAG_NO_BUFFERING with a
            // sector-aligned buffer so read_mbs measures disk,
            // not page cache. Failure = no result (fail closed).
            use std::os::windows::fs::OpenOptionsExt;
            const FILE_FLAG_NO_BUFFERING: u32 = 0x2000_0000;
            const FILE_FLAG_SEQUENTIAL_SCAN: u32 = 0x0800_0000;
            drop(f);
            let mut rf = std::fs::OpenOptions::new()
                .read(true)
                .custom_flags(FILE_FLAG_NO_BUFFERING | FILE_FLAG_SEQUENTIAL_SCAN)
                .open(&path)
                .ok()?;
            let mut raw = vec![0u8; 1024 * 1024 + 4096];
            let off = (4096 - (raw.as_ptr() as usize % 4096)) % 4096;
            loop {
                let n = match rf.read(&mut raw[off..off + 1024 * 1024]) {
                    Ok(n) => n,
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(_) => return None,
                };
                if n == 0 {
                    break;
                }
                total += n;
            }
            drop(rf);
            // Rebind f for the shared drop below.
            f = std::fs::File::open(&path).ok()?;
        }
        #[cfg(not(windows))]
        {
            loop {
                let n = match f.read(&mut buf) {
                    Ok(n) => n,
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(_) => return None,
                };
                if n == 0 {
                    break;
                }
                total += n;
            }
        }
        if total as u64 != size {
            return None;
        }
        let read_mbs = 64.0 / t1.elapsed().as_secs_f64().max(1e-6);
        drop(f); // guard unlinks after closure (Windows: handle closed first)
        Some(json!({"write_mbs": round1(write_mbs), "read_mbs": round1(read_mbs)}))
    })();
    drop(cleanup);
    result
}

pub(crate) fn round1(x: f64) -> f64 {
    (x * 10.0).round() / 10.0
}

#[cfg(test)]
mod neon3b_tests {
    use super::*;
    #[test]
    fn disk_io_cleanup_deletes_file_and_dir_on_early_return() {
        let base = std::env::temp_dir().join(format!(
            "acheck-io-guard-{}-{}",
            std::process::id(),
            random_hex(4).unwrap()
        ));
        std::fs::create_dir_all(&base).unwrap();
        let (dir, file) = {
            let mut guard = DiskIoCleanup::new(base.clone());
            let (path, f) = create_random_temp(&base, "io-", ".bin").unwrap();
            guard.set_file(path.clone(), &f);
            std::fs::write(&path, vec![7u8; 1024 * 1024]).unwrap();
            drop(f);
            (base.clone(), path) // guard drops here = early-return path
        };
        assert!(!file.exists(), "64MiB temp file leaked");
        assert!(!dir.exists(), "temp dir leaked");
    }
    #[test]
    fn neon10_run_cmd_timeout_drains_large_stdout() {
        // F-05: >64KiB stdout must not deadlock the pipe.
        #[cfg(unix)]
        {
            let out = run_cmd_timeout(
                "sh",
                &["-c", "head -c 300000 /dev/zero | tr '\\0' x; echo done"],
                10,
            )
            .expect("large output command");
            assert!(out.len() > 65536 && out.contains("done"));
        }
    }
}

#[cfg(all(test, unix))]
mod legb_tests {
    use super::*;
    #[test]
    fn legb_run_cmd_timeout_grandchild_holding_pipe() {
        // B-2: child exits at once, grandchild inherits stdout
        // for 3s. Caller must return promptly with output so far.
        let t0 = std::time::Instant::now();
        let out = run_cmd_timeout("sh", &["-c", "(sleep 3) & echo hi"], 2);
        assert!(
            t0.elapsed() < Duration::from_millis(2500),
            "blocked on grandchild pipe: {:?}",
            t0.elapsed()
        );
        assert_eq!(out.as_deref().map(str::trim), Some("hi"));
    }
    #[test]
    fn legb_run_cmd_timeout_normal_and_timeout() {
        assert_eq!(
            run_cmd_timeout("sh", &["-c", "echo ok"], 2)
                .as_deref()
                .map(str::trim),
            Some("ok")
        );
        let t0 = std::time::Instant::now();
        assert_eq!(run_cmd_timeout("sh", &["-c", "sleep 3"], 1), None);
        // S20-07: both bounds — killed at ~1s, neither instantly
        // (false timeout) nor after running the full sleep.
        assert!(
            t0.elapsed() >= Duration::from_millis(900),
            "timeout fired too early: {:?}",
            t0.elapsed()
        );
        assert!(t0.elapsed() < Duration::from_millis(2500));
    }
    #[test]
    fn astra_s20_vary_disk_block_no_duplicate_4k() {
        // S20-01: across all 64 rounds, no two 4KiB chunks repeat.
        let mut block = vec![0u8; 1024 * 1024];
        assert!(random_bytes(&mut block));
        let mut seen = std::collections::HashSet::new();
        for round in 0..64u8 {
            vary_disk_block(&mut block, round);
            for chunk in block.chunks(4096) {
                assert!(seen.insert(chunk.to_vec()), "duplicate 4KiB chunk");
            }
        }
        assert_eq!(seen.len(), 64 * 256);
    }
    #[cfg(target_os = "linux")]
    #[test]
    fn astra_s20_unescape_mount_path_bytes() {
        // S20-02: non-ASCII bytes survive, octal escapes decode.
        assert_eq!(
            unescape_mount_path("/mnt/café".as_bytes()),
            std::path::PathBuf::from("/mnt/café")
        );
        assert_eq!(
            unescape_mount_path(br"/mnt/my\040disk"),
            std::path::PathBuf::from("/mnt/my disk")
        );
        assert_eq!(
            unescape_mount_path(br"/mnt/a\134b"),
            std::path::PathBuf::from(r"/mnt/a\b")
        );
        assert_eq!(unescape_mount_path(b"/"), std::path::PathBuf::from("/"));
        assert_eq!(
            unescape_mount_path(b"/mnt/x/"),
            std::path::PathBuf::from("/mnt/x")
        );
    }
    #[cfg(unix)]
    #[test]
    fn astra_s20_run_cmd_stdout_closed_early() {
        // S20-04: child closes stdout then keeps running; caller
        // waits for exit (no busy spin, no early return).
        let t0 = std::time::Instant::now();
        let out = run_cmd_timeout("sh", &["-c", "echo hi; exec 1>&-; sleep 1"], 5);
        assert_eq!(out.as_deref().map(str::trim), Some("hi"));
        assert!(
            t0.elapsed() >= Duration::from_millis(900),
            "returned before child exit: {:?}",
            t0.elapsed()
        );
        assert!(t0.elapsed() < Duration::from_millis(3000));
    }
}

#[cfg(all(test, unix))]
mod neon_c_tests {
    use super::*;
    #[test]
    fn neon_c_timeout_kills_process_group() {
        // Grandchild must die with the timed-out child (SIGTERM to
        // the group), not survive to write after the deadline.
        let dir = std::env::temp_dir().join(format!("acheck-neonc-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let marker = dir.join("grandchild-survived");
        let _ = std::fs::remove_file(&marker);
        // DS2: marker as positional arg, not spliced unquoted
        // (TMPDIR with spaces/globs broke the touch target).
        let t0 = std::time::Instant::now();
        assert_eq!(
            run_cmd_timeout(
                "sh",
                &[
                    "-c",
                    "(sleep 2; touch \"$1\") & sleep 10",
                    "sh",
                    &marker.to_string_lossy()
                ],
                1
            ),
            None
        );
        assert!(t0.elapsed() < Duration::from_secs(3), "{:?}", t0.elapsed());
        std::thread::sleep(Duration::from_millis(1800));
        assert!(!marker.exists(), "grandchild survived timeout kill");
        let _ = std::fs::remove_dir_all(&dir);
    }
    #[test]
    fn neon_c_spew_capped() {
        let out = run_cmd_timeout("sh", &["-c", "head -c 20000000 /dev/zero | tr '\\0' x"], 10)
            .expect("spew command");
        // DS2: exactly the cap, all payload — clearing output on
        // overflow must not pass.
        assert_eq!(out.len(), 1024 * 1024);
        assert!(out.bytes().all(|b| b == b'x'));
    }
}

#[cfg(test)]
mod lega_m3_tests {
    use super::*;

    #[test]
    fn lega_m3_abandonable_worker_times_out_without_joining() {
        let t0 = std::time::Instant::now();
        let v: Option<u8> = run_abandonable(Duration::from_millis(30), || {
            std::thread::sleep(Duration::from_secs(5));
            7
        });
        assert_eq!(v, None);
        assert!(t0.elapsed() < Duration::from_secs(2), "{:?}", t0.elapsed());
        // Fast work returns its value unchanged.
        assert_eq!(run_abandonable(Duration::from_secs(5), || 7u8), Some(7));
    }
}
