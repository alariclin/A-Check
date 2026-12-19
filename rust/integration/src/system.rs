//! System info + disk IO (baseline get_system_info / disk_io_test).
use super::*;

/// Run a helper command with a hard timeout (ML-05): a hung or
/// PATH-shadowed sysctl/scutil/ipconfig must not hang the menu.
/// Returns stdout text, or None on spawn failure/timeout.
pub(crate) fn run_cmd_timeout(prog: &str, args: &[&str], secs: u64) -> Option<String> {
    let mut child = std::process::Command::new(prog)
        .args(args)
        // B-2: never inherit stdin (a helper must not consume
        // menu input).
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()
        .ok()?;
    // F-05: drain stdout on a side thread while waiting. Polling
    // try_wait without reading deadlocks once the child fills
    // the pipe buffer (>64KiB: ipconfig /all, scutil --dns).
    // B-2: chunks arrive over a channel and collection is
    // time-bounded — a grandchild inheriting the pipe must not
    // block the caller past the hard timeout via join().
    let mut out_pipe = child.stdout.take()?;
    let (tx, rx) = std::sync::mpsc::channel::<Vec<u8>>();
    std::thread::spawn(move || {
        use std::io::Read as _;
        let mut chunk = [0u8; 8192];
        loop {
            match out_pipe.read(&mut chunk) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if tx.send(chunk[..n].to_vec()).is_err() {
                        break;
                    }
                }
            }
        }
    });
    let deadline = std::time::Instant::now() + Duration::from_secs(secs);
    let mut buf: Vec<u8> = Vec::new();
    let collect = |buf: &mut Vec<u8>, until: std::time::Instant| loop {
        let remain = until.saturating_duration_since(std::time::Instant::now());
        if remain.is_zero() {
            return;
        }
        match rx.recv_timeout(remain) {
            Ok(chunk) => {
                if buf.len() < 1024 * 1024 {
                    let take = (1024 * 1024 - buf.len()).min(chunk.len());
                    buf.extend_from_slice(&chunk[..take]);
                }
            }
            Err(_) => return,
        }
    };
    loop {
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) => {
                if std::time::Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return None;
                }
                // Drain what is available without blocking past
                // the poll interval; channel buffers the rest.
                collect(
                    &mut buf,
                    std::time::Instant::now() + Duration::from_millis(20),
                );
            }
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                return None;
            }
        }
    }
    // Child exited; give the pipe a short grace to reach EOF,
    // but a grandchild holding it open cannot hang us: return
    // what was collected when the grace expires.
    collect(
        &mut buf,
        (std::time::Instant::now() + Duration::from_secs(1)).min(deadline + Duration::from_secs(1)),
    );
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
    extern "system" {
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
                    .chunks_exact(2)
                    .map(|c| u16::from_le_bytes([c[0], c[1]]))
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
    extern "system" {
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
    extern "system" {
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
        let ver = run_cmd("sw_vers", &["-productVersion"]);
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
        && run_cmd("sysctl", &["-n", "sysctl.proc_translated"]) == "1"
    {
        arch = "x86_64 (Rosetta)".into();
    }
    let cpu = cpu_name(&arch);
    let mem = mem_string();
    let disk = disk_total_gb()
        .map(|g| format!("{g}GB"))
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
        return arch.to_string();
    }
    #[cfg(target_os = "macos")]
    {
        let v = run_cmd("sysctl", &["-n", "machdep.cpu.brand_string"]);
        if !v.is_empty() {
            return v;
        }
        return arch.to_string();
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
        return win_mem_gb()
            .map(|g| format!("{g}GB"))
            .unwrap_or_else(|| "?".into());
    }
    #[cfg(target_os = "macos")]
    {
        let v = run_cmd("sysctl", &["-n", "hw.memsize"]);
        if let Ok(b) = v.parse::<u64>() {
            return format!("{}GB", b / 1024 / 1024 / 1024);
        }
        return "?".into();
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
                    format!("{}GB", kb / 1024 / 1024)
                } else {
                    format!("{}MB", kb / 1024)
                }
            })
            .unwrap_or_else(|| "?".into())
    }
}

pub(crate) fn uname(flag: &str) -> String {
    run_cmd("uname", &[flag])
}

pub(crate) fn disk_total_gb() -> Option<u64> {
    #[cfg(windows)]
    {
        return win_disk_gb();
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
            Some((total / 1024 / 1024 / 1024) as u64)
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
        return t(lang, "virt_phys").to_string();
    }
    #[cfg(target_os = "macos")]
    {
        return match run_cmd("sysctl", &["-n", "kern.hv_vmm_present"]).as_str() {
            "1" => t(lang, "virt_vm").to_string(),
            "0" => t(lang, "virt_phys").to_string(),
            _ => "?".into(),
        };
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

/// Real-disk temp dir avoiding tmpfs/ramfs (baseline _get_real_disk_tempdir).
fn real_disk_tempdir() -> Option<std::path::PathBuf> {
    #[cfg(target_os = "linux")]
    {
        // Fail closed: unreadable /proc/mounts, unknown fstype, or an
        // overlay whose upperdir backend cannot be proven real-disk
        // all skip the test instead of measuring RAM.
        let mounts = std::fs::read_to_string("/proc/mounts").ok()?;
        #[derive(Clone)]
        struct Mount {
            point: String,
            fstype: String,
            opts: String,
        }
        let unescape = |x: &str| -> String {
            let mut out = String::new();
            let b = x.as_bytes();
            let mut i = 0;
            while i < b.len() {
                if b[i] == b'\\'
                    && i + 3 < b.len()
                    && b[i + 1..i + 4].iter().all(|c| (b'0'..=b'7').contains(c))
                {
                    let v = u32::from_str_radix(&x[i + 1..i + 4], 8).unwrap_or(0);
                    out.push(char::from_u32(v).unwrap_or(' '));
                    i += 4;
                } else {
                    out.push(b[i] as char);
                    i += 1;
                }
            }
            out
        };
        let entries: Vec<Mount> = mounts
            .lines()
            .filter_map(|line| {
                let parts: Vec<&str> = line.split_whitespace().collect();
                if parts.len() < 4 {
                    return None;
                }
                Some(Mount {
                    point: unescape(parts[1]).trim_end_matches('/').to_string(),
                    fstype: parts[2].to_string(),
                    opts: parts[3].to_string(),
                })
            })
            .collect();
        fn fstype_of(entries: &[Mount], path: &std::path::Path, depth: usize) -> Option<String> {
            if depth > 4 {
                return None;
            }
            let canon = std::fs::canonicalize(path).ok()?;
            let canon_s = canon.to_string_lossy().to_string();
            let mut best: Option<&Mount> = None;
            for m in entries {
                let point = if m.point.is_empty() { "/" } else { &m.point };
                let covers =
                    point == "/" || canon_s == point || canon_s.starts_with(&format!("{point}/"));
                if covers && best.map(|b| point.len() >= b.point.len()).unwrap_or(true) {
                    best = Some(m);
                }
            }
            let m = best?;
            if m.fstype == "overlay" {
                let upper = m
                    .opts
                    .split(',')
                    .find_map(|o| o.strip_prefix("upperdir="))?;
                return fstype_of(entries, std::path::Path::new(upper), depth + 1);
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
    #[cfg(not(target_os = "linux"))]
    {
        Some(std::env::temp_dir())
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
            Some(((st.f_bavail as u128) * (st.f_frsize as u128)) as u64)
        }
    }
    #[cfg(windows)]
    {
        #[link(name = "kernel32")]
        extern "system" {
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
                if let (Some((dev, ino)), Ok(md)) = (self.inode, std::fs::symlink_metadata(path)) {
                    if md.dev() == dev && md.ino() == ino {
                        let _ = std::fs::remove_file(path);
                    }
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

/// 64 MiB write+read on a real disk; None (skip) when no real disk, low
/// space, or any failure. Private 0700 dir, random create_new file, same
/// fd re-read, inode-checked delete.
pub(crate) fn disk_io_test() -> Option<Value> {
    let base = real_disk_tempdir()?;
    let size: u64 = 64 * 1024 * 1024;
    match free_bytes(&base) {
        Some(free) if free >= (512 * 1024 * 1024).max(size + 64 * 1024 * 1024) => {}
        _ => return None,
    }
    let mut dir = None;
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
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mode = std::fs::metadata(&cand).ok()?.permissions().mode() & 0o777;
                if mode != 0o700 {
                    let _ = std::fs::remove_dir(&cand);
                    return None;
                }
            }
            dir = Some(cand);
            break;
        }
    }
    let dir = dir?;
    let mut cleanup = DiskIoCleanup::new(dir.clone());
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
            libc::fcntl(f.as_raw_fd(), libc::F_NOCACHE, 1);
        }
        let t0 = std::time::Instant::now();
        for i in 0..64u8 {
            // Vary each MiB: identical blocks dedup/compress on
            // btrfs/zfs/APFS and measure cache, not disk.
            block[0] = i;
            block[4096] = i.wrapping_mul(31);
            f.write_all(&block).ok()?;
        }
        f.sync_all().ok()?;
        let write_mbs = 64.0 / t0.elapsed().as_secs_f64().max(1e-6);
        use std::io::{Read as _, Seek, SeekFrom};
        f.seek(SeekFrom::Start(0)).ok()?;
        #[cfg(target_os = "linux")]
        unsafe {
            use std::os::unix::io::AsRawFd;
            libc::posix_fadvise(f.as_raw_fd(), 0, 0, libc::POSIX_FADV_DONTNEED);
        }
        #[cfg(target_os = "macos")]
        unsafe {
            use std::os::unix::io::AsRawFd;
            libc::fcntl(f.as_raw_fd(), libc::F_NOCACHE, 1);
        }
        let t1 = std::time::Instant::now();
        let mut buf = vec![0u8; 1024 * 1024];
        let mut total = 0usize;
        loop {
            let n = f.read(&mut buf).ok()?;
            if n == 0 {
                break;
            }
            total += n;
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
        assert!(t0.elapsed() < Duration::from_millis(2500));
    }
}
