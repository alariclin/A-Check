//! Command-entry ("shortcut") management: `acheck` / `ac` launchers.
//! Equivalent logic to acheck.py L18260-21764, adapted to the Rust
//! binary: the managed copy is the executable itself (no interpreter,
//! no pyc bootstrap). Compatibility kept where it matters for existing
//! installs:
//! * same dirs: user `~/.local/share/acheck` + `~/.local/bin`
//!   (XDG_DATA_HOME honored when absolute and home not explicit),
//!   system `$ACHECK_SYSROOT|/usr/local` -> `share/acheck` + `bin`;
//! * same state file `shortcut-state.json`, format_version 1, same
//!   keys (managed_script now points at the managed binary);
//! * launcher marker `# acheck-managed: <instance_id>`; the parser
//!   also accepts the two legacy Python formats (plain exec and
//!   pyc-bootstrap) so status/change/remove work on pre-Rust installs
//!   and install can migrate them (fork detection);
//! * name rules, shell-word denylist, full PATH + known-system-dir
//!   scan, `ac` future-risk gate, exclusive publish (hard-link /
//!   O_EXCL, never overwrite unknown objects), ownership re-check
//!   (sha256 + marker + template) immediately before every unlink,
//!   flock-serialized load-modify-save, corrupt state = refuse to
//!   delete/overwrite anything;
//! * CLI rc semantics: 0 ok, 1 partial/business failure, 2 usage /
//!   conflict / Windows; `--json` only for status.
//! - Windows: unsupported, exactly as baseline (rc 2, creates nothing).
//! - Interactive prompts are callbacks; integration wires stdin/i18n.

use serde_json::json;
#[cfg(unix)]
use serde_json::Value;
#[cfg(unix)]
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

pub const STATE_VERSION: u64 = 1;
pub const STATE_FILE: &str = "shortcut-state.json";
pub const MANAGED_NAME: &str = "acheck-bin";
pub const DEFAULT_NAMES: [&str; 2] = ["acheck", "ac"];
pub const KNOWN_SYSTEM_DIRS: [&str; 6] = [
    "/usr/bin",
    "/bin",
    "/usr/sbin",
    "/sbin",
    "/usr/local/bin",
    "/usr/local/sbin",
];
pub const SHELL_WORDS: &[&str] = &[
    "if",
    "then",
    "else",
    "elif",
    "fi",
    "for",
    "while",
    "until",
    "do",
    "done",
    "case",
    "esac",
    "function",
    "select",
    "time",
    "coproc",
    "in",
    "echo",
    "cd",
    "pwd",
    "export",
    "alias",
    "unalias",
    "set",
    "unset",
    "readonly",
    "shift",
    "test",
    "source",
    "exit",
    "return",
    "break",
    "continue",
    "exec",
    "eval",
    "command",
    "type",
    "hash",
    "umask",
    "trap",
    "jobs",
    "fg",
    "bg",
    "kill",
    "wait",
    "ulimit",
    "getopts",
    "let",
    "declare",
    "local",
    "typeset",
    "read",
    "printf",
    "true",
    "false",
    "logout",
    "history",
    "dirs",
    "pushd",
    "popd",
    "suspend",
    "bind",
    "builtin",
    "caller",
    "compgen",
    "complete",
    "compopt",
    "disown",
    "enable",
    "help",
    "mapfile",
    "readarray",
    "shopt",
];
pub const AC_RISK_EN: &str = "ac is provided by the acct/psacct accounting package; \
installing those packages later may shadow this shortcut. In Windows PowerShell, \
ac is also a built-in alias for Add-Content.";
#[cfg(unix)]
const LAUNCHER_MAX: usize = 65536;
#[cfg(unix)]
const STATE_MAX: usize = 262144;

#[derive(Debug, Clone)]
pub struct ShortcutError {
    pub message: String,
    pub rc: i32,
}
impl ShortcutError {
    fn new(message: impl Into<String>, rc: i32) -> Self {
        Self {
            message: message.into(),
            rc,
        }
    }
}
impl std::fmt::Display for ShortcutError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.message)
    }
}
impl std::error::Error for ShortcutError {}
type SResult<T> = Result<T, ShortcutError>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scope {
    User,
    System,
}
impl Scope {
    pub fn as_str(&self) -> &'static str {
        match self {
            Scope::User => "user",
            Scope::System => "system",
        }
    }
}

#[derive(Debug, Clone)]
pub struct Paths {
    pub scope: Scope,
    pub data_dir: PathBuf,
    pub bin_dir: PathBuf,
    pub state_path: PathBuf,
    pub managed: PathBuf,
}

/// `home` explicit (tests) ignores XDG_DATA_HOME, as baseline.
pub fn shortcut_paths(scope: Scope, home: Option<&Path>, sysroot: Option<&Path>) -> SResult<Paths> {
    let (data_dir, bin_dir) = match scope {
        Scope::User => {
            let h: PathBuf = match home {
                Some(h) => h.to_path_buf(),
                None => PathBuf::from(std::env::var_os("HOME").unwrap_or_default()),
            };
            if !h.is_absolute() {
                return Err(ShortcutError::new(
                    format!("Home directory is not an absolute path: {}", h.display()),
                    2,
                ));
            }
            let base = if home.is_none() {
                match std::env::var_os("XDG_DATA_HOME") {
                    Some(x) if Path::new(&x).is_absolute() => PathBuf::from(x),
                    _ => h.join(".local/share"),
                }
            } else {
                h.join(".local/share")
            };
            (base.join("acheck"), h.join(".local/bin"))
        }
        Scope::System => {
            let prefix: PathBuf = match sysroot {
                Some(s) => s.to_path_buf(),
                None => match std::env::var_os("ACHECK_SYSROOT") {
                    Some(s) if !s.is_empty() => PathBuf::from(s),
                    _ => PathBuf::from("/usr/local"),
                },
            };
            if !prefix.is_absolute() {
                return Err(ShortcutError::new(
                    format!("System root is not an absolute path: {}", prefix.display()),
                    2,
                ));
            }
            (prefix.join("share/acheck"), prefix.join("bin"))
        }
    };
    Ok(Paths {
        scope,
        state_path: data_dir.join(STATE_FILE),
        managed: data_dir.join(MANAGED_NAME),
        data_dir,
        bin_dir,
    })
}

pub fn valid_name(name: &str) -> bool {
    let b = name.as_bytes();
    !b.is_empty()
        && b.len() <= 32
        && b[0].is_ascii_lowercase()
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'_' || *c == b'-')
        && !SHELL_WORDS.contains(&name)
}

pub fn valid_instance_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'_' || c == b'-')
}

/// POSIX sh single-quote, same result as Python shlex.quote for the
/// paths we emit (quote always; `'` -> `'"'"'`).
pub fn sh_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\"'\"'"))
}

/// New launcher: thin sh, exec managed binary + "$@". No cd/eval/$*.
pub fn launcher_content(managed: &Path, instance_id: &str) -> SResult<String> {
    if !valid_instance_id(instance_id) {
        return Err(ShortcutError::new(
            format!("Invalid instance id: {instance_id:?}"),
            2,
        ));
    }
    Ok(format!(
        "#!/bin/sh\n# acheck-managed: {instance_id}\nexec {} \"$@\"\n",
        sh_quote(&managed.to_string_lossy())
    ))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedLauncher {
    /// Managed target: binary (new) or acheck.py (legacy formats).
    pub target: String,
    pub old_format: bool,
}

/// Split one sh command line into words honoring single/double quotes
/// and backslash (subset of shlex.split sufficient for our templates,
/// including quoted paths spanning lines).
fn sh_split(s: &str) -> Option<Vec<String>> {
    let mut words = Vec::new();
    let mut cur = String::new();
    let mut chars = s.chars().peekable();
    let mut in_word = false;
    while let Some(c) = chars.next() {
        match c {
            ' ' | '\t' | '\n' | '\r' => {
                if in_word {
                    words.push(std::mem::take(&mut cur));
                    in_word = false;
                }
            }
            '\'' => {
                in_word = true;
                loop {
                    match chars.next()? {
                        '\'' => break,
                        c => cur.push(c),
                    }
                }
            }
            '"' => {
                in_word = true;
                loop {
                    match chars.next()? {
                        '"' => break,
                        '\\' => match chars.next()? {
                            c @ ('"' | '\\' | '$' | '`') => cur.push(c),
                            c => {
                                cur.push('\\');
                                cur.push(c);
                            }
                        },
                        c => cur.push(c),
                    }
                }
            }
            '\\' => {
                in_word = true;
                cur.push(chars.next()?);
            }
            c => {
                in_word = true;
                cur.push(c);
            }
        }
    }
    if in_word {
        words.push(cur);
    }
    Some(words)
}

/// Parse new format + both legacy Python formats (migration/removal).
pub fn parse_launcher(text: &str, instance_id: &str) -> Option<ParsedLauncher> {
    let rest = text.strip_prefix("#!/bin/sh\n")?;
    let marker = format!("# acheck-managed: {instance_id}\n");
    let exec_text = rest.strip_prefix(&marker)?;
    if !exec_text.ends_with('\n') || exec_text[..exec_text.len() - 1].ends_with('\n') {
        // Quoted paths may contain LF inside quotes; only a trailing
        // blank line is structural garbage. Baseline rejects a final
        // "\n\n" too; keep that.
        if exec_text.ends_with("\n\n") {
            return None;
        }
        if !exec_text.ends_with('\n') {
            return None;
        }
    }
    let parts = sh_split(&exec_text[..exec_text.len() - 1])?;
    // new: exec <managed> "$@"
    if parts.len() == 3 && parts[0] == "exec" && parts[2] == "$@" {
        return Some(ParsedLauncher {
            target: parts[1].clone(),
            old_format: false,
        });
    }
    // legacy plain: exec <interp> <script> "$@"
    if parts.len() == 4 && parts[0] == "exec" && parts[3] == "$@" {
        return Some(ParsedLauncher {
            target: parts[2].clone(),
            old_format: true,
        });
    }
    // legacy pyc bootstrap (8 or 10 fields, -c / -I -c): script at 4/5
    if parts.len() == 8 && parts[0] == "exec" && parts[2] == "-c" && parts[7] == "$@" {
        return Some(ParsedLauncher {
            target: parts[4].clone(),
            old_format: true,
        });
    }
    if parts.len() == 10
        && parts[0] == "exec"
        && parts[2] == "-I"
        && parts[3] == "-c"
        && parts[9] == "$@"
    {
        return Some(ParsedLauncher {
            target: parts[5].clone(),
            old_format: true,
        });
    }
    None
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    pub kind: &'static str, // invalid|target_own|target_foreign|path_hit|system_hit|ac_risk
    pub name: String,
    pub path: Option<PathBuf>,
    pub detail: Option<String>,
    pub first: bool,
}

pub fn blocked(findings: &[Finding]) -> bool {
    findings.iter().any(|f| {
        matches!(
            f.kind,
            "invalid" | "target_foreign" | "path_hit" | "system_hit"
        )
    })
}

#[cfg(unix)]
mod imp {
    use super::*;
    use crate::update::sha256_hex;
    use std::collections::HashSet;
    use std::fs;
    use std::io::{Read, Write};
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
    use std::os::unix::io::AsRawFd;

    pub fn canon_entry(path: &Path) -> PathBuf {
        let parent = path.parent().unwrap_or(Path::new(""));
        let real = fs::canonicalize(parent).unwrap_or_else(|_| parent.to_path_buf());
        match path.file_name() {
            Some(n) => real.join(n),
            None => real,
        }
    }

    fn path_in_bin_dir(path: &Path, bin_dir: &Path) -> bool {
        let parent = path.parent().unwrap_or(Path::new(""));
        let a = fs::canonicalize(parent).unwrap_or_else(|_| parent.to_path_buf());
        let b = fs::canonicalize(bin_dir).unwrap_or_else(|_| bin_dir.to_path_buf());
        a == b
    }

    fn is_executable_file(p: &Path) -> bool {
        fs::metadata(p)
            .map(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
            .unwrap_or(false)
    }

    /// Single-name full check; writes nothing. Mirrors baseline order:
    /// validity -> target object (lstat, dangling counts) -> full PATH
    /// scan -> known system dirs -> ac future risk.
    pub fn check_name(
        name: &str,
        bin_dir: &Path,
        own_entry_paths: &[PathBuf],
        path_dirs: Option<&[PathBuf]>,
        system_dirs: Option<&[PathBuf]>,
    ) -> Vec<Finding> {
        let mut findings = Vec::new();
        if !valid_name(name) {
            findings.push(Finding {
                kind: "invalid",
                name: name.into(),
                path: None,
                detail: Some(
                    "name must match ^[a-z][a-z0-9_-]{0,31}$ and must not be a shell keyword/builtin"
                        .into(),
                ),
                first: false,
            });
            return findings;
        }
        let own: HashSet<PathBuf> = own_entry_paths.iter().map(|p| canon_entry(p)).collect();
        let target = bin_dir.join(name);
        if fs::symlink_metadata(&target).is_ok() {
            if own.contains(&canon_entry(&target)) {
                findings.push(Finding {
                    kind: "target_own",
                    name: name.into(),
                    path: Some(target),
                    detail: None,
                    first: false,
                });
            } else {
                let md = fs::symlink_metadata(&target).unwrap();
                let what = if md.file_type().is_symlink() {
                    "symlink"
                } else if md.is_dir() {
                    "directory"
                } else {
                    "file"
                };
                findings.push(Finding {
                    kind: "target_foreign",
                    name: name.into(),
                    path: Some(target),
                    detail: Some(format!("existing {what}")),
                    first: false,
                });
            }
        }
        let env_path;
        let dirs: &[PathBuf] = match path_dirs {
            Some(d) => d,
            None => {
                env_path = std::env::var_os("PATH")
                    .map(|p| std::env::split_paths(&p).collect::<Vec<_>>())
                    .unwrap_or_default();
                // leak-free enough: recompute below via owned vec path
                // (handled by caller passing path_dirs in tests; for the
                // env case we scan env_path directly)
                return check_name_scan(name, bin_dir, &own, findings, &env_path, system_dirs);
            }
        };
        check_name_scan(name, bin_dir, &own, findings, dirs, system_dirs)
    }

    fn check_name_scan(
        name: &str,
        _bin_dir: &Path,
        own: &HashSet<PathBuf>,
        mut findings: Vec<Finding>,
        path_dirs: &[PathBuf],
        system_dirs: Option<&[PathBuf]>,
    ) -> Vec<Finding> {
        let mut seen = HashSet::new();
        let mut first = true;
        for d in path_dirs {
            // Empty component = cwd (POSIX), never dropped; candidate
            // built from the raw component (no lexical .. collapse).
            let raw = if d.as_os_str().is_empty() {
                Path::new(".")
            } else {
                d.as_path()
            };
            let rd = fs::canonicalize(raw).unwrap_or_else(|_| raw.to_path_buf());
            if !seen.insert(rd) {
                continue;
            }
            let cand = raw.join(name);
            if own.contains(&canon_entry(&cand)) {
                continue;
            }
            if is_executable_file(&cand) {
                findings.push(Finding {
                    kind: "path_hit",
                    name: name.into(),
                    path: Some(cand),
                    detail: None,
                    first,
                });
                first = false;
            }
        }
        let sys_owned: Vec<PathBuf>;
        let sys: &[PathBuf] = match system_dirs {
            Some(s) => s,
            None => {
                sys_owned = KNOWN_SYSTEM_DIRS.iter().map(PathBuf::from).collect();
                &sys_owned
            }
        };
        let mut seen = HashSet::new();
        for d in sys {
            if d.as_os_str().is_empty() {
                continue;
            }
            let rd = fs::canonicalize(d).unwrap_or_else(|_| d.clone());
            if !seen.insert(rd) {
                continue;
            }
            let cand = d.join(name);
            if own.contains(&canon_entry(&cand)) {
                continue;
            }
            if is_executable_file(&cand) {
                findings.push(Finding {
                    kind: "system_hit",
                    name: name.into(),
                    path: Some(cand),
                    detail: None,
                    first: false,
                });
            }
        }
        if name == "ac"
            && !findings.iter().any(|f| {
                matches!(
                    f.kind,
                    "path_hit" | "system_hit" | "target_foreign" | "target_own"
                )
            })
        {
            findings.push(Finding {
                kind: "ac_risk",
                name: name.into(),
                path: None,
                detail: Some(AC_RISK_EN.into()),
                first: false,
            });
        }
        findings
    }

    // -- state -------------------------------------------------------
    #[derive(Debug, Clone)]
    pub struct State {
        pub raw: Value,
        pub instance_id: String,
        pub entries: BTreeMap<String, Value>,
    }

    /// (state, corrupt). PermissionError is an error, never "corrupt".
    /// O_NOFOLLOW|O_NONBLOCK + regular-file + 256KiB cap, as baseline.
    pub fn load_state(paths: &Paths) -> SResult<(Option<State>, bool)> {
        let mut opts = fs::OpenOptions::new();
        opts.read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
        let mut f = match opts.open(&paths.state_path) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok((None, false)),
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                return Err(ShortcutError::new(
                    format!(
                        "Permission denied reading state file: {}",
                        paths.state_path.display()
                    ),
                    1,
                ))
            }
            Err(_) => return Ok((None, true)),
        };
        let md = match f.metadata() {
            Ok(m) if m.is_file() => m,
            _ => return Ok((None, true)),
        };
        if md.len() as usize > STATE_MAX {
            return Ok((None, true));
        }
        let mut raw = Vec::new();
        if f.read_to_end(&mut raw).is_err() || raw.len() > STATE_MAX {
            return Ok((None, true));
        }
        let v: Value = match serde_json::from_slice(&raw) {
            Ok(v) => v,
            Err(_) => return Ok((None, true)),
        };
        let ok = v.get("format_version").and_then(Value::as_u64) == Some(STATE_VERSION)
            && v.get("entries").map(Value::is_object).unwrap_or(false)
            && v.get("instance_id")
                .and_then(Value::as_str)
                .map(valid_instance_id)
                .unwrap_or(false)
            && v["entries"]
                .as_object()
                .map(|e| e.iter().all(|(k, val)| valid_name(k) && val.is_object()))
                .unwrap_or(false);
        if !ok {
            return Ok((None, true));
        }
        let instance_id = v["instance_id"].as_str().unwrap().to_string();
        let entries = v["entries"]
            .as_object()
            .unwrap()
            .iter()
            .map(|(k, val)| (k.clone(), val.clone()))
            .collect();
        Ok((
            Some(State {
                raw: v,
                instance_id,
                entries,
            }),
            false,
        ))
    }

    fn random_suffix() -> Option<String> {
        let mut buf = [0u8; 12];
        getrandom::getrandom(&mut buf).ok()?;
        Some(buf.iter().map(|b| format!("{b:02x}")).collect())
    }
    /// Create a fresh random-named temp file (O_EXCL, never follows a
    /// pre-planted symlink) in dir; retries on collision.
    fn create_random_temp(
        dir: &Path,
        prefix: &str,
        mode: u32,
    ) -> std::io::Result<(PathBuf, fs::File)> {
        for _ in 0..64 {
            let suffix = random_suffix().ok_or_else(|| {
                std::io::Error::new(std::io::ErrorKind::InvalidData, "no strong randomness")
            })?;
            let tmp = dir.join(format!("{prefix}{suffix}.tmp"));
            match fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(mode)
                .custom_flags(libc::O_NOFOLLOW)
                .open(&tmp)
            {
                Ok(f) => return Ok((tmp, f)),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(e),
            }
        }
        Err(std::io::Error::new(
            std::io::ErrorKind::AlreadyExists,
            "temp name collisions",
        ))
    }

    pub fn save_state(paths: &Paths, state: &Value) -> SResult<()> {
        fs::create_dir_all(&paths.data_dir).map_err(|e| ShortcutError::new(e.to_string(), 1))?;
        let body = serde_json::to_string_pretty(state).unwrap() + "\n";
        let (tmp, tmp_file) = create_random_temp(&paths.data_dir, ".shortcut-state-", 0o600)
            .map_err(|e| ShortcutError::new(e.to_string(), 1))?;
        let mut tmp_file = Some(tmp_file);
        let r = (|| -> std::io::Result<()> {
            let mut f = tmp_file.take().expect("tmp file present");
            f.write_all(body.as_bytes())?;
            f.sync_all()?;
            drop(f);
            if paths.scope == Scope::System {
                fs::set_permissions(&tmp, fs::Permissions::from_mode(0o644))?;
            }
            fs::rename(&tmp, &paths.state_path)?;
            fs::File::open(&paths.data_dir)?.sync_all()
        })();
        if r.is_err() {
            let _ = fs::remove_file(&tmp);
        }
        r.map_err(|e| ShortcutError::new(e.to_string(), 1))
    }

    // -- lock --------------------------------------------------------
    pub struct StateLock {
        file: fs::File,
    }
    impl StateLock {
        pub fn acquire(paths: &Paths) -> SResult<Self> {
            let lock_path = PathBuf::from(format!("{}.lock", paths.state_path.display()));
            for _ in 0..100 {
                fs::create_dir_all(&paths.data_dir)
                    .map_err(|e| ShortcutError::new(e.to_string(), 1))?;
                let f = fs::OpenOptions::new()
                    .read(true)
                    .write(true)
                    .create(true)
                    .mode(0o644)
                    .custom_flags(libc::O_NOFOLLOW)
                    .open(&lock_path)
                    .map_err(|e| {
                        ShortcutError::new(
                            format!("Cannot create state lock file {}: {e}", lock_path.display()),
                            1,
                        )
                    })?;
                flock(f.as_raw_fd(), true)?;
                // Re-verify path inode == held fd (remove may have
                // unlinked while we waited); retry on mismatch.
                let same = match (fs::symlink_metadata(&lock_path), f.metadata()) {
                    (Ok(a), Ok(b)) => a.ino() == b.ino() && a.dev() == b.dev(),
                    _ => false,
                };
                if same {
                    return Ok(Self { file: f });
                }
                let _ = flock(f.as_raw_fd(), false);
            }
            Err(ShortcutError::new(
                format!("Cannot lock state file {}", paths.state_path.display()),
                1,
            ))
        }
    }
    impl Drop for StateLock {
        fn drop(&mut self) {
            let _ = flock(self.file.as_raw_fd(), false);
        }
    }
    fn flock(fd: i32, lock: bool) -> SResult<()> {
        let op = if lock { libc::LOCK_EX } else { libc::LOCK_UN };
        if unsafe { libc::flock(fd, op) } != 0 {
            return Err(ShortcutError::new("flock failed", 1));
        }
        Ok(())
    }

    // -- launcher ownership ------------------------------------------
    fn read_launcher_capped(path: &Path) -> Option<Vec<u8>> {
        let mut f = fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path)
            .ok()?;
        if !f.metadata().ok()?.is_file() {
            return None;
        }
        let mut buf = Vec::new();
        let mut chunk = [0u8; 65536];
        loop {
            match f.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => {
                    buf.extend_from_slice(&chunk[..n]);
                    if buf.len() > LAUNCHER_MAX {
                        return None;
                    }
                }
                Err(_) => return None,
            }
        }
        Some(buf)
    }

    pub fn entry_intact(path: &Path, entry: &Value, instance_id: &str) -> bool {
        let data = match read_launcher_capped(path) {
            Some(d) => d,
            None => return false,
        };
        if entry.get("sha256").and_then(Value::as_str) != Some(sha256_hex(&data).as_str()) {
            return false;
        }
        if let Some(m) = entry.get("marker").and_then(Value::as_str) {
            if m != instance_id {
                return false;
            }
        }
        match std::str::from_utf8(&data) {
            Ok(text) => parse_launcher(text, instance_id).is_some(),
            Err(_) => false,
        }
    }

    /// Old-format / old-target launcher of this instance that install
    /// may replace (migration). Byte-canonical check for the new
    /// format; legacy formats must point at a managed acheck.py in the
    /// same data dir.
    fn launcher_fork(path: &Path, instance_id: &str, paths: &Paths) -> bool {
        let data = match read_launcher_capped(path) {
            Some(d) => d,
            None => return false,
        };
        let text = match std::str::from_utf8(&data) {
            Ok(t) => t,
            Err(_) => return false,
        };
        let parsed = match parse_launcher(text, instance_id) {
            Some(p) => p,
            None => return false,
        };
        if parsed.old_format {
            let legacy = paths.data_dir.join("acheck.py");
            return canon_entry(Path::new(&parsed.target)) == canon_entry(&legacy);
        }
        // New format pointing at a stale managed path (moved install).
        canon_entry(Path::new(&parsed.target)) != canon_entry(&paths.managed)
            && text == launcher_content(Path::new(&parsed.target), instance_id).unwrap_or_default()
    }

    fn unlink_if_intact(path: &Path, entry: &Value, instance_id: &str) -> Result<(), String> {
        if !entry_intact(path, entry, instance_id) {
            return Err("recheck".into());
        }
        fs::remove_file(path).map_err(|e| e.to_string())
    }

    fn publish_launcher(bin_dir: &Path, name: &str, content: &[u8]) -> SResult<PathBuf> {
        fs::create_dir_all(bin_dir).map_err(|e| ShortcutError::new(e.to_string(), 1))?;
        let target = bin_dir.join(name);
        let (tmp, mut tmp_file) =
            match create_random_temp(bin_dir, &format!(".acheck-launcher-{name}-"), 0o755) {
                Ok(v) => v,
                Err(e) => {
                    return Err(ShortcutError::new(
                        format!("Cannot write launcher temp file: {e}"),
                        1,
                    ))
                }
            };
        let write_tmp = (|| -> std::io::Result<()> {
            tmp_file.write_all(content)?;
            tmp_file.sync_all()
        })();
        drop(tmp_file);
        if let Err(e) = write_tmp {
            let _ = fs::remove_file(&tmp);
            return Err(ShortcutError::new(
                format!("Cannot write launcher temp file: {e}"),
                1,
            ));
        }
        let result = match fs::hard_link(&tmp, &target) {
            Ok(()) => Ok(target.clone()),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Err(ShortcutError::new(
                format!(
                    "Target appeared during install: {} (refusing to overwrite)",
                    target.display()
                ),
                2,
            )),
            Err(_) => {
                // Restricted fs: O_CREAT|O_EXCL direct create.
                match fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o755)
                    .open(&target)
                {
                    Ok(mut f) => match f.write_all(content) {
                        Ok(()) => Ok(target.clone()),
                        Err(e) => {
                            drop(f);
                            let _ = fs::remove_file(&target);
                            Err(ShortcutError::new(e.to_string(), 1))
                        }
                    },
                    Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                        Err(ShortcutError::new(
                            format!(
                                "Target appeared during install: {} (refusing to overwrite)",
                                target.display()
                            ),
                            2,
                        ))
                    }
                    Err(e) => Err(ShortcutError::new(e.to_string(), 1)),
                }
            }
        };
        let _ = fs::remove_file(&tmp);
        result
    }

    /// Atomic replace of a verified-own launcher: write+fsync temp in
    /// the same dir, smoke-test the temp, re-verify the old target is
    /// still ours immediately before rename, then rename over it.
    /// The old entry is never unlinked first, so a failure at any
    /// point leaves the previous launcher in place.
    fn publish_launcher_replace(
        bin_dir: &Path,
        name: &str,
        content: &[u8],
        old_still_ours: &dyn Fn(&Path) -> bool,
    ) -> SResult<PathBuf> {
        fs::create_dir_all(bin_dir).map_err(|e| ShortcutError::new(e.to_string(), 1))?;
        let target = bin_dir.join(name);
        let (tmp, mut tmp_file) =
            create_random_temp(bin_dir, &format!(".acheck-launcher-{name}-"), 0o755).map_err(
                |e| ShortcutError::new(format!("Cannot write launcher temp file: {e}"), 1),
            )?;
        let write_tmp = (|| -> std::io::Result<()> {
            tmp_file.write_all(content)?;
            tmp_file.sync_all()
        })();
        drop(tmp_file);
        if let Err(e) = write_tmp {
            let _ = fs::remove_file(&tmp);
            return Err(ShortcutError::new(
                format!("Cannot write launcher temp file: {e}"),
                1,
            ));
        }
        if !verify_launcher(&tmp) {
            let _ = fs::remove_file(&tmp);
            return Err(ShortcutError::new(
                format!("{name}: launcher failed minimal startup check (--help); old entry kept"),
                1,
            ));
        }
        if !old_still_ours(&target) {
            let _ = fs::remove_file(&tmp);
            return Err(ShortcutError::new(
                format!("{name}: existing entry changed during install; kept"),
                1,
            ));
        }
        let r = fs::rename(&tmp, &target).and_then(|_| fs::File::open(bin_dir)?.sync_all());
        if r.is_err() {
            let _ = fs::remove_file(&tmp);
        }
        r.map(|_| target)
            .map_err(|e| ShortcutError::new(e.to_string(), 1))
    }

    fn verify_launcher(path: &Path) -> bool {
        // Retry spawn errors only (ETXTBSY race when the managed copy
        // was just replaced); a launcher that runs and fails is final.
        for attempt in 0..5 {
            match std::process::Command::new(path)
                .arg("--help")
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status()
            {
                Ok(s) => return s.success(),
                Err(_) if attempt < 4 => std::thread::sleep(std::time::Duration::from_millis(20)),
                Err(_) => return false,
            }
        }
        false
    }

    pub fn bin_in_path(bin_dir: &Path) -> bool {
        let base = fs::canonicalize(bin_dir).unwrap_or_else(|_| bin_dir.to_path_buf());
        match std::env::var_os("PATH") {
            Some(p) => std::env::split_paths(&p).any(|d| {
                let raw = if d.as_os_str().is_empty() {
                    PathBuf::from(".")
                } else {
                    d
                };
                fs::canonicalize(&raw).unwrap_or(raw) == base
            }),
            None => false,
        }
    }

    // -- operations ----------------------------------------------------
    #[derive(Debug, Default)]
    pub struct OpResult {
        pub ok: bool,
        pub rc: i32,
        pub installed: Vec<String>,
        pub removed: Vec<String>,
        pub failed: Vec<String>,
        pub kept: Vec<String>,
        pub degraded: bool,
        pub errors: Vec<String>,
    }

    pub struct InstallOpts<'a> {
        pub names: Option<Vec<String>>,
        pub scope: Scope,
        pub accept_ac_risk: bool,
        pub home: Option<&'a Path>,
        pub sysroot: Option<&'a Path>,
        /// Source binary to copy as managed copy; None = current exe.
        pub source_path: Option<&'a Path>,
        pub running_version: &'a str,
        pub path_dirs: Option<Vec<PathBuf>>,
        pub system_dirs: Option<Vec<PathBuf>>,
        /// Interactive confirmations (ac risk). None = non-interactive.
        pub confirm: Option<&'a dyn Fn(&str) -> bool>,
    }

    pub fn install(opts: &InstallOpts) -> OpResult {
        let mut result = OpResult {
            rc: 2,
            ..Default::default()
        };
        let paths = match shortcut_paths(opts.scope, opts.home, opts.sysroot) {
            Ok(p) => p,
            Err(e) => {
                result.errors.push(e.message);
                return result;
            }
        };
        let _lock = match StateLock::acquire(&paths) {
            Ok(l) => l,
            Err(e) => {
                result.rc = e.rc;
                result.errors.push(e.message);
                return result;
            }
        };
        install_locked(opts, &paths, &mut result);
        result
    }

    fn install_locked(opts: &InstallOpts, paths: &Paths, result: &mut OpResult) {
        let (state, corrupt) = match load_state(paths) {
            Ok(s) => s,
            Err(e) => {
                result.rc = e.rc;
                result.errors.push(e.message);
                return;
            }
        };
        if corrupt {
            result.errors.push(format!(
                "State file is corrupt: {}; refusing to overwrite anything",
                paths.state_path.display()
            ));
            result.rc = 1;
            return;
        }
        let want_raw: Vec<String> = match &opts.names {
            Some(n) if !n.is_empty() => n.clone(),
            _ => match &state {
                Some(s) if !s.entries.is_empty() => s.entries.keys().cloned().collect(),
                _ => DEFAULT_NAMES.iter().map(|s| s.to_string()).collect(),
            },
        };
        let mut want: Vec<String> = Vec::new();
        for n in want_raw {
            if !want.contains(&n) {
                want.push(n);
            }
        }
        let instance_id = match state.as_ref().map(|s| s.instance_id.clone()) {
            Some(id) => id,
            None => match new_instance_id() {
                Some(id) => id,
                None => {
                    result
                        .errors
                        .push("Cannot obtain strong randomness for instance id".into());
                    result.rc = 1;
                    return;
                }
            },
        };
        // Pre-check every name before writing anything.
        let own_paths: Vec<PathBuf> = state
            .as_ref()
            .map(|s| {
                s.entries
                    .iter()
                    .filter(|(nm, e)| {
                        let p = paths.bin_dir.join(nm);
                        entry_intact(&p, e, &instance_id) || launcher_fork(&p, &instance_id, paths)
                    })
                    .map(|(nm, _)| paths.bin_dir.join(nm))
                    .collect()
            })
            .unwrap_or_default();
        let mut blocked_names = Vec::new();
        let mut risk_names = Vec::new();
        for nm in &want {
            let findings = check_name(
                nm,
                &paths.bin_dir,
                &own_paths,
                opts.path_dirs.as_deref(),
                opts.system_dirs.as_deref(),
            );
            if blocked(&findings) {
                blocked_names.push(nm.clone());
                for f in &findings {
                    if f.kind != "target_own" {
                        result.errors.push(format!("{}: {}", nm, fmt_finding(f)));
                    }
                }
            } else if findings.iter().any(|f| f.kind == "ac_risk") {
                risk_names.push(nm.clone());
            }
        }
        if !risk_names.is_empty() && !opts.accept_ac_risk {
            let accepted = opts.confirm.map(|c| c(AC_RISK_EN)).unwrap_or(false);
            if !accepted {
                result.errors.push(format!(
                    "ac risk not confirmed ({}); pass --accept-ac-risk",
                    AC_RISK_EN
                ));
                blocked_names.extend(risk_names);
            }
        }
        let todo: Vec<String> = want
            .iter()
            .filter(|n| !blocked_names.contains(n))
            .cloned()
            .collect();
        if todo.is_empty() {
            result.failed = want;
            result.rc = if result.errors.is_empty() { 1 } else { 2 };
            return;
        }
        if !blocked_names.is_empty() {
            result.degraded = true;
            result.failed = blocked_names.clone();
        }
        // Copy managed binary (source = running exe by default).
        let source: PathBuf = match opts.source_path {
            Some(s) => s.to_path_buf(),
            None => match std::env::current_exe() {
                Ok(p) => p,
                Err(e) => {
                    result.errors.push(e.to_string());
                    result.rc = 1;
                    return;
                }
            },
        };
        let src_bytes = match fs::read(&source) {
            Ok(b) if !b.is_empty() => b,
            _ => {
                result
                    .errors
                    .push(format!("Cannot read source binary {}", source.display()));
                result.rc = 1;
                return;
            }
        };
        let managed_backup = match write_managed(paths, &src_bytes) {
            Ok(b) => b,
            Err(e) => {
                result.errors.push(e.message);
                result.rc = 1;
                return;
            }
        };
        let content = match launcher_content(&paths.managed, &instance_id) {
            Ok(c) => c,
            Err(e) => {
                restore_managed(paths, &managed_backup);
                result.errors.push(e.message);
                return;
            }
        };
        let mut replaced_old: BTreeMap<String, Vec<u8>> = BTreeMap::new();
        let mut entries: BTreeMap<String, Value> = state
            .as_ref()
            .map(|s| s.entries.clone())
            .unwrap_or_default();
        for nm in &todo {
            let target = paths.bin_dir.join(nm);
            let existing = fs::symlink_metadata(&target).is_ok();
            let entry = json!({
                "path": target.to_string_lossy(),
                "sha256": sha256_hex(content.as_bytes()),
                "marker": instance_id,
            });
            if existing {
                let own_entry = entries.get(nm).cloned();
                let replaceable = own_entry
                    .as_ref()
                    .map(|e| entry_intact(&target, e, &instance_id))
                    .unwrap_or(false)
                    || launcher_fork(&target, &instance_id, paths);
                if !replaceable {
                    result.failed.push(nm.clone());
                    result
                        .errors
                        .push(format!("{nm}: existing entry is not verifiably ours; kept"));
                    continue;
                }
                if let Some(old_bytes) = read_launcher_capped(&target) {
                    replaced_old.insert(nm.clone(), old_bytes);
                }
                let check = |t: &Path| {
                    own_entry
                        .as_ref()
                        .map(|e| entry_intact(t, e, &instance_id))
                        .unwrap_or(false)
                        || launcher_fork(t, &instance_id, paths)
                };
                match publish_launcher_replace(&paths.bin_dir, nm, content.as_bytes(), &check) {
                    Ok(_) => {
                        entries.insert(nm.clone(), entry);
                        result.installed.push(nm.clone());
                    }
                    Err(e) => {
                        result.failed.push(nm.clone());
                        result.errors.push(format!("{nm}: {}", e.message));
                    }
                }
                continue;
            }
            match publish_launcher(&paths.bin_dir, nm, content.as_bytes()) {
                Ok(_) if verify_launcher(&target) => {
                    entries.insert(nm.clone(), entry);
                    result.installed.push(nm.clone());
                }
                Ok(_) => {
                    let _ = unlink_if_intact(&target, &entry, &instance_id);
                    result.failed.push(nm.clone());
                    result.errors.push(format!(
                        "{nm}: launcher failed minimal startup check (--help)"
                    ));
                }
                Err(e) => {
                    result.failed.push(nm.clone());
                    result.errors.push(format!("{nm}: {}", e.message));
                }
            }
        }
        if result.installed.is_empty() {
            restore_managed(paths, &managed_backup);
        }
        let new_state = json!({
            "format_version": STATE_VERSION,
            "instance_id": instance_id,
            "scope": paths.scope.as_str(),
            "managed_script": paths.managed.to_string_lossy(),
            "managed_sha256": sha256_hex(&src_bytes),
            "managed_pyc_sha256": "",
            "managed_pyc": "",
            "interpreter": "",
            "bin_dir": paths.bin_dir.to_string_lossy(),
            "entries": entries,
            "install_status": if result.installed.is_empty() { "failed" } else { "ok" },
            "installed_version": opts.running_version,
            "source_path": source.to_string_lossy(),
            "updated_at": unix_now(),
        });
        if let Err(e) = save_state(paths, &new_state) {
            // Roll back launchers written this round: restore replaced
            // old content atomically, unlink brand-new ones intact-only.
            for nm in result.installed.clone() {
                if let Some(old_bytes) = replaced_old.get(&nm) {
                    let cur = new_state["entries"].get(&nm).cloned();
                    let check = |t: &Path| {
                        cur.as_ref()
                            .map(|e| entry_intact(t, e, &instance_id))
                            .unwrap_or(false)
                    };
                    let _ = publish_launcher_replace(&paths.bin_dir, &nm, old_bytes, &check);
                } else if let Some(e) = new_state["entries"].get(&nm) {
                    let _ = unlink_if_intact(&paths.bin_dir.join(&nm), e, &instance_id);
                }
            }
            restore_managed(paths, &managed_backup);
            result
                .errors
                .push(format!("Cannot save state: {}", e.message));
            result.rc = 1;
            return;
        }
        if let Some(bp) = &managed_backup {
            let _ = fs::remove_file(bp);
        }
        // Legacy takeover: once every previous entry has been migrated
        // to the binary format, retire the verified legacy script/pyc
        // instead of orphaning it under a state that no longer hashes it.
        if let Some(old) = &state {
            let all_migrated = old.entries.keys().all(|nm| result.installed.contains(nm));
            if all_migrated {
                let legacy = paths.data_dir.join("acheck.py");
                if sha256_file_nofollow(&legacy)
                    .map(|h| {
                        Some(h.as_str()) == old.raw.get("managed_sha256").and_then(Value::as_str)
                    })
                    .unwrap_or(false)
                {
                    let _ = fs::remove_file(&legacy);
                    let _ = fs::remove_file(paths.data_dir.join("__pycache__/acheck.pyc"));
                    let _ = fs::remove_dir(paths.data_dir.join("__pycache__"));
                }
            }
        }
        result.ok = !result.installed.is_empty() && result.failed.is_empty();
        result.rc = if result.ok { 0 } else { 1 };
    }

    /// Write managed copy via temp + smoke test (--help) before the
    /// atomic rename, so a broken binary never replaces a good one.
    /// Returns a hard-link backup of the previous managed copy (if
    /// any) for rollback until install state is saved.
    fn write_managed(paths: &Paths, bytes: &[u8]) -> SResult<Option<PathBuf>> {
        fs::create_dir_all(&paths.data_dir).map_err(|e| ShortcutError::new(e.to_string(), 1))?;
        let (tmp, mut tmp_file) = create_random_temp(&paths.data_dir, ".acheck-bin-", 0o755)
            .map_err(|e| ShortcutError::new(e.to_string(), 1))?;
        let write_r = (|| -> std::io::Result<()> {
            tmp_file.write_all(bytes)?;
            tmp_file.sync_all()
        })();
        drop(tmp_file);
        if let Err(e) = write_r {
            let _ = fs::remove_file(&tmp);
            return Err(ShortcutError::new(e.to_string(), 1));
        }
        if !verify_launcher(&tmp) {
            let _ = fs::remove_file(&tmp);
            return Err(ShortcutError::new(
                "New managed binary failed minimal startup check (--help); old copy kept",
                1,
            ));
        }
        let backup = if fs::symlink_metadata(&paths.managed).is_ok() {
            let (bp, bf) = create_random_temp(&paths.data_dir, ".acheck-bin-backup-", 0o755)
                .map_err(|e| ShortcutError::new(e.to_string(), 1))?;
            drop(bf);
            let _ = fs::remove_file(&bp);
            match fs::hard_link(&paths.managed, &bp) {
                Ok(()) => Some(bp),
                Err(e) => {
                    let _ = fs::remove_file(&tmp);
                    return Err(ShortcutError::new(
                        format!("Cannot back up managed copy: {e}"),
                        1,
                    ));
                }
            }
        } else {
            None
        };
        let r = fs::rename(&tmp, &paths.managed)
            .and_then(|_| fs::File::open(&paths.data_dir)?.sync_all());
        if r.is_err() {
            let _ = fs::remove_file(&tmp);
            if let Some(bp) = &backup {
                let _ = fs::remove_file(bp);
            }
        }
        r.map(|_| backup)
            .map_err(|e| ShortcutError::new(e.to_string(), 1))
    }

    fn restore_managed(paths: &Paths, backup: &Option<PathBuf>) {
        if let Some(bp) = backup {
            let _ = fs::rename(bp, &paths.managed);
            if let Ok(d) = fs::File::open(&paths.data_dir) {
                let _ = d.sync_all();
            }
        }
    }
    fn new_instance_id() -> Option<String> {
        // Strong randomness only; no time/pid fallback (predictable ids
        // would let another user forge launcher ownership markers).
        let mut buf = [0u8; 16];
        getrandom::getrandom(&mut buf).ok()?;
        Some(buf.iter().map(|b| format!("{b:02x}")).collect())
    }

    fn unix_now() -> i64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0)
    }

    pub fn fmt_finding(f: &Finding) -> String {
        match f.kind {
            "invalid" => format!("invalid name {:?}", f.name),
            "target_foreign" => format!(
                "target already exists ({}): {}",
                f.detail.as_deref().unwrap_or("?"),
                f.path
                    .as_ref()
                    .map(|p| p.display().to_string())
                    .unwrap_or_default()
            ),
            "path_hit" => format!(
                "PATH hit{}: {}",
                if f.first { " (first)" } else { "" },
                f.path
                    .as_ref()
                    .map(|p| p.display().to_string())
                    .unwrap_or_default()
            ),
            "system_hit" => format!(
                "system path hit: {}",
                f.path
                    .as_ref()
                    .map(|p| p.display().to_string())
                    .unwrap_or_default()
            ),
            "ac_risk" => format!("known future risk 'ac': {AC_RISK_EN}"),
            "target_own" => format!(
                "already owned: {}",
                f.path
                    .as_ref()
                    .map(|p| p.display().to_string())
                    .unwrap_or_default()
            ),
            _ => f.kind.to_string(),
        }
    }

    /// Status document (JSON shape = baseline `_status_doc`) + rc.
    pub fn status_doc(
        scope: Scope,
        home: Option<&Path>,
        sysroot: Option<&Path>,
        running_version: &str,
        path_dirs: Option<&[PathBuf]>,
        system_dirs: Option<&[PathBuf]>,
    ) -> (Value, i32) {
        let paths = match shortcut_paths(scope, home, sysroot) {
            Ok(p) => p,
            Err(e) => return (json!({"scope": scope.as_str(), "error": e.message}), 2),
        };
        let (state, corrupt) = match load_state(&paths) {
            Ok(s) => s,
            Err(e) => return (json!({"scope": scope.as_str(), "error": e.message}), e.rc),
        };
        if corrupt {
            return (
                json!({
                    "scope": scope.as_str(), "corrupt": true,
                    "managed_dir": paths.data_dir.to_string_lossy(),
                    "launcher_dir": paths.bin_dir.to_string_lossy(),
                    "bin_in_path": bin_in_path(&paths.bin_dir),
                    "installed": false, "entries": [],
                    "error": format!("State file is corrupt: {}", paths.state_path.display()),
                }),
                1,
            );
        }
        let mut doc = json!({
            "scope": scope.as_str(),
            "managed_dir": paths.data_dir.to_string_lossy(),
            "launcher_dir": paths.bin_dir.to_string_lossy(),
            "bin_in_path": bin_in_path(&paths.bin_dir),
        });
        let state = match state {
            None => {
                doc["installed"] = json!(false);
                doc["entries"] = json!([]);
                return (doc, 0);
            }
            Some(s) => s,
        };
        if let Some(s) = state.raw.get("install_status") {
            doc["install_status"] = s.clone();
        }
        doc["installed_version"] = state
            .raw
            .get("installed_version")
            .cloned()
            .unwrap_or(Value::Null);
        doc["running_version"] = json!(running_version);
        doc["version_mismatch"] = json!(
            state.raw.get("installed_version").and_then(Value::as_str) != Some(running_version)
        );
        if state.raw.get("managed_script").is_some() {
            let ok_m = sha256_file_nofollow(&paths.managed)
                .map(|h| {
                    Some(h.as_str()) == state.raw.get("managed_sha256").and_then(Value::as_str)
                })
                .unwrap_or(false);
            doc["managed_script"] = json!({
                "path": paths.managed.to_string_lossy(),
                "status": if ok_m { "OK" } else { "CHANGED" },
                "pyc_status": "NONE",
            });
        }
        let mut entries = Vec::new();
        for (nm, entry) in &state.entries {
            let p = paths.bin_dir.join(nm);
            let intact = entry_intact(&p, entry, &state.instance_id);
            let own = if intact { vec![p.clone()] } else { Vec::new() };
            let findings = check_name(nm, &paths.bin_dir, &own, path_dirs, system_dirs);
            let warnings: Vec<Value> = findings
                .iter()
                .filter(|f| matches!(f.kind, "path_hit" | "system_hit" | "target_foreign"))
                .map(|f| json!({"kind": f.kind, "path": f.path.as_ref().map(|p| p.to_string_lossy().into_owned())}))
                .collect();
            entries.push(json!({
                "name": nm,
                "path": entry.get("path").cloned().unwrap_or(json!(p.to_string_lossy())),
                "status": if intact { "OK" } else { "CHANGED" },
                "warnings": warnings,
            }));
        }
        doc["installed"] = json!(entries.iter().any(|e| e["status"] == "OK"));
        doc["entries"] = json!(entries);
        let rc = if state.raw.get("install_status").and_then(Value::as_str) == Some("failed")
            && doc["installed"] != json!(true)
        {
            1
        } else {
            0
        };
        (doc, rc)
    }

    fn sha256_file_nofollow(path: &Path) -> Option<String> {
        let mut f = fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path)
            .ok()?;
        if !f.metadata().ok()?.is_file() {
            return None;
        }
        let mut buf = Vec::new();
        f.read_to_end(&mut buf).ok()?;
        Some(sha256_hex(&buf))
    }

    #[allow(clippy::too_many_arguments)]
    pub fn change(
        old: &str,
        new: &str,
        scope: Scope,
        accept_ac_risk: bool,
        home: Option<&Path>,
        sysroot: Option<&Path>,
        path_dirs: Option<&[PathBuf]>,
        system_dirs: Option<&[PathBuf]>,
        confirm: Option<&dyn Fn(&str) -> bool>,
    ) -> OpResult {
        let mut result = OpResult {
            rc: 2,
            ..Default::default()
        };
        let paths = match shortcut_paths(scope, home, sysroot) {
            Ok(p) => p,
            Err(e) => {
                result.errors.push(e.message);
                return result;
            }
        };
        let _lock = match StateLock::acquire(&paths) {
            Ok(l) => l,
            Err(e) => {
                result.rc = e.rc;
                result.errors.push(e.message);
                return result;
            }
        };
        let (state, corrupt) = match load_state(&paths) {
            Ok(s) => s,
            Err(e) => {
                result.rc = e.rc;
                result.errors.push(e.message);
                return result;
            }
        };
        if corrupt || state.is_none() {
            result.errors.push(if corrupt {
                "State file is corrupt; refusing to change anything".into()
            } else {
                "No shortcuts installed".into()
            });
            result.rc = 1;
            return result;
        }
        let mut state = state.unwrap();
        let old_entry = match state.entries.get(old) {
            Some(e) => e.clone(),
            None => {
                result.errors.push(format!("Entry not installed: {old}"));
                result.rc = 1;
                return result;
            }
        };
        if old == new {
            result
                .errors
                .push(format!("New name is the same as old name: {old}"));
            result.rc = 2;
            return result;
        }
        let own: Vec<PathBuf> = state
            .entries
            .keys()
            .map(|nm| paths.bin_dir.join(nm))
            .collect();
        let findings = check_name(new, &paths.bin_dir, &own, path_dirs, system_dirs);
        // target_own only acceptable if it is the old entry itself
        // (handled above); any other own name is a collision.
        let collision = state.entries.contains_key(new);
        if blocked(&findings) || collision {
            for f in &findings {
                if f.kind != "target_own" {
                    result.errors.push(fmt_finding(f));
                }
            }
            if collision {
                result
                    .errors
                    .push(format!("Entry already installed: {new}"));
            }
            result.rc = 2;
            return result;
        }
        if findings.iter().any(|f| f.kind == "ac_risk") && !accept_ac_risk {
            let accepted = confirm.map(|c| c(AC_RISK_EN)).unwrap_or(false);
            if !accepted {
                result
                    .errors
                    .push("ac risk not confirmed; pass --accept-ac-risk".into());
                result.rc = 2;
                return result;
            }
        }
        let legacy = paths.data_dir.join("acheck.py");
        let is_legacy = state
            .raw
            .get("managed_script")
            .and_then(Value::as_str)
            .map(|ms| canon_entry(Path::new(ms)) == canon_entry(&legacy))
            .unwrap_or(false);
        if let Some(ms) = state.raw.get("managed_script").and_then(Value::as_str) {
            if canon_entry(Path::new(ms)) != canon_entry(&paths.managed) && !is_legacy {
                result.errors.push(format!(
                    "Managed script path in state ({ms}) does not match current install ({}); refusing rename",
                    paths.managed.display()
                ));
                result.rc = 1;
                return result;
            }
        }
        // Legacy install: rename preserves the exact old launcher bytes
        // (interpreter + script target) instead of pointing at a
        // managed binary that does not exist yet.
        let content = if is_legacy && !paths.managed.exists() {
            match read_launcher_capped(&paths.bin_dir.join(old))
                .and_then(|b| String::from_utf8(b).ok())
            {
                Some(c) => c,
                None => {
                    result.errors.push("Cannot read legacy launcher".into());
                    result.rc = 1;
                    return result;
                }
            }
        } else {
            match launcher_content(&paths.managed, &state.instance_id) {
                Ok(c) => c,
                Err(e) => {
                    result.errors.push(e.message);
                    return result;
                }
            }
        };
        let new_target = paths.bin_dir.join(new);
        if let Err(e) = publish_launcher(&paths.bin_dir, new, content.as_bytes()) {
            result.errors.push(e.message);
            result.rc = e.rc;
            return result;
        }
        if !verify_launcher(&new_target) {
            let entry = json!({"path": new_target.to_string_lossy(),
                "sha256": sha256_hex(content.as_bytes()), "marker": state.instance_id});
            let _ = unlink_if_intact(&new_target, &entry, &state.instance_id);
            result.errors.push(format!(
                "{new}: launcher failed minimal startup check (--help)"
            ));
            result.rc = 1;
            return result;
        }
        // Transition state first (new+old both recorded) so a crash
        // never leaves an untracked launcher; only then remove old.
        let new_entry = json!({"path": new_target.to_string_lossy(),
            "sha256": sha256_hex(content.as_bytes()), "marker": state.instance_id});
        {
            let mut entries = state.entries.clone();
            entries.insert(new.into(), new_entry.clone());
            let mut raw = state.raw.clone();
            raw["entries"] = json!(entries);
            if let Err(e) = save_state(&paths, &raw) {
                let rolled = unlink_if_intact(&new_target, &new_entry, &state.instance_id);
                result.errors.push(format!(
                    "Cannot save transition state: {}{}",
                    e.message,
                    if rolled.is_err() {
                        "; rollback incomplete, new launcher kept"
                    } else {
                        "; rename rolled back"
                    }
                ));
                result.rc = 1;
                return result;
            }
        }
        let old_path = paths.bin_dir.join(old);
        let old_removed = path_in_bin_dir(&old_path, &paths.bin_dir)
            && unlink_if_intact(&old_path, &old_entry, &state.instance_id).is_ok();
        if old_removed {
            state.entries.remove(old);
        }
        state.entries.insert(new.into(), new_entry);
        let mut raw = state.raw.clone();
        raw["entries"] = json!(state.entries);
        if let Err(e) = save_state(&paths, &raw) {
            result.errors.push(format!(
                "Cannot save final state: {} (transition state with both entries remains)",
                e.message
            ));
            result.rc = 1;
            return result;
        }
        if old_removed {
            result.ok = true;
            result.rc = 0;
            result.installed = vec![new.into()];
            result.removed = vec![old.into()];
        } else {
            result.errors.push(format!(
                "Old entry {old} failed pre-delete re-check; both entries kept"
            ));
            result.rc = 1;
            result.installed = vec![new.into()];
            result.kept = vec![old.into()];
        }
        result
    }

    pub fn remove(scope: Scope, home: Option<&Path>, sysroot: Option<&Path>) -> OpResult {
        let mut result = OpResult {
            rc: 2,
            ..Default::default()
        };
        let paths = match shortcut_paths(scope, home, sysroot) {
            Ok(p) => p,
            Err(e) => {
                result.errors.push(e.message);
                return result;
            }
        };
        let _lock = match StateLock::acquire(&paths) {
            Ok(l) => l,
            Err(e) => {
                result.rc = e.rc;
                result.errors.push(e.message);
                return result;
            }
        };
        let (state, corrupt) = match load_state(&paths) {
            Ok(s) => s,
            Err(e) => {
                result.rc = e.rc;
                result.errors.push(e.message);
                return result;
            }
        };
        if corrupt {
            result.errors.push(format!(
                "State file is corrupt: {} (refusing to delete anything)",
                paths.state_path.display()
            ));
            result.rc = 1;
            return result;
        }
        let state = match state {
            None => {
                result.ok = true;
                result.rc = 0;
                result.errors.push("No shortcuts installed".into());
                return result;
            }
            Some(s) => s,
        };
        for (nm, entry) in &state.entries {
            let p = paths.bin_dir.join(nm);
            if fs::symlink_metadata(&p).is_err() {
                result.removed.push(nm.clone()); // already gone
                continue;
            }
            if !path_in_bin_dir(&p, &paths.bin_dir) {
                result.kept.push(nm.clone());
                result
                    .errors
                    .push(format!("{nm} is outside the launcher directory; kept"));
                continue;
            }
            match unlink_if_intact(&p, entry, &state.instance_id) {
                Ok(()) => result.removed.push(nm.clone()),
                Err(why) => {
                    result.kept.push(nm.clone());
                    result.errors.push(format!(
                        "{nm} failed the pre-delete re-check ({why}); kept, handle manually"
                    ));
                }
            }
        }
        if result.kept.is_empty() {
            // Managed copy only if hash matches state (nofollow);
            // never trust a state-written path outside data_dir.
            let managed_exists = fs::symlink_metadata(&paths.managed).is_ok();
            let managed_ok = sha256_file_nofollow(&paths.managed)
                .map(|h| {
                    Some(h.as_str()) == state.raw.get("managed_sha256").and_then(Value::as_str)
                })
                .unwrap_or(false);
            let legacy_path = paths.data_dir.join("acheck.py");
            let legacy_exists = fs::symlink_metadata(&legacy_path).is_ok();
            let legacy_ok = sha256_file_nofollow(&legacy_path)
                .map(|h| {
                    Some(h.as_str()) == state.raw.get("managed_sha256").and_then(Value::as_str)
                })
                .unwrap_or(false);
            // Tampered managed/legacy copy: keep state (entries now
            // empty) so the object stays tracked; rc=1.
            if (managed_exists && !managed_ok)
                || (legacy_exists
                    && !legacy_ok
                    && state
                        .raw
                        .get("managed_script")
                        .and_then(Value::as_str)
                        .map(|ms| canon_entry(Path::new(ms)) == canon_entry(&legacy_path))
                        .unwrap_or(false))
            {
                let mut raw = state.raw.clone();
                raw["entries"] = json!({});
                if let Err(e) = save_state(&paths, &raw) {
                    result
                        .errors
                        .push(format!("Cannot save state after remove: {}", e.message));
                }
                result.errors.push(
                    "Managed copy does not match state hash; kept with state for manual handling"
                        .into(),
                );
                result.kept.push("managed".into());
                result.ok = false;
                result.rc = 1;
                return result;
            }
            if managed_ok {
                let _ = fs::remove_file(&paths.managed);
            }
            // Legacy managed script/pyc from Python installs.
            let legacy = paths.data_dir.join("acheck.py");
            if sha256_file_nofollow(&legacy)
                .map(|h| {
                    Some(h.as_str()) == state.raw.get("managed_sha256").and_then(Value::as_str)
                })
                .unwrap_or(false)
            {
                let _ = fs::remove_file(&legacy);
                let _ = fs::remove_file(paths.data_dir.join("__pycache__/acheck.pyc"));
                let _ = fs::remove_dir(paths.data_dir.join("__pycache__"));
            }
            let mut state_remove_failed = false;
            if let Err(e) = fs::remove_file(&paths.state_path) {
                if e.kind() != std::io::ErrorKind::NotFound {
                    state_remove_failed = true;
                    result.errors.push(format!("Cannot remove state file: {e}"));
                }
            }
            if state_remove_failed {
                result.ok = false;
                result.rc = 1;
                return result;
            }
            let lock_path = PathBuf::from(format!("{}.lock", paths.state_path.display()));
            // Only unlink lock if it is the inode we hold (or symlink).
            let held = _lock.file.metadata().ok();
            if let Ok(md) = fs::symlink_metadata(&lock_path) {
                if md.file_type().is_symlink()
                    || held
                        .map(|h| h.ino() == md.ino() && h.dev() == md.dev())
                        .unwrap_or(false)
                {
                    let _ = fs::remove_file(&lock_path);
                }
            }
            let _ = fs::remove_dir(&paths.data_dir);
        } else {
            // Persist only kept entries so removed launchers do not
            // resurrect in state on the next run.
            let entries: BTreeMap<String, Value> = state
                .entries
                .iter()
                .filter(|(nm, _)| result.kept.contains(nm))
                .map(|(nm, e)| (nm.clone(), e.clone()))
                .collect();
            let mut raw = state.raw.clone();
            raw["entries"] = json!(entries);
            if let Err(e) = save_state(&paths, &raw) {
                result
                    .errors
                    .push(format!("Cannot save state after remove: {}", e.message));
            }
        }
        result.ok = result.kept.is_empty();
        result.rc = if result.ok { 0 } else { 1 };
        result
    }

    // OsStrExt kept for potential non-UTF8 path handling parity.
    #[allow(dead_code)]
    fn _os_bytes(p: &Path) -> &[u8] {
        p.as_os_str().as_bytes()
    }
}

#[cfg(unix)]
pub use imp::{
    bin_in_path, change, check_name, entry_intact, fmt_finding, install, load_state, remove,
    save_state, status_doc, InstallOpts, OpResult, State, StateLock,
};

/// CLI dispatch equivalent (`_cmd_shortcut`): returns (stdout, stderr, rc).
/// `action` in install|status|change|remove; json only for status.
pub struct CmdArgs<'a> {
    pub action: &'a str,
    pub system: bool,
    pub json: bool,
    pub names: Option<Vec<String>>,
    pub accept_ac_risk: bool,
    pub old_name: Option<&'a str>,
    pub new_name: Option<&'a str>,
    pub running_version: &'a str,
    pub home: Option<&'a Path>,
    pub sysroot: Option<&'a Path>,
    pub source_path: Option<&'a Path>,
    pub path_dirs: Option<Vec<PathBuf>>,
    pub system_dirs: Option<Vec<PathBuf>>,
    pub confirm: Option<&'a dyn Fn(&str) -> bool>,
}

pub fn cmd_shortcut(args: &CmdArgs) -> (String, String, i32) {
    let scope = if args.system {
        Scope::System
    } else {
        Scope::User
    };
    if matches!(args.action, "install" | "change" | "remove") && args.json {
        return (
            String::new(),
            format!(
                "--shortcut {} does not support --json (only status does)\n",
                args.action
            ),
            2,
        );
    }
    #[cfg(not(unix))]
    {
        let msg = "Command shortcut management only supports Linux and macOS, not Windows.";
        if args.action == "status" && args.json {
            return (
                json!({"scope": scope.as_str(), "error": msg}).to_string() + "\n",
                String::new(),
                2,
            );
        }
        return (String::new(), format!("{msg}\n"), 2);
    }
    #[cfg(unix)]
    {
        match args.action {
            "status" => {
                let (doc, rc) = status_doc(
                    scope,
                    args.home,
                    args.sysroot,
                    args.running_version,
                    args.path_dirs.as_deref(),
                    args.system_dirs.as_deref(),
                );
                if args.json {
                    (doc.to_string() + "\n", String::new(), rc)
                } else {
                    (format_status_text(&doc), String::new(), rc)
                }
            }
            "install" => {
                let res = install(&InstallOpts {
                    names: args.names.clone(),
                    scope,
                    accept_ac_risk: args.accept_ac_risk,
                    home: args.home,
                    sysroot: args.sysroot,
                    source_path: args.source_path,
                    running_version: args.running_version,
                    path_dirs: args.path_dirs.clone(),
                    system_dirs: args.system_dirs.clone(),
                    confirm: args.confirm,
                });
                let mut out = String::new();
                if !res.installed.is_empty() {
                    out += &format!("Installed: {}\n", res.installed.join(", "));
                }
                for e in &res.errors {
                    out += &format!("  {e}\n");
                }
                (out, String::new(), res.rc)
            }
            "change" => {
                let (old, new) = match (args.old_name, args.new_name) {
                    (Some(o), Some(n)) if !o.is_empty() && !n.is_empty() => (o, n),
                    _ => {
                        return (
                            String::new(),
                            "Rename needs both --old-name and --new-name (or enter them interactively).\n"
                                .into(),
                            2,
                        )
                    }
                };
                let res = change(
                    old,
                    new,
                    scope,
                    args.accept_ac_risk,
                    args.home,
                    args.sysroot,
                    args.path_dirs.as_deref(),
                    args.system_dirs.as_deref(),
                    args.confirm,
                );
                if res.ok {
                    (
                        format!("Renamed: {old} -> {new}; old entry removed.\n"),
                        String::new(),
                        0,
                    )
                } else {
                    (
                        res.errors.iter().map(|e| format!("  {e}\n")).collect(),
                        String::new(),
                        res.rc,
                    )
                }
            }
            "remove" => {
                let res = remove(scope, args.home, args.sysroot);
                let mut out = String::new();
                if res.ok {
                    out += &format!(
                        "Removed: {}. Tip: run hash -r (or rehash) or reopen the shell to refresh the command cache.\n",
                        if res.removed.is_empty() {
                            "none".to_string()
                        } else {
                            res.removed.join(", ")
                        }
                    );
                }
                for e in &res.errors {
                    out += &format!("  {e}\n");
                }
                (out, String::new(), res.rc)
            }
            _ => (String::new(), String::new(), 2),
        }
    }
}

#[cfg(unix)]
fn format_status_text(doc: &Value) -> String {
    let mut lines = vec![
        format!("scope: {}", doc["scope"].as_str().unwrap_or("")),
        format!("managed_dir: {}", doc["managed_dir"].as_str().unwrap_or("")),
        format!(
            "launcher_dir: {}",
            doc["launcher_dir"].as_str().unwrap_or("")
        ),
        format!("bin_in_path: {}", doc["bin_in_path"]),
        format!("installed: {}", doc["installed"]),
    ];
    if let Some(v) = doc.get("installed_version") {
        lines.push(format!("installed_version: {v}"));
        lines.push(format!("running_version: {}", doc["running_version"]));
        lines.push(format!("version_mismatch: {}", doc["version_mismatch"]));
    }
    if let Some(entries) = doc["entries"].as_array() {
        for e in entries {
            lines.push(format!(
                "  {} {} {}",
                e["name"].as_str().unwrap_or(""),
                e["status"].as_str().unwrap_or(""),
                e["path"].as_str().unwrap_or("")
            ));
        }
    }
    if let Some(err) = doc.get("error").and_then(Value::as_str) {
        lines.push(err.to_string());
    }
    lines.join("\n") + "\n"
}
